package httpsserver

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------- 目标解析：全局缓存 + singleflight + IPv4 优先 ----------
//
// 网页超慢根因之一：旧代码每个 CONNECT 都用 LookupIP("ip")
// 重新解析，A 与 AAAA 一起等——AAAA 慢/超时就把整条连接拖住，
// 且 TCP 侧完全无缓存（只有 UDP 通道内一份 per-channel 缓存，
// 通道一换就重查）。一页几十个域名 × 每域名一次慢解析，
// 首屏就卡在 DNS 上。
//
// 现在：
//   - 全局一份缓存，TCP（CONNECT/absolute-form/evo 流）与 UDP
//     共用；同域名并发解析 singleflight 合并成一次查询；
//   - 成功缓存 60s，失败（负缓存）10s，坏域名不反复堵连接；
//   - IPv4 优先：先查 ip4，拿到 A 就用，根本不查 ip6，不等
//     AAAA；无 A（空/报错）才查 ip6。节点机常无 v6 出口，
//     v6 地址拿到也多半是黑洞，为它等解析纯属浪费。例外是
//     纯 IPv6 出口的机器（无 v4 路由）：反过来先查 ip6、
//     无 AAAA 才回退 ip4，否则 A 记录全部拨不通（见
//     dualstack.go 的 preferIPv6）；拨号全失败时调用方还会
//     跨族回退再试一遍（dialTargetCtx）；
//   - 解析总超时 3s（ip4+ip6 共享一个 deadline），慢 DNS
//     最多拖 3s，且结果进负缓存，后续连接直接快速失败；
//   - 缓存存的是未校验的原始 IP，私网/保留段校验仍由调用方
//     每次做（resolveTargetCtx 过滤），缓存不绕过校验，
//     allowPrivate 开关变化也不受旧缓存影响。

const (
	dnsCacheTTL        = 60 * time.Second // 成功结果缓存
	dnsNegativeTTL     = 10 * time.Second // 失败结果缓存
	dnsResolveTimeout  = 3 * time.Second
	dnsCacheMaxEntries = 1024 // 上限防长驻进程被海量域名撑爆
	// UDP 异步解析在途上限：帧洪水打海量假域名时不无上限
	// 起 goroutine/发 DNS 查询，超限丢包、后续包再试。
	dnsMaxAsyncInflight = 256
)

// lookupIPFunc 按地址族解析：network 为 "ip4" 或 "ip6"。
type lookupIPFunc func(ctx context.Context, network, host string) ([]net.IP, error)

func defaultLookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, network, host)
}

type dnsEntry struct {
	ips    []net.IP // 成功时非空；失败时 err 非空
	err    error
	expiry time.Time
}

type dnsCall struct {
	done chan struct{}
	ips  []net.IP
	err  error
}

// dnsCache 是全局解析缓存：条目表 + 在途 singleflight 表。
// lookup/now/ttl 等字段仅测试时改，生产用默认值。
type dnsCache struct {
	mu       sync.Mutex
	entries  map[string]dnsEntry
	inflight map[string]*dnsCall

	lookup      lookupIPFunc
	egress      func() (v4, v6 bool) // nil=用 egressProbe（测试注入）
	now         func() time.Time
	ttl         time.Duration
	negativeTTL time.Duration
	timeout     time.Duration
	maxEntries  int
}

func newDNSCache(lookup lookupIPFunc) *dnsCache {
	if lookup == nil {
		lookup = defaultLookupIP
	}
	return &dnsCache{
		entries:     make(map[string]dnsEntry),
		inflight:    make(map[string]*dnsCall),
		lookup:      lookup,
		now:         time.Now,
		ttl:         dnsCacheTTL,
		negativeTTL: dnsNegativeTTL,
		timeout:     dnsResolveTimeout,
		maxEntries:  dnsCacheMaxEntries,
	}
}

// targetDNS 是全局唯一解析缓存（TCP/UDP 共用）。atomic
// 指针便于测试整表替换而不与后台 goroutine 数据竞争。
var targetDNS atomic.Pointer[dnsCache]

func init() {
	targetDNS.Store(newDNSCache(nil))
}

func currentDNS() *dnsCache {
	return targetDNS.Load()
}

// normalizeDNSKey 域名大小写与尾点不敏感：Example.COM. 与
// example.com 是同一条缓存，不重复解析。
func normalizeDNSKey(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func cloneIPs(ips []net.IP) []net.IP {
	if ips == nil {
		return nil
	}
	out := make([]net.IP, len(ips))
	for i, ip := range ips {
		out[i] = append(net.IP(nil), ip...)
	}
	return out
}

// begin 查缓存/在途表：命中返回 hit；未命中返回（新建或已
// 有的）call，leader=true 表示调用方负责启动执行 goroutine。
func (c *dnsCache) begin(key string) (call *dnsCall, leader bool, hit dnsEntry, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, found := c.entries[key]; found {
		if c.now().Before(e.expiry) {
			return nil, false, e, true
		}
		delete(c.entries, key)
	}
	if call, found := c.inflight[key]; found {
		return call, false, dnsEntry{}, false
	}
	call = &dnsCall{done: make(chan struct{})}
	c.inflight[key] = call
	return call, true, dnsEntry{}, false
}

// execute 真正解析并落缓存。独立 goroutine 跑、deadline 与
// 任何单个调用方的 ctx 解耦：某个连接先断开不能取消掉
// 其他等待者共享的那次查询，也不能把取消误记成负缓存。
func (c *dnsCache) execute(key string, call *dnsCall) {
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	ips, err := c.lookupPreferred(ctx, key)
	cancel()

	ttl := c.ttl
	if err != nil {
		ttl = c.negativeTTL
		ips = nil
	}
	now := c.now()
	c.mu.Lock()
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxEntries {
		// 先清过期；还满就淘汰最早过期的一条，热域名不被
		// 一次性域名洪水永久挤在缓存外。
		for k, e := range c.entries {
			if !now.Before(e.expiry) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.maxEntries {
			oldestKey, oldestExpiry := "", time.Time{}
			for k, e := range c.entries {
				if oldestKey == "" || e.expiry.Before(oldestExpiry) {
					oldestKey, oldestExpiry = k, e.expiry
				}
			}
			delete(c.entries, oldestKey)
		}
	}
	c.entries[key] = dnsEntry{ips: cloneIPs(ips), err: err, expiry: now.Add(ttl)}
	delete(c.inflight, key)
	call.ips, call.err = ips, err
	close(call.done)
	c.mu.Unlock()
}

// resolve 返回 host 的原始 IP 列表（未做私网校验，调用方
// 负责）。缓存命中直接回；未命中 singleflight 合并并发
// 查询。调用方 ctx 取消只放弃等待，不影响共享查询。
func (c *dnsCache) resolve(ctx context.Context, host string) ([]net.IP, error) {
	key := normalizeDNSKey(host)
	if key == "" {
		return nil, fmt.Errorf("empty host")
	}
	call, leader, hit, ok := c.begin(key)
	if ok {
		if hit.err != nil {
			return nil, hit.err
		}
		return cloneIPs(hit.ips), nil
	}
	if leader {
		go c.execute(key, call)
	}
	select {
	case <-call.done:
		if call.err != nil {
			return nil, call.err
		}
		return cloneIPs(call.ips), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// peek 只看缓存不触发解析（UDP 帧循环用：命中才同步发包）。
func (c *dnsCache) peek(host string) (ips []net.IP, err error, ok bool) {
	key := normalizeDNSKey(host)
	c.mu.Lock()
	defer c.mu.Unlock()
	e, found := c.entries[key]
	if !found || !c.now().Before(e.expiry) {
		return nil, nil, false
	}
	if e.err != nil {
		return nil, e.err, true
	}
	return cloneIPs(e.ips), nil, true
}

// peekUDPIP is peek for the UDP frame loop: returns the
// first allowed IP of the preferred egress family
// (else first allowed IP) from the cache
// entry without cloning the IP list or allocating a filtered
// copy — this runs per UDP packet. hit=false: not cached
// (caller triggers async resolve, drops the packet).
// ok=false with hit=true: negative cache or all IPs blocked.
// The returned IP shares the cache entry's bytes; callers
// only read it (WriteTo), never mutate.
func (c *dnsCache) peekUDPIP(host string) (ip net.IP, hit, ok bool) {
	key := normalizeDNSKey(host)
	c.mu.Lock()
	defer c.mu.Unlock()
	e, found := c.entries[key]
	if !found || !c.now().Before(e.expiry) {
		return nil, false, false
	}
	if e.err != nil {
		return nil, true, false
	}
	// Preferred egress family first (IPv4 normally, IPv6 on
	// pure-IPv6 egress — same rule as pickUDPIP).
	want4 := !preferIPv6()
	var first net.IP
	for _, cand := range e.ips {
		if !ipAllowed(cand) {
			continue
		}
		if (cand.To4() != nil) == want4 {
			return cand, true, true // preferred family, stop early
		}
		if first == nil {
			first = cand
		}
	}
	if first != nil {
		return first, true, true
	}
	return nil, true, false
}

// resolveAsync 未命中时后台启动（或加入已有的）解析，立即
// 返回。UDP 首包丢弃、后续包命中缓存再发，帧循环永不堵
// 在 DNS 上。在途已有查询时不重复起 goroutine。
func (c *dnsCache) resolveAsync(host string) {
	key := normalizeDNSKey(host)
	if key == "" {
		return
	}
	c.mu.Lock()
	full := len(c.inflight) >= dnsMaxAsyncInflight
	c.mu.Unlock()
	if full {
		return // 软上限：并发下可略超，不值得为精确值串行化
	}
	call, leader, _, ok := c.begin(key)
	if ok || !leader {
		return
	}
	go c.execute(key, call)
}

// lookupPreferred 按出口族选优先族：常态（有 v4 出口）先
// ip4，拿到 A 就返回、绝不查 ip6（慢 AAAA 不拖连接），无 A
// 才查 ip6；纯 IPv6 出口反过来先 ip6、无 AAAA 才回退 ip4。
// 两步共享调用方的总 deadline。结果按族过滤、v4 映射形式
// 归一、去重保序。只回单族：另一族由拨号失败回退时现查
// （resolveFamily），不为用不上的族等解析。
func (c *dnsCache) lookupPreferred(ctx context.Context, host string) ([]net.IP, error) {
	first, second := "ip4", "ip6"
	if c.preferIPv6() {
		first, second = "ip6", "ip4"
	}
	ipsFirst, errFirst := c.lookup(ctx, first, host)
	if got := filterFamily(ipsFirst, first == "ip4"); len(got) > 0 {
		return got, nil
	}
	if ctx.Err() != nil {
		// 总超时已耗尽，不再拿过期 ctx 去查另一族。
		if errFirst != nil {
			return nil, errFirst
		}
		return nil, ctx.Err()
	}
	ipsSecond, errSecond := c.lookup(ctx, second, host)
	if got := filterFamily(ipsSecond, second == "ip4"); len(got) > 0 {
		return got, nil
	}
	if errSecond != nil {
		return nil, errSecond
	}
	if errFirst != nil {
		return nil, errFirst
	}
	return nil, fmt.Errorf("no addresses for %s", host)
}

// preferIPv6 本缓存的出口判定：测试注入 egress 时用注入值，
// 否则走全局探测（带缓存）。
func (c *dnsCache) preferIPv6() bool {
	if c.egress != nil {
		v4, v6 := c.egress()
		return !v4 && v6
	}
	return preferIPv6()
}

// resolveFamily 现查指定族（不走缓存）：拨号在优先族全失败
// 后跨族回退用，频率极低，不值得进缓存与优先族结果打架。
// 带与正常解析相同的总超时。
func (c *dnsCache) resolveFamily(ctx context.Context, host string, want4 bool) ([]net.IP, error) {
	network := "ip6"
	if want4 {
		network = "ip4"
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	ips, err := c.lookup(ctx, network, normalizeDNSKey(host))
	if err != nil {
		return nil, err
	}
	got := filterFamily(ips, want4)
	if len(got) == 0 {
		return nil, fmt.Errorf("no %s addresses for %s", network, host)
	}
	return got, nil
}

// filterFamily 只留指定族（want4=true 留 IPv4），归一
// ::ffff:a.b.c.d 为 4 字节形式并去重保序。
func filterFamily(ips []net.IP, want4 bool) []net.IP {
	seen := make(map[string]bool, len(ips))
	var out []net.IP
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			if !want4 {
				continue
			}
			ip = ip4
		} else if want4 {
			continue
		}
		if k := ip.String(); !seen[k] {
			seen[k] = true
			out = append(out, append(net.IP(nil), ip...))
		}
	}
	return out
}

// dedupIPs 去重保序（拨号前用：DNS 常返回重复 IP，重复
// 拨同一地址纯属浪费尝试名额）。
func dedupIPs(ips []net.IP) []net.IP {
	seen := make(map[string]bool, len(ips))
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		if k := ip.String(); !seen[k] {
			seen[k] = true
			out = append(out, ip)
		}
	}
	return out
}

// ---------- Happy Eyeballs 错峰拨号 ----------
//
// 旧版每 250ms 无上限并行试下一条：CDN 域名常给 8+ 个 IP，
// 一页几十条连接同时拨号，SYN 像洪水一样打出去，反而招
// 限速/RST，网页更慢。新版错峰：
//   - 第 1 条立即拨；第 2 条 250ms 后（首条黑洞时快速补位）；
//   - 第 3 条起同族间隔拉长到 1s，不再连珠炮；
//   - 任一条明确失败立即触发下一条（不等定时器），失败是
//     确定信息，拖着没意义；
//   - 并行上限 3 条，定时器到期但已满 3 条就等失败腾位；
//   - IP 先去重。第一条成功即胜出并取消其余，总时限不变。
const (
	happyEyeballsSecondDelay = 250 * time.Millisecond // 第 2 条尝试的错峰
	happyEyeballsLaterDelay  = time.Second            // 第 3 条起的错峰
	happyEyeballsMaxParallel = 3
)

type dialAttemptFunc func(ctx context.Context, ip net.IP, port int) (net.Conn, error)

type happyEyeballsConfig struct {
	secondDelay time.Duration
	laterDelay  time.Duration
	maxParallel int
}

var defaultHappyEyeballs = happyEyeballsConfig{
	secondDelay: happyEyeballsSecondDelay,
	laterDelay:  happyEyeballsLaterDelay,
	maxParallel: happyEyeballsMaxParallel,
}

// delayBefore 第 idx 条（0 起）尝试距上一条启动的错峰间隔。
func (cfg happyEyeballsConfig) delayBefore(idx int) time.Duration {
	if idx <= 1 {
		return cfg.secondDelay
	}
	return cfg.laterDelay
}

func dialHappyEyeballs(ctx context.Context, ips []net.IP, port int, timeout time.Duration, dial dialAttemptFunc, cfg happyEyeballsConfig) (net.Conn, error) {
	ips = dedupIPs(ips)
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses to dial")
	}
	if cfg.maxParallel <= 0 {
		cfg.maxParallel = happyEyeballsMaxParallel
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, len(ips))
	launched, finished, inFlight := 0, 0, 0
	launch := func() {
		ip := ips[launched]
		launched++
		inFlight++
		go func() {
			conn, err := dial(ctx, ip, port)
			results <- result{conn, err}
		}()
	}
	// drain 关掉胜出/放弃之后迟到的连接，直到已启动的尝试
	// 全部回报（results 有缓冲，goroutine 不会堵）。
	drain := func() {
		go func() {
			for n := launched - finished; n > 0; n-- {
				if r := <-results; r.conn != nil {
					r.conn.Close()
				}
			}
		}()
	}
	timer := time.NewTimer(0)
	if !timer.Stop() {
		<-timer.C
	}
	defer timer.Stop()
	resetTimer := func() {
		if launched >= len(ips) {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(cfg.delayBefore(launched))
	}
	launch()
	resetTimer()
	var lastErr error
	for {
		select {
		case r := <-results:
			finished++
			inFlight--
			if r.err == nil {
				cancel()
				drain()
				return r.conn, nil
			}
			lastErr = r.err
			if finished == len(ips) {
				cancel()
				return nil, lastErr
			}
			// 失败触发：不等错峰定时器，立刻补下一条
			// （刚腾出一个并行名额，不会超上限）。
			if launched < len(ips) && inFlight < cfg.maxParallel {
				launch()
				resetTimer()
			}
		case <-timer.C:
			if launched < len(ips) && inFlight < cfg.maxParallel {
				launch()
				resetTimer()
			}
			// 并行已满：不续定时器，等某条失败腾位时由
			// 失败触发补位。
		case <-ctx.Done():
			cancel()
			drain()
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, ctx.Err()
		}
	}
}

// dialTCPAttempt 是生产拨号尝试：拨校验过的 IP 字面量，
// 不再让拨号器二次解析域名（防 rebinding）。
func dialTCPAttempt(timeout time.Duration) dialAttemptFunc {
	d := net.Dialer{Timeout: timeout}
	return func(ctx context.Context, ip net.IP, port int) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	}
}
