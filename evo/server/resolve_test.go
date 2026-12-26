package httpsserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 网页超慢修复回归：全局 DNS 缓存+singleflight、IPv4 优先
// 不等慢 AAAA、解析超时、HE 错峰时序/并行上限/去重、
// UDP 帧循环非阻塞解析。全部用假解析/假拨号，不碰真 DNS。

type countingLookup struct {
	mu    sync.Mutex
	calls map[string]int // "ip4 example.com" -> 次数
	fn    func(ctx context.Context, network, host string) ([]net.IP, error)
}

func newCountingLookup(fn func(ctx context.Context, network, host string) ([]net.IP, error)) *countingLookup {
	return &countingLookup{calls: make(map[string]int), fn: fn}
}

func (f *countingLookup) lookup(ctx context.Context, network, host string) ([]net.IP, error) {
	f.mu.Lock()
	f.calls[network+" "+host]++
	f.mu.Unlock()
	return f.fn(ctx, network, host)
}

func (f *countingLookup) count(network, host string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[network+" "+host]
}

func (f *countingLookup) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		n += c
	}
	return n
}

func swapTargetDNS(t *testing.T, c *dnsCache) {
	t.Helper()
	old := targetDNS.Load()
	targetDNS.Store(c)
	t.Cleanup(func() { targetDNS.Store(old) })
}

func TestDNSAndHappyEyeballsConstants(t *testing.T) {
	if dnsCacheTTL != 60*time.Second || dnsNegativeTTL != 10*time.Second ||
		dnsResolveTimeout != 3*time.Second {
		t.Fatalf("dns ttl/neg/timeout = %v/%v/%v, want 60s/10s/3s",
			dnsCacheTTL, dnsNegativeTTL, dnsResolveTimeout)
	}
	if happyEyeballsSecondDelay != 250*time.Millisecond ||
		happyEyeballsLaterDelay != time.Second ||
		happyEyeballsMaxParallel != 3 {
		t.Fatalf("he second/later/parallel = %v/%v/%d, want 250ms/1s/3",
			happyEyeballsSecondDelay, happyEyeballsLaterDelay, happyEyeballsMaxParallel)
	}
}

// 慢 AAAA 不阻塞：有 A 就用 A，ip6 根本不查（假 ip6 会
// 堵 10 秒，被查到测试就会超时/计数露馅）。
func TestDNSSlowAAAADoesNotBlock(t *testing.T) {
	fake := newCountingLookup(func(ctx context.Context, network, host string) ([]net.IP, error) {
		if network == "ip6" {
			select {
			case <-time.After(10 * time.Second):
				return []net.IP{net.ParseIP("2001:db8::1")}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		// 含重复与 v4 映射形式：应归一去重。
		return []net.IP{
			net.ParseIP("192.0.2.1"),
			net.ParseIP("192.0.2.1"),
			net.ParseIP("::ffff:192.0.2.2"),
		}, nil
	})
	c := newDNSCache(fake.lookup)
	start := time.Now()
	ips, err := c.resolve(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("resolve took %v, slow AAAA must not block", elapsed)
	}
	if n := fake.count("ip6", "example.com"); n != 0 {
		t.Fatalf("ip6 lookups = %d, want 0 when A exists", n)
	}
	if len(ips) != 2 || ips[0].String() != "192.0.2.1" || ips[1].String() != "192.0.2.2" {
		t.Fatalf("ips = %v, want [192.0.2.1 192.0.2.2]", ips)
	}
}

// 无 A（空结果或报错）才查 AAAA，纯 v6 站点仍可达。
func TestDNSNoAFallsBackToAAAA(t *testing.T) {
	for _, name := range []string{"empty", "error"} {
		t.Run(name, func(t *testing.T) {
			fake := newCountingLookup(func(ctx context.Context, network, host string) ([]net.IP, error) {
				if network == "ip4" {
					if name == "error" {
						return nil, errors.New("no A record")
					}
					return nil, nil
				}
				return []net.IP{net.ParseIP("2001:db8::1")}, nil
			})
			c := newDNSCache(fake.lookup)
			ips, err := c.resolve(context.Background(), "example.com")
			if err != nil {
				t.Fatal(err)
			}
			if len(ips) != 1 || ips[0].String() != "2001:db8::1" {
				t.Fatalf("ips = %v, want [2001:db8::1]", ips)
			}
			if fake.count("ip4", "example.com") != 1 || fake.count("ip6", "example.com") != 1 {
				t.Fatalf("calls ip4/ip6 = %d/%d, want 1/1",
					fake.count("ip4", "example.com"), fake.count("ip6", "example.com"))
			}
		})
	}
}

// 缓存合并计数：20 并发同域名（大小写/尾点不同）只查
// 一次；TTL 内顺序查也不重查；过期后才重查。
func TestDNSCacheSingleflightAndTTL(t *testing.T) {
	fake := newCountingLookup(func(ctx context.Context, network, host string) ([]net.IP, error) {
		time.Sleep(50 * time.Millisecond) // 拉开窗口让并发真正重叠
		return []net.IP{net.ParseIP("192.0.2.1")}, nil
	})
	c := newDNSCache(fake.lookup)
	var nowNano atomic.Int64
	nowNano.Store(time.Now().UnixNano())
	c.now = func() time.Time { return time.Unix(0, nowNano.Load()) }

	hosts := []string{"example.com", "Example.COM", "example.com."}
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ips, err := c.resolve(context.Background(), hosts[i%len(hosts)])
			if err == nil && (len(ips) != 1 || ips[0].String() != "192.0.2.1") {
				err = fmt.Errorf("ips = %v", ips)
			}
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := fake.total(); n != 1 {
		t.Fatalf("concurrent lookups = %d, want 1 (singleflight)", n)
	}
	if _, err := c.resolve(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
	if n := fake.total(); n != 1 {
		t.Fatalf("lookups within TTL = %d, want 1 (cache hit)", n)
	}
	nowNano.Add(int64(61 * time.Second))
	if _, err := c.resolve(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
	if n := fake.total(); n != 2 {
		t.Fatalf("lookups after TTL expiry = %d, want 2", n)
	}
}

// 负缓存：失败 10s 内不重查，过期后重试。
func TestDNSNegativeCache(t *testing.T) {
	fake := newCountingLookup(func(ctx context.Context, network, host string) ([]net.IP, error) {
		return nil, errors.New("NXDOMAIN")
	})
	c := newDNSCache(fake.lookup)
	var nowNano atomic.Int64
	nowNano.Store(time.Now().UnixNano())
	c.now = func() time.Time { return time.Unix(0, nowNano.Load()) }

	for i := 0; i < 3; i++ {
		if _, err := c.resolve(context.Background(), "example.com"); err == nil {
			t.Fatal("want error")
		}
	}
	if fake.count("ip4", "example.com") != 1 || fake.count("ip6", "example.com") != 1 {
		t.Fatalf("calls ip4/ip6 = %d/%d, want 1/1 (negative cache)",
			fake.count("ip4", "example.com"), fake.count("ip6", "example.com"))
	}
	nowNano.Add(int64(11 * time.Second))
	if _, err := c.resolve(context.Background(), "example.com"); err == nil {
		t.Fatal("want error")
	}
	if fake.count("ip4", "example.com") != 2 {
		t.Fatalf("ip4 calls after negative TTL = %d, want 2", fake.count("ip4", "example.com"))
	}
}

// 解析超时：ip4 卡死时总时限（测试缩到 100ms，生产 3s）
// 到期即失败，不再拿过期 ctx 查 ip6；失败进负缓存。
func TestDNSResolveTimeout(t *testing.T) {
	fake := newCountingLookup(func(ctx context.Context, network, host string) ([]net.IP, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	c := newDNSCache(fake.lookup)
	c.timeout = 100 * time.Millisecond
	start := time.Now()
	if _, err := c.resolve(context.Background(), "example.com"); err == nil {
		t.Fatal("want timeout error")
	}
	elapsed := time.Since(start)
	if elapsed < 90*time.Millisecond || elapsed > time.Second {
		t.Fatalf("resolve took %v, want ~100ms timeout", elapsed)
	}
	if n := fake.count("ip6", "example.com"); n != 0 {
		t.Fatalf("ip6 lookups after timeout = %d, want 0", n)
	}
	if _, err := c.resolve(context.Background(), "example.com"); err == nil {
		t.Fatal("want cached timeout error")
	}
	if n := fake.total(); n != 1 {
		t.Fatalf("lookups = %d, want 1 (timeout negative-cached)", n)
	}
}

// TCP 与 UDP 共享同一份全局缓存；缓存不绕过校验
// （allowPrivate 关掉后同域名从缓存也必须被拦，且不重查）。
func TestDNSSharedTCPUDPAndValidation(t *testing.T) {
	waitActiveConnsZero(t)
	oldAllow := *allowPrivate
	*allowPrivate = true
	defer func() { *allowPrivate = oldAllow }()

	fake := newCountingLookup(func(ctx context.Context, network, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("192.0.2.1")}, nil
	})
	swapTargetDNS(t, newDNSCache(fake.lookup))

	if _, err := resolveTargetCtx(context.Background(), "Example.COM"); err != nil {
		t.Fatal(err)
	}
	ch := &udpChannel{}
	ip, err := ch.resolveUDP("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if ip.String() != "192.0.2.1" {
		t.Fatalf("resolveUDP = %s, want 192.0.2.1", ip)
	}
	if ip, ok := ch.tryResolveUDP("example.com."); !ok || ip.String() != "192.0.2.1" {
		t.Fatalf("tryResolveUDP = %v,%v, want 192.0.2.1,true", ip, ok)
	}
	if n := fake.total(); n != 1 {
		t.Fatalf("lookups across TCP+UDP = %d, want 1 (shared cache)", n)
	}

	*allowPrivate = false
	if _, err := resolveTargetCtx(context.Background(), "example.com"); err == nil {
		t.Fatal("cached private/doc IP must still be blocked when allowPrivate=false")
	}
	if _, ok := ch.tryResolveUDP("example.com"); ok {
		t.Fatal("tryResolveUDP must drop blocked cached IP")
	}
	if n := fake.total(); n != 1 {
		t.Fatalf("lookups after validation change = %d, want 1", n)
	}
}

// UDP 帧循环非阻塞：未命中立即返回丢首包（不等慢 DNS），
// 后台解析完成后后续包命中；解析期间不重复触发查询。
func TestTryResolveUDPNonBlocking(t *testing.T) {
	waitActiveConnsZero(t)
	oldAllow := *allowPrivate
	*allowPrivate = true
	defer func() { *allowPrivate = oldAllow }()

	release := make(chan struct{})
	fake := newCountingLookup(func(ctx context.Context, network, host string) ([]net.IP, error) {
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return []net.IP{net.ParseIP("192.0.2.1")}, nil
	})
	swapTargetDNS(t, newDNSCache(fake.lookup))
	ch := &udpChannel{}

	start := time.Now()
	for i := 0; i < 5; i++ {
		if _, ok := ch.tryResolveUDP("example.com"); ok {
			t.Fatal("cache miss must report ok=false (drop first packet)")
		}
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("tryResolveUDP blocked %v on slow DNS", elapsed)
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for {
		if ip, ok := ch.tryResolveUDP("example.com"); ok {
			if ip.String() != "192.0.2.1" {
				t.Fatalf("ip = %s, want 192.0.2.1", ip)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("async resolve never populated cache")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := fake.total(); n != 1 {
		t.Fatalf("lookups = %d, want 1 (async singleflight)", n)
	}
}

// UDP 异步解析在途上限：假域名洪水不无上限起 goroutine。
func TestResolveAsyncInflightCap(t *testing.T) {
	fake := newCountingLookup(func(ctx context.Context, network, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("192.0.2.1")}, nil
	})
	c := newDNSCache(fake.lookup)
	for i := 0; i < dnsMaxAsyncInflight; i++ {
		c.inflight[fmt.Sprintf("host-%d.example", i)] = &dnsCall{done: make(chan struct{})}
	}
	c.resolveAsync("example.com")
	if _, started := c.inflight["example.com"]; started {
		t.Fatal("resolveAsync started beyond inflight cap")
	}
	if n := fake.total(); n != 0 {
		t.Fatalf("lookups = %d, want 0 beyond cap", n)
	}
}

// HE 时序：等比缩短（30ms/120ms 代替 250ms/1s，常量另测）
// 验证第 2 条短错峰、第 3 条起长错峰、并行上限 3（第 4 条
// 等失败腾位）、失败立即触发补位。
func TestHappyEyeballsTimingAndParallelCap(t *testing.T) {
	cfg := happyEyeballsConfig{secondDelay: 30 * time.Millisecond, laterDelay: 120 * time.Millisecond, maxParallel: 3}
	ips := []net.IP{
		net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"),
		net.ParseIP("192.0.2.3"), net.ParseIP("192.0.2.4"),
	}
	releaseFirst := make(chan error, 1)
	var mu sync.Mutex
	var launches []time.Time
	var launchedIPs []string
	var inFlight, maxInFlight atomic.Int32
	peerCh := make(chan net.Conn, 1)
	dial := func(ctx context.Context, ip net.IP, port int) (net.Conn, error) {
		cur := inFlight.Add(1)
		for {
			if m := maxInFlight.Load(); cur <= m || maxInFlight.CompareAndSwap(m, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		mu.Lock()
		launches = append(launches, time.Now())
		launchedIPs = append(launchedIPs, ip.String())
		mu.Unlock()
		if ip.String() == "192.0.2.4" {
			a, b := net.Pipe()
			peerCh <- b
			return a, nil
		}
		if ip.String() == "192.0.2.1" {
			select {
			case err := <-releaseFirst:
				return nil, err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		<-ctx.Done() // 黑洞：等胜出后被取消
		return nil, ctx.Err()
	}
	waitLaunched := func(n int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			mu.Lock()
			got := len(launches)
			mu.Unlock()
			if got >= n {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("launched = %d, want >= %d", got, n)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}

	type outcome struct {
		conn net.Conn
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		conn, err := dialHappyEyeballs(context.Background(), ips, 443, 5*time.Second, dial, cfg)
		done <- outcome{conn, err}
	}()

	waitLaunched(3)
	mu.Lock()
	gap2 := launches[1].Sub(launches[0])
	gap3 := launches[2].Sub(launches[1])
	mu.Unlock()
	if gap2 < 20*time.Millisecond || gap2 > 100*time.Millisecond {
		t.Fatalf("gap before 2nd attempt = %v, want ~30ms (scaled 250ms)", gap2)
	}
	if gap3 < 90*time.Millisecond || gap3 > 300*time.Millisecond {
		t.Fatalf("gap before 3rd attempt = %v, want ~120ms (scaled 1s)", gap3)
	}
	// 并行上限：再等一个 laterDelay，第 4 条仍不应启动。
	time.Sleep(180 * time.Millisecond)
	mu.Lock()
	n := len(launches)
	mu.Unlock()
	if n != 3 {
		t.Fatalf("launched = %d while 3 in flight, want 3 (parallel cap)", n)
	}
	// 失败触发：第 1 条失败后第 4 条立即补位并成功。
	releaseAt := time.Now()
	releaseFirst <- errors.New("refused")
	select {
	case out := <-done:
		if out.err != nil {
			t.Fatal(out.err)
		}
		out.conn.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("dial did not finish after failure-triggered attempt")
	}
	if peer := <-peerCh; peer != nil {
		peer.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	if len(launches) != 4 || launchedIPs[3] != "192.0.2.4" {
		t.Fatalf("launches = %v, want 4th = 192.0.2.4", launchedIPs)
	}
	if gap := launches[3].Sub(releaseAt); gap > 100*time.Millisecond {
		t.Fatalf("failure-triggered attempt launched after %v, want immediate", gap)
	}
	if m := maxInFlight.Load(); m > 3 {
		t.Fatalf("max parallel = %d, want <= 3", m)
	}
}

// HE 失败触发 + 去重：首条快速失败不等 250ms 错峰；
// 重复 IP 只拨一次。
func TestHappyEyeballsFailureTriggerAndDedup(t *testing.T) {
	cfg := happyEyeballsConfig{secondDelay: 500 * time.Millisecond, laterDelay: 500 * time.Millisecond, maxParallel: 3}
	ips := []net.IP{
		net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.1"),
		net.ParseIP("192.0.2.2"), net.ParseIP("::ffff:192.0.2.2"),
	}
	var mu sync.Mutex
	var dialed []string
	peerCh := make(chan net.Conn, 1)
	dial := func(ctx context.Context, ip net.IP, port int) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, ip.String())
		mu.Unlock()
		if ip.String() == "192.0.2.1" {
			time.Sleep(5 * time.Millisecond)
			return nil, errors.New("refused")
		}
		a, b := net.Pipe()
		peerCh <- b
		return a, nil
	}
	start := time.Now()
	conn, err := dialHappyEyeballs(context.Background(), ips, 443, 5*time.Second, dial, cfg)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	(<-peerCh).Close()
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("dial took %v; failure must trigger next attempt, not wait stagger", elapsed)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(dialed) != 2 || dialed[0] != "192.0.2.1" || dialed[1] != "192.0.2.2" {
		t.Fatalf("dialed = %v, want [192.0.2.1 192.0.2.2] (deduped)", dialed)
	}
}
