// px-node (evo 测试版): HTTPS 代理服务端（CONNECT + HTTP 代理 + UDP over TLS + 伪装网站）
// evo 新增端点（POST /evo yamux、QUIC）见 evo.go；旧端点行为与现网版一致。
//
// 设计：
//   - 带正确 Basic 认证的 CONNECT / absolute-form 请求做代理；
//   - 带正确 Basic 认证的 POST /udp 建立 UDP 通道（帧格式见下方 UDP 一节，
//     供 PX Win/Android 客户端用）；
//   - 防主动探测：未带正确认证的任何请求（CONNECT、普通 GET、POST /udp、/ping）
//     一律按伪装站回应（/ 和 /index.html Home Media Center 登录页，其他路径 404，
//     Server: nginx/1.18.0），不返回 407 或任何代理特征回应；认证错误与
//     未认证回应完全一致，探测者分不清密码错还是没有代理；
//   - 报到信任（给 Chrome 插件用）：插件受 Chrome 限制不能预先带
//     Proxy-Authorization，靠 407 质询。插件开启代理前先带正确账号密码
//     POST /api/session 报到，来源 IP 进入 30 分钟信任名单（可续）；
//     只有信任名单内的 IP 发未认证 CONNECT/HTTP 代理请求时才回 407 质询，
//     名单外（含探测者）仍只看到伪装站。未认证/错密码访问报到接口与
//     伪装站回应完全一致，错密码计入防爆破。PX 客户端预先带认证直连，
//     不受影响；
//   - 认证失败防爆破：10 分钟内失败 10 次封禁来源 IP 1 小时（只封本服务端口，
//     不影响 SSH；封禁期间对外回应仍是伪装站，正确认证也不提供代理）；
//   - 单账号并发上限；拒绝私有/保留 IP 目标；禁 25 端口；
//   - TLS 1.2+，证书文件变更自动热加载（配合 certbot 续期）。
package httpsserver

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var fs = flag.NewFlagSet("mx-core https", flag.ExitOnError)

var (
	listenAddr     = fs.String("listen", ":8443", "TLS 监听地址")
	httpListenAddr = fs.String("http-listen", ":80", "明文 HTTP 监听（伪装站 + ACME HTTP-01），空字符串关闭")
	certFile       = fs.String("cert", "", "证书文件（fullchain）")
	keyFile        = fs.String("key", "", "私钥文件")
	acmeWebroot    = fs.String("acme-webroot", "/var/www/acme", "ACME HTTP-01 webroot 目录")
	maxConcurrent  = fs.Int("max-concurrent", 256, "单账号并发连接上限")
	banThreshold   = fs.Int("ban-threshold", 10, "封禁前允许的认证失败次数")
	banWindow      = fs.Duration("ban-window", 10*time.Minute, "认证失败计数窗口")
	banDuration    = fs.Duration("ban-duration", time.Hour, "封禁时长")
	allowPrivate   = fs.Bool("allow-private-targets", false, "允许代理到私有 IP（仅本地测试用，生产勿开）")
	exitIPFlag     = fs.String("exit-ip", "", "出口 IP（/ping 响应头 X-PX-Exit-IP）；空=自动探测公网 IP")
)

var (
	nodeUser string
	nodePass string
	sem      chan struct{}
)

// ---------- 出口 IP（/ping 响应头） ----------
// 认证 /ping 的 204 响应带 X-PX-Exit-IP，客户端测延迟时顺便拿到
// 出口 IP，不必再经代理请求 IP 回显服务（受限节点如只放行部分
// 目标时回显服务会被拒，测速会误报失败）。旧客户端忽略该头，
// 仍是 204，完全兼容。取值顺序：-exit-ip 配置 > 自动探测缓存
// （启动时及每小时向 IP 回显服务查询本机公网 IP；云主机公网 IP
// 多为 NAT 映射、不在本机网卡上，不能只看本地地址）> 本地公网
// 地址。都拿不到时不带头，客户端回退旧测法。
var exitIPCache struct {
	sync.Mutex
	ip string
}

func serverExitIP() string {
	if ip := net.ParseIP(*exitIPFlag); ip != nil {
		return ip.String()
	}
	exitIPCache.Lock()
	defer exitIPCache.Unlock()
	return exitIPCache.ip
}

func setExitIP(ip string) {
	if net.ParseIP(ip) == nil {
		return
	}
	exitIPCache.Lock()
	exitIPCache.ip = net.ParseIP(ip).String()
	exitIPCache.Unlock()
}

// localPublicIP 本机网卡上的公网地址（无 NAT 时即出口 IP）。
// IPv4 优先，纯 IPv6 机器回退 v6 探测（dial udp4 在无 v4
// 路由时直接失败，不能就此判定没有出口 IP）。
func localPublicIP() string {
	for _, probe := range []struct{ network, addr string }{
		{"udp4", "8.8.8.8:80"},
		{"udp6", "[2001:4860:4860::8888]:80"},
	} {
		conn, err := net.Dial(probe.network, probe.addr)
		if err != nil {
			continue
		}
		addr, ok := conn.LocalAddr().(*net.UDPAddr)
		conn.Close()
		if ok && ipAllowed(addr.IP) {
			return addr.IP.String()
		}
	}
	return ""
}

func refreshExitIP() {
	if net.ParseIP(*exitIPFlag) != nil {
		return
	}
	client := &http.Client{Timeout: 5 * time.Second}
	// 纯 IPv6 出口先问 api64（双栈回显）：api.ipify.org 只有
	// A 记录，无 v4 路由时白等一次超时。常态保持 v4 在前，
	// 出口 IP 显示口径不变。
	urls := []string{"https://api.ipify.org", "https://api64.ipify.org"}
	if preferIPv6() {
		urls[0], urls[1] = urls[1], urls[0]
	}
	for _, url := range urls {
		resp, err := client.Get(url)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			if ip := net.ParseIP(strings.TrimSpace(string(body))); ip != nil {
				setExitIP(ip.String())
				return
			}
		}
	}
	if ip := localPublicIP(); ip != "" {
		setExitIP(ip)
	}
}

func startExitIPRefresher() {
	if ip := localPublicIP(); ip != "" {
		setExitIP(ip)
	}
	go func() {
		refreshExitIP()
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			refreshExitIP()
		}
	}()
}

// ---------- 防爆破 ----------
type banEntry struct {
	fails       []time.Time
	bannedUntil time.Time
}

var (
	banMu        sync.Mutex
	banMap       = map[string]*banEntry{}
	banLastSweep time.Time // guarded by banMu
	// banMapMax 是 banMap 的硬上限。攻击者轮换来源 IP 刷认证
	// 失败时，每条记录在失败窗口/封禁期内都清不掉，只靠定期
	// 清扫 map 能被撑到任意大；到上限后先清扫过期条目，清不
	// 出位置就抽样淘汰一条最不值得留的（见 evictBanVictimLocked），
	// 保证 len(banMap) 永不超过上限。
	banMapMax = 10000
)

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func isBanned(ip string) bool {
	if ip == "" || ip == "127.0.0.1" || ip == "::1" {
		return false
	}
	banMu.Lock()
	defer banMu.Unlock()
	e := banMap[ip]
	if e == nil {
		return false
	}
	if time.Now().Before(e.bannedUntil) {
		return true
	}
	if len(e.fails) == 0 {
		delete(banMap, ip) // ban expired; don't let the map grow forever
	}
	return false
}

func recordAuthFail(ip string) {
	if ip == "" || ip == "127.0.0.1" || ip == "::1" {
		return
	}
	banMu.Lock()
	defer banMu.Unlock()
	now := time.Now()
	cutoff := now.Add(-*banWindow)
	e := banMap[ip]
	if e == nil {
		// 新条目先腾位置，硬上限不破：先清扫失败记录已全部
		// 过期的条目（全表扫描节流到每秒至多一次，否则攻击
		// 时每次认证失败都扫上万条目，反而放大 CPU）；清不
		// 出位置（条目都还在窗口/封禁期内）就抽样淘汰。
		maxEntries := banMapMax
		if maxEntries < 1 {
			maxEntries = 1
		}
		if len(banMap) >= maxEntries {
			if now.Sub(banLastSweep) >= time.Second {
				banLastSweep = now
				sweepBanMapLocked(now, cutoff)
			}
			for len(banMap) >= maxEntries {
				if !evictBanVictimLocked(now) {
					break
				}
			}
		}
		e = &banEntry{}
		banMap[ip] = e
	}
	kept := e.fails[:0]
	for _, t := range e.fails {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	e.fails = append(kept, now)
	if len(e.fails) >= *banThreshold {
		e.bannedUntil = now.Add(*banDuration)
		e.fails = nil
		log.Printf("auth ban: %s banned for %s", ip, *banDuration)
	}
}

// sweepBanMapLocked 清掉失败记录已全部过期且不在封禁期的条目。
// 调用方须持有 banMu。
func sweepBanMapLocked(now, cutoff time.Time) {
	for k, v := range banMap {
		if now.Before(v.bannedUntil) {
			continue
		}
		kept := v.fails[:0]
		for _, t := range v.fails {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		v.fails = kept
		if len(v.fails) == 0 {
			delete(banMap, k)
		}
	}
}

// evictBanVictimLocked 在 banMap 已满且清扫腾不出位置时淘汰一条
// 记录给新 IP 让位，返回是否淘汰成功。只抽样看 map 迭代遇到的
// 前 64 条（Go map 迭代起点随机，近似随机抽样），把单次淘汰的
// CPU 封顶，不随表大小增长。淘汰优先级：未被封的先于被封的
// （不轻易放被封 IP 提前回来），未被封里失败次数少的、最近
// 失败越旧的先走；抽样全是被封条目时淘汰封禁最早到期的。
// 调用方须持有 banMu。
func evictBanVictimLocked(now time.Time) bool {
	var victim string
	var victimEntry *banEntry
	sampled := 0
	for k, v := range banMap {
		sampled++
		if sampled > 64 {
			break
		}
		if victimEntry == nil || banVictimLess(v, victimEntry, now) {
			victim, victimEntry = k, v
		}
	}
	if victimEntry == nil {
		return false
	}
	delete(banMap, victim)
	return true
}

// banVictimLess 报告 a 是否比 b 更值得淘汰。
func banVictimLess(a, b *banEntry, now time.Time) bool {
	aBanned := now.Before(a.bannedUntil)
	bBanned := now.Before(b.bannedUntil)
	if aBanned != bBanned {
		return !aBanned
	}
	if aBanned {
		return a.bannedUntil.Before(b.bannedUntil)
	}
	if len(a.fails) != len(b.fails) {
		return len(a.fails) < len(b.fails)
	}
	lastFail := func(e *banEntry) time.Time {
		var last time.Time
		for _, t := range e.fails {
			if t.After(last) {
				last = t
			}
		}
		return last
	}
	return lastFail(a).Before(lastFail(b))
}

// ---------- 报到信任名单 ----------
// Chrome 插件开启代理前带正确账号密码 POST /api/session 报到，来源 IP
// 信任 30 分钟（再次报到续期）。只有信任 IP 的未认证代理请求才回 407
// 质询；名单外一律伪装站，探测者拿不到 407。
var trustDuration = 30 * time.Minute

var (
	trustMu        sync.Mutex
	trustMap       = map[string]time.Time{} // IP -> 信任到期时间
	trustLastSweep time.Time                // guarded by trustMu
)

func addTrust(ip string) {
	trustMu.Lock()
	defer trustMu.Unlock()
	now := time.Now()
	trustMap[ip] = now.Add(trustDuration)
	if len(trustMap) > 10000 && now.Sub(trustLastSweep) > time.Minute {
		trustLastSweep = now
		for k, exp := range trustMap {
			if now.After(exp) {
				delete(trustMap, k)
			}
		}
	}
}

func isTrusted(ip string) bool {
	trustMu.Lock()
	defer trustMu.Unlock()
	exp, ok := trustMap[ip]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(trustMap, ip)
		return false
	}
	return true
}

// ---------- 认证 ----------
// 返回：ok=认证通过；presented=是否带了认证信息（带错才计入防爆破，
// 浏览器首次 CONNECT 不带认证是正常流程，不能计数）
func checkAuth(r *http.Request) (ok, presented bool) {
	h := r.Header.Get("Proxy-Authorization")
	if h == "" {
		// /ping 测速端点直连访问，插件用普通 Authorization 头带账号密码
		h = r.Header.Get("Authorization")
	}
	if h == "" {
		return false, false
	}
	presented = true
	if !strings.HasPrefix(h, "Basic ") {
		return false, true
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[6:]))
	if err != nil {
		return false, true
	}
	u, p, found := strings.Cut(string(raw), ":")
	if !found {
		return false, true
	}
	return checkCredentials(u, p), true
}

// checkCredentials 常量时间比较账号密码（两个都比完再与，
// 不因用户名错就提前返回）。
func checkCredentials(user, pass string) bool {
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(nodeUser)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(nodePass)) == 1
	return userOK && passOK
}

// ---------- 目标地址校验 ----------
// blockedPrefixes 是 IANA 特殊用途段里不是正常公网目标的段：
// IsGlobalUnicast 对其中一部分（如 0/8、文档段、198.18/15、
// 240/4）仍返回 true，必须显式拦。含内嵌 IPv4 的转换段
// （NAT64/Teredo/6to4，可内嵌私有地址绕过校验）一并拦。
// AS112/AMT 等全局 anycast 基础设施段不在此列，不误拦公网。
var blockedPrefixes []netip.Prefix

// ipv6GlobalUnicast 是当前 IANA 分配的 IPv6 全局单播范围；
// 之外（除已单独列的特殊段）都是保留/未分配，不作目标。
var ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")

func init() {
	for _, s := range []string{
		// IPv4：0/8 本机段、CGNAT、IETF 协议分配、文档段
		// TEST-NET-1/2/3、已弃用 6to4 中继、基准测试、保留段
		// （含广播 255.255.255.255）。
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24",
		"192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		// IPv6：NAT64（含本地用）、丢弃段、Teredo、基准测试、
		// 文档段、ORCHID/ORCHIDv2、6to4、已弃用 6bone、SRv6
		// SID、已弃用站点本地。组播 ff00::/8、链路本地 fe80::/10、
		// 回环/未指定由下面的全局单播白名单排除。
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
		"2001::/32", "2001:2::/48", "2001:db8::/32",
		"2001:10::/28", "2001:20::/28", "2002::/16",
		"3ffe::/16", "3fff::/20", "5f00::/16", "fec0::/10",
	} {
		blockedPrefixes = append(blockedPrefixes, netip.MustParsePrefix(s))
	}
}

// ipAllowed 只放行全局单播公网地址（白名单思路）：回环、链路
// 本地、组播、未指定、广播都不在全局单播内；私有段
// （RFC1918 + fc00::/7）IsGlobalUnicast 返回 true，再单独排除；
// 其余特殊用途段见 blockedPrefixes。正常公网地址不受影响。
func ipAllowed(ip net.IP) bool {
	if *allowPrivate {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	// ::ffff:a.b.c.d 映射形式按 IPv4 判，防映射写法绕过校验。
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	if addr.Is6() && !ipv6GlobalUnicast.Contains(addr) {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// sortIPv4First 把 IPv4 稳定排到 IPv6 前面（同族保持 DNS
// 原序）。节点机常无 IPv6 出口，而 muse.ai 等站 DNS 把
// AAAA 排在前面：按原序拨号会先撞 v6 黑洞、每条卡满拨号
// 超时才轮到 v4，客户端早已超时（IPv6/QUIC 黑洞根因）。
// v4 在前 + dialTargetCtx 的 Happy Eyeballs 快速试，v6 只
// 作 v4 全失败时的兜底；有 v6 出口的机器也不受影响
// （v4 本来就能通）。
func sortIPv4First(ips []net.IP) []net.IP {
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip.To4() != nil {
			out = append(out, ip)
		}
	}
	for _, ip := range ips {
		if ip.To4() == nil {
			out = append(out, ip)
		}
	}
	return out
}

// sortByEgress 按出口族排序：常态 IPv4 在前（sortIPv4First）；
// 纯 IPv6 出口时 IPv6 在前，否则拨号先撞一串拨不通的 A
// 记录。族内保持 DNS 原序。
func sortByEgress(ips []net.IP) []net.IP {
	if !preferIPv6() {
		return sortIPv4First(ips)
	}
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip.To4() == nil {
			out = append(out, ip)
		}
	}
	for _, ip := range ips {
		if ip.To4() != nil {
			out = append(out, ip)
		}
	}
	return out
}

// pickUDPIP 从解析结果里挑 UDP 目标：优先出口族的第一个
// （常态 IPv4、纯 IPv6 出口时 IPv6），没有才用另一族。
// UDP 无连接、无重试语义，取到无出口的地址就是整条
// QUIC/游戏流量黑洞（回包永远不来），不能无脑取 ips[0]。
func pickUDPIP(ips []net.IP) net.IP {
	want4 := !preferIPv6()
	for _, ip := range ips {
		if (ip.To4() != nil) == want4 {
			return ip
		}
	}
	if len(ips) > 0 {
		return ips[0]
	}
	return nil
}

// filterAllowed 只留通过私网/保留段校验的 IP。缓存存原始
// 结果、校验每次现做，缓存不绕过校验（见 resolve.go）。
func filterAllowed(ips []net.IP) []net.IP {
	var allowed []net.IP
	for _, ip := range ips {
		if ipAllowed(ip) {
			allowed = append(allowed, ip)
		}
	}
	return allowed
}

// 解析并校验目标，返回可拨号的 IP 列表（拨校验过的 IP，防
// DNS rebinding）。解析走全局缓存（TCP/UDP 共享、singleflight
// 合并、按出口族优先不等另一族、总超时 3s，见 resolve.go）；
// 结果已是单族，sortByEgress 仅作兜底保序。
func resolveTargetCtx(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if !ipAllowed(ip) {
			return nil, fmt.Errorf("target ip not allowed")
		}
		return []net.IP{ip}, nil
	}
	ips, err := currentDNS().resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	allowed := filterAllowed(ips)
	if len(allowed) == 0 {
		return nil, fmt.Errorf("no allowed ip for %s", host)
	}
	return sortByEgress(allowed), nil
}

func dialTarget(host, port string) (net.Conn, error) {
	return dialTargetCtx(context.Background(), host, port)
}

// parseTargetPort 先把目标端口解析成整数再判 25 禁令：CONNECT
// 的 authority 可写服务名（example.com:smtp）或带前导零
// （example.com:025、+25），只比字符串 "25" 会被拨号器的服务名
// 解析绕过。纯数字直接解析，服务名走 LookupPort（https 等
// 合法服务名保持可用）；解析后统一用整数拨号，不再让拨号器
// 二次解释。空/越界/未知服务名一律拒绝。
func parseTargetPort(port string) (int, error) {
	p := strings.TrimSpace(port)
	if p == "" {
		return 0, fmt.Errorf("missing target port")
	}
	numeric := true
	for _, c := range p {
		if c < '0' || c > '9' {
			numeric = false
			break
		}
	}
	var n int
	var err error
	if numeric {
		n, err = strconv.Atoi(p)
	} else {
		n, err = net.LookupPort("tcp", p)
	}
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid target port %q", port)
	}
	if n == 25 {
		return 0, fmt.Errorf("port 25 blocked")
	}
	return n, nil
}

func dialTargetCtx(ctx context.Context, host, port string) (net.Conn, error) {
	portNum, err := parseTargetPort(port)
	if err != nil {
		return nil, err
	}
	ips, err := resolveTargetCtx(ctx, host)
	if err != nil {
		return nil, err
	}
	conn, err := dialIPsHappyEyeballs(ctx, ips, portNum)
	if err == nil || net.ParseIP(host) != nil {
		return conn, err
	}
	// 跨族回退：优先族全拨不通（如有 v4 路由但出口实际
	// 不通、或纯 v6 机器上缓存里还是旧的 A 记录）时现查
	// 另一族再拨一遍。只在全失败后触发，正常路径零额外
	// 解析；另一族也无地址/拨不通则回原错误。
	want4 := ips[0].To4() == nil // 首选是 v6 就回退 v4，反之亦然
	alt, altErr := currentDNS().resolveFamily(ctx, host, want4)
	if altErr != nil {
		return nil, err
	}
	if alt = filterAllowed(alt); len(alt) == 0 {
		return nil, err
	}
	if conn, altErr := dialIPsHappyEyeballs(ctx, alt, portNum); altErr == nil {
		return conn, nil
	}
	return nil, err
}

// dialIPsHappyEyeballs 按序（resolveTargetCtx 已 IPv4 优先）
// 错峰拨 ips，总时限 10 秒。错峰规则（第 2 条 250ms、第 3
// 条起同族 1s、失败立即触发、并行上限 3、IP 去重）见
// resolve.go 的 dialHappyEyeballs。
func dialIPsHappyEyeballs(ctx context.Context, ips []net.IP, portNum int) (net.Conn, error) {
	return dialHappyEyeballs(ctx, ips, portNum, 10*time.Second,
		dialTCPAttempt(10*time.Second), defaultHappyEyeballs)
}

// ---------- 伪装网站：Home Media Center 登录页 ----------
// 只有 / 和 /index.html 返回 200 登录页，未知路径一律 nginx 样式 404。
// 登录表单纯静态展示：提交不做真实登录、不收集输入，只回登录失败提示。
const decoyLogin = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Home Media Center</title>
<style>*{box-sizing:border-box}body{margin:0;font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:#101418;color:#e8ecf1;min-height:100vh;display:flex;align-items:center;justify-content:center}
.card{width:340px;max-width:92vw;background:#1a2027;border:1px solid #2a323c;border-radius:14px;padding:36px 32px 30px;box-shadow:0 18px 50px rgba(0,0,0,.45)}
.logo{text-align:center;margin-bottom:8px}.logo .play{display:inline-flex;width:54px;height:54px;border-radius:50%;background:#e50914;align-items:center;justify-content:center}
.logo .play::after{content:"";border-left:16px solid #fff;border-top:10px solid transparent;border-bottom:10px solid transparent;margin-left:5px}
h1{text-align:center;font-size:24px;margin:14px 0 4px;letter-spacing:.04em;font-weight:600}
.sub{text-align:center;color:#8b96a3;font-size:13px;margin:0 0 26px}
label{display:block;font-size:13px;color:#aeb8c2;margin:0 0 6px}
input{width:100%;padding:11px 12px;margin-bottom:16px;border:1px solid #333d48;border-radius:8px;background:#12171d;color:#e8ecf1;font-size:15px;outline:none}
input:focus{border-color:#e50914}
button{width:100%;padding:12px;border:0;border-radius:8px;background:#e50914;color:#fff;font-size:16px;letter-spacing:.3em;cursor:pointer}
button:hover{background:#f6121d}
.err{display:none;background:rgba(229,9,20,.12);border:1px solid rgba(229,9,20,.5);color:#ff8a8f;border-radius:8px;padding:9px 12px;font-size:13px;margin-bottom:16px;text-align:center}
.foot{text-align:center;color:#5f6a76;font-size:12px;margin-top:22px}</style>
</head><body>
<div class="card">
<div class="logo"><span class="play"></span></div>
<h1>Home Media Center</h1>
<p class="sub">登录后继续观看</p>
<div class="err" id="err">账号或密码不正确，请重试</div>
<form method="post" action="/">
<label for="u">账号</label>
<input id="u" name="username" type="text" autocomplete="username" placeholder="请输入账号">
<label for="p">密码</label>
<input id="p" name="password" type="password" autocomplete="current-password" placeholder="请输入密码">
<button type="submit">登录</button>
</form>
<p class="foot">Home Media Center &copy; 2026</p>
</div>
<!--ERRSCRIPT-->
</body></html>`

// 两个版本预先拼好：伪装页是未认证流量的热路径，不要每次请求
// 都 strings.Replace 复制整页。
var (
	decoyLoginOK  = strings.Replace(decoyLogin, "<!--ERRSCRIPT-->", "", 1)
	decoyLoginErr = strings.Replace(decoyLogin, "<!--ERRSCRIPT-->",
		`<script>document.getElementById('err').style.display='block'</script>`, 1)
)

const (
	nginx404Body = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.18.0</center>\r\n</body>\r\n</html>\r\n"
	nginx502Body = "<html><head><title>502 Bad Gateway</title></head><body><center><h1>502 Bad Gateway</h1></center><hr><center>nginx/1.18.0</center></body></html>"
	nginx503Body = "<html><head><title>503 Service Unavailable</title></head><body><center><h1>503 Service Unavailable</h1></center><hr><center>nginx/1.18.0</center></body></html>"
)

// writeNginxError 回 nginx 样式错误页（Server 头 + 固定 body），
// 与伪装站口径一致，不暴露代理特征。
func writeNginxError(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Server", "nginx/1.18.0")
	w.WriteHeader(code)
	io.WriteString(w, body)
}

func serveDecoy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "nginx/1.18.0")
	if r.URL.Path == "/" || r.URL.Path == "/index.html" {
		// POST 不读取、不收集提交内容，只显示登录失败
		page := decoyLoginOK
		if r.Method == http.MethodPost {
			page = decoyLoginErr
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, page)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	io.WriteString(w, nginx404Body)
}

// activeConns 是当前占用并发名额的连接数（与 sem 同步增减），
// 供测试等待 handler 收尾、也便于将来暴露指标。
var activeConns atomic.Int64

func acquire() bool {
	select {
	case sem <- struct{}{}:
		activeConns.Add(1)
		return true
	default:
		return false
	}
}
func release() {
	<-sem
	activeConns.Add(-1)
}

// tuneTCPConn 给底层 TCP 连接开 NoDelay/KeepAlive。hijack 出来的
// 是 *tls.Conn，直接断言 *net.TCPConn 永远失败（旧 handleConnect
// 的 keepalive 设置其实从未生效），必须先剥 TLS 层。
func tuneTCPConn(c net.Conn) {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if tcp, ok := c.(*net.TCPConn); ok {
		tcp.SetNoDelay(true)
		tcp.SetKeepAlive(true)
		tcp.SetKeepAlivePeriod(30 * time.Second)
	}
}

// relayBufPool 复用转发缓冲。64KiB 上限与 bulkWriter 的
// gameFrameMax 对齐：一块读入对应一帧 yamux 写出，256KiB
// 大块会变成单帧队头阻塞同 carrier 的其它流。
// classicGameGate 是 classic CONNECT/POST /udp 共用的游戏
// 优先 gate（无会话概念时用全局，槽位放宽防多客户端互堵）。
var classicGameGate = newGameGateSlots(32)

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

func relayCopy(dst io.Writer, src io.Reader) {
	bp := relayBufPool.Get().(*[]byte)
	io.CopyBuffer(dst, src, *bp)
	relayBufPool.Put(bp)
}

// waitRelay 等另一方向收尾，但不无限等（time.After 会把定时器
// 留到触发才回收，长连接多时白占内存）。
func waitRelay(done <-chan struct{}, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// ---------- CONNECT 隧道 ----------
func handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, port = r.Host, "443"
	}
	target, err := dialTargetCtx(r.Context(), host, port)
	if err != nil {
		writeNginxError(w, http.StatusBadGateway, nginx502Body)
		return
	}
	// HTTP/3 CONNECT：回 200（HEADERS 帧，不写 HTTP/1.1 状态行）
	// 后整条 h3 流即隧道，raw relay 与 TCP 版一致（DATA 帧由
	// http3 层组/解，上层是纯字节流）。
	if stream, ok := h3Stream(w, r); ok {
		defer stream.Close()
		defer target.Close()
		tuneTCPConn(target)
		done := make(chan struct{}, 2)
		go func() { relayCopy(target, stream); closeWrite(target); done <- struct{}{} }()
		go func() {
			relayCopy(bulkWriterFor(stream, classicGameGate, nil), target)
			closeWrite(stream)
			done <- struct{}{}
		}()
		<-done
		waitRelay(done, 30*time.Second)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		target.Close()
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		target.Close()
		return
	}
	defer client.Close()
	defer target.Close()
	tuneTCPConn(client)
	tuneTCPConn(target)
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if buf != nil && buf.Reader.Buffered() > 0 {
		// 只转发已缓冲的字节（客户端跟 CONNECT 一起发来的
		// ClientHello 等）。旧代码 io.Copy(target, buf) 会一直
		// 读到客户端关连接才返回，期间目标→客户端方向根本
		// 没启动，pipelined 的连接直接卡死。
		if _, err := io.CopyN(target, buf.Reader, int64(buf.Reader.Buffered())); err != nil {
			return
		}
	}
	done := make(chan struct{}, 2)
	go func() { relayCopy(target, client); closeWrite(target); done <- struct{}{} }()
	go func() {
		relayCopy(bulkWriterFor(client, classicGameGate, nil), target)
		closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	waitRelay(done, 30*time.Second)
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}

// ---------- HTTP absolute-form 代理 ----------
var httpNode = &httputil.ReverseProxy{
	// 用 Rewrite 而非 Director：Director 模式下 ReverseProxy 会
	// 自动追加 X-Forwarded-For，把客户端真实 IP 泄露给 http
	// 目标；Rewrite 模式不自动加任何 X-Forwarded-*。同时剥掉
	// 认证头——checkAuth 接受 Authorization 作为节点凭据的
	// 备用写法（插件/测速端点在用），转发出去等于把节点账号
	// 密码明文送给任意 http 目标；客户端自带的
	// X-Forwarded-*/Forwarded 一并剥掉，不透传也不伪造。
	Rewrite: func(pr *httputil.ProxyRequest) {
		pr.Out.URL.Scheme = "http"
		pr.Out.URL.Host = pr.In.Host
		pr.Out.Host = pr.In.Host
		for _, h := range []string{
			"Proxy-Authorization", "Authorization",
			"Proxy-Connection", "X-Forwarded-For",
			"X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded",
		} {
			pr.Out.Header.Del(h)
		}
	},
	Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return dialTargetCtx(ctx, host, port)
		},
		MaxIdleConns: 100,
		// 默认每 host 只留 2 条空闲连接，absolute-form 代理
		// 同一站点并发时反复重拨。
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	},
	ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
		writeNginxError(w, http.StatusBadGateway, nginx502Body)
	},
}

// ---------- UDP over TLS（POST /udp） ----------
//
// 客户端新开一条 TLS 连接（与 TCP CONNECT 分开），发送：
//
//	POST /udp HTTP/1.1\r\nHost: <域名>\r\nProxy-Authorization: Basic <base64>\r\n\r\n
//
// 认证成功回 "HTTP/1.1 200 Connection Established\r\n\r\n"，之后双向帧流。
// 未带正确认证（不带或带错）一律伪装 404 不暴露端点，带错内部计入防爆破。
//
// 帧格式（大端）：
//   - u32 session ID（0 = keepalive，此时 addrType=0、port=0、payloadLen=0）
//   - u8 addrType：1=IPv4(4 字节)，4=IPv6(16 字节)，3=域名(u8 长度+字节)，
//     0=keepalive 无地址
//   - u16 port
//   - u16 payloadLen
//   - payload
//
// 客户端→服务端帧的地址是目标；服务端→客户端帧的地址是回包来源，
// session ID 原样带回。每条通道内一个 session 映射到一个 UDP PacketConn，
// 同 session 可发不同目标。
//
// 限制（防放大/滥用，超限直接丢包，符合 UDP 语义）：
//   - 每通道 session 上限 256，session 空闲 120s 清理；
//   - 通道 300s 无任何帧（含 keepalive）断开，客户端应定期发 keepalive；
//   - 令牌桶限速（包数+字节，双向分别计）：每通道 50000 包/s、64 MiB/s，
//     每 session 20000 包/s、32 MiB/s，突发包数为 1 秒量、字节为速率的 1/4
//     （旧值 5000/16MiB、2000/8MiB 会把视频类 UDP 流量限死：
//     8MiB/s≈64Mbps 且 2000pps 先到顶，现放宽 10x/4x 仍防放大滥用）；
//     （游戏加入突发常瞬间上千包，旧包数突发 1/5 会把加入回包丢掉）；
//   - 目标校验与 TCP 一致：私有/保留 IP 拒绝（域名先解析再校验、
//     发往校验过的 IP，防 rebinding；解析走与 TCP 共享的全局
//     缓存，未命中丢首包后台解析、帧循环不等 DNS），端口 25
//     拒绝、53 允许；
//   - 通道计入单账号并发连接上限（与 CONNECT 共用信号量）。
var (
	udpMaxSessions    = 256
	udpSessionIdle    = 300 * time.Second
	udpChannelIdle    = 300 * time.Second
	udpChanPPS        = 50000.0
	udpChanBytesPS    = 64 << 20
	udpSessionPPS     = 20000.0
	udpSessionBytesPS = 32 << 20
)

// session 的 UDP socket 工厂（变量形式便于测试注入假 PacketConn；
// 沙箱环境 sendto 被 seccomp 拦截，本地测试无法用真实 UDP socket）
var udpListenPacket = func() (net.PacketConn, error) {
	// 双栈 socket：同一 session 既能发 v4 目标也能发 v6
	// 目标（纯 IPv6 机器上目标多为 v6）；无 v6 的机器由
	// listenPacketUDP 回退 udp4（v6 目标发不出去，丢包）。
	conn, err := listenPacketUDP(":0")
	if err == nil {
		// 游戏加入突发回包会溢出默认接收缓冲，未被泵读到的包
		// 直接丢弃，游戏表现为断线。
		if uc, ok := conn.(*net.UDPConn); ok {
			uc.SetReadBuffer(4 << 20)
			uc.SetWriteBuffer(4 << 20)
		}
	}
	return conn, err
}

// 令牌桶：同时限包数和字节数，任一不足则丢包
type udpLimiter struct {
	mu         sync.Mutex
	pktRate    float64
	byteRate   float64
	pktTokens  float64
	byteTokens float64
	last       time.Time
}

func newUDPLimiter(pps float64, bytesPS int) *udpLimiter {
	return &udpLimiter{
		pktRate:    pps,
		byteRate:   float64(bytesPS),
		pktTokens:  pps,
		byteTokens: float64(bytesPS) / 4,
		last:       time.Now(),
	}
}

func (l *udpLimiter) allow(n int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	elapsed := now.Sub(l.last).Seconds()
	l.last = now
	l.pktTokens += elapsed * l.pktRate
	if max := l.pktRate; l.pktTokens > max {
		l.pktTokens = max
	}
	l.byteTokens += elapsed * l.byteRate
	if max := l.byteRate / 4; l.byteTokens > max {
		l.byteTokens = max
	}
	if l.pktTokens < 1 || l.byteTokens < float64(n) {
		return false
	}
	l.pktTokens--
	l.byteTokens -= float64(n)
	return true
}

type udpSession struct {
	id         uint32
	conn       net.PacketConn
	lastActive atomic.Int64 // unix nano
	// lastSmall: last small-packet (<=600B, game/voice)
	// activity either direction. Channel keepalive only
	// preserves these sessions past idle reap, so a game
	// lobby idle keeps its server socket/NAT source port
	// while pure video/DNS sessions still reap.
	lastSmall atomic.Int64 // unix nano, 0 = never
	closed    atomic.Bool  // set before conn.Close (pump exit)
	inLimit   *udpLimiter  // 客户端→目标
	outLimit  *udpLimiter  // 目标→客户端
}

func (s *udpSession) touch() { s.lastActive.Store(time.Now().UnixNano()) }

// notePacket records activity; small packets also mark the
// session as game-like for keepalive preservation.
func (s *udpSession) notePacket(n int) {
	now := time.Now().UnixNano()
	s.lastActive.Store(now)
	if n <= gameSmallUDP {
		s.lastSmall.Store(now)
	}
}

func (s *udpSession) closeConn() {
	s.closed.Store(true)
	if s.conn != nil {
		s.conn.Close()
	}
}

// udpFrameConn 是 UDP 帧通道的客户端侧连接：/udp 的 TLS 连接、/evo 的
// yamux 流、QUIC 流都满足它（QUIC 流没有 Addr 方法，故不用 net.Conn）。
type udpFrameConn interface {
	io.ReadWriter
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	Close() error
}

type udpChannel struct {
	game   *gameGate // 游戏优先 gate（会话或 classic 全局）
	client udpFrameConn
	// sendFrame 非空时（QUIC datagram 通道）回包帧走它发送，不写 client；
	// 此时 client 为 nil。发送失败（多半是帧超过 datagram 上限）只丢包，
	// 不关通道。
	sendFrame func(frame []byte) error
	writeMu   sync.Mutex
	// Reply lanes decouple pumpReplies from the (possibly
	// blocked) client write: replies queue here (bounded)
	// so one stalled frame write cannot stop the socket pump
	// and overflow the kernel receive buffer. Small frames
	// (payload <=600B, game/voice) jump queued large frames
	// (video QUIC); when full, the oldest large frame drops
	// first and small frames are only dropped for newer
	// small frames — video bursts cannot evict game replies.
	// A single writer goroutine (frameWriterLoop) drains.
	smallQ    chan []byte
	largeQ    chan []byte
	outQueued atomic.Int64 // bytes currently queued
	mu        sync.Mutex
	sessions  map[uint32]*udpSession
	closed    bool
	done      chan struct{} // closed by close(); wakes reapLoop promptly
	inLimit   *udpLimiter
	outLimit  *udpLimiter
}

func (c *udpChannel) close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	if c.done != nil {
		close(c.done)
	}
	sessions := c.sessions
	c.sessions = map[uint32]*udpSession{}
	c.mu.Unlock()
	for _, s := range sessions {
		s.closeConn()
	}
	if c.client != nil {
		c.client.Close()
	}
}

// 组帧写回客户端（直接组进独占缓冲入队，不再池缓冲+拷贝两遍）
func (c *udpChannel) writeFrame(sid uint32, src *net.UDPAddr, payload []byte) {
	ip := src.IP
	addrType := byte(4)
	addr := ip.To16()
	if ip4 := ip.To4(); ip4 != nil {
		addrType = 1
		addr = ip4
	}
	if addr == nil {
		return
	}
	frame := make([]byte, 4+1+len(addr)+2+2+len(payload))
	binary.BigEndian.PutUint32(frame[0:4], sid)
	frame[4] = addrType
	copy(frame[5:], addr)
	off := 5 + len(addr)
	binary.BigEndian.PutUint16(frame[off:off+2], uint16(src.Port))
	binary.BigEndian.PutUint16(frame[off+2:off+4], uint16(len(payload)))
	copy(frame[off+4:], payload)
	// Hand off to the writer goroutine; never block the pump
	// on a stalled client write (see reply lanes).
	c.enqueueFrame(frame)
}

// Reply queue bounds: per-lane frame caps plus a shared
// byte cap. Game replies are stale within a second, so
// when full the oldest large frame drops first (then, for
// an incoming small frame only, the oldest small), rather
// than blocking the socket pump and losing fresh packets
// in the kernel buffer. Incoming large frames never evict
// queued small game replies.
const (
	udpOutSmallFrames = 2048
	udpOutLargeFrames = 2048
	udpOutQueueBytes  = 8 << 20
	udpSmallRunMax    = 16 // anti-starvation for the large lane
)

// udpFramePayloadLen returns the payload length of one
// encoded reply frame, or the frame length if unparseable.
func udpFramePayloadLen(frame []byte) int {
	return len(frame) - udpFrameHeaderLen(frame)
}

func udpFrameHeaderLen(frame []byte) int {
	if len(frame) < 5 {
		return len(frame)
	}
	off := 5
	switch frame[4] {
	case 0:
	case 1:
		off += 4
	case 4:
		off += 16
	case 3:
		if len(frame) < 6 {
			return len(frame)
		}
		off += 1 + int(frame[5])
	default:
		return len(frame)
	}
	if len(frame) < off+4 {
		return len(frame)
	}
	return off + 4
}

func (c *udpChannel) enqueueFrame(frame []byte) {
	if len(frame) > udpOutQueueBytes {
		return
	}
	small := udpFramePayloadLen(frame) <= gameSmallUDP
	lane := c.largeQ
	if small {
		lane = c.smallQ
	}
	for {
		if c.outQueued.Load()+int64(len(frame)) <= udpOutQueueBytes {
			select {
			case lane <- frame:
				c.outQueued.Add(int64(len(frame)))
				return
			default:
			}
		}
		// Full (lane frames or shared bytes): drop the
		// oldest large frame first.
		select {
		case old := <-c.largeQ:
			c.outQueued.Add(-int64(len(old)))
			continue
		default:
		}
		if small {
			// No large to sacrifice: drop oldest small
			// for the fresh game reply.
			select {
			case old := <-c.smallQ:
				c.outQueued.Add(-int64(len(old)))
				continue
			default:
			}
		}
		return // raced with writer draining, or large frame
		// facing a queue of small game replies: drop incoming
	}
}

// frameWriterLoop is the only writer of reply frames to the
// client, so frames never interleave on the stream. Small
// lane first; a waiting large frame goes after
// udpSmallRunMax small frames in a row (no video starvation).
func (c *udpChannel) frameWriterLoop() {
	var pendingLarge []byte
	smallRun := 0
	take := func() ([]byte, bool) {
		if pendingLarge != nil && smallRun >= udpSmallRunMax {
			f := pendingLarge
			pendingLarge, smallRun = nil, 0
			return f, true
		}
		select {
		case f := <-c.smallQ:
			c.outQueued.Add(-int64(len(f)))
			smallRun++
			return f, true
		default:
		}
		if pendingLarge != nil {
			f := pendingLarge
			pendingLarge, smallRun = nil, 0
			return f, true
		}
		select {
		case f := <-c.largeQ:
			c.outQueued.Add(-int64(len(f)))
			if smallRun < udpSmallRunMax {
				select {
				case small := <-c.smallQ:
					c.outQueued.Add(-int64(len(small)))
					pendingLarge = f
					smallRun++
					return small, true
				default:
				}
			}
			smallRun = 0
			return f, true
		default:
		}
		return nil, false
	}
	for {
		frame, ok := take()
		if !ok {
			select {
			case <-c.done:
				return
			case frame = <-c.smallQ:
				c.outQueued.Add(-int64(len(frame)))
				smallRun++
			case frame = <-c.largeQ:
				c.outQueued.Add(-int64(len(frame)))
				if smallRun < udpSmallRunMax {
					select {
					case small := <-c.smallQ:
						c.outQueued.Add(-int64(len(small)))
						pendingLarge = frame
						frame = small
						smallRun++
					default:
						smallRun = 0
					}
				} else {
					smallRun = 0
				}
			}
		}
		frames := [][]byte{frame}
		if c.sendFrame == nil {
			// Stream channel: coalesce queued frames
			// into one Write (up to 64KiB) instead of
			// a Write per datagram, in priority order.
			// Datagram channels (sendFrame) keep one
			// frame per datagram.
			total := len(frame)
			for total < udpBatchMax {
				next, ok := take()
				if !ok {
					break
				}
				frames = append(frames, next)
				total += len(next)
			}
		}
		c.writeQueuedFrames(frames)
	}
}

// udpBatchMax bounds one coalesced Write of queued frames.
const udpBatchMax = 64 << 10

func (c *udpChannel) writeQueuedFrames(frames [][]byte) {
	for _, frame := range frames {
		c.game.udpStart(len(frame))
	}
	defer func() {
		for range frames {
			c.game.udpEnd()
		}
	}()
	if c.sendFrame != nil {
		for _, frame := range frames {
			c.sendFrame(frame) // 失败丢包（datagram 语义），不关通道
		}
		return
	}
	var batch []byte
	if len(frames) == 1 {
		batch = frames[0]
	} else {
		for _, frame := range frames {
			batch = append(batch, frame...)
		}
	}
	// No write deadline: a reply write stalled by flow
	// control (bulk download on the same QUIC connection)
	// must not kill the channel — the bounded reply lanes drop
	// oldest frames meanwhile, and a dead client surfaces
	// via the read side closing the channel, which unblocks
	// this write. A deadline here closed the channel inside
	// a minute of game join (new source port, game dropped).
	c.writeMu.Lock()
	_, err := c.client.Write(batch)
	c.writeMu.Unlock()
	if err != nil {
		c.close()
	}
}

// session 回包泵：PacketConn → 组帧 → 客户端
func (c *udpChannel) pumpReplies(s *udpSession) {
	buf := make([]byte, 65535)
	for {
		n, srcAddr, err := s.conn.ReadFrom(buf)
		if err != nil {
			// Single-packet socket errors (ICMP port
			// unreachable surfacing on ReadFrom) must
			// not kill the session pump: replies would
			// silently stop while the socket stays
			// open. Only exit when the session/channel
			// closed the socket.
			if s.closed.Load() {
				return
			}
			time.Sleep(5 * time.Millisecond) // no busy spin
			continue
		}
		src, ok := srcAddr.(*net.UDPAddr)
		if !ok {
			continue
		}
		s.notePacket(n)
		// 回包来源也要过目标校验（防内网主机伪造/误发把流量灌回客户端）；
		// 先校验再扣限速额度，非法来源不该吃掉正常流量配额。
		if !ipAllowed(src.IP) {
			continue
		}
		if !s.outLimit.allow(n) || !c.outLimit.allow(n) {
			continue
		}
		c.writeFrame(s.id, src, buf[:n])
	}
}

func (c *udpChannel) getSession(sid uint32) *udpSession {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	if s := c.sessions[sid]; s != nil {
		c.mu.Unlock()
		return s
	}
	if len(c.sessions) >= udpMaxSessions {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()
	// 建 socket 是系统调用，不要攥着 c.mu 做（会堵住 close/
	// reap/其他 session 查找）；建完再锁内复查，输给并发创建
	// 的那个关掉自己建的。
	conn, err := udpListenPacket()
	if err != nil {
		return nil
	}
	s := &udpSession{
		id:       sid,
		conn:     conn,
		inLimit:  newUDPLimiter(udpSessionPPS, udpSessionBytesPS),
		outLimit: newUDPLimiter(udpSessionPPS, udpSessionBytesPS),
	}
	s.touch()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		conn.Close()
		return nil
	}
	if existing := c.sessions[sid]; existing != nil {
		c.mu.Unlock()
		conn.Close()
		return existing
	}
	if len(c.sessions) >= udpMaxSessions {
		c.mu.Unlock()
		conn.Close()
		return nil
	}
	c.sessions[sid] = s
	c.mu.Unlock()
	go c.pumpReplies(s)
	return s
}

// resolveUDPIP 校验 IP 目标（帧里已是 IP 时免去 String()+ParseIP
// 往返，UDP 每包都走这里）。
func resolveUDPIP(ip net.IP) (net.IP, error) {
	if !ipAllowed(ip) {
		return nil, fmt.Errorf("target ip not allowed")
	}
	return ip, nil
}

// resolveUDP 同步解析域名目标并校验，返回校验过的 IP
// （IPv4 优先）。解析走全局缓存，与 TCP 共享。帧循环不走
// 这里（会堵），走 tryResolveUDP；本函数供测试与同步场景。
func (c *udpChannel) resolveUDP(host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return resolveUDPIP(ip)
	}
	ips, err := resolveTargetCtx(context.Background(), host)
	if err != nil {
		return nil, err
	}
	return pickUDPIP(ips), nil // IPv4 优先，勿取 ips[0]（可能是无出口的 v6）
}

// tryResolveUDP 是帧循环用的非阻塞解析：全局缓存命中才
// 返回 IP 发包；未命中触发后台解析并返回 ok=false，调用方
// 丢弃这一包（UDP 语义，QUIC/游戏/DNS 都会重传，后续包
// 命中缓存即通）。旧版在帧循环里同步解析，新域名首包能把
// 整条通道（含游戏帧）堵上数秒。负缓存命中同样丢包且不
// 重复触发解析。校验现做：缓存里全是被拦 IP 时丢包。
func (c *udpChannel) tryResolveUDP(host string) (ip net.IP, ok bool) {
	if parsed := net.ParseIP(host); parsed != nil {
		ip, err := resolveUDPIP(parsed)
		return ip, err == nil
	}
	// Fast path: every UDP packet to a domain target lands
	// here, so no IP-list clone / filter allocation per
	// packet — peekUDPIP picks the first allowed IPv4
	// (else first allowed) straight from the cache entry.
	ip, hit, ok := currentDNS().peekUDPIP(host)
	if !hit {
		currentDNS().resolveAsync(host)
		return nil, false
	}
	return ip, ok
}

// 空闲 session 清理
func (c *udpChannel) reapLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
		}
		cutoff := time.Now().Add(-udpSessionIdle).UnixNano()
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		var stale []*udpSession
		for id, s := range c.sessions {
			if s.lastActive.Load() < cutoff {
				stale = append(stale, s)
				delete(c.sessions, id)
			}
		}
		c.mu.Unlock()
		for _, s := range stale {
			s.conn.Close()
		}
	}
}

func newUDPChannel(client udpFrameConn) *udpChannel {
	ch := &udpChannel{
		client:   client,
		sessions: map[uint32]*udpSession{},
		done:     make(chan struct{}),
		smallQ:   make(chan []byte, udpOutSmallFrames),
		largeQ:   make(chan []byte, udpOutLargeFrames),
		inLimit:  newUDPLimiter(udpChanPPS, udpChanBytesPS),
		outLimit: newUDPLimiter(udpChanPPS, udpChanBytesPS),
	}
	go ch.frameWriterLoop()
	return ch
}

func handleUDP(w http.ResponseWriter, r *http.Request) {
	// HTTP/3 POST /udp：回 200 后整条 h3 流跑既有 UDP 帧循环。
	if stream, ok := h3Stream(w, r); ok {
		serveUDPFrames(stream, stream, classicGameGate)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	tuneTCPConn(client)
	// buf.Reader 可能已缓冲客户端紧跟请求头发送的帧，必须从它读
	var reader io.Reader = client
	if buf != nil && buf.Reader != nil {
		reader = buf.Reader
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		client.Close()
		return
	}
	serveUDPFrames(reader, client, classicGameGate)
}

// serveUDPFrames 是可复用的 UDP 帧循环：/udp 端点和 evo 的 type2 流
// （yamux / QUIC）共用。reader 是帧的来源（可能带缓冲），clientConn 是
// 回包与 deadline 的落点。返回时关闭通道（连带 clientConn 与全部 session）。
func serveUDPFrames(reader io.Reader, clientConn udpFrameConn, gate *gameGate) {
	ch := newUDPChannel(clientConn)
	ch.game = gate
	defer ch.close()
	go ch.reapLoop()
	var payloadBuf []byte // 跨帧复用：dispatch 同步 WriteTo 后即可覆盖
	for {
		// 等帧头第一字节可久等（靠 keepalive 保活）；帧一旦开始须尽快发完
		clientConn.SetReadDeadline(time.Now().Add(udpChannelIdle))
		sid, host, targetIP, port, payload, err := readUDPFrameInto(reader, clientConn, payloadBuf)
		if err != nil {
			return
		}
		payloadBuf = payload
		clientConn.SetReadDeadline(time.Time{})
		ch.dispatchFrameTarget(sid, host, targetIP, port, payload)
	}
}

// readUDPFrame 从流中读一帧（host 为域名或 IP 字符串）。
func readUDPFrame(reader io.Reader, deadlineConn udpFrameConn) (sid uint32, host string, port uint16, payload []byte, err error) {
	var targetIP net.IP
	sid, host, targetIP, port, payload, err = readUDPFrameInto(reader, deadlineConn, nil)
	if err == nil && host == "" && targetIP != nil {
		host = targetIP.String()
	}
	return
}

// readUDPFrameInto 从流中读一帧。deadlineConn 非空时：调用方已在其上
// 设好长 deadline 等第一字节，读到第一字节后收紧到 120s（帧须尽快
// 发完）。IP 目标走 targetIP 返回（免 String/ParseIP 往返），域名
// 走 host。buf 容量够时 payload 复用它（调用方须在下次调用前用完）。
func readUDPFrameInto(reader io.Reader, deadlineConn udpFrameConn, buf []byte) (sid uint32, host string, targetIP net.IP, port uint16, payload []byte, err error) {
	var head [5]byte // sid + addrType
	if _, err = io.ReadFull(reader, head[:1]); err != nil {
		return
	}
	if deadlineConn != nil {
		deadlineConn.SetReadDeadline(time.Now().Add(120 * time.Second)) // frame rest may stall behind bulk flow control; 30s killed game channel
	}
	if _, err = io.ReadFull(reader, head[1:5]); err != nil {
		return
	}
	sid = binary.BigEndian.Uint32(head[0:4])
	addrType := head[4]
	var addrBuf [16]byte
	switch addrType {
	case 0: // keepalive，无地址
	case 1:
		if _, err = io.ReadFull(reader, addrBuf[:4]); err != nil {
			return
		}
		targetIP = net.IPv4(addrBuf[0], addrBuf[1], addrBuf[2], addrBuf[3])
	case 4:
		if _, err = io.ReadFull(reader, addrBuf[:16]); err != nil {
			return
		}
		targetIP = net.IP(append([]byte(nil), addrBuf[:16]...))
	case 3:
		var lb [1]byte
		if _, err = io.ReadFull(reader, lb[:]); err != nil {
			return
		}
		if lb[0] == 0 {
			err = fmt.Errorf("udp frame: zero domain length")
			return
		}
		b := make([]byte, lb[0])
		if _, err = io.ReadFull(reader, b); err != nil {
			return
		}
		host = string(b)
	default:
		err = fmt.Errorf("udp frame: unknown addrType %d", addrType)
		return
	}
	var tail [4]byte // port + payloadLen
	if _, err = io.ReadFull(reader, tail[:]); err != nil {
		return
	}
	port = binary.BigEndian.Uint16(tail[0:2])
	payloadLen := int(binary.BigEndian.Uint16(tail[2:4]))
	if cap(buf) >= payloadLen {
		payload = buf[:payloadLen]
	} else {
		payload = make([]byte, payloadLen)
	}
	if payloadLen > 0 {
		if _, err = io.ReadFull(reader, payload); err != nil {
			return
		}
	}
	return
}

// parseUDPFrame 解析一整个 datagram 里的一帧（payload 直接切片
// 原 datagram，不拷贝；尾部多余字节忽略，与流式读法一致）。
func parseUDPFrame(data []byte) (sid uint32, host string, targetIP net.IP, port uint16, payload []byte, err error) {
	if len(data) < 5 {
		return 0, "", nil, 0, nil, io.ErrUnexpectedEOF
	}
	sid = binary.BigEndian.Uint32(data[0:4])
	off := 5
	switch data[4] {
	case 0: // keepalive
	case 1:
		if len(data) < off+4 {
			return 0, "", nil, 0, nil, io.ErrUnexpectedEOF
		}
		targetIP = net.IPv4(data[off], data[off+1], data[off+2], data[off+3])
		off += 4
	case 4:
		if len(data) < off+16 {
			return 0, "", nil, 0, nil, io.ErrUnexpectedEOF
		}
		targetIP = net.IP(data[off : off+16])
		off += 16
	case 3:
		if len(data) < off+1 {
			return 0, "", nil, 0, nil, io.ErrUnexpectedEOF
		}
		l := int(data[off])
		off++
		if l == 0 {
			return 0, "", nil, 0, nil, fmt.Errorf("udp frame: zero domain length")
		}
		if len(data) < off+l {
			return 0, "", nil, 0, nil, io.ErrUnexpectedEOF
		}
		host = string(data[off : off+l])
		off += l
	default:
		return 0, "", nil, 0, nil, fmt.Errorf("udp frame: unknown addrType %d", data[4])
	}
	if len(data) < off+4 {
		return 0, "", nil, 0, nil, io.ErrUnexpectedEOF
	}
	port = binary.BigEndian.Uint16(data[off : off+2])
	payloadLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
	off += 4
	if len(data) < off+payloadLen {
		return 0, "", nil, 0, nil, io.ErrUnexpectedEOF
	}
	payload = data[off : off+payloadLen]
	return
}

// dispatchFrame 处理一帧已解析的 UDP 帧（校验/限速/session/转发）。
// 流式通道与 QUIC datagram 通道共用；不合规帧一律丢弃（UDP 语义）。
func (ch *udpChannel) dispatchFrame(sid uint32, host string, port uint16, payload []byte) {
	ch.dispatchFrameTarget(sid, host, nil, port, payload)
}

// dispatchFrameTarget 同 dispatchFrame，IP 目标可直接传 targetIP
// （host 留空），免去字符串往返。
func (ch *udpChannel) dispatchFrameTarget(sid uint32, host string, targetIP net.IP, port uint16, payload []byte) {
	if sid == 0 {
		// keepalive: preserve game-like sessions (small
		// packets seen) past idle reap so an idle game
		// lobby keeps its server socket / NAT source
		// port. Pure large-packet sessions (video/DNS)
		// still reap at udpSessionIdle instead of living
		// forever under channel keepalives.
		ch.mu.Lock()
		for _, sess := range ch.sessions {
			if sess.lastSmall.Load() != 0 {
				sess.touch()
			}
		}
		ch.mu.Unlock()
		return
	}
	if host == "" && targetIP == nil {
		return
	}
	if port == 0 || port == 25 {
		return // 端口 0 无效；25 禁（与 TCP 一致）；53 允许
	}
	// Validate/resolve BEFORE limiter and session creation:
	// private-IP frames and DNS-miss first packets must not
	// consume rate tokens, and must not create a session
	// socket that then sits idle until reap.
	var ip net.IP
	if targetIP != nil {
		var err error
		ip, err = resolveUDPIP(targetIP)
		if err != nil {
			return // 私有/保留 IP：丢包
		}
	} else {
		var ok bool
		ip, ok = ch.tryResolveUDP(host)
		if !ok {
			// 缓存未命中（已触发后台解析，丢首包）/负缓存/
			// 解析到被拦 IP：丢包，帧循环不等 DNS。
			return
		}
	}
	sess := ch.getSession(sid)
	if sess == nil {
		return // session 数超上限或建 socket 失败：丢包
	}
	// Session limiter first: a session over its own limit
	// must not burn channel tokens other sessions need.
	if !sess.inLimit.allow(len(payload)) {
		return
	}
	if !ch.inLimit.allow(len(payload)) {
		return
	}
	sess.notePacket(len(payload))
	ch.game.noteUDP(len(payload)) // 游戏包到达：大下载让路（回包登记之外再记一笔）
	// WriteTo error drops this packet only (UDP semantics);
	// it never closes the session/channel.
	sess.conn.WriteTo(payload, &net.UDPAddr{IP: ip, Port: int(port)})
}

// noteAuthFail 记录一次带错密码的尝试（未带认证不计数）。
func noteAuthFail(ip string, presented bool) {
	if presented {
		recordAuthFail(ip)
		log.Printf("auth fail from %s", ip)
	}
}

// rejectAuth 认证失败的统一回应：内部计防爆破，对外与未认证
// 完全一致（伪装站），探测者分不清密码错还是没有代理。
func rejectAuth(w http.ResponseWriter, r *http.Request, ip string, presented bool) {
	noteAuthFail(ip, presented)
	serveDecoy(w, r)
}

// ---------- 主处理 ----------
func handler(w http.ResponseWriter, r *http.Request) {
	// h3 启用时统一宣告 Alt-Svc（伪装站/407/错误页都带，与真
	// 支持 h3 的站点一致；见 h3.go）。
	setAltSvcHeader(w)
	ip := clientIP(r)
	if isBanned(ip) {
		// 封禁期间对外回应与未认证完全一致（伪装站），正确认证也不提供代理，
		// 探测者看不出自己已被封
		serveDecoy(w, r)
		return
	}

	isNodeReq := r.Method == http.MethodConnect || r.URL.IsAbs()
	if !isNodeReq {
		// 报到接口（Chrome 插件用）：带正确认证 POST /api/session，把来源
		// IP 加入信任名单 30 分钟，之后该 IP 的未认证代理请求才回 407。
		// 未认证/错密码与伪装站回应完全一致（404），错密码计入防爆破。
		if r.URL.Path == "/api/session" && r.Method == http.MethodPost {
			ok, presented := checkAuth(r)
			if ok {
				addTrust(ip)
				w.Header().Set("Server", "nginx/1.18.0")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			rejectAuth(w, r, ip, presented)
			return
		}
		// 测速端点：带正确认证返回 204，客户端在已建连接上测一次往返延迟；
		// 204 带 X-PX-Exit-IP 出口 IP 头（旧客户端忽略，兼容）；
		// 未认证或认证错误一律伪装页 404，不暴露端点存在（带错计入防爆破）。
		if r.URL.Path == "/ping" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			ok, presented := checkAuth(r)
			if ok {
				w.Header().Set("Server", "nginx/1.18.0")
				w.Header().Set("Cache-Control", "no-store")
				if ip := serverExitIP(); ip != "" {
					w.Header().Set("X-PX-Exit-IP", ip)
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			noteAuthFail(ip, presented)
		}
		// UDP 通道：POST /udp 带正确认证才建立；未带正确认证一律伪装 404
		// 不暴露，带错密码内部计入防爆破，对外回应与未认证一致。
		if r.URL.Path == "/udp" && r.Method == http.MethodPost {
			ok, presented := checkAuth(r)
			if !ok {
				rejectAuth(w, r, ip, presented)
				return
			}
			if !acquire() {
				writeNginxError(w, http.StatusServiceUnavailable, nginx503Body)
				return
			}
			defer release()
			handleUDP(w, r)
			return
		}
		// evo 通道：POST /evo 带正确认证才 hijack 成 yamux 会话；未带
		// 正确认证一律伪装 404 不暴露，带错密码计入防爆破（与 /udp 一致）。
		if *evoEnabled && r.URL.Path == "/evo" && r.Method == http.MethodPost {
			ok, presented := checkAuth(r)
			if !ok {
				rejectAuth(w, r, ip, presented)
				return
			}
			if !acquire() {
				writeNginxError(w, http.StatusServiceUnavailable, nginx503Body)
				return
			}
			defer release()
			handleEvo(w, r)
			return
		}
		serveDecoy(w, r)
		return
	}

	ok, presented := checkAuth(r)
	if !ok {
		if presented {
			// 带错密码：与未认证一致回伪装站，不给第二次质询机会
			rejectAuth(w, r, ip, presented)
			return
		}
		// 未带认证：只有报到信任名单内的 IP 才回 407 质询（Chrome 插件
		// 随后填密码重发）；名单外一律伪装站，探测者探不出代理。
		if isTrusted(ip) {
			w.Header().Set("Server", "nginx/1.18.0")
			w.Header().Set("Proxy-Authenticate", `Basic realm="node"`)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusProxyAuthRequired)
			io.WriteString(w, "<html>\r\n<head><title>407 Node Authentication Required</title></head>\r\n<body>\r\n<center><h1>407 Node Authentication Required</h1></center>\r\n<hr><center>nginx/1.18.0</center>\r\n</body>\r\n</html>\r\n")
			return
		}
		serveDecoy(w, r)
		return
	}

	if !acquire() {
		writeNginxError(w, http.StatusServiceUnavailable, nginx503Body)
		return
	}
	defer release()

	if r.Method == http.MethodConnect {
		handleConnect(w, r)
		return
	}
	// absolute-form：只允许 http 目标（https 目标浏览器走 CONNECT）
	if r.URL.Scheme != "http" {
		serveDecoy(w, r)
		return
	}
	// 用 Hostname()/Port() 拼，旧 strings.Contains(":") 判断
	// 对无端口的 IPv6 字面量（[::1] 含冒号）会漏加 :80。
	port := r.URL.Port()
	if port == "" {
		port = "80"
	}
	r.Host = net.JoinHostPort(r.URL.Hostname(), port)
	httpNode.ServeHTTP(w, r)
}

// 明文 80：ACME 挑战 + 伪装站
func httpHandler(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		token := filepath.Base(r.URL.Path)
		if token == "." || token == "/" || strings.Contains(token, "..") {
			http.NotFound(w, r)
			return
		}
		data, err := os.ReadFile(filepath.Join(*acmeWebroot, ".well-known", "acme-challenge", token))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Write(data)
		return
	}
	serveDecoy(w, r)
}

// ---------- 证书热加载 ----------
type certSnapshot struct {
	cert    *tls.Certificate
	certMod time.Time
	keyMod  time.Time
}

type certReloader struct {
	mu  sync.Mutex // only held while actually reloading
	cur atomic.Pointer[certSnapshot]
}

func (c *certReloader) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	// 快路径无锁：旧实现每条 TLS 握手都攥着同一把锁做两次
	// Stat，并发握手被串行化。快照用 atomic 发布，文件没变
	// 直接返回；只有变更时才进锁重载（锁内复查，避免一群
	// 握手排队重复加载同一份新证书）。
	cs, err1 := os.Stat(*certFile)
	ks, err2 := os.Stat(*keyFile)
	if snap := c.cur.Load(); snap != nil && err1 == nil && err2 == nil &&
		cs.ModTime().Equal(snap.certMod) && ks.ModTime().Equal(snap.keyMod) {
		return snap.cert, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	snap := c.cur.Load()
	if snap != nil && err1 == nil && err2 == nil &&
		cs.ModTime().Equal(snap.certMod) && ks.ModTime().Equal(snap.keyMod) {
		return snap.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		if snap != nil {
			log.Printf("cert reload failed, keep old: %v", err)
			return snap.cert, nil
		}
		return nil, err
	}
	next := &certSnapshot{cert: &cert}
	if err1 == nil {
		next.certMod = cs.ModTime()
	} else if snap != nil {
		next.certMod = snap.certMod
	}
	if err2 == nil {
		next.keyMod = ks.ModTime()
	} else if snap != nil {
		next.keyMod = snap.keyMod
	}
	c.cur.Store(next)
	log.Printf("certificate loaded")
	return next.cert, nil
}

// Run 是 mx-core https 子命令入口（MX-HTTPS 协议）（旧 px-node-server 无子命令同样进这里）。
func Run(args []string) {
	fs.Parse(args)
	nodeUser = os.Getenv("NODE_USER")
	nodePass = os.Getenv("NODE_PASS")
	if nodeUser == "" || nodePass == "" {
		log.Fatal("NODE_USER / NODE_PASS env required")
	}
	if *certFile == "" || *keyFile == "" {
		log.Fatal("-cert / -key required")
	}
	if *maxConcurrent <= 0 {
		log.Fatal("-max-concurrent must be > 0")
	}
	if *banThreshold <= 0 {
		log.Fatal("-ban-threshold must be > 0")
	}
	sem = make(chan struct{}, *maxConcurrent)
	startExitIPRefresher()

	reloader := &certReloader{}
	if _, err := reloader.getCertificate(nil); err != nil {
		log.Fatalf("load cert: %v", err)
	}
	tlsCfg := serverTLSConfig(reloader.getCertificate)
	if *evoEnabled && *quicListenAddr != "" {
		// 基础端口 + 跳跃范围全部走混淆 QUIC；单端口失败只
		// 警告，全部失败才 fatal（见 startQUIC）。
		if err := startQUIC(tlsCfg); err != nil {
			log.Fatalf("quic listen: %v", err)
		}
	}
	if *evoEnabled && *h3ListenAddr != "" {
		// 真 HTTP/3（明文 UDP，与 TCP 共用 handler/证书）；
		// 绑定失败 fatal，与 QUIC 全部失败口径一致（见 h3.go）。
		if err := startH3(tlsCfg); err != nil {
			log.Fatalf("h3 listen: %v", err)
		}
	}
	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           http.HandlerFunc(handler),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if *httpListenAddr != "" {
		go func() {
			plain := &http.Server{
				Addr:              *httpListenAddr,
				Handler:           http.HandlerFunc(httpHandler),
				ReadHeaderTimeout: 15 * time.Second,
				IdleTimeout:       120 * time.Second,
			}
			log.Printf("plain http (decoy/acme) listening on %s", *httpListenAddr)
			ln, err := listenTCP(*httpListenAddr)
			if err == nil {
				err = plain.Serve(ln)
			}
			if err != nil {
				log.Printf("plain http server stopped: %v", err)
			}
		}()
	}
	log.Printf("MX-HTTPS node listening on %s", *listenAddr)
	// 双栈监听：一张 [::] socket 同时收 IPv4/IPv6 客户端
	// （纯 IPv6 机器靠 v6、双栈机器两族都通，见 dualstack.go）。
	rawLn, err := listenTCP(*listenAddr)
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(srv.Serve(tls.NewListener(rawLn, tlsCfg)))
}
