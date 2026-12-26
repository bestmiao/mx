package httpsserver

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"
)

// ---------- 双栈监听 + 出口族探测 ----------
//
// 纯 IPv6 机器（如只有 AAAA 的节点）与双栈机器都要能用：
//   - 通配监听（:443 / [::]:443）显式绑 [::] 并关 IPV6_V6ONLY，
//     一张 socket 同时收 IPv4 与 IPv6。Go 默认在多数 Linux 上
//     本就双栈，但 net.ipv6.bindv6only=1 的机器上默认只收 v6，
//     IPv4 客户端连不上——显式关掉才与 sysctl 无关；
//   - 机器没有 IPv6（绑 [::] 报地址族不支持）时回退 0.0.0.0，
//     纯 IPv4 机器照常；端口被占等真错误不回退、不掩盖；
//   - 指定了具体 host 的监听地址原样尊重，不改族。
//
// 出口族探测供 DNS 排序用（见 resolve.go）：有 IPv4 出口时
// IPv4 优先（节点机常无 v6 出口，v6 目标是黑洞）；纯 IPv6
// 出口（无 v4 路由）时反过来 IPv6 优先，否则 A 记录拨过去
// 全部 network unreachable，节点等于不可用。

// dualStackWildcard 判断 addr 是否通配监听并给出 [::]:port
// 形式；指定具体 host 时 ok=false。
func dualStackWildcard(addr string) (string, bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", false
	}
	if host == "" || host == "::" {
		return net.JoinHostPort("::", port), true
	}
	return "", false
}

// familyUnsupported 绑双栈失败是否因机器缺该地址族（可回退
// 单栈），而非端口被占等真错误（必须原样报出）。
func familyUnsupported(err error) bool {
	return errors.Is(err, syscall.EAFNOSUPPORT) ||
		errors.Is(err, syscall.EADDRNOTAVAIL) ||
		errors.Is(err, syscall.EPROTONOSUPPORT)
}

var dualStackListenConfig = net.ListenConfig{
	Control: func(network, address string, c syscall.RawConn) error {
		// 只对 v6 socket 关 V6ONLY；失败不中断监听（Go 默认
		// 多数情况已是双栈），真绑不上由调用方回退/报错。
		_ = c.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 0)
		})
		return nil
	},
}

// listenTCP 双栈 TCP 监听（HTTPS 主端口与明文 HTTP 共用）。
func listenTCP(addr string) (net.Listener, error) {
	dual, ok := dualStackWildcard(addr)
	if !ok {
		return net.Listen("tcp", addr)
	}
	ln, err := dualStackListenConfig.Listen(context.Background(), "tcp", dual)
	if err == nil {
		return ln, nil
	}
	if !familyUnsupported(err) {
		return nil, err
	}
	_, port, _ := net.SplitHostPort(addr)
	return net.Listen("tcp4", net.JoinHostPort("0.0.0.0", port))
}

// listenPacketUDP 双栈 UDP 监听（HTTP/3、混淆 QUIC、UDP
// session socket 共用）。无 IPv6 回退 udp4；双栈与 udp4 都
// 因地址族失败时再试 udp6（纯 IPv6 且双栈被禁的极端情况）。
func listenPacketUDP(addr string) (net.PacketConn, error) {
	dual, ok := dualStackWildcard(addr)
	if !ok {
		return net.ListenPacket("udp", addr)
	}
	pc, err := dualStackListenConfig.ListenPacket(context.Background(), "udp", dual)
	if err == nil {
		return pc, nil
	}
	if !familyUnsupported(err) {
		return nil, err
	}
	_, port, _ := net.SplitHostPort(addr)
	pc, err4 := net.ListenPacket("udp4", net.JoinHostPort("0.0.0.0", port))
	if err4 == nil {
		return pc, nil
	}
	if pc6, err6 := net.ListenPacket("udp6", dual); err6 == nil {
		return pc6, nil
	}
	return nil, err
}

// egressProbe 探测本机 IPv4/IPv6 出口（变量形式便于测试注入）。
// 生产实现带 30s 缓存：路由很少变，DNS 每次解析都探一遍
// 纯属浪费；机器换网/加 v6 后最多 30s 自愈。
var egressProbe = detectEgressCached

var egressCache struct {
	sync.Mutex
	v4, v6 bool
	expiry time.Time
}

func detectEgressCached() (bool, bool) {
	egressCache.Lock()
	defer egressCache.Unlock()
	if time.Now().Before(egressCache.expiry) {
		return egressCache.v4, egressCache.v6
	}
	egressCache.v4 = hasEgress("udp4", "8.8.8.8:80")
	egressCache.v6 = hasEgress("udp6", "[2001:4860:4860::8888]:80")
	egressCache.expiry = time.Now().Add(30 * time.Second)
	return egressCache.v4, egressCache.v6
}

// hasEgress 用 connected UDP dial 做路由/源地址选择探测：
// 不发任何包，只看内核选不选得出源地址。纯 IPv6 机器 dial
// udp4 会直接报 network unreachable，判无 v4 出口。
func hasEgress(network, addr string) bool {
	conn, err := net.DialTimeout(network, addr, 2*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	return ok && ua.IP != nil && !ua.IP.IsUnspecified()
}

// preferIPv6 纯 IPv6 出口（无 v4、有 v6）时为 true：DNS 先
// 查 AAAA、拨号/UDP 先挑 v6。双栈与纯 v4 都保持 IPv4 优先
// （旧行为）；两族都探不到（离线/沙箱）也保持 IPv4 优先，
// 不因探测失败改变既有路径。
func preferIPv6() bool {
	v4, v6 := egressProbe()
	return !v4 && v6
}
