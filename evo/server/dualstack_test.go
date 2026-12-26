package httpsserver

import (
	"context"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"
)

// 双栈监听 + 纯 IPv6 出口 DNS/拨号回退回归。

func stubEgress(t *testing.T, v4, v6 bool) {
	t.Helper()
	old := egressProbe
	egressProbe = func() (bool, bool) { return v4, v6 }
	t.Cleanup(func() { egressProbe = old })
}

// 通配 TCP 监听必须同时收 IPv4 与 IPv6 客户端（一张双栈
// socket），纯 IPv6 机器与双栈机器都靠它。
func TestListenTCPDualStack(t *testing.T) {
	ln, err := listenTCP(":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	for _, host := range []string{"127.0.0.1", "[::1]"} {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 2*time.Second)
		if err != nil {
			if host == "[::1]" {
				t.Skipf("no IPv6 loopback in this environment: %v", err)
			}
			t.Fatalf("dial %s: %v", host, err)
		}
		conn.Close()
	}
}

// 通配 UDP 监听同理：v4 与 v6 客户端发的包都要收到。
func TestListenPacketUDPDualStack(t *testing.T) {
	pc, err := listenPacketUDP(":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	for _, tc := range []struct{ network, host string }{
		{"udp4", "127.0.0.1"},
		{"udp6", "::1"},
	} {
		conn, err := net.Dial(tc.network, net.JoinHostPort(tc.host, strconv.Itoa(port)))
		if err != nil {
			if tc.network == "udp6" {
				t.Skipf("no IPv6 loopback in this environment: %v", err)
			}
			t.Fatalf("dial %s: %v", tc.network, err)
		}
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatalf("write %s: %v", tc.network, err)
		}
		conn.Close()
		buf := make([]byte, 16)
		pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := pc.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "ping" {
			t.Fatalf("read via %s: n=%d err=%v", tc.network, n, err)
		}
	}
}

// 纯 IPv6 出口：先查 AAAA 且有结果就不查 A（A 记录拨不通，
// 查了也白查）；无 AAAA 才回退查 A。
func TestDNSPureIPv6EgressPrefersAAAA(t *testing.T) {
	fake := newCountingLookup(func(ctx context.Context, network, host string) ([]net.IP, error) {
		if network == "ip6" {
			return []net.IP{net.ParseIP("2606:4700::1")}, nil
		}
		return []net.IP{net.ParseIP("192.0.2.1")}, nil
	})
	c := newDNSCache(fake.lookup)
	c.egress = func() (bool, bool) { return false, true }
	ips, err := c.resolve(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0].String() != "2606:4700::1" {
		t.Fatalf("ips = %v, want [2606:4700::1]", ips)
	}
	if n := fake.count("ip4", "example.com"); n != 0 {
		t.Fatalf("ip4 lookups = %d, want 0 when AAAA exists on pure-v6 egress", n)
	}

	// 无 AAAA 回退 A（目标只有 A 记录时至少试一遍）。
	fake2 := newCountingLookup(func(ctx context.Context, network, host string) ([]net.IP, error) {
		if network == "ip6" {
			return nil, errors.New("no AAAA record")
		}
		return []net.IP{net.ParseIP("192.0.2.1")}, nil
	})
	c2 := newDNSCache(fake2.lookup)
	c2.egress = func() (bool, bool) { return false, true }
	ips, err = c2.resolve(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0].String() != "192.0.2.1" {
		t.Fatalf("ips = %v, want [192.0.2.1] fallback", ips)
	}
}

// 拨号跨族回退：优先族（v4）全失败时现查另一族（v6）再拨。
func TestDialTargetFallsBackToOtherFamily(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback in this environment: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	oldAllow := *allowPrivate
	*allowPrivate = true
	defer func() { *allowPrivate = oldAllow }()
	stubEgress(t, true, true) // 常态 IPv4 优先

	fake := newCountingLookup(func(ctx context.Context, network, host string) ([]net.IP, error) {
		if network == "ip6" {
			return []net.IP{net.ParseIP("::1")}, nil
		}
		// 127.0.0.2 同端口无人听：v4 拨号快速失败。
		return []net.IP{net.ParseIP("127.0.0.2")}, nil
	})
	swapTargetDNS(t, newDNSCache(fake.lookup))

	conn, err := dialTargetCtx(context.Background(), "example.com", strconv.Itoa(port))
	if err != nil {
		t.Fatalf("dial with cross-family fallback: %v", err)
	}
	defer conn.Close()
	if got := conn.RemoteAddr().String(); got != ln.Addr().String() {
		t.Fatalf("connected to %s, want %s (IPv6 fallback)", got, ln.Addr())
	}
	if n := fake.count("ip6", "example.com"); n != 1 {
		t.Fatalf("ip6 lookups = %d, want 1 (fallback lookup)", n)
	}
}

// 纯 IPv6 出口时 UDP 挑 v6、排序 v6 在前；常态仍 v4 优先。
func TestPickUDPIPAndSortPureIPv6(t *testing.T) {
	v6 := net.ParseIP("2606:4700::1")
	v4 := net.ParseIP("1.1.1.1")
	stubEgress(t, false, true)
	if got := pickUDPIP([]net.IP{v4, v6}); !got.Equal(v6) {
		t.Fatalf("pure-v6 pickUDPIP = %s, want %s", got, v6)
	}
	if got := sortByEgress([]net.IP{v4, v6}); !got[0].Equal(v6) {
		t.Fatalf("pure-v6 sortByEgress[0] = %s, want %s", got[0], v6)
	}
}
