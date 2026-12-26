package httpsserver

import (
	"context"
	"net"
	"testing"
	"time"
)

// IPv6/QUIC 黑洞回归：DNS 把 AAAA 排前面、节点机
// 无 v6 出口时，目标解析必须 IPv4 在前，UDP 不能取 ips[0]，
// TCP 拨号要 Happy Eyeballs 快速试而不是顺序卡满 10 秒。

func TestSortIPv4First(t *testing.T) {
	ips := []net.IP{
		net.ParseIP("2606:4700::1"),
		net.ParseIP("1.1.1.1"),
		net.ParseIP("2606:4700::2"),
		net.ParseIP("8.8.8.8"),
		net.ParseIP("::ffff:9.9.9.9"), // v4 映射形式算 v4
	}
	got := sortIPv4First(ips)
	want := []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "2606:4700::1", "2606:4700::2"}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d (%v)", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i].String() != w {
			t.Fatalf("got[%d] = %s, want %s (all %v)", i, got[i], w, got)
		}
	}
	if sortIPv4First(nil) == nil || len(sortIPv4First(nil)) != 0 {
		t.Fatal("nil input should give empty slice")
	}
}

func TestPickUDPIPPrefersIPv4(t *testing.T) {
	v6 := net.ParseIP("2606:4700::1")
	v4 := net.ParseIP("1.1.1.1")
	if got := pickUDPIP([]net.IP{v6, v4}); !got.Equal(v4) {
		t.Fatalf("pickUDPIP(v6,v4) = %s, want %s", got, v4)
	}
	if got := pickUDPIP([]net.IP{v6}); !got.Equal(v6) {
		t.Fatalf("pickUDPIP(v6 only) = %s, want %s", got, v6)
	}
	if got := pickUDPIP(nil); got != nil {
		t.Fatalf("pickUDPIP(nil) = %s, want nil", got)
	}
}

// 全局缓存里即使是 v6 在前（旧缓存/未排序来源），
// resolveUDP/tryResolveUDP 也必须挑 v4，不能取 ips[0]。
func TestResolveUDPFromCachePrefersIPv4(t *testing.T) {
	c := newDNSCache(nil)
	c.entries["example.com"] = dnsEntry{
		ips:    []net.IP{net.ParseIP("2606:4700::1"), net.ParseIP("1.1.1.1")},
		expiry: time.Now().Add(time.Minute),
	}
	swapTargetDNS(t, c)
	ch := &udpChannel{}
	ip, err := ch.resolveUDP("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if ip.String() != "1.1.1.1" {
		t.Fatalf("resolveUDP = %s, want 1.1.1.1", ip)
	}
	if ip, ok := ch.tryResolveUDP("example.com"); !ok || ip.String() != "1.1.1.1" {
		t.Fatalf("tryResolveUDP = %v,%v, want 1.1.1.1,true", ip, ok)
	}
}

// 第一条不可达（127.0.0.2 同端口无人听，连接被拒；真
// 黑洞时是错峰 250ms 后并行试下一条）时，Happy Eyeballs
// 应快速试第二条并成功，而不是等第一条卡满 10 秒。
// 注：沙箱有透明代理会接通任意外网 IP，故不用外网黑洞
// 地址做第一条。
func TestDialIPsHappyEyeballsSkipsBlackhole(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
	ips := []net.IP{net.ParseIP("127.0.0.2"), net.ParseIP("127.0.0.1")}
	start := time.Now()
	conn, err := dialIPsHappyEyeballs(context.Background(), ips, port)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("dial took %v, want < 3s (blackhole must not stall)", elapsed)
	}
	if got := conn.RemoteAddr().String(); got != ln.Addr().String() {
		t.Fatalf("connected to %s, want %s", got, ln.Addr())
	}
}

func TestDialIPsHappyEyeballsAllFail(t *testing.T) {
	// 127.0.0.1 上找一个没人听的端口：两条都快速失败，
	// 应立即返回错误而不是等总时限。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.1")}
	start := time.Now()
	if _, err := dialIPsHappyEyeballs(context.Background(), ips, port); err == nil {
		t.Fatal("want error")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("all-fail dial took %v, want < 3s", elapsed)
	}
	if _, err := dialIPsHappyEyeballs(context.Background(), nil, port); err == nil {
		t.Fatal("empty ips should error")
	}
}
