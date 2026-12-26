package httpsserver

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 与 server/px-node_test.go 同一套审计回归测试：evo 版
// px-node.go 与现网版共用这部分逻辑，两边都要覆盖。

// waitActiveConnsZero 等上一用例的后台 handler goroutine
// 收尾（release 归还名额）再改 sem/nodeUser/allowPrivate
// 等全局量，否则与仍在跑的 handler 数据竞争（-race 报
// sem 重赋值 vs release 读取）。activeConns 本就是为此留的。
func waitActiveConnsZero(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for activeConns.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("activeConns = %d, want 0 before mutating globals", activeConns.Load())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestIPAllowed(t *testing.T) {
	oldAllow := *allowPrivate
	*allowPrivate = false
	defer func() { *allowPrivate = oldAllow }()
	for _, s := range []string{
		"0.0.0.0", "0.1.2.3", "0.255.255.255", "10.0.0.1",
		"100.64.0.1", "100.127.255.255", "127.0.0.1", "127.1.2.3",
		"169.254.1.1", "172.16.0.1", "172.31.255.255",
		"192.0.0.1", "192.0.0.9", "192.0.2.1", "192.88.99.2",
		"192.168.1.1", "198.18.0.1", "198.19.255.255",
		"198.51.100.1", "203.0.113.1", "224.0.0.1",
		"233.252.175.1", "239.255.255.255", "240.0.0.1",
		"255.255.255.255", "::", "::1", "::ffff:10.0.0.1",
		"::ffff:0.1.2.3", "::ffff:127.0.0.1", "64:ff9b::a00:1",
		"64:ff9b:1::1", "100::1", "2001::1", "2001:2::1",
		"2001:db8::1", "2001:10::1", "2001:20::1",
		"2002:0a00:1::1", "3ffe::1", "3fff::1", "5f00::1",
		"fc00::1", "fd00::1", "fe80::1", "fec0::1", "ff02::1",
	} {
		if ipAllowed(net.ParseIP(s)) {
			t.Fatalf("%s should be blocked", s)
		}
	}
	if ipAllowed(nil) {
		t.Fatal("nil IP should be blocked")
	}
	for _, s := range []string{
		"1.1.1.1", "8.8.8.8", "9.9.9.9", "93.184.216.34",
		"100.63.255.255", "100.128.0.1", "172.15.0.1",
		"172.32.0.1", "192.31.196.1", "192.52.193.1",
		"192.88.98.1", "192.169.0.1", "198.17.0.1",
		"198.20.0.1", "203.0.114.1", "223.255.255.1",
		"::ffff:8.8.8.8", "2606:4700:4700::1111",
		"2001:4860:4860::8888", "2400:3200::1", "2001:400::1",
	} {
		if !ipAllowed(net.ParseIP(s)) {
			t.Fatalf("%s should be allowed", s)
		}
	}
}

func TestParseTargetPort(t *testing.T) {
	for port, want := range map[string]int{
		"443": 443, "0443": 443, "https": 443, "80": 80, "53": 53,
	} {
		if got, err := parseTargetPort(port); err != nil || got != want {
			t.Fatalf("parseTargetPort(%q) = %d, %v; want %d", port, got, err, want)
		}
	}
	// 25 的各种写法都必须被拦：服务名、前导零、加号、空格。
	for _, port := range []string{
		"25", "025", "0025", "smtp", "SMTP", "+25", " 25", "25 ",
		"0", "65536", "99999999999999999999", "-1", "0x19",
		"px-no-such-service", "",
	} {
		if _, err := parseTargetPort(port); err == nil {
			t.Fatalf("parseTargetPort(%q) should fail", port)
		}
	}
	// 拨号入口同样拦（解析在拨号前，不产生真实连接）。
	for _, port := range []string{"smtp", "025"} {
		if _, err := dialTargetCtx(context.Background(), "8.8.8.8", port); err == nil ||
			!strings.Contains(err.Error(), "port 25 blocked") {
			t.Fatalf("dialTargetCtx port %q err = %v, want port 25 blocked", port, err)
		}
	}
}

// absolute-form 转发必须剥掉认证头和转发头：Authorization 可能
// 是节点凭据的备用写法，X-Forwarded-For 会泄露客户端真实 IP。
func TestAbsoluteFormStripsAuthAndForwarded(t *testing.T) {
	waitActiveConnsZero(t)
	var got http.Header
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		io.WriteString(w, "ok")
	}))
	defer target.Close()
	nodeUser, nodePass = "node", "secret123"
	sem = make(chan struct{}, 256)
	oldAllow := *allowPrivate
	*allowPrivate = true // 目标是 127.0.0.1 测试服务器
	defer func() { *allowPrivate = oldAllow }()

	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("node:secret123"))
	req := httptest.NewRequest("GET", target.URL+"/path?q=1", nil)
	req.RemoteAddr = "203.0.113.9:12345"
	req.Header.Set("Proxy-Authorization", auth)
	req.Header.Set("Authorization", auth)
	req.Header.Set("Proxy-Connection", "keep-alive")
	req.Header.Set("X-Forwarded-For", "198.51.100.23")
	req.Header.Set("X-Forwarded-Host", "px.example.com")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Forwarded", "for=198.51.100.23")
	req.Header.Set("X-Custom", "keep-me")
	w := httptest.NewRecorder()
	handler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("absolute-form status = %d, want 200 (body %q)", w.Code, w.Body.String())
	}
	for _, h := range []string{
		"Proxy-Authorization", "Authorization", "Proxy-Connection",
		"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
		"Forwarded",
	} {
		if v := got.Get(h); v != "" {
			t.Fatalf("target received %s: %q, want stripped", h, v)
		}
	}
	if got.Get("X-Custom") != "keep-me" {
		t.Fatalf("ordinary header lost: %v", got)
	}
}

// banMap 硬上限：轮换 IP 刷失败也不能把 map 撑过上限；已在表
// 里的 IP 在满表时仍能正常计数并被封；淘汰优先未被封条目。
func TestBanMapHardCap(t *testing.T) {
	banMu.Lock()
	savedMap, savedSweep, savedMax := banMap, banLastSweep, banMapMax
	banMap = map[string]*banEntry{}
	banLastSweep = time.Now() // 清扫节流中，强制走淘汰路径
	banMapMax = 100
	banMu.Unlock()
	savedThreshold, savedWindow, savedDuration := *banThreshold, *banWindow, *banDuration
	*banThreshold, *banWindow, *banDuration = 10, 10*time.Minute, time.Hour
	defer func() {
		banMu.Lock()
		banMap, banLastSweep, banMapMax = savedMap, savedSweep, savedMax
		banMu.Unlock()
		*banThreshold, *banWindow, *banDuration = savedThreshold, savedWindow, savedDuration
	}()

	for i := 0; i < 150; i++ {
		recordAuthFail(fmt.Sprintf("198.51.100.%d", i))
	}
	banMu.Lock()
	n := len(banMap)
	var existing string
	for k := range banMap {
		existing = k
		break
	}
	banMu.Unlock()
	if n != 100 {
		t.Fatalf("banMap size = %d, want hard cap 100", n)
	}
	for i := 0; i < *banThreshold; i++ {
		recordAuthFail(existing)
	}
	if !isBanned(existing) {
		t.Fatalf("existing entry %s should be banned at cap", existing)
	}
	banMu.Lock()
	n = len(banMap)
	banMu.Unlock()
	if n > 100 {
		t.Fatalf("banMap size after ban = %d, want <= 100", n)
	}

	// 淘汰优先未被封条目：9 条被封 + 1 条未被封，满表来新 IP
	// 时走的是未被封那条，被封条目一个不少。
	banMu.Lock()
	banMap = map[string]*banEntry{}
	banMapMax = 10
	banLastSweep = time.Now()
	for i := 0; i < 9; i++ {
		banMap[fmt.Sprintf("203.0.113.%d", i)] = &banEntry{bannedUntil: time.Now().Add(time.Hour)}
	}
	banMap["203.0.113.99"] = &banEntry{fails: []time.Time{time.Now()}}
	banMu.Unlock()
	recordAuthFail("203.0.113.100")
	banMu.Lock()
	_, unbannedKept := banMap["203.0.113.99"]
	bannedKept := 0
	for i := 0; i < 9; i++ {
		if _, ok := banMap[fmt.Sprintf("203.0.113.%d", i)]; ok {
			bannedKept++
		}
	}
	n = len(banMap)
	banMu.Unlock()
	if unbannedKept || bannedKept != 9 || n != 10 {
		t.Fatalf("eviction: unbannedKept=%v bannedKept=%d size=%d, want false/9/10",
			unbannedKept, bannedKept, n)
	}
}
