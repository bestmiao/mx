package httpsserver

// HTTP/3 集成测试：与 evo_test.go 的 QUIC 测试同理，沙箱 UDP
// 被 seccomp 拦截，h3 服务端/客户端都跑在内存虚拟 PacketConn
// 网络（vnet）上——http3.Server.Serve 注入服务端 PacketConn，
// http3.Transport.Dial 注入客户端 PacketConn。协议/认证/伪装/
// 隧道逻辑全是真实代码路径，只有最底层 UDP 收发被替换。

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"mxevo"
)

var h3TestSeq atomic.Int64

// startH3TestClient 在虚拟网络上起一个 h3 服务端（生产构造
// newH3Server），返回配好 Dial 的 http3.Transport 客户端。
func startH3TestClient(t *testing.T, e *testEnv) *http3.Transport {
	t.Helper()
	n := h3TestSeq.Add(1)
	serverAddr := fmt.Sprintf("10.0.0.%d:443", 100+n)
	srv := newH3Server(e.serverTLS)
	go srv.Serve(e.vnet.newConn(serverAddr))
	// 异步关：CONNECT relay 有 30s 半关宽限（waitRelay，与 TCP
	// 版一致），同步 Close 会等 handler 收尾把测试拖满 30s。
	t.Cleanup(func() { go srv.Close() })

	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			ServerName: "secret.example",
			RootCAs:    e.pool,
			NextProtos: []string{"h3"},
		},
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			m := h3TestSeq.Add(1)
			clientPC := e.vnet.newConn(fmt.Sprintf("10.0.2.%d:40000", m))
			transport := &quic.Transport{Conn: clientPC}
			ua, err := net.ResolveUDPAddr("udp", serverAddr)
			if err != nil {
				return nil, err
			}
			return transport.Dial(ctx, ua, tlsCfg, cfg)
		},
	}
	t.Cleanup(func() { tr.Close() })
	return tr
}

func h3Request(t *testing.T, tr *http3.Transport, method, path string, body io.Reader, auth string) *http.Response {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, method, "https://secret.example"+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Proxy-Authorization", auth)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("h3 %s %s: %v", method, path, err)
	}
	return resp
}

// 未认证 GET / 应回伪装站 Home Media Center，且协议确为 HTTP/3。
func TestH3UnauthDecoy(t *testing.T) {
	e := setupEnv(t)
	tr := startH3TestClient(t, e)

	resp := h3Request(t, tr, http.MethodGet, "/", nil, "")
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d want 200", resp.StatusCode)
	}
	if resp.Proto != "HTTP/3.0" || resp.ProtoMajor != 3 {
		t.Fatalf("proto %q (major %d) want HTTP/3.0", resp.Proto, resp.ProtoMajor)
	}
	if !strings.Contains(string(body), "Home Media Center") {
		t.Fatalf("body %d bytes, want decoy Home Media Center", len(body))
	}
	if got := resp.Header.Get("Server"); got != "nginx/1.18.0" {
		t.Fatalf("Server %q want nginx/1.18.0", got)
	}
	t.Logf("h3 unauth GET / -> %s 200 decoy (%d bytes)", resp.Proto, len(body))

	// 未知路径伪装 404（与 TCP 一致）
	resp2 := h3Request(t, tr, http.MethodGet, "/no-such-page", nil, "")
	defer resp2.Body.Close()
	body2, _ := io.ReadAll(resp2.Body)
	if resp2.StatusCode != http.StatusNotFound || !strings.Contains(string(body2), "404 Not Found") {
		t.Fatalf("unknown path: status %d body %q", resp2.StatusCode, body2)
	}
	t.Logf("h3 unauth GET /no-such-page -> 404 decoy")
}

// 错密码 POST /evo 应回伪装 404，不暴露端点（与 TCP 一致）。
func TestH3WrongPassEvoDecoy(t *testing.T) {
	e := setupEnv(t)
	tr := startH3TestClient(t, e)

	for _, tc := range []struct{ name, auth string }{
		{"no-auth", ""},
		{"wrong-pass", basicAuth(testUser, "wrongpass")},
	} {
		resp := h3Request(t, tr, http.MethodPost, "/evo", strings.NewReader(""), tc.auth)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: status %d want 404 decoy", tc.name, resp.StatusCode)
		}
		if !strings.Contains(string(body), "404 Not Found") {
			t.Fatalf("%s: body %q want decoy 404", tc.name, body)
		}
		t.Logf("h3 %s POST /evo -> decoy 404", tc.name)
	}
}

// h3TunnelConn 把 http3 客户端的请求体管道（写）+ 响应体（读）
// 拼成 net.Conn，供 yamux.Client / raw relay 测试用。
type h3TunnelConn struct {
	resp *http.Response
	w    *io.PipeWriter
}

func (c *h3TunnelConn) Read(b []byte) (int, error)  { return c.resp.Body.Read(b) }
func (c *h3TunnelConn) Write(b []byte) (int, error) { return c.w.Write(b) }
func (c *h3TunnelConn) Close() error {
	c.w.Close()
	return c.resp.Body.Close()
}
func (c *h3TunnelConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *h3TunnelConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (c *h3TunnelConn) SetDeadline(time.Time) error      { return nil }
func (c *h3TunnelConn) SetReadDeadline(time.Time) error  { return nil }
func (c *h3TunnelConn) SetWriteDeadline(time.Time) error { return nil }

// dialH3Tunnel 发带正确认证的隧道请求（POST /evo、POST /udp、
// CONNECT），回 200 后返回字节流连接。CONNECT 时 path 传目标
// authority（host:port），其余传路径。
func dialH3Tunnel(t *testing.T, tr *http3.Transport, method, path string) *h3TunnelConn {
	t.Helper()
	pr, pw := io.Pipe()
	var req *http.Request
	var err error
	if method == http.MethodConnect {
		req, err = http.NewRequest(method, "https://"+path, pr)
		if err == nil {
			req.Host = path
		}
	} else {
		req, err = http.NewRequest(method, "https://secret.example"+path, pr)
	}
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Proxy-Authorization", basicAuth(testUser, testPass))
	type result struct {
		resp *http.Response
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := tr.RoundTrip(req)
		done <- result{resp, err}
	}()
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("h3 %s %s: %v", method, path, res.err)
		}
		if res.resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(res.resp.Body)
			res.resp.Body.Close()
			t.Fatalf("h3 %s %s: status %d body %q want 200", method, path, res.resp.StatusCode, body)
		}
		return &h3TunnelConn{resp: res.resp, w: pw}
	case <-time.After(15 * time.Second):
		t.Fatalf("h3 %s %s: timeout waiting response header", method, path)
		return nil
	}
}

// 正确认证 POST /evo：整条 h3 流转 yamux，type1 TCP 流回显。
func TestH3EvoYamuxEcho(t *testing.T) {
	e := setupEnv(t)
	tr := startH3TestClient(t, e)

	conn := dialH3Tunnel(t, tr, http.MethodPost, "/evo")
	session, err := yamux.Client(conn, yamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	stream, err := session.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	payload := []byte("hello-h3-yamux")
	echoOverStream(t, stream, e.echoAddr, payload)
	t.Logf("h3 POST /evo yamux type1 TCP echo %d bytes ok", len(payload))

	// type2 UDP 帧流同样走 yamux（与 TCP 版 /evo 一致）
	ustream, err := session.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer ustream.Close()
	if err := mxevo.WriteUDPStreamHeader(ustream); err != nil {
		t.Fatal(err)
	}
	ip, port := e.udpTarget(t)
	uPayload := []byte("udp-over-h3-yamux")
	ustream.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := ustream.Write(buildUDPFrame(21, ip, port, uPayload)); err != nil {
		t.Fatal(err)
	}
	sid, _, _, got, err := readUDPFrame(ustream, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sid != 21 || string(got) != string(uPayload) {
		t.Fatalf("udp reply sid=%d payload=%q", sid, got)
	}
	t.Logf("h3 yamux type2 UDP echo ok sid=%d", sid)
}

// 正确认证 CONNECT over h3：200 后 raw relay 回显（不写
// HTTP/1.1 状态行，隧道字节原样透传）。
func TestH3ConnectEcho(t *testing.T) {
	e := setupEnv(t)
	tr := startH3TestClient(t, e)

	conn := dialH3Tunnel(t, tr, http.MethodConnect, e.echoAddr)
	defer conn.Close()
	msg := []byte("hello-h3-connect")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	readDone := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(conn, got)
		readDone <- err
	}()
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("h3 CONNECT echo timeout")
	}
	if string(got) != string(msg) {
		t.Fatalf("echo %q want %q", got, msg)
	}
	t.Logf("h3 CONNECT raw relay echo %d bytes ok", len(msg))
}

// 正确认证 POST /udp over h3：整条 h3 流跑 UDP 帧循环。
func TestH3UDPEcho(t *testing.T) {
	e := setupEnv(t)
	tr := startH3TestClient(t, e)

	conn := dialH3Tunnel(t, tr, http.MethodPost, "/udp")
	defer conn.Close()
	ip, port := e.udpTarget(t)
	payload := []byte("udp-over-h3")
	if _, err := conn.Write(buildUDPFrame(31, ip, port, payload)); err != nil {
		t.Fatal(err)
	}
	type frame struct {
		sid     uint32
		payload []byte
		err     error
	}
	done := make(chan frame, 1)
	go func() {
		sid, _, _, got, err := readUDPFrame(conn, nil)
		done <- frame{sid, got, err}
	}()
	select {
	case f := <-done:
		if f.err != nil {
			t.Fatal(f.err)
		}
		if f.sid != 31 || string(f.payload) != string(payload) {
			t.Fatalf("udp reply sid=%d payload=%q", f.sid, f.payload)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("h3 /udp echo timeout")
	}
	t.Logf("h3 POST /udp frame echo ok sid=31")
}

// Alt-Svc：h3 启用时 TCP 响应带 h3=":<port>"; ma=2592000，
// 未启用时不带。
func TestAltSvcHeader(t *testing.T) {
	e := setupEnv(t)

	getHead := func() string {
		conn := e.dialTLS(t, nil)
		defer conn.Close()
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: secret.example\r\nConnection: close\r\n\r\n")
		head, rest := readHTTPHead(t, conn)
		io.ReadAll(rest)
		return head
	}

	// 未启用（默认 -h3-listen 空）：无 Alt-Svc
	if head := getHead(); strings.Contains(head, "Alt-Svc") {
		t.Fatalf("h3 disabled but Alt-Svc present: %q", head)
	}

	old := *h3ListenAddr
	*h3ListenAddr = ":443"
	t.Cleanup(func() { *h3ListenAddr = old })
	head := getHead()
	if !strings.Contains(head, `Alt-Svc: h3=":443"; ma=2592000`) {
		t.Fatalf("head %q want Alt-Svc h3=\":443\"; ma=2592000", head)
	}
	t.Logf("TCP GET / with h3 enabled -> Alt-Svc: h3=\":443\"; ma=2592000")

	// 非默认端口按 -h3-listen 宣告
	*h3ListenAddr = ":8443"
	if head := getHead(); !strings.Contains(head, `Alt-Svc: h3=":8443"; ma=2592000`) {
		t.Fatalf("head %q want Alt-Svc h3=\":8443\"", head)
	}
	t.Logf("TCP GET / with -h3-listen :8443 -> Alt-Svc: h3=\":8443\"; ma=2592000")
}
