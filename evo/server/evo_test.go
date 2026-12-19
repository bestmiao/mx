package httpsserver

// 本地集成测试（沙箱 loopback）：自签证书起 evo 服务端，验证旧
// CONNECT、/evo yamux 多流、QUIC TCP/datagram、
// TLS 1.2 旧客户端、未认证伪装站。

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"

	"mxevo"
)

const (
	testUser = "miao"
	testPass = "testpass123"
)

type testEnv struct {
	tlsAddr   string
	quicAddr  string // 虚拟网络里的 QUIC 服务端地址（见 vnet 说明）
	echoAddr  string // TCP echo
	udpAddr   string // UDP echo 目标（帧里填的目标地址）
	pool      *x509.CertPool
	serverTLS *tls.Config
	vnet      *vnet
	clientSeq int
}

var (
	envOnce sync.Once
	env     *testEnv
	envErr  error
)

func setupEnv(t *testing.T) *testEnv {
	t.Helper()
	envOnce.Do(func() { env, envErr = startEnv() })
	if envErr != nil {
		t.Fatal(envErr)
	}
	return env
}

func startEnv() (*testEnv, error) {
	nodeUser, nodePass = testUser, testPass
	sem = make(chan struct{}, 256)
	*allowPrivate = true
	*evoEnabled = true

	// 自签证书（兼作根），SAN 含 secret.example
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "secret.example"},
		DNSNames:              []string{"secret.example"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	pool := x509.NewCertPool()
	parsed, _ := x509.ParseCertificate(der)
	pool.AddCert(parsed)

	tlsCfg := serverTLSConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return cert, nil
	})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: http.HandlerFunc(handler), TLSConfig: tlsCfg}
	go srv.Serve(ln)

	// 沙箱 seccomp 拦截 UDP sendmsg/sendto（operation not permitted，
	// 见 TestSandboxRealUDPProbe 的实测），真实 QUIC/UDP 发不出包。
	// 因此测试里 QUIC 跑在内存虚拟 PacketConn 网络上（quic.Transport
	// 注入），UDP session 用既有 udpListenPacket 注入点换成回声假
	// socket；协议/帧/认证/datagram 逻辑全是真实代码路径，只有
	// 最底层的 UDP 收发被替换。生产路径 startQUICListener 不受影响。
	udpListenPacket = func() (net.PacketConn, error) {
		return &fakeEchoPacketConn{inbox: make(chan vPacket, 64), closed: make(chan struct{})}, nil
	}
	vn := newVnet()
	serverPC := vn.newConn("10.0.0.1:9443")
	// 与生产 startQUICListener 一致：QUIC 全部走混淆包装，
	// 凭据取 nodeUser/nodePass（上面已设为 testUser/testPass）。
	transport := &quic.Transport{Conn: mxevo.NewObfsPacketConn(serverPC, nodeUser, nodePass)}
	qln, err := transport.Listen(quicServerTLSConfig(tlsCfg), quicServerConfig())
	if err != nil {
		return nil, fmt.Errorf("quic listen (virtual): %w", err)
	}
	go serveQUIC(qln)

	// TCP echo
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()

	return &testEnv{
		tlsAddr:   ln.Addr().String(),
		quicAddr:  "10.0.0.1:9443",
		echoAddr:  echoLn.Addr().String(),
		udpAddr:   "127.0.0.1:54321", // 假回声 socket 不真发，目标仅作帧地址
		pool:      pool,
		serverTLS: tlsCfg,
		vnet:      vn,
	}, nil
}

func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func (e *testEnv) dialTLS(t *testing.T, cfg *tls.Config) *tls.Conn {
	t.Helper()
	if cfg == nil {
		cfg = &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", e.tlsAddr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	return conn
}

// readHTTPHead 读到 \r\n\r\n，返回状态行/头与剩余缓冲连接
func readHTTPHead(t *testing.T, conn net.Conn) (string, net.Conn) {
	t.Helper()
	br := bufio.NewReader(conn)
	var head strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read head: %v (got %q)", err, head.String())
		}
		head.WriteString(line)
		if line == "\r\n" {
			break
		}
	}
	var rest net.Conn = conn
	if br.Buffered() > 0 {
		rest = &bufferedConn{Conn: conn, r: br}
	}
	return head.String(), rest
}

func TestOldConnectStillWorks(t *testing.T) {
	e := setupEnv(t)
	conn := e.dialTLS(t, nil)
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n",
		e.echoAddr, e.echoAddr, basicAuth(testUser, testPass))
	head, rest := readHTTPHead(t, conn)
	if !strings.Contains(head, "200") {
		t.Fatalf("CONNECT head: %q", head)
	}
	msg := []byte("hello-connect")
	rest.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(rest, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo %q want %q", got, msg)
	}
	t.Logf("CONNECT ok, echo %d bytes", len(msg))
}

func TestUnauthEvoSeesDecoy(t *testing.T) {
	e := setupEnv(t)
	for _, tc := range []struct {
		name string
		auth string
	}{
		{"no-auth", ""},
		{"wrong-pass", basicAuth(testUser, "wrongpass")},
	} {
		conn := e.dialTLS(t, nil)
		authLine := ""
		if tc.auth != "" {
			authLine = "Proxy-Authorization: " + tc.auth + "\r\n"
		}
		fmt.Fprintf(conn, "POST /evo HTTP/1.1\r\nHost: secret.example\r\n%sContent-Length: 0\r\nConnection: close\r\n\r\n", authLine)
		head, rest := readHTTPHead(t, conn)
		body, _ := io.ReadAll(rest)
		conn.Close()
		if !strings.Contains(head, "404") {
			t.Fatalf("%s: head %q want 404 decoy", tc.name, head)
		}
		if !strings.Contains(head, "nginx/1.18.0") {
			t.Fatalf("%s: head %q want nginx decoy header", tc.name, head)
		}
		if !strings.Contains(string(body), "404 Not Found") {
			t.Fatalf("%s: body %q want decoy 404", tc.name, body)
		}
		t.Logf("%s /evo -> decoy 404 (%d body bytes)", tc.name, len(body))
	}
	// 伪装站首页仍在
	conn := e.dialTLS(t, nil)
	defer conn.Close()
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: secret.example\r\nConnection: close\r\n\r\n")
	head, rest := readHTTPHead(t, conn)
	body, _ := io.ReadAll(rest)
	if !strings.Contains(head, "200") || !strings.Contains(string(body), "Home Media Center") {
		t.Fatalf("decoy home: head %q body %d bytes", head, len(body))
	}
}

// dialEvo 建立 /evo yamux 会话
func (e *testEnv) dialEvo(t *testing.T) *yamux.Session {
	t.Helper()
	conn := e.dialTLS(t, nil)
	fmt.Fprintf(conn, "POST /evo HTTP/1.1\r\nHost: secret.example\r\nProxy-Authorization: %s\r\nContent-Length: 0\r\n\r\n",
		basicAuth(testUser, testPass))
	head, rest := readHTTPHead(t, conn)
	if !strings.Contains(head, "200") {
		t.Fatalf("/evo head: %q", head)
	}
	rest.SetDeadline(time.Time{})
	session, err := yamux.Client(rest, yamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	return session
}

func echoOverStream(t *testing.T, stream net.Conn, echoAddr string, payload []byte) {
	t.Helper()
	host, portStr, _ := net.SplitHostPort(echoAddr)
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	if err := mxevo.WriteTCPStreamHeader(stream, host, uint16(port)); err != nil {
		t.Fatal(err)
	}
	stream.SetDeadline(time.Now().Add(15 * time.Second))
	var status [1]byte
	if _, err := io.ReadFull(stream, status[:]); err != nil {
		t.Fatal(err)
	}
	if status[0] != 0 {
		t.Fatalf("tcp stream status %d want 0", status[0])
	}
	if _, err := stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %d bytes want %d", len(got), len(payload))
	}
}

func TestEvoMuxConcurrentStreams(t *testing.T) {
	e := setupEnv(t)
	session := e.dialEvo(t)
	defer session.Close()

	const streams = 16
	const size = 8192
	var wg sync.WaitGroup
	errs := make(chan error, streams)
	start := time.Now()
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			stream, err := session.OpenStream()
			if err != nil {
				errs <- err
				return
			}
			defer stream.Close()
			payload := bytes.Repeat([]byte{byte(i)}, size)
			host, portStr, _ := net.SplitHostPort(e.echoAddr)
			var port int
			fmt.Sscanf(portStr, "%d", &port)
			if err := mxevo.WriteTCPStreamHeader(stream, host, uint16(port)); err != nil {
				errs <- err
				return
			}
			stream.SetDeadline(time.Now().Add(15 * time.Second))
			var status [1]byte
			if _, err := io.ReadFull(stream, status[:]); err != nil {
				errs <- err
				return
			}
			if status[0] != 0 {
				errs <- fmt.Errorf("stream %d status %d", i, status[0])
				return
			}
			// 边写边读，避免窗口堵死
			go stream.Write(payload)
			got := make([]byte, size)
			if _, err := io.ReadFull(stream, got); err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, payload) {
				errs <- fmt.Errorf("stream %d echo mismatch", i)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	t.Logf("%d concurrent yamux streams x %d bytes echo ok in %s", streams, size, time.Since(start))
}

// buildUDPFrame 组既有格式 UDP 帧（IPv4 目标）
func buildUDPFrame(sid uint32, ip net.IP, port uint16, payload []byte) []byte {
	ip4 := ip.To4()
	frame := make([]byte, 4+1+4+2+2+len(payload))
	binary.BigEndian.PutUint32(frame[0:4], sid)
	frame[4] = 1
	copy(frame[5:9], ip4)
	binary.BigEndian.PutUint16(frame[9:11], port)
	binary.BigEndian.PutUint16(frame[11:13], uint16(len(payload)))
	copy(frame[13:], payload)
	return frame
}

func (e *testEnv) udpTarget(t *testing.T) (net.IP, uint16) {
	t.Helper()
	host, portStr, _ := net.SplitHostPort(e.udpAddr)
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	return net.ParseIP(host), uint16(port)
}

func TestEvoUDPStream(t *testing.T) {
	e := setupEnv(t)
	session := e.dialEvo(t)
	defer session.Close()
	stream, err := session.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := mxevo.WriteUDPStreamHeader(stream); err != nil {
		t.Fatal(err)
	}
	ip, port := e.udpTarget(t)
	payload := []byte("udp-over-yamux")
	stream.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := stream.Write(buildUDPFrame(42, ip, port, payload)); err != nil {
		t.Fatal(err)
	}
	sid, host, rport, got, err := readUDPFrame(stream, nil)
	if err != nil {
		t.Fatalf("read udp reply frame: %v", err)
	}
	if sid != 42 || !bytes.Equal(got, payload) {
		t.Fatalf("reply sid=%d payload=%q", sid, got)
	}
	t.Logf("type2 UDP stream echo ok: sid=%d src=%s:%d payload=%q", sid, host, rport, got)
}

// ---------- QUIC ----------

// tryDialQUIC 以 wrap 包装客户端 PacketConn 后拨号（wrap 为 nil
// 即明文 QUIC）；混淆凭据由 wrap 闭包决定。
func (e *testEnv) tryDialQUIC(wrap func(net.PacketConn) net.PacketConn, timeout time.Duration) (*quic.Conn, error) {
	tlsCfg := &tls.Config{
		ServerName: "secret.example",
		RootCAs:    e.pool,
		NextProtos: []string{"px-evo"},
	}
	e.clientSeq++
	var clientPC net.PacketConn = e.vnet.newConn(fmt.Sprintf("10.0.1.%d:40000", e.clientSeq))
	if wrap != nil {
		clientPC = wrap(clientPC)
	}
	transport := &quic.Transport{Conn: clientPC}
	serverAddr, _ := net.ResolveUDPAddr("udp", e.quicAddr)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return transport.Dial(ctx, serverAddr, tlsCfg, &quic.Config{EnableDatagrams: true})
}

func (e *testEnv) dialQUIC(t *testing.T) *quic.Conn {
	t.Helper()
	conn, err := e.tryDialQUIC(func(pc net.PacketConn) net.PacketConn {
		return mxevo.NewObfsPacketConn(pc, testUser, testPass)
	}, 10*time.Second)
	if err != nil {
		t.Fatalf("quic dial (virtual net): %v", err)
	}
	return conn
}

func quicAuth(t *testing.T, conn *quic.Conn, user, pass string) byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := mxevo.WriteAuthStreamHeader(stream, user, pass); err != nil {
		t.Fatal(err)
	}
	stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	var status [1]byte
	if _, err := io.ReadFull(stream, status[:]); err != nil {
		t.Fatalf("read auth status: %v", err)
	}
	return status[0]
}

func TestQUIC(t *testing.T) {
	e := setupEnv(t)
	conn := e.dialQUIC(t)
	defer conn.CloseWithError(0, "")

	// 未认证 datagram 应被丢弃
	ip, port := e.udpTarget(t)
	prePayload := []byte("pre-auth-should-drop")
	if err := conn.SendDatagram(buildUDPFrame(7, ip, port, prePayload)); err != nil {
		t.Fatalf("send pre-auth datagram: %v", err)
	}
	time.Sleep(300 * time.Millisecond)

	if status := quicAuth(t, conn, testUser, testPass); status != 0 {
		t.Fatalf("quic auth status %d want 0", status)
	}

	// 认证后短暂等待：不应收到未认证那包的回包
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	data, err := conn.ReceiveDatagram(ctx)
	cancel()
	if err == nil {
		t.Fatalf("received datagram reply for pre-auth packet: %q", data)
	}
	t.Logf("pre-auth datagram dropped (receive timed out as expected)")

	// TCP 流
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	stream, err := conn.OpenStreamSync(ctx2)
	cancel2()
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("quic-tcp!"), 512)
	// quic.Stream 不是 net.Conn，手动走流头+echo
	host, portStr, _ := net.SplitHostPort(e.echoAddr)
	var eport int
	fmt.Sscanf(portStr, "%d", &eport)
	if err := mxevo.WriteTCPStreamHeader(stream, host, uint16(eport)); err != nil {
		t.Fatal(err)
	}
	stream.SetDeadline(time.Now().Add(10 * time.Second))
	var status [1]byte
	if _, err := io.ReadFull(stream, status[:]); err != nil {
		t.Fatal(err)
	}
	if status[0] != 0 {
		t.Fatalf("quic tcp status %d want 0", status[0])
	}
	go stream.Write(payload)
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("quic tcp echo mismatch")
	}
	stream.Close()
	t.Logf("QUIC TCP stream echo %d bytes ok", len(payload))

	// datagram UDP
	dgPayload := []byte("udp-over-quic-datagram")
	if err := conn.SendDatagram(buildUDPFrame(9, ip, port, dgPayload)); err != nil {
		t.Fatalf("send datagram: %v", err)
	}
	ctx3, cancel3 := context.WithTimeout(context.Background(), 10*time.Second)
	data, err = conn.ReceiveDatagram(ctx3)
	cancel3()
	if err != nil {
		t.Fatalf("receive datagram: %v", err)
	}
	sid, rhost, rport, rpayload, err := readUDPFrame(bytes.NewReader(data), nil)
	if err != nil {
		t.Fatal(err)
	}
	if sid != 9 || !bytes.Equal(rpayload, dgPayload) {
		t.Fatalf("datagram reply sid=%d payload=%q", sid, rpayload)
	}
	t.Logf("QUIC datagram UDP echo ok: sid=%d src=%s:%d payload=%q frame=%d bytes",
		sid, rhost, rport, rpayload, len(data))

	// type2 UDP 帧流（QUIC stream 版）
	ctx4, cancel4 := context.WithTimeout(context.Background(), 10*time.Second)
	ustream, err := conn.OpenStreamSync(ctx4)
	cancel4()
	if err != nil {
		t.Fatal(err)
	}
	defer ustream.Close()
	if err := mxevo.WriteUDPStreamHeader(ustream); err != nil {
		t.Fatal(err)
	}
	ustream.SetDeadline(time.Now().Add(10 * time.Second))
	uPayload := []byte("udp-over-quic-stream")
	if _, err := ustream.Write(buildUDPFrame(11, ip, port, uPayload)); err != nil {
		t.Fatal(err)
	}
	sid, _, _, rpayload, err = readUDPFrame(ustream, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sid != 11 || !bytes.Equal(rpayload, uPayload) {
		t.Fatalf("quic udp stream reply sid=%d payload=%q", sid, rpayload)
	}
	t.Logf("QUIC type2 UDP stream echo ok: sid=%d payload=%q", sid, rpayload)
}

func TestQUICWrongAuth(t *testing.T) {
	e := setupEnv(t)
	conn := e.dialQUIC(t)
	defer conn.CloseWithError(0, "")
	if status := quicAuth(t, conn, testUser, "wrongpass"); status != 1 {
		t.Fatalf("wrong auth status %d want 1", status)
	}
	// 服务端应已关连接：再开流/收 datagram 应失败
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := conn.ReceiveDatagram(ctx); err == nil {
		t.Fatal("connection still open after wrong auth")
	}
	t.Logf("QUIC wrong auth -> status 1 and connection closed")
}

// TestQUICObfsRejectsPlaintextAndWrongKey：明文 QUIC（旧客户端）
// 与错密码混淆探针都应被静默丢弃——握手超时、无任何回应；且
// 探针不触发防爆破封禁，之后正确混淆照常连通。
func TestQUICObfsRejectsPlaintextAndWrongKey(t *testing.T) {
	e := setupEnv(t)

	if conn, err := e.tryDialQUIC(nil, 1500*time.Millisecond); err == nil {
		conn.CloseWithError(0, "")
		t.Fatal("plaintext QUIC dial succeeded against obfs server")
	} else {
		t.Logf("plaintext QUIC silently dropped: %v", err)
	}

	wrongKey := func(pc net.PacketConn) net.PacketConn {
		return mxevo.NewObfsPacketConn(pc, testUser, "wrongpass")
	}
	if conn, err := e.tryDialQUIC(wrongKey, 1500*time.Millisecond); err == nil {
		conn.CloseWithError(0, "")
		t.Fatal("wrong-key obfs QUIC dial succeeded")
	} else {
		t.Logf("wrong-key obfs QUIC silently dropped: %v", err)
	}

	conn := e.dialQUIC(t)
	defer conn.CloseWithError(0, "")
	if status := quicAuth(t, conn, testUser, testPass); status != 0 {
		t.Fatalf("quic auth after probes status %d want 0", status)
	}
	t.Logf("correct obfs QUIC still connects after probes")
}

func TestParseQuicPortRange(t *testing.T) {
	valid := []struct {
		in       string
		min, max int
	}{
		{"30000-30099", 30000, 30099},
		{"30000", 30000, 30000},
		{" 8443 - 8444 ", 8443, 8444},
		{"1-1000", 1, 1000},
		{"65535", 65535, 65535},
	}
	for _, tc := range valid {
		min, max, err := parseQuicPortRange(tc.in)
		if err != nil || min != tc.min || max != tc.max {
			t.Errorf("parseQuicPortRange(%q) = %d,%d,%v want %d,%d,nil",
				tc.in, min, max, err, tc.min, tc.max)
		}
	}
	// 默认值与 mxevo 常量一致
	if min, max, err := parseQuicPortRange(*quicPorts); err != nil ||
		min != mxevo.QuicHopPortMin || max != mxevo.QuicHopPortMax {
		t.Errorf("default -quic-ports %q = %d,%d,%v want %d,%d,nil",
			*quicPorts, min, max, err, mxevo.QuicHopPortMin, mxevo.QuicHopPortMax)
	}
	for _, in := range []string{"", "abc", "0", "65536", "30099-30000", "1-1001", "30000-", "-30000", "1-2-3"} {
		if _, _, err := parseQuicPortRange(in); err == nil {
			t.Errorf("parseQuicPortRange(%q) succeeded, want error", in)
		}
	}
}

// ---------- TLS 1.2 旧客户端 ----------

func TestTLS12ClientStillConnects(t *testing.T) {
	e := setupEnv(t)
	// 服务端 MinVersion 未设（默认下限 TLS 1.2）；旧 TLS1.2 客户端应照常连
	cfg := &tls.Config{
		ServerName: "secret.example",
		RootCAs:    e.pool,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	}
	conn := e.dialTLS(t, cfg)
	defer conn.Close()
	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS12 {
		t.Fatalf("version %#x want TLS1.2", state.Version)
	}
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: secret.example\r\nConnection: close\r\n\r\n")
	head, rest := readHTTPHead(t, conn)
	body, _ := io.ReadAll(rest)
	if !strings.Contains(head, "200") || !strings.Contains(string(body), "Home Media Center") {
		t.Fatalf("TLS1.2 decoy: head %q", head)
	}
	t.Logf("TLS1.2 client connected; decoy 200 ok")
}

// ---------- 沙箱虚拟 UDP 网络（sendmsg 被 seccomp 拦时的替代） ----------

type vPacket struct {
	data []byte
	src  net.Addr
}

type vnet struct {
	mu    sync.Mutex
	conns map[string]*vPacketConn
}

func newVnet() *vnet { return &vnet{conns: map[string]*vPacketConn{}} }

func (vn *vnet) newConn(addr string) *vPacketConn {
	ua, _ := net.ResolveUDPAddr("udp", addr)
	c := &vPacketConn{vn: vn, addr: ua, inbox: make(chan vPacket, 1024), closed: make(chan struct{})}
	vn.mu.Lock()
	vn.conns[addr] = c
	vn.mu.Unlock()
	return c
}

type vPacketConn struct {
	vn     *vnet
	addr   *net.UDPAddr
	inbox  chan vPacket
	closed chan struct{}
	once   sync.Once
	mu     sync.Mutex
	rdead  time.Time
}

func (c *vPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		dead := c.rdead
		c.mu.Unlock()
		wait := 20 * time.Millisecond
		if !dead.IsZero() {
			if d := time.Until(dead); d <= 0 {
				return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: errTimeout{}}
			} else if d < wait {
				wait = d
			}
		}
		select {
		case pkt := <-c.inbox:
			return copy(b, pkt.data), pkt.src, nil
		case <-c.closed:
			return 0, nil, net.ErrClosed
		case <-time.After(wait):
		}
	}
}

type errTimeout struct{}

func (errTimeout) Error() string   { return "i/o timeout" }
func (errTimeout) Timeout() bool   { return true }
func (errTimeout) Temporary() bool { return true }

func (c *vPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.vn.mu.Lock()
	dst := c.vn.conns[addr.String()]
	c.vn.mu.Unlock()
	if dst == nil {
		return len(b), nil // 无人接收，丢弃（UDP 语义）
	}
	data := make([]byte, len(b))
	copy(data, b)
	select {
	case dst.inbox <- vPacket{data: data, src: c.addr}:
	default: // 队列满丢弃
	}
	return len(b), nil
}

func (c *vPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
func (c *vPacketConn) LocalAddr() net.Addr { return c.addr }
func (c *vPacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}
func (c *vPacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdead = t
	c.mu.Unlock()
	return nil
}
func (c *vPacketConn) SetWriteDeadline(time.Time) error { return nil }

// fakeEchoPacketConn 模拟 UDP echo 目标：WriteTo 的包以目标地址为
// 来源原样回 ReadFrom（经 udpListenPacket 注入点替换真实 socket）。
type fakeEchoPacketConn struct {
	inbox  chan vPacket
	closed chan struct{}
	once   sync.Once
}

func (c *fakeEchoPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case pkt := <-c.inbox:
		return copy(b, pkt.data), pkt.src, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}
func (c *fakeEchoPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	data := make([]byte, len(b))
	copy(data, b)
	select {
	case c.inbox <- vPacket{data: data, src: addr}:
	case <-c.closed:
		return 0, net.ErrClosed
	}
	return len(b), nil
}
func (c *fakeEchoPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
func (c *fakeEchoPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0}
}
func (c *fakeEchoPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *fakeEchoPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakeEchoPacketConn) SetWriteDeadline(time.Time) error { return nil }

// TestSandboxRealUDPProbe 如实探针：真实 loopback UDP 与真实 QUIC
// DialAddr 在本沙箱是否可用。被拦只记录不判失败（逻辑已由虚拟
// 网络验证）；若某天沙箱放行，这里会真连一遍并要求认证成功。
func TestSandboxRealUDPProbe(t *testing.T) {
	e := setupEnv(t)
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Logf("real UDP listen failed: %v", err)
		return
	}
	defer udpConn.Close()
	dst, _ := net.ResolveUDPAddr("udp", udpConn.LocalAddr().String())
	if _, err := udpConn.WriteTo([]byte("probe"), dst); err != nil {
		t.Logf("REAL UDP BLOCKED in sandbox: WriteTo loopback: %v", err)
	} else {
		t.Logf("real UDP loopback WriteTo ok")
	}

	qln, err := startQUICListener("127.0.0.1:0", e.serverTLS)
	if err != nil {
		t.Logf("real QUIC listen failed: %v", err)
		return
	}
	defer qln.Close()
	go serveQUIC(qln)
	// 服务端已走混淆，客户端同样包装后拨号（明文会被静默丢弃）。
	clientPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Logf("real UDP client listen failed: %v", err)
		return
	}
	defer clientPC.Close()
	transport := &quic.Transport{Conn: mxevo.NewObfsPacketConn(clientPC, testUser, testPass)}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := transport.Dial(ctx, qln.Addr(), &tls.Config{
		ServerName: "secret.example", RootCAs: e.pool, NextProtos: []string{"px-evo"},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Logf("REAL QUIC BLOCKED in sandbox: DialAddr %s: %v", qln.Addr(), err)
		return
	}
	defer conn.CloseWithError(0, "")
	if status := quicAuth(t, conn, testUser, testPass); status != 0 {
		t.Fatalf("real QUIC auth status %d", status)
	}
	t.Logf("real QUIC over loopback UDP works, auth ok")
}
