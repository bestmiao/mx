package vlessplus

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// --- helpers ---

func echoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return ln.Addr().String()
}

// destSite is a fake camouflage target: a TLS site for dest.test
// serving a marker body. Returns its address and certificate DER.
func destSite(t *testing.T) (string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "dest.test"},
		DNSNames:     []string{"dest.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				br := bufio.NewReader(conn)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				body := "DEST-SITE"
				fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}()
		}
	}()
	return ln.Addr().String(), der
}

type testEnv struct {
	cfg    ClientConfig
	server *Server
	priv   string
	pub    string
	uuid   string
	sid    string
	dest   string
}

func startTestServer(t *testing.T, tweak func(*ServerConfig)) testEnv {
	t.Helper()
	dest, _ := destSite(t)
	priv, pub := GenerateRealityKeypair()
	uuid := GenerateUUID().String()
	sid := GenerateShortID()
	scfg := ServerConfig{
		ListenAddr:   "127.0.0.1:0",
		UUIDs:        []string{uuid},
		PrivateKey:   priv,
		ShortIDs:     []string{sid},
		Dest:         dest,
		ServerNames:  []string{"dest.test"},
		AllowPrivate: true,
	}
	if tweak != nil {
		tweak(&scfg)
	}
	srv := NewServer(scfg)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	_, portStr, _ := net.SplitHostPort(srv.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return testEnv{
		cfg: ClientConfig{
			Host: "127.0.0.1", Port: port, UUID: uuid,
			PublicKey: pub, ShortID: sid, SNI: "dest.test",
			Timeout: 5 * time.Second,
		},
		server: srv, priv: priv, pub: pub, uuid: uuid, sid: sid, dest: dest,
	}
}

func echoRoundtrip(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != msg {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
}

// --- unit tests ---

func TestAuthToken(t *testing.T) {
	shared := make([]byte, 32)
	random := make([]byte, 32)
	rand.Read(shared)
	rand.Read(random)
	sid, _ := ParseShortID("0123456789abcdef")
	now := time.Now()
	token := sealAuthToken(shared, random, sid, now)
	if len(token) != 32 {
		t.Fatalf("token len %d, want 32 (session ID size)", len(token))
	}
	gotSID, ts, err := openAuthToken(shared, random, token)
	if err != nil || gotSID != sid || ts.Unix() != now.Unix() {
		t.Fatalf("open = %v %v %v", gotSID, ts, err)
	}
	// Wrong secret / tampered token / wrong random all fail.
	other := make([]byte, 32)
	rand.Read(other)
	if _, _, err := openAuthToken(other, random, token); err == nil {
		t.Fatal("wrong secret accepted")
	}
	token[0] ^= 1
	if _, _, err := openAuthToken(shared, random, token); err == nil {
		t.Fatal("tampered token accepted")
	}
	// Replay + timestamp window.
	rc := NewReplayCache()
	good := sealAuthToken(shared, random, sid, now)
	if err := rc.Check(good, now); err != nil {
		t.Fatal(err)
	}
	if err := rc.Check(good, now); err != ErrReplay {
		t.Fatalf("replay err = %v", err)
	}
	if err := rc.Check(sealAuthToken(shared, random, sid, now.Add(-time.Hour)), now.Add(-time.Hour)); err == nil {
		t.Fatal("stale timestamp accepted")
	}
}

func TestKeysUUIDShortID(t *testing.T) {
	priv, pub := GenerateRealityKeypair()
	if _, err := ParseRealityPrivateKey(priv); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRealityPublicKey(pub); err != nil {
		t.Fatal(err)
	}
	if len(pub) != 43 {
		t.Fatalf("public key len %d, want 43 (raw-url b64 of 32 bytes)", len(pub))
	}
	u := GenerateUUID()
	parsed, err := ParseUUID(u.String())
	if err != nil || parsed != u {
		t.Fatalf("uuid roundtrip %v %v", parsed, err)
	}
	sid, err := ParseShortID("abcd")
	if err != nil || sid.String() != "abcd" || sid[0] != 0xab || sid[2] != 0 {
		t.Fatalf("short id %v %v", sid, err)
	}
	if _, err := ParseShortID("abc"); err == nil {
		t.Fatal("odd-length short ID accepted")
	}
	if _, err := ParseShortID("00112233445566778899"); err == nil {
		t.Fatal("overlong short ID accepted")
	}
}

func TestLinkRoundtripAndRejects(t *testing.T) {
	_, pub := GenerateRealityKeypair()
	cfg := ClientConfig{
		Host: "example.com", Port: 443, UUID: GenerateUUID().String(),
		PublicKey: pub, ShortID: "0123abcd", SNI: "sni.example.net",
		Fingerprint: "firefox",
	}
	link := cfg.Link("node 1")
	got, name, err := ParseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if name != "node 1" || got.Host != cfg.Host || got.Port != 443 ||
		got.UUID != cfg.UUID || got.PublicKey != pub || got.ShortID != cfg.ShortID ||
		got.SNI != cfg.SNI || got.Fingerprint != "firefox" {
		t.Fatalf("roundtrip mismatch: %+v name=%q link=%s", got, name, link)
	}
	// flow=xtls-rprx-vision is accepted (vision not implemented;
	// ordinary mux/classic mode) and preserved.
	flowCfg, _, err := ParseLink("vless://" + cfg.UUID + "@example.com:443?security=reality&flow=xtls-rprx-vision&pbk=" + pub)
	if err != nil || flowCfg.Flow != "xtls-rprx-vision" {
		t.Fatalf("flow link = %+v %v", flowCfg, err)
	}
	for _, bad := range []string{
		"vless://" + cfg.UUID + "@example.com:443?security=tls&pbk=" + pub,
		"vless://" + cfg.UUID + "@example.com:443?security=reality&type=ws&pbk=" + pub,
		"vless://" + cfg.UUID + "@example.com:443?security=reality&flow=xtls-rprx-direct&pbk=" + pub,
		"vless://" + cfg.UUID + "@example.com:443?security=reality&encryption=mlkem768x25519plus&pbk=" + pub,
		"vless://" + cfg.UUID + "@example.com:443?security=reality", // no pbk
		"vless://not-a-uuid@example.com:443?security=reality&pbk=" + pub,
		"ss://" + cfg.UUID + "@example.com:443?security=reality&pbk=" + pub,
	} {
		if _, _, err := ParseLink(bad); err == nil {
			t.Fatalf("bad link accepted: %s", bad)
		}
	}
}

func TestVLESSHeaderCodec(t *testing.T) {
	uuid := GenerateUUID()
	for _, tc := range []struct {
		cmd    byte
		target string
	}{
		{cmdTCP, "example.com:443"},
		{cmdUDP, "8.8.8.8:53"},
		{cmdTCP, "[2001:db8::1]:8443"},
	} {
		r, w := net.Pipe()
		go func() {
			writeVLESSRequest(w, uuid, tc.cmd, tc.target)
			writeVLESSResponse(w)
		}()
		gotUUID, cmd, target, err := readVLESSRequest(r)
		if err != nil || gotUUID != uuid || cmd != tc.cmd || target != tc.target {
			t.Fatalf("header = %v %d %s %v, want %d %s", gotUUID, cmd, target, err, tc.cmd, tc.target)
		}
		if err := readVLESSResponse(r); err != nil {
			t.Fatal(err)
		}
		r.Close()
		w.Close()
	}
}

// --- end-to-end ---

func TestEndToEndTCP(t *testing.T) {
	env := startTestServer(t, nil)
	echo := echoTCP(t)
	conn, err := NewClient(env.cfg).Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echoRoundtrip(t, conn, "hello vlessplus")
	// Larger payload across many TLS records.
	bigMsg := strings.Repeat("0123456789abcdef", 16384) // 256 KiB
	go conn.Write([]byte(bigMsg))
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, len(bigMsg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != bigMsg {
		t.Fatal("large echo mismatch")
	}
}

func TestFingerprints(t *testing.T) {
	env := startTestServer(t, nil)
	echo := echoTCP(t)
	for _, fp := range []string{"chrome", "firefox", "safari", "ios", "edge", "randomized"} {
		cfg := env.cfg
		cfg.Fingerprint = fp
		conn, err := NewClient(cfg).Dial(echo)
		if err != nil {
			t.Fatalf("fp=%s: %v", fp, err)
		}
		echoRoundtrip(t, conn, "fp="+fp)
		conn.Close()
	}
}

func TestProberSeesDestSite(t *testing.T) {
	dest, destDER := destSite(t)
	priv, pub := GenerateRealityKeypair()
	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0", UUIDs: []string{GenerateUUID().String()},
		PrivateKey: priv, ShortIDs: []string{GenerateShortID()},
		Dest: dest, ServerNames: []string{"dest.test"}, AllowPrivate: true,
	})
	_ = pub
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	serverAddr := srv.Addr().String()

	// A plain browser-style TLS client (no auth token) must land on
	// the dest site and see dest's real certificate.
	tlsConn, err := tls.Dial("tcp", serverAddr, &tls.Config{
		ServerName: "dest.test", InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	peer := tlsConn.ConnectionState().PeerCertificates
	if len(peer) == 0 || string(peer[0].Raw) != string(destDER) {
		t.Fatal("prober did not see dest certificate")
	}
	fmt.Fprintf(tlsConn, "GET / HTTP/1.1\r\nHost: dest.test\r\nConnection: close\r\n\r\n")
	body, err := io.ReadAll(tlsConn)
	tlsConn.Close()
	if err != nil || !strings.Contains(string(body), "DEST-SITE") {
		t.Fatalf("prober body = %q err=%v", body, err)
	}

	// Same through an HTTP client pointed at the node port.
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: "dest.test", InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", serverAddr)
		},
	}
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://dest.test/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "DEST-SITE" {
		t.Fatalf("http prober body = %q", b)
	}
}

func TestWrongCredentialsFallBack(t *testing.T) {
	env := startTestServer(t, nil)
	echo := echoTCP(t)

	_, otherPub := GenerateRealityKeypair()
	cases := map[string]func(*ClientConfig){
		"wrong public key": func(c *ClientConfig) { c.PublicKey = otherPub },
		"wrong short id":   func(c *ClientConfig) { c.ShortID = GenerateShortID() },
		"wrong sni":        func(c *ClientConfig) { c.SNI = "other.test" },
		"wrong uuid":       func(c *ClientConfig) { c.UUID = GenerateUUID().String() },
	}
	for name, tweak := range cases {
		cfg := env.cfg
		tweak(&cfg)
		conn, err := NewClient(cfg).Dial(echo)
		if err == nil {
			conn.Close()
			t.Fatalf("%s: dial unexpectedly succeeded", name)
		}
		t.Logf("%s rejected: %v", name, err)
	}
}

func TestPrivateTargetBlocked(t *testing.T) {
	env := startTestServer(t, func(c *ServerConfig) { c.AllowPrivate = false })
	echo := echoTCP(t)
	conn, err := NewClient(env.cfg).Dial(echo)
	if err == nil {
		conn.Close()
		t.Fatal("private target dial succeeded with AllowPrivate=false")
	}
}

// fakePacketConn is an in-memory UDP echo socket for environments
// where real UDP sockets are forbidden (this sandbox).
type fakePacketConn struct {
	replies chan fakeReply
	closed  chan struct{}
}

type fakeReply struct {
	data []byte
	src  net.Addr
}

func newFakePacketConn() *fakePacketConn {
	return &fakePacketConn{replies: make(chan fakeReply, 16), closed: make(chan struct{})}
}

func (f *fakePacketConn) Write(p []byte) (int, error) {
	select {
	case <-f.closed:
		return 0, net.ErrClosed
	default:
	}
	f.replies <- fakeReply{data: append([]byte("echo:"), p...), src: &net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53}}
	return len(p), nil
}

func (f *fakePacketConn) Read(p []byte) (int, error) {
	select {
	case r := <-f.replies:
		return copy(p, r.data), nil
	case <-f.closed:
		return 0, net.ErrClosed
	}
}

func (f *fakePacketConn) Close() error {
	select {
	case <-f.closed:
	default:
		close(f.closed)
	}
	return nil
}

func (f *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-f.closed:
		return 0, net.ErrClosed
	default:
	}
	f.replies <- fakeReply{data: append([]byte("echo:"), p...), src: addr}
	return len(p), nil
}

func (f *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case r := <-f.replies:
		return copy(p, r.data), r.src, nil
	case <-f.closed:
		return 0, nil, net.ErrClosed
	}
}

func (f *fakePacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (f *fakePacketConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (f *fakePacketConn) SetDeadline(time.Time) error      { return nil }
func (f *fakePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakePacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestEndToEndUDP(t *testing.T) {
	env := startTestServer(t, func(c *ServerConfig) {
		c.dialUDP = func(target string) (net.Conn, error) {
			return newFakePacketConn(), nil
		}
		c.listenUDP = func() (net.PacketConn, error) {
			return newFakePacketConn(), nil
		}
	})
	udp, err := NewClient(env.cfg).DialUDP("8.8.8.8:53")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	for _, msg := range []string{"dns-query-1", strings.Repeat("x", 4096)} {
		if err := udp.Send([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		udp.SetReadDeadline(time.Now().Add(5 * time.Second))
		got, err := udp.Recv()
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "echo:"+msg {
			t.Fatalf("udp echo mismatch (len %d)", len(got))
		}
	}
}

// TestRealUDPIfAllowed exercises a real UDP socket when the
// environment permits one; the sandbox forbids UDP, so it skips.
func TestRealUDPIfAllowed(t *testing.T) {
	echoConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("real UDP unavailable here: %v", err)
	}
	defer echoConn.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := echoConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			echoConn.WriteToUDP(buf[:n], addr)
		}
	}()
	// Probe plain loopback UDP first: this sandbox accepts UDP
	// sockets and delivers datagrams one way but drops replies, so
	// a real-socket round trip cannot be verified here.
	probe, err := net.DialUDP("udp", nil, echoConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Skipf("real UDP unavailable here: %v", err)
	}
	probe.SetDeadline(time.Now().Add(500 * time.Millisecond))
	probe.Write([]byte("probe"))
	if _, err := probe.Read(make([]byte, 16)); err != nil {
		probe.Close()
		t.Skipf("real UDP does not round-trip in this environment: %v", err)
	}
	probe.Close()

	env := startTestServer(t, nil)
	udp, err := NewClient(env.cfg).DialUDP(echoConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if err := udp.Send([]byte("real-udp")); err != nil {
		t.Fatal(err)
	}
	udp.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := udp.Recv()
	if err != nil || string(got) != "real-udp" {
		t.Fatalf("real udp echo = %q %v", got, err)
	}
}

func TestSOCKS5TCP(t *testing.T) {
	env := startTestServer(t, nil)
	echo := echoTCP(t)
	ln, err := NewClient(env.cfg).ListenSOCKS5("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte{5, 1, 0})
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[1] != 0 {
		t.Fatalf("socks greeting %v %v", resp, err)
	}
	host, portStr, _ := net.SplitHostPort(echo)
	port, _ := strconv.Atoi(portStr)
	req := []byte{5, 1, 0, 1}
	req = append(req, net.ParseIP(host).To4()...)
	req = append(req, byte(port>>8), byte(port))
	conn.Write(req)
	head := make([]byte, 10)
	if _, err := io.ReadFull(conn, head); err != nil || head[1] != 0 {
		t.Fatalf("socks connect reply %v %v", head, err)
	}
	echoRoundtrip(t, conn, "via socks5")
}

func TestClientHelloCarriesAuth(t *testing.T) {
	env := startTestServer(t, nil)
	clientRaw, serverRaw := net.Pipe()
	done := make(chan error, 1)
	go func() {
		_, err := dialReality(context.Background(), clientRaw, env.cfg, "dest.test")
		done <- err
	}()
	serverRaw.SetReadDeadline(time.Now().Add(5 * time.Second))
	record, err := readFirstRecord(serverRaw)
	if err != nil {
		t.Fatal(err)
	}
	hello, err := parseClientHello(record)
	if err != nil {
		t.Fatal(err)
	}
	if hello.sni != "dest.test" || len(hello.sessionID) != 32 || len(hello.x25519Share) != 32 {
		t.Fatalf("hello sni=%q sidLen=%d shareLen=%d", hello.sni, len(hello.sessionID), len(hello.x25519Share))
	}
	if _, _, ok := env.server.authenticate(record); !ok {
		t.Fatal("server rejected a genuine client hello")
	}
	// Same hello again: replay cache must reject it.
	if _, _, ok := env.server.authenticate(record); ok {
		t.Fatal("replayed client hello accepted")
	}
	serverRaw.Close()
	clientRaw.Close()
	<-done
}

// --- own-domain camouflage (dest=Domain:443, SNI=Domain) ---

func TestOwnDomainDefaults(t *testing.T) {
	priv, pub := GenerateRealityKeypair()
	uuid := GenerateUUID().String()
	srv := NewServer(ServerConfig{
		ListenAddr: ":8443", Domain: "px.example.org",
		UUIDs: []string{uuid}, PrivateKey: priv,
	})
	if srv.Dest() != "px.example.org:443" {
		t.Fatalf("default dest = %q, want px.example.org:443", srv.Dest())
	}
	if names := srv.ServerNames(); len(names) != 1 || names[0] != "px.example.org" {
		t.Fatalf("default server names = %v, want [px.example.org]", names)
	}
	if DefaultDest("px.example.org") != "px.example.org:443" {
		t.Fatalf("DefaultDest mismatch")
	}
	// Explicit dest/SNI still win over the own-domain default.
	srv = NewServer(ServerConfig{
		ListenAddr: ":8443", Domain: "px.example.org",
		UUIDs: []string{uuid}, PrivateKey: priv,
		Dest: "other.example.net:443", ServerNames: []string{"other.example.net"},
	})
	if srv.Dest() != "other.example.net:443" || srv.ServerNames()[0] != "other.example.net" {
		t.Fatalf("explicit dest/sni overridden: %q %v", srv.Dest(), srv.ServerNames())
	}
	// Link: sni defaults to host (own domain), port stays the VLESS port.
	cfg := ClientConfig{Host: "px.example.org", Port: 8443, UUID: uuid,
		PublicKey: pub, ShortID: "0123abcd"}
	link := cfg.Link("node1")
	if !strings.Contains(link, "@px.example.org:8443?") ||
		!strings.Contains(link, "sni=px.example.org") {
		t.Fatalf("link does not carry own-domain sni: %s", link)
	}
	got, _, err := ParseLink(link)
	if err != nil || got.SNI != "px.example.org" || got.Host != "px.example.org" || got.Port != 8443 {
		t.Fatalf("parsed link mismatch: %+v err=%v", got, err)
	}
}

func TestDestLoopRejected(t *testing.T) {
	priv, _ := GenerateRealityKeypair()
	uuid := GenerateUUID().String()
	// The own-domain trap: VLESS on 443 + dest=Domain:443 splices
	// probes back into itself forever; Start must refuse.
	for _, cfg := range []ServerConfig{
		{ListenAddr: "127.0.0.1:443", Domain: "px.example.org",
			UUIDs: []string{uuid}, PrivateKey: priv, ShortIDs: []string{GenerateShortID()}},
		{ListenAddr: "127.0.0.1:8443", Domain: "px.example.org",
			UUIDs: []string{uuid}, PrivateKey: priv, ShortIDs: []string{GenerateShortID()}, Dest: "px.example.org:8443"},
		{ListenAddr: "127.0.0.1:8443",
			UUIDs: []string{uuid}, PrivateKey: priv, ShortIDs: []string{GenerateShortID()}, Dest: "127.0.0.1:8443"},
		{ListenAddr: "127.0.0.1:8443",
			UUIDs: []string{uuid}, PrivateKey: priv, ShortIDs: []string{GenerateShortID()}, Dest: "localhost:8443"},
	} {
		srv := NewServer(cfg)
		if err := srv.Start(); err == nil {
			srv.Close()
			t.Fatalf("loop dest accepted: listen=%s dest=%s", cfg.ListenAddr, srv.Dest())
		} else if !strings.Contains(err.Error(), "loop") {
			t.Fatalf("unexpected error for listen=%s dest=%s: %v", cfg.ListenAddr, srv.Dest(), err)
		}
	}
	// Normal own-domain layout (PX 443, VLESS 8443) and classic
	// external same-port dest both start fine. Use :0-style ports via
	// a free port to avoid clashing with anything on this machine.
	for _, cfg := range []ServerConfig{
		{ListenAddr: "127.0.0.1:0", Domain: "px.example.org",
			UUIDs: []string{uuid}, PrivateKey: priv, ShortIDs: []string{GenerateShortID()}},
	} {
		srv := NewServer(cfg)
		if err := srv.Start(); err != nil {
			t.Fatalf("own-domain layout rejected: %v", err)
		}
		srv.Close()
	}
}

// Own-domain end to end: the "PX site" is destSite (real cert for the
// domain), VLESS sits on another port with Domain set and only the
// dest address overridden to reach the test site. A prober with
// SNI=domain sees the PX site's certificate and page; a real client
// with SNI=domain nodes.
func TestOwnDomainEndToEnd(t *testing.T) {
	dest, destDER := destSite(t) // stands in for PX on 443, cert for dest.test
	priv, pub := GenerateRealityKeypair()
	uuid := GenerateUUID().String()
	sid := GenerateShortID()
	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0", Domain: "dest.test",
		UUIDs: []string{uuid}, PrivateKey: priv, ShortIDs: []string{sid},
		Dest: dest, AllowPrivate: true, // dest addr only; SNI defaults to Domain
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	if names := srv.ServerNames(); len(names) != 1 || names[0] != "dest.test" {
		t.Fatalf("server names = %v, want [dest.test]", names)
	}
	_, portStr, _ := net.SplitHostPort(srv.Addr().String())
	port, _ := strconv.Atoi(portStr)

	// Prober: plain browser TLS, SNI=own domain -> PX site cert+page.
	raw, err := net.DialTimeout("tcp", srv.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tlsConn := tls.Client(raw, &tls.Config{ServerName: "dest.test", InsecureSkipVerify: true})
	tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("prober handshake: %v", err)
	}
	peer := tlsConn.ConnectionState().PeerCertificates
	if len(peer) == 0 || string(peer[0].Raw) != string(destDER) {
		t.Fatal("prober did not see PX-site certificate")
	}
	fmt.Fprintf(tlsConn, "GET / HTTP/1.1\r\nHost: dest.test\r\nConnection: close\r\n\r\n")
	body, err := io.ReadAll(tlsConn)
	tlsConn.Close()
	if err != nil || !strings.Contains(string(body), "DEST-SITE") {
		t.Fatalf("prober body = %q err=%v", body, err)
	}

	// Real client: SNI defaults to host; here host is loopback for the
	// test, so set SNI=domain explicitly as the generated link does.
	echo := echoTCP(t)
	client := NewClient(ClientConfig{
		Host: "127.0.0.1", Port: port, UUID: uuid,
		PublicKey: pub, ShortID: sid, SNI: "dest.test", Timeout: 5 * time.Second,
	})
	conn, err := client.Dial(echo)
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	defer conn.Close()
	echoRoundtrip(t, conn, "own-domain-ok")
}

func TestPingEcho(t *testing.T) {
	env := startTestServer(t, nil)
	rtt, err := NewClient(env.cfg).PingContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rtt <= 0 || rtt > 5*time.Second {
		t.Fatalf("ping rtt = %v", rtt)
	}
}
