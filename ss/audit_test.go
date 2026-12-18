package ss

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// startServerWith starts a server like startTestServer but
// returns it, with srvMut applied before Start (so tests can
// inject lookupIP / caps without racing server goroutines).
func startServerWith(t *testing.T, psk []byte, allowPrivate bool,
	srvMut func(*Server)) (*Server, int) {
	t.Helper()
	cert, key := selfSigned(t)
	tcpPort := freePort(t)
	srv := NewServer(ServerConfig{PSK: psk,
		TCPAddr:  net.JoinHostPort("127.0.0.1", strconv.Itoa(tcpPort)),
		CertFile: cert, KeyFile: key, AllowPrivate: allowPrivate})
	if srvMut != nil {
		srvMut(srv)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv, tcpPort
}

func writeCertPair(t *testing.T, dir string, serial int64) (certFile, keyFile string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func bumpMtime(t *testing.T, when time.Time, files ...string) {
	t.Helper()
	for _, f := range files {
		if err := os.Chtimes(f, when, when); err != nil {
			t.Fatal(err)
		}
	}
}

// --- 2) SSRF: reserved ranges, validated-IP return, rebinding ---

func TestCheckTargetBlocksReserved(t *testing.T) {
	srv := NewServer(ServerConfig{PSK: testPSK(t)})
	blocked := []string{
		"0.0.0.1", "0.255.255.255", // 0/8
		"10.0.0.1", "100.64.0.1", "100.127.255.255", // private + CGNAT
		"127.0.0.1", "169.254.169.254", "172.16.0.1", "172.31.255.255",
		"192.0.0.1", "192.0.2.1", "192.88.99.1", "192.168.1.1",
		"198.18.0.1", "198.19.255.255", // benchmarking 198.18/15
		"198.51.100.1", "203.0.113.1", // documentation
		"224.0.0.1", "239.255.255.255", // multicast
		"240.0.0.1", "255.255.255.255", // reserved 240/4 + broadcast
		"::", "::1", "fe80::1", "fc00::1", "fd00::1", "ff02::1",
		"64:ff9b::a9fe:a9fe", "64:ff9b:1::1", // NAT64 embedding
		"100::1", "2001::1", "2001:2::1", "2001:db8::1",
		"2001:10::1", "2001:20::1", "2002:7f00:1::1",
		"3fff::1", "5f00::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
	}
	for _, ip := range blocked {
		target := net.JoinHostPort(ip, "443")
		if ips, _, err := srv.checkTarget(target); err == nil {
			t.Errorf("checkTarget(%s) = %v, want blocked", target, ips)
		}
	}
	allowed := map[string]string{
		"8.8.8.8": "8.8.8.8", "1.1.1.1": "1.1.1.1",
		"93.184.216.34":        "93.184.216.34",
		"2606:4700:4700::1111": "2606:4700:4700::1111",
		"::ffff:8.8.8.8":       "8.8.8.8", // v4-mapped public judged as v4
	}
	for ip, want := range allowed {
		ips, port, err := srv.checkTarget(net.JoinHostPort(ip, "443"))
		if err != nil || len(ips) != 1 || ips[0].String() != want || port != 443 {
			t.Errorf("checkTarget(%s) = %v,%d,%v want [%s],443", ip, ips, port, err, want)
		}
	}
	// AllowPrivate (tests) still returns the IP to dial.
	priv := NewServer(ServerConfig{PSK: testPSK(t), AllowPrivate: true})
	if ips, _, err := priv.checkTarget("127.0.0.1:9"); err != nil ||
		len(ips) != 1 || ips[0].String() != "127.0.0.1" {
		t.Fatalf("AllowPrivate checkTarget = %v, %v", ips, err)
	}
	if _, _, err := srv.checkTarget(":443"); err == nil {
		t.Fatal("empty host accepted")
	}
	if _, _, err := srv.checkTarget("8.8.8.8:99999"); err == nil {
		t.Fatal("bad port accepted")
	}
}

func TestCheckTargetResolvesOnceNoRebinding(t *testing.T) {
	srv := NewServer(ServerConfig{PSK: testPSK(t)})
	var calls atomic.Int64
	srv.lookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
		if calls.Add(1) == 1 {
			return []net.IP{net.ParseIP("8.8.8.8")}, nil
		}
		// A second resolution (the rebinding attempt) would
		// hand back a private address; callers dial the IP
		// returned here, so it must never be asked for.
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	ips, port, err := srv.checkTarget("rebind.test:443")
	if err != nil || len(ips) != 1 || ips[0].String() != "8.8.8.8" || port != 443 {
		t.Fatalf("checkTarget = %v,%d,%v", ips, port, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("lookup called %d times, want 1", calls.Load())
	}
	// Mixed public+private answer: whole target rejected.
	srv.lookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("10.0.0.1")}, nil
	}
	if _, _, err := srv.checkTarget("mixed.test:443"); err == nil {
		t.Fatal("mixed public/private answer accepted")
	}
}

// Mux and classic dials go to the validated IP: example.test
// does not resolve publicly, so echo only works if the server
// dials the IP checkTarget returned.
func TestDialUsesValidatedIP(t *testing.T) {
	psk := testPSK(t)
	echo := echoTCP(t)
	_, echoPort, _ := net.SplitHostPort(echo)
	var lookups atomic.Int64
	_, tcpPort := startServerWith(t, psk, true, func(srv *Server) {
		srv.lookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
			lookups.Add(1)
			if host != "example.test" {
				return nil, fmt.Errorf("unexpected lookup %q", host)
			}
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
	})
	for _, classic := range []bool{false, true} {
		client := NewClient(ClientConfig{PSK: psk, Host: "127.0.0.1",
			Port: tcpPort, Insecure: true})
		if classic {
			client.muxRetryAt = time.Now().Add(time.Hour)
		}
		conn, err := client.Dial("example.test:" + echoPort)
		if err != nil {
			t.Fatalf("classic=%v dial: %v", classic, err)
		}
		msg := []byte("validated-ip")
		conn.Write(msg)
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil || !bytes.Equal(buf, msg) {
			t.Fatalf("classic=%v echo %q err=%v", classic, buf, err)
		}
		conn.Close()
		client.Close()
	}
	if lookups.Load() < 2 {
		t.Fatalf("lookups = %d, want mux+classic", lookups.Load())
	}
}

func TestReservedTargetRefusedFast(t *testing.T) {
	psk := testPSK(t)
	_, tcpPort := startServerWith(t, psk, false, nil)
	client := NewClient(ClientConfig{PSK: psk, Host: "127.0.0.1",
		Port: tcpPort, Insecure: true})
	defer client.Close()
	start := time.Now()
	if _, err := client.Dial("198.18.0.5:443"); err == nil {
		t.Fatal("benchmarking-range target connected")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("blocked target took %v (dial attempted?)", elapsed)
	}
	// UDP to a link-local metadata address: no session created.
	srv := NewServer(ServerConfig{PSK: psk})
	listen, clientAddr := fakeUDPClient(t)
	sendServerUDP(t, srv, listen, clientAddr, psk, 7, 1,
		"169.254.169.254:80", []byte("x"))
	srv.mu.Lock()
	n := len(srv.udpSess)
	srv.mu.Unlock()
	if n != 0 {
		t.Fatalf("udp sessions = %d, want 0 for blocked target", n)
	}
}

// --- 3) certificate hot reload ---

func TestCertHotReload(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeCertPair(t, dir, 1)
	reloader := &certReloader{certFile: certFile, keyFile: keyFile}
	cert1, err := reloader.getCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	// Renewed pair on disk: next handshake must serve it.
	writeCertPair(t, dir, 2)
	bumpMtime(t, time.Now().Add(3*time.Second), certFile, keyFile)
	cert2, err := reloader.getCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(cert1.Certificate[0], cert2.Certificate[0]) {
		t.Fatal("certificate not reloaded after mtime change")
	}
	// Corrupt replacement: keep serving the old pair.
	os.WriteFile(certFile, []byte("garbage"), 0o644)
	bumpMtime(t, time.Now().Add(6*time.Second), certFile, keyFile)
	cert3, err := reloader.getCertificate(nil)
	if err != nil || !bytes.Equal(cert3.Certificate[0], cert2.Certificate[0]) {
		t.Fatalf("corrupt reload: cert changed or err=%v", err)
	}
	// Files gone (mid-rename): still the old pair, no error.
	os.Remove(certFile)
	os.Remove(keyFile)
	cert4, err := reloader.getCertificate(nil)
	if err != nil || !bytes.Equal(cert4.Certificate[0], cert2.Certificate[0]) {
		t.Fatalf("missing files: cert changed or err=%v", err)
	}
}

func TestCertHotReloadIntegration(t *testing.T) {
	psk := testPSK(t)
	dir := t.TempDir()
	certFile, keyFile := writeCertPair(t, dir, 1)
	tcpPort := freePort(t)
	srv := NewServer(ServerConfig{PSK: psk,
		TCPAddr:  net.JoinHostPort("127.0.0.1", strconv.Itoa(tcpPort)),
		CertFile: certFile, KeyFile: keyFile, AllowPrivate: true})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	serial := func() int64 {
		conn, err := tls.Dial("tcp",
			net.JoinHostPort("127.0.0.1", strconv.Itoa(tcpPort)),
			&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
	}
	if got := serial(); got != 1 {
		t.Fatalf("initial serial = %d, want 1", got)
	}
	writeCertPair(t, dir, 2)
	bumpMtime(t, time.Now().Add(3*time.Second), certFile, keyFile)
	if got := serial(); got != 2 {
		t.Fatalf("after renewal serial = %d, want 2 (no restart)", got)
	}
}

// --- 4) decoy failure path must not block ---

func TestDecoyFailureImmediateAndHTTPRouting(t *testing.T) {
	psk := testPSK(t)
	_, tcpPort := startServerWith(t, psk, true, nil)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(tcpPort))
	dial := func() *tls.Conn {
		conn, err := tls.Dial("tcp", addr,
			&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	// Wrong-PSK garbage, then silence: the decoy must come
	// back immediately, not after a blocking drain read.
	conn := dial()
	start := time.Now()
	conn.Write(bytes.Repeat([]byte("x"), 100))
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := io.ReadAll(conn)
	elapsed := time.Since(start)
	conn.Close()
	if err != nil {
		t.Fatalf("decoy read: %v after %v", err, elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("decoy took %v, want immediate", elapsed)
	}
	if !strings.Contains(string(resp), "200 OK") ||
		!strings.Contains(string(resp), "Home Media Center") {
		t.Fatalf("decoy not served: %q", resp)
	}
	// HTTP routing still honours method/path.
	for _, tc := range []struct{ req, want string }{
		{"GET /nope HTTP/1.1\r\nHost: localhost\r\n\r\n", "404 Not Found"},
		{"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
			"getElementById('err').style.display='block'"},
		{"GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n", "200 OK"},
	} {
		conn := dial()
		conn.Write([]byte(tc.req))
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		resp, err := io.ReadAll(conn)
		conn.Close()
		if err != nil || !strings.Contains(string(resp), tc.want) {
			t.Fatalf("req %q: resp %q err=%v, want %q", tc.req, resp, err, tc.want)
		}
	}
}

// --- 6) anti-bruteforce: no ban extension, map cleanup ---

func TestBanNotExtendedAndCleanup(t *testing.T) {
	srv := NewServer(ServerConfig{PSK: testPSK(t)})
	now := time.Unix(1700000000, 0)
	srv.now = func() time.Time { return now }
	ip := "203.0.113.9"
	for i := 0; i < banThreshold-1; i++ {
		srv.authFailure(ip)
	}
	if srv.banned(ip) {
		t.Fatal("banned below threshold")
	}
	srv.authFailure(ip)
	if !srv.banned(ip) {
		t.Fatal("not banned at threshold")
	}
	// Failures during the ban must not extend it.
	now = now.Add(30 * time.Minute)
	for i := 0; i < 20; i++ {
		srv.authFailure(ip)
	}
	now = now.Add(29 * time.Minute)
	if !srv.banned(ip) {
		t.Fatal("ban ended early")
	}
	now = now.Add(2 * time.Minute) // 61m after the ban started
	if srv.banned(ip) {
		t.Fatal("ban was extended by failures during the ban")
	}
	// Fresh slate after expiry.
	srv.authFailure(ip)
	if srv.banned(ip) {
		t.Fatal("single failure after ban expiry re-banned")
	}
	// Success clears accumulated failures.
	ip2 := "203.0.113.10"
	for i := 0; i < banThreshold-1; i++ {
		srv.authFailure(ip2)
	}
	srv.authSuccess(ip2)
	for i := 0; i < banThreshold-1; i++ {
		srv.authFailure(ip2)
	}
	if srv.banned(ip2) {
		t.Fatal("failures before a success still counted")
	}

	// Map cleanup: stale failures and expired bans are swept.
	srv2 := NewServer(ServerConfig{PSK: testPSK(t)})
	now2 := time.Unix(1700000000, 0)
	srv2.now = func() time.Time { return now2 }
	srv2.authFailure("198.51.100.1")
	srv2.authFailure("198.51.100.2")
	for i := 0; i < banThreshold; i++ {
		srv2.authFailure("198.51.100.3")
	}
	now2 = now2.Add(banDuration + time.Minute)
	srv2.authFailure("198.51.100.4") // triggers the sweep
	srv2.mu.Lock()
	defer srv2.mu.Unlock()
	if len(srv2.fails) != 1 {
		t.Fatalf("fails map = %v entries, want only the fresh one", len(srv2.fails))
	}
	if _, ok := srv2.fails["198.51.100.4"]; !ok {
		t.Fatal("fresh failure record swept away")
	}
}

// --- 1) UDP reply nonce: random epoch start, shared counter ---

func TestReplyCounterRandomEpochStart(t *testing.T) {
	srv := NewServer(ServerConfig{PSK: testPSK(t)})
	epoch := time.Unix(1700000000, 0)
	srv.now = func() time.Time { return epoch }
	srv.randRead = func(b []byte) (int, error) {
		copy(b, []byte{0xde, 0xad, 0xbe, 0xef})
		return len(b), nil
	}
	ctr, err := srv.newReplyCounter()
	if err != nil {
		t.Fatal(err)
	}
	srv.now = time.Now // epoch was only for the counter base
	want := uint64(epoch.Unix())<<32 | 0xdeadbeef
	if got := ctr.next.Load(); got != want {
		t.Fatalf("counter start = %#x, want %#x", got, want)
	}
	if got := ctr.next.Add(1); got != want+1 {
		t.Fatalf("first reply id = %#x, want %#x", got, want+1)
	}
	// A later epoch starts above the earlier one even with a
	// tiny random half, so the client replay window accepts.
	epoch = epoch.Add(2 * time.Minute)
	srv.randRead = func(b []byte) (int, error) {
		copy(b, []byte{0, 0, 0, 1})
		return len(b), nil
	}
	ctr2, err := srv.newReplyCounter()
	if err != nil {
		t.Fatal(err)
	}
	if ctr2.next.Load() <= ctr.next.Load() {
		t.Fatalf("later epoch start %#x not above earlier %#x",
			ctr2.next.Load(), ctr.next.Load())
	}
	// Random failure is fatal, never a predictable start.
	srv.randRead = func([]byte) (int, error) { return 0, errors.New("no entropy") }
	if _, err := srv.newReplyCounter(); err == nil {
		t.Fatal("rand failure accepted for reply counter")
	}
}

func TestClientSessionIDRandFailure(t *testing.T) {
	client := NewClient(ClientConfig{PSK: testPSK(t), Host: "localhost",
		ServerIP: "127.0.0.1", Port: 9443})
	client.randRead = func([]byte) (int, error) { return 0, errors.New("no entropy") }
	if _, err := client.DialUDP(); err == nil ||
		!strings.Contains(err.Error(), "session id") {
		t.Fatalf("DialUDP with failing rand: err=%v", err)
	}
	// Zero draw is redrawn, not used as the session ID.
	var draws atomic.Int64
	client.randRead = func(b []byte) (int, error) {
		if draws.Add(1) > 1 {
			b[len(b)-1] = 42
		}
		return len(b), nil
	}
	udp, err := client.DialUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if udp.sessionID != 42 {
		t.Fatalf("sessionID = %d, want 42 after zero redraw", udp.sessionID)
	}
}

// --- 5) UDP session cap / LRU, DNS outside lock, lastSeen ---

func fakeUDPClient(t *testing.T) (*net.UDPConn, *net.UDPAddr) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn, conn.LocalAddr().(*net.UDPAddr)
}

func sendServerUDP(t *testing.T, srv *Server, listen *net.UDPConn,
	clientAddr *net.UDPAddr, psk []byte, sessionID, packetID uint64,
	target string, payload []byte) {
	t.Helper()
	wire, err := SealUDP(psk, &UDPPacket{SessionID: sessionID,
		PacketID: packetID, Target: target, Payload: payload}, false)
	if err != nil {
		t.Fatal(err)
	}
	srv.handleUDP(listen, clientAddr, wire)
}

func closeUDPSessions(srv *Server) {
	srv.mu.Lock()
	var sess []*udpSession
	for _, s := range srv.udpSess {
		sess = append(sess, s)
	}
	srv.mu.Unlock()
	for _, s := range sess {
		s.target.Close()
	}
}

func TestUDPSharedReplyCounterCapAndLRU(t *testing.T) {
	if maxUDPSessions != 1024 {
		t.Fatalf("maxUDPSessions = %d, want 1024", maxUDPSessions)
	}
	psk := testPSK(t)
	srv := NewServer(ServerConfig{PSK: psk, AllowPrivate: true})
	srv.udpSessionCap = 2
	defer closeUDPSessions(srv)
	listen, clientAddr := fakeUDPClient(t)
	echo1, echo2, echo3 := echoUDP(t), echoUDP(t), echoUDP(t)
	key := func(target string) string {
		return clientAddr.String() + "|" + target
	}
	sendServerUDP(t, srv, listen, clientAddr, psk, 42, 1, echo1, []byte("one"))
	sendServerUDP(t, srv, listen, clientAddr, psk, 42, 2, echo2, []byte("two"))

	srv.mu.Lock()
	s1, s2 := srv.udpSess[key(echo1)], srv.udpSess[key(echo2)]
	srv.mu.Unlock()
	if s1 == nil || s2 == nil {
		t.Fatal("sessions not created")
	}
	// One client session, two targets: reply IDs come from a
	// single shared counter (no nonce reuse across targets),
	// starting at the random epoch base, not at 1.
	if s1.replyCtr != s2.replyCtr {
		t.Fatal("per-target sessions do not share the reply counter")
	}
	if s1.replyCtr.next.Load() < 1<<32 {
		t.Fatalf("reply counter start %#x looks like a plain 1-based counter",
			s1.replyCtr.next.Load())
	}
	// (Reply packet IDs themselves are checked in
	// TestUDPReplyLoopIDsFromSharedCounter: this sandbox
	// blocks the UDP data plane, so no echo replies arrive.)

	// lastSeen tracks client packets (atomically).
	s1.lastSeen.Store(1)
	sendServerUDP(t, srv, listen, clientAddr, psk, 42, 3, echo1, []byte("again"))
	if s1.lastSeen.Load() <= 1 {
		t.Fatal("lastSeen not updated on client packet")
	}

	// Cap: a third target evicts the least-recently-used
	// session (echo2), table stays at the cap.
	s2.lastSeen.Store(1)
	s1.lastSeen.Store(time.Now().UnixNano())
	sendServerUDP(t, srv, listen, clientAddr, psk, 42, 4, echo3, []byte("three"))
	srv.mu.Lock()
	n := len(srv.udpSess)
	_, has1 := srv.udpSess[key(echo1)]
	_, has2 := srv.udpSess[key(echo2)]
	_, has3 := srv.udpSess[key(echo3)]
	srv.mu.Unlock()
	if n != 2 || !has1 || has2 || !has3 {
		t.Fatalf("after cap eviction: n=%d echo1=%v echo2=%v echo3=%v",
			n, has1, has2, has3)
	}
	// Counter refs are released when sessions end.
	closeUDPSessions(srv)
	deadline := time.Now().Add(3 * time.Second)
	for {
		srv.mu.Lock()
		left := len(srv.udpReply)
		srv.mu.Unlock()
		if left == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("udpReply counters leaked: %d left", left)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestUDPDNSOutsideGlobalLock(t *testing.T) {
	psk := testPSK(t)
	srv := NewServer(ServerConfig{PSK: psk, AllowPrivate: true})
	defer closeUDPSessions(srv)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	srv.lookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
		once.Do(func() { close(entered) })
		<-release
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	echo := echoUDP(t)
	_, echoPort, _ := net.SplitHostPort(echo)
	listen, clientAddr := fakeUDPClient(t)
	wire, err := SealUDP(psk, &UDPPacket{SessionID: 9, PacketID: 1,
		Target: "slow.test:" + echoPort, Payload: []byte("x")}, false)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.handleUDP(listen, clientAddr, wire)
	}()
	<-entered // DNS in flight
	locked := make(chan struct{})
	go func() {
		srv.mu.Lock()
		srv.mu.Unlock()
		close(locked)
	}()
	select {
	case <-locked:
	case <-time.After(2 * time.Second):
		t.Fatal("global lock held during UDP DNS resolution")
	}
	close(release)
	<-done
	srv.mu.Lock()
	n := len(srv.udpSess)
	srv.mu.Unlock()
	if n != 1 {
		t.Fatalf("sessions = %d, want 1 after DNS completes", n)
	}
}

func TestUDPConcurrentPacketsLastSeen(t *testing.T) {
	psk := testPSK(t)
	srv := NewServer(ServerConfig{PSK: psk, AllowPrivate: true})
	defer closeUDPSessions(srv)
	listen, clientAddr := fakeUDPClient(t)
	echo := echoUDP(t)
	sendServerUDP(t, srv, listen, clientAddr, psk, 5, 1, echo, []byte("seed"))
	var nextID atomic.Uint64
	nextID.Store(100)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				wire, err := SealUDP(psk, &UDPPacket{SessionID: 5,
					PacketID: nextID.Add(1), Target: echo,
					Payload: []byte("x")}, false)
				if err == nil {
					srv.handleUDP(listen, clientAddr, wire)
				}
			}
		}()
	}
	wg.Wait()
	srv.mu.Lock()
	sess := srv.udpSess[clientAddr.String()+"|"+echo]
	srv.mu.Unlock()
	if sess == nil || sess.lastSeen.Load() == 0 {
		t.Fatal("session/lastSeen missing after concurrent packets")
	}
}

// fakeUDPTarget / fakeReplyWriter drive udpReplyLoop without
// a real UDP data plane (blocked in some sandboxes).
type fakeUDPTarget struct {
	replies chan []byte
	closed  chan struct{}
	once    sync.Once
}

func newFakeUDPTarget() *fakeUDPTarget {
	return &fakeUDPTarget{replies: make(chan []byte, 4), closed: make(chan struct{})}
}

func (f *fakeUDPTarget) Read(p []byte) (int, error) {
	select {
	case b := <-f.replies:
		return copy(p, b), nil
	case <-f.closed:
		return 0, errors.New("closed")
	}
}
func (f *fakeUDPTarget) Write(p []byte) (int, error) { return len(p), nil }
func (f *fakeUDPTarget) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}
func (f *fakeUDPTarget) SetReadDeadline(time.Time) error { return nil }

type fakeReplyWriter struct{ wires chan []byte }

func (f *fakeReplyWriter) WriteToUDP(b []byte, _ *net.UDPAddr) (int, error) {
	f.wires <- append([]byte{}, b...)
	return len(b), nil
}

// Replies for two targets of one client session draw packet
// IDs from the shared counter: distinct, consecutive, starting
// at the random epoch base — never both restarting at 1.
func TestUDPReplyLoopIDsFromSharedCounter(t *testing.T) {
	psk := testPSK(t)
	srv := NewServer(ServerConfig{PSK: psk, AllowPrivate: true})
	epoch := time.Unix(1700000000, 0)
	srv.now = func() time.Time { return epoch }
	srv.randRead = func(b []byte) (int, error) {
		copy(b, []byte{0x01, 0x02, 0x03, 0x04})
		return len(b), nil
	}
	ctr, err := srv.newReplyCounter()
	if err != nil {
		t.Fatal(err)
	}
	srv.now = time.Now // epoch was only for the counter base
	ctr.refs = 2
	replyKey := "127.0.0.1:1234"
	srv.udpReply[replyKey] = ctr
	writer := &fakeReplyWriter{wires: make(chan []byte, 4)}
	clientAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}
	targets := []string{"8.8.8.8:53", "1.1.1.1:53"}
	fakes := []*fakeUDPTarget{newFakeUDPTarget(), newFakeUDPTarget()}
	for i, target := range targets {
		sess := &udpSession{target: fakes[i],
			targetAddr: target, key: replyKey + "|" + target,
			replyKey: replyKey, replyCtr: ctr}
		srv.udpSess[sess.key] = sess
		sess.curID.Store(42)
		sess.lastSeen.Store(time.Now().UnixNano())
		go srv.udpReplyLoop(writer, clientAddr, sess)
	}
	base := uint64(epoch.Unix())<<32 | 0x01020304
	for i, step := range []struct {
		fake    int
		payload string
	}{{0, "a"}, {1, "b"}, {0, "c"}} {
		fakes[step.fake].replies <- []byte(step.payload)
		select {
		case wire := <-writer.wires:
			pkt, err := OpenUDP(psk, wire, true)
			if err != nil {
				t.Fatal(err)
			}
			if pkt.PacketID != base+uint64(i)+1 {
				t.Fatalf("reply %d packetID = %#x, want %#x",
					i, pkt.PacketID, base+uint64(i)+1)
			}
			if pkt.Target != targets[step.fake] ||
				string(pkt.Payload) != step.payload {
				t.Fatalf("reply %d = %+v", i, pkt)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("reply %d never sent", i)
		}
	}
	for _, f := range fakes {
		f.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		srv.mu.Lock()
		left, sessLeft := len(srv.udpReply), len(srv.udpSess)
		srv.mu.Unlock()
		if left == 0 && sessLeft == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("cleanup leaked: counters=%d sessions=%d", left, sessLeft)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
