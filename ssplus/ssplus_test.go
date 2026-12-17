package ssplus

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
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
	"syscall"
	"testing"
	"time"
)

func testPSK(t *testing.T) []byte {
	t.Helper()
	psk, err := ParsePSK(GeneratePSK())
	if err != nil {
		t.Fatal(err)
	}
	return psk
}

func TestStreamRoundtripAndTamper(t *testing.T) {
	psk := testPSK(t)
	var buf bytes.Buffer
	addr, _ := encodeAddr("example.com:443")
	variable := append(append([]byte{}, addr...), 0, 0)
	salt, sw, err := writeHeader(&buf, psk, typeReq, variable)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("hello ssplus "), 5000) // > MaxChunk: multi-chunk
	if _, err := sw.Write(payload); err != nil {
		t.Fatal(err)
	}
	gotSalt, gotVar, sr, ts, err := readHeader(&buf, psk, typeReq)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(salt, gotSalt) {
		t.Fatal("salt mismatch")
	}
	target, _, err := decodeAddr(gotVar)
	if err != nil || target != "example.com:443" {
		t.Fatalf("target=%q err=%v", target, err)
	}
	out, err := io.ReadAll(sr)
	if err != nil || !bytes.Equal(out, payload) {
		t.Fatalf("payload mismatch err=%v len=%d", err, len(out))
	}
	_ = ts
	// Wrong PSK must fail authentication.
	var buf2 bytes.Buffer
	writeHeader(&buf2, psk, typeReq, variable)
	if _, _, _, _, err := readHeader(&buf2, testPSK(t), typeReq); err != ErrAuth {
		t.Fatalf("wrong PSK: err=%v want ErrAuth", err)
	}
	// Tampered chunk must fail.
	var buf3 bytes.Buffer
	_, sw3, _ := writeHeader(&buf3, psk, typeReq, variable)
	sw3.Write([]byte("secret"))
	raw := buf3.Bytes()
	raw[len(raw)-1] ^= 0xFF
	_, _, sr3, _, err := readHeader(bytes.NewReader(raw), psk, typeReq)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sr3.Read(make([]byte, 16)); err == nil {
		t.Fatal("tampered chunk accepted")
	}
}

func TestReplayAndTimestamp(t *testing.T) {
	rc := NewReplayCache()
	salt := make([]byte, SaltSize)
	rand.Read(salt)
	now := time.Now().Unix()
	if err := rc.Check(salt, now); err != nil {
		t.Fatal(err)
	}
	if err := rc.Check(salt, now); err != ErrReplay {
		t.Fatalf("replay: %v", err)
	}
	salt2 := make([]byte, SaltSize)
	rand.Read(salt2)
	if err := rc.Check(salt2, now-3600); err != ErrTimestamp {
		t.Fatalf("old timestamp: %v", err)
	}
}

func TestUDPObfsAndReplayWindow(t *testing.T) {
	psk := testPSK(t)
	pkt := &UDPPacket{SessionID: 42, PacketID: 7, Target: "8.8.8.8:53", Payload: []byte("dns-query")}
	wire, err := SealUDP(psk, pkt, false)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wire, []byte("dns-query")) || bytes.Contains(wire, []byte{8, 8, 8, 8}) {
		t.Fatal("plaintext visible on wire")
	}
	got, err := OpenUDP(psk, wire, false)
	if err != nil || got.Target != "8.8.8.8:53" || string(got.Payload) != "dns-query" {
		t.Fatalf("roundtrip: %+v err=%v", got, err)
	}
	if _, err := OpenUDP(testPSK(t), wire, false); err == nil {
		t.Fatal("wrong PSK accepted")
	}
	w := &ReplayWindow{}
	for _, id := range []uint64{1, 2, 4, 3, 100} { // out of order ok
		if err := w.Check(id); err != nil {
			t.Fatalf("id %d: %v", id, err)
		}
	}
	if err := w.Check(3); err != ErrReplay {
		t.Fatalf("replayed id 3: %v", err)
	}
	if err := w.Check(1); err != ErrReplay {
		t.Fatalf("replayed id 1: %v", err)
	}
}

func selfSigned(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
	return
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func echoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	return ln.Addr().String()
}

func echoUDP(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			conn.WriteToUDP(buf[:n], addr)
		}
	}()
	return conn.LocalAddr().String()
}

func startTestServer(t *testing.T, psk []byte) (tcpPort, udpBase int) {
	t.Helper()
	cert, key := selfSigned(t)
	tcpPort = freePort(t)
	udpBase = freePort(t)
	srv := NewServer(ServerConfig{PSK: psk, TCPAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(tcpPort)),
		CertFile: cert, KeyFile: key, UDPBasePort: udpBase, UDPHopCount: 5,
		AllowPrivate: true})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return
}

func intStr(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestEndToEndTCPAndDecoy(t *testing.T) {
	psk := testPSK(t)
	tcpPort, _ := startTestServer(t, psk)
	echo := echoTCP(t)
	client := NewClient(ClientConfig{PSK: psk, Host: "127.0.0.1", Port: tcpPort, Insecure: true})
	conn, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg := []byte("through ssplus tls")
	conn.Write(msg)
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil || !bytes.Equal(buf, msg) {
		t.Fatalf("echo mismatch %q err=%v", buf, err)
	}
	// Browser probe: plain HTTPS GET sees the decoy site.
	tlsConn, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tcpPort)),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsConn.Close()
	tlsConn.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"))
	resp, _ := io.ReadAll(tlsConn)
	if !strings.Contains(string(resp), "200 OK") || !strings.Contains(string(resp), "Home Media Center") {
		t.Fatalf("decoy not served: %q", resp)
	}
	// Wrong PSK: rejected, and what comes back is the decoy, not a node.
	bad := NewClient(ClientConfig{PSK: testPSK(t), Host: "127.0.0.1", Port: tcpPort, Insecure: true})
	if _, err := bad.Dial(echo); err == nil {
		t.Fatal("wrong PSK connected")
	}
}

func TestEndToEndUDPHopping(t *testing.T) {
	// Probe: some sandboxes block/drop UDP entirely.
	probeEcho := echoUDP(t)
	probeAddr, _ := net.ResolveUDPAddr("udp", probeEcho)
	probe, err := net.DialUDP("udp", nil, probeAddr)
	if err != nil {
		t.Skipf("UDP unavailable: %v", err)
	}
	probe.SetDeadline(time.Now().Add(500 * time.Millisecond))
	probe.Write([]byte("probe"))
	if _, err := probe.Read(make([]byte, 16)); err != nil {
		probe.Close()
		t.Skipf("UDP loopback blocked in this environment: %v", err)
	}
	probe.Close()
	psk := testPSK(t)
	tcpPort, udpBase := startTestServer(t, psk)
	echo := echoUDP(t)
	var ports []int
	for i := 0; i < 5; i++ {
		ports = append(ports, udpBase+i)
	}
	client := NewClient(ClientConfig{PSK: psk, Host: "127.0.0.1", Port: tcpPort,
		UDPPorts: ports, Insecure: true})
	udp, err := client.DialUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetReadDeadline(time.Now().Add(3 * time.Second))
	if err := udp.Send(echo, []byte("udp-hello")); err != nil {
		t.Fatal(err)
	}
	got, source, err := udp.RecvFrom()
	if err != nil || string(got) != "udp-hello" {
		t.Fatalf("udp echo %q err=%v", got, err)
	}
	if source != echo {
		t.Fatalf("reply source = %q, want %q", source, echo)
	}
}

func TestLinkRoundtrip(t *testing.T) {
	psk := testPSK(t)
	cfg := ClientConfig{PSK: psk, Host: "example.com", Port: 443,
		UDPPorts: []int{30000, 30001, 30002}, AltPorts: []int{443, 2053}}
	link := cfg.Link("test-node")
	if !strings.HasPrefix(link, "ss://") || !strings.Contains(link, "udp=30000-30002") {
		t.Fatalf("link: %s", link)
	}
	if _, _, err := ParseLink(strings.Replace(link, "ss://", "ssplus://", 1)); err == nil {
		t.Fatal("ssplus:// link accepted, want ss:// only")
	}
	back, name, err := ParseLink(link)
	if err != nil || name != "test-node" || back.Host != "example.com" ||
		back.Port != 443 || len(back.UDPPorts) != 3 || len(back.AltPorts) != 2 ||
		!bytes.Equal(back.PSK, psk) {
		t.Fatalf("parse: %+v %q err=%v", back, name, err)
	}
}

// Server replies carry the source address in Target; replies from an
// old server (empty Target) still decode, with an empty source.
func TestUDPReplySourceAndOldServerCompat(t *testing.T) {
	psk := testPSK(t)
	wire, err := SealUDP(psk, &UDPPacket{SessionID: 9, PacketID: 1,
		Target: "example.com:3478", Payload: []byte("reply")}, true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenUDP(psk, wire, true)
	if err != nil || got.Target != "example.com:3478" || string(got.Payload) != "reply" {
		t.Fatalf("reply with source: %+v err=%v", got, err)
	}
	// Old server: no source.
	wire, err = SealUDP(psk, &UDPPacket{SessionID: 9, PacketID: 2,
		Payload: []byte("old-reply")}, true)
	if err != nil {
		t.Fatal(err)
	}
	got, err = OpenUDP(psk, wire, true)
	if err != nil || got.Target != "" || string(got.Payload) != "old-reply" {
		t.Fatalf("old-server reply: %+v err=%v", got, err)
	}
}

// DialContext with a protected dialer, pre-resolved ServerIP (SNI
// still the host name) and an injected root CA pool.
func TestDialContextDialerServerIPRootCAs(t *testing.T) {
	psk := testPSK(t)
	certFile, keyFile := selfSigned(t)
	pemBytes, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	tcpPort := freePort(t)
	srv := NewServer(ServerConfig{PSK: psk,
		TCPAddr:  net.JoinHostPort("127.0.0.1", strconv.Itoa(tcpPort)),
		CertFile: certFile, KeyFile: keyFile, AllowPrivate: true})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	echo := echoTCP(t)

	var protects atomic.Int64
	dialer := &net.Dialer{Timeout: 5 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			protects.Add(1)
			return nil
		}}
	// Host is a name that must not be resolved (ServerIP wins) but
	// is the SNI / certificate name.
	client := NewClient(ClientConfig{PSK: psk, Host: "localhost",
		ServerIP: "127.0.0.1", Port: tcpPort, Dialer: dialer, RootCAs: pool})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, echo)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if protects.Load() == 0 {
		t.Fatal("dialer Control (protect) never called")
	}
	msg := []byte("via DialContext")
	conn.Write(msg)
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil || !bytes.Equal(buf, msg) {
		t.Fatalf("echo %q err=%v", buf, err)
	}

	// Cancelled context fails setup instead of hanging.
	dead, stop := context.WithCancel(context.Background())
	stop()
	if _, err := client.DialContext(dead, echo); err == nil {
		t.Fatal("cancelled DialContext succeeded")
	}
	// Bad target fails before dialing.
	if _, err := client.DialContext(ctx, "no-port"); err == nil {
		t.Fatal("bad target accepted")
	}
}

// DialUDP applies the protect Control and connects to ServerIP
// without resolving Host. No traffic: sandbox UDP may be blocked.
func TestDialUDPControlAndServerIP(t *testing.T) {
	var protects atomic.Int64
	client := NewClient(ClientConfig{PSK: testPSK(t), Host: "localhost",
		ServerIP: "127.0.0.1", Port: 9443, UDPPorts: []int{31000, 31001},
		Control: func(network, address string, c syscall.RawConn) error {
			if network != "udp" && network != "udp4" && network != "udp6" {
				t.Errorf("control network = %q", network)
			}
			protects.Add(1)
			return nil
		}})
	udp, err := client.DialUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if protects.Load() == 0 {
		t.Fatal("UDP Control (protect) never called")
	}
	if udp.server.IP.String() != "127.0.0.1" ||
		(udp.server.Port != 31000 && udp.server.Port != 31001) {
		t.Fatalf("udp server addr = %v", udp.server)
	}
	// Concurrent Send must not race on packet IDs (send errors are
	// fine here; nothing is listening).
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 20; j++ {
				udp.Send("127.0.0.1:9", []byte("x"))
			}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	if got := udp.nextID.Load(); got != 160 {
		t.Fatalf("nextID = %d, want 160", got)
	}
}

// Ping echo: latency probe round trip on an established connection.
func TestPingEcho(t *testing.T) {
	psk := testPSK(t)
	tcpPort, _ := startTestServer(t, psk)
	client := NewClient(ClientConfig{PSK: psk, Host: "127.0.0.1", Port: tcpPort, Insecure: true})
	rtt, err := client.PingContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rtt <= 0 || rtt > 2*time.Second {
		t.Fatalf("ping rtt = %v", rtt)
	}
	bad := NewClient(ClientConfig{PSK: testPSK(t), Host: "127.0.0.1", Port: tcpPort, Insecure: true})
	if _, err := bad.PingContext(context.Background()); err == nil {
		t.Fatal("wrong PSK ping succeeded")
	}
}

// Mux: many concurrent streams share one TLS session; ping is a
// real round trip on the established session.
func TestMuxConcurrentStreamsAndPing(t *testing.T) {
	psk := testPSK(t)
	echo := echoTCP(t)
	tcpPort, _ := startTestServer(t, psk)
	client := NewClient(ClientConfig{PSK: psk, Host: "127.0.0.1", Port: tcpPort, Insecure: true})
	defer client.Close()
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			conn, err := client.Dial(echo)
			if err != nil {
				errs <- err
				return
			}
			defer conn.Close()
			msg := []byte(fmt.Sprintf("stream-%d-%s", i, strings.Repeat("x", 5000)))
			if _, err := conn.Write(msg); err != nil {
				errs <- err
				return
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, buf); err != nil || !bytes.Equal(buf, msg) {
				errs <- fmt.Errorf("stream %d echo mismatch err=%v", i, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	client.mu.Lock()
	sess := client.muxSess
	client.mu.Unlock()
	if sess == nil || sess.IsClosed() {
		t.Fatal("mux session not established/reused")
	}
	rtt, err := client.PingContext(context.Background())
	if err != nil || rtt <= 0 || rtt > 2*time.Second {
		t.Fatalf("ping rtt=%v err=%v", rtt, err)
	}
	// Unreachable target over mux fails, session survives.
	if _, err := client.Dial("127.0.0.1:1"); err == nil {
		t.Fatal("dial to closed port succeeded")
	}
	conn, err := client.Dial(echo)
	if err != nil {
		t.Fatalf("dial after failed stream: %v", err)
	}
	conn.Close()
}

// Classic fallback: with mux marked unsupported (old server),
// dials still work one-TLS-connection-per-stream.
func TestClassicFallbackWhenMuxUnsupported(t *testing.T) {
	psk := testPSK(t)
	echo := echoTCP(t)
	tcpPort, _ := startTestServer(t, psk)
	client := NewClient(ClientConfig{PSK: psk, Host: "127.0.0.1", Port: tcpPort, Insecure: true})
	client.muxRetryAt = time.Now().Add(time.Hour)
	conn, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg := []byte("classic")
	conn.Write(msg)
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil || !bytes.Equal(buf, msg) {
		t.Fatalf("classic echo %q err=%v", buf, err)
	}
	if client.muxSess != nil {
		t.Fatal("mux session built despite unsupported mark")
	}
}
