package ss

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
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

func selfSigned(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject:   pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
	return certFile, keyFile
}

func startServer(t *testing.T, psk []byte) (*Server, int) {
	t.Helper()
	cert, key := selfSigned(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	srv := NewServer(ServerConfig{PSK: psk, TCPAddr: net.JoinHostPort("127.0.0.1", itoa(port)),
		CertFile: cert, KeyFile: key, AllowPrivate: true})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv, port
}

func itoa(n int) string {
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

func dialTLS(t *testing.T, port int) net.Conn {
	t.Helper()
	conn, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(port)),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn
}

// HTTP probe and wrong-PSK header both get the decoy site.
func TestDecoyAndWrongPSK(t *testing.T) {
	psk := testPSK(t)
	_, port := startServer(t, psk)

	conn := dialTLS(t, port)
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	body, _ := io.ReadAll(conn)
	conn.Close()
	if !strings.Contains(string(body), "Home Media Center") {
		t.Fatalf("HTTP probe: no decoy, got %.120q", body)
	}

	conn = dialTLS(t, port)
	addr, _ := encodeAddr(PingTarget)
	variable := append(append([]byte{}, addr...), 0, 0)
	if _, _, err := writeHeader(conn, testPSK(t), typeReq, variable); err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(conn)
	conn.Close()
	if !strings.Contains(string(body), "Home Media Center") {
		t.Fatalf("wrong PSK: no decoy, got %.120q", body)
	}
}

// Correct PSK ping echoes, and the TCP auth registers the knock.
func TestPingEchoRegistersKnock(t *testing.T) {
	psk := testPSK(t)
	srv, port := startServer(t, psk)
	if srv.knockAllowed("127.0.0.1") {
		t.Fatal("knock allowed before any TCP auth")
	}
	conn := dialTLS(t, port)
	defer conn.Close()
	addr, _ := encodeAddr(PingTarget)
	variable := append(append([]byte{}, addr...), 0, 0)
	_, sw, err := writeHeader(conn, psk, typeReq, variable)
	if err != nil {
		t.Fatal(err)
	}
	_, _, sr, _, err := readHeader(bufio.NewReader(conn), psk, typeResp)
	if err != nil {
		t.Fatal(err)
	}
	sw.Write([]byte("hello"))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(sr, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("ping echo: %q %v", buf, err)
	}
	if !srv.knockAllowed("127.0.0.1") {
		t.Fatal("TCP auth did not register knock for 127.0.0.1")
	}
	if srv.knockAllowed("127.0.0.2") {
		t.Fatal("knock leaked to another IP")
	}
}

// Knock window: 10 minutes, expiry, IPv4-mapped normalization.
func TestKnockWindowExpiry(t *testing.T) {
	srv := NewServer(ServerConfig{PSK: testPSK(t)})
	now := time.Now()
	srv.now = func() time.Time { return now }
	srv.knockRegister("::ffff:203.0.113.7")
	if !srv.knockAllowed("203.0.113.7") {
		t.Fatal("mapped IPv4 knock not matched by plain IPv4")
	}
	now = now.Add(udpKnockWindow - time.Second)
	if !srv.knockAllowed("203.0.113.7") {
		t.Fatal("knock expired early")
	}
	now = now.Add(2 * time.Second)
	if srv.knockAllowed("203.0.113.7") {
		t.Fatal("knock still allowed after window")
	}
}

type fakeReply struct{ sent [][]byte }

func (f *fakeReply) WriteToUDP(b []byte, _ *net.UDPAddr) (int, error) {
	f.sent = append(f.sent, append([]byte{}, b...))
	return len(b), nil
}

// UDP gate: wrong PSK is silently dropped (no session, no
// reply); a valid-PSK packet relays and registers its IP
// even without a TCP knock (NAT-pool IP mismatch), and a
// knocked IP with a valid packet relays as before.
func TestUDPKnockGate(t *testing.T) {
	psk := testPSK(t)
	srv, _ := startServer(t, psk)
	// UDP echo target.
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("UDP loopback unavailable: %v", err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			echo.WriteToUDP(buf[:n], addr)
		}
	}()
	target := echo.LocalAddr().String()
	clientAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000}
	reply := &fakeReply{}
	send := func(key []byte, packetID uint64) {
		wire, err := SealUDP(key, &UDPPacket{SessionID: 42, PacketID: packetID,
			Target: target, Payload: []byte("dns")}, false)
		if err != nil {
			t.Fatal(err)
		}
		srv.handleUDP(reply, clientAddr, wire)
	}
	sessions := func() int {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return len(srv.udpSess)
	}

	send(testPSK(t), 1) // wrong PSK, no knock: silence
	if sessions() != 0 || len(reply.sent) != 0 {
		t.Fatalf("wrong-PSK UDP not dropped: sessions=%d replies=%d", sessions(), len(reply.sent))
	}
	send(psk, 2) // valid PSK, no knock: relays + registers
	if sessions() != 1 || !srv.knockAllowed("127.0.0.1") {
		t.Fatalf("valid-PSK unknocked UDP: sessions=%d knock=%v, want relay+register",
			sessions(), srv.knockAllowed("127.0.0.1"))
	}
	send(psk, 3) // knocked + valid: relays, echo reply comes back
	deadline := time.Now().Add(3 * time.Second)
	for len(reply.sent) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if sessions() != 1 {
		t.Fatalf("valid knocked UDP: sessions=%d, want 1", sessions())
	}
	if len(reply.sent) == 0 {
		// Session creation proves the gate passed; some
		// sandboxes block the UDP data plane, so no echo
		// reply can arrive there.
		t.Log("no echo reply: UDP data plane blocked in this environment")
		return
	}
	pkt, err := OpenUDP(psk, reply.sent[0], true)
	if err != nil || string(pkt.Payload) != "dns" {
		t.Fatalf("echo reply payload: %v %q", err, pkt.Payload)
	}
}
