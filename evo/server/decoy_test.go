package httpsserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func decoyTestCert(t *testing.T, domain string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDer, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer}), 0o600)
	return certFile, keyFile
}

func TestDecoyTLS13X25519H2SNI(t *testing.T) {
	certFile, keyFile := decoyTestCert(t, "mx.example.org")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tlsLn := tls.NewListener(ln, decoyTLSConfig("mx.example.org", certFile, keyFile))
	srv := &http.Server{Handler: http.HandlerFunc(serveDecoy)}
	if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
		t.Fatal(err)
	}
	go srv.Serve(tlsLn)
	defer srv.Close()
	addr := ln.Addr().String()

	// h2 + TLS1.3 + X25519，/ 直接 200 不跳转
	client := &http.Client{Transport: &http2.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "mx.example.org",
			NextProtos:         []string{"h2"},
		},
		AllowHTTP: false,
		DialTLS: func(network, a string, cfg *tls.Config) (net.Conn, error) {
			return tls.Dial("tcp", addr, cfg)
		},
	}}
	resp, err := client.Get("https://mx.example.org/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "Home Media Center") {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body[:min(80, len(body))])
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("proto=%s want h2", resp.Proto)
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("tls version=%v want 1.3", resp.TLS)
	}
	if resp.TLS.CurveID != tls.X25519 {
		t.Fatalf("curve=%v want X25519", resp.TLS.CurveID)
	}

	// 未知路径 404 不跳转
	resp2, err := client.Get("https://mx.example.org/nope")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != 404 {
		t.Fatalf("unknown path status=%d want 404", resp2.StatusCode)
	}

	// SNI 不匹配断握手
	bad := &tls.Config{InsecureSkipVerify: true, ServerName: "other.example.org", NextProtos: []string{"h2"}}
	if conn, err := tls.Dial("tcp", addr, bad); err == nil {
		conn.Close()
		t.Fatal("SNI mismatch should fail handshake")
	}
	// TLS1.2 客户端被拒（只 1.3）
	old := &tls.Config{InsecureSkipVerify: true, ServerName: "mx.example.org", MaxVersion: tls.VersionTLS12}
	if conn, err := tls.Dial("tcp", addr, old); err == nil {
		conn.Close()
		t.Fatal("TLS1.2 should fail")
	}
}
