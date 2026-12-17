package vlessplus

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

// --- ClientHello parsing (server peek) ---

type clientHelloInfo struct {
	random    []byte
	sessionID []byte
	sni       string
	// x25519Share is the client's X25519 key share, nil if absent.
	x25519Share []byte
}

// parseClientHello parses one TLS record holding a ClientHello.
// Only the fields REALITY auth needs are extracted; anything
// malformed is ErrProtocol and the caller forwards the connection
// to dest, exactly as the real site would receive it.
func parseClientHello(record []byte) (*clientHelloInfo, error) {
	if len(record) < 5 || record[0] != 22 { // handshake record
		return nil, ErrProtocol
	}
	body := record[5:]
	if len(body) < 4 || body[0] != 1 { // ClientHello
		return nil, ErrProtocol
	}
	helloLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	body = body[4:]
	if helloLen > len(body) {
		return nil, ErrProtocol // fragmented across records: unsupported
	}
	body = body[:helloLen]

	r := &reader{b: body}
	if _, ok := r.bytes(2); !ok { // legacy version
		return nil, ErrProtocol
	}
	info := &clientHelloInfo{}
	var ok bool
	if info.random, ok = r.bytes(32); !ok {
		return nil, ErrProtocol
	}
	sidLen, ok := r.u8()
	if !ok {
		return nil, ErrProtocol
	}
	if info.sessionID, ok = r.bytes(int(sidLen)); !ok {
		return nil, ErrProtocol
	}
	csLen, ok := r.u16()
	if !ok {
		return nil, ErrProtocol
	}
	if _, ok = r.bytes(int(csLen)); !ok { // cipher suites
		return nil, ErrProtocol
	}
	compLen, ok := r.u8()
	if !ok {
		return nil, ErrProtocol
	}
	if _, ok = r.bytes(int(compLen)); !ok { // compression methods
		return nil, ErrProtocol
	}
	extLen, ok := r.u16()
	if !ok {
		return &clientHelloInfo{random: info.random, sessionID: info.sessionID}, nil
	}
	exts, ok := r.bytes(int(extLen))
	if !ok {
		return nil, ErrProtocol
	}
	er := &reader{b: exts}
	for er.remaining() >= 4 {
		typ, _ := er.u16()
		l, _ := er.u16()
		data, ok := er.bytes(int(l))
		if !ok {
			return nil, ErrProtocol
		}
		switch typ {
		case 0: // server_name
			info.sni = parseSNI(data)
		case 51: // key_share
			info.x25519Share = parseKeyShare(data)
		}
	}
	return info, nil
}

func parseSNI(data []byte) string {
	r := &reader{b: data}
	listLen, ok := r.u16()
	if !ok || int(listLen) > r.remaining() {
		return ""
	}
	for r.remaining() >= 3 {
		nameType, _ := r.u8()
		l, _ := r.u16()
		name, ok := r.bytes(int(l))
		if !ok {
			return ""
		}
		if nameType == 0 {
			return string(name)
		}
	}
	return ""
}

func parseKeyShare(data []byte) []byte {
	r := &reader{b: data}
	listLen, ok := r.u16()
	if !ok || int(listLen) > r.remaining() {
		return nil
	}
	for r.remaining() >= 4 {
		group, _ := r.u16()
		l, _ := r.u16()
		share, ok := r.bytes(int(l))
		if !ok {
			return nil
		}
		if group == 0x001d && len(share) == 32 { // X25519
			return share
		}
	}
	return nil
}

type reader struct {
	b   []byte
	off int
}

func (r *reader) remaining() int { return len(r.b) - r.off }

func (r *reader) bytes(n int) ([]byte, bool) {
	if n < 0 || r.remaining() < n {
		return nil, false
	}
	out := r.b[r.off : r.off+n]
	r.off += n
	return out, true
}

func (r *reader) u8() (byte, bool) {
	b, ok := r.bytes(1)
	if !ok {
		return 0, false
	}
	return b[0], true
}

func (r *reader) u16() (uint16, bool) {
	b, ok := r.bytes(2)
	if !ok {
		return 0, false
	}
	return binary.BigEndian.Uint16(b), true
}

// readFirstRecord reads exactly one TLS record (or whatever prefix a
// prober sent). The returned bytes are always the raw prefix read, so
// the caller can splice them to dest on any failure. A non-TLS prefix
// (plain HTTP probe, garbage) returns early after 5 bytes so the
// fallback to dest is immediate instead of waiting out a deadline.
func readFirstRecord(conn net.Conn) ([]byte, error) {
	header := make([]byte, 5)
	n, err := io.ReadFull(conn, header)
	if err != nil {
		return header[:n], err
	}
	if header[0] != 22 || header[1] != 0x03 {
		return header, ErrProtocol
	}
	recLen := int(binary.BigEndian.Uint16(header[3:5]))
	if recLen == 0 || recLen > 18432 {
		return header, ErrProtocol
	}
	body := make([]byte, recLen)
	n, err = io.ReadFull(conn, body)
	return append(header, body[:n]...), err
}

// splice forwards buffered prefix + the rest of client to dest and
// copies dest's replies back, half-closing each direction as it ends.
// This is the REALITY fallback: the prober talks to the real site.
// The splice ends after idleTimeout with no bytes in either
// direction (activity in one direction keeps both alive), so idle
// probers cannot pin connections forever; idleTimeout <= 0 disables
// the idle bound.
func spliceToDest(client net.Conn, buffered []byte, dest string, timeout, idleTimeout time.Duration) {
	upstream, err := net.DialTimeout("tcp", dest, timeout)
	if err != nil {
		return
	}
	defer upstream.Close()
	// lastActive (unix nano) is shared by both directions: the
	// splice is idle only when neither side has moved bytes.
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	if len(buffered) > 0 {
		if idleTimeout > 0 {
			upstream.SetWriteDeadline(time.Now().Add(idleTimeout))
		}
		if _, err := upstream.Write(buffered); err != nil {
			return
		}
		lastActive.Store(time.Now().UnixNano())
	}
	done := make(chan struct{}, 2)
	go func() {
		spliceCopy(upstream, client, idleTimeout, &lastActive, func() {
			client.Close()
			upstream.Close()
		})
		closeWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		spliceCopy(client, upstream, idleTimeout, &lastActive, func() {
			client.Close()
			upstream.Close()
		})
		closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	<-done
}

// spliceCopy copies src to dst, refreshing the read deadline from
// the shared last-activity time: a read timeout only ends the
// splice (via expire, which closes both ends) when the other
// direction has also been silent for the whole idle window.
// Ordinary EOF/error just ends this direction (the caller
// half-closes), preserving the peer's remaining stream.
func spliceCopy(dst, src net.Conn, idleTimeout time.Duration, lastActive *atomic.Int64, expire func()) {
	buf := make([]byte, 32<<10)
	for {
		if idleTimeout > 0 {
			deadline := time.Unix(0, lastActive.Load()).Add(idleTimeout)
			src.SetReadDeadline(deadline)
		}
		n, err := src.Read(buf)
		if n > 0 {
			lastActive.Store(time.Now().UnixNano())
			if idleTimeout > 0 {
				dst.SetWriteDeadline(time.Now().Add(idleTimeout))
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
			lastActive.Store(time.Now().UnixNano())
		}
		if err != nil {
			if idleTimeout > 0 && isTimeout(err) &&
				time.Since(time.Unix(0, lastActive.Load())) < idleTimeout {
				continue // other direction moved bytes; re-arm
			}
			if idleTimeout > 0 && isTimeout(err) {
				expire() // both directions idle: tear down
			}
			return
		}
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}

// --- per-connection certificate derived from the ECDH secret ---
//
// The authenticated server presents a self-signed ECDSA P-256
// certificate whose key is HKDF-derived from the ECDH secret and the
// client random. The client derives the same public key and accepts
// only that exact key, which proves the server holds the REALITY
// private key. A MITM (or dest itself, reached via fallback because
// auth failed) cannot produce it. P-256 because browser fingerprints
// advertise ecdsa_secp256r1_sha256 but not Ed25519.

func deriveCertKey(shared, clientRandom []byte) *ecdsa.PrivateKey {
	material := hkdfSHA256(shared, clientRandom, certInfo, 48)
	curve := elliptic.P256()
	n := curve.Params().N
	d := new(big.Int).SetBytes(material)
	d.Mod(d, new(big.Int).Sub(n, big.NewInt(1)))
	d.Add(d, big.NewInt(1))
	x, y := curve.ScalarBaseMult(d.Bytes())
	return &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y},
		D:         d,
	}
}

func makeServerCert(sni string, shared, clientRandom []byte) (tls.Certificate, error) {
	key := deriveCertKey(shared, clientRandom)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: sni},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(sni); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else if sni != "" {
		tmpl.DNSNames = []string{sni}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// --- client side (uTLS browser fingerprint) ---

func fingerprintID(fp string) (utls.ClientHelloID, error) {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "", "chrome":
		return utls.HelloChrome_Auto, nil
	case "firefox":
		return utls.HelloFirefox_Auto, nil
	case "safari":
		return utls.HelloSafari_Auto, nil
	case "ios":
		return utls.HelloIOS_Auto, nil
	case "android":
		// The uTLS OkHttp fingerprint is a TLS 1.2 hello with no
		// key_share, so it cannot carry REALITY auth.
		return utls.ClientHelloID{}, fmt.Errorf("vlessplus: fingerprint %q unsupported (no TLS 1.3 key share)", fp)
	case "edge":
		return utls.HelloEdge_Auto, nil
	case "random", "randomized":
		return utls.HelloRandomized, nil
	default:
		return utls.ClientHelloID{}, fmt.Errorf("vlessplus: unsupported fingerprint %q", fp)
	}
}

// dialReality wraps raw in a uTLS connection whose ClientHello
// session ID carries the auth token, then handshakes and verifies
// the server certificate key is the one derived from the ECDH secret.
func dialReality(ctx context.Context, raw net.Conn, cfg ClientConfig, sni string) (net.Conn, error) {
	serverPub, err := ParseRealityPublicKey(cfg.PublicKey)
	if err != nil {
		return nil, err
	}
	sid, err := ParseShortID(cfg.ShortID)
	if err != nil {
		return nil, err
	}
	helloID, err := fingerprintID(cfg.Fingerprint)
	if err != nil {
		return nil, err
	}

	var expectedPub *ecdsa.PublicKey
	tlsCfg := &utls.Config{
		ServerName:             sni,
		InsecureSkipVerify:     true, // replaced by the derived-key check below
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if expectedPub == nil || len(rawCerts) == 0 {
				return ErrAuth
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return ErrAuth
			}
			pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
			if !ok || pub.X.Cmp(expectedPub.X) != 0 || pub.Y.Cmp(expectedPub.Y) != 0 {
				// Reached dest (auth rejected / wrong key) or a MITM:
				// the certificate is not the derived one.
				return fmt.Errorf("%w: server certificate key mismatch (wrong public key/short ID, or not a vless server)", ErrAuth)
			}
			if err := leaf.VerifyHostname(sni); err != nil {
				return ErrAuth
			}
			return nil
		},
	}
	uconn := utls.UClient(raw, tlsCfg, helloID)
	if err := uconn.BuildHandshakeState(); err != nil {
		return nil, err
	}
	if err := ensureTLS13Hello(uconn); err != nil {
		return nil, err
	}
	ephemeral, err := ensureX25519Share(uconn)
	if err != nil {
		return nil, err
	}
	shared, err := ephemeral.ECDH(serverPub)
	if err != nil {
		return nil, err
	}
	hello := uconn.HandshakeState.Hello
	expectedPub = &deriveCertKey(shared, hello.Random).PublicKey
	hello.SessionId = sealAuthToken(shared, hello.Random, sid, time.Now())
	if err := uconn.MarshalClientHello(); err != nil {
		return nil, err
	}
	if err := uconn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return uconn, nil
}

// ensureX25519Share returns the private key for the ClientHello's
// X25519 key share, adding the share (and TLS 1.3 in
// supported_versions) when the fingerprint lacks one, as the
// randomized fingerprint sometimes does. REALITY auth is keyed by
// this share, so it must always be present.
func ensureX25519Share(uconn *utls.UConn) (*ecdh.PrivateKey, error) {
	if key, ok := uconn.HandshakeState.State13.KeySharesParams.GetEcdheKey(utls.X25519); ok {
		return key, nil
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	var keyShares *utls.KeyShareExtension
	var curves *utls.SupportedCurvesExtension
	var versions *utls.SupportedVersionsExtension
	for _, ext := range uconn.Extensions {
		switch e := ext.(type) {
		case *utls.KeyShareExtension:
			keyShares = e
		case *utls.SupportedCurvesExtension:
			curves = e
		case *utls.SupportedVersionsExtension:
			versions = e
		}
	}
	if keyShares == nil {
		keyShares = &utls.KeyShareExtension{}
		uconn.Extensions = append(uconn.Extensions, keyShares)
	}
	keyShares.KeyShares = append(keyShares.KeyShares,
		utls.KeyShare{Group: utls.X25519, Data: key.PublicKey().Bytes()})
	if curves != nil {
		found := false
		for _, c := range curves.Curves {
			if c == utls.X25519 {
				found = true
			}
		}
		if !found {
			curves.Curves = append([]utls.CurveID{utls.X25519}, curves.Curves...)
		}
	}
	if versions == nil {
		uconn.Extensions = append(uconn.Extensions,
			&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13, utls.VersionTLS12}})
	} else {
		found := false
		for _, v := range versions.Versions {
			if v == utls.VersionTLS13 {
				found = true
			}
		}
		if !found {
			versions.Versions = append([]uint16{utls.VersionTLS13}, versions.Versions...)
		}
	}
	uconn.HandshakeState.State13.KeySharesParams.AddEcdheKeypair(utls.X25519, key, key.PublicKey())
	return key, nil
}

// ensureTLS13Hello makes a fingerprint hello TLS 1.3 capable: the
// randomized fingerprint often omits the TLS 1.3 cipher suites and
// the ecdsa_secp256r1_sha256 signature algorithm our derived
// certificate needs. Browser fingerprints already have both.
func ensureTLS13Hello(uconn *utls.UConn) error {
	// The randomized fingerprint may cap the client at TLS 1.2
	// internally even after the wire extensions are fixed up.
	if err := uconn.SetTLSVers(utls.VersionTLS12, utls.VersionTLS13, nil); err != nil {
		return err
	}
	hello := uconn.HandshakeState.Hello
	hasTLS13 := false
	for _, cs := range hello.CipherSuites {
		if cs >= 0x1301 && cs <= 0x1303 {
			hasTLS13 = true
		}
	}
	if !hasTLS13 {
		hello.CipherSuites = append([]uint16{0x1301, 0x1302, 0x1303}, hello.CipherSuites...)
	}
	for _, ext := range uconn.Extensions {
		if sig, ok := ext.(*utls.SignatureAlgorithmsExtension); ok {
			for _, alg := range sig.SupportedSignatureAlgorithms {
				if alg == utls.ECDSAWithP256AndSHA256 {
					return nil
				}
			}
			sig.SupportedSignatureAlgorithms = append(
				[]utls.SignatureScheme{utls.ECDSAWithP256AndSHA256},
				sig.SupportedSignatureAlgorithms...)
			return nil
		}
	}
	uconn.Extensions = append(uconn.Extensions, &utls.SignatureAlgorithmsExtension{
		SupportedSignatureAlgorithms: []utls.SignatureScheme{
			utls.ECDSAWithP256AndSHA256, utls.PSSWithSHA256, utls.PKCS1WithSHA256,
		},
	})
	return nil
}
