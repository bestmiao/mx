// Package ss is a prototype upgrade of Shadowsocks 2022.
//
// It keeps the SS2022 session design (per-session salt, BLAKE3-derived
// subkey, AES-256-GCM AEAD, timestamp + salt replay defence) and adds:
//   - a real TLS 1.3 outer layer with a decoy website for probers (TCP)
//   - Salamander-style obfuscation + port hopping (UDP)
//   - random handshake garbage padding (client 0..1024 bytes,
//     server 0..512, uniform length) and auth-failure rate limiting
//   - session merging (concurrent dials share one mux session)
//     with random-lifetime (90..150s) session key rotation for
//     both the mux session and the UDP session ID
package ss

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zeebo/blake3"
)

const (
	KeySize    = 32 // AES-256
	SaltSize   = 32
	TagSize    = 16
	MaxChunk   = 0x3FFF // SS2022 chunk payload cap
	fixedHdr   = 11     // type(1) + timestamp(8) + variable length(2)
	typeReq    = 0
	typeResp   = 1
	udpHdrSize = 8 + 8 + 8 // session id + packet id + timestamp
)

// PingTarget is a reserved node target: instead of dialing
// upstream, the server echoes the stream back. Clients use it to
// measure one real round trip on an established connection
// (latency display), excluding TCP/TLS/header setup handshakes.
const PingTarget = "ss-ping:0"

// MuxTarget is a reserved node target: the established AEAD
// stream becomes a yamux session carrying many TCP streams over
// one TLS connection (no per-connection handshake). Servers
// predating mux reject the dial; clients fall back to classic
// one-connection-per-stream mode.
const MuxTarget = "ss-mux:0"

// Legacy reserved targets from before the ssplus->ss rename.
// Servers accept both spellings so old clients keep working;
// clients only ever send the new spellings, except PingContext
// retrying legacyPingTarget once against a pre-rename server
// (which does not know PingTarget). These two constants, the
// SSPLUS_PSK env fallback in cmd/ss and the UDP obfuscation
// context string (udp.go) are the only places the old name
// survives on purpose, all for wire/deployment compatibility.
const (
	legacyPingTarget = "ssplus-ping:0"
	legacyMuxTarget  = "ssplus-mux:0"
)

func isPingTarget(target string) bool {
	return target == PingTarget || target == legacyPingTarget
}

func isMuxTarget(target string) bool {
	return target == MuxTarget || target == legacyMuxTarget
}

// Handshake garbage padding (uniform random length, no fixed
// size fingerprint): the client pads its request header with
// 0..clientPadMax random bytes, the server its response with
// 0..serverPadMax. Old peers accept both: readHeader allows a
// variable header up to 8192 bytes, and clients ignore response
// padding beyond the echoed salt.
const (
	clientPadMax = 1024
	serverPadMax = 512
)

// Session key rotation: mux sessions and UDP session IDs live a
// random 90..150s, then rotate to a fresh salt/session ID (new
// AEAD subkey) without dropping established streams/flows. The
// lifetime is random so rotation timing itself is not a fixed
// fingerprint. Package-level vars so tests can shrink them.
var (
	muxSessionLifetime = randomSessionLifetime
	udpSessionLifetime = randomSessionLifetime
)

func randomSessionLifetime() time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(60*time.Second)))
	if err != nil {
		return 120 * time.Second
	}
	return 90*time.Second + time.Duration(n.Int64())
}

var (
	ErrAuth      = errors.New("ss: authentication failed")
	ErrReplay    = errors.New("ss: replay detected")
	ErrTimestamp = errors.New("ss: timestamp out of window")
	ErrProtocol  = errors.New("ss: protocol error")
)

// GeneratePSK returns a fresh base64-encoded 32-byte pre-shared key.
func GeneratePSK() string {
	b := make([]byte, KeySize)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// ParsePSK accepts standard or raw-url base64 of exactly 32 bytes.
func ParsePSK(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding, base64.URLEncoding} {
		if b, err := enc.DecodeString(strings.TrimSpace(s)); err == nil && len(b) == KeySize {
			return b, nil
		}
	}
	return nil, fmt.Errorf("ss: PSK must be base64 of %d bytes", KeySize)
}

func subkey(psk, salt []byte) cipher.AEAD {
	material := make([]byte, 0, len(psk)+len(salt))
	material = append(material, psk...)
	material = append(material, salt...)
	key := make([]byte, KeySize)
	blake3.DeriveKey("shadowsocks 2022 session subkey", material, key)
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

// nonceCounter is the SS2022 little-endian AEAD nonce counter.
type nonceCounter struct{ n [12]byte }

func (c *nonceCounter) next() []byte {
	out := make([]byte, 12)
	copy(out, c.n[:])
	for i := 0; i < 12; i++ {
		c.n[i]++
		if c.n[i] != 0 {
			break
		}
	}
	return out
}

// --- address codec (SOCKS5-style ATYP) ---

func encodeAddr(hostport string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, ErrProtocol
	}
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = append(out, 1)
			out = append(out, ip4...)
		} else {
			out = append(out, 4)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, ErrProtocol
		}
		out = append(out, 3, byte(len(host)))
		out = append(out, host...)
	}
	return append(out, byte(port>>8), byte(port)), nil
}

func decodeAddr(b []byte) (string, int, error) {
	if len(b) < 1 {
		return "", 0, ErrProtocol
	}
	var host string
	n := 0
	switch b[0] {
	case 1:
		if len(b) < 7 {
			return "", 0, ErrProtocol
		}
		host, n = net.IP(b[1:5]).String(), 5
	case 4:
		if len(b) < 19 {
			return "", 0, ErrProtocol
		}
		host, n = net.IP(b[1:17]).String(), 17
	case 3:
		if len(b) < 2 || len(b) < 2+int(b[1])+2 {
			return "", 0, ErrProtocol
		}
		host, n = string(b[2:2+int(b[1])]), 2+int(b[1])
	default:
		return "", 0, ErrProtocol
	}
	port := binary.BigEndian.Uint16(b[n : n+2])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), n + 2, nil
}

// --- replay defence: salt cache + timestamp window (SS2022) ---

type ReplayCache struct {
	mu     sync.Mutex
	seen   map[[32]byte]time.Time
	window time.Duration
	now    func() time.Time
}

func NewReplayCache() *ReplayCache {
	return &ReplayCache{seen: make(map[[32]byte]time.Time), window: 60 * time.Second, now: time.Now}
}

// Check validates the timestamp and records the salt; a second use of the
// same salt inside the window is a replay.
func (r *ReplayCache) Check(salt []byte, ts int64) error {
	now := r.now()
	if d := now.Unix() - ts; d > int64(r.window/time.Second) || d < -int64(r.window/time.Second) {
		return ErrTimestamp
	}
	h := sha256.Sum256(salt)
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, exp := range r.seen {
		if now.After(exp) {
			delete(r.seen, k)
		}
	}
	if _, ok := r.seen[h]; ok {
		return ErrReplay
	}
	r.seen[h] = now.Add(2 * r.window)
	return nil
}

// --- chunked AEAD stream (SS2022 framing) ---

type streamWriter struct {
	mu    sync.Mutex
	w     io.Writer
	aead  cipher.AEAD
	nonce nonceCounter
}

func (s *streamWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > MaxChunk {
			chunk = chunk[:MaxChunk]
		}
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(chunk)))
		if _, err := s.w.Write(s.aead.Seal(nil, s.nonce.next(), lenBuf[:], nil)); err != nil {
			return total, err
		}
		if _, err := s.w.Write(s.aead.Seal(nil, s.nonce.next(), chunk, nil)); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

type streamReader struct {
	r     io.Reader
	aead  cipher.AEAD
	nonce nonceCounter
	buf   []byte
}

func (s *streamReader) Read(p []byte) (int, error) {
	for len(s.buf) == 0 {
		lenEnc := make([]byte, 2+TagSize)
		if _, err := io.ReadFull(s.r, lenEnc); err != nil {
			return 0, err
		}
		lenPlain, err := s.aead.Open(nil, s.nonce.next(), lenEnc, nil)
		if err != nil {
			return 0, ErrAuth
		}
		n := int(binary.BigEndian.Uint16(lenPlain))
		if n == 0 || n > MaxChunk {
			return 0, ErrProtocol
		}
		enc := make([]byte, n+TagSize)
		if _, err := io.ReadFull(s.r, enc); err != nil {
			return 0, err
		}
		plain, err := s.aead.Open(nil, s.nonce.next(), enc, nil)
		if err != nil {
			return 0, ErrAuth
		}
		s.buf = plain
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

// randPadding returns 0..max random bytes, length uniform over
// the whole range (crypto/rand.Int, no modulo bias, no fixed
// size fingerprint). Padding is camouflage, not key material:
// if the random source fails it degrades to no padding rather
// than failing the connection.
func randPadding(max int) []byte {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)+1))
	if err != nil {
		return nil
	}
	p := make([]byte, n.Int64())
	if _, err := rand.Read(p); err != nil {
		return nil
	}
	return p
}

// writeHeader seals salt + fixed header + variable header. It returns the
// salt and the AEAD/nonce state positioned for chunk data.
func writeHeader(w io.Writer, psk []byte, typ byte, variable []byte) ([]byte, *streamWriter, error) {
	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	aead := subkey(psk, salt)
	nonce := &nonceCounter{}
	fixed := make([]byte, fixedHdr)
	fixed[0] = typ
	binary.BigEndian.PutUint64(fixed[1:9], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(fixed[9:11], uint16(len(variable)))
	var out []byte
	out = append(out, salt...)
	out = aead.Seal(out, nonce.next(), fixed, nil)
	out = aead.Seal(out, nonce.next(), variable, nil)
	if _, err := w.Write(out); err != nil {
		return nil, nil, err
	}
	return salt, &streamWriter{w: w, aead: aead, nonce: *nonce}, nil
}

// readHeader reads and authenticates a header. Any AEAD failure is ErrAuth,
// indistinguishable from a wrong PSK.
func readHeader(r io.Reader, psk []byte, wantType byte) (salt []byte, variable []byte, sr *streamReader, ts int64, err error) {
	salt = make([]byte, SaltSize)
	if _, err = io.ReadFull(r, salt); err != nil {
		return nil, nil, nil, 0, err
	}
	aead := subkey(psk, salt)
	nonce := &nonceCounter{}
	fixedEnc := make([]byte, fixedHdr+TagSize)
	if _, err = io.ReadFull(r, fixedEnc); err != nil {
		return nil, nil, nil, 0, err
	}
	fixed, err := aead.Open(nil, nonce.next(), fixedEnc, nil)
	if err != nil {
		return nil, nil, nil, 0, ErrAuth
	}
	if fixed[0] != wantType {
		return nil, nil, nil, 0, ErrProtocol
	}
	ts = int64(binary.BigEndian.Uint64(fixed[1:9]))
	varLen := int(binary.BigEndian.Uint16(fixed[9:11]))
	if varLen > 8192 {
		return nil, nil, nil, 0, ErrProtocol
	}
	varEnc := make([]byte, varLen+TagSize)
	if _, err = io.ReadFull(r, varEnc); err != nil {
		return nil, nil, nil, 0, err
	}
	variable, err = aead.Open(nil, nonce.next(), varEnc, nil)
	if err != nil {
		return nil, nil, nil, 0, ErrAuth
	}
	return salt, variable, &streamReader{r: r, aead: aead, nonce: *nonce}, ts, nil
}

// readAddr reads one SOCKS5-style address from r (mux stream header).
func readAddr(r io.Reader) (string, error) {
	var head [1]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return "", err
	}
	var rest int
	switch head[0] {
	case 1:
		rest = 4 + 2
	case 4:
		rest = 16 + 2
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		buf := append([]byte{3, l[0]}, make([]byte, int(l[0])+2)...)
		if _, err := io.ReadFull(r, buf[2:]); err != nil {
			return "", err
		}
		target, _, err := decodeAddr(buf)
		return target, err
	default:
		return "", ErrProtocol
	}
	buf := append([]byte{head[0]}, make([]byte, rest)...)
	if _, err := io.ReadFull(r, buf[1:]); err != nil {
		return "", err
	}
	target, _, err := decodeAddr(buf)
	return target, err
}
