// Package vless is a from-scratch prototype of VLESS over a
// REALITY-style TLS camouflage transport.
//
// REALITY idea (as in Xray): the server owns an X25519 key pair and a
// "dest" target site. By default dest is our own domain on 443
// (the local PX camouflage site, real certificate for the domain)
// and the SNI is that same domain. A client that knows
// the public key proves it inside the TLS ClientHello itself: the
// 32-byte session ID carries an AEAD-sealed token keyed by
// ECDH(client ephemeral key share, server public key). The server
// peeks at the ClientHello; if the token verifies (and the short ID
// and SNI match), it terminates TLS itself with a certificate whose
// key is derived from the same ECDH secret, so the client can verify
// the server really holds the private key. If anything does not
// verify, the raw byte stream is spliced through to dest untouched,
// so a prober or browser sees the genuine target site, certificate
// and all, and cannot tell a node lives on the port.
//
// Inside the TLS connection the payload is plain VLESS (version 0,
// UUID auth, TCP/UDP commands, length-framed UDP packets).
//
// This is an independent implementation of the concept: the auth
// token format, key derivation and certificate derivation are our
// own, so it does NOT interoperate with Xray/sing-box REALITY. See
// SPEC.md for the exact wire format and limitations.
package vless

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrAuth     = errors.New("vless: authentication failed")
	ErrReplay   = errors.New("vless: replay detected")
	ErrProtocol = errors.New("vless: protocol error")
)

// PingTarget is a reserved node target: instead of dialing
// upstream, the server echoes the stream back. Clients use it to
// measure one real round trip on an established connection
// (latency display), excluding TCP/REALITY handshake setup and
// any server->target leg.
const PingTarget = "vless-ping:0"

// Legacy reserved targets from before the vlessplus->vless rename.
// The server keeps accepting them so old clients keep working, and
// the client retries them against old servers that do not know the
// new names yet. These two aliases are the only place the old name
// survives on the wire; nothing new should send them first.
const (
	legacyPingTarget = "vlessplus-ping:0"
	legacyMuxTarget  = "vlessplus-mux:0"
)

// isPingTarget reports whether target is the ping echo target
// (new or legacy spelling). legacyOnly simulates a pre-rename
// server in tests: it knows only the legacy spelling.
func isPingTarget(target string, legacyOnly bool) bool {
	if legacyOnly {
		return target == legacyPingTarget
	}
	return target == PingTarget || target == legacyPingTarget
}

func isMuxTarget(target string, legacyOnly bool) bool {
	if legacyOnly {
		return target == legacyMuxTarget
	}
	return target == MuxTarget || target == legacyMuxTarget
}

// --- UUID ---

type UUID [16]byte

func GenerateUUID() UUID {
	var u UUID
	if _, err := rand.Read(u[:]); err != nil {
		panic(err)
	}
	u[6] = u[6]&0x0f | 0x40 // version 4
	u[8] = u[8]&0x3f | 0x80 // variant 10
	return u
}

func ParseUUID(s string) (UUID, error) {
	var u UUID
	s = strings.TrimSpace(s)
	hexStr := strings.ReplaceAll(s, "-", "")
	if len(hexStr) != 32 {
		return u, fmt.Errorf("vless: bad UUID %q", s)
	}
	b, err := hex.DecodeString(hexStr)
	if err != nil {
		return u, fmt.Errorf("vless: bad UUID %q", s)
	}
	copy(u[:], b)
	return u, nil
}

func (u UUID) String() string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// --- REALITY keys / short ID ---

// GenerateRealityKeypair returns a fresh X25519 key pair in the
// raw-url base64 form used by vless:// links (pbk=) and server config.
func GenerateRealityKeypair() (privateKey, publicKey string) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(k.Bytes()),
		base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
}

func parseX25519Key(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, fmt.Errorf("vless: key must be base64 of 32 bytes")
}

func ParseRealityPrivateKey(s string) (*ecdh.PrivateKey, error) {
	b, err := parseX25519Key(s)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPrivateKey(b)
}

func ParseRealityPublicKey(s string) (*ecdh.PublicKey, error) {
	b, err := parseX25519Key(s)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPublicKey(b)
}

// ShortID is the 8-byte client identifier carried in the auth token;
// links write it as hex (sid=), 0-16 hex chars, right-padded with
// zero bytes. The empty short ID is all zero bytes.
type ShortID [8]byte

func GenerateShortID() string {
	var s ShortID
	if _, err := rand.Read(s[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(s[:])
}

func ParseShortID(s string) (ShortID, error) {
	var sid ShortID
	s = strings.TrimSpace(s)
	if len(s)%2 != 0 || len(s) > 16 {
		return sid, fmt.Errorf("vless: short ID must be 0-16 even hex chars")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return sid, fmt.Errorf("vless: bad short ID %q", s)
	}
	copy(sid[:], b)
	return sid, nil
}

func (s ShortID) String() string {
	// Trim trailing zero bytes, as Xray links do.
	b := s[:]
	for len(b) > 0 && b[len(b)-1] == 0 {
		b = b[:len(b)-1]
	}
	return hex.EncodeToString(b)
}

// --- key derivation (HKDF-SHA256, RFC 5869) ---

func hkdfSHA256(secret, salt []byte, info string, length int) []byte {
	if salt == nil {
		salt = make([]byte, sha256.Size)
	}
	extract := hmac.New(sha256.New, salt)
	extract.Write(secret)
	prk := extract.Sum(nil)
	out := make([]byte, 0, length)
	var t []byte
	for counter := byte(1); len(out) < length; counter++ {
		expand := hmac.New(sha256.New, prk)
		expand.Write(t)
		expand.Write([]byte(info))
		expand.Write([]byte{counter})
		t = expand.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

// HKDF info strings are wire constants: every deployed peer
// derives the auth-token and certificate keys with exactly these
// values, so they keep their pre-rename spelling forever.
// Changing them would break authentication against every old
// server/client; they never appear on the wire or in any UI.
const (
	authInfo = "vlessplus reality auth v1"
	certInfo = "vlessplus reality cert v1"
)

// Auth token plaintext (16 bytes), sealed into the 32-byte ClientHello
// session ID: version(1) || unix time(4, BE) || short ID(8) ||
// random(3). AES-256-GCM adds a 16-byte tag: 16+16 = 32 exactly.
// Key = HKDF(ECDH secret, salt = client random), nonce = client
// random[:12]. An observer sees a random-looking session ID, exactly
// like a browser's TLS 1.3 compatibility session ID.
const authVersion = 1
const authPlainLen = 16

func authAEAD(shared, clientRandom []byte) cipher.AEAD {
	key := hkdfSHA256(shared, clientRandom, authInfo, 32)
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

func sealAuthToken(shared, clientRandom []byte, sid ShortID, now time.Time) []byte {
	plain := make([]byte, authPlainLen)
	plain[0] = authVersion
	binary.BigEndian.PutUint32(plain[1:5], uint32(now.Unix()))
	copy(plain[5:13], sid[:])
	if _, err := rand.Read(plain[13:16]); err != nil {
		panic(err)
	}
	return authAEAD(shared, clientRandom).Seal(nil, clientRandom[:12], plain, nil)
}

// openAuthToken verifies a session ID token. Any failure is ErrAuth;
// the server treats it exactly like a browser probe (forward to dest).
func openAuthToken(shared, clientRandom, sessionID []byte) (ShortID, time.Time, error) {
	var sid ShortID
	if len(sessionID) != 32 || len(clientRandom) != 32 {
		return sid, time.Time{}, ErrAuth
	}
	plain, err := authAEAD(shared, clientRandom).Open(nil, clientRandom[:12], sessionID, nil)
	if err != nil || len(plain) != authPlainLen || plain[0] != authVersion {
		return sid, time.Time{}, ErrAuth
	}
	copy(sid[:], plain[5:13])
	ts := time.Unix(int64(binary.BigEndian.Uint32(plain[1:5])), 0)
	return sid, ts, nil
}

// --- replay defence ---

// ReplayCache remembers seen auth tokens inside the timestamp window.
// A replayed ClientHello cannot complete TLS anyway (the replayer
// lacks the ephemeral private key), but caching also stops a captured
// hello from being used to make the server terminate TLS repeatedly.
//
// The cache is bounded (max entries, oldest evicted first) and
// expiry cleanup is amortised: entries sit in an insertion-ordered
// queue and only the expired/evicted front is popped, never a
// full-table scan per check. An entry only needs to live until
// ts+window — after that the timestamp check rejects the token
// anyway — so expiry is keyed to the token time, not arrival time.
type ReplayCache struct {
	mu     sync.Mutex
	seen   map[[32]byte]time.Time // token hash -> expiry (ts+window)
	queue  []replayEntry          // insertion order, front = oldest
	head   int                    // first live index in queue
	max    int
	window time.Duration
	now    func() time.Time
}

type replayEntry struct {
	hash   [32]byte
	expiry time.Time
}

// defaultReplayCacheMax bounds replay memory (~a few MB) while
// holding far more tokens than the 2*window validity span sees
// from real clients (mux means one token per session, not stream).
const defaultReplayCacheMax = 32768

func NewReplayCache() *ReplayCache {
	return &ReplayCache{seen: make(map[[32]byte]time.Time),
		max: defaultReplayCacheMax, window: 120 * time.Second, now: time.Now}
}

// popFrontLocked drops the oldest queue entry, deleting it from
// seen only if the map still holds that exact insertion (a token
// re-recorded after expiry leaves a stale queue entry behind).
func (r *ReplayCache) popFrontLocked() {
	e := r.queue[r.head]
	r.head++
	if exp, ok := r.seen[e.hash]; ok && exp.Equal(e.expiry) {
		delete(r.seen, e.hash)
	}
	// Compact occasionally so the backing array does not grow
	// without bound behind head.
	if r.head >= 1024 && r.head*2 >= len(r.queue) {
		r.queue = append([]replayEntry(nil), r.queue[r.head:]...)
		r.head = 0
	}
}

// pruneLocked removes expired entries from the queue front. Entry
// expiries are not perfectly ordered (token timestamps may skew
// ±window), so an expired entry behind a live front can linger —
// but the max cap bounds total size regardless, and Check treats
// an expired map entry as absent.
func (r *ReplayCache) pruneLocked(now time.Time) {
	for r.head < len(r.queue) && now.After(r.queue[r.head].expiry) {
		r.popFrontLocked()
	}
}

// Check validates the token timestamp and records the token.
func (r *ReplayCache) Check(sessionID []byte, ts time.Time) error {
	now := r.now()
	if d := now.Sub(ts); d > r.window || d < -r.window {
		return ErrAuth
	}
	h := sha256.Sum256(sessionID)
	expiry := ts.Add(r.window)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)
	if exp, ok := r.seen[h]; ok && !now.After(exp) {
		return ErrReplay
	}
	// Enforce the cap before inserting: evict oldest first.
	// Evicting a still-valid token only re-opens replay of a
	// hello that cannot complete TLS (no ephemeral key);
	// rejecting new logins instead would be a worse failure.
	for r.max > 0 && len(r.seen) >= r.max && r.head < len(r.queue) {
		r.popFrontLocked()
	}
	r.seen[h] = expiry
	r.queue = append(r.queue, replayEntry{hash: h, expiry: expiry})
	return nil
}

// --- VLESS address codec (ATYP: 1=IPv4, 2=domain, 3=IPv6) ---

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
	// Port comes before the address in VLESS.
	out = append(out, byte(port>>8), byte(port))
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = append(out, 1)
			out = append(out, ip4...)
		} else {
			out = append(out, 3)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, ErrProtocol
		}
		out = append(out, 2, byte(len(host)))
		out = append(out, host...)
	}
	return out, nil
}

// decodeAddr parses port+ATYP+address from b, returning host:port and
// bytes consumed.
func decodeAddr(b []byte) (string, int, error) {
	if len(b) < 3 {
		return "", 0, ErrProtocol
	}
	port := binary.BigEndian.Uint16(b[0:2])
	var host string
	n := 0
	switch b[2] {
	case 1:
		if len(b) < 7 {
			return "", 0, ErrProtocol
		}
		host, n = net.IP(b[3:7]).String(), 7
	case 3:
		if len(b) < 19 {
			return "", 0, ErrProtocol
		}
		host, n = net.IP(b[3:19]).String(), 19
	case 2:
		if len(b) < 4 || len(b) < 4+int(b[3]) {
			return "", 0, ErrProtocol
		}
		host, n = string(b[4:4+int(b[3])]), 4+int(b[3])
	default:
		return "", 0, ErrProtocol
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), n, nil
}
