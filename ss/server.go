package ss

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// maxUDPSessions caps the server-side UDP session table;
	// beyond it the least-recently-used session is evicted.
	maxUDPSessions = 1024
	// udpKnockWindow is how long an authenticated TCP session
	// (the knock) keeps UDP open for its source IP. A live TCP
	// session refreshes it; see knockRegister/knockRefresher.
	udpKnockWindow = 10 * time.Minute
	// Auth-failure ban: banThreshold failures inside banWindow
	// ban the IP for banDuration. Failures during the ban do
	// not extend it.
	banThreshold      = 10
	banWindow         = 10 * time.Minute
	banDuration       = time.Hour
	failSweepInterval = time.Minute
	udpIdleTimeout    = 300 * time.Second
)

type ServerConfig struct {
	PSK          []byte
	TCPAddr      string // TLS listen address, e.g. ":9443"
	UDPBasePort  int    // first UDP hopping port, 0 disables UDP
	UDPHopCount  int    // listen UDPBasePort .. UDPBasePort+count-1
	CertFile     string
	KeyFile      string
	DecoyName    string // decoy site title
	AllowPrivate bool   // allow relaying to private/reserved targets (tests)
	ExitIP       string // exit IP reported via ExitTarget; empty = auto-detect
}

type Server struct {
	cfg    ServerConfig
	game   gameGateHolder // 游戏流量优先（下载让路）
	replay *ReplayCache
	certs  *certReloader
	mu     sync.Mutex
	fails  map[string]*failRecord
	// knock maps a normalized source IP to its UDP window
	// expiry, registered by authenticated TCP sessions.
	knock       map[string]time.Time
	udpSess     map[string]*udpSession
	udpSessByID map[string]*udpSession // sessionID|target index (roaming)
	udpReply    map[string]*udpReplyCounter
	tcpLn       []net.Listener
	udpConn     []*net.UDPConn
	done        chan struct{}

	lastFailSweep time.Time
	// Unknocked-UDP decrypt budget (guarded by mu): valid-PSK
	// packets are accepted without a TCP knock (see
	// handleUDPInternal), so unauthenticated floods must not
	// turn that into a free AEAD-decrypt CPU sink.
	unknockWindowStart time.Time
	unknockCount       int
	udpSessionCap      int
	now                func() time.Time
	lookupIP           func(ctx context.Context, host string) ([]net.IP, error)
	randRead           func([]byte) (int, error)
}

func NewServer(cfg ServerConfig) *Server {
	if cfg.DecoyName == "" {
		cfg.DecoyName = "Home Media Center"
	}
	return &Server{cfg: cfg, replay: NewReplayCache(),
		fails:       make(map[string]*failRecord),
		knock:       make(map[string]time.Time),
		udpSess:     make(map[string]*udpSession),
		udpSessByID: make(map[string]*udpSession),
		udpReply:    make(map[string]*udpReplyCounter),
		done:        make(chan struct{}), udpSessionCap: maxUDPSessions,
		now: time.Now, randRead: rand.Read,
		lookupIP: func(ctx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", host)
		}}
}

func (s *Server) nowTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *Server) readRand(b []byte) (int, error) {
	if s.randRead != nil {
		return s.randRead(b)
	}
	return rand.Read(b)
}

func (s *Server) Start() error {
	// Hot-reload the certificate (ACME renewals) via
	// GetCertificate instead of pinning the pair loaded here;
	// the initial load still fails Start on a bad pair.
	s.certs = &certReloader{certFile: s.cfg.CertFile, keyFile: s.cfg.KeyFile}
	if _, err := s.certs.getCertificate(nil); err != nil {
		return err
	}
	tlsCfg := &tls.Config{GetCertificate: s.certs.getCertificate,
		MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}
	if _, _, err := net.SplitHostPort(s.cfg.TCPAddr); err != nil {
		return err
	}
	ln, err := tls.Listen("tcp", s.cfg.TCPAddr, tlsCfg)
	if err != nil {
		s.Close()
		return err
	}
	s.tcpLn = append(s.tcpLn, ln)
	go s.acceptLoop(ln)
	if s.cfg.UDPBasePort > 0 {
		host, _, _ := net.SplitHostPort(s.cfg.TCPAddr)
		count := s.cfg.UDPHopCount
		if count <= 0 {
			count = 1
		}
		for i := 0; i < count; i++ {
			addr := &net.UDPAddr{IP: net.ParseIP(host), Port: s.cfg.UDPBasePort + i}
			if host == "" {
				addr.IP = nil
			}
			conn, err := net.ListenUDP("udp", addr)
			if err != nil {
				s.Close()
				return err
			}
			s.udpConn = append(s.udpConn, conn)
			conn.SetReadBuffer(4 << 20)
			conn.SetWriteBuffer(4 << 20)
			go s.udpLoop(conn)
		}
	}
	return nil
}

func (s *Server) Close() {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	for _, ln := range s.tcpLn {
		ln.Close()
	}
	for _, c := range s.udpConn {
		c.Close()
	}
}

// certReloader serves the current certificate and reloads it
// when the cert/key files change on disk (mtime or size), so
// ACME renewals take effect without a restart. Same approach
// as evo/server's certReloader: lock-free fast path on an
// atomic snapshot, reload under a mutex with a recheck, and a
// failed reload keeps serving the previous certificate.
type certSnapshot struct {
	cert     *tls.Certificate
	certMod  time.Time
	keyMod   time.Time
	certSize int64
	keySize  int64
}

type certReloader struct {
	certFile string
	keyFile  string
	mu       sync.Mutex // only held while actually reloading
	cur      atomic.Pointer[certSnapshot]
	// lastFailed is the file signature of the last failed
	// reload (guarded by mu): while the files stay in that
	// state, handshakes serve the old pair without retrying
	// the load (and re-logging) every time.
	lastFailed *certSnapshot
}

func (c *certReloader) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cs, err1 := os.Stat(c.certFile)
	ks, err2 := os.Stat(c.keyFile)
	snap := c.cur.Load()
	if snap != nil {
		if err1 != nil || err2 != nil {
			// Files momentarily gone (mid-renewal rename):
			// keep serving the old pair rather than failing
			// handshakes or retrying a load every handshake.
			return snap.cert, nil
		}
		if cs.ModTime().Equal(snap.certMod) && ks.ModTime().Equal(snap.keyMod) &&
			cs.Size() == snap.certSize && ks.Size() == snap.keySize {
			return snap.cert, nil
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	snap = c.cur.Load()
	if snap != nil && err1 == nil && err2 == nil &&
		cs.ModTime().Equal(snap.certMod) && ks.ModTime().Equal(snap.keyMod) &&
		cs.Size() == snap.certSize && ks.Size() == snap.keySize {
		return snap.cert, nil
	}
	if snap != nil && c.lastFailed != nil && err1 == nil && err2 == nil &&
		cs.ModTime().Equal(c.lastFailed.certMod) &&
		ks.ModTime().Equal(c.lastFailed.keyMod) &&
		cs.Size() == c.lastFailed.certSize && ks.Size() == c.lastFailed.keySize {
		return snap.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		if snap != nil {
			log.Printf("ss: cert reload failed, keep old: %v", err)
			if err1 == nil && err2 == nil {
				c.lastFailed = &certSnapshot{certMod: cs.ModTime(),
					keyMod: ks.ModTime(), certSize: cs.Size(), keySize: ks.Size()}
			}
			return snap.cert, nil
		}
		return nil, err
	}
	c.lastFailed = nil
	next := &certSnapshot{cert: &cert}
	if err1 == nil {
		next.certMod, next.certSize = cs.ModTime(), cs.Size()
	} else if snap != nil {
		next.certMod, next.certSize = snap.certMod, snap.certSize
	}
	if err2 == nil {
		next.keyMod, next.keySize = ks.ModTime(), ks.Size()
	} else if snap != nil {
		next.keyMod, next.keySize = snap.keyMod, snap.keySize
	}
	c.cur.Store(next)
	if snap != nil {
		log.Printf("ss: certificate reloaded")
	}
	return next.cert, nil
}

func (s *Server) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go s.handleTCP(conn)
	}
}

type failRecord struct {
	fails       []time.Time
	bannedUntil time.Time
}

// authFailure records a failed authentication; banThreshold
// failures in banWindow ban the IP for banDuration (decoy is
// still served, relaying is refused). Failures that arrive
// while the IP is already banned are ignored: they must not
// extend the ban, or a prober (or a misconfigured client
// retrying) would keep the IP banned forever.
func (s *Server) authFailure(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowTime()
	s.sweepFailsLocked(now)
	rec := s.fails[ip]
	if rec == nil {
		rec = &failRecord{}
		s.fails[ip] = rec
	}
	if now.Before(rec.bannedUntil) {
		return
	}
	if !rec.bannedUntil.IsZero() {
		// Ban just expired: start from a clean slate.
		rec.bannedUntil = time.Time{}
		rec.fails = nil
	}
	rec.fails = pruneFails(rec.fails, now)
	rec.fails = append(rec.fails, now)
	if len(rec.fails) >= banThreshold {
		rec.bannedUntil = now.Add(banDuration)
		rec.fails = nil
	}
}

func (s *Server) banned(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowTime()
	s.sweepFailsLocked(now)
	rec := s.fails[ip]
	if rec == nil || rec.bannedUntil.IsZero() {
		return false
	}
	if now.Before(rec.bannedUntil) {
		return true
	}
	delete(s.fails, ip) // expired ban
	return false
}

// authSuccess clears the failure record: a client that just
// proved the PSK should not sit one typo away from a ban
// because of earlier failures. Only called for IPs that are
// not currently banned.
func (s *Server) authSuccess(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Never clear a ban that is currently in force (it may
	// have been imposed by concurrent failures after this
	// connection passed the banned check).
	if rec := s.fails[ip]; rec != nil && s.nowTime().Before(rec.bannedUntil) {
		return
	}
	delete(s.fails, ip)
}

func pruneFails(fails []time.Time, now time.Time) []time.Time {
	kept := fails[:0]
	for _, t := range fails {
		if now.Sub(t) < banWindow {
			kept = append(kept, t)
		}
	}
	return kept
}

// sweepFailsLocked drops expired records so the fails map
// cannot grow without bound under probing from many IPs.
// Runs at most once per failSweepInterval; caller holds s.mu.
func (s *Server) sweepFailsLocked(now time.Time) {
	if !s.lastFailSweep.IsZero() && now.Sub(s.lastFailSweep) < failSweepInterval {
		return
	}
	s.lastFailSweep = now
	for ip, rec := range s.fails {
		if now.Before(rec.bannedUntil) {
			continue
		}
		if !rec.bannedUntil.IsZero() {
			delete(s.fails, ip) // expired ban
			continue
		}
		rec.fails = pruneFails(rec.fails, now)
		if len(rec.fails) == 0 {
			delete(s.fails, ip)
		}
	}
}

func (s *Server) handleTCP(conn net.Conn) {
	defer conn.Close()
	ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(conn)
	// Peek: HTTP probes get the decoy site directly. Anything else is
	// tried as an ss header; failure also gets the decoy, so a
	// prober with a wrong PSK sees exactly what a browser sees.
	if peek, _ := br.Peek(4); len(peek) == 4 && isHTTPMethod(string(peek)) {
		s.serveDecoyHTTP(br, conn)
		return
	}
	salt, variable, sr, ts, err := readHeader(br, s.cfg.PSK, typeReq)
	if err != nil {
		s.authFailure(ip)
		s.serveDecoy(br, conn)
		return
	}
	if err := s.replay.Check(salt, ts); err != nil || s.banned(ip) {
		s.authFailure(ip)
		s.serveDecoy(br, conn)
		return
	}
	s.authSuccess(ip)
	// Knock: this authenticated TCP session opens the UDP
	// window for its source IP (refreshed while it lives).
	s.knockRegister(ip)
	stopKnock := s.knockRefresher(ip)
	defer stopKnock()
	target, n, err := decodeAddr(variable)
	if err != nil || len(variable) < n+2 {
		s.serveDecoy(br, conn)
		return
	}
	padLen := int(variable[n])<<8 | int(variable[n+1])
	initial := variable[n+2:]
	if padLen > len(initial) {
		s.serveDecoy(br, conn)
		return
	}
	initial = initial[padLen:]
	// Response header echoes the request salt (SS2022) with padding.
	writeResp := func() (io.Writer, error) {
		respVar := append(append([]byte{}, salt...), 0, 0)
		pad := randPadding(serverPadMax)
		respVar[len(respVar)-2] = byte(len(pad) >> 8)
		respVar[len(respVar)-1] = byte(len(pad))
		respVar = append(respVar, pad...)
		_, sw, err := writeHeader(conn, s.cfg.PSK, typeResp, respVar)
		return sw, err
	}
	if isMuxTarget(target) {
		conn.SetDeadline(time.Time{})
		sw, err := writeResp()
		if err != nil {
			return
		}
		s.serveMux(conn, sr, sw, ip)
		return
	}
	if isExitTarget(target) {
		// Exit-IP probe: report our own exit IP, no upstream
		// dial (restricted nodes reject IP-echo services).
		conn.SetDeadline(time.Time{})
		sw, err := writeResp()
		if err != nil {
			return
		}
		if ip := s.exitIP(); ip != "" {
			io.WriteString(sw, ip+"\n")
		}
		return
	}
	if isPingTarget(target) {
		// Latency probe: echo the stream, no upstream dial.
		conn.SetDeadline(time.Time{})
		sw, err := writeResp()
		if err != nil {
			return
		}
		if len(initial) > 0 {
			sw.Write(initial)
		}
		io.Copy(sw, sr)
		return
	}
	// Fresh deadline for resolve+dial+response: the accept
	// deadline may be mostly spent, and writeResp must not
	// run into it after a slow dial.
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	ips, port, err := s.checkTarget(target)
	if err != nil {
		return
	}
	upstream, err := dialValidatedTCP(ips, port, 10*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()
	conn.SetDeadline(time.Time{})
	sw, err := writeResp()
	if err != nil {
		return
	}
	if len(initial) > 0 {
		upstream.Write(initial)
	}
	go func() {
		io.Copy(bulkWriterFor(sw, s.game.get(), nil), upstream)
		if tc, ok := conn.(*tls.Conn); ok {
			tc.CloseWrite()
		}
	}()
	io.Copy(upstream, sr)
}

func isHTTPMethod(s string) bool {
	for _, m := range []string{"GET ", "POST", "HEAD", "PUT ", "DELE", "OPTI", "PRI "} {
		if strings.HasPrefix(s, m) {
			return true
		}
	}
	return false
}

// decoyLogin is the camouflage login page (title
// "Home Media Center" by default). {{NAME}} is
// replaced with DecoyName; the form is static and collects nothing.
const decoyLogin = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{NAME}}</title>
<style>*{box-sizing:border-box}body{margin:0;font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:#101418;color:#e8ecf1;min-height:100vh;display:flex;align-items:center;justify-content:center}
.card{width:340px;max-width:92vw;background:#1a2027;border:1px solid #2a323c;border-radius:14px;padding:36px 32px 30px;box-shadow:0 18px 50px rgba(0,0,0,.45)}
.logo{text-align:center;margin-bottom:8px}.logo .play{display:inline-flex;width:54px;height:54px;border-radius:50%;background:#e50914;align-items:center;justify-content:center}
.logo .play::after{content:"";border-left:16px solid #fff;border-top:10px solid transparent;border-bottom:10px solid transparent;margin-left:5px}
h1{text-align:center;font-size:24px;margin:14px 0 4px;letter-spacing:.04em;font-weight:600}
.sub{text-align:center;color:#8b96a3;font-size:13px;margin:0 0 26px}
label{display:block;font-size:13px;color:#aeb8c2;margin:0 0 6px}
input{width:100%;padding:11px 12px;margin-bottom:16px;border:1px solid #333d48;border-radius:8px;background:#12171d;color:#e8ecf1;font-size:15px;outline:none}
input:focus{border-color:#e50914}
button{width:100%;padding:12px;border:0;border-radius:8px;background:#e50914;color:#fff;font-size:16px;letter-spacing:.3em;cursor:pointer}
button:hover{background:#f6121d}
.err{display:none;background:rgba(229,9,20,.12);border:1px solid rgba(229,9,20,.5);color:#ff8a8f;border-radius:8px;padding:9px 12px;font-size:13px;margin-bottom:16px;text-align:center}
.foot{text-align:center;color:#5f6a76;font-size:12px;margin-top:22px}</style>
</head><body>
<div class="card">
<div class="logo"><span class="play"></span></div>
<h1>{{NAME}}</h1>
<p class="sub">登录后继续观看</p>
<div class="err" id="err">账号或密码不正确，请重试</div>
<form method="post" action="/">
<label for="u">账号</label>
<input id="u" name="username" type="text" autocomplete="username" placeholder="请输入账号">
<label for="p">密码</label>
<input id="p" name="password" type="password" autocomplete="current-password" placeholder="请输入密码">
<button type="submit">登录</button>
</form>
<p class="foot">{{NAME}} &copy; 2026</p>
</div>
<!--ERRSCRIPT-->
</body></html>`

// serveDecoy answers an authentication/protocol failure with
// the decoy site immediately. It must not read from the
// connection first: a wrong-PSK prober has already sent its
// header and is waiting for a response, so a blocking read
// would stall the decoy for the full deadline (and fingerprint
// the node by that delay). Only bytes already buffered are
// inspected, in case the failure carried an HTTP request line.
func (s *Server) serveDecoy(br *bufio.Reader, conn net.Conn) {
	method, path := "", "/"
	if n := br.Buffered(); n > 0 {
		if peek, err := br.Peek(n); err == nil {
			method, path = parseRequestLine(string(peek))
		}
		br.Discard(n)
	}
	s.writeDecoy(conn, method, path)
}

// serveDecoyHTTP answers a plain HTTP probe: read the request
// line (bounded, short deadline) so method/path routing
// matches a real site, then answer. Headers/body are not
// needed and whatever already arrived is discarded.
func (s *Server) serveDecoyHTTP(br *bufio.Reader, conn net.Conn) {
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	method, path := parseRequestLine(readLineLimited(br, 8192))
	if n := br.Buffered(); n > 0 {
		br.Discard(n)
	}
	s.writeDecoy(conn, method, path)
}

func parseRequestLine(s string) (method, path string) {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if parts := strings.Fields(s); len(parts) >= 2 && strings.HasPrefix(parts[1], "/") {
		return parts[0], parts[1]
	}
	return "", "/"
}

func readLineLimited(br *bufio.Reader, limit int) string {
	var line []byte
	for len(line) < limit {
		frag, err := br.ReadSlice('\n')
		line = append(line, frag...)
		if err != bufio.ErrBufferFull {
			break
		}
	}
	if len(line) > limit {
		line = line[:limit]
	}
	return string(line)
}

func (s *Server) writeDecoy(conn net.Conn, method, path string) {
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if path == "/" || path == "/index.html" {
		body := strings.ReplaceAll(decoyLogin, "{{NAME}}", s.cfg.DecoyName)
		errScript := ""
		if method == "POST" {
			errScript = "<script>document.getElementById('err').style.display='block'</script>"
		}
		body = strings.Replace(body, "<!--ERRSCRIPT-->", errScript, 1)
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	} else {
		body := "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.18.0</center></body></html>"
		fmt.Fprintf(conn, "HTTP/1.1 404 Not Found\r\nServer: nginx/1.18.0\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	}
}

// blockedPrefixes are the non-globally-routable ranges a
// relay target must never resolve into (SSRF defence): the
// RFC1918/ULA/loopback/link-local ranges IsPrivate & friends
// cover and the ones they miss — 0/8, CGNAT, protocol
// assignments, documentation, benchmarking, multicast,
// reserved 240/4, NAT64/Teredo/6to4 (embedded IPv4 could
// smuggle a private address past the v4 checks), discard,
// ORCHID and SRv6 SIDs.
var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
		"192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48",
		"100::/64", "2001::/32", "2001:2::/48", "2001:db8::/32",
		"2001:10::/28", "2001:20::/28", "2002::/16", "3fff::/20",
		"5f00::/16", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func isBlockedIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap() // ::ffff:a.b.c.d is judged as a.b.c.d
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsMulticast() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// checkTarget resolves target once, validates every resulting
// IP, and returns the validated IPs and port. Callers must
// dial one of the returned IPs, never the hostname again:
// re-resolving at dial time is the DNS-rebinding hole (first
// lookup public, second lookup private). Any blocked IP in
// the answer rejects the whole target.
func (s *Server) checkTarget(target string) ([]net.IP, int, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, 0, fmt.Errorf("ss: bad target port %q", portStr)
	}
	if host == "" {
		return nil, 0, fmt.Errorf("ss: empty target host")
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else if addr, err := netip.ParseAddr(host); err == nil {
		// IP literal with a zone (fe80::1%eth0): judge the
		// address itself; the zone is dropped.
		ips = []net.IP{net.IP(addr.WithZone("").Unmap().AsSlice())}
	} else {
		lookup := s.lookupIP
		if lookup == nil {
			lookup = func(ctx context.Context, host string) ([]net.IP, error) {
				return net.DefaultResolver.LookupIP(ctx, "ip", host)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ips, err = lookup(ctx, host)
		cancel()
		if err != nil {
			return nil, 0, err
		}
	}
	if len(ips) == 0 {
		return nil, 0, fmt.Errorf("ss: no addresses for %q", host)
	}
	seen := make(map[string]bool, len(ips))
	uniq := ips[:0]
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		if !s.cfg.AllowPrivate && isBlockedIP(ip) {
			return nil, 0, fmt.Errorf("ss: private/reserved target blocked: %s", target)
		}
		if k := ip.String(); !seen[k] {
			seen[k] = true
			uniq = append(uniq, ip)
		}
	}
	return uniq, port, nil
}

// dialValidatedTCP dials the validated IPs in order (the
// hostname is never re-resolved), splitting the timeout
// across attempts so one black-holed address cannot starve
// the rest.
func dialValidatedTCP(ips []net.IP, port int, timeout time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for i, ip := range ips {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		attempt := remaining / time.Duration(len(ips)-i)
		conn, err := net.DialTimeout("tcp",
			net.JoinHostPort(ip.String(), strconv.Itoa(port)), attempt)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("ss: no validated addresses to dial")
	}
	return nil, lastErr
}

// --- UDP knock gate ---
//
// UDP is anti-probing gated: a source IP may use the UDP
// hopping ports while it holds a knock registration,
// created by a successful authenticated SS TCP session from
// that same IP (or by a valid-PSK UDP packet itself, for
// NAT pools where TCP/UDP exit from different IPs) and
// valid for udpKnockWindow (10 minutes).
// The TCP session refreshes the window while it stays alive
// (knockRefresher) and on mux stream activity, so a connected
// client never loses UDP mid-session; after the last TCP
// session ends, UDP stays open for the remaining window, then
// closes. Wrong-PSK packets are silently dropped with no
// reply: a prober scanning the UDP range sees nothing,
// exactly like a closed port. No new wire format: the knock
// is the existing TCP authentication itself, and a
// valid-PSK UDP packet is the same proof.

// normalizeIP canonicalizes an IP string for knock matching:
// TCP may report an IPv4-mapped IPv6 form (::ffff:a.b.c.d)
// where UDP reports plain a.b.c.d for the same host.
func normalizeIP(ip string) string {
	if addr, err := netip.ParseAddr(ip); err == nil {
		return addr.Unmap().String()
	}
	return ip
}

// knockRegister opens/refreshes the UDP window for ip.
func (s *Server) knockRegister(ip string) {
	ip = normalizeIP(ip)
	now := s.nowTime()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.knock == nil {
		s.knock = make(map[string]time.Time)
	}
	if len(s.knock) > 4096 {
		for k, exp := range s.knock {
			if now.After(exp) {
				delete(s.knock, k)
			}
		}
	}
	if exp, ok := s.knock[ip]; ok && exp.Sub(now) > udpKnockWindow/2 {
		return // throttle per-packet refresh
	}
	s.knock[ip] = now.Add(udpKnockWindow)
}

// knockAllowed reports whether ip currently holds a knock.
func (s *Server) knockAllowed(ip string) bool {
	ip = normalizeIP(ip)
	now := s.nowTime()
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.knock[ip]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(s.knock, ip)
		return false
	}
	return true
}

// allowUnknockedOpen rate-limits AEAD-open attempts for
// packets from IPs without a knock registration: a small
// burst budget per second is plenty for a real client
// (its first valid packet registers the IP), while a
// prober flood mostly gets dropped before decryption.
func (s *Server) allowUnknockedOpen() bool {
	now := s.nowTime()
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.unknockWindowStart) >= time.Second {
		s.unknockWindowStart = now
		s.unknockCount = 0
	}
	if s.unknockCount >= 256 {
		return false
	}
	s.unknockCount++
	return true
}

// knockRefresher keeps ip's UDP window open while the calling
// TCP session lives: it re-registers every minute until the
// returned stop function is called (session end). The window
// itself is not revoked on stop; it expires udpKnockWindow
// after the last refresh.
func (s *Server) knockRefresher(ip string) (stop func()) {
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-s.done:
				return
			case <-t.C:
				s.knockRegister(ip)
			}
		}
	}()
	return func() { close(done) }
}

// --- UDP ---

// udpTarget is the unconnected socket to a session's target
// (*net.UDPConn in production; an interface so tests can
// drive the reply loop without a real UDP data plane).
// Unconnected, like the HTTPS side: a connected socket only
// accepts replies from the first resolved IP:port, so a
// target farm answering from another of its IPs (or a
// rewritten source) had every reply silently dropped by
// the kernel. Replies are source-checked in the pump
// instead (replySourceOK).
type udpTarget interface {
	ReadFrom([]byte) (int, net.Addr, error)
	WriteTo([]byte, net.Addr) (int, error)
	Close() error
	SetReadDeadline(time.Time) error
}

// udpReplyWriter is the listening socket replies are sent
// from (*net.UDPConn in production).
type udpReplyWriter interface {
	WriteToUDP([]byte, *net.UDPAddr) (int, error)
}

// udpReplyQueueCap bounds queued replies per session. When
// full the oldest queued reply drops for the newest (stale
// game packets are worse than drops), mirroring the HTTPS
// channel's bounded outQ: the pump must never stall on a
// client write and overflow the target socket's buffer.
const udpReplyQueueCap = 512

type udpSession struct {
	target    udpTarget
	window    *ReplayWindow
	sessionID atomic.Uint64 // latest client session ID (rotation-safe)
	winMu     sync.Mutex
	windows   map[uint64]*ReplayWindow
	// lastSeen is the last client packet time (unix nano),
	// written by concurrent handleUDP goroutines and read
	// for LRU eviction: atomic, not a plain time.Time.
	lastSeen atomic.Int64
	// targetAddr is the client-requested destination, echoed as
	// the source address in reply packets so a client sharing
	// one session between flows can route replies by source.
	targetAddr string
	// key/idKey are the two session indexes (guarded by
	// Server.mu): key = clientAddr|target (rotation keeps
	// the upstream socket/NAT port), idKey =
	// sessionID|target (NAT rebinding / hop-port change
	// keeps it too — the reply endpoint follows the latest
	// authenticated packet instead of staying pinned to
	// the first packet's address and listen socket, which
	// a connected client socket then drops as foreign).
	key      string
	idKey    string
	replyKey string
	replyCtr *udpReplyCounter
	// dst is the validated target address packets are sent
	// to; literalIP is set when the client targeted an IP
	// literal (replies must come from exactly it), nil for
	// domain targets (any non-blocked IP on dst's port).
	dst          *net.UDPAddr
	literalIP    net.IP
	allowPrivate bool
	// mu guards the current reply endpoint.
	mu         sync.Mutex
	listen     udpReplyWriter
	clientAddr *net.UDPAddr
	outQ       chan []byte
	done       chan struct{}
	closeOnce  sync.Once
}

// close ends the session: reply writer stops, target
// socket closes (which ends the pump and its cleanup).
func (sess *udpSession) close() {
	sess.closeOnce.Do(func() {
		if sess.done != nil {
			close(sess.done)
		}
		if sess.target != nil {
			sess.target.Close()
		}
	})
}

// endpoint snapshots the current reply endpoint.
func (sess *udpSession) endpoint() (udpReplyWriter, *net.UDPAddr) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.listen, sess.clientAddr
}

// replySourceOK checks a reply's source. A farm peer IP on
// the target port and the target host on a redirected port
// are both accepted, matching the HTTPS UDP path: dropping
// them made SS games join-fail while HTTPS worked (the
// game dials an IP literal, the farm answers from a peer).
// Private/blocked sources and unrelated IP+port pairs are
// rejected. dst==nil (tests) accepts.
func (sess *udpSession) replySourceOK(src net.Addr) bool {
	if sess.dst == nil {
		return true
	}
	ua, ok := src.(*net.UDPAddr)
	if !ok {
		return false
	}
	if !sess.allowPrivate && isBlockedIP(ua.IP) {
		return false
	}
	if ua.Port == sess.dst.Port {
		return true
	}
	if sess.literalIP != nil && ua.IP.Equal(sess.literalIP) {
		return true
	}
	return ua.IP.Equal(sess.dst.IP)
}

// enqueueReply queues one reply payload without blocking;
// when full the oldest queued reply is dropped.
func (sess *udpSession) enqueueReply(payload []byte) {
	for {
		select {
		case <-sess.done:
			return
		case sess.outQ <- payload:
			return
		default:
		}
		select {
		case <-sess.done:
			return
		case <-sess.outQ: // drop oldest
		default:
			return // raced with writer draining; drop incoming
		}
	}
}

// udpReplyCounter is the reply packet-ID counter shared by
// every per-target session of one client UDP session. Reply
// packet IDs are AEAD nonces under the session subkey, so
// they must never repeat for a given sessionID — but the old
// per-target counters all restarted at 1, reusing nonces
// across targets and across session re-creation after idle
// expiry. One shared counter fixes the cross-target reuse;
// the random epoch start (newReplyCounter) fixes re-creation.
// keys are every registry key (by client address and by
// session ID, across roaming/rotation) pointing at this
// counter, so cleanup can remove them all; guarded by
// Server.mu like refs.
type udpReplyCounter struct {
	next atomic.Uint64
	refs int // guarded by Server.mu
	keys map[string]bool
}

// newReplyCounter starts a reply counter at
// epochSeconds<<32 | crypto/rand 32 bits. The random low half
// makes nonce reuse across server restarts / session epochs
// negligible; the epoch high half keeps a later epoch's IDs
// above an earlier epoch's, so the client's replay window
// (which a purely random 32-bit start would fall behind
// ~half the time, dropping every reply) keeps accepting.
func (s *Server) newReplyCounter() (*udpReplyCounter, error) {
	var b [4]byte
	if n, err := s.readRand(b[:]); err != nil || n != len(b) {
		if err == nil {
			err = io.ErrShortBuffer
		}
		return nil, err
	}
	ctr := &udpReplyCounter{keys: make(map[string]bool)}
	ctr.next.Store(uint64(s.nowTime().Unix())<<32 |
		uint64(binary.BigEndian.Uint32(b[:])))
	return ctr, nil
}

func (s *Server) udpLoop(conn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		wire := append([]byte{}, buf[:n]...)
		// Established sessions are handled inline, in wire
		// order: a goroutine per packet reordered game
		// datagrams under burst. Only session creation
		// (DNS/dial can take seconds) is offloaded, so it
		// cannot stall this hop port's other packets.
		if !s.handleUDPInternal(conn, clientAddr, wire, false) {
			go s.handleUDP(conn, clientAddr, wire)
		}
	}
}

func (s *Server) handleUDP(listen udpReplyWriter, clientAddr *net.UDPAddr, wire []byte) {
	s.handleUDPInternal(listen, clientAddr, wire, true)
}

// bindUDPLocked points both session indexes and the reply
// endpoint at the latest authenticated packet, and registers
// the reply-counter keys for this address/session ID.
// Caller holds s.mu.
func (s *Server) bindUDPLocked(sess *udpSession, listen udpReplyWriter, clientAddr *net.UDPAddr, sessionID uint64, addrKey, idKey string) {
	if s.udpSess == nil {
		s.udpSess = make(map[string]*udpSession)
	}
	if s.udpSessByID == nil {
		s.udpSessByID = make(map[string]*udpSession)
	}
	if s.udpReply == nil {
		s.udpReply = make(map[string]*udpReplyCounter)
	}
	if sess.key != addrKey && s.udpSess[sess.key] == sess {
		delete(s.udpSess, sess.key)
	}
	sess.key = addrKey
	s.udpSess[addrKey] = sess
	if idKey != "" {
		if sess.idKey != idKey && s.udpSessByID[sess.idKey] == sess {
			delete(s.udpSessByID, sess.idKey)
		}
		sess.idKey = idKey
		s.udpSessByID[idKey] = sess
	}
	sess.sessionID.Store(sessionID)
	sess.mu.Lock()
	sess.listen = listen
	sess.clientAddr = clientAddr
	sess.mu.Unlock()
	if ctr := sess.replyCtr; ctr != nil {
		if ctr.keys == nil {
			ctr.keys = make(map[string]bool)
		}
		for _, k := range []string{"a:" + clientAddr.String(), "i:" + strconv.FormatUint(sessionID, 10)} {
			s.udpReply[k] = ctr
			ctr.keys[k] = true
		}
		sess.replyKey = "a:" + clientAddr.String()
	}
}

// handleUDPInternal processes one client packet. With
// create=false it returns false (packet untouched, replay
// window not consumed) when no session exists yet, so the
// caller can offload creation; otherwise it returns true.
func (s *Server) handleUDPInternal(listen udpReplyWriter, clientAddr *net.UDPAddr, wire []byte, create bool) bool {
	// Anti-probing gate: a packet is only ever answered if
	// it proves the PSK — either its source IP knocked over
	// TCP recently, or the packet itself opens under the PSK
	// (valid AEAD + timestamp). The second path matters when
	// TCP and UDP exit a carrier NAT pool from different
	// public IPs: the knock then registers an IP the UDP
	// never comes from, and a knock-only gate silently drops
	// every game packet while HTTPS (UDP inside TCP) works.
	// Wrong-PSK / malformed packets get silence either way,
	// indistinguishable from a closed port; unknocked
	// decrypt attempts are rate-limited (allowUnknockedOpen)
	// so probing floods cannot burn AEAD CPU unbounded.
	if !s.knockAllowed(clientAddr.IP.String()) && !s.allowUnknockedOpen() {
		return true
	}
	pkt, err := OpenUDP(s.cfg.PSK, wire, false)
	if err != nil || pkt.Target == "" {
		return true // silent drop: anti-probing
	}
	if s.banned(clientAddr.IP.String()) {
		return true
	}
	if pkt.Target == PingTarget {
		s.knockRegister(clientAddr.IP.String())
		// Pong: lets the client verify this hop port/path
		// actually answers before committing the game
		// channel to it. Only a valid-PSK packet gets one.
		if pong, err := SealUDP(s.cfg.PSK, &UDPPacket{
			SessionID: pkt.SessionID, PacketID: pkt.PacketID,
			Target: PingTarget, Payload: pkt.Payload,
		}, true); err == nil {
			listen.WriteToUDP(pong, clientAddr)
		}
		return true
	}
	// A valid PSK packet proves the client: refresh the knock
	// window so a long game never loses UDP if TCP re-knock fails.
	s.knockRegister(clientAddr.IP.String())
	addrKey := clientAddr.String() + "|" + pkt.Target
	idKey := ""
	if pkt.SessionID != 0 {
		idKey = strconv.FormatUint(pkt.SessionID, 10) + "|" + pkt.Target
	}
	s.mu.Lock()
	// Session ID first (identity: roaming keeps the upstream
	// socket), then client address (rotation keeps it).
	sess := s.udpSessByID[idKey]
	if sess == nil {
		sess = s.udpSess[addrKey]
	}
	if sess != nil {
		s.bindUDPLocked(sess, listen, clientAddr, pkt.SessionID, addrKey, idKey)
	}
	s.mu.Unlock()
	if sess == nil {
		if !create {
			return false
		}
		// Resolve/validate/dial WITHOUT s.mu: DNS can take
		// seconds and must not stall every other session,
		// auth check and ban lookup behind the global lock.
		// Send to the validated IP, never re-resolve the name.
		ips, port, err := s.checkTarget(pkt.Target)
		if err != nil {
			return true
		}
		dst := &net.UDPAddr{IP: ips[0], Port: port}
		network := "udp6"
		if ips[0].To4() != nil {
			network = "udp4"
		}
		target, err := net.ListenUDP(network, nil)
		if err != nil {
			target, err = net.ListenUDP("udp", nil)
			if err != nil {
				return true
			}
		}
		// Join bursts overflow the default receive buffer before
		// the reply loop drains it; match the listen sockets.
		target.SetReadBuffer(4 << 20)
		target.SetWriteBuffer(4 << 20)
		newCtr, err := s.newReplyCounter()
		if err != nil {
			target.Close()
			return true
		}
		var literalIP net.IP
		if host, _, err := net.SplitHostPort(pkt.Target); err == nil {
			literalIP = net.ParseIP(host)
		}
		candidate := &udpSession{target: target, window: &ReplayWindow{}, windows: make(map[uint64]*ReplayWindow),
			targetAddr: pkt.Target, dst: dst, literalIP: literalIP,
			allowPrivate: s.cfg.AllowPrivate,
			outQ:         make(chan []byte, udpReplyQueueCap),
			done:         make(chan struct{})}
		candidate.lastSeen.Store(s.nowTime().UnixNano())

		s.mu.Lock()
		existing := s.udpSessByID[idKey]
		if existing == nil {
			existing = s.udpSess[addrKey]
		}
		if existing != nil {
			// Lost a creation race: use the winner.
			sess = existing
			s.bindUDPLocked(sess, listen, clientAddr, pkt.SessionID, addrKey, idKey)
			s.mu.Unlock()
			target.Close()
		} else {
			var evicted *udpSession
			if cap := s.udpSessionCap; cap > 0 && len(s.udpSess) >= cap {
				evicted = s.evictOldestUDPLocked()
			}
			// Shared reply counter: found by session ID or
			// by client address (roaming/rotation keep the
			// same counter, so reply nonces never repeat).
			if s.udpReply == nil {
				s.udpReply = make(map[string]*udpReplyCounter)
			}
			ctr := s.udpReply["i:"+strconv.FormatUint(pkt.SessionID, 10)]
			if ctr == nil {
				ctr = s.udpReply["a:"+clientAddr.String()]
			}
			if ctr == nil {
				ctr = newCtr
			}
			ctr.refs++
			candidate.replyCtr = ctr
			sess = candidate
			s.bindUDPLocked(sess, listen, clientAddr, pkt.SessionID, addrKey, idKey)
			s.mu.Unlock()
			if evicted != nil {
				// Closing its socket ends its reply loop,
				// which does the map/counter cleanup.
				evicted.close()
			}
			go s.udpReplyLoop(listen, clientAddr, pkt.SessionID, sess)
		}
	}
	sess.winMu.Lock()
	if sess.windows == nil {
		sess.windows = make(map[uint64]*ReplayWindow)
	}
	win := sess.windows[pkt.SessionID]
	if win == nil {
		if len(sess.windows) >= 4 {
			sess.windows = make(map[uint64]*ReplayWindow)
		}
		win = &ReplayWindow{}
		sess.windows[pkt.SessionID] = win
	}
	sess.winMu.Unlock()
	if err := win.Check(pkt.PacketID); err != nil {
		return true // replay: silent drop
	}
	sess.lastSeen.Store(s.nowTime().UnixNano())
	s.game.get().noteUDP() // 游戏包到达：大下载让路
	sess.target.WriteTo(pkt.Payload, sess.dst)
	return true
}

// evictOldestUDPLocked removes the least-recently-used UDP
// session from the table and returns it for closing outside
// the lock. Caller holds s.mu and the table is at capacity.
func (s *Server) evictOldestUDPLocked() *udpSession {
	var oldest *udpSession
	for _, sess := range s.udpSess {
		if oldest == nil || sess.lastSeen.Load() < oldest.lastSeen.Load() {
			oldest = sess
		}
	}
	if oldest != nil {
		if s.udpSess[oldest.key] == oldest {
			delete(s.udpSess, oldest.key)
		}
		if s.udpSessByID[oldest.idKey] == oldest {
			delete(s.udpSessByID, oldest.idKey)
		}
	}
	return oldest
}

// isTransientTargetError: ICMP unreachable/reset delivered
// to the target socket drops one reply, never the session
// (rebuilding would change the NAT source port).
func isTransientTargetError(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNABORTED)
}

func (s *Server) udpReplyLoop(listen udpReplyWriter, clientAddr *net.UDPAddr, sessionID uint64, sess *udpSession) {
	sess.mu.Lock()
	if sess.listen == nil {
		sess.listen = listen
	}
	if sess.clientAddr == nil {
		sess.clientAddr = clientAddr
	}
	if sess.outQ == nil {
		sess.outQ = make(chan []byte, udpReplyQueueCap)
	}
	if sess.done == nil {
		sess.done = make(chan struct{})
	}
	sess.mu.Unlock()
	if sess.sessionID.Load() == 0 {
		sess.sessionID.Store(sessionID)
	}
	go s.udpReplyWriter(sess)
	defer func() {
		// Drop the session so a later packet to the same target
		// builds a fresh one instead of writing to a dead socket.
		// Release the shared reply counter when its last
		// per-target session ends.
		s.mu.Lock()
		if s.udpSess[sess.key] == sess {
			delete(s.udpSess, sess.key)
		}
		if s.udpSessByID[sess.idKey] == sess {
			delete(s.udpSessByID, sess.idKey)
		}
		if ctr := sess.replyCtr; ctr != nil {
			ctr.refs--
			if ctr.refs <= 0 {
				for k := range ctr.keys {
					if s.udpReply[k] == ctr {
						delete(s.udpReply, k)
					}
				}
				if s.udpReply[sess.replyKey] == ctr {
					delete(s.udpReply, sess.replyKey)
				}
			}
		}
		s.mu.Unlock()
		sess.close()
	}()
	buf := make([]byte, 65535)
	for {
		// Bidirectional idle: client sending keeps session (and
		// NAT source port) alive even if target is silent a while.
		deadline := time.Unix(0, sess.lastSeen.Load()).Add(udpIdleTimeout)
		if min := time.Now().Add(5 * time.Second); deadline.Before(min) {
			deadline = min
		}
		sess.target.SetReadDeadline(deadline)
		n, src, err := sess.target.ReadFrom(buf)
		if err != nil {
			if isTransientTargetError(err) {
				continue
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() &&
				time.Since(time.Unix(0, sess.lastSeen.Load())) < udpIdleTimeout {
				continue
			}
			return
		}
		if !sess.replySourceOK(src) {
			continue
		}
		sess.lastSeen.Store(s.nowTime().UnixNano())
		sess.enqueueReply(append([]byte{}, buf[:n]...))
	}
}

// udpReplyWriter is the only sender of replies for a
// session: it seals queued payloads in order and writes
// them to the session's current reply endpoint (which
// follows roaming/rotation, see bindUDPLocked). A failed
// write drops that reply, never the session.
func (s *Server) udpReplyWriter(sess *udpSession) {
	for {
		select {
		case <-sess.done:
			return
		case payload := <-sess.outQ:
			if sess.replyCtr == nil {
				continue
			}
			wire, err := SealUDP(s.cfg.PSK, &UDPPacket{
				SessionID: sess.sessionID.Load(), PacketID: sess.replyCtr.next.Add(1),
				Target:  sess.targetAddr, // reply source address
				Payload: payload,
			}, true)
			if err != nil {
				continue
			}
			listen, clientAddr := sess.endpoint()
			if listen == nil || clientAddr == nil {
				continue
			}
			s.game.get().udpStart()
			listen.WriteToUDP(wire, clientAddr)
			s.game.get().udpEnd()
		}
	}
}
