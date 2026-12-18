package vless

import (
	"crypto/ecdh"
	"crypto/subtle"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// defaultMaxUnauthConns bounds connections that have not yet
	// authenticated (ClientHello peek, TLS+VLESS header, and the
	// whole unauthenticated splice to dest). Authenticated relays
	// release their slot, so this caps prober/flood fd usage
	// without capping real clients.
	defaultMaxUnauthConns = 512
	// defaultSpliceIdleTimeout ends an unauthenticated splice
	// after this long with no bytes in either direction.
	defaultSpliceIdleTimeout = 5 * time.Minute
)

type ServerConfig struct {
	ListenAddr string // e.g. ":8443"
	// Domain is the node's own domain (the name clients connect to
	// and that resolves to this machine). It is the default
	// camouflage identity: Dest defaults to Domain:443 and
	// ServerNames to [Domain], i.e. unauthenticated connections are
	// spliced to the local PX camouflage site on 443, which serves
	// a real certificate for Domain. Clients therefore use
	// SNI=Domain (link sni=Domain), not a third-party site.
	Domain string
	// UUIDs are the accepted VLESS user IDs (at least one).
	UUIDs []string
	// PrivateKey is the REALITY X25519 private key (base64).
	PrivateKey string
	// ShortIDs are the accepted short IDs (hex). At least one is
	// required: Start refuses an empty list rather than silently
	// accepting the empty short ID, which anyone who knows the
	// public key could present. To accept the empty short ID
	// deliberately, pass []string{""} explicitly.
	ShortIDs []string
	// Dest is the camouflage target site host:port that every
	// unauthenticated connection is spliced to. Empty defaults to
	// Domain:443 (own domain, local PX camouflage site). Set it
	// explicitly only to camouflage as some other site instead.
	// Dest must not point back at this server's own listen port:
	// with the own-domain default that means ListenAddr must not
	// be :443 (PX owns 443, VLESS defaults to 8443), otherwise a
	// probe would splice into itself forever. Start rejects the
	// loop cases it can recognise (see checkDestLoop).
	Dest string
	// ServerNames are the accepted SNIs. Empty defaults to
	// [Domain] when Domain is set; with no Domain either, any SNI
	// is accepted (the cert is then minted for whatever arrived).
	ServerNames []string
	// AllowPrivate allows relaying to private/reserved targets
	// (tests). Default blocks them (anti-SSRF).
	AllowPrivate bool
	// HandshakeTimeout bounds ClientHello peek + TLS + VLESS header.
	HandshakeTimeout time.Duration // default 15s
	// DialTimeout bounds dest and target dials. Default 10s.
	DialTimeout time.Duration
	// MaxUnauthConns bounds simultaneous unauthenticated
	// connections (peek/handshake plus splices to dest); excess
	// connections are closed immediately. Default 512.
	MaxUnauthConns int
	// SpliceIdleTimeout ends a splice to dest after this long
	// with no bytes in either direction. Default 5 minutes.
	SpliceIdleTimeout time.Duration

	// dialUDP is a test hook (the sandbox forbids UDP sockets);
	// nil uses a real connected UDP socket.
	dialUDP func(target string) (net.Conn, error)
	// listenUDP is a test hook for the XUDP unconnected upstream
	// socket; nil uses a real UDP socket.
	listenUDP func() (net.PacketConn, error)
	// disableXUDP is a test hook simulating a pre-XUDP server: it
	// closes kind-3 streams exactly like the old code did.
	disableXUDP bool
	// disableMux is a test hook simulating a pre-mux server: it
	// rejects command 3 exactly like the old code did.
	disableMux bool
	// legacyTargetsOnly is a test hook simulating a pre-rename
	// server: it knows only the legacy reserved targets
	// (vlessplus-mux:0 / vlessplus-ping:0), not the new spellings.
	legacyTargetsOnly bool
	// lookupIP is a test hook counting DNS lookups; nil uses
	// net.LookupIP.
	lookupIP func(host string) ([]net.IP, error)
}

type Server struct {
	cfg    ServerConfig
	priv   *ecdh.PrivateKey
	uuids  map[UUID]bool
	sids   map[ShortID]bool
	names  map[string]bool
	replay *ReplayCache
	// unauthSem is the unauthenticated-connection semaphore
	// (capacity MaxUnauthConns).
	unauthSem chan struct{}
	ln        net.Listener
	mu        sync.Mutex
	conns     map[net.Conn]bool
	closing   bool
	// xudpSessions is the server-wide XUDP session registry,
	// keyed by the client's stable session ID. It outlives any
	// one association stream so mux session rotation (new TLS
	// + new association) keeps the same upstream UDP socket —
	// and therefore the same NAT source port a game server
	// binds its session to. Sessions idle out after 120s.
	xudpMu       sync.Mutex
	xudpSessions map[[8]byte]*xudpSession
}

// DefaultDest is the own-domain camouflage target for domain: the
// local PX site on 443, which holds a real certificate for domain.
func DefaultDest(domain string) string {
	return net.JoinHostPort(domain, "443")
}

func NewServer(cfg ServerConfig) *Server {
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 15 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.MaxUnauthConns <= 0 {
		cfg.MaxUnauthConns = defaultMaxUnauthConns
	}
	if cfg.SpliceIdleTimeout <= 0 {
		cfg.SpliceIdleTimeout = defaultSpliceIdleTimeout
	}
	// Steal our own domain by default: dest=Domain:443 (local PX
	// camouflage site), SNI=Domain. Explicit Dest/ServerNames win.
	if cfg.Domain != "" {
		if cfg.Dest == "" {
			cfg.Dest = DefaultDest(cfg.Domain)
		}
		if len(cfg.ServerNames) == 0 {
			cfg.ServerNames = []string{cfg.Domain}
		}
	}
	return &Server{cfg: cfg, replay: NewReplayCache(),
		unauthSem: make(chan struct{}, cfg.MaxUnauthConns),
		conns:     make(map[net.Conn]bool)}
}

// checkDestLoop rejects a Dest that points back at this server's own
// listen port, which would splice every probe into itself forever
// (each splice spawns another connection to self until fds run out).
// The classic own-domain trap: listen :443 with dest=Domain:443.
// Recognised without DNS: dest host is Domain itself, localhost, a
// loopback IP, or one of this machine's interface IPs, on the listen
// port. A same-port dest on some other host is the classic external
// REALITY target and stays allowed; whether that host secretly
// resolves to this machine is the installer's call (it knows the
// shared domain and the PX port).
func (s *Server) checkDestLoop() error {
	if s.cfg.Dest == "" {
		return nil
	}
	destHost, destPort, err := net.SplitHostPort(s.cfg.Dest)
	if err != nil {
		return fmt.Errorf("vless: bad dest %q (want host:port)", s.cfg.Dest)
	}
	_, listenPort, err := net.SplitHostPort(s.cfg.ListenAddr)
	if err != nil || listenPort == "" || listenPort == "0" || destPort != listenPort {
		return nil
	}
	self := strings.EqualFold(strings.TrimSuffix(destHost, "."),
		strings.TrimSuffix(s.cfg.Domain, ".")) && s.cfg.Domain != ""
	if strings.EqualFold(destHost, "localhost") {
		self = true
	}
	if ip := net.ParseIP(destHost); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() {
			self = true
		} else if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, a := range addrs {
				if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.Equal(ip) {
					self = true
				}
			}
		}
	}
	if self {
		return fmt.Errorf("vless: dest %s points back at own listen port %s (splice loop); "+
			"with own-domain camouflage PX owns 443 and VLESS must listen on another port (default 8443)",
			s.cfg.Dest, listenPort)
	}
	return nil
}

func (s *Server) Start() error {
	priv, err := ParseRealityPrivateKey(s.cfg.PrivateKey)
	if err != nil {
		return err
	}
	s.priv = priv
	if len(s.cfg.UUIDs) == 0 {
		return fmt.Errorf("vless: server needs at least one UUID")
	}
	s.uuids = make(map[UUID]bool)
	for _, u := range s.cfg.UUIDs {
		parsed, err := ParseUUID(u)
		if err != nil {
			return err
		}
		s.uuids[parsed] = true
	}
	if len(s.cfg.ShortIDs) == 0 {
		return fmt.Errorf("vless: server needs at least one short ID " +
			"(pass []string{\"\"} to accept the empty short ID deliberately)")
	}
	s.sids = make(map[ShortID]bool)
	for _, id := range s.cfg.ShortIDs {
		parsed, err := ParseShortID(id)
		if err != nil {
			return err
		}
		s.sids[parsed] = true
	}
	s.names = make(map[string]bool)
	for _, n := range s.cfg.ServerNames {
		s.names[strings.ToLower(strings.TrimSpace(n))] = true
	}
	if err := s.checkDestLoop(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	s.ln = ln
	go s.acceptLoop()
	return nil
}

// Addr is the listen address (useful with ":0" in tests).
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Dest is the effective camouflage target after defaults
// (Domain:443 when Dest was left empty).
func (s *Server) Dest() string { return s.cfg.Dest }

// ServerNames is the effective accepted-SNI list after defaults
// ([Domain] when ServerNames was left empty).
func (s *Server) ServerNames() []string { return s.cfg.ServerNames }

func (s *Server) Close() {
	s.mu.Lock()
	s.closing = true
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	if s.ln != nil {
		s.ln.Close()
	}
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		// Bound unauthenticated connections before spawning a
		// goroutine: excess connections close at once rather
		// than queueing (queueing would hold the fd anyway).
		release, ok := s.acquireUnauth()
		if !ok {
			conn.Close()
			continue
		}
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			release()
			conn.Close()
			return
		}
		s.conns[conn] = true
		s.mu.Unlock()
		go func() {
			defer func() {
				s.mu.Lock()
				delete(s.conns, conn)
				s.mu.Unlock()
				conn.Close()
			}()
			s.handle(conn, release)
		}()
	}
}

// handle peeks at the ClientHello and either terminates TLS as a
// VLESS server (auth token valid) or splices the connection to dest
// untouched (everything else: browsers, probers, wrong keys).
// acquireUnauth takes one unauthenticated-connection slot without
// blocking. The returned release is idempotent: handle calls it
// early once a client authenticates, and defers it otherwise, so
// the slot covers the peek, the TLS+VLESS handshake and (for
// probers) the whole splice to dest, while real relays are not
// capped.
func (s *Server) acquireUnauth() (release func(), ok bool) {
	if s.unauthSem == nil {
		return func() {}, true
	}
	select {
	case s.unauthSem <- struct{}{}:
	default:
		return nil, false
	}
	var once sync.Once
	return func() {
		once.Do(func() { <-s.unauthSem })
	}, true
}

func (s *Server) handle(conn net.Conn, release func()) {
	defer release()
	conn.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	record, err := readFirstRecord(conn)
	if err != nil && len(record) == 0 {
		return // client went away before sending anything
	}
	shared, sni, authOK := s.authenticate(record)
	if !authOK {
		conn.SetDeadline(time.Time{})
		if s.cfg.Dest != "" {
			spliceToDest(conn, record, s.cfg.Dest, s.cfg.DialTimeout, s.cfg.SpliceIdleTimeout)
		}
		return
	}
	hello, _ := parseClientHello(record)
	cert, err := makeServerCert(sni, shared, hello.random)
	if err != nil {
		return
	}
	tlsCfg := &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS13,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
		CurvePreferences:       []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
	}
	tlsConn := tls.Server(&replayConn{Conn: conn, prefix: record}, tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	uuid, cmd, target, err := readVLESSRequest(tlsConn)
	if err != nil || !s.uuids[uuid] {
		return
	}
	release() // authenticated: no longer counts against the cap
	conn.SetDeadline(time.Time{})
	switch cmd {
	case cmdTCP:
		s.nodeTCP(tlsConn, target)
	case cmdUDP:
		s.nodeUDP(tlsConn, target)
	case cmdMux:
		if s.cfg.disableMux || !isMuxTarget(target, s.cfg.legacyTargetsOnly) {
			return
		}
		if err := writeVLESSResponse(tlsConn); err != nil {
			return
		}
		s.serveMux(tlsConn)
	}
}

// authenticate verifies the REALITY token in a ClientHello record.
// Any failure (parse, SNI, short ID, timestamp, replay, AEAD) is a
// plain "not authenticated": the caller forwards to dest, so failure
// modes are indistinguishable from outside.
func (s *Server) authenticate(record []byte) (shared []byte, sni string, ok bool) {
	hello, err := parseClientHello(record)
	if err != nil || hello.x25519Share == nil || len(hello.sessionID) != 32 {
		return nil, "", false
	}
	sni = strings.ToLower(hello.sni)
	if len(s.names) > 0 && !s.names[sni] {
		return nil, "", false
	}
	clientPub, err := ecdh.X25519().NewPublicKey(hello.x25519Share)
	if err != nil {
		return nil, "", false
	}
	shared, err = s.priv.ECDH(clientPub)
	if err != nil {
		return nil, "", false
	}
	sid, ts, err := openAuthToken(shared, hello.random, hello.sessionID)
	if err != nil {
		return nil, "", false
	}
	// Constant-time short ID membership check.
	sidOK := false
	for allowed := range s.sids {
		if subtle.ConstantTimeCompare(sid[:], allowed[:]) == 1 {
			sidOK = true
		}
	}
	if !sidOK {
		return nil, "", false
	}
	if err := s.replay.Check(hello.sessionID, ts); err != nil {
		return nil, "", false
	}
	return shared, hello.sni, true
}

// replayConn replays the peeked ClientHello record, then reads from
// the underlying connection.
type replayConn struct {
	net.Conn
	prefix []byte
}

func (c *replayConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// resolveTarget resolves target and, unless AllowPrivate, rejects
// private/reserved addresses. It returns IP:port candidates to dial
// directly, so the checked address is the dialed address (no DNS
// rebinding gap between check and dial).
func (s *Server) resolveTarget(target string) ([]string, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else if s.cfg.lookupIP != nil {
		ips, err = s.cfg.lookupIP(host)
	} else {
		ips, err = net.LookupIP(host)
		if err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("vless: no addresses for %s", host)
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if !s.cfg.AllowPrivate && isBlockedTargetIP(ip) {
			return nil, fmt.Errorf("vless: private target blocked")
		}
		out = append(out, net.JoinHostPort(ip.String(), port))
	}
	return out, nil
}

func (s *Server) nodeTCP(client net.Conn, target string) {
	if isPingTarget(target, s.cfg.legacyTargetsOnly) {
		// Latency probe: echo the stream, no upstream dial.
		if err := writeVLESSResponse(client); err != nil {
			return
		}
		io.Copy(client, client)
		return
	}
	candidates, err := s.resolveTarget(target)
	if err != nil {
		return
	}
	var upstream net.Conn
	for _, addr := range candidates {
		upstream, err = net.DialTimeout("tcp", addr, s.cfg.DialTimeout)
		if err == nil {
			break
		}
	}
	if upstream == nil {
		return
	}
	defer upstream.Close()
	if err := writeVLESSResponse(client); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(upstream, client)
		closeWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(client, upstream)
		closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	<-done
}

// nodeUDP forwards length-framed UDP packets between the TLS stream
// and one connected UDP socket to target, until either side ends or
// the session idles out.
func (s *Server) nodeUDP(client net.Conn, target string) {
	candidates, err := s.resolveTarget(target)
	if err != nil {
		return
	}
	upstream, err := s.dialUpstreamUDP(candidates[0])
	if err != nil {
		return
	}
	defer upstream.Close()
	if err := writeVLESSResponse(client); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	// client -> target
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			payload, err := readUDPPacket(client)
			if err != nil {
				return
			}
			upstream.SetWriteDeadline(time.Now().Add(s.cfg.DialTimeout))
			if _, err := upstream.Write(payload); err != nil {
				return
			}
		}
	}()
	// target -> client
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, maxUDPPayload)
		for {
			upstream.SetReadDeadline(time.Now().Add(120 * time.Second))
			n, err := upstream.Read(buf)
			if err != nil {
				return
			}
			if err := writeUDPPacket(client, buf[:n]); err != nil {
				return
			}
		}
	}()
	<-done
	client.Close()
	upstream.Close()
	<-done
}

// blockedTargetPrefixes are the special-purpose ranges a relayed
// target must never reach (anti-SSRF), beyond the RFC1918/ULA/
// loopback/link-local checks in net.IP: "this host", CGNAT,
// benchmarking, documentation, multicast, reserved, discard,
// translation prefixes that embed an IPv4 address (NAT64, 6to4,
// Teredo — the embedded address could be private), and the
// deprecated site-local range. Public unicast space is unaffected.
var blockedTargetPrefixes = func() []netip.Prefix {
	raw := []string{
		// IPv4 special-purpose (IANA registry).
		"0.0.0.0/8",       // "this host on this network"
		"10.0.0.0/8",      // private
		"100.64.0.0/10",   // CGNAT shared address space
		"127.0.0.0/8",     // loopback
		"169.254.0.0/16",  // link-local
		"172.16.0.0/12",   // private
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // TEST-NET-1 (documentation)
		"192.31.196.0/24", // AS112 anycast
		"192.52.193.0/24", // AMT anycast
		"192.88.99.0/24",  // deprecated 6to4 relay anycast
		"192.168.0.0/16",  // private
		"192.175.48.0/24", // direct-delegation AS112
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // TEST-NET-2 (documentation)
		"203.0.113.0/24",  // TEST-NET-3 (documentation)
		"224.0.0.0/4",     // multicast
		"240.0.0.0/4",     // reserved (incl. 255.255.255.255)
		// IPv6 special-purpose (IANA registry).
		"::/128",         // unspecified
		"::1/128",        // loopback
		"64:ff9b::/96",   // NAT64 (embeds an IPv4 address)
		"64:ff9b:1::/48", // local-use NAT64
		"100::/64",       // discard-only
		"2001::/32",      // Teredo (embeds an IPv4 address)
		"2001:2::/48",    // benchmarking
		"2001:db8::/32",  // documentation
		"2001:10::/28",   // ORCHID (deprecated)
		"2001:20::/28",   // ORCHIDv2
		"2002::/16",      // 6to4 (embeds an IPv4 address)
		"3fff::/20",      // documentation
		"5f00::/16",      // SRv6 SIDs
		"fc00::/7",       // unique-local
		"fe80::/10",      // link-local
		"fec0::/10",      // site-local (deprecated)
		"ff00::/8",       // multicast
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, r := range raw {
		out = append(out, netip.MustParsePrefix(r))
	}
	return out
}()

// isBlockedTargetIP reports whether ip is in a private/reserved
// range that relayed targets must not reach. IPv4-mapped IPv6
// addresses are unmapped first, so ::ffff:10.0.0.1 is judged as
// 10.0.0.1.
func isBlockedTargetIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true // unparseable: fail closed
	}
	addr = addr.Unmap()
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range blockedTargetPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
