package vless

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type ClientConfig struct {
	Host string // server domain/IP
	Port int
	UUID string
	// PublicKey is the REALITY X25519 public key (pbk=, base64).
	PublicKey string
	// ShortID is the hex short ID (sid=), may be empty.
	ShortID string
	// SNI defaults to Host: with own-domain camouflage Host is the
	// domain, dest is Domain:443 (local PX site) and SNI=Domain.
	// Must be one of the server's ServerNames and a name the dest
	// site serves a certificate for.
	SNI string
	// Fingerprint is the uTLS browser fingerprint: chrome (default),
	// firefox, safari, ios, edge, randomized. It shapes only the
	// ClientHello; the server does not select on it.
	Fingerprint string
	// Flow is accepted from links (flow=xtls-rprx-vision) for
	// compatibility and preserved by Link, but xtls-rprx-vision
	// itself is NOT implemented: connections run in ordinary
	// mux/classic mode. Our own links never set it.
	Flow string
	// DisableMux forces classic one-REALITY-connection-per-stream
	// mode (troubleshooting / tests). Default multiplexes over one
	// session, falling back to classic when the server is old.
	DisableMux bool
	// ServerIP is a pre-resolved server address: dial this IP while
	// SNI stays SNI/Host (VPN clients with fake DNS need this).
	ServerIP string
	// Dialer, when set, dials the TCP connection to the server
	// (e.g. with a VpnService.protect Control hook).
	Dialer *net.Dialer
	// Control is applied to the server socket when Dialer is nil
	// (e.g. protect(fd) so the socket bypasses a VPN TUN).
	Control func(network, address string, c syscall.RawConn) error
	// Timeout bounds connection setup. Default 15s.
	Timeout time.Duration
	// DialFunc, when set, opens the underlying TCP connection to
	// the server instead of Dialer (chained mode: the connection
	// rides an entry node, which resolves Host). addr is always
	// Host:Port — ServerIP is ignored. UDP rides the mux session
	// over this TCP connection, so chained UDP works.
	DialFunc func(ctx context.Context, addr string) (net.Conn, error)
}

// Client is one node endpoint. Reuse a Client across dials: TCP
// streams, UDP datagrams and ping share one multiplexed REALITY
// session (mux.go), rebuilt automatically when it dies, rotated
// to fresh keys every 90..150 seconds (make-before-break, old
// streams drain), and dropped by Close (e.g. on network change).
// Old servers without mux get classic per-connection dials, with
// mux retried after 5 minutes.
type Client struct {
	cfg ClientConfig

	// cur is the live mux session generation. Atomic so the UDP
	// send path can spot a stale association without taking mu
	// (which is held across session builds).
	cur atomic.Pointer[muxGen]

	mu              sync.Mutex
	draining        []*muxGen // retired generations with live streams
	muxRetryAt      time.Time
	xudpRetryAt     time.Time
	rotateRetryAt   time.Time
	legacyMuxUntil  time.Time // server only knows legacyMuxTarget
	legacyPingUntil time.Time // server only knows legacyPingTarget
	udpAssoc        *udpAssoc

	// migrateMu serialises UDP association creation/migration so
	// concurrent DialUDP/Send/rotation never build two.
	migrateMu sync.Mutex
}

func NewClient(cfg ClientConfig) *Client { return &Client{cfg: cfg} }

// Dial opens a relayed TCP connection to target ("host:port").
// It returns only after the server has connected to the target.
func (c *Client) Dial(target string) (net.Conn, error) {
	return c.DialContext(context.Background(), target)
}

func (c *Client) DialContext(ctx context.Context, target string) (net.Conn, error) {
	if target != MuxTarget && target != legacyMuxTarget {
		conn, err := c.dialMux(ctx, target)
		if err == nil {
			return conn, nil
		}
		if errors.Is(err, errTargetUnreachable) || ctx.Err() != nil {
			return nil, err
		}
		// Old server (no mux) or dead session: classic fallback.
	}
	return c.dialVLESS(ctx, cmdTCP, target)
}

// PingContext measures one real round trip to the server on an
// established session (mux stream echo via PingTarget; classic
// connection on old servers), excluding
// DNS/TCP/REALITY handshake setup. It takes the best of 3 echoes.
// A pre-rename server does not know PingTarget and rejects the
// dial; PingContext then retries the legacy spelling once and
// remembers it for 5 minutes, so latency still measures against
// old nodes. Servers predating ping entirely reject both;
// callers may fall back to timing a relayed request.
func (c *Client) PingContext(ctx context.Context) (time.Duration, error) {
	c.mu.Lock()
	legacy := time.Now().Before(c.legacyPingUntil)
	c.mu.Unlock()
	target := PingTarget
	if legacy {
		target = legacyPingTarget
	}
	rtt, err := c.pingTarget(ctx, target)
	if err == nil || legacy || ctx.Err() != nil {
		return rtt, err
	}
	rtt, err = c.pingTarget(ctx, legacyPingTarget)
	if err == nil {
		c.mu.Lock()
		c.legacyPingUntil = time.Now().Add(5 * time.Minute)
		c.mu.Unlock()
	}
	return rtt, err
}

func (c *Client) pingTarget(ctx context.Context, target string) (time.Duration, error) {
	conn, err := c.DialContext(ctx, target)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		conn.SetDeadline(d)
	} else {
		conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return 0, err
	}
	buf := make([]byte, len(token))
	best := time.Duration(0)
	for i := 0; i < 3; i++ {
		start := time.Now()
		if _, err := conn.Write(token); err != nil {
			return 0, err
		}
		if _, err := io.ReadFull(conn, buf); err != nil {
			return 0, err
		}
		if string(buf) != string(token) {
			return 0, ErrProtocol
		}
		if rtt := time.Since(start); best == 0 || rtt < best {
			best = rtt
		}
	}
	return best, nil
}

func (c *Client) dialVLESS(ctx context.Context, cmd byte, target string) (net.Conn, error) {
	uuid, err := ParseUUID(c.cfg.UUID)
	if err != nil {
		return nil, err
	}
	if _, err := encodeAddr(target); err != nil {
		return nil, err
	}
	sni := c.cfg.SNI
	if sni == "" {
		sni = c.cfg.Host
	}
	host := c.cfg.Host
	if c.cfg.ServerIP != "" && c.cfg.DialFunc == nil {
		host = c.cfg.ServerIP
	}
	timeout := c.cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialAddr := net.JoinHostPort(host, strconv.Itoa(c.cfg.Port))
	var raw net.Conn
	if c.cfg.DialFunc != nil {
		raw, err = c.cfg.DialFunc(ctx, dialAddr)
	} else {
		dialer := c.cfg.Dialer
		if dialer == nil {
			dialer = &net.Dialer{Control: c.cfg.Control}
		}
		raw, err = dialer.DialContext(ctx, "tcp", dialAddr)
	}
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		raw.SetDeadline(deadline)
	}
	conn, err := dialReality(ctx, raw, c.cfg, sni)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if err := writeVLESSRequest(conn, uuid, cmd, target); err != nil {
		conn.Close()
		return nil, err
	}
	if err := readVLESSResponse(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("vless: server rejected %s: %w", target, err)
	}
	raw.SetDeadline(time.Time{})
	return conn, nil
}

// UDPClient is one UDP session to a fixed target. Normally it
// rides the shared mux UDP association (datagram frames carrying
// target and reply source, no per-target handshake); against an
// old server it is a classic length-framed VLESS UDP connection.
type UDPClient struct {
	target string
	wmu    sync.Mutex

	conn net.Conn // classic mode; nil in mux mode
	// assoc is the mux UDP association currently carrying this
	// client; nil in classic mode. Session rotation migrates the
	// client to a new association, so this is atomic: Send,
	// Recv and Close may race the migration.
	assoc atomic.Pointer[udpAssoc]
	// xudpID is this client's stable XUDP session ID, assigned
	// once and kept across association migrations: the server
	// keys its upstream socket by it, so a fresh ID on rotation
	// would change the NAT source port a game server sees and
	// drop the game session. Guarded by the registering
	// association's mu (registration is serialised by
	// migrateMu on migration).
	xudpID    [8]byte
	xudpIDSet bool

	recvCh    chan udpDatagram
	done      chan struct{}
	closeOnce sync.Once

	mu           sync.Mutex
	readDeadline time.Time
}

// DialUDP opens a UDP session to target ("host:port").
func (c *Client) DialUDP(target string) (*UDPClient, error) {
	return c.DialUDPContext(context.Background(), target)
}

func (c *Client) DialUDPContext(ctx context.Context, target string) (*UDPClient, error) {
	if _, err := encodeAddr(target); err != nil {
		return nil, err
	}
	if u, err := c.dialUDPMux(ctx, target); err == nil {
		return u, nil
	} else if ctx.Err() != nil {
		return nil, err
	}
	// Old server (no mux): classic per-target UDP connection.
	conn, err := c.dialVLESS(ctx, cmdUDP, target)
	if err != nil {
		return nil, err
	}
	return &UDPClient{conn: conn, target: target, done: make(chan struct{})}, nil
}

func (u *UDPClient) Send(payload []byte) error {
	u.wmu.Lock()
	defer u.wmu.Unlock()
	select {
	case <-u.done:
		return net.ErrClosed
	default:
	}
	if a := u.assoc.Load(); a != nil {
		// Session rotated since this client was registered:
		// migrate to the new association before sending. If
		// migration fails the old association still works
		// (its session drains, it is not cut), so fall through
		// and send on it; the next Send retries migration.
		if a.stale() {
			a.owner.migrateAssoc(context.Background(), a)
			if cur := u.assoc.Load(); cur != nil {
				a = cur
			}
		}
		a.touch(u)
		return a.send(u, payload)
	}
	return writeUDPPacket(u.conn, payload)
}

// Recv returns the next reply payload.
func (u *UDPClient) Recv() ([]byte, error) {
	payload, _, err := u.RecvFrom()
	return payload, err
}

// RecvFrom returns the next reply payload and its source
// ("host:port"). In mux mode the source is the real replying
// address reported by the server; in classic mode it is the
// session target.
func (u *UDPClient) RecvFrom() ([]byte, string, error) {
	if u.assoc.Load() == nil {
		payload, err := readUDPPacket(u.conn)
		return payload, u.target, err
	}
	u.mu.Lock()
	deadline := u.readDeadline
	u.mu.Unlock()
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			return nil, "", &net.OpError{Op: "read", Err: errUDPTimeout{}}
		}
		timer := time.NewTimer(d)
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-u.done:
		return nil, "", net.ErrClosed
	case d := <-u.recvCh:
		return d.payload, d.source, d.err
	case <-timeout:
		return nil, "", &net.OpError{Op: "read", Err: errUDPTimeout{}}
	}
}

type errUDPTimeout struct{}

func (errUDPTimeout) Error() string   { return "i/o timeout" }
func (errUDPTimeout) Timeout() bool   { return true }
func (errUDPTimeout) Temporary() bool { return true }

func (u *UDPClient) SetReadDeadline(t time.Time) {
	if u.assoc.Load() == nil {
		u.conn.SetReadDeadline(t)
		return
	}
	u.mu.Lock()
	u.readDeadline = t
	u.mu.Unlock()
}

func (u *UDPClient) Close() error {
	var err error
	u.closeOnce.Do(func() {
		close(u.done)
		// Unregister from the current association; if a migration
		// swaps it concurrently, unregister from the new one too
		// so no stale registration leaks there.
		for i := 0; i < 3; i++ {
			a := u.assoc.Load()
			if a == nil {
				break
			}
			a.unregister(u)
			// Last client leaving a draining association closes
			// its stream so the old session can finish draining.
			a.closeIfDrained()
			if u.assoc.Load() == a {
				break
			}
		}
		if u.conn != nil {
			err = u.conn.Close()
		}
	})
	return err
}

// --- SOCKS5 entry (TCP CONNECT + UDP ASSOCIATE) ---

func (c *Client) ListenSOCKS5(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go c.handleSOCKS5(conn)
		}
	}()
	return ln, nil
}

func (c *Client) handleSOCKS5(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	conn.Write([]byte{5, 0}) // no auth
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[0] != 5 {
		return
	}
	target, err := readSOCKSAddr(conn, req[3])
	if err != nil {
		return
	}
	switch req[1] {
	case 1: // CONNECT
		upstream, err := c.Dial(target)
		if err != nil {
			conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer upstream.Close()
		conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		conn.SetDeadline(time.Time{})
		done := make(chan struct{}, 2)
		go func() { io.Copy(upstream, conn); closeWrite(upstream); done <- struct{}{} }()
		go func() { io.Copy(conn, upstream); closeWrite(conn); done <- struct{}{} }()
		<-done
		<-done
	case 3: // UDP ASSOCIATE
		c.socksUDPAssociate(conn)
	default:
		conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
	}
}

func readSOCKSAddr(r io.Reader, atyp byte) (string, error) {
	var host string
	switch atyp {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 3:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return "", err
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = string(b)
	default:
		return "", ErrProtocol
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(r, pb); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb)))), nil
}

func writeSOCKSAddr(buf []byte, hostport string) []byte {
	host, portStr, _ := net.SplitHostPort(hostport)
	port, _ := strconv.Atoi(portStr)
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		buf = append(buf, 1)
		buf = append(buf, ip.To4()...)
	} else if ip != nil {
		buf = append(buf, 4)
		buf = append(buf, ip.To16()...)
	} else {
		buf = append(buf, 3, byte(len(host)))
		buf = append(buf, host...)
	}
	return append(buf, byte(port>>8), byte(port))
}

// socksUDPAssociate relays SOCKS5 UDP datagrams, one VLESS UDP
// session per distinct target, until the TCP control conn closes.
func (c *Client) socksUDPAssociate(tcpConn net.Conn) {
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		tcpConn.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpConn.Close()
	local := udpConn.LocalAddr().(*net.UDPAddr)
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(local.Port >> 8), byte(local.Port)}
	if _, err := tcpConn.Write(reply); err != nil {
		return
	}
	tcpConn.SetDeadline(time.Time{})

	var mu sync.Mutex
	sessions := make(map[string]*UDPClient)
	defer func() {
		mu.Lock()
		for _, s := range sessions {
			s.Close()
		}
		mu.Unlock()
	}()
	// Control connection closing ends the association.
	go func() {
		io.Copy(io.Discard, tcpConn)
		udpConn.Close()
	}()

	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := append([]byte{}, buf[:n]...)
		if len(pkt) < 4 || pkt[2] != 0 { // RSV(2) FRAG(1); fragmentation unsupported
			continue
		}
		// Parse SOCKS addr from pkt[3:].
		target, consumed, err := parseSOCKSAddrBytes(pkt[3:])
		if err != nil {
			continue
		}
		payload := pkt[3+consumed:]
		mu.Lock()
		sess := sessions[target]
		if sess == nil {
			sess, err = c.DialUDP(target)
			if err != nil {
				mu.Unlock()
				continue
			}
			sessions[target] = sess
			go func(sess *UDPClient, target string, clientAddr *net.UDPAddr) {
				for {
					data, err := sess.Recv()
					if err != nil {
						return
					}
					out := []byte{0, 0, 0}
					out = writeSOCKSAddr(out, target)
					out = append(out, data...)
					udpConn.WriteToUDP(out, clientAddr)
				}
			}(sess, target, clientAddr)
		}
		mu.Unlock()
		sess.Send(payload)
	}
}

func parseSOCKSAddrBytes(b []byte) (string, int, error) {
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
