package ssplus

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hashicorp/yamux"
)

type ClientConfig struct {
	PSK      []byte
	Host     string // server domain/IP
	Port     int    // base TLS port
	AltPorts []int  // TCP hopping candidates (incl. base if desired)
	UDPPorts []int  // UDP hopping candidates; empty = [Port]
	SNI      string // defaults to Host
	Insecure bool   // skip cert verify (self-signed dev only)

	// ServerIP is a pre-resolved server address: when set, TCP and
	// UDP sockets connect to this IP instead of resolving Host
	// (SNI and certificate verification still use SNI/Host). This
	// is what a VPN client needs when its own DNS is fake.
	ServerIP string
	// Dialer, when set, dials the TCP connection to the server
	// (e.g. with a VpnService.protect Control hook). Its Timeout
	// applies as usual; DialContext's ctx bounds the whole setup.
	Dialer *net.Dialer
	// Control is applied to the UDP socket before connect (and to
	// the TCP socket when Dialer is nil), e.g. protect(fd) so the
	// socket bypasses the VPN TUN. When Control is nil and Dialer
	// is set, Dialer.Control is reused for UDP.
	Control func(network, address string, c syscall.RawConn) error
	// RootCAs verifies the server certificate; nil = system pool.
	RootCAs *x509.CertPool
}

type Client struct {
	cfg ClientConfig

	// randRead is crypto/rand.Read; a field so tests can
	// inject failures.
	randRead func([]byte) (int, error)

	// Shared mux session (mux.go). A Client must be reused
	// across dials for connection reuse to pay off.
	mu         sync.Mutex
	muxSess    *yamux.Session
	muxRaw     net.Conn
	muxRetryAt time.Time
}

func NewClient(cfg ClientConfig) *Client {
	return &Client{cfg: cfg, randRead: rand.Read}
}

func (c *Client) readRand(b []byte) (int, error) {
	if c.randRead != nil {
		return c.randRead(b)
	}
	return rand.Read(b)
}

func pickPort(ports []int, fallback int) int {
	if len(ports) == 0 {
		return fallback
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(ports))))
	if err != nil {
		return ports[0]
	}
	return ports[n.Int64()]
}

type conn struct {
	net.Conn
	r io.Reader
	w io.Writer
}

func (c *conn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *conn) Write(p []byte) (int, error) { return c.w.Write(p) }

// Dial opens a relayed TCP connection to target ("host:port") through the
// ss server. Streams share one mux TLS connection when the
// server supports it; otherwise each dial is its own TLS
// connection (random hopping port) with an SS2022-style AEAD
// stream inside.
func (c *Client) Dial(target string) (net.Conn, error) {
	return c.DialContext(context.Background(), target)
}

// DialContext is Dial with a context bounding connection setup (TCP
// dial, TLS handshake and the ssplus header exchange). The socket to
// the server is dialed with cfg.Dialer (or a default dialer carrying
// cfg.Control), to cfg.ServerIP when set, with SNI = cfg.SNI/Host and
// certificates verified against cfg.RootCAs.
func (c *Client) DialContext(ctx context.Context, target string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if target != MuxTarget {
		conn, err := c.dialMux(ctx, target)
		if err == nil {
			return conn, nil
		}
		if errors.Is(err, errTargetUnreachable) || ctx.Err() != nil {
			return nil, err
		}
		// Old server (no mux) or dead session: classic
		// one-TLS-connection-per-stream fallback.
	}
	return c.dialClassic(ctx, target)
}

// dialClassic opens one relayed TCP connection on its own TLS
// connection (pre-mux behaviour; also the mux session carrier).
func (c *Client) dialClassic(ctx context.Context, target string) (net.Conn, error) {
	addr, err := encodeAddr(target)
	if err != nil {
		return nil, err
	}
	sni := c.cfg.SNI
	if sni == "" {
		sni = c.cfg.Host
	}
	host := c.cfg.Host
	if c.cfg.ServerIP != "" {
		host = c.cfg.ServerIP
	}
	port := pickPort(c.cfg.AltPorts, c.cfg.Port)
	dialer := c.cfg.Dialer
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 10 * time.Second, Control: c.cfg.Control}
	}
	raw, err := dialer.DialContext(ctx, "tcp",
		net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(raw, &tls.Config{ServerName: sni,
		MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"},
		InsecureSkipVerify: c.cfg.Insecure, RootCAs: c.cfg.RootCAs})

	// Bound setup by ctx and by a 10s cap, whichever comes first;
	// cancelling ctx aborts the handshake/header exchange.
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			tlsConn.Close()
		case <-done:
		}
	}()
	tlsConn.SetDeadline(deadline)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		tlsConn.Close()
		return nil, err
	}
	pad := randPadding(255)
	variable := append(append([]byte{}, addr...), byte(len(pad)>>8), byte(len(pad)))
	variable = append(variable, pad...)
	reqSalt, sw, err := writeHeader(tlsConn, c.cfg.PSK, typeReq, variable)
	if err != nil {
		tlsConn.Close()
		return nil, err
	}
	_, respVar, sr, ts, err := readHeader(tlsConn, c.cfg.PSK, typeResp)
	tlsConn.SetDeadline(time.Time{})
	if err != nil {
		tlsConn.Close()
		return nil, fmt.Errorf("ss: server rejected (wrong PSK or decoy): %w", err)
	}
	if d := time.Now().Unix() - ts; d > 60 || d < -60 {
		tlsConn.Close()
		return nil, ErrTimestamp
	}
	if len(respVar) < SaltSize || string(respVar[:SaltSize]) != string(reqSalt) {
		tlsConn.Close()
		return nil, ErrProtocol
	}
	return &conn{Conn: tlsConn, r: sr, w: sw}, nil
}

// PingContext measures one real round trip to the server on an
// established ssplus connection (echo via PingTarget), excluding
// DNS/TCP/TLS/header setup. It takes the best of 3 echoes. Servers
// predating PingTarget reject the dial; callers may fall back.
func (c *Client) PingContext(ctx context.Context) (time.Duration, error) {
	conn, err := c.DialContext(ctx, PingTarget)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		conn.SetDeadline(d)
	} else {
		conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	token := make([]byte, 8)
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

// UDPClient is one obfuscated, port-hopping UDP session. Send is
// safe for concurrent use (many app flows share one session);
// Recv/RecvFrom must be called from a single goroutine.
type UDPClient struct {
	cfg       ClientConfig
	conn      *net.UDPConn
	server    *net.UDPAddr
	sessionID uint64
	nextID    atomic.Uint64
	window    *ReplayWindow
}

func (c *Client) DialUDP() (*UDPClient, error) {
	return c.DialUDPContext(context.Background())
}

// DialUDPContext creates a UDP session to a random hopping port.
// The socket connects to cfg.ServerIP when set (no DNS lookup) and
// is passed through cfg.Control (or cfg.Dialer.Control) before
// connect, e.g. VpnService.protect. ctx bounds name resolution.
func (c *Client) DialUDPContext(ctx context.Context) (*UDPClient, error) {
	port := pickPort(c.cfg.UDPPorts, c.cfg.Port)
	var server *net.UDPAddr
	if c.cfg.ServerIP != "" {
		ip := net.ParseIP(c.cfg.ServerIP)
		if ip == nil {
			return nil, fmt.Errorf("ss: bad ServerIP %q", c.cfg.ServerIP)
		}
		server = &net.UDPAddr{IP: ip, Port: port}
	} else {
		var err error
		server, err = net.ResolveUDPAddr("udp",
			net.JoinHostPort(c.cfg.Host, strconv.Itoa(port)))
		if err != nil {
			return nil, err
		}
	}
	control := c.cfg.Control
	if control == nil && c.cfg.Dialer != nil {
		control = c.cfg.Dialer.Control
	}
	dialer := &net.Dialer{Control: control}
	raw, err := dialer.DialContext(ctx, "udp", server.String())
	if err != nil {
		return nil, err
	}
	conn, ok := raw.(*net.UDPConn)
	if !ok {
		raw.Close()
		return nil, fmt.Errorf("ss: udp dial returned %T", raw)
	}
	// The session ID keys the UDP AEAD subkey (PSK || sessionID)
	// and packet IDs are the nonce, so a failed or zero random
	// draw must never fall through: two sessions sharing an ID
	// would reuse nonces under the same key.
	var sessionID uint64
	for attempt := 0; sessionID == 0; attempt++ {
		if attempt >= 4 {
			conn.Close()
			return nil, fmt.Errorf("ss: session id: random source returned zero")
		}
		var sid [8]byte
		if n, err := c.readRand(sid[:]); err != nil || n != len(sid) {
			conn.Close()
			if err == nil {
				err = io.ErrShortBuffer
			}
			return nil, fmt.Errorf("ss: session id: %w", err)
		}
		sessionID = binary.BigEndian.Uint64(sid[:])
	}
	return &UDPClient{cfg: c.cfg, conn: conn, server: server,
		sessionID: sessionID, window: &ReplayWindow{}}, nil
}

func (u *UDPClient) Send(target string, payload []byte) error {
	wire, err := SealUDP(u.cfg.PSK, &UDPPacket{
		SessionID: u.sessionID, PacketID: u.nextID.Add(1),
		Target: target, Payload: payload,
	}, false)
	if err != nil {
		return err
	}
	_, err = u.conn.Write(wire)
	return err
}

// Recv returns the next response payload; replayed packets are dropped.
func (u *UDPClient) Recv() ([]byte, error) {
	payload, _, err := u.RecvFrom()
	return payload, err
}

// RecvFrom is Recv plus the reply's source address ("host:port") as
// reported by the server in the packet's Target field. Servers
// predating source reporting send an empty source; callers sharing
// one session between flows must tolerate that (fall back to e.g.
// the most recent sender).
func (u *UDPClient) RecvFrom() (payload []byte, source string, err error) {
	buf := make([]byte, 65535)
	for {
		n, err := u.conn.Read(buf)
		if err != nil {
			return nil, "", err
		}
		pkt, err := OpenUDP(u.cfg.PSK, buf[:n], true)
		if err != nil || pkt.SessionID != u.sessionID {
			continue
		}
		if err := u.window.Check(pkt.PacketID); err != nil {
			continue
		}
		return pkt.Payload, pkt.Target, nil
	}
}

func (u *UDPClient) SetReadDeadline(t time.Time) { u.conn.SetReadDeadline(t) }
func (u *UDPClient) Close() error                { return u.conn.Close() }

// --- local SOCKS5 entry (TCP CONNECT + UDP ASSOCIATE) ---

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
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 2 || buf[0] != 5 {
		return
	}
	conn.Write([]byte{5, 0})
	n, err = conn.Read(buf)
	if err != nil || n < 4 || buf[0] != 5 {
		return
	}
	cmd := buf[1]
	target, used, err := decodeAddr(buf[3:n])
	if err != nil || 3+used > n {
		conn.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	switch cmd {
	case 1: // CONNECT
		upstream, err := c.Dial(target)
		if err != nil {
			conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer upstream.Close()
		conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go io.Copy(upstream, conn)
		io.Copy(conn, upstream)
	case 3: // UDP ASSOCIATE
		c.socksUDPAssociate(conn)
	default:
		conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
	}
}

func (c *Client) socksUDPAssociate(tcpConn net.Conn) {
	udpLn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		tcpConn.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpLn.Close()
	port := udpLn.LocalAddr().(*net.UDPAddr).Port
	tcpConn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
	udpClient, err := c.DialUDP()
	if err != nil {
		return
	}
	defer udpClient.Close()
	var mu sync.Mutex
	var clientAddr *net.UDPAddr
	var lastTarget string
	go func() { // responses -> local app
		for {
			payload, source, err := udpClient.RecvFrom()
			if err != nil {
				return
			}
			mu.Lock()
			dst, fallback := clientAddr, lastTarget
			mu.Unlock()
			if dst == nil {
				continue
			}
			if source == "" {
				source = fallback // old server: no source in reply
			}
			addr, err := encodeAddr(source)
			if err != nil {
				continue
			}
			pkt := append([]byte{0, 0, 0}, addr...)
			pkt = append(pkt, payload...)
			udpLn.WriteToUDP(pkt, dst)
		}
	}()
	buf := make([]byte, 65535)
	for {
		udpLn.SetReadDeadline(time.Now().Add(120 * time.Second))
		n, addr, err := udpLn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 4 || buf[2] != 0 { // RSV + FRAG must be 0
			continue
		}
		target, used, err := decodeAddr(buf[3:n])
		if err != nil {
			continue
		}
		mu.Lock()
		clientAddr = addr
		lastTarget = target
		mu.Unlock()
		udpClient.Send(target, buf[3+used:n])
	}
}
