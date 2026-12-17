package vlessplus

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

// Multiplexing: one REALITY TLS session (VLESS command 3, target
// MuxTarget) carries many yamux streams, so opening a relayed
// connection no longer pays a fresh TCP+REALITY handshake per
// stream. Stream kinds:
//
//	1 = TCP stream: header kind(1) || addr(target); server replies
//	    1 status byte (0 = connected / ping echo, 1 = dial failed)
//	    before relaying bytes. PingTarget streams echo.
//	2 = UDP association (legacy): header kind(1) || addr(0.0.0.0:0);
//	    server replies 1 status byte (0 = association up), then
//	    datagram frames both ways:
//	      client -> server: addr(target) || len(2,BE) || payload
//	      server -> client: status(1) || addr(source) ||
//	                        addr(requested target) || len(2,BE) || payload
//	    Replies are dispatched by requested target, so several
//	    UDPClients sharing one target cannot be told apart.
//	3 = XUDP association: same stream shape, but every UDPClient
//	    carries a random 8-byte session ID (like Xray XUDP):
//	      client -> server: id(8) || addr(target) || len(2,BE) || payload
//	      server -> client: status(1) || id(8) || addr(source) ||
//	                        len(2,BE) || payload
//	    Replies dispatch by session ID exactly, even when many
//	    clients share one target. The server keeps ONE unconnected
//	    UDP socket per session ID (not per target): packets may go
//	    to any target and replies from any source return to the
//	    right client with the real source for RecvFrom.
//	    status 1 (both kinds) means the server could not
//	    resolve/dial the target (payload empty); the client
//	    surfaces it as a receive error on that UDPClient.
//
// Compatibility: an old server rejects command 3 (closes without a
// VLESS response); the client then falls back to classic
// one-connection-per-stream mode and retries mux after 5 minutes.
// A new server still serves classic TCP/UDP commands, so old
// clients keep working unchanged. Wire appearance is unchanged:
// one ordinary TLS connection to the camouflage site.

const (
	muxKindTCP  = 1
	muxKindUDP  = 2
	muxKindXUDP = 3
)

// MuxTarget is the reserved VLESS target of a multiplexed session
// (command 3). Like PingTarget it is never dialed upstream.
const MuxTarget = "vlessplus-mux:0"

var (
	errMuxUnsupported    = errors.New("vlessplus: mux unsupported by server")
	errTargetUnreachable = errors.New("vlessplus: server cannot reach target")
)

func muxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 30 * time.Second
	cfg.ConnectionWriteTimeout = 30 * time.Second
	cfg.MaxStreamWindowSize = 1 << 20
	return cfg
}

// muxSession returns the live yamux session, building it if needed.
// A build failure (old server rejecting command 3, or a dead path)
// marks mux unavailable for 5 minutes so dials fall back to classic
// mode without paying a failed mux attempt per connection.
func (c *Client) muxSession(ctx context.Context) (*yamux.Session, error) {
	// The lock is held across the build: concurrent first dials
	// must share the one session being established, not each build
	// their own and close each other's live streams.
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg.DisableMux {
		return nil, errMuxUnsupported
	}
	if c.muxSess != nil && !c.muxSess.IsClosed() {
		return c.muxSess, nil
	}
	if time.Now().Before(c.muxRetryAt) {
		return nil, errMuxUnsupported
	}
	raw, err := c.dialVLESS(ctx, cmdMux, MuxTarget)
	if err != nil {
		if ctx.Err() == nil {
			c.muxRetryAt = time.Now().Add(5 * time.Minute)
		}
		return nil, err
	}
	sess, err := yamux.Client(raw, muxConfig())
	if err != nil {
		raw.Close()
		if ctx.Err() == nil {
			c.muxRetryAt = time.Now().Add(5 * time.Minute)
		}
		return nil, err
	}
	if c.muxSess != nil {
		c.muxSess.Close()
	}
	if c.muxRaw != nil {
		c.muxRaw.Close()
	}
	c.muxSess, c.muxRaw = sess, raw
	return sess, nil
}

func (c *Client) dropMux(sess *yamux.Session) {
	c.mu.Lock()
	if c.muxSess == sess {
		c.muxSess = nil
		if c.muxRaw != nil {
			c.muxRaw.Close()
			c.muxRaw = nil
		}
		if c.udpAssoc != nil {
			c.udpAssoc.failAll(net.ErrClosed)
			c.udpAssoc = nil
		}
	}
	c.mu.Unlock()
	sess.Close()
}

// Close drops the shared mux session (and its UDP association).
// Classic per-stream connections already handed out are unaffected.
// A Client reused across dials is what makes mux pay off; callers
// that create a one-shot Client (latency probes) should Close it.
// The next dial after Close rebuilds the session, which is also
// how a network change forces a fresh path.
func (c *Client) Close() error {
	c.mu.Lock()
	sess, raw, assoc := c.muxSess, c.muxRaw, c.udpAssoc
	c.muxSess, c.muxRaw, c.udpAssoc = nil, nil, nil
	c.mu.Unlock()
	if assoc != nil {
		assoc.failAll(net.ErrClosed)
	}
	if sess != nil {
		sess.Close()
	}
	if raw != nil {
		return raw.Close()
	}
	return nil
}

// openMuxStream opens one yamux stream of the given kind, rebuilding
// the session once if it died underneath. The returned stream has
// already consumed the server's status byte (0); a status of 1 is
// errTargetUnreachable (session healthy, target dial failed —
// classic redial would fail the same way, so no fallback).
func (c *Client) openMuxStream(ctx context.Context, kind byte, target string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	addr, err := encodeAddr(target)
	if err != nil {
		return nil, err
	}
	head := append([]byte{kind}, addr...)
	for attempt := 0; attempt < 2; attempt++ {
		sess, err := c.muxSession(ctx)
		if err != nil {
			return nil, err
		}
		stream, err := sess.Open()
		if err != nil {
			c.dropMux(sess)
			continue
		}
		if d, ok := ctx.Deadline(); ok {
			stream.SetDeadline(d)
		} else {
			stream.SetDeadline(time.Now().Add(15 * time.Second))
		}
		if _, err := stream.Write(head); err != nil {
			stream.Close()
			c.dropMux(sess)
			continue
		}
		var status [1]byte
		if _, err := io.ReadFull(stream, status[:]); err != nil {
			stream.Close()
			c.dropMux(sess)
			continue
		}
		stream.SetDeadline(time.Time{})
		if status[0] != 0 {
			stream.Close()
			return nil, fmt.Errorf("%w: %s", errTargetUnreachable, target)
		}
		return stream, nil
	}
	return nil, fmt.Errorf("vlessplus: mux session failed")
}

// dialMux opens one relayed TCP stream (or ping echo) over the
// shared session.
func (c *Client) dialMux(ctx context.Context, target string) (net.Conn, error) {
	return c.openMuxStream(ctx, muxKindTCP, target)
}

// --- UDP association (client side) ---

type udpDatagram struct {
	payload []byte
	source  string
	err     error
}

// udpAssoc is the client's single UDP association stream inside the
// mux session, shared by every UDPClient of this Client. In XUDP
// mode replies dispatch by the client's random session ID exactly;
// in legacy mode (pre-XUDP server) by requested target, where the
// most recently used client for a target receives replies.
type udpAssoc struct {
	stream net.Conn
	owner  *Client
	xudp   bool

	wmu sync.Mutex // serialises datagram frames on the stream

	mu      sync.Mutex
	clients map[string][]*UDPClient // legacy: target -> clients, last = active
	byID    map[[8]byte]*UDPClient  // XUDP: session ID -> client
	closed  bool
}

// openUDPAssocStream opens the UDP association stream, preferring
// XUDP (kind 3). Against a pre-XUDP server the kind-3 stream is
// closed without a status byte; that only closes the stream, not
// the mux session, so we mark XUDP unavailable for 5 minutes and
// open the legacy kind-2 association on the same session.
func (c *Client) openUDPAssocStream(ctx context.Context) (net.Conn, bool, error) {
	c.mu.Lock()
	xudpOK := time.Now().After(c.xudpRetryAt)
	c.mu.Unlock()
	if xudpOK {
		stream, err := c.openMuxStreamProbe(ctx, muxKindXUDP, "0.0.0.0:0")
		if err == nil {
			return stream, true, nil
		}
		if ctx.Err() != nil {
			return nil, false, err
		}
		c.mu.Lock()
		c.xudpRetryAt = time.Now().Add(5 * time.Minute)
		c.mu.Unlock()
	}
	stream, err := c.openMuxStream(ctx, muxKindUDP, "0.0.0.0:0")
	return stream, false, err
}

// openMuxStreamProbe is openMuxStream without the session drop on
// failure: an old server rejecting an unknown stream kind closes
// just that stream, and the session must survive for the fallback.
func (c *Client) openMuxStreamProbe(ctx context.Context, kind byte, target string) (net.Conn, error) {
	addr, err := encodeAddr(target)
	if err != nil {
		return nil, err
	}
	sess, err := c.muxSession(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := sess.Open()
	if err != nil {
		return nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		stream.SetDeadline(d)
	} else {
		stream.SetDeadline(time.Now().Add(15 * time.Second))
	}
	if _, err := stream.Write(append([]byte{kind}, addr...)); err != nil {
		stream.Close()
		return nil, err
	}
	var status [1]byte
	if _, err := io.ReadFull(stream, status[:]); err != nil {
		stream.Close()
		return nil, err
	}
	stream.SetDeadline(time.Time{})
	if status[0] != 0 {
		stream.Close()
		return nil, fmt.Errorf("%w: %s", errTargetUnreachable, target)
	}
	return stream, nil
}

func (c *Client) udpAssociation(ctx context.Context) (*udpAssoc, error) {
	c.mu.Lock()
	if a := c.udpAssoc; a != nil && !a.isClosed() {
		c.mu.Unlock()
		return a, nil
	}
	c.mu.Unlock()

	// Prefer XUDP; a pre-XUDP server closes the kind-3 stream
	// (its mux session stays alive), so probe without dropping
	// the session and fall back to the legacy association.
	stream, xudp, err := c.openUDPAssocStream(ctx)
	if err != nil {
		return nil, err
	}
	a := &udpAssoc{stream: stream, owner: c, xudp: xudp,
		clients: make(map[string][]*UDPClient),
		byID:    make(map[[8]byte]*UDPClient)}

	c.mu.Lock()
	if existing := c.udpAssoc; existing != nil && !existing.isClosed() {
		c.mu.Unlock()
		stream.Close()
		return existing, nil
	}
	c.udpAssoc = a
	c.mu.Unlock()
	go a.readLoop()
	return a, nil
}

func (a *udpAssoc) isClosed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closed
}

func (a *udpAssoc) register(u *UDPClient) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.xudp {
		for {
			rand.Read(u.id[:])
			if _, taken := a.byID[u.id]; !taken {
				break
			}
		}
		a.byID[u.id] = u
		return
	}
	a.clients[u.target] = append(a.clients[u.target], u)
}

func (a *udpAssoc) unregister(u *UDPClient) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.xudp {
		if a.byID[u.id] == u {
			delete(a.byID, u.id)
		}
		return
	}
	list := a.clients[u.target]
	for i, x := range list {
		if x == u {
			a.clients[u.target] = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(a.clients[u.target]) == 0 {
		delete(a.clients, u.target)
	}
}

// touch makes u the active receiver for its target.
func (a *udpAssoc) touch(u *UDPClient) {
	if a.xudp {
		return // ID dispatch needs no active-receiver bookkeeping
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	list := a.clients[u.target]
	for i, x := range list {
		if x == u && i != len(list)-1 {
			a.clients[u.target] = append(append(list[:i], list[i+1:]...), u)
			break
		}
	}
}

func (a *udpAssoc) send(u *UDPClient, payload []byte) error {
	if len(payload) > maxUDPPayload {
		return ErrProtocol
	}
	addr, err := encodeAddr(u.target)
	if err != nil {
		return err
	}
	frame := make([]byte, 0, 8+len(addr)+2+len(payload))
	if a.xudp {
		frame = append(frame, u.id[:]...)
	}
	frame = append(frame, addr...)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(payload)))
	frame = append(frame, lb[:]...)
	frame = append(frame, payload...)
	a.wmu.Lock()
	defer a.wmu.Unlock()
	_, err = a.stream.Write(frame)
	return err
}

func (a *udpAssoc) readLoop() {
	for {
		var status [1]byte
		if _, err := io.ReadFull(a.stream, status[:]); err != nil {
			a.failAll(err)
			return
		}
		var id [8]byte
		if a.xudp {
			if _, err := io.ReadFull(a.stream, id[:]); err != nil {
				a.failAll(err)
				return
			}
		}
		source, err := readAddr(a.stream)
		if err != nil {
			a.failAll(err)
			return
		}
		requested := source
		if !a.xudp {
			if requested, err = readAddr(a.stream); err != nil {
				a.failAll(err)
				return
			}
		}
		payload, err := readUDPPacket(a.stream)
		if err != nil {
			a.failAll(err)
			return
		}
		d := udpDatagram{payload: payload, source: source}
		if status[0] != 0 {
			d = udpDatagram{source: source,
				err: fmt.Errorf("%w: %s", errTargetUnreachable, requested)}
		}
		if a.xudp {
			a.dispatchID(id, d)
		} else {
			a.dispatch(requested, d)
		}
	}
}

func (a *udpAssoc) dispatchID(id [8]byte, d udpDatagram) {
	a.mu.Lock()
	u := a.byID[id]
	a.mu.Unlock()
	if u == nil {
		return // nobody waiting (client closed): drop, UDP semantics
	}
	select {
	case u.recvCh <- d:
	default: // slow reader: drop, UDP semantics
	}
}

func (a *udpAssoc) dispatch(target string, d udpDatagram) {
	a.mu.Lock()
	list := a.clients[target]
	var u *UDPClient
	if len(list) > 0 {
		u = list[len(list)-1]
	}
	a.mu.Unlock()
	if u == nil {
		return // nobody waiting (client closed): drop, UDP semantics
	}
	select {
	case u.recvCh <- d:
	default: // slow reader: drop, UDP semantics
	}
}

// failAll ends the association: every registered UDPClient gets the
// error on Recv, and the owner forgets the association so the next
// DialUDP rebuilds it (or falls back to classic).
func (a *udpAssoc) failAll(err error) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	var all []*UDPClient
	for _, list := range a.clients {
		all = append(all, list...)
	}
	for _, u := range a.byID {
		all = append(all, u)
	}
	a.clients = make(map[string][]*UDPClient)
	a.byID = make(map[[8]byte]*UDPClient)
	a.mu.Unlock()

	a.owner.mu.Lock()
	if a.owner.udpAssoc == a {
		a.owner.udpAssoc = nil
	}
	a.owner.mu.Unlock()

	a.stream.Close()
	for _, u := range all {
		select {
		case u.recvCh <- udpDatagram{err: err}:
		default:
		}
	}
}

// --- server side ---

// serveMux runs the server side of a mux session: accept streams,
// relay each. The VLESS response has already been written.
func (s *Server) serveMux(raw net.Conn) {
	session, err := yamux.Server(raw, muxConfig())
	if err != nil {
		return
	}
	defer session.Close()
	for {
		stream, err := session.AcceptStream()
		if err != nil {
			return
		}
		go s.handleMuxStream(stream)
	}
}

func (s *Server) handleMuxStream(stream net.Conn) {
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	var kind [1]byte
	if _, err := io.ReadFull(stream, kind[:]); err != nil {
		return
	}
	target, err := readAddr(stream)
	if err != nil {
		return
	}
	switch kind[0] {
	case muxKindTCP:
		s.muxTCP(stream, target)
	case muxKindUDP:
		stream.SetDeadline(time.Time{})
		if _, err := stream.Write([]byte{0}); err != nil {
			return
		}
		s.muxUDPAssoc(stream)
	case muxKindXUDP:
		if s.cfg.disableXUDP {
			return // pre-XUDP server behaviour: close the stream
		}
		stream.SetDeadline(time.Time{})
		if _, err := stream.Write([]byte{0}); err != nil {
			return
		}
		s.muxXUDPAssoc(stream)
	default:
		return
	}
}

func (s *Server) muxTCP(stream net.Conn, target string) {
	if target == PingTarget {
		if _, err := stream.Write([]byte{0}); err != nil {
			return
		}
		stream.SetDeadline(time.Time{})
		io.Copy(stream, stream)
		return
	}
	candidates, err := s.resolveTarget(target)
	if err != nil {
		stream.Write([]byte{1})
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
		stream.Write([]byte{1})
		return
	}
	defer upstream.Close()
	if _, err := stream.Write([]byte{0}); err != nil {
		return
	}
	stream.SetDeadline(time.Time{})
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(upstream, stream)
		closeWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(stream, upstream)
		closeWrite(stream)
		done <- struct{}{}
	}()
	<-done
	<-done
}

// muxUDPAssoc relays datagram frames between one association stream
// and per-target connected UDP sockets. Each upstream idles out
// after 120s without replies; the next datagram to that target
// redials. At most 256 targets per association.
func (s *Server) muxUDPAssoc(stream net.Conn) {
	const maxTargets = 256
	var mu sync.Mutex
	upstreams := make(map[string]net.Conn)
	targets := newUDPTargetCache()
	var wmu sync.Mutex
	writeFrame := func(status byte, source, requested string, payload []byte) error {
		srcAddr, err := encodeAddr(source)
		if err != nil {
			return err
		}
		reqAddr, err := encodeAddr(requested)
		if err != nil {
			return err
		}
		frame := make([]byte, 0, 1+len(srcAddr)+len(reqAddr)+2+len(payload))
		frame = append(frame, status)
		frame = append(frame, srcAddr...)
		frame = append(frame, reqAddr...)
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(payload)))
		frame = append(frame, lb[:]...)
		frame = append(frame, payload...)
		wmu.Lock()
		defer wmu.Unlock()
		_, err = stream.Write(frame)
		return err
	}
	defer func() {
		mu.Lock()
		for _, up := range upstreams {
			up.Close()
		}
		mu.Unlock()
	}()

	for {
		target, err := readAddr(stream)
		if err != nil {
			return
		}
		payload, err := readUDPPacket(stream)
		if err != nil {
			return
		}
		mu.Lock()
		up := upstreams[target]
		mu.Unlock()
		if up == nil {
			// Cached resolution: a target whose upstream keeps
			// failing must not cost a DNS lookup per packet.
			raddr, err := targets.resolve(s, target)
			if err == nil {
				up, err = s.dialUpstreamUDP(raddr.String())
				if err == nil {
					mu.Lock()
					if len(upstreams) >= maxTargets {
						mu.Unlock()
						up.Close()
						continue
					}
					if existing := upstreams[target]; existing != nil {
						up.Close()
						up = existing
					} else {
						upstreams[target] = up
						go func(target, source string, up net.Conn) {
							buf := make([]byte, maxUDPPayload)
							for {
								up.SetReadDeadline(time.Now().Add(120 * time.Second))
								n, err := up.Read(buf)
								if err != nil {
									mu.Lock()
									if upstreams[target] == up {
										delete(upstreams, target)
									}
									mu.Unlock()
									up.Close()
									return
								}
								if err := writeFrame(0, source, target, buf[:n]); err != nil {
									// Stream is broken: drop the
									// upstream and close its socket
									// instead of leaking both until
									// the association ends.
									mu.Lock()
									if upstreams[target] == up {
										delete(upstreams, target)
									}
									mu.Unlock()
									up.Close()
									return
								}
							}
						}(target, raddr.String(), up)
					}
					mu.Unlock()
				}
			}
			if up == nil {
				// Tell the client this target is unreachable so
				// its UDP session fails visibly instead of
				// black-holing (e.g. DNS to a blocked target).
				if err := writeFrame(1, target, target, nil); err != nil {
					return // stream broken; deferred cleanup closes upstreams
				}
				continue
			}
		}
		up.SetWriteDeadline(time.Now().Add(s.cfg.DialTimeout))
		if _, err := up.Write(payload); err != nil {
			targets.invalidate(target)
			mu.Lock()
			if upstreams[target] == up {
				delete(upstreams, target)
			}
			mu.Unlock()
			up.Close()
		}
	}
}

// muxXUDPAssoc relays XUDP datagram frames between one association
// stream and one unconnected UDP socket per session ID. A session
// may send to any target and receives replies from any source,
// dispatched back by ID. Sessions idle out after 120s without
// replies; at most 256 sessions per association.
func (s *Server) muxXUDPAssoc(stream net.Conn) {
	const maxSessions = 256
	var mu sync.Mutex
	sessions := make(map[[8]byte]net.PacketConn)
	targets := newUDPTargetCache()
	var wmu sync.Mutex
	writeFrame := func(status byte, id [8]byte, source string, payload []byte) error {
		srcAddr, err := encodeAddr(source)
		if err != nil {
			return err
		}
		frame := make([]byte, 0, 1+8+len(srcAddr)+2+len(payload))
		frame = append(frame, status)
		frame = append(frame, id[:]...)
		frame = append(frame, srcAddr...)
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(payload)))
		frame = append(frame, lb[:]...)
		frame = append(frame, payload...)
		wmu.Lock()
		defer wmu.Unlock()
		_, err = stream.Write(frame)
		return err
	}
	defer func() {
		mu.Lock()
		for _, pc := range sessions {
			pc.Close()
		}
		mu.Unlock()
	}()

	for {
		var id [8]byte
		if _, err := io.ReadFull(stream, id[:]); err != nil {
			return
		}
		target, err := readAddr(stream)
		if err != nil {
			return
		}
		payload, err := readUDPPacket(stream)
		if err != nil {
			return
		}
		// Resolve once per target per TTL, not per packet: a
		// domain target otherwise costs a DNS lookup per datagram.
		raddr, err := targets.resolve(s, target)
		if err != nil {
			if err := writeFrame(1, id, target, nil); err != nil {
				return // stream broken; deferred cleanup closes sessions
			}
			continue
		}
		mu.Lock()
		pc := sessions[id]
		if pc == nil && len(sessions) < maxSessions {
			if s.cfg.listenUDP != nil {
				pc, err = s.cfg.listenUDP()
			} else {
				pc, err = net.ListenPacket("udp", "")
			}
			if err == nil {
				sessions[id] = pc
				go func(id [8]byte, pc net.PacketConn) {
					buf := make([]byte, maxUDPPayload)
					for {
						pc.SetReadDeadline(time.Now().Add(120 * time.Second))
						n, src, err := pc.ReadFrom(buf)
						if err != nil {
							mu.Lock()
							if sessions[id] == pc {
								delete(sessions, id)
							}
							mu.Unlock()
							pc.Close()
							return
						}
						if err := writeFrame(0, id, src.String(), buf[:n]); err != nil {
							// Stream is broken: delete the
							// session and close its socket
							// instead of leaking both until
							// the association ends.
							mu.Lock()
							if sessions[id] == pc {
								delete(sessions, id)
							}
							mu.Unlock()
							pc.Close()
							return
						}
					}
				}(id, pc)
			}
		}
		mu.Unlock()
		if pc == nil {
			if err := writeFrame(1, id, target, nil); err != nil {
				return // stream broken; deferred cleanup closes sessions
			}
			continue
		}
		pc.SetWriteDeadline(time.Now().Add(s.cfg.DialTimeout))
		if _, err := pc.WriteTo(payload, raddr); err != nil {
			targets.invalidate(target)
			mu.Lock()
			if sessions[id] == pc {
				delete(sessions, id)
			}
			mu.Unlock()
			pc.Close()
		}
	}
}

// --- UDP target resolution cache ---

// udpTargetCacheTTL bounds how long a resolved+policy-checked
// target address is reused. XUDP packets previously re-resolved
// the target (a DNS lookup) on every datagram; now each target
// resolves once per TTL per association. The TTL also bounds the
// DNS-rebinding window for the cached, already-checked address.
const udpTargetCacheTTL = 60 * time.Second

// udpTargetNegativeTTL briefly caches resolution/policy failures
// too, so a stream of packets to an unresolvable or blocked
// target does not cost a DNS lookup per datagram either. Short,
// so transient DNS failures recover quickly.
const udpTargetNegativeTTL = 5 * time.Second

// maxCachedTargets caps cache size per association; beyond it new
// targets resolve uncached rather than growing memory.
const maxCachedTargets = 1024

type cachedTarget struct {
	addr   *net.UDPAddr
	err    error // cached failure (addr nil), shorter TTL
	expiry time.Time
}

// udpTargetCache is used only from one association's read loop,
// so it needs no locking.
type udpTargetCache struct {
	entries map[string]cachedTarget
	now     func() time.Time
}

func newUDPTargetCache() *udpTargetCache {
	return &udpTargetCache{entries: make(map[string]cachedTarget), now: time.Now}
}

// resolve returns the checked UDP address for target, from cache
// when fresh, else via resolveTarget (DNS + SSRF policy) once.
func (c *udpTargetCache) resolve(s *Server, target string) (*net.UDPAddr, error) {
	now := c.now()
	if e, ok := c.entries[target]; ok {
		if now.Before(e.expiry) {
			return e.addr, e.err
		}
		delete(c.entries, target)
	}
	var raddr *net.UDPAddr
	candidates, err := s.resolveTarget(target)
	if err == nil {
		raddr, err = net.ResolveUDPAddr("udp", candidates[0])
	}
	if len(c.entries) >= maxCachedTargets {
		// Drop expired entries before giving up on caching.
		for k, e := range c.entries {
			if !now.Before(e.expiry) {
				delete(c.entries, k)
			}
		}
	}
	if len(c.entries) < maxCachedTargets {
		ttl := udpTargetCacheTTL
		if err != nil {
			ttl = udpTargetNegativeTTL
		}
		c.entries[target] = cachedTarget{addr: raddr, err: err, expiry: now.Add(ttl)}
	}
	return raddr, err
}

// invalidate forgets target (e.g. after a write error, so the
// next packet re-resolves instead of reusing a dead address).
func (c *udpTargetCache) invalidate(target string) {
	delete(c.entries, target)
}

// dialUpstreamUDP dials one connected UDP socket to addr (already
// resolved and policy-checked), honouring the test hook.
func (s *Server) dialUpstreamUDP(addr string) (net.Conn, error) {
	if s.cfg.dialUDP != nil {
		return s.cfg.dialUDP(addr)
	}
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	return net.DialUDP("udp", nil, raddr)
}
