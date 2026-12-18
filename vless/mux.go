package vless

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
)

// Multiplexing: one REALITY TLS session (VLESS command 3, target
// MuxTarget) carries many yamux streams, so opening a relayed
// connection no longer pays a fresh TCP+REALITY handshake per
// stream. TCP streams, ping and the UDP association all share the
// one session, and concurrent dials merge into a single session
// build instead of racing several. Stream kinds:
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
// Session rotation (key rotation): a mux session lives a random
// 90..150 seconds. The first dial after expiry builds a fresh
// session first (new TCP + REALITY handshake, new ephemeral keys)
// and only then retires the old one — make-before-break. The old
// session drains: streams already open on it keep working until
// they close, then it is shut down. If building the new session
// fails, the old one keeps serving and rotation retries later, so
// rotation never breaks a working path. The UDP association
// migrates to the new session (eagerly in the background, or on
// the next Send/DialUDP at the latest): existing UDPClients keep
// receiving on the same channel under their stable XUDP session
// IDs, and the server keeps each session's upstream socket in a
// registry across associations, so the NAT source port a game
// server sees never changes on rotation.
//
// Compatibility: an old server rejects command 3 (closes without a
// VLESS response); the client then falls back to classic
// one-connection-per-stream mode and retries mux after 5 minutes.
// A pre-rename server knows only the legacy reserved targets
// (vlessplus-mux:0 / vlessplus-ping:0): the client retries those
// spellings and remembers them for a while, so mux and ping keep
// working; the server accepts both spellings so old clients keep
// working unchanged. A new server still serves classic TCP/UDP
// commands. Wire appearance is unchanged: one ordinary TLS
// connection to the camouflage site, replaced every couple of
// minutes like a browser reopening a connection.

const (
	muxKindTCP  = 1
	muxKindUDP  = 2
	muxKindXUDP = 3
)

// MuxTarget is the reserved VLESS target of a multiplexed session
// (command 3). Like PingTarget it is never dialed upstream.
const MuxTarget = "vless-mux:0"

var (
	errMuxUnsupported    = errors.New("vless: mux unsupported by server")
	errTargetUnreachable = errors.New("vless: server cannot reach target")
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
	if isPingTarget(target, s.cfg.legacyTargetsOnly) {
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

// xudpSession is one server-side XUDP session: an unconnected
// upstream UDP socket plus the association writer replies
// currently route to. It lives in the server registry (not in
// one association) so rotation keeps the socket — and the NAT
// source port a game server sees — stable.
type xudpSession struct {
	pc         net.PacketConn
	lastActive atomic.Int64 // unix nano, either direction
	writer     atomic.Pointer[xudpWriter]
}

type xudpWriter struct {
	write func(status byte, id [8]byte, source string, payload []byte) error
}

const (
	xudpIdleTimeout = 120 * time.Second
	xudpMaxSessions = 1024
)

// xudpSessionFor returns the registry session for id, creating
// its upstream socket (and reply goroutine) on first use.
func (s *Server) xudpSessionFor(id [8]byte) (*xudpSession, error) {
	s.xudpMu.Lock()
	defer s.xudpMu.Unlock()
	if s.xudpSessions == nil {
		s.xudpSessions = make(map[[8]byte]*xudpSession)
	}
	if sess := s.xudpSessions[id]; sess != nil {
		return sess, nil
	}
	if len(s.xudpSessions) >= xudpMaxSessions {
		// Evict the least-recently-active session.
		var oldestID [8]byte
		var oldest int64
		for k, v := range s.xudpSessions {
			if la := v.lastActive.Load(); oldest == 0 || la < oldest {
				oldestID, oldest = k, la
			}
		}
		if old := s.xudpSessions[oldestID]; old != nil {
			delete(s.xudpSessions, oldestID)
			old.pc.Close()
		}
	}
	var pc net.PacketConn
	var err error
	if s.cfg.listenUDP != nil {
		pc, err = s.cfg.listenUDP()
	} else {
		pc, err = net.ListenPacket("udp", "")
	}
	if err != nil {
		return nil, err
	}
	if uc, ok := pc.(*net.UDPConn); ok {
		uc.SetReadBuffer(1 << 20)
		uc.SetWriteBuffer(1 << 20)
	}
	sess := &xudpSession{pc: pc}
	sess.lastActive.Store(time.Now().UnixNano())
	s.xudpSessions[id] = sess
	go s.xudpReplyLoop(id, sess)
	return sess, nil
}

// xudpReplyLoop pumps upstream replies to whichever association
// most recently sent on this session. A dead association writer
// only drops that reply; the session (and its NAT mapping)
// survives until it idles out in both directions.
func (s *Server) xudpReplyLoop(id [8]byte, sess *xudpSession) {
	defer func() {
		s.xudpMu.Lock()
		if s.xudpSessions[id] == sess {
			delete(s.xudpSessions, id)
		}
		s.xudpMu.Unlock()
		sess.pc.Close()
	}()
	buf := make([]byte, maxUDPPayload)
	for {
		deadline := time.Unix(0, sess.lastActive.Load()).Add(xudpIdleTimeout)
		remain := time.Until(deadline)
		if remain <= 0 {
			return
		}
		sess.pc.SetReadDeadline(time.Now().Add(remain))
		n, src, err := sess.pc.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() &&
				time.Since(time.Unix(0, sess.lastActive.Load())) < xudpIdleTimeout {
				continue // client still sending; re-arm
			}
			return
		}
		sess.lastActive.Store(time.Now().UnixNano())
		if w := sess.writer.Load(); w != nil {
			// Copy: buf is reused next iteration and the write
			// may race a newer association's writer swap.
			w.write(0, id, src.String(), append([]byte{}, buf[:n]...))
		}
	}
}

// muxXUDPAssoc relays XUDP datagram frames between one association
// stream and the server-wide session registry: one unconnected
// UDP socket per session ID, kept across associations so mux
// rotation does not change the NAT source port. A session may
// send to any target and receives replies from any source,
// dispatched back by ID.
func (s *Server) muxXUDPAssoc(stream net.Conn) {
	targets := newUDPTargetCache()
	var wmu sync.Mutex
	writer := &xudpWriter{write: func(status byte, id [8]byte, source string, payload []byte) error {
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
	}}

	for {
		var id [8]byte
		if _, err := io.ReadFull(stream, id[:]); err != nil {
			return // sessions live on in the registry until idle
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
			if err := writer.write(1, id, target, nil); err != nil {
				return
			}
			continue
		}
		sess, err := s.xudpSessionFor(id)
		if err != nil {
			if err := writer.write(1, id, target, nil); err != nil {
				return
			}
			continue
		}
		// Replies route to the association that sent most
		// recently (post-rotation packets move the writer).
		sess.writer.Store(writer)
		sess.lastActive.Store(time.Now().UnixNano())
		sess.pc.SetWriteDeadline(time.Now().Add(s.cfg.DialTimeout))
		if _, err := sess.pc.WriteTo(payload, raddr); err != nil {
			targets.invalidate(target)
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
