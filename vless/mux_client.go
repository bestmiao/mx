package vless

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
)

// Client side of the mux session: one shared session generation
// (muxGen) carries TCP streams, ping and the UDP association.
// Generations rotate to fresh REALITY keys every 90..150 seconds
// (make-before-break; the old generation drains). See mux.go for
// the wire format and the full design notes.

// muxSessionLifetime is the random lifetime of one mux session
// generation: 90..150 seconds. A package variable so tests can
// force rotation.
var muxSessionLifetime = func() time.Duration {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return 90*time.Second + time.Duration(binary.BigEndian.Uint16(b[:])%60001)*time.Millisecond
}

// muxRotateRetryDelay defers the next rotation attempt after
// building a replacement session failed (the old session keeps
// serving meanwhile). A package variable for tests.
var muxRotateRetryDelay = 15 * time.Second

// assocMigrateGrace keeps a migrated-from UDP association stream
// open briefly so replies to datagrams sent just before migration
// still dispatch to their clients instead of being dropped with
// the old stream. A package variable for tests.
var assocMigrateGrace = 3 * time.Second

// muxGen is one generation of the shared mux session. refs counts
// open streams handed out plus the UDP association stream; a
// draining generation closes itself when refs reaches zero, so
// rotation never cuts a live stream and never leaks the session.
type muxGen struct {
	sess  *yamux.Session
	raw   net.Conn
	born  time.Time
	life  time.Duration
	owner *Client

	refs     atomic.Int32
	draining atomic.Bool
	closed   atomic.Bool
	once     sync.Once
}

func (g *muxGen) expired() bool { return time.Since(g.born) >= g.life }

// release drops one stream reference; the last release of a
// draining generation shuts the session down.
func (g *muxGen) release() {
	if g.refs.Add(-1) == 0 && g.draining.Load() {
		g.owner.closeGen(g)
	}
}

func (g *muxGen) close() error {
	var err error
	g.once.Do(func() {
		g.closed.Store(true)
		g.sess.Close()
		err = g.raw.Close()
	})
	return err
}

// closeGen shuts a generation down (idempotent) and prunes it
// from the draining list.
func (c *Client) closeGen(g *muxGen) {
	g.close()
	go c.pruneDraining()
}

func (c *Client) pruneDraining() {
	c.mu.Lock()
	kept := c.draining[:0]
	for _, g := range c.draining {
		if !g.closed.Load() {
			kept = append(kept, g)
		}
	}
	c.draining = kept
	c.mu.Unlock()
}

func (c *Client) removeDrainingLocked(g *muxGen) {
	for i, x := range c.draining {
		if x == g {
			c.draining = append(c.draining[:i], c.draining[i+1:]...)
			return
		}
	}
}

// takeAssocLocked forgets the current UDP association if it lives
// on gen, returning it for the caller to fail outside the lock.
func (c *Client) takeAssocLocked(gen *muxGen) *udpAssoc {
	if c.udpAssoc != nil && c.udpAssoc.gen == gen {
		a := c.udpAssoc
		c.udpAssoc = nil
		return a
	}
	return nil
}

// muxSession returns the live session generation with one
// reference held by the caller (transfer it to a stream wrapper
// or release it). Concurrent dials merge: the lock is held across
// a build, so N simultaneous first dials build exactly one
// session and share it.
//
// An expired generation rotates make-before-break: the new
// session (fresh TCP + REALITY keys) is built first and only
// then swapped in; the old generation drains with its streams
// untouched. If the build fails the old generation keeps serving
// and rotation retries after muxRotateRetryDelay — a failed
// rotation never fails the dial or drops to classic mode.
//
// A build failure with no live generation (old server rejecting
// command 3, or a dead path) marks mux unavailable for 5 minutes
// so dials fall back to classic mode without paying a failed mux
// attempt per connection.
func (c *Client) muxSession(ctx context.Context) (*muxGen, error) {
	c.mu.Lock()
	if c.cfg.DisableMux {
		c.mu.Unlock()
		return nil, errMuxUnsupported
	}
	for {
		cur := c.cur.Load()
		if cur == nil || !cur.sess.IsClosed() {
			break
		}
		// Dead current generation: forget it and fail its UDP
		// association outside the lock (failAll takes mu).
		c.cur.Store(nil)
		cur.draining.Store(true)
		assoc := c.takeAssocLocked(cur)
		c.removeDrainingLocked(cur)
		c.mu.Unlock()
		if assoc != nil {
			assoc.failAll(net.ErrClosed)
		}
		c.closeGen(cur)
		c.mu.Lock()
	}
	cur := c.cur.Load()
	if cur != nil {
		if !cur.expired() || time.Now().Before(c.rotateRetryAt) {
			cur.refs.Add(1)
			c.mu.Unlock()
			return cur, nil
		}
		// Rotate: build the replacement before retiring cur.
		gen, err := c.buildGenLocked(ctx)
		if err != nil {
			if ctx.Err() == nil {
				c.rotateRetryAt = time.Now().Add(muxRotateRetryDelay)
			}
			cur.refs.Add(1)
			c.mu.Unlock()
			return cur, nil
		}
		cur.draining.Store(true)
		c.draining = append(c.draining, cur)
		c.cur.Store(gen)
		gen.refs.Add(1)
		assoc := c.udpAssoc
		c.mu.Unlock()
		if cur.refs.Load() == 0 {
			c.closeGen(cur)
		}
		if assoc != nil && assoc.gen == cur {
			// Move UDP onto the new keys promptly; Send and
			// DialUDP also migrate lazily if this has not run
			// or failed.
			go c.migrateAssoc(context.Background(), assoc)
		}
		return gen, nil
	}
	if time.Now().Before(c.muxRetryAt) {
		c.mu.Unlock()
		return nil, errMuxUnsupported
	}
	gen, err := c.buildGenLocked(ctx)
	if err != nil {
		if ctx.Err() == nil {
			c.muxRetryAt = time.Now().Add(5 * time.Minute)
		}
		c.mu.Unlock()
		return nil, err
	}
	c.cur.Store(gen)
	gen.refs.Add(1)
	c.mu.Unlock()
	return gen, nil
}

// buildGenLocked dials one fresh mux session. A pre-rename server
// rejects the new MuxTarget spelling; retry the legacy spelling
// once and remember it for 5 minutes so mux (and rotation) keep
// working against old nodes instead of degrading to classic.
// Caller holds mu.
func (c *Client) buildGenLocked(ctx context.Context) (*muxGen, error) {
	target := MuxTarget
	if time.Now().Before(c.legacyMuxUntil) {
		target = legacyMuxTarget
	}
	gen, err := c.dialGen(ctx, target)
	if err == nil {
		return gen, nil
	}
	if target == MuxTarget && ctx.Err() == nil {
		if gen, err := c.dialGen(ctx, legacyMuxTarget); err == nil {
			c.legacyMuxUntil = time.Now().Add(5 * time.Minute)
			return gen, nil
		}
	}
	return nil, err
}

func (c *Client) dialGen(ctx context.Context, target string) (*muxGen, error) {
	raw, err := c.dialVLESS(ctx, cmdMux, target)
	if err != nil {
		return nil, err
	}
	sess, err := yamux.Client(raw, muxConfig())
	if err != nil {
		raw.Close()
		return nil, err
	}
	return &muxGen{sess: sess, raw: raw, born: time.Now(),
		life: muxSessionLifetime(), owner: c}, nil
}

// dropGen retires a generation whose session just failed: it is
// forgotten as current, its UDP association (if still on it) is
// failed, and the session is closed. An association that already
// migrated to a newer generation is not touched.
func (c *Client) dropGen(gen *muxGen) {
	c.mu.Lock()
	if c.cur.Load() == gen {
		c.cur.Store(nil)
	}
	gen.draining.Store(true)
	assoc := c.takeAssocLocked(gen)
	c.removeDrainingLocked(gen)
	c.mu.Unlock()
	if assoc != nil {
		assoc.failAll(net.ErrClosed)
	}
	c.closeGen(gen)
}

// Close drops the shared mux session, every draining generation
// and the UDP association. Classic per-stream connections already
// handed out are unaffected. A Client reused across dials is what
// makes mux pay off; callers that create a one-shot Client
// (latency probes) should Close it. The next dial after Close
// rebuilds the session, which is also how a network change forces
// a fresh path.
func (c *Client) Close() error {
	c.mu.Lock()
	cur := c.cur.Load()
	c.cur.Store(nil)
	draining := c.draining
	c.draining = nil
	assoc := c.udpAssoc
	c.udpAssoc = nil
	c.rotateRetryAt = time.Time{}
	c.mu.Unlock()
	if assoc != nil {
		assoc.failAll(net.ErrClosed)
	}
	for _, g := range draining {
		g.draining.Store(true)
		c.closeGen(g)
	}
	if cur != nil {
		cur.draining.Store(true)
		return cur.close()
	}
	return nil
}

// muxStreamConn wraps one yamux stream, holding its generation
// reference until Close.
type muxStreamConn struct {
	net.Conn
	gen  *muxGen
	once sync.Once
}

func (s *muxStreamConn) Close() error {
	err := s.Conn.Close()
	s.once.Do(s.gen.release)
	return err
}

func (s *muxStreamConn) CloseWrite() error {
	if cw, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// openStreamOn opens one stream on gen and consumes the server's
// status byte. The caller holds one gen reference: on success the
// returned wrapper owns it; on failure the caller still holds it
// and must release or reuse it.
func (c *Client) openStreamOn(ctx context.Context, gen *muxGen, head []byte) (net.Conn, byte, error) {
	stream, err := gen.sess.Open()
	if err != nil {
		return nil, 0, err
	}
	if d, ok := ctx.Deadline(); ok {
		stream.SetDeadline(d)
	} else {
		stream.SetDeadline(time.Now().Add(15 * time.Second))
	}
	if _, err := stream.Write(head); err != nil {
		stream.Close()
		return nil, 0, err
	}
	var status [1]byte
	if _, err := io.ReadFull(stream, status[:]); err != nil {
		stream.Close()
		return nil, 0, err
	}
	stream.SetDeadline(time.Time{})
	return &muxStreamConn{Conn: stream, gen: gen}, status[0], nil
}

// openMuxStream opens one yamux stream of the given kind,
// rebuilding the session once if it died underneath. The returned
// stream has already consumed the server's status byte (0); a
// status of 1 is errTargetUnreachable (session healthy, target
// dial failed — classic redial would fail the same way, so no
// fallback).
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
		gen, err := c.muxSession(ctx)
		if err != nil {
			return nil, err
		}
		stream, status, err := c.openStreamOn(ctx, gen, head)
		if err == nil {
			if status != 0 {
				stream.Close()
				return nil, fmt.Errorf("%w: %s", errTargetUnreachable, target)
			}
			return stream, nil
		}
		gen.release()
		if ctx.Err() != nil {
			return nil, err
		}
		// Session died underneath. Drop it only if it is still
		// current: a draining generation may hold other live
		// streams that a transient failure here must not cut;
		// the retry lands on the current generation.
		if c.cur.Load() == gen {
			c.dropGen(gen)
		}
	}
	return nil, fmt.Errorf("vless: mux session failed")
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

// udpAssoc is the client's single UDP association stream inside
// one mux generation, shared by every UDPClient of this Client.
// In XUDP mode replies dispatch by session ID exactly; the ID
// is stable per client across migrations (the server keeps the
// upstream socket keyed by it, preserving the NAT mapping a
// game session is bound to) and mirrored here for dispatch.
// In legacy mode replies dispatch by requested target, where the
// most recently used client for a target receives replies.
type udpAssoc struct {
	stream net.Conn // muxStreamConn; owns the generation reference
	owner  *Client
	gen    *muxGen
	xudp   bool

	wmu sync.Mutex // serialises datagram frames on the stream

	mu       sync.Mutex
	clients  map[string][]*UDPClient // legacy: target -> clients, last = active
	byID     map[[8]byte]*UDPClient  // XUDP: session ID -> client
	ids      map[*UDPClient][8]byte  // XUDP: client -> its ID on this assoc
	count    int
	closed   bool // no new registrations; stream closing/closed
	failed   bool // failAll already notified
	migrated bool // clients moved to a newer assoc; never notify them
	termOnce sync.Once
}

func (a *udpAssoc) isClosed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closed
}

// stale reports whether the session rotated away from this
// association's generation, so its clients should migrate to an
// association on the current generation.
func (a *udpAssoc) stale() bool {
	cur := a.owner.cur.Load()
	return cur != nil && cur != a.gen && a.gen.draining.Load() &&
		!cur.sess.IsClosed()
}

func (a *udpAssoc) clientCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.count
}

// idOf returns u's XUDP session ID on this association.
func (a *udpAssoc) idOf(u *UDPClient) ([8]byte, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	id, ok := a.ids[u]
	return id, ok
}

func (a *udpAssoc) register(u *UDPClient) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.registerLocked(u)
}

func (a *udpAssoc) registerLocked(u *UDPClient) {
	if a.xudp {
		// Stable ID across migrations (see UDPClient.xudpID):
		// only draw once, and only redraw on a collision with a
		// different client already on this association.
		if !u.xudpIDSet {
			rand.Read(u.xudpID[:])
			u.xudpIDSet = true
		}
		for {
			if other, taken := a.byID[u.xudpID]; !taken || other == u {
				break
			}
			rand.Read(u.xudpID[:])
		}
		a.byID[u.xudpID] = u
		a.ids[u] = u.xudpID
	} else {
		a.clients[u.target] = append(a.clients[u.target], u)
	}
	a.count++
}

func (a *udpAssoc) unregister(u *UDPClient) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.xudp {
		if id, ok := a.ids[u]; ok {
			delete(a.ids, u)
			if a.byID[id] == u {
				delete(a.byID, id)
			}
			a.count--
		}
		return
	}
	list := a.clients[u.target]
	for i, x := range list {
		if x == u {
			a.clients[u.target] = append(list[:i], list[i+1:]...)
			a.count--
			break
		}
	}
	if len(a.clients[u.target]) == 0 {
		delete(a.clients, u.target)
	}
}

// allClientsLocked lists every registered client. Caller holds mu.
func (a *udpAssoc) allClientsLocked() []*UDPClient {
	var all []*UDPClient
	if a.xudp {
		for u := range a.ids {
			all = append(all, u)
		}
		return all
	}
	for _, list := range a.clients {
		all = append(all, list...)
	}
	return all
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
		id, ok := a.idOf(u)
		if !ok {
			return net.ErrClosed
		}
		frame = append(frame, id[:]...)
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

// closeStream closes the association stream exactly once,
// releasing its generation reference so a draining generation can
// finish. Dispatch maps are kept: replies already read keep
// dispatching, and a later migration can still find the clients.
func (a *udpAssoc) closeStream() {
	a.termOnce.Do(func() {
		a.mu.Lock()
		a.closed = true
		a.mu.Unlock()
		a.stream.Close()
	})
}

// closeIfDrained closes the stream when the last client has left
// a draining association, letting the old session finish
// draining instead of pinning it.
func (a *udpAssoc) closeIfDrained() {
	if a.gen.draining.Load() && a.clientCount() == 0 {
		a.owner.clearAssoc(a)
		a.closeStream()
	}
}

func (c *Client) clearAssoc(a *udpAssoc) {
	c.mu.Lock()
	if c.udpAssoc == a {
		c.udpAssoc = nil
	}
	c.mu.Unlock()
}

// failAll ends the association: every client still registered on
// it gets the error on Recv, and the owner forgets it so the next
// DialUDP rebuilds (or falls back to classic). Clients that
// already migrated to a newer association are never notified —
// their Recv continues there uninterrupted.
func (a *udpAssoc) failAll(err error) {
	a.mu.Lock()
	if a.failed {
		a.mu.Unlock()
		a.closeStream()
		return
	}
	a.failed = true
	a.closed = true
	var notify []*UDPClient
	if !a.migrated {
		for _, u := range a.allClientsLocked() {
			if u.assoc.Load() == a {
				notify = append(notify, u)
			}
		}
	}
	a.mu.Unlock()

	a.owner.clearAssoc(a)
	a.closeStream()
	for _, u := range notify {
		select {
		case u.recvCh <- udpDatagram{err: err}:
		default:
		}
	}
}

// dialUDPMux registers a new UDPClient on the shared association,
// creating or migrating it as needed. Registration happens under
// migrateMu so it can never race a migration moving clients.
func (c *Client) dialUDPMux(ctx context.Context, target string) (*UDPClient, error) {
	c.migrateMu.Lock()
	defer c.migrateMu.Unlock()
	a, err := c.ensureAssocLocked(ctx)
	if err != nil {
		return nil, err
	}
	u := &UDPClient{target: target,
		recvCh: make(chan udpDatagram, 64), done: make(chan struct{})}
	u.assoc.Store(a)
	a.register(u)
	if a.isClosed() {
		u.Close()
		return nil, net.ErrClosed
	}
	return u, nil
}

// ensureAssocLocked returns the association on the current
// generation, migrating the existing one if the session rotated
// or creating a fresh one. Caller holds migrateMu.
func (c *Client) ensureAssocLocked(ctx context.Context) (*udpAssoc, error) {
	gen, err := c.muxSession(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	a := c.udpAssoc
	c.mu.Unlock()
	if a != nil && !a.isClosed() {
		if a.gen == gen {
			gen.release()
			return a, nil
		}
		// Association still on the draining generation: migrate
		// it (consumes the gen reference either way).
		if err := c.migrateLocked(ctx, a, gen); err == nil {
			c.mu.Lock()
			na := c.udpAssoc
			c.mu.Unlock()
			if na != nil {
				return na, nil
			}
		} else if !a.isClosed() {
			// Migration failed but the old association still
			// works on its draining session; keep using it and
			// retry migration on the next Send/DialUDP.
			return a, nil
		}
		gen.refs.Add(1) // migrateLocked consumed the reference
	}
	return c.createAssocLocked(ctx, gen)
}

// createAssocLocked opens a fresh association on gen (consuming
// the caller's gen reference either way) and installs it as the
// client's current association. Caller holds migrateMu.
func (c *Client) createAssocLocked(ctx context.Context, gen *muxGen) (*udpAssoc, error) {
	stream, xudp, err := c.openAssocStreamOn(ctx, gen)
	if err != nil {
		return nil, err
	}
	a := &udpAssoc{stream: stream, owner: c, gen: gen, xudp: xudp,
		clients: make(map[string][]*UDPClient),
		byID:    make(map[[8]byte]*UDPClient),
		ids:     make(map[*UDPClient][8]byte)}
	c.mu.Lock()
	c.udpAssoc = a
	c.mu.Unlock()
	go a.readLoop()
	return a, nil
}

// openAssocStreamOn opens the UDP association stream on gen,
// preferring XUDP (kind 3). Against a pre-XUDP server the kind-3
// stream is closed without a status byte; that only closes the
// stream, not the mux session, so we mark XUDP unavailable for 5
// minutes and open the legacy kind-2 association on the same
// generation. Consumes the caller's gen reference either way: on
// success the returned stream wrapper owns it.
func (c *Client) openAssocStreamOn(ctx context.Context, gen *muxGen) (net.Conn, bool, error) {
	addr, err := encodeAddr("0.0.0.0:0")
	if err != nil {
		gen.release()
		return nil, false, err
	}
	c.mu.Lock()
	xudpOK := time.Now().After(c.xudpRetryAt)
	c.mu.Unlock()
	if xudpOK {
		stream, status, err := c.openStreamOn(ctx, gen,
			append([]byte{muxKindXUDP}, addr...))
		if err == nil && status == 0 {
			return stream, true, nil
		}
		if ctx.Err() != nil {
			if err == nil {
				stream.Close()
			} else {
				gen.release()
			}
			return nil, false, ctx.Err()
		}
		c.mu.Lock()
		c.xudpRetryAt = time.Now().Add(5 * time.Minute)
		c.mu.Unlock()
		if err == nil {
			// Status failure: the wrapper owns the reference.
			// Take a fresh one for the legacy attempt before
			// closing, so a draining generation cannot shut
			// down between the two attempts.
			gen.refs.Add(1)
			stream.Close()
		}
		// On error the caller still holds the reference; reuse
		// it for the legacy attempt.
	}
	stream, status, err := c.openStreamOn(ctx, gen,
		append([]byte{muxKindUDP}, addr...))
	if err != nil {
		gen.release()
		return nil, false, err
	}
	if status != 0 {
		stream.Close()
		return nil, false, fmt.Errorf("%w: %s", errTargetUnreachable, "0.0.0.0:0")
	}
	return stream, false, nil
}

// migrateAssoc moves from's clients onto an association on the
// current generation. Called eagerly after rotation and lazily
// from Send; a no-op if from is no longer stale.
func (c *Client) migrateAssoc(ctx context.Context, from *udpAssoc) error {
	c.migrateMu.Lock()
	defer c.migrateMu.Unlock()
	if !from.stale() {
		return nil
	}
	gen, err := c.muxSession(ctx)
	if err != nil {
		return err
	}
	if gen == from.gen {
		gen.release()
		return nil
	}
	return c.migrateLocked(ctx, from, gen)
}

// migrateLocked moves every client of from onto a fresh
// association on gen (stable XUDP session IDs), then closes from's
// stream after a grace period so in-flight replies still
// dispatch. Recv channels are untouched: a blocked Recv simply
// receives the next reply from the new association. Legacy
// kind-2 associations migrate the same way (dispatch by target
// on both sides during the grace period).
// Caller holds migrateMu and one gen reference, consumed either
// way. On failure from is left as it was, still usable if its
// stream is alive.
func (c *Client) migrateLocked(ctx context.Context, from *udpAssoc, gen *muxGen) error {
	from.mu.Lock()
	already := from.migrated
	from.mu.Unlock()
	if already {
		gen.release()
		return nil
	}
	if from.clientCount() == 0 {
		// Nobody to move: just retire the old association; the
		// next DialUDP creates a fresh one on the new generation.
		gen.release()
		from.mu.Lock()
		from.migrated = true
		from.mu.Unlock()
		c.clearAssoc(from)
		from.closeStream()
		return nil
	}
	na, err := c.createAssocLocked(ctx, gen)
	if err != nil {
		return err
	}
	from.mu.Lock()
	na.mu.Lock()
	for _, u := range from.allClientsLocked() {
		na.registerLocked(u)
		u.assoc.Store(na)
	}
	from.migrated = true
	na.mu.Unlock()
	from.mu.Unlock()
	if from.clientCount() == 0 {
		// Nobody to move (and nobody waiting on replies): close
		// now so the old generation can drain immediately.
		from.closeStream()
	} else if assocMigrateGrace > 0 {
		time.AfterFunc(assocMigrateGrace, from.closeStream)
	} else {
		from.closeStream()
	}
	return nil
}
