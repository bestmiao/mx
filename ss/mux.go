package ss

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/hashicorp/yamux"
)

// TCP multiplexing: one TLS connection (MuxTarget) carries many
// yamux streams, each stream one relayed TCP connection. This
// removes the per-connection TCP+TLS+header handshake (3-4 round
// trips) that made classic ss slow to open connections on
// high-RTT / lossy paths. The yamux session rides inside the
// SS2022 AEAD chunk stream, so wire appearance is unchanged:
// ordinary TLS to a decoy website.
//
// Stream header: encodeAddr(target); server replies 1 status
// byte (0 = connected / echo, 1 = dial failed) before relaying.

func muxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 30 * time.Second
	cfg.ConnectionWriteTimeout = 30 * time.Second
	cfg.MaxStreamWindowSize = 1 << 20
	return cfg
}

// Rotation tuning (package vars so tests can shrink them):
// a failed rotation build keeps the old session and retries
// after muxRotateRetryDelay; draining sessions are polled
// every muxDrainPollInterval until their last stream closes.
var (
	muxRotateRetryDelay  = 30 * time.Second
	muxDrainPollInterval = 200 * time.Millisecond
)

// drainingMux is a rotated-out session: it takes no new
// streams, but its established streams run to completion.
// A goroutine closes it once the stream count reaches zero
// (or the session dies / the client closes).
type drainingMux struct {
	sess *yamux.Session
	raw  net.Conn
}

// buildMuxLocked dials a fresh mux session (new TLS connection,
// new salt, new AEAD subkey). Caller holds c.mu.
func (c *Client) buildMuxLocked(ctx context.Context) (*yamux.Session, net.Conn, error) {
	raw, err := c.dialClassic(ctx, MuxTarget)
	if err != nil {
		return nil, nil, err
	}
	sess, err := yamux.Client(raw, muxConfig())
	if err != nil {
		raw.Close()
		return nil, nil, err
	}
	c.muxBuilds++
	return sess, raw, nil
}

// muxSession returns the live yamux session, building it if
// needed and rotating its key when its random lifetime
// expires. A build failure with no live session marks mux
// unsupported for 5 minutes (old server) so DialContext falls
// back to classic mode without paying a failed mux attempt
// per connection; the mark expires, so fallback never sticks.
func (c *Client) muxSession(ctx context.Context) (*yamux.Session, error) {
	// The lock is held across the build: concurrent dials
	// (session merging) must share the one session being
	// established, not each build their own and close each
	// other's live streams. TCP and ping dials share it too.
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.muxSess != nil && !c.muxSess.IsClosed() {
		if now.Before(c.muxRotateAt) {
			return c.muxSess, nil
		}
		// Key rotation, make-before-break: build the new
		// session first; only on success retire the old one
		// to draining, where its streams finish undisturbed.
		// New streams only ever go to the new session.
		sess, raw, err := c.buildMuxLocked(ctx)
		if err != nil {
			// Never kill a working session because its
			// replacement failed: keep the old one and
			// retry rotation later. A cancelled ctx is the
			// caller's doing, not a server failure, so it
			// does not delay the next rotation attempt.
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			c.muxRotateAt = now.Add(muxRotateRetryDelay)
			return c.muxSess, nil
		}
		old := &drainingMux{sess: c.muxSess, raw: c.muxRaw}
		c.muxSess, c.muxRaw = sess, raw
		c.muxRotateAt = now.Add(muxSessionLifetime())
		c.muxDraining = append(c.muxDraining, old)
		go c.drainMux(old)
		return sess, nil
	}
	if now.Before(c.muxRetryAt) {
		return nil, errMuxUnsupported
	}
	sess, raw, err := c.buildMuxLocked(ctx)
	if err != nil {
		c.muxRetryAt = now.Add(5 * time.Minute)
		return nil, err
	}
	if c.muxSess != nil {
		c.muxSess.Close() // already closed/dead
	}
	if c.muxRaw != nil {
		c.muxRaw.Close()
	}
	c.muxSess, c.muxRaw = sess, raw
	c.muxRotateAt = now.Add(muxSessionLifetime())
	return sess, nil
}

// drainMux closes a rotated-out session once its last stream
// ends. It exits when the session closes for any reason
// (streams done, peer gone, Client.Close), so it cannot leak.
func (c *Client) drainMux(d *drainingMux) {
	for !d.sess.IsClosed() && d.sess.NumStreams() > 0 {
		time.Sleep(muxDrainPollInterval)
	}
	d.sess.Close()
	if d.raw != nil {
		d.raw.Close()
	}
	c.mu.Lock()
	for i, other := range c.muxDraining {
		if other == d {
			c.muxDraining = append(c.muxDraining[:i], c.muxDraining[i+1:]...)
			break
		}
	}
	c.mu.Unlock()
}

var errMuxUnsupported = fmt.Errorf("ss: mux unsupported by server")

// errTargetUnreachable means the mux session is healthy but the
// server could not dial the target; classic redial would fail
// the same way, so DialContext must not fall back for it.
var errTargetUnreachable = fmt.Errorf("ss: server cannot reach target")

// dialMux opens one relayed TCP stream over the shared session,
// rebuilding the session once if it died underneath.
func (c *Client) dialMux(ctx context.Context, target string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	addr, err := encodeAddr(target)
	if err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		sess, err := c.muxSession(ctx)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			// Do not open (and then drop the session for) a
			// stream the caller already gave up on; rotation
			// may have consumed most of the ctx budget.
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
		if _, err := stream.Write(addr); err != nil {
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
	return nil, fmt.Errorf("ss: mux session failed")
}

// dropMux discards a session that just failed a stream open.
// Only the current session is dropped: a draining (rotated-out)
// session still carries other streams, and one stream's
// failure must not kill them — if the session is truly dead it
// closes itself and drainMux cleans it up.
func (c *Client) dropMux(sess *yamux.Session) {
	c.mu.Lock()
	if c.muxSess == sess {
		c.muxSess = nil
		if c.muxRaw != nil {
			c.muxRaw.Close()
			c.muxRaw = nil
		}
		c.mu.Unlock()
		sess.Close()
		return
	}
	c.mu.Unlock()
}

// Close drops the shared mux session and every draining
// (rotated-out) session. Classic dials and UDP sessions are
// per-connection and unaffected. The client may dial again
// afterwards; it builds a fresh session.
func (c *Client) Close() error {
	c.mu.Lock()
	sess, raw := c.muxSess, c.muxRaw
	draining := c.muxDraining
	c.muxSess, c.muxRaw, c.muxDraining = nil, nil, nil
	c.mu.Unlock()
	if sess != nil {
		sess.Close()
	}
	for _, d := range draining {
		d.sess.Close()
		if d.raw != nil {
			d.raw.Close()
		}
	}
	if raw != nil {
		// yamux Session.Close already closes the carrier;
		// a second close reporting ErrClosed is not an error.
		if err := raw.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			return err
		}
	}
	return nil
}

// serveMux runs the server side of a mux session: accept streams,
// dial each target, relay. PingTarget streams echo.
func (s *Server) serveMux(raw net.Conn, sr io.Reader, sw io.Writer) {
	session, err := yamux.Server(&conn{Conn: raw, r: sr, w: sw}, muxConfig())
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
	stream.SetDeadline(time.Now().Add(15 * time.Second))
	target, err := readAddr(stream)
	if err != nil {
		return
	}
	if isPingTarget(target) {
		if _, err := stream.Write([]byte{0}); err != nil {
			return
		}
		stream.SetDeadline(time.Time{})
		io.Copy(stream, stream)
		return
	}
	// Fresh deadline for resolve+dial: the accept deadline
	// may be mostly spent.
	stream.SetDeadline(time.Now().Add(15 * time.Second))
	ips, port, err := s.checkTarget(target)
	if err != nil {
		stream.Write([]byte{1})
		return
	}
	upstream, err := dialValidatedTCP(ips, port, 10*time.Second)
	if err != nil {
		stream.Write([]byte{1})
		return
	}
	defer upstream.Close()
	if _, err := stream.Write([]byte{0}); err != nil {
		return
	}
	stream.SetDeadline(time.Time{})
	go func() {
		io.Copy(stream, upstream)
		if cw, ok := stream.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}()
	io.Copy(upstream, stream)
	if tc, ok := upstream.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
}
