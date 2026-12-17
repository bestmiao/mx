package ssplus

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/hashicorp/yamux"
)

// TCP multiplexing: one TLS connection (MuxTarget) carries many
// yamux streams, each stream one relayed TCP connection. This
// removes the per-connection TCP+TLS+header handshake (3-4 round
// trips) that made classic ssplus slow to open connections on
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

// muxSession returns the live yamux session, building it if
// needed. A build failure marks mux unsupported for 5 minutes
// (old server) so DialContext falls back to classic mode
// without paying a failed mux attempt per connection.
func (c *Client) muxSession(ctx context.Context) (*yamux.Session, error) {
	// The lock is held across the build: concurrent first dials
	// must share the one session being established, not each
	// build their own and close each other's live streams.
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.muxSess != nil && !c.muxSess.IsClosed() {
		return c.muxSess, nil
	}
	if time.Now().Before(c.muxRetryAt) {
		return nil, errMuxUnsupported
	}
	raw, err := c.dialClassic(ctx, MuxTarget)
	if err != nil {
		c.muxRetryAt = time.Now().Add(5 * time.Minute)
		return nil, err
	}
	sess, err := yamux.Client(raw, muxConfig())
	if err != nil {
		raw.Close()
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

func (c *Client) dropMux(sess *yamux.Session) {
	c.mu.Lock()
	if c.muxSess == sess {
		c.muxSess = nil
		if c.muxRaw != nil {
			c.muxRaw.Close()
			c.muxRaw = nil
		}
	}
	c.mu.Unlock()
	sess.Close()
}

// Close drops the shared mux session (classic dials and UDP
// sessions are per-connection and unaffected).
func (c *Client) Close() error {
	c.mu.Lock()
	sess, raw := c.muxSess, c.muxRaw
	c.muxSess, c.muxRaw = nil, nil
	c.mu.Unlock()
	if sess != nil {
		sess.Close()
	}
	if raw != nil {
		return raw.Close()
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
	if target == PingTarget {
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
