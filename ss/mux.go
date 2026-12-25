package ss

import (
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
	cfg.KeepAliveInterval = 15 * time.Second
	cfg.ConnectionWriteTimeout = 120 * time.Second // ping pong queued behind bulk must not kill session at 15+30s
	cfg.MaxStreamWindowSize = 16 << 20              // 与客户端一致，高 RTT 单流吞吐
	return cfg
}

// conn adapts the AEAD stream reader/writer to net.Conn for yamux.
type conn struct {
	net.Conn
	r io.Reader
	w io.Writer
}

func (c *conn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *conn) Write(p []byte) (int, error) { return c.w.Write(p) }

// serveMux runs the server side of a mux session: accept streams,
// dial each target, relay. PingTarget streams echo. Stream
// activity refreshes the client's UDP knock window.
func (s *Server) serveMux(raw net.Conn, sr io.Reader, sw io.Writer, clientIP string) {
	session, err := yamux.Server(&conn{Conn: raw, r: sr, w: sw}, muxConfig())
	if err != nil {
		return
	}
	defer session.Close()
	gate := newGameGate() // 本会话游戏优先 gate
	for {
		stream, err := session.AcceptStream()
		if err != nil {
			return
		}
		s.knockRegister(clientIP)
		go s.handleMuxStream(stream, gate)
	}
}

func (s *Server) handleMuxStream(stream net.Conn, gate *gameGate) {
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
	if isExitTarget(target) {
		ip := s.exitIP()
		if ip == "" {
			stream.Write([]byte{1})
			return
		}
		if _, err := stream.Write([]byte{0}); err != nil {
			return
		}
		io.WriteString(stream, ip+"\n")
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
		io.Copy(bulkWriterFor(stream, gate, s.game.get()), upstream)
		if cw, ok := stream.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}()
	io.Copy(upstream, stream)
	if tc, ok := upstream.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
}
