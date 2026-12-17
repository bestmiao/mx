package vless

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// Many TCP streams + ping over one shared mux session.
func TestMuxConcurrentStreams(t *testing.T) {
	env := startTestServer(t, nil)
	echo := echoTCP(t)
	client := NewClient(env.cfg)
	defer client.Close()

	const n = 24
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			conn, err := client.Dial(echo)
			if err != nil {
				errs <- err
				return
			}
			defer conn.Close()
			msg := fmt.Sprintf("stream-%d-%s", i, strings.Repeat("x", i*137))
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := conn.Write([]byte(msg)); err != nil {
				errs <- err
				return
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, buf); err != nil {
				errs <- err
				return
			}
			if string(buf) != msg {
				errs <- fmt.Errorf("stream %d echo mismatch", i)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	gen := client.cur.Load()
	if gen == nil || gen.sess.IsClosed() {
		t.Fatal("mux session not established/reused")
	}
	// Ping rides the same session.
	if _, err := client.PingContext(context.Background()); err != nil {
		t.Fatalf("mux ping: %v", err)
	}
	same := client.cur.Load() == gen
	if !same {
		t.Fatal("ping rebuilt the mux session instead of reusing it")
	}
	// Close (network change) drops the session; next dial rebuilds.
	client.Close()
	conn, err := client.Dial(echo)
	if err != nil {
		t.Fatalf("dial after Close: %v", err)
	}
	echoRoundtrip(t, conn, "after-close")
	conn.Close()
}

// UDP datagrams to several targets over the one association,
// dispatched by requested target with the real source reported.
func TestMuxUDPAssociation(t *testing.T) {
	env := startTestServer(t, func(c *ServerConfig) {
		c.dialUDP = func(target string) (net.Conn, error) {
			return newFakePacketConn(), nil
		}
		c.listenUDP = func() (net.PacketConn, error) {
			return newFakePacketConn(), nil
		}
	})
	client := NewClient(env.cfg)
	defer client.Close()

	targets := []string{"8.8.8.8:53", "1.1.1.1:53", "9.9.9.9:853"}
	clients := make([]*UDPClient, len(targets))
	for i, target := range targets {
		u, err := client.DialUDP(target)
		if err != nil {
			t.Fatalf("DialUDP %s: %v", target, err)
		}
		defer u.Close()
		if u.assoc.Load() == nil {
			t.Fatalf("DialUDP %s not on mux association", target)
		}
		clients[i] = u
	}
	// Interleave sends, then collect each target's replies.
	for round := 0; round < 3; round++ {
		for i, u := range clients {
			if err := u.Send([]byte(fmt.Sprintf("q%d-%d", i, round))); err != nil {
				t.Fatal(err)
			}
		}
		for i, u := range clients {
			u.SetReadDeadline(time.Now().Add(5 * time.Second))
			payload, source, err := u.RecvFrom()
			if err != nil {
				t.Fatalf("target %s round %d: %v", targets[i], round, err)
			}
			if want := fmt.Sprintf("echo:q%d-%d", i, round); string(payload) != want {
				t.Fatalf("target %s reply = %q, want %q", targets[i], payload, want)
			}
			if source != targets[i] {
				t.Fatalf("target %s source = %q", targets[i], source)
			}
		}
	}
	// TCP still works on the same session afterwards.
	echo := echoTCP(t)
	conn, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRoundtrip(t, conn, "tcp-after-udp")
	conn.Close()
}

// A target the server cannot dial fails that stream only; the
// session stays usable and no classic redial is attempted.
func TestMuxTargetUnreachable(t *testing.T) {
	env := startTestServer(t, nil)
	client := NewClient(env.cfg)
	defer client.Close()
	if _, err := client.Dial("127.0.0.1:1"); !errors.Is(err, errTargetUnreachable) {
		t.Fatalf("dial refused target err = %v, want errTargetUnreachable", err)
	}
	echo := echoTCP(t)
	conn, err := client.Dial(echo)
	if err != nil {
		t.Fatalf("session broken after unreachable target: %v", err)
	}
	echoRoundtrip(t, conn, "still-alive")
	conn.Close()
}

// UDP to a blocked target surfaces an error on Recv instead of
// black-holing.
func TestMuxUDPBlockedTarget(t *testing.T) {
	env := startTestServer(t, func(c *ServerConfig) {
		c.AllowPrivate = false
		c.dialUDP = func(target string) (net.Conn, error) {
			return newFakePacketConn(), nil
		}
		c.listenUDP = func() (net.PacketConn, error) {
			return newFakePacketConn(), nil
		}
	})
	client := NewClient(env.cfg)
	defer client.Close()
	u, err := client.DialUDP("127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if err := u.Send([]byte("dns")); err != nil {
		t.Fatal(err)
	}
	u.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := u.Recv(); !errors.Is(err, errTargetUnreachable) {
		t.Fatalf("blocked UDP recv err = %v, want errTargetUnreachable", err)
	}
}

// Old server (rejects command 3): TCP, UDP and ping all fall back
// to classic mode, and mux is not retried for 5 minutes.
func TestMuxFallbackOldServer(t *testing.T) {
	env := startTestServer(t, func(c *ServerConfig) {
		c.disableMux = true
		c.dialUDP = func(target string) (net.Conn, error) {
			return newFakePacketConn(), nil
		}
		c.listenUDP = func() (net.PacketConn, error) {
			return newFakePacketConn(), nil
		}
	})
	client := NewClient(env.cfg)
	defer client.Close()
	echo := echoTCP(t)
	conn, err := client.Dial(echo)
	if err != nil {
		t.Fatalf("classic fallback dial: %v", err)
	}
	echoRoundtrip(t, conn, "classic-tcp")
	conn.Close()

	u, err := client.DialUDP("8.8.8.8:53")
	if err != nil {
		t.Fatalf("classic fallback UDP: %v", err)
	}
	if u.assoc.Load() != nil {
		t.Fatal("UDP on mux association against old server")
	}
	if err := u.Send([]byte("dns")); err != nil {
		t.Fatal(err)
	}
	u.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := u.Recv()
	if err != nil || string(got) != "echo:dns" {
		t.Fatalf("classic UDP reply = %q %v", got, err)
	}
	u.Close()

	if _, err := client.PingContext(context.Background()); err != nil {
		t.Fatalf("classic fallback ping: %v", err)
	}
	client.mu.Lock()
	retryAt := client.muxRetryAt
	client.mu.Unlock()
	if time.Until(retryAt) < 4*time.Minute {
		t.Fatalf("mux retry not deferred ~5m: %v", retryAt)
	}
}

// Old client (classic only) against a new server: unchanged.
func TestClassicClientNewServer(t *testing.T) {
	env := startTestServer(t, func(c *ServerConfig) {
		c.dialUDP = func(target string) (net.Conn, error) {
			return newFakePacketConn(), nil
		}
		c.listenUDP = func() (net.PacketConn, error) {
			return newFakePacketConn(), nil
		}
	})
	cfg := env.cfg
	cfg.DisableMux = true
	client := NewClient(cfg)
	defer client.Close()
	echo := echoTCP(t)
	conn, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRoundtrip(t, conn, "classic-client")
	conn.Close()
	u, err := client.DialUDP("8.8.8.8:53")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if err := u.Send([]byte("dns")); err != nil {
		t.Fatal(err)
	}
	u.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, source, err := u.RecvFrom()
	if err != nil || string(got) != "echo:dns" || source != "8.8.8.8:53" {
		t.Fatalf("classic UDP = %q %q %v", got, source, err)
	}
}

// XUDP: two UDPClients to the SAME target get their own replies
// back by session ID (legacy target dispatch could not tell them
// apart), over the one association stream.
func TestXUDPSameTargetDispatch(t *testing.T) {
	env := startTestServer(t, func(c *ServerConfig) {
		c.listenUDP = func() (net.PacketConn, error) {
			return newFakePacketConn(), nil
		}
	})
	client := NewClient(env.cfg)
	defer client.Close()

	a, err := client.DialUDP("8.8.8.8:53")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := client.DialUDP("8.8.8.8:53")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if a.assoc.Load() == nil || !a.assoc.Load().xudp {
		t.Fatal("not on XUDP association")
	}
	aID, _ := a.assoc.Load().idOf(a)
	bID, _ := b.assoc.Load().idOf(b)
	if aID == bID {
		t.Fatal("XUDP session IDs collide")
	}
	// Interleave: a sends, b sends, then each must receive its own.
	if err := a.Send([]byte("from-a")); err != nil {
		t.Fatal(err)
	}
	if err := b.Send([]byte("from-b")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		u    *UDPClient
		want string
	}{{a, "echo:from-a"}, {b, "echo:from-b"}} {
		tc.u.SetReadDeadline(time.Now().Add(5 * time.Second))
		payload, source, err := tc.u.RecvFrom()
		if err != nil {
			t.Fatal(err)
		}
		if string(payload) != tc.want {
			t.Fatalf("reply = %q, want %q (crossed sessions)", payload, tc.want)
		}
		if source != "8.8.8.8:53" {
			t.Fatalf("source = %q, want 8.8.8.8:53", source)
		}
	}
}

// Pre-XUDP server: kind-3 stream is closed, client falls back to
// the legacy kind-2 association on the same mux session (TCP
// streams on that session keep working).
func TestXUDPFallbackLegacy(t *testing.T) {
	env := startTestServer(t, func(c *ServerConfig) {
		c.disableXUDP = true
		c.dialUDP = func(target string) (net.Conn, error) {
			return newFakePacketConn(), nil
		}
	})
	client := NewClient(env.cfg)
	defer client.Close()

	u, err := client.DialUDP("8.8.8.8:53")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if u.assoc.Load() == nil || u.assoc.Load().xudp {
		t.Fatal("expected legacy UDP association fallback")
	}
	if err := u.Send([]byte("legacy-q")); err != nil {
		t.Fatal(err)
	}
	u.SetReadDeadline(time.Now().Add(5 * time.Second))
	payload, err := u.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != "echo:legacy-q" {
		t.Fatalf("reply = %q", payload)
	}
	// Mux session survived the XUDP probe.
	if _, err := client.PingContext(context.Background()); err != nil {
		t.Fatalf("ping after XUDP fallback: %v", err)
	}
}
