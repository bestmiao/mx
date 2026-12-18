package vless

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
)

// expireGen forces the client's current session generation past
// its lifetime so the next dial rotates.
func expireGen(t *testing.T, client *Client) *muxGen {
	t.Helper()
	gen := client.cur.Load()
	if gen == nil {
		t.Fatal("no mux generation to expire")
	}
	gen.born = time.Now().Add(-time.Hour)
	return gen
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func countingDialFunc(count *atomic.Int32, fail *atomic.Bool) func(ctx context.Context, addr string) (net.Conn, error) {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		count.Add(1)
		if fail != nil && fail.Load() {
			return nil, errors.New("dial blocked by test")
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
}

// Handshake padding: request/response addons are 0..255 random
// bytes. An old peer (which discards addons) parses the new
// headers, and the new code parses old empty-addons headers.
func TestAddonsGarbageWire(t *testing.T) {
	uuid := GenerateUUID()
	lens := make(map[int]bool)
	for i := 0; i < 200; i++ {
		var buf bytes.Buffer
		if err := writeVLESSRequest(&buf, uuid, cmdTCP, "example.com:443"); err != nil {
			t.Fatal(err)
		}
		raw := buf.Bytes()
		addonsLen := int(raw[17])
		lens[addonsLen] = true
		addr, _ := encodeAddr("example.com:443")
		if want := 18 + addonsLen + 1 + len(addr); len(raw) != want {
			t.Fatalf("request len = %d, want %d (addons %d)", len(raw), want, addonsLen)
		}
		// Old-peer parse: discard addons, then command + address.
		r := bytes.NewReader(raw)
		head := make([]byte, 18)
		io.ReadFull(r, head)
		io.CopyN(io.Discard, r, int64(head[17]))
		cmd, _ := r.ReadByte()
		target, err := readAddr(r)
		if cmd != cmdTCP || target != "example.com:443" || err != nil {
			t.Fatalf("old-peer parse = %d %s %v", cmd, target, err)
		}
		// New parse of the same bytes.
		gotUUID, gotCmd, gotTarget, err := readVLESSRequest(bytes.NewReader(raw))
		if err != nil || gotUUID != uuid || gotCmd != cmdTCP || gotTarget != "example.com:443" {
			t.Fatalf("new parse = %v %d %s %v", gotUUID, gotCmd, gotTarget, err)
		}
	}
	if len(lens) < 20 {
		t.Fatalf("addons lengths barely vary: %v", lens)
	}
	nonzero := false
	for l := range lens {
		if l > 0 {
			nonzero = true
		}
	}
	if !nonzero {
		t.Fatal("addons always empty")
	}

	respLens := make(map[int]bool)
	for i := 0; i < 200; i++ {
		var buf bytes.Buffer
		if err := writeVLESSResponse(&buf); err != nil {
			t.Fatal(err)
		}
		raw := buf.Bytes()
		if raw[0] != 0 || int(raw[1]) != len(raw)-2 {
			t.Fatalf("response header = %v", raw[:2])
		}
		respLens[int(raw[1])] = true
		// Old-peer parse: discard addons.
		if err := readVLESSResponse(bytes.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
	}
	if len(respLens) < 20 {
		t.Fatalf("response addons lengths barely vary: %v", respLens)
	}
	// Old empty-addons response still parses.
	if err := readVLESSResponse(bytes.NewReader([]byte{0, 0})); err != nil {
		t.Fatal(err)
	}
}

// Padding end to end on both classic and mux paths (the server
// response carries padding too; yamux starts after it).
func TestAddonsGarbageEndToEnd(t *testing.T) {
	env := startTestServer(t, nil)
	echo := echoTCP(t)

	classicCfg := env.cfg
	classicCfg.DisableMux = true
	conn, err := NewClient(classicCfg).Dial(echo)
	if err != nil {
		t.Fatalf("classic dial with padding: %v", err)
	}
	echoRoundtrip(t, conn, "classic-padding")
	conn.Close()

	client := NewClient(env.cfg)
	defer client.Close()
	conn, err = client.Dial(echo)
	if err != nil {
		t.Fatalf("mux dial with padding: %v", err)
	}
	echoRoundtrip(t, conn, "mux-padding")
	conn.Close()
	if _, err := client.PingContext(context.Background()); err != nil {
		t.Fatalf("mux ping with padding: %v", err)
	}
}

// Old client (legacy reserved targets) against a new server:
// legacy mux target, legacy ping stream and classic legacy ping
// all keep working.
func TestLegacyTargetsOldClient(t *testing.T) {
	env := startTestServer(t, nil)
	client := NewClient(env.cfg)
	defer client.Close()
	ctx := context.Background()

	raw, err := client.dialVLESS(ctx, cmdMux, legacyMuxTarget)
	if err != nil {
		t.Fatalf("legacy mux target rejected: %v", err)
	}
	sess, err := yamux.Client(raw, muxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	for _, target := range []string{legacyPingTarget, PingTarget} {
		stream, err := sess.Open()
		if err != nil {
			t.Fatal(err)
		}
		addr, _ := encodeAddr(target)
		stream.Write(append([]byte{muxKindTCP}, addr...))
		var status [1]byte
		if _, err := io.ReadFull(stream, status[:]); err != nil || status[0] != 0 {
			t.Fatalf("ping stream %s status %v err %v", target, status, err)
		}
		echoRoundtrip(t, stream, "legacy-ping")
		stream.Close()
	}

	conn, err := client.dialVLESS(ctx, cmdTCP, legacyPingTarget)
	if err != nil {
		t.Fatalf("classic legacy ping rejected: %v", err)
	}
	echoRoundtrip(t, conn, "classic-legacy-ping")
	conn.Close()
}

// New client against a pre-rename server (only legacy reserved
// targets): mux builds via the legacy target, ping retries the
// legacy spelling, XUDP works, and rotation keeps working.
func TestNewClientLegacyServer(t *testing.T) {
	env := startTestServer(t, func(c *ServerConfig) {
		c.legacyTargetsOnly = true
		c.listenUDP = func() (net.PacketConn, error) {
			return newFakePacketConn(), nil
		}
	})
	echo := echoTCP(t)
	client := NewClient(env.cfg)
	defer client.Close()

	conn, err := client.Dial(echo)
	if err != nil {
		t.Fatalf("dial legacy server: %v", err)
	}
	echoRoundtrip(t, conn, "legacy-mux")
	conn.Close()
	if client.cur.Load() == nil {
		t.Fatal("no mux session against legacy server (fell back to classic?)")
	}
	client.mu.Lock()
	legacyMux := time.Now().Before(client.legacyMuxUntil)
	client.mu.Unlock()
	if !legacyMux {
		t.Fatal("legacy mux target not remembered")
	}

	if _, err := client.PingContext(context.Background()); err != nil {
		t.Fatalf("ping legacy server: %v", err)
	}
	client.mu.Lock()
	legacyPing := time.Now().Before(client.legacyPingUntil)
	client.mu.Unlock()
	if !legacyPing {
		t.Fatal("legacy ping target not remembered")
	}

	u, err := client.DialUDP("8.8.8.8:53")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if err := u.Send([]byte("dns")); err != nil {
		t.Fatal(err)
	}
	u.SetReadDeadline(time.Now().Add(5 * time.Second))
	if got, err := u.Recv(); err != nil || string(got) != "echo:dns" {
		t.Fatalf("legacy server UDP = %q %v", got, err)
	}

	// Rotation against the legacy server uses the remembered
	// legacy mux target and succeeds.
	oldGen := expireGen(t, client)
	conn, err = client.Dial(echo)
	if err != nil {
		t.Fatalf("dial after expiry on legacy server: %v", err)
	}
	echoRoundtrip(t, conn, "legacy-rotated")
	conn.Close()
	if client.cur.Load() == oldGen {
		t.Fatal("session did not rotate on legacy server")
	}
}

// Pre-mux, pre-rename server: ping falls back to classic with the
// legacy spelling and remembers it.
func TestPingLegacyClassicFallback(t *testing.T) {
	env := startTestServer(t, func(c *ServerConfig) {
		c.legacyTargetsOnly = true
		c.disableMux = true
	})
	client := NewClient(env.cfg)
	defer client.Close()
	for i := 0; i < 2; i++ {
		if _, err := client.PingContext(context.Background()); err != nil {
			t.Fatalf("classic legacy ping %d: %v", i, err)
		}
	}
	client.mu.Lock()
	remembered := time.Now().Before(client.legacyPingUntil)
	client.mu.Unlock()
	if !remembered {
		t.Fatal("legacy ping target not remembered")
	}
}

// Default session lifetime is a random 90..150 seconds.
func TestMuxSessionLifetimeRange(t *testing.T) {
	for i := 0; i < 100; i++ {
		if d := muxSessionLifetime(); d < 90*time.Second || d > 150*time.Second {
			t.Fatalf("lifetime %v outside 90..150s", d)
		}
	}
}

// Rotation: new streams land on the new generation, streams open
// on the old generation keep working until they close, then the
// old session shuts down.
func TestSessionRotationDrain(t *testing.T) {
	env := startTestServer(t, nil)
	echo := echoTCP(t)
	client := NewClient(env.cfg)
	defer client.Close()

	conn1, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRoundtrip(t, conn1, "gen1")
	gen1 := expireGen(t, client)

	conn2, err := client.Dial(echo)
	if err != nil {
		t.Fatalf("dial triggering rotation: %v", err)
	}
	echoRoundtrip(t, conn2, "gen2")
	gen2 := client.cur.Load()
	if gen2 == gen1 {
		t.Fatal("session did not rotate")
	}
	if sc, ok := conn2.(*muxStreamConn); !ok || sc.gen != gen2 {
		t.Fatal("new stream not on new generation")
	}
	// Old stream still alive on the draining generation.
	echoRoundtrip(t, conn1, "gen1-still-alive")
	if gen1.sess.IsClosed() {
		t.Fatal("draining generation closed under a live stream")
	}
	conn1.Close()
	waitFor(t, "draining generation shutdown", gen1.sess.IsClosed)
	if gen2.sess.IsClosed() {
		t.Fatal("current generation closed by old drain")
	}
	echoRoundtrip(t, conn2, "gen2-still-alive")
	conn2.Close()

	// The lifetime variable drives rotation too.
	oldLifetime := muxSessionLifetime
	muxSessionLifetime = func() time.Duration { return time.Millisecond }
	defer func() { muxSessionLifetime = oldLifetime }()
	client.Close()
	conn3, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	gen3 := client.cur.Load()
	time.Sleep(10 * time.Millisecond)
	conn4, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	if client.cur.Load() == gen3 {
		t.Fatal("short lifetime did not rotate")
	}
	echoRoundtrip(t, conn3, "short-life-old")
	echoRoundtrip(t, conn4, "short-life-new")
	conn3.Close()
	conn4.Close()
}

// Rotation build failure: the dial succeeds on the old session
// (no classic fallback, no error), and rotation retries after
// the delay once the path recovers.
func TestRotationBuildFailureKeepsOld(t *testing.T) {
	env := startTestServer(t, nil)
	echo := echoTCP(t)
	var count atomic.Int32
	var fail atomic.Bool
	cfg := env.cfg
	cfg.DialFunc = countingDialFunc(&count, &fail)
	client := NewClient(cfg)
	defer client.Close()

	oldDelay := muxRotateRetryDelay
	muxRotateRetryDelay = 60 * time.Millisecond
	defer func() { muxRotateRetryDelay = oldDelay }()

	conn1, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRoundtrip(t, conn1, "before")
	gen1 := expireGen(t, client)

	fail.Store(true)
	conn2, err := client.Dial(echo)
	if err != nil {
		t.Fatalf("dial during failed rotation: %v", err)
	}
	echoRoundtrip(t, conn2, "old-session-serves")
	if client.cur.Load() != gen1 {
		t.Fatal("generation changed despite failed rotation build")
	}
	if sc, ok := conn2.(*muxStreamConn); !ok || sc.gen != gen1 {
		t.Fatal("dial fell back to classic instead of old mux session")
	}
	conn2.Close()

	fail.Store(false)
	// Still inside the retry delay: no new build attempt yet.
	before := count.Load()
	conn3, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	conn3.Close()
	if count.Load() != before {
		t.Fatal("rotation retried before the delay elapsed")
	}
	time.Sleep(100 * time.Millisecond)
	conn4, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRoundtrip(t, conn4, "rotated-after-recovery")
	if client.cur.Load() == gen1 {
		t.Fatal("rotation did not retry after delay")
	}
	conn4.Close()
	conn1.Close()
}

// Session merging: concurrent TCP dials, UDP dials and pings
// build exactly one session; concurrent dials at rotation build
// exactly one replacement.
func TestConcurrentDialSingleSession(t *testing.T) {
	env := startTestServer(t, func(c *ServerConfig) {
		c.listenUDP = func() (net.PacketConn, error) {
			return newFakePacketConn(), nil
		}
	})
	echo := echoTCP(t)
	var count atomic.Int32
	cfg := env.cfg
	cfg.DialFunc = countingDialFunc(&count, nil)
	client := NewClient(cfg)
	defer client.Close()

	runConcurrent := func(round string) {
		var wg sync.WaitGroup
		errs := make(chan error, 32)
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				conn, err := client.Dial(echo)
				if err != nil {
					errs <- err
					return
				}
				defer conn.Close()
				msg := fmt.Sprintf("%s-tcp-%d", round, i)
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				if _, err := conn.Write([]byte(msg)); err != nil {
					errs <- err
					return
				}
				buf := make([]byte, len(msg))
				if _, err := io.ReadFull(conn, buf); err != nil {
					errs <- err
				} else if string(buf) != msg {
					errs <- fmt.Errorf("echo mismatch %q", buf)
				}
			}(i)
		}
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				u, err := client.DialUDP("8.8.8.8:53")
				if err != nil {
					errs <- err
					return
				}
				defer u.Close()
				msg := fmt.Sprintf("%s-udp-%d", round, i)
				if err := u.Send([]byte(msg)); err != nil {
					errs <- err
					return
				}
				u.SetReadDeadline(time.Now().Add(10 * time.Second))
				got, err := u.Recv()
				if err != nil {
					errs <- err
				} else if string(got) != "echo:"+msg {
					errs <- fmt.Errorf("udp echo mismatch %q", got)
				}
			}(i)
		}
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := client.PingContext(context.Background()); err != nil {
					errs <- err
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
	}

	runConcurrent("first")
	if n := count.Load(); n != 1 {
		t.Fatalf("concurrent dials built %d sessions, want 1", n)
	}
	expireGen(t, client)
	runConcurrent("rotated")
	if n := count.Load(); n != 2 {
		t.Fatalf("concurrent rotation built %d sessions total, want 2", n)
	}
}

// UDP migration (XUDP): existing UDPClients move to the new
// association with fresh session IDs; a Recv blocked across the
// rotation completes with the post-migration reply; no cross-talk
// between same-target clients; the old generation drains shut.
func TestUDPMigrationXUDP(t *testing.T) {
	env := startTestServer(t, func(c *ServerConfig) {
		c.listenUDP = func() (net.PacketConn, error) {
			return newFakePacketConn(), nil
		}
	})
	echo := echoTCP(t)
	client := NewClient(env.cfg)
	defer client.Close()

	oldGrace := assocMigrateGrace
	assocMigrateGrace = 20 * time.Millisecond
	defer func() { assocMigrateGrace = oldGrace }()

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
	oldAssoc := a.assoc.Load()
	if oldAssoc == nil || !oldAssoc.xudp || b.assoc.Load() != oldAssoc {
		t.Fatal("clients not sharing XUDP association")
	}
	oldAID, _ := oldAssoc.idOf(a)
	oldBID, _ := oldAssoc.idOf(b)
	for _, tc := range []struct {
		u   *UDPClient
		msg string
	}{{a, "before-a"}, {b, "before-b"}} {
		if err := tc.u.Send([]byte(tc.msg)); err != nil {
			t.Fatal(err)
		}
		tc.u.SetReadDeadline(time.Now().Add(5 * time.Second))
		if got, err := tc.u.Recv(); err != nil || string(got) != "echo:"+tc.msg {
			t.Fatalf("pre-rotation recv = %q %v", got, err)
		}
	}

	// Block a Recv on b across the rotation.
	type recvResult struct {
		payload string
		err     error
	}
	bRecv := make(chan recvResult, 1)
	go func() {
		payload, err := b.Recv()
		bRecv <- recvResult{string(payload), err}
	}()

	oldGen := expireGen(t, client)
	conn, err := client.Dial(echo) // triggers rotation + eager migration
	if err != nil {
		t.Fatal(err)
	}
	echoRoundtrip(t, conn, "rotate")
	conn.Close()
	if client.cur.Load() == oldGen {
		t.Fatal("session did not rotate")
	}
	waitFor(t, "UDP association migration", func() bool {
		return a.assoc.Load() != oldAssoc && b.assoc.Load() == a.assoc.Load()
	})
	newAssoc := a.assoc.Load()
	if newAssoc.gen != client.cur.Load() {
		t.Fatal("new association not on current generation")
	}
	newAID, _ := newAssoc.idOf(a)
	newBID, _ := newAssoc.idOf(b)
	// IDs are STABLE across migration: the server keys the
	// upstream socket by ID, so a fresh ID would change the
	// NAT source port and drop a game session.
	if newAID != oldAID || newBID != oldBID || newAID == newBID {
		t.Fatal("XUDP session IDs changed on migration (NAT mapping would break)")
	}

	// Send after migration; each client gets only its own reply,
	// and b's blocked Recv completes without an error.
	if err := a.Send([]byte("after-a")); err != nil {
		t.Fatal(err)
	}
	if err := b.Send([]byte("after-b")); err != nil {
		t.Fatal(err)
	}
	a.SetReadDeadline(time.Now().Add(5 * time.Second))
	if got, source, err := a.RecvFrom(); err != nil || string(got) != "echo:after-a" || source != "8.8.8.8:53" {
		t.Fatalf("post-migration a recv = %q %q %v", got, source, err)
	}
	select {
	case r := <-bRecv:
		if r.err != nil || r.payload != "echo:after-b" {
			t.Fatalf("blocked recv across migration = %q %v", r.payload, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked Recv did not complete after migration")
	}

	// Old association stream closes after the grace period and
	// the old generation drains shut (no streams left on it).
	waitFor(t, "old generation drain after UDP migration", oldGen.sess.IsClosed)
}

// UDP migration (legacy kind-2 association, pre-XUDP server):
// the client migrates to a legacy association on the new
// generation and keeps sending/receiving.
func TestUDPMigrationLegacy(t *testing.T) {
	env := startTestServer(t, func(c *ServerConfig) {
		c.disableXUDP = true
		c.dialUDP = func(target string) (net.Conn, error) {
			return newFakePacketConn(), nil
		}
	})
	echo := echoTCP(t)
	client := NewClient(env.cfg)
	defer client.Close()

	u, err := client.DialUDP("8.8.8.8:53")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	oldAssoc := u.assoc.Load()
	if oldAssoc == nil || oldAssoc.xudp {
		t.Fatal("expected legacy association")
	}
	if err := u.Send([]byte("before")); err != nil {
		t.Fatal(err)
	}
	u.SetReadDeadline(time.Now().Add(5 * time.Second))
	if got, err := u.Recv(); err != nil || string(got) != "echo:before" {
		t.Fatalf("pre-rotation legacy recv = %q %v", got, err)
	}

	oldGen := expireGen(t, client)
	conn, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if client.cur.Load() == oldGen {
		t.Fatal("session did not rotate")
	}
	// Next Send migrates if eager migration has not already.
	if err := u.Send([]byte("after")); err != nil {
		t.Fatal(err)
	}
	u.SetReadDeadline(time.Now().Add(5 * time.Second))
	if got, err := u.Recv(); err != nil || string(got) != "echo:after" {
		t.Fatalf("post-migration legacy recv = %q %v", got, err)
	}
	if u.assoc.Load() == oldAssoc || u.assoc.Load().xudp {
		t.Fatal("legacy client did not migrate to a new legacy association")
	}
	if u.assoc.Load().gen != client.cur.Load() {
		t.Fatal("migrated legacy association not on current generation")
	}
}
