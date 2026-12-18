package ss

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
)

// Tests for the ssplus->ss rename compatibility, handshake
// garbage padding, mux/UDP session key rotation and session
// merging (concurrent dials sharing one mux build).

func echoRoundtrip(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	defer conn.SetDeadline(time.Time{})
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("write %q: %v", msg, err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo %q: got %q err=%v", msg, buf, err)
	}
}

func muxState(c *Client) (sess *yamux.Session, builds, draining int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.muxSess, c.muxBuilds, len(c.muxDraining)
}

func forceMuxRotate(c *Client) {
	c.mu.Lock()
	c.muxRotateAt = time.Now().Add(-time.Second)
	c.mu.Unlock()
}

// --- handshake garbage padding ---

func TestPaddingLengthRangeAndDistribution(t *testing.T) {
	if clientPadMax != 1024 || serverPadMax != 512 {
		t.Fatalf("pad maxes = %d/%d, want 1024/512", clientPadMax, serverPadMax)
	}
	for _, max := range []int{clientPadMax, serverPadMax} {
		seenMax, sum := 0, 0
		const samples = 2000
		for i := 0; i < samples; i++ {
			p := randPadding(max)
			if len(p) > max {
				t.Fatalf("randPadding(%d) len %d over max", max, len(p))
			}
			if len(p) > seenMax {
				seenMax = len(p)
			}
			sum += len(p)
		}
		// Uniform 0..max: the old 255/128 caps must be
		// exceeded in practice and the mean sits near max/2
		// (no fixed-size fingerprint).
		if seenMax <= max/2 {
			t.Fatalf("randPadding(%d) max seen %d, range not used", max, seenMax)
		}
		if mean := sum / samples; mean < max*2/5 || mean > max*3/5 {
			t.Fatalf("randPadding(%d) mean %d, want ~%d", max, mean, max/2)
		}
	}
	// A max-size client header stays far under the 8192
	// variable-header cap every old peer enforces.
	psk := testPSK(t)
	addr, _ := encodeAddr("example.com:443")
	pad := make([]byte, clientPadMax)
	variable := append(append([]byte{}, addr...),
		byte(len(pad)>>8), byte(len(pad)))
	variable = append(variable, pad...)
	var buf bytes.Buffer
	if _, _, err := writeHeader(&buf, psk, typeReq, variable); err != nil {
		t.Fatal(err)
	}
	if _, gotVar, _, _, err := readHeader(&buf, psk, typeReq); err != nil ||
		len(gotVar) != len(variable) {
		t.Fatalf("max-padding header: varLen=%d err=%v", len(gotVar), err)
	}
}

func TestSessionLifetimeRange(t *testing.T) {
	for i := 0; i < 200; i++ {
		if d := randomSessionLifetime(); d < 90*time.Second || d > 150*time.Second {
			t.Fatalf("lifetime %v outside 90..150s", d)
		}
	}
}

// --- legacy (pre-rename) reserved targets ---

func TestReservedTargetNames(t *testing.T) {
	if PingTarget != "ss-ping:0" || MuxTarget != "ss-mux:0" {
		t.Fatalf("targets = %q %q", PingTarget, MuxTarget)
	}
	if !isPingTarget(legacyPingTarget) || !isMuxTarget(legacyMuxTarget) ||
		!isPingTarget(PingTarget) || !isMuxTarget(MuxTarget) {
		t.Fatal("legacy/new target recognition broken")
	}
}

// The new server accepts old clients: legacy ping over a mux
// stream and classic, and a legacy mux carrier session.
func TestLegacyTargetsAcceptedByServer(t *testing.T) {
	psk := testPSK(t)
	tcpPort, _ := startTestServer(t, psk)
	client := NewClient(ClientConfig{PSK: psk, Host: "127.0.0.1",
		Port: tcpPort, Insecure: true})
	defer client.Close()

	// Legacy ping as a mux stream target (old client, new server
	// reached via new mux carrier here; carrier itself below).
	conn, err := client.Dial(legacyPingTarget)
	if err != nil {
		t.Fatal(err)
	}
	echoRoundtrip(t, conn, "legacy-ping-stream")
	conn.Close()

	// Legacy ping classic (no mux).
	classic := NewClient(ClientConfig{PSK: psk, Host: "127.0.0.1",
		Port: tcpPort, Insecure: true})
	classic.muxRetryAt = time.Now().Add(time.Hour)
	conn, err = classic.Dial(legacyPingTarget)
	if err != nil {
		t.Fatal(err)
	}
	echoRoundtrip(t, conn, "legacy-ping-classic")
	conn.Close()

	// Legacy mux carrier: dialClassic to the old mux target,
	// yamux on top, legacy ping stream inside.
	raw, err := client.dialClassic(context.Background(), legacyMuxTarget)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := yamux.Client(raw, muxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	stream, err := sess.Open()
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := encodeAddr(legacyPingTarget)
	stream.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := stream.Write(addr); err != nil {
		t.Fatal(err)
	}
	var status [1]byte
	if _, err := io.ReadFull(stream, status[:]); err != nil || status[0] != 0 {
		t.Fatalf("legacy mux ping stream status=%d err=%v", status[0], err)
	}
	echoRoundtrip(t, stream, "legacy-mux-carrier")
	stream.Close()
}

// fakeOldServer mimics a pre-rename server: it only knows the
// legacy ping target (classic echo); the new mux/ping targets
// are unknown hosts and the connection is dropped without a
// response header, exactly like checkTarget failing there. It
// records every target it was asked for.
func fakeOldServer(t *testing.T, psk []byte) (int, func() []string) {
	t.Helper()
	certFile, keyFile := selfSigned(t)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0",
		&tls.Config{Certificates: []tls.Certificate{cert},
			MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var targets []string
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				salt, variable, sr, _, err := readHeader(conn, psk, typeReq)
				if err != nil {
					return
				}
				target, n, err := decodeAddr(variable)
				if err != nil || len(variable) < n+2 {
					return
				}
				mu.Lock()
				targets = append(targets, target)
				mu.Unlock()
				if target != legacyPingTarget {
					return // unknown target: drop, no response
				}
				respVar := append(append([]byte{}, salt...), 0, 0)
				pad := randPadding(serverPadMax)
				respVar[len(respVar)-2] = byte(len(pad) >> 8)
				respVar[len(respVar)-1] = byte(len(pad))
				respVar = append(respVar, pad...)
				_, sw, err := writeHeader(conn, psk, typeResp, respVar)
				if err != nil {
					return
				}
				conn.SetDeadline(time.Time{})
				io.Copy(sw, sr)
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string{}, targets...)
	}
}

// New client against a pre-rename server: mux build fails and
// falls back to classic (not sticky), ping retries the legacy
// target once and then remembers it instead of double-trying.
func TestPingLegacyFallbackAgainstOldServer(t *testing.T) {
	psk := testPSK(t)
	port, targets := fakeOldServer(t, psk)
	client := NewClient(ClientConfig{PSK: psk, Host: "127.0.0.1",
		Port: port, Insecure: true})
	defer client.Close()

	rtt, err := client.PingContext(context.Background())
	if err != nil || rtt <= 0 {
		t.Fatalf("ping vs old server: rtt=%v err=%v", rtt, err)
	}
	got := targets()
	want := []string{MuxTarget, PingTarget, legacyPingTarget}
	if len(got) != len(want) {
		t.Fatalf("targets tried = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("targets tried = %v, want %v", got, want)
		}
	}
	if client.pingLegacyTo.Load() <= time.Now().UnixNano() {
		t.Fatal("legacy ping target not remembered")
	}
	// Second ping goes straight to the legacy target (mux is
	// also marked unsupported, so no mux attempt either).
	if _, err := client.PingContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	got = targets()
	if len(got) != len(want)+1 || got[len(got)-1] != legacyPingTarget {
		t.Fatalf("second ping targets = %v, want one legacy attempt", got)
	}
}

// --- session merging ---

// Concurrent first dials (TCP + ping) share exactly one mux
// session build.
func TestConcurrentDialSingleMuxSession(t *testing.T) {
	psk := testPSK(t)
	echo := echoTCP(t)
	tcpPort, _ := startTestServer(t, psk)
	client := NewClient(ClientConfig{PSK: psk, Host: "127.0.0.1",
		Port: tcpPort, Insecure: true})
	defer client.Close()
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := client.Dial(echo)
			if err != nil {
				errs <- err
				return
			}
			defer conn.Close()
			msg := []byte("merged")
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Write(msg); err != nil {
				errs <- err
				return
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, buf); err != nil ||
				string(buf) != string(msg) {
				errs <- err
			}
		}()
	}
	for i := 0; i < 4; i++ {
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
	if _, builds, _ := muxState(client); builds != 1 {
		t.Fatalf("mux builds = %d, want exactly 1 shared session", builds)
	}
}

// --- mux key rotation ---

func TestMuxRotationOldStreamSurvives(t *testing.T) {
	oldLifetime := muxSessionLifetime
	muxSessionLifetime = func() time.Duration { return time.Hour }
	defer func() { muxSessionLifetime = oldLifetime }()

	psk := testPSK(t)
	echo := echoTCP(t)
	tcpPort, _ := startTestServer(t, psk)
	client := NewClient(ClientConfig{PSK: psk, Host: "127.0.0.1",
		Port: tcpPort, Insecure: true})
	defer client.Close()

	stream1, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	sessA, builds, _ := muxState(client)
	if builds != 1 {
		t.Fatalf("builds = %d, want 1", builds)
	}
	echoRoundtrip(t, stream1, "before-rotation")

	// Expire the session key; the next dial must build a new
	// session first (make-before-break) and retire the old.
	forceMuxRotate(client)
	stream2, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	sessB, builds, draining := muxState(client)
	if builds != 2 || sessB == sessA || draining != 1 {
		t.Fatalf("after rotation builds=%d sameSess=%v draining=%d",
			builds, sessB == sessA, draining)
	}
	if sessA.IsClosed() {
		t.Fatal("old session closed while its stream is live")
	}
	if n := sessA.NumStreams(); n != 1 {
		t.Fatalf("old session streams = %d, want 1 (no new streams)", n)
	}
	if n := sessB.NumStreams(); n != 1 {
		t.Fatalf("new session streams = %d, want 1", n)
	}
	// Established stream on the old key still works; the new
	// stream works on the new key.
	echoRoundtrip(t, stream1, "old-stream-after-rotation")
	echoRoundtrip(t, stream2, "new-stream-after-rotation")

	// Once the old stream ends, the draining session closes
	// itself and leaves the draining list (no leak).
	stream1.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, _, draining = muxState(client)
		if draining == 0 && sessA.IsClosed() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("draining session leaked: draining=%d closed=%v",
				draining, sessA.IsClosed())
		}
		time.Sleep(10 * time.Millisecond)
	}
	stream2.Close()
}

func TestMuxRotationBuildFailureKeepsOldSession(t *testing.T) {
	oldLifetime := muxSessionLifetime
	muxSessionLifetime = func() time.Duration { return time.Hour }
	defer func() { muxSessionLifetime = oldLifetime }()

	psk := testPSK(t)
	echo := echoTCP(t)
	tcpPort, _ := startTestServer(t, psk)
	client := NewClient(ClientConfig{PSK: psk, Host: "127.0.0.1",
		Port: tcpPort, Insecure: true})
	defer client.Close()

	stream1, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	defer stream1.Close()
	sessA, _, _ := muxState(client)

	// Rotation due, but the replacement build cannot succeed
	// (dead port): the working session must be kept, the dial
	// must succeed on it, and rotation must be deferred.
	forceMuxRotate(client)
	client.cfg.Port = freePort(t) // nothing listening there
	stream2, err := client.Dial(echo)
	if err != nil {
		t.Fatalf("dial during failed rotation: %v", err)
	}
	defer stream2.Close()
	sess, builds, draining := muxState(client)
	if sess != sessA || builds != 1 || draining != 0 {
		t.Fatalf("old session not kept: same=%v builds=%d draining=%d",
			sess == sessA, builds, draining)
	}
	client.mu.Lock()
	rotateAt := client.muxRotateAt
	client.mu.Unlock()
	if rotateAt.Before(time.Now().Add(10 * time.Second)) {
		t.Fatalf("rotation not deferred after failure: %v", rotateAt)
	}
	echoRoundtrip(t, stream1, "kept-old-1")
	echoRoundtrip(t, stream2, "kept-old-2")

	// Server reachable again + rotation due again: rotation
	// now succeeds (failure did not stick).
	client.cfg.Port = tcpPort
	forceMuxRotate(client)
	stream3, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	defer stream3.Close()
	sessB, builds, draining := muxState(client)
	if sessB == sessA || builds != 2 || draining != 1 {
		t.Fatalf("rotation after recovery: same=%v builds=%d draining=%d",
			sessB == sessA, builds, draining)
	}
	echoRoundtrip(t, stream3, "rotated-after-recovery")
}

func TestClientCloseClosesDraining(t *testing.T) {
	oldLifetime := muxSessionLifetime
	muxSessionLifetime = func() time.Duration { return time.Hour }
	defer func() { muxSessionLifetime = oldLifetime }()

	psk := testPSK(t)
	echo := echoTCP(t)
	tcpPort, _ := startTestServer(t, psk)
	client := NewClient(ClientConfig{PSK: psk, Host: "127.0.0.1",
		Port: tcpPort, Insecure: true})
	stream1, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	defer stream1.Close()
	sessA, _, _ := muxState(client)
	forceMuxRotate(client)
	stream2, err := client.Dial(echo)
	if err != nil {
		t.Fatal(err)
	}
	defer stream2.Close()
	sessB, _, draining := muxState(client)
	if draining != 1 {
		t.Fatalf("draining = %d, want 1", draining)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if !sessA.IsClosed() || !sessB.IsClosed() {
		t.Fatal("Close did not close current + draining sessions")
	}
	if _, _, draining := muxState(client); draining != 0 {
		t.Fatalf("draining after Close = %d", draining)
	}
}

// --- UDP session ID rotation ---

var randReadForTest = rand.Read

// fakeUDPConn drives a UDPClient without a real UDP data
// plane (blocked in some sandboxes): Send lands on outbound,
// replies are injected on inbound with whatever session ID
// the test chooses (old ID, new ID, stale ID).
type fakeUDPConn struct {
	outbound chan []byte
	inbound  chan []byte
	closed   chan struct{}
	once     sync.Once
	psk      []byte
}

func newFakeUDPClient(t *testing.T, psk []byte) (*UDPClient, *fakeUDPConn) {
	t.Helper()
	fake := &fakeUDPConn{outbound: make(chan []byte, 256),
		inbound: make(chan []byte, 16), closed: make(chan struct{}), psk: psk}
	id, err := drawSessionID(randReadForTest)
	if err != nil {
		t.Fatal(err)
	}
	udp := &UDPClient{cfg: ClientConfig{PSK: psk}, conn: fake,
		randRead: randReadForTest, sessionID: id,
		window:   &ReplayWindow{},
		rotateAt: time.Now().Add(time.Hour)}
	t.Cleanup(func() { udp.Close() })
	return udp, fake
}

func (f *fakeUDPConn) Read(p []byte) (int, error) {
	select {
	case b := <-f.inbound:
		return copy(p, b), nil
	case <-f.closed:
		return 0, net.ErrClosed
	}
}
func (f *fakeUDPConn) Write(p []byte) (int, error) {
	f.outbound <- append([]byte{}, p...)
	return len(p), nil
}
func (f *fakeUDPConn) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}
func (f *fakeUDPConn) SetReadDeadline(time.Time) error { return nil }

// recvClient pops one client->server packet off the wire.
func (f *fakeUDPConn) recvClient(t *testing.T) *UDPPacket {
	t.Helper()
	select {
	case wire := <-f.outbound:
		pkt, err := OpenUDP(f.psk, wire, false)
		if err != nil {
			t.Fatalf("open client packet: %v", err)
		}
		return pkt
	case <-time.After(3 * time.Second):
		t.Fatal("no client packet sent")
		return nil
	}
}

// reply injects one server->client packet.
func (f *fakeUDPConn) reply(t *testing.T, sessionID, packetID uint64, payload string) {
	t.Helper()
	wire, err := SealUDP(f.psk, &UDPPacket{SessionID: sessionID,
		PacketID: packetID, Target: "127.0.0.1:53",
		Payload: []byte(payload)}, true)
	if err != nil {
		t.Fatal(err)
	}
	f.inbound <- wire
}

func TestUDPRotationGraceAndExpiry(t *testing.T) {
	oldLifetime := udpSessionLifetime
	udpSessionLifetime = func() time.Duration { return time.Hour }
	defer func() { udpSessionLifetime = oldLifetime }()

	psk := testPSK(t)
	udp, fake := newFakeUDPClient(t, psk)

	if err := udp.Send("127.0.0.1:53", []byte("one")); err != nil {
		t.Fatal(err)
	}
	pkt := fake.recvClient(t)
	oldID := pkt.SessionID
	if pkt.PacketID != 1 {
		t.Fatalf("first packetID = %d, want 1", pkt.PacketID)
	}
	fake.reply(t, oldID, 1000, "reply-old")
	if got, _, err := udp.RecvFrom(); err != nil || string(got) != "reply-old" {
		t.Fatalf("recv old: %q err=%v", got, err)
	}

	// Expire the ID; the next Send rotates to a fresh ID with
	// packet IDs restarted under the new subkey.
	udp.mu.Lock()
	udp.rotateAt = time.Now().Add(-time.Second)
	udp.mu.Unlock()
	if err := udp.Send("127.0.0.1:53", []byte("two")); err != nil {
		t.Fatal(err)
	}
	pkt = fake.recvClient(t)
	newID := pkt.SessionID
	if newID == oldID || newID == 0 {
		t.Fatalf("session ID not rotated: old=%d new=%d", oldID, newID)
	}
	if pkt.PacketID != 1 {
		t.Fatalf("packetID after rotation = %d, want reset to 1", pkt.PacketID)
	}
	udp.mu.Lock()
	rotations, prevID := udp.rotations, udp.prevID
	udp.mu.Unlock()
	if rotations != 1 || prevID != oldID {
		t.Fatalf("rotations=%d prevID=%d, want 1/%d", rotations, prevID, oldID)
	}

	// Grace period: an old-ID reply is still accepted, and a
	// new-ID reply uses the fresh replay window.
	fake.reply(t, oldID, 1001, "grace")
	if got, _, err := udp.RecvFrom(); err != nil || string(got) != "grace" {
		t.Fatalf("recv grace: %q err=%v", got, err)
	}
	fake.reply(t, newID, 1000, "reply-new")
	if got, _, err := udp.RecvFrom(); err != nil || string(got) != "reply-new" {
		t.Fatalf("recv new: %q err=%v", got, err)
	}
	// A replayed old-ID packet inside grace is still dropped.
	fake.reply(t, oldID, 1001, "grace-replay")
	fake.reply(t, newID, 1001, "after-replay")
	if got, _, err := udp.RecvFrom(); err != nil || string(got) != "after-replay" {
		t.Fatalf("recv after replay: %q err=%v", got, err)
	}

	// After the grace period the old ID is dead: its reply is
	// dropped and the next new-ID reply is what RecvFrom gets.
	udp.mu.Lock()
	udp.prevUntil = time.Now().Add(-time.Second)
	udp.mu.Unlock()
	fake.reply(t, oldID, 1002, "stale")
	fake.reply(t, newID, 1002, "after")
	if got, _, err := udp.RecvFrom(); err != nil || string(got) != "after" {
		t.Fatalf("recv after grace expiry: %q err=%v (stale old-ID reply leaked?)",
			got, err)
	}
}

// Concurrent Sends racing a due rotation rotate exactly once
// and never reuse a (sessionID, packetID) nonce pair.
func TestUDPConcurrentSendRotation(t *testing.T) {
	oldLifetime := udpSessionLifetime
	udpSessionLifetime = func() time.Duration { return time.Hour }
	defer func() { udpSessionLifetime = oldLifetime }()

	psk := testPSK(t)
	udp, fake := newFakeUDPClient(t, psk)
	udp.mu.Lock()
	udp.rotateAt = time.Now().Add(-time.Second)
	udp.mu.Unlock()

	const senders, per = 8, 10
	var wg sync.WaitGroup
	for i := 0; i < senders; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < per; j++ {
				udp.Send("127.0.0.1:53", []byte("x"))
			}
		}()
	}
	wg.Wait()
	udp.mu.Lock()
	rotations := udp.rotations
	udp.mu.Unlock()
	if rotations != 1 {
		t.Fatalf("rotations = %d, want exactly 1", rotations)
	}
	seen := make(map[[2]uint64]bool)
	ids := make(map[uint64]bool)
	for i := 0; i < senders*per; i++ {
		pkt := fake.recvClient(t)
		key := [2]uint64{pkt.SessionID, pkt.PacketID}
		if seen[key] {
			t.Fatalf("nonce pair reused: session=%d packet=%d",
				pkt.SessionID, pkt.PacketID)
		}
		seen[key] = true
		ids[pkt.SessionID] = true
	}
	if len(ids) != 1 {
		t.Fatalf("packets spread over %d session IDs, want 1 (post-rotation)",
			len(ids))
	}
}

// Server side of UDP rotation: the client rotates its session
// ID every 90..150s. The server must keep ONE upstream socket
// per (clientAddr, target) across rotations — a game server
// (Roblox/RakNet) binds its session to the source IP:port it
// sees, so a fresh upstream socket on rotation reads as a new
// endpoint and the game drops the player (error 277).
func TestServerUDPRotationKeepsUpstreamSocket(t *testing.T) {
	psk := testPSK(t)
	srv := NewServer(ServerConfig{PSK: psk, AllowPrivate: true})
	defer closeUDPSessions(srv)
	listen, clientAddr := fakeUDPClient(t)
	echo := echoUDP(t)

	// Pre-rotation packets under session 42.
	sendServerUDP(t, srv, listen, clientAddr, psk, 42, 1, echo, []byte("game-1"))
	sendServerUDP(t, srv, listen, clientAddr, psk, 42, 2, echo, []byte("game-2"))
	srv.mu.Lock()
	var before *udpSession
	for _, s := range srv.udpSess {
		before = s
	}
	srv.mu.Unlock()
	if before == nil {
		t.Fatal("no session created")
	}

	// Rotation: fresh session ID, packet IDs restart at 1.
	sendServerUDP(t, srv, listen, clientAddr, psk, 43, 1, echo, []byte("game-3"))
	sendServerUDP(t, srv, listen, clientAddr, psk, 43, 2, echo, []byte("game-4"))
	srv.mu.Lock()
	n := len(srv.udpSess)
	var after *udpSession
	for _, s := range srv.udpSess {
		after = s
	}
	srv.mu.Unlock()
	if n != 1 || after != before {
		t.Fatalf("rotation created a new upstream session (n=%d same=%v): "+
			"game server would see a new source port and drop the session",
			n, after == before)
	}
}
