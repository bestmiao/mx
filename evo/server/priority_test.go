package httpsserver

import (
	"io"
	"net"
	"testing"
	"time"
)

// Regression: H3 game UDP registers on classicGameGate (POST
// /udp) while bulk downloads ride the POST /evo yamux session
// with its own gate. Bulk pacing must trigger on the classic
// gate's UDP activity, otherwise asset downloads starve the
// game flow and Roblox joins time out.
func TestBulkPacedByClassicGateUDP(t *testing.T) {
	// Control: no UDP activity anywhere -> no pacing.
	fast := bulkWriterFor(io.Discard, newGameGate(), newGameGate())
	start := time.Now()
	if _, err := fast.Write(make([]byte, 64<<10)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Millisecond {
		t.Fatalf("bulk without UDP took %v, want unpaced", d)
	}

	// UDP active only on the classic gate (the /udp side);
	// the yamux session gate itself saw no UDP.
	saved := classicGameGate.lastUDP.Load()
	defer classicGameGate.lastUDP.Store(saved)
	for i := 0; i < 40; i++ {
		classicGameGate.noteUDP(100)
	}
	slow := bulkWriterFor(io.Discard, newGameGate(), classicGameGate)
	start = time.Now()
	if _, err := slow.Write(make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	// 256KiB at gameBulkRate (24MiB/s) is ~42ms of pacing.
	if d := time.Since(start); d < 10*time.Millisecond {
		t.Fatalf("bulk with classic-gate UDP active took %v, want paced >=10ms", d)
	}
}

// blockingFrameConn blocks every Write until released.
type blockingFrameConn struct {
	release chan struct{}
	wrote   chan []byte
}

func (c *blockingFrameConn) Read(p []byte) (int, error) { return 0, io.EOF }
func (c *blockingFrameConn) Write(p []byte) (int, error) {
	<-c.release
	c.wrote <- append([]byte{}, p...)
	return len(p), nil
}
func (c *blockingFrameConn) SetReadDeadline(time.Time) error  { return nil }
func (c *blockingFrameConn) SetWriteDeadline(time.Time) error { return nil }
func (c *blockingFrameConn) Close() error                     { return nil }

// Regression: a stalled client frame write must not block the
// reply pump. Replies queue bounded with drop-oldest, so
// writeFrame (called by pumpReplies) always returns promptly
// and the newest frames survive.
func TestUDPReplyQueueDropOldestNonBlocking(t *testing.T) {
	conn := &blockingFrameConn{release: make(chan struct{}), wrote: make(chan []byte, 4096)}
	ch := newUDPChannel(conn)
	ch.game = newGameGate()
	defer ch.close()
	src := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}

	start := time.Now()
	const total = udpOutSmallFrames + 200
	for i := 0; i < total; i++ {
		ch.writeFrame(1, src, []byte{byte(i >> 8), byte(i)})
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("enqueueing %d frames behind a blocked writer took %v", total, d)
	}
	if n := len(ch.smallQ) + len(ch.largeQ); n > udpOutSmallFrames+udpOutLargeFrames {
		t.Fatalf("queue holds %d frames, cap %d", n, udpOutSmallFrames+udpOutLargeFrames)
	}
	// Release the writer; the last frame enqueued must be
	// delivered (drop-oldest, not drop-newest).
	close(conn.release)
	deadline := time.After(5 * time.Second)
	for {
		select {
		case frame := <-conn.wrote:
			payload := frame[len(frame)-2:]
			if int(payload[0])<<8|int(payload[1]) == total-1 {
				return
			}
		case <-deadline:
			t.Fatal("newest frame never delivered after unblocking writer")
		}
	}
}

// Join bursts: a session limiter must admit a full second of
// packets at once (old burst was pps/5 = 400, dropping join
// replies), then enforce the sustained rate.
func TestUDPLimiterJoinBurst(t *testing.T) {
	l := newUDPLimiter(2000, 8<<20)
	for i := 0; i < 2000; i++ {
		if !l.allow(100) {
			t.Fatalf("packet %d of join burst dropped", i)
		}
	}
	// Sustained rate: with the bucket drained and no time
	// elapsed for refill, the next packet must be dropped.
	l.mu.Lock()
	l.pktTokens = 0
	l.last = time.Now()
	l.mu.Unlock()
	if l.allow(100) {
		t.Fatal("packet beyond burst admitted; sustained rate not enforced")
	}
}

// Large QUIC video datagrams must not engage the game gate:
// sustainedUDP/udpRecentlyActive only count small packets.
func TestGameGateIgnoresLargeVideoUDP(t *testing.T) {
	g := newGameGate()
	for i := 0; i < 200; i++ {
		g.noteUDP(1250) // video QUIC datagram
	}
	if g.sustainedUDP() {
		t.Fatal("large video UDP engaged sustainedUDP")
	}
	if g.udpRecentlyActive() {
		t.Fatal("large video UDP kept gate recently-active")
	}
	for i := 0; i < 40; i++ {
		g.noteUDP(120) // game/voice packet
	}
	if !g.sustainedUDP() {
		t.Fatal("sustained small UDP not detected")
	}
	if !g.udpRecentlyActive() {
		t.Fatal("small UDP not recently-active")
	}
	// Boundary: exactly gameSmallUDP counts, one byte over does not.
	g2 := newGameGate()
	for i := 0; i < 40; i++ {
		g2.noteUDP(gameSmallUDP + 1)
	}
	if g2.sustainedUDP() {
		t.Fatal("packets over gameSmallUDP counted")
	}
	for i := 0; i < 40; i++ {
		g2.noteUDP(gameSmallUDP)
	}
	if !g2.sustainedUDP() {
		t.Fatal("packets at gameSmallUDP not counted")
	}
}

// Queued reply frames coalesce into one stream Write.
func TestFrameWriterCoalescesBatch(t *testing.T) {
	conn := &blockingFrameConn{release: make(chan struct{}), wrote: make(chan []byte, 16)}
	ch := newUDPChannel(conn)
	ch.game = newGameGate()
	defer ch.close()
	src := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	// First frame blocks the writer; queue more behind it.
	ch.writeFrame(1, src, []byte("first"))
	deadline := time.Now().Add(2 * time.Second)
	for len(ch.smallQ)+len(ch.largeQ) != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	for i := 0; i < 10; i++ {
		ch.writeFrame(1, src, []byte{byte(i)})
	}
	close(conn.release)
	// Collect writes until all 11 payloads seen; the queued
	// tail must arrive in fewer Writes than frames.
	writes := 0
	seen := 0
	timeout := time.After(5 * time.Second)
	for seen < 11 {
		select {
		case frame := <-conn.wrote:
			writes++
			// Count frames in this write by walking headers.
			for len(frame) >= 13 {
				n := 13 + int(frame[11])<<8 + int(frame[12])
				if n > len(frame) {
					t.Fatalf("bad frame in batch: % x", frame)
				}
				seen++
				frame = frame[n:]
			}
		case <-timeout:
			t.Fatalf("seen %d/11 frames in %d writes", seen, writes)
		}
	}
	if writes >= 11 {
		t.Fatalf("no coalescing: %d writes for 11 frames", writes)
	}
	if udpOutSmallFrames+udpOutLargeFrames != 4096 {
		t.Fatalf("reply queue frames = %d, want 4096 total",
			udpOutSmallFrames+udpOutLargeFrames)
	}
}

// Small game replies jump queued large video replies, and
// a flood of large frames never evicts queued small ones.
func TestUDPReplySmallJumpsLargeQueue(t *testing.T) {
	conn := &blockingFrameConn{release: make(chan struct{}), wrote: make(chan []byte, 64)}
	ch := newUDPChannel(conn)
	ch.game = newGameGate()
	defer ch.close()
	src := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	mk := func(tag byte, n int) []byte {
		p := make([]byte, n)
		p[0] = tag
		return p
	}
	// First large frame occupies the blocked writer.
	ch.writeFrame(1, src, mk('A', 1200))
	deadline := time.Now().Add(2 * time.Second)
	for len(ch.largeQ) != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // writer inside Write
	ch.writeFrame(1, src, mk('B', 1200))
	ch.writeFrame(1, src, mk('C', 1200))
	ch.writeFrame(2, src, mk('G', 100)) // game reply
	ch.writeFrame(1, src, mk('D', 1200))
	close(conn.release)
	// Wire order of payload tags: A (in flight), G, B, C, D.
	var tags []byte
	timeout := time.After(5 * time.Second)
	for len(tags) < 5 {
		select {
		case frame := <-conn.wrote:
			for len(frame) >= 13 {
				n := 13 + int(frame[11])<<8 + int(frame[12])
				if n > len(frame) {
					t.Fatalf("bad frame in batch")
				}
				tags = append(tags, frame[13])
				frame = frame[n:]
			}
		case <-timeout:
			t.Fatalf("tags = %q, want AGBCD", tags)
		}
	}
	if string(tags) != "AGBCD" {
		t.Fatalf("wire order = %q, want AGBCD (game jumps queued video)", tags)
	}
}

// Keepalive preserves game-like sessions past idle reap but
// not pure large-packet sessions.
func TestUDPKeepalivePreservesGameSessionOnly(t *testing.T) {
	ch := newUDPChannel(&blockingFrameConn{release: make(chan struct{}), wrote: make(chan []byte, 1)})
	ch.game = newGameGate()
	defer ch.close()
	game := &udpSession{id: 1}
	video := &udpSession{id: 2}
	old := time.Now().Add(-time.Hour).UnixNano()
	game.lastActive.Store(old)
	game.lastSmall.Store(old)
	video.lastActive.Store(old)
	ch.sessions[1] = game
	ch.sessions[2] = video
	ch.dispatchFrameTarget(0, "", nil, 0, nil) // keepalive
	if game.lastActive.Load() <= old {
		t.Fatal("game session not preserved by keepalive")
	}
	if video.lastActive.Load() != old {
		t.Fatal("video-only session preserved by keepalive, want reapable")
	}
}
