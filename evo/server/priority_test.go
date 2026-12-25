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
	for i := 0; i < 20; i++ { classicGameGate.noteUDP() }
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
	const total = udpOutQueueFrames + 200
	for i := 0; i < total; i++ {
		ch.writeFrame(1, src, []byte{byte(i >> 8), byte(i)})
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("enqueueing %d frames behind a blocked writer took %v", total, d)
	}
	if n := len(ch.outQ); n > udpOutQueueFrames {
		t.Fatalf("queue holds %d frames, cap %d", n, udpOutQueueFrames)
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
