package httpsserver

// 游戏流量优先（无设置项，界面不变）：小包 UDP 先发，大流量
// TCP 让路。yamux 的发送队列是 FIFO 且单帧可达整个窗口，
// 大 TCP 的 32KiB 块排在游戏 UDP 帧前面就是队头阻塞。
// 做法：每个会话一个 gameGate——
//   - UDP 写包先登记（pending/last），不排队、不限速；
//   - TCP 大写（>1400B）切成 16KiB 分片逐片发，每片发前若
//     有 UDP 正在发就短暂让路（上限 1ms，防 UDP 卡死时
//     TCP 饿死）；
//   - 同时在途的 TCP 分片最多 2 片（32KiB），其余在本地
//     等，不进 yamux/内核发送队列堵 UDP；
//   - 小 TCP 写（<=1400B，交互/游戏 TCP）不切分不限流。
// 下载方向同理：服务端 relay 写回客户端走同一 gate，
// UDP 回包登记后大下载分片让路。

import (
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

const (
	gameSmallWrite = 1400
	// 16383 (0x3FFF): a 16384 fragment would split into a
	// full chunk plus a 1-byte tail chunk.
	gameFragment  = 16383
	gameBulkSlots = 32
	// gameFrameMax caps one yamux frame at 64KiB even with
	// no UDP to protect: a 256KiB relay write became one
	// FIFO frame head-of-line blocking every other stream
	// on the carrier (video segments vs thumbnails/game).
	gameFrameMax = 64 * 1024
	// gameSemWait bounds waiting for a bulk slot. The slot
	// is held across the write, so an unbounded wait let a
	// few slow carriers starve every other bulk stream;
	// on timeout the fragment writes without a slot.
	gameSemWait   = 25 * time.Millisecond
	gameYieldMax  = 1 * time.Millisecond
	gameBulkRate  = 24 << 20 // bytes/s cap while sustained game UDP active
	gameActiveFor = 2 * time.Second
	// Pacing sleeps in batches: only once the accumulated
	// schedule debt reaches gamePaceBatch (~10.7ms at
	// gameBulkRate) does a writer actually sleep, instead of
	// a sub-millisecond Sleep per fragment (Windows timer
	// granularity turned those into ~15ms stalls).
	gamePaceBatch     = 256 << 10
	gamePaceBatchWait = time.Duration(gamePaceBatch) * time.Second / gameBulkRate
	// sustainedUDP threshold (packets in the 1s window).
	// 30 pps still catches game/voice easily while video
	// QUIC bursts trip it far less often than the old 12.
	gameSustainedPPS = 30
	// gameSmallUDP caps the packet size counted as game/voice
	// UDP. Video QUIC datagrams are ~1200B+ at hundreds of pps:
	// counting them made sustainedUDP fire during plain video
	// playback, fragmenting/pacing the very TCP the browser
	// fell back to (732Kbps collapse). Only small packets
	// (game input/state, voice) engage the gate.
	gameSmallUDP = 600
)

type gameGate struct {
	pending     atomic.Int32
	lastUDP     atomic.Int64 // unix nano
	sem         chan struct{}
	paceMu      sync.Mutex
	nextBulk    time.Time
	udpWinStart atomic.Int64
	udpWinCount atomic.Int32
}

func newGameGate() *gameGate { return newGameGateSlots(gameBulkSlots) }

func newGameGateSlots(slots int) *gameGate {
	if slots < 1 {
		slots = 1
	}
	return &gameGate{sem: make(chan struct{}, slots)}
}

// udpStart/udpEnd bracket one UDP packet write of size bytes.
func (g *gameGate) udpStart(size int) {
	if g == nil {
		return
	}
	g.pending.Add(1)
	g.markUDP(size)
}

func (g *gameGate) udpEnd() {
	if g == nil {
		return
	}
	// No lastUDP store here: markUDP already stamped small
	// packets, and stamping every packet would let large
	// video-QUIC datagrams keep the gate "active".
	g.pending.Add(-1)
}

// noteUDP records UDP activity without a bracketed write
// (server side: a game packet just arrived / a reply is due).
func (g *gameGate) noteUDP(size int) {
	if g != nil {
		g.markUDP(size)
	}
}

// markUDP records one UDP packet of size bytes. Only small
// packets (<= gameSmallUDP: game/voice) count: large QUIC
// video datagrams must neither engage pacing/fragmentation
// nor keep udpRecentlyActive hot. Pacing only engages for
// sustained small UDP (many packets per second); a few
// DNS packets during page load must not cap downloads.
func (g *gameGate) markUDP(size int) {
	if size > gameSmallUDP {
		return
	}
	now := time.Now()
	g.lastUDP.Store(now.UnixNano())
	start := g.udpWinStart.Load()
	if start == 0 || now.UnixNano()-start > int64(time.Second) {
		if g.udpWinStart.CompareAndSwap(start, now.UnixNano()) {
			g.udpWinCount.Store(1)
			return
		}
	}
	g.udpWinCount.Add(1)
}

// sustainedUDP reports game-like UDP: >=30 packets in the
// current 1s window and activity within gameActiveFor.
func (g *gameGate) sustainedUDP() bool {
	if g == nil {
		return false
	}
	last := g.lastUDP.Load()
	if last == 0 || time.Since(time.Unix(0, last)) > gameActiveFor {
		return false
	}
	if time.Now().UnixNano()-g.udpWinStart.Load() > int64(2*time.Second) {
		return false
	}
	return g.udpWinCount.Load() >= gameSustainedPPS
}

// yieldToUDP briefly holds a bulk fragment while a UDP packet
// is being written, so the packet enters the send queue first.
// Spin with Gosched instead of Sleep polling: a 100us Sleep
// rounds up to the OS timer granularity (~15ms on Windows),
// stalling every fragment behind a video-QUIC packet.
func (g *gameGate) yieldToUDP() {
	if g == nil || g.pending.Load() == 0 {
		return
	}
	deadline := time.Now().Add(gameYieldMax)
	for g.pending.Load() > 0 && time.Now().Before(deadline) {
		runtime.Gosched()
	}
}

// udpActive reports whether game UDP was seen recently enough
// that bulk traffic must be paced.
func (g *gameGate) udpActive() bool {
	if g == nil {
		return false
	}
	last := g.lastUDP.Load()
	return last != 0 && time.Since(time.Unix(0, last)) <= gameActiveFor
}

// paceBulk caps aggregate bulk rate while game UDP is active.
// Fragmenting alone does not stop bufferbloat: bulk still fills
// kernel/yamux queues ahead of UDP. Pacing leaves headroom so
// ping stays flat during downloads/uploads.
func (g *gameGate) paceBulk(n int) { g.paceBulkFor(n, g) }

// paceBulkFor is paceBulk with the activity check widened to a
// peer gate: the pacing schedule (aggregate rate cap) lives on
// g, but UDP activity on either gate triggers pacing. Server
// side this matters because H3 game UDP arrives on POST /udp
// (classicGameGate) while bulk downloads ride the POST /evo
// yamux session (its own per-session gate) on the same QUIC
// connection; checking only the yamux gate meant pacing never
// engaged and bulk starved the game flow (Roblox join timeout).
func (g *gameGate) paceBulkFor(n int, peer *gameGate) {
	if g == nil || (!g.sustainedUDP() && !peer.sustainedUDP()) {
		return
	}
	interval := time.Duration(int64(n) * int64(time.Second) / gameBulkRate)
	// Batched token bucket: the debt lives in the nextBulk
	// virtual schedule. A writer whose slot starts within
	// one batch (256KiB of debt, ~10.7ms) is released
	// without sleeping and the debt stays on the schedule,
	// so the next writers keep accumulating it; only a slot
	// further out than a full batch sleeps, once, until its
	// start. Clearing the debt on every sub-batch release
	// would let each 16KiB fragment reset the clock and the
	// rate cap would never engage. Accounting happens under
	// paceMu (concurrent writers each reserve a distinct
	// future slot, so the aggregate cap holds regardless of
	// writer count); the sleep itself is outside the lock.
	g.paceMu.Lock()
	now := time.Now()
	start := g.nextBulk
	if start.Before(now) {
		start = now // idle: forgive stale debt, hoard no credit
	}
	g.nextBulk = start.Add(interval)
	wait := start.Sub(now)
	g.paceMu.Unlock()
	if wait > gamePaceBatchWait {
		time.Sleep(wait)
	}
}

// bulkWriter fragments large writes and bounds in-flight bulk.
type bulkWriter struct {
	w    io.Writer
	gate *gameGate
	// extra, when set, only contributes UDP-yield checks
	// (server: per-session gate + global UDP activity).
	extra *gameGate
	mu    sync.Mutex
}

// udpRecentlyActive reports game/web UDP within the
// activity window; fragmentation exists only to let such
// packets jump the queue.
func (g *gameGate) udpRecentlyActive() bool {
	if g == nil {
		return false
	}
	if g.pending.Load() > 0 {
		return true
	}
	last := g.lastUDP.Load()
	return last != 0 && time.Since(time.Unix(0, last)) <= gameActiveFor
}

func (b *bulkWriter) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(p) <= gameSmallWrite || b.gate == nil {
		return b.w.Write(p)
	}
	if !b.gate.udpRecentlyActive() && !b.extra.udpRecentlyActive() {
		// No UDP to protect: no pacing/semaphore, but still
		// cap each write at gameFrameMax so one relay chunk
		// cannot become a giant yamux frame blocking the
		// carrier's other streams head-of-line.
		return gameWriteFragmented(b.w, p, gameFrameMax)
	}
	total := 0
	for total < len(p) {
		chunk := p[total:]
		if len(chunk) > gameFragment {
			chunk = chunk[:gameFragment]
		}
		b.gate.yieldToUDP()
		b.extra.yieldToUDP()
		// Pace on the extra (global) gate's schedule when set,
		// but trigger on UDP activity from either gate: H3
		// game UDP registers on the classic gate while bulk
		// rides the per-session yamux gate.
		sched := b.gate
		if b.extra != nil {
			sched = b.extra
		}
		sched.paceBulkFor(len(chunk), b.gate)
		held := b.gate.acquireBulk()
		n, err := gameWriteFull(b.w, chunk)
		if held {
			<-b.gate.sem
		}
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func gameWriteFull(w io.Writer, p []byte) (int, error) {
	total := 0
	for total < len(p) {
		n, err := w.Write(p[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

// acquireBulk takes a bulk slot, waiting at most gameSemWait.
// Pacing happens before this call, never while holding a slot:
// a pacing sleep under the semaphore starved other streams.
// false means write without a slot rather than block forever
// behind slow carriers.
func (g *gameGate) acquireBulk() bool {
	select {
	case g.sem <- struct{}{}:
		return true
	default:
	}
	t := time.NewTimer(gameSemWait)
	defer t.Stop()
	select {
	case g.sem <- struct{}{}:
		return true
	case <-t.C:
		return false
	}
}

// gameWriteFragmented writes p in fragments of at most max
// bytes (one yamux frame each on a mux stream).
func gameWriteFragmented(w io.Writer, p []byte, max int) (int, error) {
	total := 0
	for total < len(p) {
		chunk := p[total:]
		if len(chunk) > max {
			chunk = chunk[:max]
		}
		n, err := gameWriteFull(w, chunk)
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

// bulkConn is a TCP stream conn whose large writes yield to UDP.
type bulkConn struct {
	net.Conn
	bw *bulkWriter
}

// bulkWriterFor is wrapBulk for a plain io.Writer (server
// relay streams that are not net.Conn), with an optional
// extra gate for UDP-yield checks.
func bulkWriterFor(w io.Writer, gate, extra *gameGate) io.Writer {
	if gate == nil {
		return w
	}
	return &bulkWriter{w: w, gate: gate, extra: extra}
}

func (g *gameGate) wrapBulk(c net.Conn) net.Conn {
	if g == nil || c == nil {
		return c
	}
	return &bulkConn{Conn: c, bw: &bulkWriter{w: c, gate: g}}
}

func (c *bulkConn) Write(p []byte) (int, error) { return c.bw.Write(p) }

// ReadFrom must not bypass fragmentation via an embedded
// ReaderFrom (tls.Conn / TCPConn have one).
func (c *bulkConn) ReadFrom(r io.Reader) (int64, error) {
	return io.CopyBuffer(struct{ io.Writer }{c}, r, make([]byte, 32*1024))
}

func (c *bulkConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// udpPriorityConn marks every write as game UDP on the gate.
type udpPriorityConn struct {
	net.Conn
	gate *gameGate
}

func (g *gameGate) wrapUDP(c net.Conn) net.Conn {
	if g == nil || c == nil {
		return c
	}
	return &udpPriorityConn{Conn: c, gate: g}
}

func (c *udpPriorityConn) Write(p []byte) (int, error) {
	// p may be a batch of legacy UDP frames merged into one
	// Write (64KiB coalescing): register each frame's own
	// size, or a batch of small game packets would look like
	// one huge video datagram and never engage the gate.
	frames := 0
	for rest := p; len(rest) > 0; {
		n := legacyUDPFrameLen(rest)
		if n <= 0 || n > len(rest) {
			break
		}
		c.gate.udpStart(n)
		frames++
		rest = rest[n:]
	}
	if frames == 0 {
		c.gate.udpStart(len(p))
		frames = 1
	}
	defer func() {
		for i := 0; i < frames; i++ {
			c.gate.udpEnd()
		}
	}()
	return c.Conn.Write(p)
}

// legacyUDPFrameLen returns the length of the first legacy
// UDP frame in buf (u32 session, u8 addrType, addr, u16 port,
// u16 payloadLen, payload), or -1 when buf does not hold a
// whole valid frame header.
func legacyUDPFrameLen(buf []byte) int {
	if len(buf) < 5 {
		return -1
	}
	off := 5
	switch buf[4] {
	case 0: // keepalive
	case 1: // IPv4
		off += 4
	case 4: // IPv6
		off += 16
	case 3: // domain
		if len(buf) < 6 {
			return -1
		}
		off += 1 + int(buf[5])
	default:
		return -1
	}
	if len(buf) < off+4 {
		return -1
	}
	payloadLen := int(buf[off+2])<<8 | int(buf[off+3])
	return off + 4 + payloadLen
}

func (c *udpPriorityConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// gameGateHolder lazily creates the per-session gate so
// session structs need no constructor changes.
type gameGateHolder struct {
	once sync.Once
	gate *gameGate
}

func (h *gameGateHolder) get() *gameGate {
	h.once.Do(func() { h.gate = newGameGate() })
	return h.gate
}
