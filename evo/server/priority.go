package httpsserver

// 游戏流量优先（无设置项，界面不变）：小包 UDP 先发，大流量
// TCP 让路。yamux 的发送队列是 FIFO 且单帧可达整个窗口，
// 大 TCP 的 32KiB 块排在游戏 UDP 帧前面就是队头阻塞。
// 做法：每个会话一个 gameGate——
//   - UDP 写包先登记（pending/last），不排队、不限速；
//   - TCP 大写（>1400B）切成 16KiB 分片逐片发，每片发前若
//     有 UDP 正在发就短暂让路（上限 3ms，防 UDP 卡死时
//     TCP 饿死）；
//   - 同时在途的 TCP 分片最多 2 片（32KiB），其余在本地
//     等，不进 yamux/内核发送队列堵 UDP；
//   - 小 TCP 写（<=1400B，交互/游戏 TCP）不切分不限流。
// 下载方向同理：服务端 relay 写回客户端走同一 gate，
// UDP 回包登记后大下载分片让路。

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	gameSmallWrite = 1400
	gameFragment   = 16384
	gameBulkSlots  = 8
	gameYieldMax   = 3 * time.Millisecond
	gameBulkRate   = 24 << 20 // bytes/s cap while sustained game UDP active
	gameActiveFor  = 2 * time.Second
)

type gameGate struct {
	pending  atomic.Int32
	lastUDP  atomic.Int64 // unix nano
	sem      chan struct{}
	paceMu   sync.Mutex
	nextBulk time.Time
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

// udpStart/udpEnd bracket one UDP packet write.
func (g *gameGate) udpStart() {
	if g == nil {
		return
	}
	g.pending.Add(1)
	g.markUDP()
}

func (g *gameGate) udpEnd() {
	if g == nil {
		return
	}
	g.lastUDP.Store(time.Now().UnixNano())
	g.pending.Add(-1)
}

// noteUDP records UDP activity without a bracketed write
// (server side: a game packet just arrived / a reply is due).
func (g *gameGate) noteUDP() {
	if g != nil {
		g.markUDP()
	}
}


// markUDP records one UDP packet. Pacing only engages for
// sustained UDP (game/voice: many packets per second); a few
// DNS/web-QUIC packets during page load must not cap video
// downloads (that was the ppf thumbnail/video slowness).
func (g *gameGate) markUDP() {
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

// sustainedUDP reports game-like UDP: >=12 packets in the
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
	return g.udpWinCount.Load() >= 12
}

// yieldToUDP briefly holds a bulk fragment while a UDP packet
// is being written, so the packet enters the send queue first.
func (g *gameGate) yieldToUDP() {
	if g == nil || g.pending.Load() == 0 {
		return
	}
	deadline := time.Now().Add(gameYieldMax)
	for g.pending.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Microsecond)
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
	g.paceMu.Lock()
	now := time.Now()
	start := g.nextBulk
	if start.Before(now) {
		start = now
	}
	g.nextBulk = start.Add(interval)
	g.paceMu.Unlock()
	if d := time.Until(start); d > 0 {
		time.Sleep(d)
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

func (b *bulkWriter) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(p) <= gameSmallWrite || b.gate == nil {
		return b.w.Write(p)
	}
	total := 0
	for total < len(p) {
		chunk := p[total:]
		if len(chunk) > gameFragment {
			chunk = chunk[:gameFragment]
		}
		b.gate.yieldToUDP()
		b.extra.yieldToUDP()
		b.gate.sem <- struct{}{}
		// Pace on the extra (global) gate's schedule when set,
		// but trigger on UDP activity from either gate: H3
		// game UDP registers on the classic gate while bulk
		// rides the per-session yamux gate.
		sched := b.gate
		if b.extra != nil {
			sched = b.extra
		}
		sched.paceBulkFor(len(chunk), b.gate)
		n, err := gameWriteFull(b.w, chunk)
		<-b.gate.sem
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
	c.gate.udpStart()
	defer c.gate.udpEnd()
	return c.Conn.Write(p)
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
