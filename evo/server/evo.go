package httpsserver

// evo 新增端点（测试版，默认开，-evo=false 关）：
//
//   - POST /evo：带正确 Basic 认证才 hijack 回 200，之后整条 TLS 连接
//     交给 yamux 多路复用。未认证/错密码与 /udp 一致：一律伪装站，
//     错密码计防爆破。会话占 1 个并发信号量（与 CONNECT/UDP 共用）。
//   - QUIC（-quic-listen 基础端口，空=关；-quic-ports 跳跃范围
//     默认 30000-30099，空=关跳跃）：全部端口走 Salamander 式混淆
//     （mxevo.NewObfsPacketConn，key 由 NODE_USER/NODE_PASS 派生），
//     线缆无 QUIC 特征，明文 QUIC/错密码探针被静默丢弃、无回应。
//     ALPN "px-evo"，EnableDatagrams。连接后第一条流必须是 type0
//     auth 流（10s 超时），校验通过回 u8 0，否则回 u8 1、计防爆破
//     并关连接。之后接受 type1 TCP / type2 UDP 帧流；datagram
//     每包一个既有 UDP 帧。每条 QUIC 连接占 1 个并发信号量。
//
// 流头格式见 mxevo 包（proto.go）：type1 TCP 回 u8 0/1 后 raw relay；
// type2 进入既有 UDP 帧处理（serveUDPFrames）。

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"

	"mxevo"
)

var (
	evoEnabled     = fs.Bool("evo", true, "启用 evo 端点（POST /evo yamux + QUIC）")
	quicListenAddr = fs.String("quic-listen", "", "QUIC 基础监听地址（如 :8443），空字符串关闭 QUIC（含端口跳跃）")
	quicPorts      = fs.String("quic-ports", "30000-30099", "QUIC 端口跳跃范围（如 30000-30099），空字符串关闭跳跃；仅 -quic-listen 非空时生效")
)

// serverTLSConfig 构建 TCP 服务端 TLS 配置（QUIC 在其上克隆换 ALPN）。
// MinVersion 故意不设，默认下限 TLS 1.2，旧客户端照常连；
// evo_test.go 有 TLS 1.2 回归验证。
func serverTLSConfig(getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{
		NextProtos:     []string{"http/1.1"},
		GetCertificate: getCert,
	}
}

// ---------- POST /evo（yamux over TLS） ----------

// bufferedConn 把 hijack 时 bufio 里已缓冲的字节接回连接前面，
// 客户端紧跟请求头发来的 yamux 帧不丢。
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func handleEvo(w http.ResponseWriter, r *http.Request) {
	// HTTP/3 POST /evo：回 200 后整条 h3 流交给 yamux（流经
	// h3StreamConn 适配成 net.Conn，见 h3.go）。
	if stream, ok := h3Stream(w, r); ok {
		serveYamux(stream)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	tuneTCPConn(client)
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		client.Close()
		return
	}
	var conn net.Conn = client
	if buf != nil && buf.Reader != nil && buf.Reader.Buffered() > 0 {
		conn = &bufferedConn{Conn: client, r: buf.Reader}
	}
	serveYamux(conn)
}

func yamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 15 * time.Second
	cfg.ConnectionWriteTimeout = 120 * time.Second // ping pong queued behind bulk must not kill session at 15+30s
	// 与客户端一致 4MiB 接收窗口（默认 256KiB 限 client→server
	// 单流吞吐，尤其高 RTT 时）。
	cfg.MaxStreamWindowSize = 16 << 20 // 与客户端一致，高 RTT 单流吞吐
	return cfg
}

func serveYamux(conn net.Conn) {
	session, err := yamux.Server(conn, yamuxConfig())
	if err != nil {
		conn.Close()
		return
	}
	defer session.Close()
	gate := newGameGate() // 本会话游戏优先：UDP 帧先发
	for {
		stream, err := session.AcceptStream()
		if err != nil {
			return
		}
		go handleNodeStream(stream, gate)
	}
}

// ---------- 流处理（yamux / QUIC 共用） ----------

// nodeStream 是 yamux.Stream 与 quic.Stream 的公共面。
type nodeStream interface {
	io.ReadWriter
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	Close() error
}

func handleNodeStream(stream nodeStream, gate *gameGate) {
	// 流头须尽快发完，防慢速占流
	stream.SetReadDeadline(time.Now().Add(30 * time.Second))
	head, err := mxevo.ReadStreamHeader(stream)
	if err != nil {
		stream.Close()
		return
	}
	stream.SetReadDeadline(time.Time{})
	switch head.Type {
	case mxevo.StreamTypeTCP:
		serveTCPStream(stream, head.Host, head.Port, gate)
	case mxevo.StreamTypeUDP:
		serveUDPFrames(stream, stream, gate)
	default:
		// auth 流只在 QUIC 连接建立时用；/evo 已由 HTTP 认证，
		// 会话内再来 type0 一律关流。
		stream.Close()
	}
}

func serveTCPStream(stream nodeStream, host string, port uint16, gate *gameGate) {
	target, err := dialTarget(host, strconv.Itoa(int(port)))
	if err != nil {
		stream.Write([]byte{1})
		stream.Close()
		return
	}
	defer target.Close()
	defer stream.Close()
	if _, err := stream.Write([]byte{0}); err != nil {
		return
	}
	done := make(chan struct{}, 1)
	go func() {
		relayCopy(target, stream)
		closeWrite(target)
		done <- struct{}{}
	}()
	// extra=classicGameGate: H3 game UDP comes in on POST /udp
	// (classic gate) while bulk rides this yamux session; pacing
	// must trigger on that UDP activity too, not only this
	// session's type-2 UDP frames.
	relayCopy(bulkWriterFor(stream, gate, classicGameGate), target)
	closeWriteStream(stream)
	waitRelay(done, 30*time.Second)
}

func closeWriteStream(s nodeStream) {
	if cw, ok := s.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite() // yamux 流
		return
	}
	s.Close() // QUIC 流：Close 即关写方向
}

// ---------- QUIC ----------

func quicServerTLSConfig(baseTLS *tls.Config) *tls.Config {
	tlsCfg := baseTLS.Clone()
	tlsCfg.NextProtos = []string{"px-evo"}
	// MinVersion 不设（QUIC 本身只用 TLS 1.3）。
	return tlsCfg
}

func quicServerConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams: true,
		MaxIdleTimeout:  5 * time.Minute,
		KeepAlivePeriod: 15 * time.Second,
		// Connection window well above one stream's: bulk on
		// the /evo stream must not eat the whole connection
		// window and flow-control-block game UDP frames on
		// the sibling /udp stream (same QUIC connection).
		InitialStreamReceiveWindow:     8 << 20, // 高 RTT(洛杉矶~200ms)256KiB 限单流~1MB/s 且突发流来不及自动扩窗
		MaxStreamReceiveWindow:         32 << 20,
		InitialConnectionReceiveWindow: 32 << 20, // bulk must not eat the whole window and block /udp game frames
		MaxConnectionReceiveWindow:     64 << 20,
	}
}

// startQUICListener 在 addr 上起一个混淆 QUIC 监听：UDP socket
// 经 mxevo.NewObfsPacketConn 包装（凭据取 NODE_USER/NODE_PASS
// 全局变量 nodeUser/nodePass）再交给 quic.Transport。包装层
// 隐藏 *net.UDPConn，quic-go 走通用 PacketConn 路径（无
// GSO/ECN/OOB），换取线缆无 QUIC 特征。
func startQUICListener(addr string, baseTLS *tls.Config) (*quic.Listener, error) {
	pc, err := listenPacketUDP(addr)
	if err != nil {
		return nil, err
	}
	// Same 4MiB socket buffers as H3/session sockets: QUIC
	// bursts overflow the default kernel UDP receive buffer
	// and dropped packets read as game-flow loss.
	if uc, ok := pc.(*net.UDPConn); ok {
		uc.SetReadBuffer(4 << 20)
		uc.SetWriteBuffer(4 << 20)
	}
	transport := &quic.Transport{
		Conn: mxevo.NewObfsPacketConn(pc, nodeUser, nodePass),
	}
	ln, err := transport.Listen(quicServerTLSConfig(baseTLS), quicServerConfig())
	if err != nil {
		pc.Close()
		return nil, err
	}
	return ln, nil
}

// parseQuicPortRange 解析 -quic-ports："30000-30099" 或单端口
// "30000"。范围上限 1000 个端口，防手误开几万个 socket。
func parseQuicPortRange(s string) (int, int, error) {
	parse := func(v string) (int, error) {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 1 || n > 65535 {
			return 0, fmt.Errorf("invalid port %q", strings.TrimSpace(v))
		}
		return n, nil
	}
	lo, hi, found := strings.Cut(strings.TrimSpace(s), "-")
	min, err := parse(lo)
	if err != nil {
		return 0, 0, err
	}
	max := min
	if found {
		if max, err = parse(hi); err != nil {
			return 0, 0, err
		}
	}
	if max < min {
		return 0, 0, fmt.Errorf("port range %d-%d reversed", min, max)
	}
	if max-min+1 > 1000 {
		return 0, 0, fmt.Errorf("port range %d-%d too wide (max 1000 ports)", min, max)
	}
	return min, max, nil
}

// startQUIC 启动全部 QUIC 监听：基础端口 -quic-listen + 跳跃
// 范围 -quic-ports 内每端口一个（host 沿用基础地址，跳过与基础
// 端口重合的），全部走混淆、共用 serveQUIC。单端口绑定失败只
// 警告不退出；全部失败才返回 error（调用方 fatal）。
// 调用前须确认 *quicListenAddr 非空（QUIC 总开关）。
func startQUIC(baseTLS *tls.Config) error {
	started := 0
	var firstErr error
	try := func(addr string) bool {
		ln, err := startQUICListener(addr, baseTLS)
		if err != nil {
			log.Printf("quic listen %s/udp failed: %v", addr, err)
			if firstErr == nil {
				firstErr = err
			}
			return false
		}
		started++
		go serveQUIC(ln)
		return true
	}

	baseOK := try(*quicListenAddr)
	hopNote := ""
	if strings.TrimSpace(*quicPorts) != "" {
		min, max, err := parseQuicPortRange(*quicPorts)
		host, portStr, splitErr := net.SplitHostPort(*quicListenAddr)
		switch {
		case err != nil:
			log.Printf("warning: -quic-ports %q invalid (%v), port hopping disabled", *quicPorts, err)
		case splitErr != nil:
			log.Printf("warning: cannot parse -quic-listen %q (%v), port hopping disabled", *quicListenAddr, splitErr)
		default:
			basePort, _ := strconv.Atoi(portStr)
			ok, total := 0, 0
			for p := min; p <= max; p++ {
				if p == basePort {
					continue
				}
				total++
				if try(net.JoinHostPort(host, strconv.Itoa(p))) {
					ok++
				}
			}
			hopNote = fmt.Sprintf(" + hop %d-%d/udp (%d/%d ports)", min, max, ok, total)
		}
	}
	if started == 0 {
		return fmt.Errorf("all quic listeners failed: %w", firstErr)
	}
	if baseOK {
		log.Printf("quic (px-evo, obfs) listening on %s/udp%s", *quicListenAddr, hopNote)
	} else {
		log.Printf("quic (px-evo, obfs) listening on hop ports only%s (base %s/udp failed)", hopNote, *quicListenAddr)
	}
	return nil
}

func serveQUIC(ln *quic.Listener) {
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			log.Printf("quic accept stopped: %v", err)
			return
		}
		ip := ""
		if host, _, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
			ip = host
		}
		if isBanned(ip) {
			conn.CloseWithError(0, "")
			continue
		}
		if !acquire() {
			conn.CloseWithError(0, "busy")
			continue
		}
		go func() {
			defer release()
			handleQUICConn(conn, ip)
		}()
	}
}

func handleQUICConn(conn *quic.Conn, ip string) {
	defer conn.CloseWithError(0, "")

	// datagram 通道先建好，未认证前收到的 datagram 直接丢弃。
	var authed atomic.Bool
	gate := newGameGate() // 本 QUIC 连接游戏优先 gate
	dgCh := newUDPChannel(nil)
	dgCh.game = gate
	dgCh.sendFrame = conn.SendDatagram
	defer dgCh.close()
	go dgCh.reapLoop()
	go func() {
		for {
			data, err := conn.ReceiveDatagram(context.Background())
			if err != nil {
				return
			}
			if !authed.Load() {
				continue // 未认证 datagram 丢弃
			}
			sid, host, targetIP, port, payload, err := parseUDPFrame(data)
			if err != nil {
				continue
			}
			dgCh.dispatchFrameTarget(sid, host, targetIP, port, payload)
		}
	}()

	// 第一条流必须是 auth 流，10s 内完成。
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	authStream, err := conn.AcceptStream(ctx)
	cancel()
	if err != nil {
		return
	}
	authStream.SetReadDeadline(time.Now().Add(10 * time.Second))
	head, err := mxevo.ReadStreamHeader(authStream)
	if err != nil || head.Type != mxevo.StreamTypeAuth {
		authStream.Close()
		return
	}
	if !checkCredentials(head.User, head.Pass) {
		recordAuthFail(ip)
		log.Printf("quic auth fail from %s", ip)
		authStream.Write([]byte{1})
		authStream.Close()
		// 等客户端读到状态字节并关流（上限 1s）再关连接，否则
		// CloseWithError 可能抢在流数据送达前把状态字节吞掉。
		authStream.SetReadDeadline(time.Now().Add(time.Second))
		io.Copy(io.Discard, io.LimitReader(authStream, 1024))
		return
	}
	// 先置 authed 再回包：客户端收到 0 立刻发 datagram 时不被误丢。
	authed.Store(true)
	authStream.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := authStream.Write([]byte{0}); err != nil {
		return
	}
	authStream.Close()

	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go handleNodeStream(stream, gate)
	}
}
