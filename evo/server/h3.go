package main

// 真 HTTP/3 服务端（-h3-listen 非空且 evo 开启时启动，空=关）：
//
//   - 明文 UDP socket 上跑标准 HTTP/3（ALPN "h3"），与 TCP 443
//     共用同一 handler、同一证书（GetCertificate 热加载照常）：
//     未认证/错密码看到的仍是 Home Media Center 伪装站（/ 回
//     200 登录页、其他路径 nginx 样式 404），防爆破/报到信任
//     口径与 TCP 完全一致，探测者只会觉得这是个支持 h3 的
//     家庭影音站；
//   - 带正确认证的 CONNECT / POST /udp / POST /evo 与 TCP 版
//     同语义：回 200 后整条 h3 流转为隧道（DATA 帧承载字节流，
//     见 h3Stream），分别 raw relay / UDP 帧 / yamux；
//   - h3 启用时 handler 入口给响应加 Alt-Svc 头宣告 h3 端口
//     （见 setAltSvcHeader），浏览器/客户端可自动升级到 h3。
//
// 与混淆 QUIC（px-evo ALPN、跳跃端口）的分工：h3 占 HTTPS
// 端口的 UDP（如 443/UDP），是"真网站"面；混淆 QUIC 让出该
// 端口、只留跳跃段（安装脚本传参保证），两者互不抢 socket。

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/quic-go/quic-go/http3"
)

var h3ListenAddr = flag.String("h3-listen", "", "HTTP/3 监听地址（如 :443），空字符串关闭 HTTP/3；仅 evo 开启时生效")

// newH3Server 构建 HTTP/3 服务端：handler 与 TCP 共用，TLS 在
// 基础配置上克隆换 ALPN "h3"（ConfigureTLSConfig），QUIC 参数
// 与混淆 QUIC 一致（quicServerConfig：datagram 开、空闲 5 分钟、
// keepalive 30s）。单独成函数便于测试注入内存 PacketConn。
func newH3Server(baseTLS *tls.Config) *http3.Server {
	return &http3.Server{
		Addr:       *h3ListenAddr,
		Handler:    http.HandlerFunc(handler),
		TLSConfig:  http3.ConfigureTLSConfig(baseTLS),
		QUICConfig: quicServerConfig(),
	}
}

// startH3 在 -h3-listen 上起明文 UDP socket 并后台 Serve。
// 绑定失败同步返回 error（调用方 fatal，与 QUIC 全部监听失败
// 一致）；Serve 之后出错只打日志，不拖垮 TCP 服务。
func startH3(baseTLS *tls.Config) error {
	pc, err := net.ListenPacket("udp", *h3ListenAddr)
	if err != nil {
		return err
	}
	// 与 UDP session socket 一致放大收发缓冲：h3 是整站流量入口，
	// 默认缓冲在突发下丢包会拖慢全部流。
	if uc, ok := pc.(*net.UDPConn); ok {
		uc.SetReadBuffer(1 << 20)
		uc.SetWriteBuffer(1 << 20)
	}
	srv := newH3Server(baseTLS)
	go func() {
		if err := srv.Serve(pc); err != nil {
			log.Printf("http3 server stopped: %v", err)
		}
	}()
	log.Printf("http3 listening on %s/udp", *h3ListenAddr)
	return nil
}

// altSvcValue 按 -h3-listen 的端口拼 Alt-Svc 宣告值；h3 未启用
// （evo 关或 -h3-listen 空）或端口解析不出时返回空（不宣告）。
func altSvcValue() string {
	if !*evoEnabled || *h3ListenAddr == "" {
		return ""
	}
	_, portStr, err := net.SplitHostPort(*h3ListenAddr)
	if err != nil {
		return ""
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		// 服务名写法（如 :https）：解析成数字再宣告
		if port, err = net.LookupPort("udp", portStr); err != nil {
			return ""
		}
	}
	if port < 1 || port > 65535 {
		return ""
	}
	return fmt.Sprintf(`h3=":%d"; ma=2592000`, port)
}

// setAltSvcHeader 在 handler 入口统一给响应加 Alt-Svc（h3 启用
// 时）：伪装站、/ping、407、错误页都带，与真支持 h3 的站点
// 行为一致。TCP hijack 的原始状态行（CONNECT/udp/evo 隧道）
// 不经 Header 写出、不带此头——隧道已建立，宣告无意义。
func setAltSvcHeader(w http.ResponseWriter) {
	if v := altSvcValue(); v != "" {
		w.Header().Set("Alt-Svc", v)
	}
}

// h3StreamConn 把 http3.Stream 适配成 net.Conn：yamux 需要
// net.Conn（Stream 只有 Read/Write/Close/deadline，没有
// LocalAddr/RemoteAddr）。Read/deadline 直接透传 Stream
// （DATA 帧的组帧/解帧由 http3 层完成，上层看到纯字节流）。
//
// 写方向需要同步：http3.Stream 的帧状态无锁，Write 与 Close
// 并发会 data race（quic 层也明说 Close 不得与 Write 并发、
// 不得在 CancelWrite 后调用）。故：
//   - Write 与 CloseWrite（优雅 FIN，CONNECT relay 半关用）
//     用 mu 串行；
//   - Close 是隧道拆除（yamux 会话关、UDP 通道关、CONNECT
//     relay 收尾）：CancelRead 放弃读方向（否则读循环可能一直
//     挂着），写方向用 CancelWrite 立即打断可能阻塞在流控上
//     的 Write，不等 mu（CONNECT relay 的 Write 无 deadline，
//     等 mu 可能永久挂住 handler）；
//   - state 原子状态机保证 FIN 与 RESET 只发其一：已优雅 FIN
//     后 Close 不再 CancelWrite（那会作废已排队数据的可靠
//     送达），已 RESET 后 CloseWrite 不再调 Stream.Close。
type h3StreamConn struct {
	*http3.Stream
	localAddr  net.Addr
	remoteAddr net.Addr

	mu    sync.Mutex // 串行 Write 与 CloseWrite
	state atomic.Int32
}

const (
	h3WriteOpen      = iota // 写方向开
	h3WriteFIN              // 已优雅关写（FIN）
	h3WriteCancelled        // 已拆除（RESET）
)

func (c *h3StreamConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *h3StreamConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *h3StreamConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.Load() != h3WriteOpen {
		return 0, net.ErrClosed
	}
	return c.Stream.Write(b)
}

// CloseWrite 优雅关写方向（FIN）：等在途 Write 完成再关，
// 已关/已拆除时无操作。
func (c *h3StreamConn) CloseWrite() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.CompareAndSwap(h3WriteOpen, h3WriteFIN) {
		return nil
	}
	return c.Stream.Close()
}

// Close 拆除整条流：CancelRead 打断读循环，写方向未优雅关闭
// 时 CancelWrite 打断在途 Write 并 RESET；已 FIN 则不动写方向
// （保已排队数据可靠送达）。
func (c *h3StreamConn) Close() error {
	c.Stream.CancelRead(0)
	if c.state.CompareAndSwap(h3WriteOpen, h3WriteCancelled) {
		c.Stream.CancelWrite(0)
	}
	return nil
}

// h3Stream 判定当前请求是否走 HTTP/3：是则回 200 并 Flush
// （响应头以 HEADERS 帧发出，不写 HTTP/1.1 状态行），返回可
// 直接当字节流用的流连接；不是（TCP 请求）返回 false，调用方
// 走原 hijack 路径。调用前不得写过响应 body（HTTPStream 会
// panic），三处隧道入口都满足。
func h3Stream(w http.ResponseWriter, r *http.Request) (*h3StreamConn, bool) {
	hs, ok := w.(http3.HTTPStreamer)
	if !ok {
		return nil, false
	}
	w.WriteHeader(http.StatusOK)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	conn := &h3StreamConn{
		Stream:     hs.HTTPStream(),
		localAddr:  &net.UDPAddr{},
		remoteAddr: &net.UDPAddr{},
	}
	if ua, err := net.ResolveUDPAddr("udp", r.RemoteAddr); err == nil {
		conn.remoteAddr = ua
	}
	return conn, true
}

// 编译期确认适配器满足各隧道入口的接口面：yamux 的 net.Conn、
// UDP 帧通道的 udpFrameConn、CONNECT relay 的 CloseWrite。
var (
	_ net.Conn     = (*h3StreamConn)(nil)
	_ udpFrameConn = (*h3StreamConn)(nil)
	_ interface {
		CloseWrite() error
	} = (*h3StreamConn)(nil)
)
