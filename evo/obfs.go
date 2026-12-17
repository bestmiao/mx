package mxevo

// QUIC 混淆（Salamander 式，规格见 QUIC-OBFS-SPEC.md）：
//
//   - key = SHA256("px-quic-obfs-v1\x00" + user + "\x00" + pass)
//   - 每包：salt[8] 随机 + XOR(payload, keystream)，
//     keystream 块 i = SHA256(key || salt || uint32be(i))，拼接截断。
//
// 线缆上无 QUIC 长头、无 SNI、无 ALPN，整包随机；错密码/明文 QUIC
// 探针解出垃圾，QUIC 栈静默丢弃，服务端无回应（防主动探测）。
// 混淆只防特征识别/主动探测，保密靠内层 TLS 1.3。
// 认证流 type0 不变，位于混淆层内。

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"
)

// QUIC 端口跳跃范围（固定）：服务端在范围内每端口起一个混淆
// QUIC 监听，客户端每次建会话随机挑一个与基础端口竞速拨号。
const (
	QuicHopPortMin = 30000
	QuicHopPortMax = 30099
)

const obfsSaltLen = 8

// ObfsKey 由节点账号密码派生混淆密钥（供测试与两端共用）。
func ObfsKey(user, pass string) [32]byte {
	h := sha256.New()
	h.Write([]byte("px-quic-obfs-v1\x00"))
	h.Write([]byte(user))
	h.Write([]byte{0})
	h.Write([]byte(pass))
	var key [32]byte
	copy(key[:], h.Sum(nil))
	return key
}

// obfsXOR 用 key+salt 的 keystream 异或 src 写到 dst（可原地，
// dst 与 src 同一底层数组）。块 i = SHA256(key || salt || uint32be(i))。
func obfsXOR(key *[32]byte, salt, dst, src []byte) {
	var in [32 + obfsSaltLen + 4]byte
	copy(in[:32], key[:])
	copy(in[32:32+obfsSaltLen], salt)
	for off := 0; off < len(src); {
		binary.BigEndian.PutUint32(in[32+obfsSaltLen:], uint32(off/32))
		block := sha256.Sum256(in[:])
		n := min(32, len(src)-off)
		for j := 0; j < n; j++ {
			dst[off+j] = src[off+j] ^ block[j]
		}
		off += n
	}
}

// obfsPacketConn 包装 net.PacketConn 做混淆收发。
//
// 注意：故意不用结构体嵌入 net.PacketConn。嵌入会把底层
// *net.UDPConn 的 ReadMsgUDP/WriteMsgUDP/SyscallConn 等方法提升
// 出来，quic-go 探测到 OOBCapablePacketConn 后走 OOB 数据面，
// 绕过混淆。这里只显式实现 net.PacketConn，外加
// SetReadBuffer/SetWriteBuffer 转发（quic-go 用它调 socket 缓冲，
// 不涉及数据面）；代价是无 GSO/ECN/OOB，走通用 PacketConn 路径。
type obfsPacketConn struct {
	pc  net.PacketConn
	key [32]byte
}

// NewObfsPacketConn 把 pc 包装成混淆 PacketConn：WriteTo 加盐
// 异或，ReadFrom 去盐还原（短于盐长的包丢弃继续读）。
func NewObfsPacketConn(pc net.PacketConn, user, pass string) net.PacketConn {
	return &obfsPacketConn{pc: pc, key: ObfsKey(user, pass)}
}

func (c *obfsPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	buf := make([]byte, obfsSaltLen+len(p))
	if _, err := rand.Read(buf[:obfsSaltLen]); err != nil {
		return 0, err
	}
	obfsXOR(&c.key, buf[:obfsSaltLen], buf[obfsSaltLen:], p)
	n, err := c.pc.WriteTo(buf, addr)
	if err != nil {
		return 0, err
	}
	if n != len(buf) {
		return 0, io.ErrShortWrite
	}
	// 按 PacketConn 契约回报 payload 长度（不含盐）。
	return len(p), nil
}

func (c *obfsPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		// 线缆包比 payload 多 8 字节盐：必须读进更大的临时缓冲，
		// 直接读进 b 会截断尾部（quic-go 读缓冲 1452，混淆后
		// 满包 1460）。超限的垃圾包被底层截断、解出垃圾，QUIC
		// 栈自会丢弃。
		tmp := getObfsBuf(len(b) + obfsSaltLen)
		n, addr, err := c.pc.ReadFrom(tmp)
		if err != nil {
			putObfsBuf(tmp)
			return 0, addr, err
		}
		if n < obfsSaltLen {
			putObfsBuf(tmp)
			continue // 短包丢弃，继续读下一包
		}
		payload := tmp[obfsSaltLen:n]
		obfsXOR(&c.key, tmp[:obfsSaltLen], payload, payload)
		m := copy(b, payload)
		putObfsBuf(tmp)
		return m, addr, nil
	}
}

func (c *obfsPacketConn) Close() error                  { return c.pc.Close() }
func (c *obfsPacketConn) LocalAddr() net.Addr           { return c.pc.LocalAddr() }
func (c *obfsPacketConn) SetDeadline(t time.Time) error { return c.pc.SetDeadline(t) }
func (c *obfsPacketConn) SetReadDeadline(t time.Time) error {
	return c.pc.SetReadDeadline(t)
}
func (c *obfsPacketConn) SetWriteDeadline(t time.Time) error {
	return c.pc.SetWriteDeadline(t)
}

// SetReadBuffer/SetWriteBuffer 转发给底层（*net.UDPConn 支持）；
// 底层不支持时静默成功，quic-go 本就忽略其错误。
func (c *obfsPacketConn) SetReadBuffer(n int) error {
	if s, ok := c.pc.(interface{ SetReadBuffer(int) error }); ok {
		return s.SetReadBuffer(n)
	}
	return nil
}

func (c *obfsPacketConn) SetWriteBuffer(n int) error {
	if s, ok := c.pc.(interface{ SetWriteBuffer(int) error }); ok {
		return s.SetWriteBuffer(n)
	}
	return nil
}

// ReadFrom 临时缓冲池：2048 覆盖 quic-go 满包 1452+8；更大的
// 读缓冲（非常规调用方）走一次性分配。
var obfsBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048)
		return &b
	},
}

func getObfsBuf(n int) []byte {
	if n > 2048 {
		return make([]byte, n)
	}
	bp := obfsBufPool.Get().(*[]byte)
	return (*bp)[:n]
}

func putObfsBuf(b []byte) {
	if cap(b) != 2048 {
		return
	}
	b = b[:cap(b)]
	obfsBufPool.Put(&b)
}
