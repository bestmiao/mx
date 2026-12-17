package mxevo

import (
	"bytes"
	"crypto/sha256"
	"net"
	"sync"
	"testing"
	"time"
)

// ---------- 内存 PacketConn 对（沙箱 UDP 被拦时的替代） ----------

type memPacket struct {
	data []byte
	src  net.Addr
}

type memPacketConn struct {
	addr   net.Addr
	inbox  chan memPacket
	closed chan struct{}
	once   sync.Once
	peer   *memPacketConn

	mu        sync.Mutex
	rdeadline time.Time
}

func memPacketConnPair() (*memPacketConn, *memPacketConn) {
	a := &memPacketConn{
		addr:   &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 30000},
		inbox:  make(chan memPacket, 64),
		closed: make(chan struct{}),
	}
	b := &memPacketConn{
		addr:   &net.UDPAddr{IP: net.ParseIP("10.0.0.2"), Port: 40000},
		inbox:  make(chan memPacket, 64),
		closed: make(chan struct{}),
	}
	a.peer, b.peer = b, a
	return a, b
}

func (c *memPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	c.mu.Lock()
	dead := c.rdeadline
	c.mu.Unlock()
	var timeout <-chan time.Time
	if !dead.IsZero() {
		d := time.Until(dead)
		if d <= 0 {
			return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: errObfsTimeout{}}
		}
		timeout = time.After(d)
	}
	select {
	case pkt := <-c.inbox:
		return copy(b, pkt.data), pkt.src, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case <-timeout:
		return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: errObfsTimeout{}}
	}
}

type errObfsTimeout struct{}

func (errObfsTimeout) Error() string   { return "i/o timeout" }
func (errObfsTimeout) Timeout() bool   { return true }
func (errObfsTimeout) Temporary() bool { return true }

func (c *memPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	data := make([]byte, len(b))
	copy(data, b)
	select {
	case c.peer.inbox <- memPacket{data: data, src: c.addr}:
	case <-c.peer.closed:
		return 0, net.ErrClosed
	}
	return len(b), nil
}

func (c *memPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
func (c *memPacketConn) LocalAddr() net.Addr { return c.addr }
func (c *memPacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}
func (c *memPacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdeadline = t
	c.mu.Unlock()
	return nil
}
func (c *memPacketConn) SetWriteDeadline(time.Time) error { return nil }

// ---------- 测试 ----------

func TestObfsKey(t *testing.T) {
	want := sha256.Sum256([]byte("px-quic-obfs-v1\x00miao\x00secret"))
	if got := ObfsKey("miao", "secret"); got != want {
		t.Fatalf("ObfsKey = %x want %x", got, want)
	}
	if ObfsKey("miao", "secret") != ObfsKey("miao", "secret") {
		t.Fatal("ObfsKey not deterministic")
	}
	if ObfsKey("miao", "secret") == ObfsKey("miao", "other") {
		t.Fatal("ObfsKey insensitive to pass")
	}
	if ObfsKey("miao", "secret") == ObfsKey("other", "secret") {
		t.Fatal("ObfsKey insensitive to user")
	}
	// 分隔符防拼接歧义：("ab","c") 与 ("a","bc") 必须不同
	if ObfsKey("ab", "c") == ObfsKey("a", "bc") {
		t.Fatal("ObfsKey concatenation ambiguity")
	}
}

func TestObfsRoundTrip(t *testing.T) {
	rawA, rawB := memPacketConnPair()
	a := NewObfsPacketConn(rawA, "miao", "secret")
	b := NewObfsPacketConn(rawB, "miao", "secret")
	for _, size := range []int{0, 1, 31, 32, 33, 100, 1200, 1452} {
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(i*7 + size)
		}
		n, err := a.WriteTo(payload, rawB.LocalAddr())
		if err != nil {
			t.Fatalf("size %d WriteTo: %v", size, err)
		}
		if n != size {
			t.Fatalf("size %d WriteTo n=%d want %d (payload len, no salt)", size, n, size)
		}
		// 读缓冲恰为 payload 大小：1452 时线缆包 1460，验证
		// 包装层用更大临时缓冲、不截断。
		buf := make([]byte, size)
		m, src, err := b.ReadFrom(buf)
		if err != nil {
			t.Fatalf("size %d ReadFrom: %v", size, err)
		}
		if m != size || !bytes.Equal(buf, payload) {
			t.Fatalf("size %d roundtrip mismatch m=%d", size, m)
		}
		if src.String() != rawA.LocalAddr().String() {
			t.Fatalf("size %d src %v want %v", size, src, rawA.LocalAddr())
		}
	}
}

func TestObfsWireFormat(t *testing.T) {
	rawA, rawB := memPacketConnPair()
	a := NewObfsPacketConn(rawA, "miao", "secret")
	// 模拟 QUIC Initial 长头：首字节 0xc0 + version 等明文特征
	payload := append([]byte{0xc0, 0x00, 0x00, 0x00, 0x01}, bytes.Repeat([]byte("SNI-secret.example"), 4)...)
	var wires [][]byte
	for i := 0; i < 2; i++ {
		if _, err := a.WriteTo(payload, rawB.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		n, _, err := rawB.ReadFrom(buf) // 裸读线缆包
		if err != nil {
			t.Fatal(err)
		}
		if n != len(payload)+obfsSaltLen {
			t.Fatalf("wire len %d want %d", n, len(payload)+obfsSaltLen)
		}
		wire := append([]byte(nil), buf[:n]...)
		if bytes.Contains(wire, payload) || bytes.Contains(wire, []byte("secret.example")) {
			t.Fatal("wire packet leaks plaintext")
		}
		wires = append(wires, wire)
	}
	if bytes.Equal(wires[0], wires[1]) {
		t.Fatal("same payload produced identical wire packets (salt not random)")
	}
}

func TestObfsWrongKeyGarbage(t *testing.T) {
	rawA, rawB := memPacketConnPair()
	a := NewObfsPacketConn(rawA, "miao", "secret")
	b := NewObfsPacketConn(rawB, "miao", "wrongpass")
	payload := bytes.Repeat([]byte("quic-initial"), 16)
	if _, err := a.WriteTo(payload, rawB.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	n, _, err := b.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(payload) {
		t.Fatalf("n=%d want %d", n, len(payload))
	}
	if bytes.Equal(buf, payload) {
		t.Fatal("wrong key decoded payload correctly")
	}
}

func TestObfsShortPacketDiscarded(t *testing.T) {
	rawA, rawB := memPacketConnPair()
	a := NewObfsPacketConn(rawA, "miao", "secret")
	b := NewObfsPacketConn(rawB, "miao", "secret")
	// 先塞一个短于盐长的垃圾包，再发正常包：ReadFrom 应跳过垃圾
	if _, err := rawA.WriteTo([]byte{1, 2, 3}, rawB.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if _, err := rawA.WriteTo([]byte{}, rawB.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	payload := []byte("after-garbage")
	if _, err := a.WriteTo(payload, rawB.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, _, err := b.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("got %q want %q", buf[:n], payload)
	}
}

func TestObfsForwarding(t *testing.T) {
	rawA, rawB := memPacketConnPair()
	a := NewObfsPacketConn(rawA, "miao", "secret")
	b := NewObfsPacketConn(rawB, "miao", "secret")
	if a.LocalAddr().String() != rawA.LocalAddr().String() {
		t.Fatal("LocalAddr not forwarded")
	}
	// 底层不支持 SetReadBuffer 时静默成功（quic-go 忽略错误）
	if s, ok := a.(interface{ SetReadBuffer(int) error }); !ok || s.SetReadBuffer(1<<20) != nil {
		t.Fatal("SetReadBuffer missing or errored")
	}
	if s, ok := a.(interface{ SetWriteBuffer(int) error }); !ok || s.SetWriteBuffer(1<<20) != nil {
		t.Fatal("SetWriteBuffer missing or errored")
	}
	// 不得暴露 OOB 数据面方法，否则 quic-go 绕过混淆
	if _, ok := a.(interface {
		ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
	}); ok {
		t.Fatal("obfs conn exposes ReadMsgUDP (OOB bypass)")
	}
	// 读超时转发
	b.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, _, err := b.ReadFrom(make([]byte, 64)); err == nil {
		t.Fatal("ReadFrom past deadline succeeded")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("ReadFrom deadline err = %v, want timeout", err)
	}
	b.SetReadDeadline(time.Time{})
	// Close 后写报错
	a.Close()
	if _, err := a.WriteTo([]byte("x"), rawB.LocalAddr()); err == nil {
		t.Fatal("WriteTo after Close succeeded")
	}
}
