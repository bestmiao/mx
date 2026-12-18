package vless

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// SSRF: every special-purpose range is blocked, public unicast is not.
func TestBlockedTargetIPs(t *testing.T) {
	blocked := []string{
		"0.0.0.1", "0.255.255.255", // 0/8
		"10.0.0.1", "100.64.0.1", "100.127.255.254", // private + CGNAT
		"127.0.0.1", "169.254.1.1", "172.16.0.1", "172.31.255.255",
		"192.0.0.1", "192.0.2.1", "192.31.196.1", "192.52.193.1",
		"192.88.99.1", "192.168.1.1", "192.175.48.1",
		"198.18.0.1", "198.19.255.255", // benchmarking /15
		"198.51.100.1", "203.0.113.1", // documentation
		"224.0.0.1", "239.255.255.255", // multicast
		"240.0.0.1", "255.255.255.255", // reserved /4
		"::", "::1", "64:ff9b::a00:1", "64:ff9b:1::1", "100::1",
		"2001::1", "2001:2::1", "2001:db8::1", "2001:10::1",
		"2001:20::1", "2002:0a00:1::1", "3fff::1", "5f00::1",
		"fc00::1", "fd00::1", "fe80::1", "fec0::1", "ff02::1",
		"::ffff:10.0.0.1", "::ffff:127.0.0.1", "::ffff:198.18.0.1", // v4-mapped
	}
	for _, s := range blocked {
		if !isBlockedTargetIP(net.ParseIP(s)) {
			t.Errorf("%s not blocked", s)
		}
	}
	allowed := []string{
		"8.8.8.8", "1.1.1.1", "198.20.0.1", "192.0.3.1",
		"223.255.255.255", "100.63.255.255", "100.128.0.1",
		"2606:4700:4700::1111", "2001:4860:4860::8888",
	}
	for _, s := range allowed {
		if isBlockedTargetIP(net.ParseIP(s)) {
			t.Errorf("%s wrongly blocked", s)
		}
	}
	// resolveTarget applies the same policy to literal targets.
	srv := NewServer(ServerConfig{AllowPrivate: false})
	for _, target := range []string{"0.0.0.1:80", "198.18.0.1:80", "[ff02::1]:80", "[fec0::1]:80"} {
		if _, err := srv.resolveTarget(target); err == nil {
			t.Errorf("resolveTarget(%s) allowed", target)
		}
	}
	if _, err := srv.resolveTarget("8.8.8.8:53"); err != nil {
		t.Errorf("resolveTarget(public) = %v", err)
	}
}

// ShortIDs: empty list refuses to start; explicit "" still works.
func TestStartRequiresShortIDs(t *testing.T) {
	priv, _ := GenerateRealityKeypair()
	base := ServerConfig{
		ListenAddr: "127.0.0.1:0",
		UUIDs:      []string{GenerateUUID().String()},
		PrivateKey: priv,
	}
	if err := NewServer(base).Start(); err == nil {
		t.Fatal("Start with no ShortIDs succeeded")
	}
	base.ShortIDs = []string{""}
	srv := NewServer(base)
	if err := srv.Start(); err != nil {
		t.Fatalf("Start with explicit empty short ID: %v", err)
	}
	srv.Close()
}

// ReplayCache: capped with oldest-first eviction, expiry pruned
// from the queue front without scanning, expired tokens reusable.
func TestReplayCacheCapAndExpiry(t *testing.T) {
	rc := NewReplayCache()
	rc.max = 3
	now := time.Now()
	rc.now = func() time.Time { return now }
	token := func(i int) []byte {
		b := make([]byte, 32)
		b[0] = byte(i)
		return b
	}
	for i := 0; i < 5; i++ {
		if err := rc.Check(token(i), now); err != nil {
			t.Fatalf("check %d: %v", i, err)
		}
	}
	if len(rc.seen) > 3 {
		t.Fatalf("cache size %d exceeds cap 3", len(rc.seen))
	}
	// Newest still replay-protected; oldest was evicted.
	if err := rc.Check(token(4), now); err != ErrReplay {
		t.Fatalf("newest replay err = %v", err)
	}
	if err := rc.Check(token(0), now); err != nil {
		t.Fatalf("evicted oldest recheck: %v", err)
	}
	// After the window, entries expire and the same token bytes
	// with a fresh timestamp are accepted again.
	now = now.Add(3 * rc.window)
	if err := rc.Check(token(4), now); err != nil {
		t.Fatalf("expired token recheck: %v", err)
	}
	if len(rc.seen) != 1 {
		t.Fatalf("expired entries not pruned, size %d", len(rc.seen))
	}
}

// Unauthenticated cap: excess connections close immediately, and an
// authenticated relay releases its slot for the next client.
func TestUnauthConnCap(t *testing.T) {
	env := startTestServer(t, func(c *ServerConfig) {
		c.MaxUnauthConns = 1
		c.HandshakeTimeout = 10 * time.Second
	})
	addr := env.server.Addr().String()

	// One idle prober occupies the only unauthenticated slot.
	idle, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	// Give the server a moment to take the slot.
	time.Sleep(200 * time.Millisecond)

	// The next connection is closed at once, not spliced/queued.
	excess, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer excess.Close()
	excess.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := excess.Read(make([]byte, 1)); err == nil {
		t.Fatal("excess unauthenticated connection was not closed")
	}

	// Free the slot; a real client authenticates and, while its
	// relay stays open, a second client still gets in (the slot
	// was released on authentication).
	idle.Close()
	time.Sleep(200 * time.Millisecond)
	echo := echoTCP(t)
	client := NewClient(env.cfg)
	defer client.Close()
	conn1, err := client.Dial(echo)
	if err != nil {
		t.Fatalf("dial after slot freed: %v", err)
	}
	defer conn1.Close()
	echoRoundtrip(t, conn1, "one")
	conn2, err := client.Dial(echo)
	if err != nil {
		t.Fatalf("second dial while first relay open: %v", err)
	}
	defer conn2.Close()
	echoRoundtrip(t, conn2, "two")
}

// Splice idle timeout: silence in both directions tears the splice
// down; activity in one direction alone keeps it alive.
func TestSpliceIdleTimeout(t *testing.T) {
	// Dest that holds the connection and can be told to send.
	destLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer destLn.Close()
	destConns := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := destLn.Accept()
			if err != nil {
				return
			}
			destConns <- c
		}
	}()

	// Client side as a real TCP pair.
	clientLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer clientLn.Close()
	newPair := func() (client, serverSide net.Conn) {
		accepted := make(chan net.Conn, 1)
		go func() {
			c, _ := clientLn.Accept()
			accepted <- c
		}()
		client, err = net.Dial("tcp", clientLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return client, <-accepted
	}

	// Case 1: fully idle splice dies at the idle timeout.
	client, serverSide := newPair()
	go spliceToDest(serverSide, nil, destLn.Addr().String(), 5*time.Second, 300*time.Millisecond)
	dest := <-destConns
	defer dest.Close()
	client.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("idle splice not torn down")
	}
	if d := time.Since(start); d < 250*time.Millisecond {
		t.Fatalf("splice torn down too early (%v)", d)
	}
	client.Close()
	serverSide.Close()

	// Case 2: dest sends periodically, client silent far longer
	// than the idle window: splice must survive, then die once
	// the sending stops.
	client, serverSide = newPair()
	defer client.Close()
	defer serverSide.Close()
	go spliceToDest(serverSide, nil, destLn.Addr().String(), 5*time.Second, 300*time.Millisecond)
	dest = <-destConns
	defer dest.Close()
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := dest.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	client.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64)
	got := 0
	deadline := time.Now().Add(900 * time.Millisecond) // 3x idle window
	for time.Now().Before(deadline) {
		n, err := client.Read(buf)
		if err != nil {
			t.Fatalf("active splice torn down after %d bytes: %v", got, err)
		}
		got += n
	}
	close(stop)
	// Drain remaining bytes, then expect teardown.
	for {
		if _, err := client.Read(buf); err != nil {
			break
		}
	}
}

// XUDP: a domain target resolves once per TTL, not per packet.
func TestXUDPResolvesTargetOnce(t *testing.T) {
	var lookups atomic.Int32
	env := startTestServer(t, func(c *ServerConfig) {
		c.AllowPrivate = false
		c.lookupIP = func(host string) ([]net.IP, error) {
			lookups.Add(1)
			if host != "dns.example.test" {
				return nil, fmt.Errorf("unexpected lookup %s", host)
			}
			return []net.IP{net.ParseIP("8.8.8.8")}, nil
		}
		c.listenUDP = func() (net.PacketConn, error) {
			return newFakePacketConn(), nil
		}
	})
	client := NewClient(env.cfg)
	defer client.Close()
	u, err := client.DialUDP("dns.example.test:53")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	for i := 0; i < 5; i++ {
		if err := u.Send([]byte(fmt.Sprintf("q%d", i))); err != nil {
			t.Fatal(err)
		}
		u.SetReadDeadline(time.Now().Add(5 * time.Second))
		payload, source, err := u.RecvFrom()
		if err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		if string(payload) != fmt.Sprintf("echo:q%d", i) || source != "8.8.8.8:53" {
			t.Fatalf("packet %d reply %q from %s", i, payload, source)
		}
	}
	if n := lookups.Load(); n != 1 {
		t.Fatalf("DNS lookups = %d for 5 packets, want 1", n)
	}
}

// Target cache unit behaviour: TTL expiry re-resolves, invalidate
// forces re-resolution, failures are not cached.
func TestUDPTargetCache(t *testing.T) {
	var lookups atomic.Int32
	srv := NewServer(ServerConfig{lookupIP: func(host string) ([]net.IP, error) {
		lookups.Add(1)
		return []net.IP{net.ParseIP("8.8.4.4")}, nil
	}})
	cache := newUDPTargetCache()
	now := time.Now()
	cache.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		addr, err := cache.resolve(srv, "dns.example.test:53")
		if err != nil || addr.String() != "8.8.4.4:53" {
			t.Fatalf("resolve %d = %v %v", i, addr, err)
		}
	}
	if lookups.Load() != 1 {
		t.Fatalf("lookups = %d, want 1", lookups.Load())
	}
	now = now.Add(udpTargetCacheTTL + time.Second)
	if _, err := cache.resolve(srv, "dns.example.test:53"); err != nil {
		t.Fatal(err)
	}
	if lookups.Load() != 2 {
		t.Fatalf("lookups after TTL = %d, want 2", lookups.Load())
	}
	cache.invalidate("dns.example.test:53")
	if _, err := cache.resolve(srv, "dns.example.test:53"); err != nil {
		t.Fatal(err)
	}
	if lookups.Load() != 3 {
		t.Fatalf("lookups after invalidate = %d, want 3", lookups.Load())
	}
	// Failures are briefly negative-cached as well.
	bad := NewServer(ServerConfig{lookupIP: func(host string) ([]net.IP, error) {
		lookups.Add(1)
		return nil, fmt.Errorf("no such host")
	}})
	for i := 0; i < 3; i++ {
		if _, err := cache.resolve(bad, "missing.example.test:53"); err == nil {
			t.Fatal("missing target resolved")
		}
	}
	if lookups.Load() != 4 {
		t.Fatalf("lookups with negative cache = %d, want 4", lookups.Load())
	}
	now = now.Add(udpTargetNegativeTTL + time.Second)
	if _, err := cache.resolve(bad, "missing.example.test:53"); err == nil {
		t.Fatal("missing target resolved after negative TTL")
	}
	if lookups.Load() != 5 {
		t.Fatalf("lookups after negative TTL = %d, want 5", lookups.Load())
	}
}

// brokenStream serves one prebuilt frame on Read (then blocks
// until closed) and fails every Write, simulating a dead
// association stream whose replies cannot be delivered.
type brokenStream struct {
	frame  []byte
	closed chan struct{}
}

func (b *brokenStream) Read(p []byte) (int, error) {
	if len(b.frame) > 0 {
		n := copy(p, b.frame)
		b.frame = b.frame[n:]
		return n, nil
	}
	<-b.closed
	return 0, io.EOF
}
func (b *brokenStream) Write([]byte) (int, error) {
	return 0, errors.New("stream broken")
}
func (b *brokenStream) Close() error {
	select {
	case <-b.closed:
	default:
		close(b.closed)
	}
	return nil
}
func (b *brokenStream) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (b *brokenStream) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (b *brokenStream) SetDeadline(time.Time) error      { return nil }
func (b *brokenStream) SetReadDeadline(time.Time) error  { return nil }
func (b *brokenStream) SetWriteDeadline(time.Time) error { return nil }

func udpFrame(t *testing.T, id *[8]byte, target string, payload []byte) []byte {
	t.Helper()
	addr, err := encodeAddr(target)
	if err != nil {
		t.Fatal(err)
	}
	var frame bytes.Buffer
	if id != nil {
		frame.Write(id[:])
	}
	frame.Write(addr)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(payload)))
	frame.Write(lb[:])
	frame.Write(payload)
	return frame.Bytes()
}

// A reply write failure (association stream died mid-rotation)
// must NOT kill the XUDP session: it lives in the server
// registry so the next association reuses the same upstream
// socket and NAT mapping. Only idle expiry closes it.
func TestXUDPWriteFrameFailureKeepsSession(t *testing.T) {
	fake := newFakePacketConn()
	srv := NewServer(ServerConfig{
		AllowPrivate: true,
		listenUDP:    func() (net.PacketConn, error) { return fake, nil },
	})
	id := [8]byte{1, 2, 3}
	stream := &brokenStream{
		frame:  udpFrame(t, &id, "8.8.8.8:53", []byte("q")),
		closed: make(chan struct{}),
	}
	done := make(chan struct{})
	go func() {
		srv.muxXUDPAssoc(stream)
		close(done)
	}()
	// Session registers and survives the failed reply write.
	deadline := time.Now().Add(5 * time.Second)
	for {
		srv.xudpMu.Lock()
		_, ok := srv.xudpSessions[id]
		srv.xudpMu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("session never registered")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-fake.closed:
		t.Fatal("session socket closed on write failure; NAT mapping would break")
	case <-time.After(300 * time.Millisecond):
	}
	stream.Close()
	<-done
	// Association ending also leaves the session for the next
	// association (rotation); idle expiry is the only cleanup.
	srv.xudpMu.Lock()
	_, ok := srv.xudpSessions[id]
	srv.xudpMu.Unlock()
	if !ok {
		t.Fatal("session removed when association ended")
	}
	fake.Close()
}

func TestLegacyUDPWriteFrameFailureClosesUpstream(t *testing.T) {
	fake := newFakePacketConn()
	srv := NewServer(ServerConfig{
		AllowPrivate: true,
		dialUDP:      func(string) (net.Conn, error) { return fake, nil },
	})
	stream := &brokenStream{
		frame:  udpFrame(t, nil, "8.8.8.8:53", []byte("q")),
		closed: make(chan struct{}),
	}
	done := make(chan struct{})
	go func() {
		srv.muxUDPAssoc(stream)
		close(done)
	}()
	select {
	case <-fake.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream socket not closed after writeFrame failure")
	}
	stream.Close()
	<-done
}
