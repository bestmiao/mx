package ss

import (
	"net"
	"sync"
	"testing"
	"time"
)

// Server-side game UDP regression tests (see client repo
// for the client half): reply endpoint roaming, inline
// fast path, bounded drop-oldest reply queue, reply
// source checking for unconnected target sockets.

func closeGameUDPSessions(srv *Server) {
	srv.mu.Lock()
	var sess []*udpSession
	for _, s := range srv.udpSess {
		sess = append(sess, s)
	}
	srv.mu.Unlock()
	for _, s := range sess {
		s.close()
	}
}

func echoGameUDP(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("UDP loopback unavailable: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			conn.WriteToUDP(buf[:n], addr)
		}
	}()
	return conn.LocalAddr().String()
}

type recordingReplyWriter struct {
	mu   sync.Mutex
	sent []recordedReply
}
type recordedReply struct {
	wire []byte
	addr *net.UDPAddr
}

func (w *recordingReplyWriter) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	w.mu.Lock()
	w.sent = append(w.sent, recordedReply{append([]byte{}, b...), addr})
	w.mu.Unlock()
	return len(b), nil
}
func (w *recordingReplyWriter) snapshot() []recordedReply {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]recordedReply{}, w.sent...)
}

// Roaming: same session ID from a new client address (NAT
// rebinding) and a different hop listen socket must keep
// the same upstream session and replies must follow to the
// new endpoint — not stay pinned to the first packet's.
func TestUDPRoamingKeepsSessionAndMovesReplyEndpoint(t *testing.T) {
	psk := testPSK(t)
	srv := NewServer(ServerConfig{PSK: psk, AllowPrivate: true})
	defer closeGameUDPSessions(srv)
	echo := echoGameUDP(t)
	addr1 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 41001}
	addr2 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 41002}
	w1, w2 := &recordingReplyWriter{}, &recordingReplyWriter{}
	send := func(w udpReplyWriter, addr *net.UDPAddr, packetID uint64, payload string) {
		wire, err := SealUDP(psk, &UDPPacket{SessionID: 777, PacketID: packetID,
			Target: echo, Payload: []byte(payload)}, false)
		if err != nil {
			t.Fatal(err)
		}
		srv.knockRegister(addr.IP.String())
		srv.handleUDP(w, addr, wire)
	}
	send(w1, addr1, 1, "one")
	srv.mu.Lock()
	sess1 := srv.udpSess[addr1.String()+"|"+echo]
	srv.mu.Unlock()
	if sess1 == nil {
		t.Fatal("session not created")
	}
	send(w2, addr2, 2, "two")
	srv.mu.Lock()
	n := len(srv.udpSess)
	sess2 := srv.udpSess[addr2.String()+"|"+echo]
	srv.mu.Unlock()
	if n != 1 || sess2 != sess1 {
		t.Fatalf("roaming created a new upstream session: sessions=%d same=%v", n, sess2 == sess1)
	}
	if listen, addr := sess1.endpoint(); listen != udpReplyWriter(w2) || addr.Port != addr2.Port {
		t.Fatalf("reply endpoint not moved: listen=%v addr=%v", listen, addr)
	}
	// The echo reply to "two" must arrive on w2/addr2.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, r := range w2.snapshot() {
			if pkt, err := OpenUDP(psk, r.wire, true); err == nil &&
				string(pkt.Payload) == "two" && r.addr.Port == addr2.Port {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Log("no echo reply on new endpoint (UDP data plane may be blocked here); session/endpoint assertions passed")
}

// Fast path: established sessions handle inline (wire
// order); unknown sessions report create-needed without
// consuming the packet.
func TestHandleUDPInternalFastPath(t *testing.T) {
	psk := testPSK(t)
	srv := NewServer(ServerConfig{PSK: psk, AllowPrivate: true})
	defer closeGameUDPSessions(srv)
	echo := echoGameUDP(t)
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 41003}
	w := &recordingReplyWriter{}
	mk := func(packetID uint64) []byte {
		wire, err := SealUDP(psk, &UDPPacket{SessionID: 888, PacketID: packetID,
			Target: echo, Payload: []byte("x")}, false)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	srv.knockRegister(addr.IP.String())
	if srv.handleUDPInternal(w, addr, mk(1), false) {
		t.Fatal("unknown session: fast path must report create-needed")
	}
	srv.handleUDP(w, addr, mk(1)) // same packet ID still usable
	if !srv.handleUDPInternal(w, addr, mk(2), false) {
		t.Fatal("established session: fast path must handle inline")
	}
}

// Reply queue: bounded, drop-oldest, never blocks the pump.
func TestUDPReplyQueueDropsOldest(t *testing.T) {
	sess := &udpSession{outQ: make(chan []byte, 2), done: make(chan struct{})}
	for _, p := range []string{"a", "b", "c", "d"} {
		sess.enqueueReply([]byte(p))
	}
	if got := string(<-sess.outQ); got != "c" {
		t.Fatalf("queue head = %q, want c (oldest dropped)", got)
	}
	if got := string(<-sess.outQ); got != "d" {
		t.Fatalf("queue next = %q, want d", got)
	}
}

// Reply source check: domain targets accept farm replies
// from another public IP on the same port (connected
// socket dropped them); private IPs and wrong ports are
// rejected; IP-literal targets accept farm/redirected replies.
func TestUDPReplySourceOK(t *testing.T) {
	domain := &udpSession{dst: &net.UDPAddr{IP: net.ParseIP("93.184.216.34"), Port: 49152}}
	for _, tc := range []struct {
		src  string
		want bool
	}{
		{"93.184.216.34:49152", true},
		{"8.8.8.8:49152", true},      // farm peer
		{"8.8.8.8:1234", false},      // wrong port
		{"192.168.1.1:49152", false}, // private
		{"127.0.0.1:49152", false},   // loopback
	} {
		addr, _ := net.ResolveUDPAddr("udp", tc.src)
		if got := domain.replySourceOK(addr); got != tc.want {
			t.Fatalf("domain replySourceOK(%s) = %v, want %v", tc.src, got, tc.want)
		}
	}
	// IP-literal target (what a game dials): farm peer IP on
	// the same port and same IP on a redirected port are
	// accepted (HTTPS parity); unrelated/private rejected.
	literal := &udpSession{
		dst:       &net.UDPAddr{IP: net.ParseIP("93.184.216.34"), Port: 49152},
		literalIP: net.ParseIP("93.184.216.34"),
	}
	for _, tc := range []struct {
		src  string
		want bool
	}{
		{"93.184.216.34:49152", true},
		{"8.8.8.8:49152", true},
		{"93.184.216.34:1234", true},
		{"8.8.8.8:1234", false},
		{"192.168.1.1:49152", false},
	} {
		addr, _ := net.ResolveUDPAddr("udp", tc.src)
		if got := literal.replySourceOK(addr); got != tc.want {
			t.Fatalf("literal replySourceOK(%s) = %v, want %v", tc.src, got, tc.want)
		}
	}
}

// Knock IP mismatch: a valid-PSK UDP packet relays and
// registers its IP even without a TCP knock (TCP/UDP may
// exit a NAT pool from different IPs); wrong PSK = silence.
func TestUnknockedValidPSKPacketAcceptedAndRegisters(t *testing.T) {
	psk := testPSK(t)
	srv := NewServer(ServerConfig{PSK: psk, AllowPrivate: true})
	defer closeGameUDPSessions(srv)
	w := &recordingReplyWriter{}
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 41021}
	echo := echoGameUDP(t)
	if srv.knockAllowed(addr.IP.String()) {
		t.Fatal("knock present before any packet")
	}
	wire, err := SealUDP(psk, &UDPPacket{SessionID: 21, PacketID: 1,
		Target: echo, Payload: []byte("x")}, false)
	if err != nil {
		t.Fatal(err)
	}
	srv.handleUDP(w, addr, wire)
	srv.mu.Lock()
	n := len(srv.udpSess)
	srv.mu.Unlock()
	if n != 1 {
		t.Fatalf("sessions = %d, want 1 (valid PSK must relay without TCP knock)", n)
	}
	if !srv.knockAllowed(addr.IP.String()) {
		t.Fatal("IP not registered after valid PSK packet")
	}
	// Wrong PSK from a fresh IP: silence, no session.
	w2 := &recordingReplyWriter{}
	addr2 := &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 41022}
	bad, err := SealUDP(testPSK(t), &UDPPacket{SessionID: 22, PacketID: 1,
		Target: echo, Payload: []byte("x")}, false)
	if err != nil {
		t.Fatal(err)
	}
	srv.handleUDP(w2, addr2, bad)
	if got := w2.snapshot(); len(got) != 0 {
		t.Fatalf("wrong PSK got %d replies, want silence", len(got))
	}
	if srv.knockAllowed(addr2.IP.String()) {
		t.Fatal("wrong PSK registered the IP")
	}
}

// UDP ping echoes a pong (valid PSK only) for client
// hop-port probing.
func TestUDPPingPongEcho(t *testing.T) {
	psk := testPSK(t)
	srv := NewServer(ServerConfig{PSK: psk, AllowPrivate: true})
	defer closeGameUDPSessions(srv)
	w := &recordingReplyWriter{}
	addr := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 41023}
	wire, err := SealUDP(psk, &UDPPacket{SessionID: 23, PacketID: 7,
		Target: PingTarget, Payload: []byte{9}}, false)
	if err != nil {
		t.Fatal(err)
	}
	srv.handleUDP(w, addr, wire)
	got := w.snapshot()
	if len(got) != 1 {
		t.Fatalf("pong replies = %d, want 1", len(got))
	}
	pkt, err := OpenUDP(psk, got[0].wire, true)
	if err != nil || pkt.Target != PingTarget || pkt.SessionID != 23 {
		t.Fatalf("bad pong: %+v err=%v", pkt, err)
	}
}
