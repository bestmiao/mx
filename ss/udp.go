package ss

import (
	"crypto/rand"
	"encoding/binary"
	"sync"
	"time"

	"github.com/zeebo/blake3"
)

// UDP layer: SS2022-style session packets (session id, packet id,
// timestamp, target address, payload) sealed with AEAD, then wrapped in
// Salamander-style obfuscation: an 8-byte random salt prefix and the whole
// packet XORed with a BLAKE3 keystream derived from PSK+salt. On the wire
// there is no visible header; wrong-PSK or plaintext probes fail AEAD and
// are silently dropped by the server.

const obfsSaltSize = 8

func obfsKeystream(psk, salt []byte, n int) []byte {
	material := append(append([]byte{}, psk...), salt...)
	out := make([]byte, n)
	// The context string predates the ssplus->ss rename and is
	// part of the wire format: changing it would break UDP
	// against every not-yet-upgraded peer, so it stays.
	blake3.DeriveKey("ssplus udp obfuscation", material, out)
	return out
}

func obfsWrap(psk, packet []byte) ([]byte, error) {
	salt := make([]byte, obfsSaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	ks := obfsKeystream(psk, salt, len(packet))
	out := append([]byte{}, salt...)
	for i, b := range packet {
		out = append(out, b^ks[i])
	}
	return out, nil
}

func obfsUnwrap(psk, wire []byte) ([]byte, error) {
	if len(wire) <= obfsSaltSize {
		return nil, ErrProtocol
	}
	ks := obfsKeystream(psk, wire[:obfsSaltSize], len(wire)-obfsSaltSize)
	out := make([]byte, len(wire)-obfsSaltSize)
	for i := range out {
		out[i] = wire[obfsSaltSize+i] ^ ks[i]
	}
	return out, nil
}

type UDPPacket struct {
	SessionID uint64
	PacketID  uint64
	// Target is the destination "host:port" in client->server
	// packets and the reply's source "host:port" in
	// server->client packets (the address the client originally
	// targeted; the server's connected socket guarantees the
	// responder is that target). Old servers sent an empty
	// Target in replies; clients must tolerate that.
	Target  string
	Payload []byte
}

func udpAEAD(psk []byte, sessionID uint64) (seal func(nonce, plain []byte) []byte, open func(nonce, enc []byte) ([]byte, error)) {
	var sid [8]byte
	binary.BigEndian.PutUint64(sid[:], sessionID)
	aead := subkey(psk, sid[:])
	seal = func(nonce, plain []byte) []byte { return aead.Seal(nil, nonce, plain, nil) }
	open = func(nonce, enc []byte) ([]byte, error) { return aead.Open(nil, nonce, enc, nil) }
	return
}

func udpNonce(packetID uint64, serverToClient bool) []byte {
	nonce := make([]byte, 12)
	binary.LittleEndian.PutUint64(nonce, packetID)
	if serverToClient {
		nonce[11] = 1
	}
	return nonce
}

// Wire format: obfs( sessionID(8) || packetID(8) || AEAD(header||payload) ).
// Session/packet ids are visible only after de-obfuscation (needs PSK).
func SealUDP(psk []byte, pkt *UDPPacket, serverToClient bool) ([]byte, error) {
	plain := make([]byte, 0, udpHdrSize+len(pkt.Payload)+32)
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], pkt.SessionID)
	plain = append(plain, tmp[:]...)
	binary.BigEndian.PutUint64(tmp[:], pkt.PacketID)
	plain = append(plain, tmp[:]...)
	binary.BigEndian.PutUint64(tmp[:], uint64(time.Now().Unix()))
	plain = append(plain, tmp[:]...)
	if pkt.Target != "" {
		addr, err := encodeAddr(pkt.Target)
		if err != nil {
			return nil, err
		}
		plain = append(plain, addr...)
	} else {
		plain = append(plain, 0)
	}
	plain = append(plain, pkt.Payload...)
	seal, _ := udpAEAD(psk, pkt.SessionID)
	enc := seal(udpNonce(pkt.PacketID, serverToClient), plain)
	inner := make([]byte, 0, 16+len(enc))
	binary.BigEndian.PutUint64(tmp[:], pkt.SessionID)
	inner = append(inner, tmp[:]...)
	binary.BigEndian.PutUint64(tmp[:], pkt.PacketID)
	inner = append(inner, tmp[:]...)
	inner = append(inner, enc...)
	return obfsWrap(psk, inner)
}

func OpenUDP(psk, wire []byte, serverToClient bool) (*UDPPacket, error) {
	inner, err := obfsUnwrap(psk, wire)
	if err != nil || len(inner) < 16+TagSize {
		return nil, ErrAuth
	}
	sessionID := binary.BigEndian.Uint64(inner[:8])
	packetID := binary.BigEndian.Uint64(inner[8:16])
	_, open := udpAEAD(psk, sessionID)
	plain, err := open(udpNonce(packetID, serverToClient), inner[16:])
	if err != nil {
		return nil, ErrAuth
	}
	if len(plain) < udpHdrSize+1 {
		return nil, ErrProtocol
	}
	if binary.BigEndian.Uint64(plain[0:8]) != sessionID ||
		binary.BigEndian.Uint64(plain[8:16]) != packetID {
		return nil, ErrProtocol
	}
	ts := int64(binary.BigEndian.Uint64(plain[16:24]))
	if d := time.Now().Unix() - ts; d > 60 || d < -60 {
		return nil, ErrTimestamp
	}
	rest := plain[udpHdrSize:]
	pkt := &UDPPacket{SessionID: sessionID, PacketID: packetID}
	if rest[0] == 0 {
		pkt.Payload = rest[1:]
		return pkt, nil
	}
	target, n, err := decodeAddr(rest)
	if err != nil {
		return nil, err
	}
	pkt.Target = target
	pkt.Payload = rest[n:]
	return pkt, nil
}

// ReplayWindow is a sliding-window anti-replay filter per UDP session.
type ReplayWindow struct {
	mu      sync.Mutex
	highest uint64
	bits    [16]uint64 // 1024 packets
	seenAny bool
}

func (w *ReplayWindow) Check(id uint64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.seenAny {
		w.seenAny = true
		w.highest = id
		w.bits[0] = 1
		return nil
	}
	if id > w.highest {
		shift := id - w.highest
		if shift >= 1024 {
			w.bits = [16]uint64{}
		} else {
			// shift bitmap left by `shift`
			wordShift := int(shift / 64)
			bitShift := uint(shift % 64)
			var nb [16]uint64
			for i := 15; i >= 0; i-- {
				var v uint64
				if src := i - wordShift; src >= 0 {
					v = w.bits[src] << bitShift
					if bitShift > 0 && src > 0 {
						v |= w.bits[src-1] >> (64 - bitShift)
					}
				}
				nb[i] = v
			}
			w.bits = nb
		}
		w.highest = id
		w.bits[0] |= 1
		return nil
	}
	diff := w.highest - id
	if diff >= 1024 {
		return ErrReplay
	}
	word, bit := diff/64, diff%64
	if w.bits[word]&(1<<bit) != 0 {
		return ErrReplay
	}
	w.bits[word] |= 1 << bit
	return nil
}
