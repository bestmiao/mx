package vless

import (
	"crypto/rand"
	"encoding/binary"
	"io"
)

// VLESS wire format (version 0), as in Xray:
//
//	request:  version(1)=0 || UUID(16) || addonsLen(1) || addons ||
//	          command(1) || port(2, BE) || atyp(1) || address
//	response: version(1)=0 || addonsLen(1) || addons
//
// Commands: 1=TCP, 2=UDP, 3=MUX (yamux session, see mux.go).
// Addons carry the flow (xtls-rprx-vision) in Xray; we ignore
// received addons — vision is not implemented, links carrying
// flow= run in ordinary (mux/classic) mode instead. What we send
// in the addons field is handshake padding: a random 0..255 bytes
// of random garbage in both request and response, so the first
// TLS record after the handshake has no fixed length or content
// shape. It lives inside the TLS session, so the REALITY
// camouflage/fallback path never sees it. Old peers already
// discard addons on both sides, so this is wire-compatible.
// UDP payloads are length-framed: len(2, BE) || payload.

// randAddons returns 0..255 random bytes of handshake padding.
func randAddons() []byte {
	var lb [1]byte
	if _, err := rand.Read(lb[:]); err != nil {
		panic(err)
	}
	b := make([]byte, int(lb[0]))
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

const (
	cmdTCP = 1
	cmdUDP = 2
	cmdMux = 3
)

func writeVLESSRequest(w io.Writer, uuid UUID, cmd byte, target string) error {
	addr, err := encodeAddr(target)
	if err != nil {
		return err
	}
	addons := randAddons()
	buf := make([]byte, 0, 1+16+1+len(addons)+1+len(addr))
	buf = append(buf, 0)
	buf = append(buf, uuid[:]...)
	buf = append(buf, byte(len(addons)))
	buf = append(buf, addons...)
	buf = append(buf, cmd)
	buf = append(buf, addr...)
	_, err = w.Write(buf)
	return err
}

// readVLESSRequest reads a request header from r. It reads exactly
// the header bytes (no buffering past it), so payload that follows in
// the same TLS record stays readable from r.
func readVLESSRequest(r io.Reader) (uuid UUID, cmd byte, target string, err error) {
	head := make([]byte, 1+16+1)
	if _, err := io.ReadFull(r, head); err != nil {
		return uuid, 0, "", err
	}
	if head[0] != 0 {
		return uuid, 0, "", ErrProtocol
	}
	copy(uuid[:], head[1:17])
	if addonsLen := int(head[17]); addonsLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(addonsLen)); err != nil {
			return uuid, 0, "", err
		}
	}
	cmdBuf := make([]byte, 1)
	if _, err := io.ReadFull(r, cmdBuf); err != nil {
		return uuid, 0, "", err
	}
	cmd = cmdBuf[0]
	if cmd != cmdTCP && cmd != cmdUDP && cmd != cmdMux {
		return uuid, 0, "", ErrProtocol
	}
	target, err = readAddr(r)
	return uuid, cmd, target, err
}

// readAddr reads one encodeAddr address (port(2) + atyp(1) +
// address) from r, reading exactly its bytes.
func readAddr(r io.Reader) (string, error) {
	pa := make([]byte, 3)
	if _, err := io.ReadFull(r, pa); err != nil {
		return "", err
	}
	var addrLen int
	switch pa[2] {
	case 1:
		addrLen = 4
	case 3:
		addrLen = 16
	case 2:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return "", err
		}
		pa = append(pa, lb[0])
		addrLen = int(lb[0])
	default:
		return "", ErrProtocol
	}
	addr := make([]byte, addrLen)
	if _, err := io.ReadFull(r, addr); err != nil {
		return "", err
	}
	target, _, err := decodeAddr(append(pa, addr...))
	return target, err
}

func writeVLESSResponse(w io.Writer) error {
	addons := randAddons()
	buf := make([]byte, 0, 2+len(addons))
	buf = append(buf, 0, byte(len(addons)))
	buf = append(buf, addons...)
	_, err := w.Write(buf)
	return err
}

func readVLESSResponse(r io.Reader) error {
	head := make([]byte, 2)
	if _, err := io.ReadFull(r, head); err != nil {
		return err
	}
	if head[0] != 0 {
		return ErrProtocol
	}
	if head[1] > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(head[1])); err != nil {
			return err
		}
	}
	return nil
}

// --- UDP length framing ---

const maxUDPPayload = 65535

func writeUDPPacket(w io.Writer, payload []byte) error {
	if len(payload) > maxUDPPayload {
		return ErrProtocol
	}
	buf := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(buf, uint16(len(payload)))
	copy(buf[2:], payload)
	_, err := w.Write(buf)
	return err
}

func readUDPPacket(r io.Reader) ([]byte, error) {
	var lb [2]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return nil, err
	}
	payload := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}
