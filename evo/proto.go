// Package mxevo holds the shared wire protocol pieces for the PX evo
// test server (and, later, evo clients): the per-stream header used
// over yamux/QUIC streams.
package mxevo

import (
	"encoding/binary"
	"fmt"
	"io"
)

// ---------- Stream header ----------
//
// Every yamux/QUIC stream starts with a 1-byte type:
//
//	type 0 (auth, QUIC only): u8 userLen + user + u8 passLen + pass.
//	    Server replies u8 0 (ok) / 1 (fail), then the stream is done.
//	type 1 (TCP): u8 hostLen + host + u16 port.
//	    Server replies u8 0 (dial ok) / 1 (dial fail); on success the
//	    rest of the stream is the raw TCP byte stream.
//	type 2 (UDP): nothing further; the rest of the stream is the
//	    existing PX UDP frame format (see server handleUDP).
const (
	StreamTypeAuth byte = 0
	StreamTypeTCP  byte = 1
	StreamTypeUDP  byte = 2
)

type StreamHeader struct {
	Type byte
	// TCP (type 1)
	Host string
	Port uint16
	// Auth (type 0)
	User string
	Pass string
}

func WriteStreamHeader(w io.Writer, h StreamHeader) error {
	switch h.Type {
	case StreamTypeAuth:
		if len(h.User) == 0 || len(h.User) > 255 || len(h.Pass) > 255 {
			return fmt.Errorf("mxevo: auth user/pass length out of range")
		}
		buf := make([]byte, 0, 3+len(h.User)+len(h.Pass))
		buf = append(buf, StreamTypeAuth, byte(len(h.User)))
		buf = append(buf, h.User...)
		buf = append(buf, byte(len(h.Pass)))
		buf = append(buf, h.Pass...)
		_, err := writeFull(w, buf)
		return err
	case StreamTypeTCP:
		if len(h.Host) == 0 || len(h.Host) > 255 {
			return fmt.Errorf("mxevo: host length out of range")
		}
		if h.Port == 0 {
			return fmt.Errorf("mxevo: port 0 invalid")
		}
		buf := make([]byte, 0, 4+len(h.Host))
		buf = append(buf, StreamTypeTCP, byte(len(h.Host)))
		buf = append(buf, h.Host...)
		var pb [2]byte
		binary.BigEndian.PutUint16(pb[:], h.Port)
		buf = append(buf, pb[:]...)
		_, err := writeFull(w, buf)
		return err
	case StreamTypeUDP:
		_, err := writeFull(w, []byte{StreamTypeUDP})
		return err
	default:
		return fmt.Errorf("mxevo: unknown stream type %d", h.Type)
	}
}

func WriteAuthStreamHeader(w io.Writer, user, pass string) error {
	return WriteStreamHeader(w, StreamHeader{Type: StreamTypeAuth, User: user, Pass: pass})
}

func WriteTCPStreamHeader(w io.Writer, host string, port uint16) error {
	return WriteStreamHeader(w, StreamHeader{Type: StreamTypeTCP, Host: host, Port: port})
}

func WriteUDPStreamHeader(w io.Writer) error {
	return WriteStreamHeader(w, StreamHeader{Type: StreamTypeUDP})
}

func ReadStreamHeader(r io.Reader) (StreamHeader, error) {
	var tb [1]byte
	if _, err := io.ReadFull(r, tb[:]); err != nil {
		return StreamHeader{}, err
	}
	h := StreamHeader{Type: tb[0]}
	switch h.Type {
	case StreamTypeAuth:
		user, err := readU8Prefixed(r)
		if err != nil {
			return StreamHeader{}, err
		}
		pass, err := readU8Prefixed(r)
		if err != nil {
			return StreamHeader{}, err
		}
		if len(user) == 0 {
			return StreamHeader{}, fmt.Errorf("mxevo: empty user in auth stream header")
		}
		h.User, h.Pass = string(user), string(pass)
		return h, nil
	case StreamTypeTCP:
		host, err := readU8Prefixed(r)
		if err != nil {
			return StreamHeader{}, err
		}
		if len(host) == 0 {
			return StreamHeader{}, fmt.Errorf("mxevo: empty host in TCP stream header")
		}
		var pb [2]byte
		if _, err := io.ReadFull(r, pb[:]); err != nil {
			return StreamHeader{}, err
		}
		h.Host = string(host)
		h.Port = binary.BigEndian.Uint16(pb[:])
		if h.Port == 0 {
			return StreamHeader{}, fmt.Errorf("mxevo: port 0 in TCP stream header")
		}
		return h, nil
	case StreamTypeUDP:
		return h, nil
	default:
		return StreamHeader{}, fmt.Errorf("mxevo: unknown stream type %d", h.Type)
	}
}

func readU8Prefixed(r io.Reader) ([]byte, error) {
	var lb [1]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return nil, err
	}
	b := make([]byte, int(lb[0]))
	if len(b) > 0 {
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
	}
	return b, nil
}

func writeFull(w io.Writer, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := w.Write(b[total:])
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
