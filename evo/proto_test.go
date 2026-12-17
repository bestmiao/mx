package mxevo

import (
	"bytes"
	"testing"
)

func TestStreamHeaderRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteAuthStreamHeader(&buf, "miao", "s3cret"); err != nil {
		t.Fatal(err)
	}
	if err := WriteTCPStreamHeader(&buf, "example.com", 443); err != nil {
		t.Fatal(err)
	}
	if err := WriteUDPStreamHeader(&buf); err != nil {
		t.Fatal(err)
	}
	h, err := ReadStreamHeader(&buf)
	if err != nil || h.Type != StreamTypeAuth || h.User != "miao" || h.Pass != "s3cret" {
		t.Fatalf("auth header: %+v err=%v", h, err)
	}
	h, err = ReadStreamHeader(&buf)
	if err != nil || h.Type != StreamTypeTCP || h.Host != "example.com" || h.Port != 443 {
		t.Fatalf("tcp header: %+v err=%v", h, err)
	}
	h, err = ReadStreamHeader(&buf)
	if err != nil || h.Type != StreamTypeUDP {
		t.Fatalf("udp header: %+v err=%v", h, err)
	}
	if _, err := ReadStreamHeader(bytes.NewReader([]byte{9})); err == nil {
		t.Fatal("unknown type 9 accepted")
	}
}
