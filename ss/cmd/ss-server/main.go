// ss-server: MX SS node server (TLS decoy site; UDP hopping
// ports gated by an authenticated-TCP knock, see package ss).
//
//	ss-server -listen :9443 -cert cert.pem -key key.pem [-udp 31000 -hop 100]
//
// The PSK comes from the SS_PSK environment variable (preferred,
// keeps it out of the process list) or the -psk flag.
package main

import (
	"flag"
	"log"
	"os"

	"ss"
)

func main() {
	listen := flag.String("listen", ":9443", "TLS listen address")
	udp := flag.Int("udp", 31000, "UDP hopping base port, 0 disables UDP")
	hop := flag.Int("hop", 100, "UDP hopping port count")
	cert := flag.String("cert", "cert.pem", "TLS certificate")
	key := flag.String("key", "key.pem", "TLS private key")
	pskStr := flag.String("psk", os.Getenv("SS_PSK"), "base64 PSK (or SS_PSK env)")
	flag.Parse()
	psk, err := ss.ParsePSK(*pskStr)
	if err != nil {
		log.Fatal(err)
	}
	srv := ss.NewServer(ss.ServerConfig{PSK: psk, TCPAddr: *listen,
		UDPBasePort: *udp, UDPHopCount: *hop,
		CertFile: *cert, KeyFile: *key})
	if err := srv.Start(); err != nil {
		log.Fatal(err)
	}
	log.Printf("ss server on %s (udp %d+%d, knock-gated)", *listen, *udp, *hop)
	select {}
}
