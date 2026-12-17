// ss prototype CLI.
//
//	ss genkey
//	ss server -psk <b64> -listen :443 -cert cert.pem -key key.pem [-udp 30000 -hop 100] [-tcp-alt 2053,2083]
//	ss client -link ss://... -socks 127.0.0.1:1080
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"ss"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ss genkey|server|client")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "genkey":
		fmt.Println(ss.GeneratePSK())
	case "server":
		fs := flag.NewFlagSet("server", flag.ExitOnError)
		// SS_PSK is the current name; SSPLUS_PSK (pre-rename)
		// is still honoured so existing deployments keep
		// working without touching their environment.
		envPSK := os.Getenv("SS_PSK")
		if envPSK == "" {
			envPSK = os.Getenv("SSPLUS_PSK")
		}
		pskStr := fs.String("psk", envPSK, "base64 PSK (ss genkey; or SS_PSK env)")
		listen := fs.String("listen", ":443", "TLS listen address")
		cert := fs.String("cert", "cert.pem", "TLS certificate")
		key := fs.String("key", "key.pem", "TLS private key")
		udp := fs.Int("udp", 30000, "UDP base port, 0 disables")
		hop := fs.Int("hop", 100, "UDP hopping port count")
		tcpAlt := fs.String("tcp-alt", "", "extra TLS ports, comma separated")
		fs.Parse(os.Args[2:])
		psk, err := ss.ParsePSK(*pskStr)
		if err != nil {
			log.Fatal(err)
		}
		cfg := ss.ServerConfig{PSK: psk, TCPAddr: *listen, CertFile: *cert,
			KeyFile: *key, UDPBasePort: *udp, UDPHopCount: *hop}
		for _, p := range strings.Split(*tcpAlt, ",") {
			if p != "" {
				n, err := strconv.Atoi(p)
				if err != nil {
					log.Fatal(err)
				}
				cfg.TCPAltPorts = append(cfg.TCPAltPorts, n)
			}
		}
		srv := ss.NewServer(cfg)
		if err := srv.Start(); err != nil {
			log.Fatal(err)
		}
		log.Printf("ss server on %s (udp %d+%d)", *listen, *udp, *hop)
		select {}
	case "client":
		fs := flag.NewFlagSet("client", flag.ExitOnError)
		link := fs.String("link", "", "ss:// link")
		socks := fs.String("socks", "127.0.0.1:1080", "local SOCKS5 listen")
		insecure := fs.Bool("insecure", false, "skip TLS verify (dev self-signed only)")
		fs.Parse(os.Args[2:])
		cfg, name, err := ss.ParseLink(*link)
		if err != nil {
			log.Fatal(err)
		}
		cfg.Insecure = *insecure
		ln, err := ss.NewClient(cfg).ListenSOCKS5(*socks)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("ss client %q SOCKS5 on %s", name, ln.Addr())
		select {}
	default:
		fmt.Fprintln(os.Stderr, "usage: ss genkey|server|client")
		os.Exit(2)
	}
}
