package ss

import (
	"flag"
	"log"
	"os"
)

// Run 是 mx-core ss 子命令入口（旧 ss-server 无子命令同样进这里）。
// 兼容旧启动的 "server" 子命令残留（私有版部署曾带），直接剥掉。
func Run(args []string) {
	if len(args) > 0 && args[0] == "server" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("mx-core ss", flag.ExitOnError)
	listen := fs.String("listen", ":9443", "TLS listen address")
	udp := fs.Int("udp", 31000, "UDP hopping base port, 0 disables UDP")
	hop := fs.Int("hop", 100, "UDP hopping port count")
	cert := fs.String("cert", "cert.pem", "TLS certificate")
	key := fs.String("key", "key.pem", "TLS private key")
	pskStr := fs.String("psk", os.Getenv("SS_PSK"), "base64 PSK (or SS_PSK env)")
	exitIP := fs.String("exit-ip", "", "exit IP reported to clients; empty = auto-detect")
	fs.Parse(args)
	psk, err := ParsePSK(*pskStr)
	if err != nil {
		log.Fatal(err)
	}
	srv := NewServer(ServerConfig{PSK: psk, TCPAddr: *listen,
		UDPBasePort: *udp, UDPHopCount: *hop,
		CertFile: *cert, KeyFile: *key, ExitIP: *exitIP})
	if err := srv.Start(); err != nil {
		log.Fatal(err)
	}
	log.Printf("ss server on %s (udp %d+%d, knock-gated)", *listen, *udp, *hop)
	select {}
}
