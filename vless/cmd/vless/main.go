// vless prototype CLI.
//
// Camouflage defaults to stealing our own domain: dest=<domain>:443
// (the local PX camouflage site, real certificate for the domain)
// and SNI=<domain>, so the link carries sni=<domain>. PX owns 443,
// so VLESS listens on 8443 by default; listening on 443 with the
// own-domain dest would splice probes back into itself (loop) and
// the server refuses to start that way.
//
//	vless genkey
//	vless server -listen :8443 -domain px.example.org -uuid <uuid> -private-key <key> -short-id <hex>
//	vless link -host px.example.org -port 8443 -uuid <uuid> -pbk <public-key> -sid <hex> -name node1
//	vless client -link 'vless://...' -socks 127.0.0.1:1080
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"vless"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: vless genkey|server|link|client")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "genkey":
		priv, pub := vless.GenerateRealityKeypair()
		fmt.Printf("Private key: %s\nPublic key:  %s\nShort ID:    %s\nUUID:        %s\n",
			priv, pub, vless.GenerateShortID(), vless.GenerateUUID())
	case "server":
		fs := flag.NewFlagSet("server", flag.ExitOnError)
		listen := fs.String("listen", ":8443", "listen address (not :443 with own-domain dest: PX owns 443, dest would loop)")
		domain := fs.String("domain", "", "own domain; dest defaults to <domain>:443 (local PX camouflage site) and SNI to <domain>")
		uuids := fs.String("uuid", "", "VLESS UUID(s), comma separated")
		priv := fs.String("private-key", privateKeyEnv(), "REALITY private key (or VLESS_PRIVATE_KEY env)")
		sids := fs.String("short-id", "", "accepted short ID(s), comma separated hex")
		dest := fs.String("dest", "", "camouflage target host:port (default <domain>:443, the local PX site)")
		names := fs.String("server-names", "", "accepted SNI(s), comma separated (default <domain>)")
		allowPrivate := fs.Bool("allow-private", false, "allow relaying to private targets (dev only)")
		fs.Parse(os.Args[2:])
		if *uuids == "" || *priv == "" || *sids == "" || (*domain == "" && *dest == "") {
			log.Fatal("server needs -uuid, -private-key, -short-id and -domain (or explicit -dest)")
		}
		cfg := vless.ServerConfig{
			ListenAddr:   *listen,
			Domain:       *domain,
			UUIDs:        splitList(*uuids),
			PrivateKey:   *priv,
			ShortIDs:     splitList(*sids),
			Dest:         *dest,
			ServerNames:  splitList(*names),
			AllowPrivate: *allowPrivate,
		}
		srv := vless.NewServer(cfg)
		if err := srv.Start(); err != nil {
			log.Fatal(err)
		}
		log.Printf("vless server on %s (dest %s, sni %s)",
			*listen, srv.Dest(), strings.Join(srv.ServerNames(), ","))
		select {}
	case "link":
		fs := flag.NewFlagSet("link", flag.ExitOnError)
		host := fs.String("host", "", "server host (own domain)")
		port := fs.Int("port", 8443, "server port")
		uuid := fs.String("uuid", "", "VLESS UUID")
		pbk := fs.String("pbk", "", "REALITY public key")
		sid := fs.String("sid", "", "short ID (hex)")
		sni := fs.String("sni", "", "SNI (default: host, i.e. own domain)")
		fp := fs.String("fp", "chrome", "fingerprint")
		name := fs.String("name", "vless", "node name")
		fs.Parse(os.Args[2:])
		cfg := vless.ClientConfig{Host: *host, Port: *port, UUID: *uuid,
			PublicKey: *pbk, ShortID: *sid, SNI: *sni, Fingerprint: *fp}
		if _, _, err := vless.ParseLink(cfg.Link(*name)); err != nil {
			log.Fatal(err)
		}
		fmt.Println(cfg.Link(*name))
	case "client":
		fs := flag.NewFlagSet("client", flag.ExitOnError)
		link := fs.String("link", "", "vless:// link")
		socks := fs.String("socks", "127.0.0.1:1080", "local SOCKS5 listen")
		fs.Parse(os.Args[2:])
		cfg, name, err := vless.ParseLink(*link)
		if err != nil {
			log.Fatal(err)
		}
		ln, err := vless.NewClient(cfg).ListenSOCKS5(*socks)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("vless client %q SOCKS5 on %s", name, ln.Addr())
		select {}
	default:
		fmt.Fprintln(os.Stderr, "usage: vless genkey|server|link|client")
		os.Exit(2)
	}
}

// privateKeyEnv reads the REALITY private key from the
// environment: VLESS_PRIVATE_KEY, falling back to the pre-rename
// VLESSPLUS_PRIVATE_KEY so existing deployments keep working.
func privateKeyEnv() string {
	if v := os.Getenv("VLESS_PRIVATE_KEY"); v != "" {
		return v
	}
	return os.Getenv("VLESSPLUS_PRIVATE_KEY")
}

func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}
