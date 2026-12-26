package httpsserver

// mx-core decoy：MX-REALITY 的自己伪装站（sing-box REALITY 的
// handshake dest）。只监听本机（脚本固定 127.0.0.1:8444），
// 未认证流量被 sing-box 原样转发到这里，看到的就是这个真站：
//   - 域名自己的证书（与 MX-HTTPS 同一张 Let's Encrypt）
//   - 只 TLS 1.3、只 X25519、ALPN h2（+http/1.1 兜底）
//   - SNI 必须与配置域名一致，不一致直接断握手
//   - 不跳转：/ 直接 200 Home Media Center，未知路径 nginx 式
//     404，无 http->https / www 跳转（跳转完成的域名才是目标）
// 证书文件变更自动热加载（certbot 续期后不用重启）。

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// decoyCert 热加载证书：按文件 mtime 检查，变了重读。
type decoyCert struct {
	mu       sync.Mutex
	certFile string
	keyFile  string
	cert     *tls.Certificate
	modTime  time.Time
}

func (d *decoyCert) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if st, err := os.Stat(d.certFile); err == nil && st.ModTime().After(d.modTime) {
		if c, err := tls.LoadX509KeyPair(d.certFile, d.keyFile); err == nil {
			d.cert = &c
			d.modTime = st.ModTime()
		} else if d.cert == nil {
			return nil, err
		}
	}
	if d.cert == nil {
		c, err := tls.LoadX509KeyPair(d.certFile, d.keyFile)
		if err != nil {
			return nil, err
		}
		d.cert = &c
		if st, err := os.Stat(d.certFile); err == nil {
			d.modTime = st.ModTime()
		}
	}
	return d.cert, nil
}

// decoyTLSConfig 伪装站 TLS 配置：TLS1.3 + X25519 + H2 + SNI 匹配。
func decoyTLSConfig(domain, certFile, keyFile string) *tls.Config {
	dc := &decoyCert{certFile: certFile, keyFile: keyFile}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		NextProtos:       []string{"h2", "http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if !strings.EqualFold(hello.ServerName, domain) {
				return nil, fmt.Errorf("sni mismatch")
			}
			return nil, nil // 用本配置
		},
		GetCertificate: dc.get,
	}
}

// RunDecoy mx-core decoy 子命令入口。
func RunDecoy(args []string) {
	fs := flag.NewFlagSet("mx-core decoy", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8444", "监听地址（只本机）")
	domain := fs.String("domain", "", "伪装站域名（SNI 必须匹配）")
	certFile := fs.String("cert", "", "证书文件")
	keyFile := fs.String("key", "", "私钥文件")
	fs.Parse(args)
	if *domain == "" || *certFile == "" || *keyFile == "" {
		log.Fatalf("decoy 需要 -domain -cert -key")
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("decoy listen %s: %v", *listen, err)
	}
	tlsLn := tls.NewListener(ln, decoyTLSConfig(*domain, *certFile, *keyFile))
	srv := &http.Server{
		Handler:           http.HandlerFunc(serveDecoy),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
		log.Fatalf("decoy http2: %v", err)
	}
	log.Printf("mx-decoy %s domain=%s (TLS1.3 X25519 h2)", *listen, *domain)
	log.Fatal(srv.Serve(tlsLn))
}
