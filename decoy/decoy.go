package main

// mx-decoy：MX-REALITY 的自己伪装站（sing-box REALITY 的
// handshake dest）。只监听本机（脚本固定 127.0.0.1:8444），
// 未认证流量被 sing-box 原样转发到这里，看到的就是这个真站：
//   - 域名自己的 Let's Encrypt 证书
//   - 只 TLS 1.3、只 X25519、ALPN h2（+http/1.1 兜底）
//   - SNI 必须与配置域名一致，不一致直接断握手
//   - 不跳转：/ 直接 200 Home Media Center，未知路径 nginx 式
//     404，无 http->https / www 跳转（跳转完成的域名才是目标）
// 证书文件变更自动热加载（certbot 续期后不用重启）。

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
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

// runDecoy mx-decoy 子命令入口。
func runDecoy(args []string) {
	fs := flag.NewFlagSet("mx-decoy", flag.ExitOnError)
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

// ---------- 伪装网站：Home Media Center 登录页 ----------
// 只有 / 和 /index.html 返回 200 登录页，未知路径一律 nginx 样式 404。
// 登录表单纯静态展示：提交不做真实登录、不收集输入，只回登录失败提示。
const decoyLogin = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Home Media Center</title>
<style>*{box-sizing:border-box}body{margin:0;font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:#101418;color:#e8ecf1;min-height:100vh;display:flex;align-items:center;justify-content:center}
.card{width:340px;max-width:92vw;background:#1a2027;border:1px solid #2a323c;border-radius:14px;padding:36px 32px 30px;box-shadow:0 18px 50px rgba(0,0,0,.45)}
.logo{text-align:center;margin-bottom:8px}.logo .play{display:inline-flex;width:54px;height:54px;border-radius:50%;background:#e50914;align-items:center;justify-content:center}
.logo .play::after{content:"";border-left:16px solid #fff;border-top:10px solid transparent;border-bottom:10px solid transparent;margin-left:5px}
h1{text-align:center;font-size:24px;margin:14px 0 4px;letter-spacing:.04em;font-weight:600}
.sub{text-align:center;color:#8b96a3;font-size:13px;margin:0 0 26px}
label{display:block;font-size:13px;color:#aeb8c2;margin:0 0 6px}
input{width:100%;padding:11px 12px;margin-bottom:16px;border:1px solid #333d48;border-radius:8px;background:#12171d;color:#e8ecf1;font-size:15px;outline:none}
input:focus{border-color:#e50914}
button{width:100%;padding:12px;border:0;border-radius:8px;background:#e50914;color:#fff;font-size:16px;letter-spacing:.3em;cursor:pointer}
button:hover{background:#f6121d}
.err{display:none;background:rgba(229,9,20,.12);border:1px solid rgba(229,9,20,.5);color:#ff8a8f;border-radius:8px;padding:9px 12px;font-size:13px;margin-bottom:16px;text-align:center}
.foot{text-align:center;color:#5f6a76;font-size:12px;margin-top:22px}</style>
</head><body>
<div class="card">
<div class="logo"><span class="play"></span></div>
<h1>Home Media Center</h1>
<p class="sub">登录后继续观看</p>
<div class="err" id="err">账号或密码不正确，请重试</div>
<form method="post" action="/">
<label for="u">账号</label>
<input id="u" name="username" type="text" autocomplete="username" placeholder="请输入账号">
<label for="p">密码</label>
<input id="p" name="password" type="password" autocomplete="current-password" placeholder="请输入密码">
<button type="submit">登录</button>
</form>
<p class="foot">Home Media Center &copy; 2026</p>
</div>
<!--ERRSCRIPT-->
</body></html>`

// 两个版本预先拼好：伪装页是未认证流量的热路径，不要每次请求
// 都 strings.Replace 复制整页。
var (
	decoyLoginOK  = strings.Replace(decoyLogin, "<!--ERRSCRIPT-->", "", 1)
	decoyLoginErr = strings.Replace(decoyLogin, "<!--ERRSCRIPT-->",
		`<script>document.getElementById('err').style.display='block'</script>`, 1)
)

const (
	nginx404Body = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.18.0</center>\r\n</body>\r\n</html>\r\n"
)

func serveDecoy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "nginx/1.18.0")
	if r.URL.Path == "/" || r.URL.Path == "/index.html" {
		// POST 不读取、不收集提交内容，只显示登录失败
		page := decoyLoginOK
		if r.Method == http.MethodPost {
			page = decoyLoginErr
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, page)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	io.WriteString(w, nginx404Body)
}
