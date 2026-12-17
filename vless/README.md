# vless

自研 VLESS + REALITY 式 TLS 伪装原型：认证藏在 ClientHello 的
session ID 里，探测流量原样转发目标站、只见真站真证书。
伪装默认偷自己域名：dest=自己域名:443（本机 PX 伪装站）、
SNI=自己域名，链接 sni=域名，不借第三方大站。
完整规格与限制见 [SPEC.md](SPEC.md)。**与 Xray REALITY 不互通**，
只能 vless 客户端连 vless 服务端。

## 快速开始

```bash
# 生成密钥对 + short ID + UUID
vless genkey

# 服务端（-domain 给自己域名即可：dest 默认 域名:443 即本机 PX
# 伪装站、SNI 默认域名；PX 占 443，VLESS 用 8443 防回环，见 SPEC）
vless server -listen :8443 -domain <自己域名> -uuid <UUID> \
  -private-key <私钥> -short-id <hex>

# 生成节点链接（sni 默认=host 即自己域名）
vless link -host <自己域名> -port 8443 -uuid <UUID> -pbk <公钥> \
  -sid <hex> -name 节点名

# 客户端（本地 SOCKS5 127.0.0.1:1080，TCP+UDP）
vless client -link 'vless://...' 
```

云防火墙放行 TCP 8443（VLESS）与 443（PX 伪装站，dest 指向它）。两端时钟需基本同步（令牌时间窗 ±120s）。
服务端私钥也可用环境变量 `VLESS_PRIVATE_KEY`（旧名 `VLESSPLUS_PRIVATE_KEY` 兜底）。
TCP/ping/UDP 共用一条 MUX 会话并随机换密钥（90~150 秒轮换、旧会话排空、UDP 自动迁移），
握手带随机垃圾包；与改名前旧端双向兼容，见 SPEC。

## 构建与测试

```bash
go build ./cmd/vless
go test ./...
```
