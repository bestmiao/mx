# SS

SS2022 升级版独立协议原型：保留 AEAD + 防重放，加 TLS 伪装、混淆、
跳端口、防探测伪装站、握手垃圾包、会话合并与随机换密钥（mux/UDP
会话 90-150 秒轮换）。完整规格见 [SPEC.md](SPEC.md)。
服务端 PSK 可用环境变量 `SS_PSK`（旧名 `SSPLUS_PSK` 仍兜底读取）。

## 快速开始

```bash
# 生成 PSK
ss genkey

# 服务端（需要真域名证书，如 Let's Encrypt）
ss server -psk <PSK> -listen :443 -cert cert.pem -key key.pem -udp 30000 -hop 100

# 客户端（本地 SOCKS5 127.0.0.1:1080，TCP+UDP）
ss client -link 'ss://<PSK>@域名:443?udp=30000-30099#节点名'
```

云防火墙需放行：TCP 443（及备用口）、UDP 跳端口段（如 30000-30099）。

## 构建与测试

```bash
go build -o ss ./cmd/ss
go test ./...
```
