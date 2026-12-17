# vless 协议规格（原型 v0.1）

自研 VLESS + REALITY 式 TLS 伪装核心：服务端窥探 ClientHello，
认证通过才自己终止 TLS 并跑 VLESS；认证不通过（浏览器、主动探测、
错密钥）把原始字节流原样转发给目标站（dest），探测者看到的是
目标站真证书、真网站，无法确认端口是代理。

**与 Xray / sing-box 的 REALITY 不互通**：认证令牌格式、密钥派生、
证书派生均为自研，链接外形与标准 vless:// 相同，但只能
vless 客户端连 vless 服务端。第三方客户端（v2rayN、
Shadowrocket 等）导入本链接连不上，反之亦然。

## REALITY 握手

```
客户端 --TLS 1.3 ClientHello（uTLS 浏览器指纹，SNI=自己域名）--> 服务端 :8443
  session ID(32) = AES-256-GCM 密封的认证令牌
  令牌明文(16)   = version(1) || unix时间(4,大端) || short ID(8) || 随机(3)
  令牌密钥       = HKDF-SHA256(ECDH(客户端临时X25519私钥, 服务端公钥),
                              salt=client random, info="vlessplus reality auth v1")
  AEAD nonce     = client random[:12]
服务端窥探首个 TLS record，解析 SNI / session ID / X25519 key share：
  ECDH(服务端私钥, 客户端key share) 派生同密钥，解令牌并校验
  SNI ∈ serverNames、short ID ∈ shortIDs、时间 ±120s、令牌未重放
  ├─ 全部通过 → 自己终止 TLS（见下），内层跑 VLESS
  └─ 任一失败 → 原样 splice 到 dest（默认自己域名:443，本机 PX 伪装站），
                探测者与目标站直接对话，服务端不产生任何回应字节
```

- 认证通过的 TLS 证书：自签 ECDSA P-256，私钥由
  `HKDF(ECDH密钥, salt=client random, info="vlessplus reality cert v1")`
  派生，SAN=SNI。客户端派生同一公钥并只接受该公钥，证明服务端
  持有 REALITY 私钥；中间人或被转发到的 dest 都拿不出这张证书，
  客户端会以证书不匹配报错（错公钥/错 short ID 即表现为此错误）。
  这张证书只有认证通过的客户端能看到，探测者永远只见 dest 真证书。
- 指纹（fp）：chrome（默认，uTLS Chrome 120）/ firefox / safari /
  ios / edge / randomized。randomized 若随机缺 TLS 1.3 套件、
  X25519 share 或 P-256 签名算法，客户端自动补齐。android
  （OkHttp 指纹为 TLS 1.2、无 key share）不支持，明确报错。
- 防重放：令牌时间窗 ±120s（两端时钟需基本同步）+ 窗口内令牌缓存。
  重放的 ClientHello 本就完不成 TLS（重放者没有临时私钥），缓存
  额外阻止拿捕获的 hello 反复让服务端终止 TLS。
- 非 TLS 探测（明文 HTTP 等）：读满 5 字节即判定并立即转发 dest，
  不等超时；dest 对明文 HTTP 的回应与真站一致。

## VLESS 内层

标准 VLESS v0 头：`version(0) || UUID(16) || addonsLen || addons ||
command(1=TCP,2=UDP,3=MUX) || port(2,大端) || atyp(1=IPv4,2=域名,3=IPv6) || 地址`，
响应 `version(0) || addonsLen || addons`。服务端支持多 UUID。
addons 字段填握手垃圾包：请求与响应各带随机长度 0..255 字节的
随机字节，握手后首个 TLS record 无固定长度/内容形状。垃圾包在
TLS 内，伪装/回落路径看不到；旧端本就丢弃 addons，双向兼容。

- TCP：服务端连通目标后才回响应头，客户端 Dial 返回即目标已连通；
  之后双向裸转发（TLS 内无额外加密，VLESS 本身 encryption=none）。
- UDP（经典）：一条 TLS 连接一个目标，包长分帧 `len(2,大端) || 载荷`。
- MUX（command=3，目标保留名 `vless-mux:0`）：一条 REALITY
  TLS 会话内 yamux 多路复用，免每连接握手。流头
  `kind(1=TCP,2=UDP关联,3=XUDP关联) || 地址`，服务端回 1 字节状态
  （0=通，1=目标连不上）。TCP 流含 ping 回显（保留目标
  `vless-ping:0`）。UDP 走 XUDP 关联流（kind=3）：每个
  UDP 会话带随机 8 字节会话 ID，上行
  `ID(8) || 地址(目标) || len(2) || 载荷`，下行
  `状态(1) || ID(8) || 地址(回包源) || len(2) || 载荷`，
  按会话 ID 精确分发（同目标多会话不串包）；服务端每会话一个
  未连接 UDP 套接字，可发任意目标、收任意来源回包，空闲
  120s 回收、单关联上限 256 会话。状态 1 表示目标解析/拨号
  失败、客户端 Recv 报错不黑洞。旧服务端关 kind=3 流时客户端
  自动回退旧 UDP 关联（kind=2，按请求目标分发、每目标一个
  套接字），5 分钟后再探 XUDP；新服务端照常服务 kind=2，
  旧客户端不受影响。yamux
  保活 30s；换网由客户端 Close 会话后重建。
- 会话合并与随机换密钥：TCP/ping/UDP 共用一条会话，并发拨号
  合并为一次建会话。会话随机寿命 90~150 秒，到期后下一次拨号
  先建新会话（新 TCP+REALITY 密钥）成功才退役旧会话
  （make-before-break）；旧会话排空，已开 TCP 流不断、流归零后
  关闭；建新失败保留旧会话、延后重试，拨号不失败也不降级。
  UDP 关联随轮换迁移到新会话（后台主动迁，最迟下一次
  Send/DialUDP）：已有 UDP 会话换新 XUDP 会话 ID、Recv 不中断
  不串话，旧关联宽限期后关流让旧会话排空；旧 UDP 关联
  （kind=2）同样迁移。界面无设置项。
- 兼容：旧服务端拒 command=3，客户端自动降级经典模式、
  5 分钟后再探 MUX，不粘死；新服务端照常服务经典 TCP/UDP，
  旧客户端不受影响。改名（vlessplus→vless）兼容：服务端同时
  接受旧保留目标 `vlessplus-mux:0` / `vlessplus-ping:0`，旧
  客户端照常；新客户端连旧服务端时 MUX/ping 新目标被拒会
  重试旧目标并短期记住（5 分钟），MUX 与延迟测量不降级。
  HKDF info 字符串（`vlessplus reality auth/cert v1`）是线协议
  常量、永不改名，改了所有旧端认证全断；它不上线、不进界面。
- 目标为私网/保留地址默认拒绝（防 SSRF），且先解析、校验后直连
  IP，无 DNS rebinding 间隙；原型测试可用 AllowPrivate 关闭。

## 节点链接

```
vless://<uuid>@域名:8443?encryption=none&security=reality&sni=域名&fp=chrome&pbk=<公钥>&sid=<short-id>&type=tcp#名称
```

解析拒绝并明确报错：security≠reality、type≠tcp（ws/grpc/xhttp）、
encryption≠none、缺/坏 pbk、坏 sid/uuid/fp。
flow=xtls-rprx-vision（及 -udp443）链接接受并保留该参数，但
vision 本身未实现，按普通 MUX/经典模式跑（MUX 已免每连接
握手）；其它 flow 值仍拒绝。fp 为 uTLS 指纹（默认 chrome，
另 firefox/safari/ios/edge/randomized），只塑 ClientHello，
服务端不挑指纹。

## dest 目标站选择：默认偷自己域名

默认 dest=自己域名:443、SNI=自己域名（链接 sni=域名、host 也是
域名）。443 上是本机 PX：未认证流量只见 Home Media Center 伪装站（与 PX/SS 同页），证书是
该域名的真 Let's Encrypt 证书。探测者连 VLESS 端口（默认 8443）
被 splice 到本机 PX 443，看到的证书、网站与直连 443 完全一致，
就像同一网站的备用端口；SNI、证书、网站三者同名自洽。不借
第三方大站：不依赖外站可用性/是否被封，代价是 SNI 暴露的是
自己域名（与节点地址同名，本来就解析到本机）。

前提与回环（重要）：
- PX 必须先装在本机 443 且域名已解析到本机、证书为该域名；
  没装 PX 时 dest 指向的 443 无人应答，探测连接直接失败、伪装
  不成立（VLESS 本身照常可用）。一键脚本装 VLESS 时自动沿用
  已装协议的共享域名生成 dest/SNI，PX 未装会明确警告。
- **回环**：dest 指向本机 443，VLESS 就不能再监听 443，否则
  探测流量 splice 回自己、无限转发耗尽连接。默认分工 PX=443、
  VLESS=8443；服务端启动时拒绝能识别的回环配置（dest 域名=
  自己域名/localhost/本机 IP 且端口=监听端口），一键脚本在
  安装/编辑时同样拦截并说明。PX 改了端口时 dest 端口须跟着改
  （脚本自动同步）。
- dest 写域名而非 127.0.0.1：服务端按域名解析回本机公网 IP
  连接 PX（VPS 公网 IP 在本机网卡上或云厂商回环 NAT，一般
  可达）；探测流量到 PX 时来源是本机 IP，PX 防爆破封禁也只会
  封到这个来源，封禁期间回应仍是伪装站，不影响直连 PX 的
  正常客户端。
- 仍可显式指定 -dest/-server-names 改借外站（要求同 REALITY：
  TLS 1.3 真站、SNI 在 dest 证书内、未被封、距离近）；显式值
  优先于自己域名默认，改域名同步时脚本不覆盖显式外站配置。

## 原型范围与未做项（如实说明）

已实现：服务端（ClientHello 窥探认证 + dest 转发伪装 + VLESS
TCP/UDP/MUX + 多 UUID/short ID/SNI + 私网拦截）、客户端（uTLS
指纹拨号、派生证书校验、Dial/DialUDP 多路复用+经典降级、
SOCKS5 入口 TCP+UDP）、
vless:// 链接生成/解析、genkey、单元与端到端测试。

未做/限制：
- **不与 Xray/sing-box REALITY 互通**（见开头），无 xtls-rprx-vision
  flow（链接带 flow 按普通模式跑）、无 ws/grpc/xhttp
  传输；无 0-RTT（REALITY 不适合，防重放优先）。
- MUX 是自有 yamux 帧（非 Xray MUX 兼容）；UDP 仍封装在 TCP
  会话内（无原生 UDP 传输），弱网/丢包时队头阻塞不如 QUIC。
- 认证证书只派生密钥、SAN=SNI，未抄 dest 证书的颁发者/有效期等
  字段；只有认证客户端看得到，但若未来要防“持有效令牌的探测者
  比对证书字段”，需再抄 dest 证书字段。认证路径 ALPN 固定
  http/1.1（TLS 1.3 下 ServerHello 加密，外人看不到）。
- ClientHello 必须在单个 TLS record 内（浏览器/uTLS 均如此）；
  被中间盒拆成多 record 的 hello 会被当探测转发 dest，认证失败。
- uTLS v1.6.6 指纹为 Chrome 120（2023 年），与当前 Chrome 有差距；
  升级 uTLS 需 Go ≥1.24（v1.8.x），原型为兼容 Go 1.23 暂用旧版。
- 沙箱禁 UDP 回包，真实 UDP socket 端到端未实测（分帧与转发逻辑
  用注入的假 UDP 套接字覆盖，另有真 UDP 测试在环境允许时自动跑）；
  需在真机/VPS 验证 SOCKS5 UDP 与 VLESS UDP。
- 无 GUI、无 TUN 全局模式（原型只有 SOCKS5 入口）；流量整形
  （包长/时序伪装）未做。
