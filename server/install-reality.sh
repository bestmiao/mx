#!/bin/bash
# MX-REALITY 一键安装：可选 Reality Vision（sing-box 内核）
# 或 Reality XHTTP（Xray 内核），只装所选内核；链接 vless://，
# 第三方客户端 Xray/sing-box 能连。
# 安装时可选域名方式：
#   1. 有域名：Home Media Center 伪装站（mx-decoy 小服务
#      只监听本机 127.0.0.1:8444 作 dest，自己域名证书、
#      不跳转直接 200、TLS1.3+X25519+H2、SNI 与域名匹配）
#   2. 无域名：按地区选择目标域名，sing-box 直接连目标站
#      443；目标域名本机严格校验不跳转、TLS1.3、X25519、
#      H2、SNI 与证书匹配，连接地址与 SNI 分开保存。
# 用法：
#   无参数运行进编号菜单；安装后输入 mx 进菜单
#   安装默认开启 BBR+fq 并持久化，不用手动选菜单（菜单 6 可重开）
#   主菜单：1 安装 / 2 查看节点 / 3 编辑节点 / 4 卸载节点 /
#         5 卸载脚本 / 6 开启BBR /
#         7 更新（脚本 + 内核 + decoy）/ 0 退出
#   bash install-reality.sh [--proto reality]
#       [--transport vision|xhttp] [--path /路径]
#       [--mode domain|nodomain] [--domain 域名]
#       [--endpoint 连接地址] [--region HK|SG|JP|TW|KR|US|CA|EU|GB|GLOBAL]
#       [--target 目标域名] [--port 端口] [--email 邮箱]
#       [--name 节点名]
#       （--user/--pass 不用填，REALITY 凭据是自动生成的
#       uuid/密钥/short id）
#   bash install-reality.sh update   更新脚本+所选内核+mx-decoy（同菜单 7）
#   bash install-reality.sh uninstall [reality]
#       （reality=卸载节点，保留 mx 命令；不带参数=全部
#       卸载，连 mx 命令一起删）
# 默认端口 8443（可手填，如填 443），TCP 双栈监听，
#   纯 IPv6 可用。装时避开 80 与伪装站本机端口 8444。
# 内核：官方 Release 固定版本下载并校验 sha256，只装所选
# 内核本体一个二进制。Alpine(musl) 用 sing-box 的 -musl 包，
# 不能用 glibc 包（会报 required file not found）。
# 证书：有域名方式为节点域名申请一张 Let's Encrypt 证书
#   （certbot HTTP-01 standalone 自动申请/续期）；无域名方式
#   不申请证书、不安装/启动 mx-decoy。
# 重装沿用旧 uuid/密钥/short id，节点链接不失效；新装独立
# 生成凭据，不与其他节点共用。
# 1G 硬盘：只下载预编译二进制，绝不在机上编译；临时文件
# 用完即删，更新前检查可用空间，日志只记错误并限速。
set -euo pipefail

DECOY_BIN=${MX_DECOY_BIN:-/usr/local/bin/mx-decoy}
# 历史迁移：旧 mx-core 二进制，安装/更新/卸载时清理
OLD_BIN=${MX_OLD_BIN:-/usr/local/bin/mx-core}
# MX-REALITY：sing-box 内核（官方固定版+sha256 校验）+ mx-decoy 伪装站
SB_BIN=${MX_SB_BIN:-/usr/local/bin/sing-box}
SB_VERSION=${MX_SB_VERSION:-1.14.11}
SB_SHA256_AMD64=4ee312005becc6cdb9315508f42238d2908eac62cde895d2000aa278ec7feeec
SB_SHA256_ARM64=ec4d676f4f92b6f75065eb9b8e5ea9a3f4181d0624ba1517b5bebd4409bf4182
SB_SHA256_AMD64_MUSL=95f82cd869cb8589c8f76964bfb9d6ec9eb60cfc16bcaf6ba9c16cba5378036e
SB_SHA256_ARM64_MUSL=e3baa266d0cdc3e893802c49464455fc043cf0e2712946ea438d01aad2a0624a
SB_BASE_URL=${MX_SB_BASE_URL:-https://github.com/SagerNet/sing-box/releases/download}
XRAY_BIN=${MX_XRAY_BIN:-/usr/local/bin/xray}
XRAY_VERSION=${MX_XRAY_VERSION:-26.12.22}
XRAY_SHA256_AMD64=70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e
XRAY_SHA256_ARM64=8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6
XRAY_BASE_URL=${MX_XRAY_BASE_URL:-https://github.com/XTLS/Xray-core/releases/download}
REALITY_SVC=mx-reality
DECOY_SVC=mx-decoy
DECOY_PORT=${MX_DECOY_PORT:-8444}
REALITY_DEFAULT_PORT=8443
CFG_DIR=${MX_CFG_DIR:-${PX_CFG_DIR:-/usr/local/etc/px-node}}
REALITY_ENV=$CFG_DIR/reality.env
SB_CFG=$CFG_DIR/reality.json
ACME_WEBROOT=${MX_ACME_WEBROOT:-${PX_ACME_WEBROOT:-/var/www/acme}}
SHORTCUT=${MX_REALITY_SHORTCUT:-/usr/local/bin/mx}
SHORTCUT_OLD=${MX_REALITY_SHORTCUT_OLD:-/usr/local/bin/sb}
SHORTCUT_OLD2=${MX_REALITY_SHORTCUT_OLD2:-/usr/local/bin/reality}
BBR_CONF=${MX_BBR_CONF:-${PX_BBR_CONF:-/etc/sysctl.d/99-bbr.conf}}
MTU_CONF=${MX_MTU_CONF:-${PX_MTU_CONF:-/etc/sysctl.d/99-px-mtu.conf}}
MX_SYSCTL_CONF=${MX_SYSCTL_CONF:-/etc/sysctl.d/99-mx.conf}
DHCPCD_CONF=${MX_DHCPCD_CONF:-${PX_DHCPCD_CONF:-/etc/dhcpcd.conf}}
SYSTEMD_DIR=${MX_SYSTEMD_DIR:-${PX_SYSTEMD_DIR:-/etc/systemd/system}}
OPENRC_DIR=${MX_OPENRC_DIR:-${PX_OPENRC_DIR:-/etc/init.d}}
LE_DIR=${MX_LE_DIR:-${PX_LE_DIR:-/etc/letsencrypt}}
RUN_DIR=${MX_RUN_DIR:-/run}
LOG_DIR=${MX_LOG_DIR:-/var/log}
BIN_BASE_URL=${MX_BIN_BASE_URL:-https://github.com/bestmiao/mx/releases/latest/download}
PREPARED=0
TMP=""
PKG=""

# ---- 安装提示：普通文字，每步一行 ----
progress() { # 阶段说明（第一个参数保留兼容旧调用，不显示百分比）
  echo "$2"
}
progress_end() { :; }
die() {
  echo "错误：$*" >&2
  exit 1
}
[ "$(id -u)" = "0" ] || [ -n "${MX_ALLOW_NONROOT:-${PX_ALLOW_NONROOT:-}}" ] || die "请用 root 运行"

detect_os() {
  [ -n "$PKG" ] && return 0
  if command -v apk >/dev/null 2>&1; then PKG=apk
  elif command -v apt-get >/dev/null 2>&1; then PKG=apt
  else die "只支持 Debian/Ubuntu 和 Alpine"; fi
}

reality_installed() { [ -f "$REALITY_ENV" ]; }

# 读某个 env 文件里某个键的值（文件不存在或无此键输出空）
env_get_from() {
  [ -f "$1" ] || return 0
  sed -n "s/^$2=//p" "$1" | head -1
}

# 改 env 文件里某个键（有则替换，无则追加）；值已校验不含空格/引号/$
env_set() {
  local f=$1 k=$2 v=$3
  [ -f "$f" ] || return 0
  if grep -q "^$k=" "$f"; then
    # v 只含域名/路径等安全字符，用 | 作分隔符避开路径里的 /
    sed -i "s|^$k=.*|$k=$v|" "$f"
  else
    echo "$k=$v" >> "$f"
  fi
  chmod 600 "$f"
}

# 当前域名方式：domain=有域名，nodomain=无域名。
# 旧 reality.env 没有 REALITY_MODE，按有域名迁移读取。
reality_mode() {
  local m
  m=$(env_get_from "$REALITY_ENV" REALITY_MODE)
  case "$m" in domain|nodomain) echo "$m" ;; *) echo domain ;; esac
}
# 传输方式：vision=sing-box，xhttp=Xray。旧 env 无此键按 vision。
reality_transport() {
  local t
  t=$(env_get_from "$REALITY_ENV" REALITY_TRANSPORT)
  case "$t" in xhttp) echo xhttp ;; *) echo vision ;; esac
}
transport_label() {
  if [ "$1" = xhttp ]; then echo "Reality XHTTP"; else echo "Reality Vision"; fi
}
core_label() {
  if [ "$1" = xhttp ]; then echo "Xray"; else echo "sing-box"; fi
}
reality_endpoint() {
  local e
  e=$(env_get_from "$REALITY_ENV" REALITY_ENDPOINT)
  [ -n "$e" ] || e=$(env_get_from "$REALITY_ENV" REALITY_DOMAIN)
  echo "$e"
}
reality_sni() {
  local sni
  sni=$(env_get_from "$REALITY_ENV" REALITY_SNI)
  [ -n "$sni" ] || sni=$(env_get_from "$REALITY_ENV" REALITY_DOMAIN)
  echo "$sni"
}
mode_label() {
  if [ "$1" = nodomain ]; then echo "无域名"; else echo "有域名"; fi
}
region_label() {
  case "$1" in
    HK) echo "HK 香港" ;; SG) echo "SG 新加坡" ;; JP) echo "JP 日本" ;;
    TW) echo "TW 台湾" ;; KR) echo "KR 韩国" ;; US) echo "US 美国" ;;
    CA) echo "CA 加拿大" ;; EU) echo "EU 欧洲" ;; GB) echo "GB 英国" ;;
    GLOBAL) echo "全球" ;; MANUAL) echo "手动域名" ;; *) echo "$1" ;;
  esac
}

# 呈现节点信息+链接（安装/查看/编辑共用；从 reality.env 读）
# 节点信息整行绿色显示（仅终端；非终端不带颜色码。节点链接
# 整行绿色，颜色码在链接前后，终端复制时不带颜色码）
GREEN=""; RESET=""
if [ -t 1 ]; then GREEN=$(printf '\033[32m'); RESET=$(printf '\033[0m'); fi
# MX-REALITY 节点链接：标准 vless://，第三方客户端直接导入。
# 连接地址与 SNI 分开：无域名时地址是 VPS 地址，SNI 是目标域名。
reality_link() { # uuid 连接地址 端口 公钥 sid 名称 SNI 传输 路径
  local host=$2 encpath
  case "$host" in *:*) case "$host" in \[*\]) ;; *) host="[$host]" ;; esac ;; esac
  if [ "${8:-vision}" = xhttp ]; then
    encpath=$(printf '%s' "${9:-/}" | sed 's#/#%2F#g')
    echo "vless://$1@$host:$3?encryption=none&security=reality&sni=$7&fp=chrome&pbk=$4&sid=$5&type=xhttp&path=$encpath&mode=auto#$6"
  else
    echo "vless://$1@$host:$3?encryption=none&flow=xtls-rprx-vision&security=reality&sni=$7&fp=chrome&pbk=$4&sid=$5&type=tcp#$6"
  fi
}
print_reality_node() { # 前缀
  local pre=$1 mode endpoint sni pt nm region target transport xpath
  mode=$(reality_mode)
  transport=$(reality_transport)
  xpath=$(env_get_from "$REALITY_ENV" REALITY_PATH); xpath=${xpath:-/}
  endpoint=$(reality_endpoint)
  sni=$(reality_sni)
  pt=$(env_get_from "$REALITY_ENV" REALITY_PORT); pt=${pt:-$REALITY_DEFAULT_PORT}
  nm=$(env_get_from "$REALITY_ENV" REALITY_NAME); nm=${nm:-${endpoint%%.*}}
  region=$(env_get_from "$REALITY_ENV" REALITY_REGION)
  target=$(env_get_from "$REALITY_ENV" REALITY_TARGET)
  echo "${GREEN}${pre}协议：MX-REALITY $(transport_label "$transport")（$(core_label "$transport")）  端口：$pt${RESET}"
  if [ "$mode" = nodomain ]; then
    echo "${GREEN}${pre}方式：无域名 · $(region_label "${region:-GLOBAL}") · ${target:-$sni}${RESET}"
  else
    echo "${GREEN}${pre}方式：有域名 · Home Media Center 伪装站${RESET}"
    echo "${GREEN}${pre}域名：$endpoint${RESET}"
  fi
  echo "${GREEN}${pre}连接地址：$endpoint${RESET}"
  echo "${GREEN}${pre}SNI：$sni${RESET}"
  echo "${GREEN}${pre}名称：$nm${RESET}"
  [ "$transport" = xhttp ] && echo "${GREEN}${pre}路径：$xpath${RESET}"
  echo "${GREEN}${pre}节点链接：$(reality_link "$(env_get_from "$REALITY_ENV" REALITY_UUID)" "$endpoint" "$pt" "$(env_get_from "$REALITY_ENV" REALITY_PUB)" "$(env_get_from "$REALITY_ENV" REALITY_SID)" "$nm" "$sni" "$transport" "$xpath")${RESET}"
}

# 提问，回车保留原值：标签 原值，结果打到 stdout（提示走 stderr，不污染捕获）
ask_keep() {
  local _input
  printf "%s: " "$1" >&2
  if read -r _input; then ASK_EOF=0; else ASK_EOF=1; _input=""; fi
  printf "%s" "${_input:-$2}"
}

valid_port() {
  case "$1" in (*[!0-9]*|'') return 1 ;; esac
  [ "${#1}" -le 5 ] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

valid_domain() {
  [[ $1 =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]] || return 1
  ! valid_ipv4 "$1"
}

valid_ipv4() {
  local IFS=. a b c d extra
  read -r a b c d extra <<< "$1"
  [ -z "${extra:-}" ] || return 1
  for a in "$a" "$b" "$c" "$d"; do
    case "$a" in ''|*[!0-9]*) return 1 ;; esac
    [ "${#a}" -le 3 ] && [ "$a" -le 255 ] || return 1
  done
}
valid_ipv6() {
  local v=$1
  case "$v" in \[*\]) v=${v#[}; v=${v%]} ;; esac
  case "$v" in *:*) ;; *) return 1 ;; esac
  case "$v" in *[!0-9A-Fa-f:.]*) return 1 ;; esac
  case "$v" in *:::*|*:.*.*.*.*) return 1 ;; esac
  return 0
}
# 连接地址：域名、IPv4 或 IPv6（可带 []，保存时去掉 []）
valid_endpoint() {
  valid_domain "$1" || valid_ipv4 "$1" || valid_ipv6 "$1"
}
normalize_endpoint() {
  local v=$1
  case "$v" in \[*\]) v=${v#[}; v=${v%]} ;; esac
  printf '%s' "$v"
}

# 账号/密码：不能含空白和 shell 元字符（env 会被 OpenRC 当 shell 脚本
# source，未加引号的值里 ; & | $ ` 等会被执行）。@ : / # 等链接分隔符可以，
# 链接里会 URL 编码。
valid_credential() {
  case "$1" in
    ''|*[[:space:]]*|*'$'*|*'`'*|*'"'*|*"'"*|*\\*|*';'*|*'&'*|*'|'*|*'<'*|*'>'*|*'('*|*')'*|*'{'*|*'}'*|*'~'*)
      return 1 ;;
  esac
  return 0
}

# 名称进链接的 #片段且不编码，额外不能含 # / ?
valid_name() {
  valid_credential "$1" || return 1
  case "$1" in (*'#'*|*'/'*|*'?'*) return 1 ;; esac
  return 0
}


# 端口冲突检查（安装/编辑共用）：无冲突返回 0，冲突时把原因
# 打到 stdout 并返回 1，调用方拒绝并提示。80 无条件保留
# （证书申请 standalone 占用）。
port_conflict() { # 端口
  local port=$1
  if [ "$port" -eq 80 ]; then
    echo "端口 80 已被证书申请占用，换一个端口"
    return 1
  fi
  return 0
}

# ---- 服务定义（按 env 文件生成，安装/编辑/证书同步共用）----
svc_file() { # 服务名
  detect_os
  if [ "$PKG" = apk ]; then echo "$OPENRC_DIR/$1"
  else echo "$SYSTEMD_DIR/$1.service"; fi
}

write_service_for() { # 服务名 二进制 参数 env文件 描述
  local svc=$1 bin=$2 args=$3 envf=$4 desc=$5 f
  detect_os
  f=$(svc_file "$svc")
  mkdir -p "$(dirname "$f")"
  if [ "$PKG" = apk ]; then
    cat > "$f" <<EOF
#!/sbin/openrc-run
name="$svc"
command="$bin"
command_args="$args"
command_background=true
pidfile="/run/$svc.pid"
output_log="/var/log/$svc.log"
error_log="/var/log/$svc.log"
start_pre() {
  # 日志超过 1MiB 就截断，避免小硬盘被日志吃满
  if [ -f "/var/log/$svc.log" ] && [ "$(wc -c < "/var/log/$svc.log" 2>/dev/null || echo 0)" -gt 1048576 ]; then
    : > "/var/log/$svc.log" 2>/dev/null || true
  fi
}
set -a
. "$envf"
set +a
depend() { need net; }
EOF
    chmod +x "$f"
    rc-update add "$svc" default >/dev/null 2>&1 \
      || echo "警告：开机自启设置失败，服务本身不受影响。"
  else
    cat > "$f" <<EOF
[Unit]
Description=$desc
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=$envf
ExecStart=$bin $args
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
LogRateLimitIntervalSec=30s
LogRateLimitBurst=100

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "$svc" >/dev/null 2>&1 \
      || echo "警告：开机自启设置失败，服务本身不受影响。"
  fi
}

restart_service_for() { # 服务名
  detect_os
  if [ "$PKG" = apk ]; then
    rc-service "$1" restart
  else
    systemctl daemon-reload
    systemctl restart "$1"
  fi
}
service_active_for() { # 服务名
  detect_os
  if [ "$PKG" = apk ]; then
    rc-service "$1" status >/dev/null 2>&1
  else
    systemctl is-active --quiet "$1"
  fi
}
# 重启并确认真的起来了：服务名 标签。失败重试一次。
# 写 env/证书后必须走这里：只看 is-active 会被没重启成功的旧进程骗过
# （旧进程还活着、拿着旧 PSK/临时证书，节点认证失败），重启失败
# 也不能静默吞掉。
restart_verify() {
  local svc=$1 label=$2 try=0
  while [ "$try" -lt 2 ]; do
    try=$((try + 1))
    if restart_service_for "$svc"; then
      sleep 2
      service_active_for "$svc" && return 0
    fi
    sleep 2
  done
  echo "警告：$label 服务重启后未确认运行，请检查端口是否被占用、服务状态是否正常。"
  return 1
}
stop_service_for() { # 服务名，卸载用，失败不中断
  local svc=$1
  detect_os
  if [ "$PKG" = apk ]; then
    rc-service "$svc" stop 2>/dev/null || true
    rc-update del "$svc" default 2>/dev/null || true
  else
    systemctl stop "$svc" 2>/dev/null || true
    systemctl disable "$svc" 2>/dev/null || true
  fi
  rm -f "$(svc_file "$svc")" "$SYSTEMD_DIR/$svc.service" "$OPENRC_DIR/$svc" \
        "$RUN_DIR/$svc.pid" "$LOG_DIR/$svc.log"
  [ "$PKG" = apk ] || systemctl daemon-reload 2>/dev/null || true
}
# ---- 证书 ----
# certbot 申请/续期（standalone 占 80）：域名 [额外参数]
# RSA + ISRG Root X1 链：安卓信任库对新 ECDSA YE 链支持差，手机会报证书问题
certbot_issue() {
  local domain=$1
  shift
  certbot certonly --cert-name "$domain" --standalone -d "$domain" \
    --non-interactive --agree-tos --key-type rsa --rsa-key-size 2048 \
    --preferred-chain "ISRG Root X1" "$@" --keep-until-expiring --max-log-backups 0 >/dev/null 2>&1
}

# 申请证书：certbot standalone 自己占 80。域名 [邮箱]
issue_cert() {
  local domain=$1 email=${2:-}
  if [ -n "$email" ]; then
    certbot_issue "$domain" -m "$email"
  else
    certbot_issue "$domain" --register-unsafely-without-email
  fi
}

# 选当前可用证书：LE 已有 > 临时自签（等 certbot 签发后切换）。
# 结果写入全局 CERT / KEY。域名
pick_cert() {
  if [ -f "$LE_DIR/live/$1/fullchain.pem" ]; then
    CERT=$LE_DIR/live/$1/fullchain.pem
    KEY=$LE_DIR/live/$1/privkey.pem
  else
    mkdir -p "$CFG_DIR"
    openssl req -x509 -newkey rsa:2048 -keyout "$CFG_DIR/temp.key" -out "$CFG_DIR/temp.crt" \
      -days 7 -nodes -subj "/CN=$1" >/dev/null 2>&1 || die "临时证书生成失败"
    CERT=$CFG_DIR/temp.crt
    KEY=$CFG_DIR/temp.key
  fi
}

# MTU 修复：有些云厂商 DHCP 下发默认路由 MTU 9001（jumbo），网卡只有 1500，
# TLS 证书大包在路径上被卡死，客户端连接超时。检测到路由 MTU 大于网卡 MTU
# 就改回网卡 MTU，并开启 tcp_mtu_probing 持久化。失败只警告，不中断安装。
fix_mtu() {
  mkdir -p "$(dirname "$MTU_CONF")" 2>/dev/null || true
  printf 'net.ipv4.tcp_mtu_probing = 1\n' > "$MTU_CONF" 2>/dev/null || true
  sysctl -w net.ipv4.tcp_mtu_probing=1 >/dev/null 2>&1 || true
  command -v ip >/dev/null 2>&1 || return 0
  local line dev gw route_mtu iface_mtu
  line=$(ip route show default 2>/dev/null | head -1)
  [ -n "$line" ] || return 0
  dev=$(printf '%s\n' "$line" | sed -n 's/.* dev \([^ ]*\).*/\1/p')
  gw=$(printf '%s\n' "$line" | sed -n 's/.* via \([^ ]*\).*/\1/p')
  route_mtu=$(printf '%s\n' "$line" | sed -n 's/.* mtu \([0-9]*\).*/\1/p')
  [ -n "$dev" ] || return 0
  iface_mtu=$(cat "/sys/class/net/$dev/mtu" 2>/dev/null || echo 1500)
  case "$iface_mtu" in ''|*[!0-9]*) iface_mtu=1500 ;; esac
  if [ -n "$route_mtu" ] && [ "$route_mtu" -gt "$iface_mtu" ]; then
    echo "检测到默认路由 MTU $route_mtu 大于网卡 $dev 的 $iface_mtu，修正为 $iface_mtu。"
    if [ -n "$gw" ]; then
      ip route change default via "$gw" dev "$dev" mtu "$iface_mtu" 2>/dev/null \
        || echo "警告：路由 MTU 修正失败，节点可能连接超时，请手动检查 ip route。"
    else
      ip route change default dev "$dev" mtu "$iface_mtu" 2>/dev/null \
        || echo "警告：路由 MTU 修正失败，节点可能连接超时，请手动检查 ip route。"
    fi
    ip route flush cache 2>/dev/null || true
    # dhcpcd 下发的 interface_mtu 是 9001 来源，注释掉防止重启后复发
    if [ -f "$DHCPCD_CONF" ] && grep -q '^option interface_mtu' "$DHCPCD_CONF"; then
      cp -a "$DHCPCD_CONF" "$DHCPCD_CONF.bak-px-mtu" 2>/dev/null || true
      sed -i 's/^option interface_mtu/#option interface_mtu/' "$DHCPCD_CONF" 2>/dev/null || true
    fi
  fi
  return 0
}

# socket/TCP 缓冲上限：系统默认 net.core.rmem_max/wmem_max
# （常约 200KiB）会截断大窗口，视频突发时缓冲溢出丢包、
# 吞吐上不去。放宽到
# 16MiB 并持久化（Alpine/Debian 都读 /etc/sysctl.d/*.conf）。
# 失败只警告不中断安装（与 fix_mtu 同风格）。
tune_socket_buffers() {
  mkdir -p "$(dirname "$MX_SYSCTL_CONF")" 2>/dev/null || true
  printf 'net.core.rmem_max = 16777216\nnet.core.wmem_max = 16777216\nnet.ipv4.tcp_rmem = 4096 87380 16777216\nnet.ipv4.tcp_wmem = 4096 65536 16777216\n' \
    > "$MX_SYSCTL_CONF" 2>/dev/null || true
  sysctl -p "$MX_SYSCTL_CONF" >/dev/null 2>&1 || {
    sysctl -w net.core.rmem_max=16777216 >/dev/null 2>&1 || true
    sysctl -w net.core.wmem_max=16777216 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.tcp_rmem="4096 87380 16777216" >/dev/null 2>&1 || true
    sysctl -w net.ipv4.tcp_wmem="4096 65536 16777216" >/dev/null 2>&1 || true
  }
  return 0
}

enable_bbr() {
  mkdir -p "$(dirname "$BBR_CONF")"
  cat > "$BBR_CONF" <<EOF
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
  modprobe tcp_bbr 2>/dev/null || true
  sysctl -p "$BBR_CONF" >/dev/null 2>&1 || {
    sysctl -w net.core.default_qdisc=fq >/dev/null 2>&1 || true
    sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1 || true
  }
  echo "BBR 已开启并持久化（$BBR_CONF）"
  echo "当前拥塞控制：$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo 未知)"
  echo "当前队列算法：$(sysctl -n net.core.default_qdisc 2>/dev/null || echo 未知)"
  fix_mtu
  tune_socket_buffers
}

# 旧快捷键 sb/reality 已改名 mx：确认是本脚本装的才删，
# 避免误删同名文件。
remove_old_shortcut() {
  local old
  for old in "${SHORTCUT_OLD:-}" "${SHORTCUT_OLD2:-}" /usr/bin/sb; do
    [ -n "$old" ] && [ "$old" != "$SHORTCUT" ] || continue
    if [ -f "$old" ] && grep -q 'MX-REALITY' "$old" 2>/dev/null; then
      rm -f "$old" 2>/dev/null || true
    fi
  done
}

# 快捷键 mx：把本脚本装到 /usr/local/bin/mx，以后输入
# mx 进菜单。一键运行/安装/编辑/更新时先装好，安装中途
# 失败也能输入 mx 重试；只在卸载脚本时删除。
# 失败返回 1，调用方明确报错，不静默跳过。
shortcut_ok() { # 文件：存在、可执行、是本脚本且语法正确
  [ -f "$1" ] && [ -x "$1" ] || return 1
  head -1 "$1" 2>/dev/null | grep -q '^#!/bin/bash' || return 1
  grep -q 'MX-REALITY' "$1" 2>/dev/null || return 1
  bash -n "$1" 2>/dev/null || return 1
}
install_shortcut() {
  local src dst dir
  dir=$(dirname "$SHORTCUT")
  mkdir -p "$dir" 2>/dev/null || { echo "错误：mx 快捷键安装失败（无法创建目录 $dir）" >&2; return 1; }
  case "$0" in
    /dev/fd/*|/proc/self/fd/*|bash|sh|-bash|-sh)
      # 一键管道运行时 $0 是 fd，从仓库重新拉一份装成 mx
      if curl -fsSL --connect-timeout 15 --retry 3 --retry-delay 2 --max-time 60 \
          https://raw.githubusercontent.com/bestmiao/mx/main/server/install-reality.sh \
          -o "$SHORTCUT.tmp" 2>/dev/null \
        && chmod +x "$SHORTCUT.tmp" && shortcut_ok "$SHORTCUT.tmp" \
        && mv "$SHORTCUT.tmp" "$SHORTCUT"; then
        :
      else
        rm -f "$SHORTCUT.tmp"
        echo "错误：mx 快捷键安装失败（拉取脚本失败，检查网络后重跑一键命令）" >&2
        return 1
      fi ;;
    *)
      [ -f "$0" ] || { echo "错误：mx 快捷键安装失败（找不到脚本文件 $0）" >&2; return 1; }
      src=$(readlink -f "$0" 2>/dev/null || echo "$0")
      dst=$(readlink -f "$SHORTCUT" 2>/dev/null || echo "$SHORTCUT")
      if [ "$src" = "$dst" ]; then
        chmod +x "$SHORTCUT" 2>/dev/null || true
      elif cat "$0" > "$SHORTCUT.tmp" && chmod +x "$SHORTCUT.tmp" \
          && shortcut_ok "$SHORTCUT.tmp" && mv "$SHORTCUT.tmp" "$SHORTCUT"; then
        :
      else
        rm -f "$SHORTCUT.tmp"
        echo "错误：mx 快捷键安装失败（无法写入 $SHORTCUT）" >&2
        return 1
      fi ;;
  esac
  shortcut_ok "$SHORTCUT" || { echo "错误：mx 快捷键安装失败（$SHORTCUT 不可执行）" >&2; return 1; }
  # 默认路径不在 PATH 时再装一份到 /usr/bin，保证直接输入 mx 能用
  if [ "$SHORTCUT" = /usr/local/bin/mx ]; then
    case ":$PATH:" in
      *":/usr/local/bin:"*) ;;
      *)
        if [ -w /usr/bin ] && cp "$SHORTCUT" /usr/bin/mx.tmp.$$ 2>/dev/null \
          && chmod +x /usr/bin/mx.tmp.$$ && mv /usr/bin/mx.tmp.$$ /usr/bin/mx; then
          :
        else
          rm -f /usr/bin/mx.tmp.$$
          echo "错误：mx 快捷键已写入 $SHORTCUT，但该目录不在 PATH 且 /usr/bin 写入失败" >&2
          return 1
        fi ;;
    esac
  fi
  remove_old_shortcut
  return 0
}
ensure_shortcut() {
  install_shortcut || die "mx 快捷键没装上，先解决上面错误再继续（节点未改动）"
}

# ---- 无域名：地区与目标域名校验 ----
# 候选池只作名单，安装时必须在本机逐个严格校验；校验不过
# 直接淘汰，不回退到未经校验的域名。
candidate_pool() { # 地区 -> 每行 "地区 域名"
  case "$1" in
    HK) printf '%s\n' "HK www.cityu.edu.hk" "HK www.pacificplace.com.hk" "HK www.k11musea.com" "HK www.cathaypacific.com" "HK www.mandarinoriental.com" ;;
    SG) printf '%s\n' "SG www.nus.edu.sg" "SG www.singaporeair.com" "SG www.marinabaysands.com" "SG www.visitsingapore.com" "SG www.capitaland.com" ;;
    JP) printf '%s\n' "JP www.sony.jp" "JP www.nintendo.co.jp" "JP www.uniqlo.com" "JP www.asics.com" "JP www.rakuten.co.jp" ;;
    TW) printf '%s\n' "TW www.msi.com" "TW www.gigabyte.com" "TW www.evaair.com" "TW www.acer.com" "TW www.benq.com" ;;
    KR) printf '%s\n' "KR www.naver.com" "KR www.samsung.com" "KR www.koreanair.com" "KR www.coupang.com" "KR www.lg.com" ;;
    US) printf '%s\n' "US www.ebay.com" "US www.airbnb.com" "US www.ups.com" "US www.amd.com" "US www.harvard.edu" ;;
    CA) printf '%s\n' "CA www.utoronto.ca" "CA www.aircanada.com" "CA www.uwo.ca" ;;
    EU) printf '%s\n' "EU www.bosch.com" "EU www.adidas.com" "EU www.bmw.com" "EU www.mercedes-benz.com" "EU www.sap.com" ;;
    GB) printf '%s\n' "GB www.virginatlantic.com" "GB www.marksandspencer.com" "GB www.unilever.com" "GB www.arm.com" "GB www.cam.ac.uk" ;;
    GLOBAL) printf '%s\n' "GLOBAL www.kernel.org" "GLOBAL addons.mozilla.org" "GLOBAL www.python.org" "GLOBAL www.openssl.org" "GLOBAL www.debian.org" ;;
  esac
}

normalize_region() {
  local r
  r=$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]' | tr -d ' \r\n')
  case "$r" in
    HK|SG|JP|TW|KR|US|CA|EU|GB|GLOBAL|MANUAL) echo "$r" ;;
    UK) echo GB ;;
    DE|FR|NL|IT|ES|PT|BE|LU|AT|CH|PL|CZ|SK|HU|RO|BG|HR|SI|DK|SE|NO|FI|IS|IE|EE|LV|LT|GR|MT|CY) echo EU ;;
    *) echo GLOBAL ;;
  esac
}

detect_region() {
  local r="" url
  if [ -n "${MX_REGION:-}" ]; then normalize_region "$MX_REGION"; return 0; fi
  for url in https://ipinfo.io/country https://ifconfig.co/country-iso https://ipapi.co/country_code; do
    r=$(curl -fsS --connect-timeout 3 --max-time 5 "$url" 2>/dev/null | head -1 | tr -d ' \r\n' || true)
    case "$r" in [A-Za-z][A-Za-z]) normalize_region "$r"; return 0 ;; esac
  done
  echo GLOBAL
}

detect_public_endpoint() {
  local ip="" url
  if [ -n "${MX_PUBLIC_IP:-}" ]; then normalize_endpoint "$MX_PUBLIC_IP"; return 0; fi
  for url in https://api.ipify.org https://ifconfig.me/ip https://api64.ipify.org; do
    ip=$(curl -fsS --connect-timeout 3 --max-time 5 "$url" 2>/dev/null | head -1 | tr -d ' \r\n' || true)
    if valid_endpoint "$ip"; then normalize_endpoint "$ip"; return 0; fi
  done
  return 1
}

# 一次 TLS 握手并校验 TLS1.3/H2/证书与 SNI 匹配；输出耗时 ms。
# $1=域名 $2=可选 groups 参数。失败返回 1。
tls_handshake_ms() {
  local host=$1 groups=${2:-} out start end rc
  start=$(date +%s%N 2>/dev/null || echo 0)
  if [ -n "$groups" ]; then
    out=$(printf '' | openssl s_client -connect "$host:443" -servername "$host" \
      -alpn h2 -tls1_3 -groups "$groups" -verify_hostname "$host" \
      -verify_return_error 2>&1) && rc=0 || rc=$?
    # 老 OpenSSL 用 -curves；参数不支持时再试一次
    if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qi 'unknown option\|invalid option\|usage:'; then
      out=$(printf '' | openssl s_client -connect "$host:443" -servername "$host" \
        -alpn h2 -tls1_3 -curves "$groups" -verify_hostname "$host" \
        -verify_return_error 2>&1) && rc=0 || rc=$?
    fi
  else
    out=$(printf '' | openssl s_client -connect "$host:443" -servername "$host" \
      -alpn h2 -tls1_3 -verify_hostname "$host" \
      -verify_return_error 2>&1) && rc=0 || rc=$?
  fi
  end=$(date +%s%N 2>/dev/null || echo 0)
  [ "$rc" -eq 0 ] || return 1
  printf '%s' "$out" | grep -Eqi 'Protocol version:[[:space:]]*TLSv1\.3|Protocol[[:space:]]*:[[:space:]]*TLSv1\.3|New,[[:space:]]*TLSv1\.3' || return 1
  printf '%s' "$out" | grep -Eqi 'ALPN protocol:[[:space:]]*h2|ALPN[[:space:]]*:[[:space:]]*h2' || return 1
  printf '%s' "$out" | grep -Eqi 'Verification: OK|Verify return code: 0' || return 1
  case "$start$end" in *[!0-9]*|'') echo 999999; return 0 ;; esac
  if [ "$end" -gt "$start" ]; then echo $(( (end - start) / 1000000 )); else echo 0; fi
}

# 严格校验目标域名。成功 stdout: "排序组|中位ms|类型|域名"
# 排序组 0=Direct，1=企业CDN；失败 stderr 给原因并返回 1。
validate_target_domain() { # 域名
  local host=$1 headers status location loc_host lower cdn rank
  local t1 t2 t3 median
  valid_domain "$host" || { echo "$host：域名格式不对" >&2; return 1; }
  headers=$(curl -sSI --connect-timeout 5 --max-time 10 --max-redirs 0 \
    -A 'Mozilla/5.0' "https://$host/" 2>/dev/null) \
    || { echo "$host：HTTPS 连接失败" >&2; return 1; }
  status=$(printf '%s\n' "$headers" | head -1 | awk '{print $2}' | tr -d '\r')
  case "$status" in
    301|302|307|308)
      location=$(printf '%s\n' "$headers" | sed -n 's/^[Ll]ocation:[[:space:]]*//p' | head -1 | tr -d '\r')
      loc_host=$(printf '%s' "$location" | sed -E 's#^[A-Za-z][A-Za-z0-9+.-]*://([^/:]+).*#\1#')
      if [ -n "$loc_host" ] && [ "$loc_host" != "$location" ]; then
        echo "$host：根路径跳转到 $loc_host，请改用跳转完成后的域名" >&2
      else
        echo "$host：根路径跳转（$status），不用跳转域名" >&2
      fi
      return 1 ;;
    [0-9][0-9][0-9]) ;;
    *) echo "$host：HTTPS 状态异常" >&2; return 1 ;;
  esac
  lower=$(printf '%s' "$headers" | tr '[:upper:]' '[:lower:]')
  # CNAME 辅助判断（查不到不淘汰，响应头仍是主判断）
  local cname=""
  cname=$(curl -fsS --connect-timeout 3 --max-time 5 \
    "https://dns.google/resolve?name=$host&type=CNAME" 2>/dev/null \
    | tr '[:upper:]' '[:lower:]' || true)
  if printf '%s\n%s' "$lower" "$cname" | grep -Eq 'cf-ray:|cf-cache-status:|server:[[:space:]]*cloudflare|cloudflare\.net|cloudflare\.com'; then
    echo "$host：Cloudflare，淘汰" >&2; return 1
  fi
  if printf '%s\n%s' "$lower" "$cname" | grep -Eq 'x-amz-cf-id:|x-amz-cf-pop:|cloudfront'; then
    echo "$host：CloudFront，淘汰" >&2; return 1
  fi
  cdn=Direct; rank=0
  if printf '%s\n%s' "$lower" "$cname" | grep -Eq 'akamai|edgekey|edgesuite|fastly|x-served-by:|x-azure-ref:|x-sucuri-id:|x-vercel-id:|x-nf-request-id:|imperva|incapdns|edgecast|azureedge|azurefd|stackpath|cdn77|bunnycdn|sucuri'; then
    cdn=CDN; rank=1
  fi
  t1=$(tls_handshake_ms "$host") \
    || { echo "$host：TLS 1.3 / H2 / SNI 与证书匹配校验失败" >&2; return 1; }
  tls_handshake_ms "$host" X25519 >/dev/null \
    || { echo "$host：不支持 X25519" >&2; return 1; }
  t2=$(tls_handshake_ms "$host") || { echo "$host：第二次握手失败" >&2; return 1; }
  t3=$(tls_handshake_ms "$host") || { echo "$host：第三次握手失败" >&2; return 1; }
  median=$(printf '%s\n%s\n%s\n' "$t1" "$t2" "$t3" | sort -n | sed -n '2p')
  echo "$rank|$median|$cdn|$host"
}

# 校验一批候选（并发 4），成功行按 Direct 优先、延迟排序输出。
validate_candidates() { # [所选地区] stdin: 地区 域名
  local selected=${1:-GLOBAL} dir n=0 region host
  dir=$(mktemp -d) || return 1
  while read -r region host; do
    [ -n "${host:-}" ] || continue
    n=$((n + 1))
    (
      if out=$(validate_target_domain "$host" 2>"$dir/$n.err"); then
        # 排序：所选地区 Direct > 全球 Direct > 所选地区 CDN > 全球 CDN
        local rank ms cdn h extra=0
        IFS='|' read -r rank ms cdn h <<< "$out"
        if [ "$selected" != GLOBAL ] && [ "$region" != "$selected" ]; then extra=1; fi
        echo "$((rank * 2 + extra))|$ms|$cdn|$h|$region" > "$dir/$n.ok"
      fi
    ) </dev/null &
    if [ $((n % 4)) -eq 0 ]; then wait; fi
  done
  wait
  cat "$dir"/*.ok 2>/dev/null | sort -t'|' -k1,1n -k2,2n
  # 淘汰原因打到 stderr，方便看为什么没通过
  cat "$dir"/*.err 2>/dev/null >&2 || true
  rm -rf "$dir"
}

choose_region() { # 默认地区 -> stdout 地区代码
  local detected=$1 choice defnum=10
  case "$detected" in
    HK) defnum=1 ;; SG) defnum=2 ;; JP) defnum=3 ;; TW) defnum=4 ;;
    KR) defnum=5 ;; US) defnum=6 ;; CA) defnum=7 ;; EU) defnum=8 ;;
    GB) defnum=9 ;; GLOBAL) defnum=10 ;; MANUAL) defnum=11 ;;
  esac
  {
    echo ""
    echo "地区：自动检测 $(region_label "$detected")（可手动改）"
    echo "  1. HK 香港    2. SG 新加坡  3. JP 日本    4. TW 台湾"
    echo "  5. KR 韩国    6. US 美国    7. CA 加拿大  8. EU 欧洲"
    echo "  9. GB 英国   10. 全球      11. 手动域名"
  } >&2
  choice=$(ask_keep "请选择地区 [1-11]（回车 $defnum）" "$defnum")
  case "$choice" in
    1) echo HK ;; 2) echo SG ;; 3) echo JP ;; 4) echo TW ;;
    5) echo KR ;; 6) echo US ;; 7) echo CA ;; 8) echo EU ;;
    9) echo GB ;; 10) echo GLOBAL ;; 11) echo MANUAL ;;
    HK|SG|JP|TW|KR|US|CA|EU|GB|GLOBAL|MANUAL) echo "$choice" ;;
    *) echo "$detected" ;;
  esac
}

# 选择目标域名，结果写全局 TARGET/SNI/CDN_TYPE/REGION。
# $1=预设地区（可空） $2=预设目标域名（可空，手动校验）
choose_target_domain() {
  local preset_region=${1:-} preset_target=${2:-}
  local detected region results line rank ms cdn host cregion choice i
  if [ -n "$preset_target" ]; then
    echo "正在校验目标域名 $preset_target …" >&2
    line=$(validate_target_domain "$preset_target") \
      || die "目标域名校验未通过：$preset_target（须不跳转、TLS 1.3、X25519、H2、SNI 与证书匹配，且非 Cloudflare/CloudFront）"
    IFS='|' read -r rank ms cdn host <<< "$line"
    TARGET=$host; SNI=$host; CDN_TYPE=$cdn
    REGION=$(normalize_region "${preset_region:-MANUAL}")
    [ -n "$preset_region" ] || REGION=MANUAL
    echo "校验通过：$host · $cdn · ${ms} ms · ✓不跳转 ✓TLS 1.3 ✓X25519 ✓H2 ✓SNI 一致" >&2
    return 0
  fi
  detected=$(detect_region)
  if [ -n "$preset_region" ]; then
    region=$(normalize_region "$preset_region")
  else
    region=$(choose_region "$detected")
  fi
  while true; do
    REGION=$region
    if [ "$region" = MANUAL ]; then
      local manual
      manual=$(ask_keep "目标域名" "")
      [ -n "$manual" ] || die "目标域名不能为空"
      choose_target_domain MANUAL "$manual"
      return 0
    fi
    echo "正在按地区 $(region_label "$region") 校验候选域名…" >&2
    if [ "$region" = GLOBAL ]; then
      results=$(candidate_pool GLOBAL | validate_candidates GLOBAL)
    else
      results=$( { candidate_pool "$region"; candidate_pool GLOBAL; } | validate_candidates "$region" )
    fi
    if [ -z "$results" ]; then
      echo "地区 $(region_label "$region") 没有校验通过的候选域名。" >&2
      if [ "${ASK_EOF:-0}" = 1 ]; then
        die "没有校验通过的目标域名，请换地区或用 --target 手动指定"
      fi
      region=$(choose_region GLOBAL)
      if [ "${ASK_EOF:-0}" = 1 ] && [ "$region" = GLOBAL ]; then
        # 输入已结束时只再试一次全球池，避免死循环
        results=$(candidate_pool GLOBAL | validate_candidates GLOBAL)
        [ -n "$results" ] || die "没有校验通过的目标域名，请换地区或用 --target 手动指定"
      else
        continue
      fi
    fi
    echo "" >&2
    echo "候选域名（校验通过）" >&2
    i=0
    while IFS='|' read -r rank ms cdn host cregion; do
      i=$((i + 1))
      echo "  $i. $host  $(region_label "$cregion") · ${ms} ms · $cdn" >&2
      echo "     ✓不跳转 ✓TLS 1.3 ✓X25519 ✓H2 ✓SNI 一致" >&2
    done <<< "$results"
    choice=$(ask_keep "请选择 [1-$i]（回车 1）" "1")
    case "$choice" in ''|*[!0-9]*) choice=1 ;; esac
    if [ "$choice" -lt 1 ] || [ "$choice" -gt "$i" ]; then choice=1; fi
    line=$(printf '%s\n' "$results" | sed -n "${choice}p")
    IFS='|' read -r rank ms cdn host cregion <<< "$line"
    TARGET=$host; SNI=$host; CDN_TYPE=$cdn; REGION=$cregion
    return 0
  done
}

# ---- 依赖与预编译二进制（1G 硬盘：不在机上编译）----
cleanup_package_cache() {
  rm -rf /var/cache/apk/* /var/cache/apt/archives/*.deb \
    /var/lib/apt/lists/* 2>/dev/null || true
  if command -v apt-get >/dev/null 2>&1; then
    apt-get clean >/dev/null 2>&1 || true
  fi
  return 0
}

# 可用空间（MB）：路径所在文件系统，取不到输出空
free_mb() {
  df -Pk "${1:-/}" 2>/dev/null | awk 'NR == 2 { print int($4 / 1024) }'
}

# 下载/更新前空间检查：sing-box 本体约 70-80MB，更新时
# 新旧两份短暂共存；空间不够先清包缓存，再不够就停，
# 不装半成品、不动已装节点。
require_free_mb() { # 需要 MB 说明
  local need=$1 avail
  cleanup_package_cache
  avail=$(free_mb /)
  if [ -n "$avail" ] && [ "$avail" -lt "$need" ]; then
    die "磁盘空间不足：可用 ${avail}MB，$2至少需要 ${need}MB（1G 硬盘请先清理日志/缓存后重跑，已装节点不受影响）"
  fi
}

install_deps() { # [domain|nodomain] [vision|xhttp]：只装缺的；无域名不装 certbot
  local mode=${1:-domain} transport=${2:-vision} pkgs=""
  command -v curl >/dev/null 2>&1 || pkgs="$pkgs curl"
  command -v openssl >/dev/null 2>&1 || pkgs="$pkgs openssl"
  [ -f /etc/ssl/certs/ca-certificates.crt ] || pkgs="$pkgs ca-certificates"
  if [ "$mode" = domain ]; then
    command -v certbot >/dev/null 2>&1 || pkgs="$pkgs certbot"
  fi
  if [ "$transport" = xhttp ]; then
    command -v unzip >/dev/null 2>&1 || pkgs="$pkgs unzip"
  fi
  [ -n "$pkgs" ] || return 0
  detect_os
  if [ "$PKG" = apk ]; then
    # shellcheck disable=SC2086
    apk add --no-cache $pkgs >/dev/null \
      || die "依赖安装失败（apk）"
  else
    # shellcheck disable=SC2086
    { apt-get update -qq && apt-get install -y -qq $pkgs >/dev/null; } \
      || die "依赖安装失败（apt-get）"
  fi
  cleanup_package_cache
}

# 临时目录优先放 tmpfs（/dev/shm 够 48MB 时），下载包不占
# 硬盘；不够才落磁盘，用完立刻删。
make_tmp() {
  local shm_avail
  if [ -d /dev/shm ] && [ -w /dev/shm ]; then
    shm_avail=$(free_mb /dev/shm)
    if [ -n "$shm_avail" ] && [ "$shm_avail" -ge 48 ]; then
      TMP=$(mktemp -d /dev/shm/mx-reality.XXXXXX 2>/dev/null) && return 0
    fi
  fi
  TMP=$(mktemp -d)
}
cleanup_tmp() {
  [ -n "${TMP:-}" ] && rm -rf "$TMP"
  TMP=""
  PREPARED=0
  trap - EXIT 2>/dev/null || true
}

# 下载预编译伪装站并校验 sha256，直接下到目标同目录临时
# 文件，校验后原子改名；峰值只有新旧两份小二进制。
download_decoy() {
  local label=$1 bin=$2 arch name want got tmpbin
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) return 1 ;;
  esac
  name=mx-decoy-linux-$arch
  [ -n "$TMP" ] || make_tmp
  if [ ! -f "$TMP/sha256sums.txt" ]; then
    curl -fsSL --connect-timeout 15 --retry 3 --retry-delay 2 --max-time 60 \
      "$BIN_BASE_URL/sha256sums.txt" \
      -o "$TMP/sha256sums.txt" 2>/dev/null || return 1
  fi
  want=$(awk -v n="$name" '$2 == n { print $1 }' "$TMP/sha256sums.txt" | head -1)
  [ -n "$want" ] || return 1
  mkdir -p "$(dirname "$bin")"
  tmpbin="$bin.tmp.$$"
  rm -f "$tmpbin"
  curl -fsSL --connect-timeout 15 --retry 3 --retry-delay 2 --max-time 300 \
    "$BIN_BASE_URL/$name" -o "$tmpbin" 2>/dev/null || { rm -f "$tmpbin"; return 1; }
  if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$tmpbin" | awk '{ print $1 }')
  else
    got=$(openssl dgst -sha256 "$tmpbin" | awk '{ print $NF }')
  fi
  if [ "$got" != "$want" ]; then rm -f "$tmpbin"; return 1; fi
  chmod 755 "$tmpbin" || { rm -f "$tmpbin"; return 1; }
  mv "$tmpbin" "$bin" || { rm -f "$tmpbin"; return 1; }
  rm -f "$TMP/sha256sums.txt"
  return 0
}

# 只用预编译 mx-decoy；下载失败就停，绝不在机上编译
# （Go 工具链+缓存会吃掉几百 MB，1G 硬盘扛不住）。
ensure_decoy() {
  require_free_mb 96 "安装伪装站"
  download_decoy MX-REALITY "$DECOY_BIN" \
    || die "mx-decoy 预编译二进制下载或校验失败，检查网络后重跑（不在机上编译，已装节点不受影响）"
}

# 安装前准备：依赖只装缺的，临时目录用完即删。
prepare_install() { # [domain|nodomain] [vision|xhttp]
  [ "$PREPARED" = 1 ] && return 0
  install_deps "${1:-domain}" "${2:-vision}"
  mkdir -p "$CFG_DIR"
  if [ "${1:-domain}" = domain ]; then
    mkdir -p "$ACME_WEBROOT/.well-known/acme-challenge"
  fi
  chmod 700 "$CFG_DIR"
  make_tmp
  trap 'cleanup_tmp' EXIT
  PREPARED=1
}

# 历史迁移清理：旧 mx-core 二进制文件（与新伪装站同路径时不删）
# 与旧 node.env 配置
remove_old_core() {
  if [ -n "${OLD_BIN:-}" ] && [ "$OLD_BIN" != "$DECOY_BIN" ]; then
    rm -f "$OLD_BIN" 2>/dev/null || true
  fi
  rm -f "$CFG_DIR/node.env" 2>/dev/null || true
}

# 安装收尾：BBR/调优+mx 快捷键+清理旧 mx-core 文件+删临时目录。
finish_install() {
  # 新装默认开 BBR+fq（+MTU/缓冲调优，enable_bbr 内含）：
  # 以前只有菜单 6 和更新路径开，新节点跑默认 cubic，
  # 高 RTT 视频单流吞吐差一截。失败只警告不中断收尾。
  enable_bbr || echo "警告：BBR/缓冲调优未完全成功，节点不受影响，可稍后选菜单 6 重试。"
  remove_old_core
  ensure_shortcut
  cleanup_package_cache
  cleanup_tmp
}

# ---- MX-REALITY（sing-box 内核）----
# 下载官方 sing-box 固定版并校验 sha256，只装本体二进制。
# 已装同版本直接跳过（更新时版本变了才重下）。
download_singbox() {
  local arch want got name tmpbin suffix="" out
  detect_os
  if [ -x "$SB_BIN" ] && "$SB_BIN" version 2>/dev/null | head -1 | grep -q "sing-box version $SB_VERSION"; then
    return 0
  fi
  # Alpine 是 musl，必须用 -musl 包；glibc 包在 Alpine 上
  # 执行会报 "required file not found"（找不到动态链接器）。
  # 已装错版时上面 version 检查过不了，会走到这里重下对版。
  [ "$PKG" = apk ] && suffix=-musl
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64; want=$SB_SHA256_AMD64; [ -n "$suffix" ] && want=$SB_SHA256_AMD64_MUSL ;;
    aarch64|arm64) arch=arm64; want=$SB_SHA256_ARM64; [ -n "$suffix" ] && want=$SB_SHA256_ARM64_MUSL ;;
    *) die "sing-box 不支持这个架构：$(uname -m)" ;;
  esac
  # 更新峰值：旧本体 + 新本体 + 下载包（包优先放 tmpfs）
  if [ -x "$SB_BIN" ]; then
    require_free_mb 192 "更新 sing-box"
  else
    require_free_mb 128 "安装 sing-box"
  fi
  name=sing-box-$SB_VERSION-linux-$arch$suffix
  [ -n "$TMP" ] || make_tmp
  echo "下载 sing-box 内核 v$SB_VERSION（$arch）…"
  if [ -n "${MX_SB_TARBALL:-}" ]; then
    cp "$MX_SB_TARBALL" "$TMP/$name.tar.gz" || die "sing-box 本地包读取失败"
  else
    curl -fsSL --connect-timeout 15 --retry 3 --retry-delay 2 --max-time 600 \
      "$SB_BASE_URL/v$SB_VERSION/$name.tar.gz" -o "$TMP/$name.tar.gz" \
      || { rm -f "$TMP/$name.tar.gz"; die "sing-box 下载失败，检查网络后重跑（已装节点不受影响）"; }
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$TMP/$name.tar.gz" | awk '{ print $1 }')
  else
    got=$(openssl dgst -sha256 "$TMP/$name.tar.gz" | awk '{ print $NF }')
  fi
  if [ "$got" != "$want" ]; then
    rm -f "$TMP/$name.tar.gz"
    die "sing-box 校验失败（sha256 不对），已拒绝安装"
  fi
  mkdir -p "$(dirname "$SB_BIN")"
  tmpbin="$SB_BIN.tmp.$$"
  rm -f "$tmpbin"
  # 只解压本体一个文件到目标同目录，解完立刻删下载包，
  # 再原子改名替换；不整包解压、不多留一份拷贝。
  if ! tar -xzf "$TMP/$name.tar.gz" -O "$name/sing-box" > "$tmpbin"; then
    rm -f "$tmpbin" "$TMP/$name.tar.gz"
    die "sing-box 解压失败"
  fi
  rm -f "$TMP/$name.tar.gz"
  [ -s "$tmpbin" ] || { rm -f "$tmpbin"; die "sing-box 包里没有本体二进制"; }
  chmod 755 "$tmpbin" || { rm -f "$tmpbin"; die "写入 sing-box 失败（磁盘空间不足？）"; }
  mv "$tmpbin" "$SB_BIN" || { rm -f "$tmpbin"; die "写入 sing-box 失败（磁盘空间不足？）"; }
  out=$("$SB_BIN" version 2>&1 | head -1) || true
  case "$out" in
    *"sing-box version $SB_VERSION"*) ;;
    *) die "sing-box 无法运行（架构/libc 不匹配）：$SB_BIN 输出：${out:-无输出}" ;;
  esac
}

# 下载官方 Xray 固定版并校验 sha256，只解压 xray 本体
# （不装 geoip/geosite 数据文件，省 1G 硬盘）。Xray 是
# 静态二进制，Alpine/Debian 都能跑。
download_xray() {
  local arch asset want got tmpbin out
  detect_os
  if [ -x "$XRAY_BIN" ] && "$XRAY_BIN" version 2>/dev/null | head -1 | grep -q "Xray $XRAY_VERSION"; then
    return 0
  fi
  case "$(uname -m)" in
    x86_64|amd64) arch=64; want=$XRAY_SHA256_AMD64 ;;
    aarch64|arm64) arch=arm64-v8a; want=$XRAY_SHA256_ARM64 ;;
    *) die "Xray 不支持这个架构：$(uname -m)" ;;
  esac
  if [ -x "$XRAY_BIN" ]; then
    require_free_mb 96 "更新 Xray"
  else
    require_free_mb 64 "安装 Xray"
  fi
  asset=Xray-linux-$arch.zip
  [ -n "$TMP" ] || make_tmp
  echo "下载 Xray 内核 v$XRAY_VERSION（$arch）…"
  if [ -n "${MX_XRAY_ZIP:-}" ]; then
    cp "$MX_XRAY_ZIP" "$TMP/$asset" || die "Xray 本地包读取失败"
  else
    curl -fsSL --connect-timeout 15 --retry 3 --retry-delay 2 --max-time 600 \
      "$XRAY_BASE_URL/v$XRAY_VERSION/$asset" -o "$TMP/$asset" \
      || { rm -f "$TMP/$asset"; die "Xray 下载失败，检查网络后重跑（已装节点不受影响）"; }
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$TMP/$asset" | awk '{ print $1 }')
  else
    got=$(openssl dgst -sha256 "$TMP/$asset" | awk '{ print $NF }')
  fi
  if [ "$got" != "$want" ]; then
    rm -f "$TMP/$asset"
    die "Xray 校验失败（sha256 不对），已拒绝安装"
  fi
  mkdir -p "$(dirname "$XRAY_BIN")"
  tmpbin="$XRAY_BIN.tmp.$$"
  rm -f "$tmpbin"
  if ! unzip -p "$TMP/$asset" xray > "$tmpbin" 2>/dev/null; then
    rm -f "$tmpbin" "$TMP/$asset"
    die "Xray 解压失败（需要 unzip）"
  fi
  rm -f "$TMP/$asset"
  [ -s "$tmpbin" ] || { rm -f "$tmpbin"; die "Xray 包里没有本体二进制"; }
  chmod 755 "$tmpbin" || { rm -f "$tmpbin"; die "写入 Xray 失败（磁盘空间不足？）"; }
  mv "$tmpbin" "$XRAY_BIN" || { rm -f "$tmpbin"; die "写入 Xray 失败（磁盘空间不足？）"; }
  out=$("$XRAY_BIN" version 2>&1 | head -1) || true
  case "$out" in
    *"Xray $XRAY_VERSION"*) ;;
    *) die "Xray 无法运行（架构不匹配）：$XRAY_BIN 输出：${out:-无输出}" ;;
  esac
}

# 只装所选传输的内核
download_core() { # vision|xhttp
  if [ "$1" = xhttp ]; then download_xray; else download_singbox; fi
}
# 切换传输后清掉另一内核（只留所选，省 1G 硬盘）
cleanup_unused_core() { # vision|xhttp
  if [ "$1" = xhttp ]; then rm -f "$SB_BIN"; else rm -f "$XRAY_BIN"; fi
}

# reality.env：值已校验（域名/地址/uuid/密钥/sid 均无空格与
# shell 元字符）。REALITY_DOMAIN 保留兼容旧版：有域名时是
# 自己的域名，无域名时与连接地址相同；真正的 SNI 看
# REALITY_SNI，目标域名看 REALITY_TARGET。
write_reality_env() { # 方式 连接地址 端口 名称 uuid 私钥 公钥 sid 证书 私钥文件 SNI 目标 地区 类型 传输 路径
  mkdir -p "$CFG_DIR"
  cat > "$REALITY_ENV" <<EOF
REALITY_MODE=$1
REALITY_ENDPOINT=$2
REALITY_DOMAIN=$2
REALITY_PORT=$3
REALITY_NAME=$4
REALITY_UUID=$5
REALITY_PRIV=$6
REALITY_PUB=$7
REALITY_SID=$8
REALITY_CERT=$9
REALITY_KEY=${10}
REALITY_SNI=${11}
REALITY_TARGET=${12}
REALITY_REGION=${13}
REALITY_CDN=${14}
REALITY_TRANSPORT=${15:-vision}
REALITY_PATH=${16:-}
EOF
  chmod 600 "$REALITY_ENV"
}

# 内核配置：Vision 走 sing-box，XHTTP 走 Xray，配置文件
# 同一个 reality.json。有域名 dest 是本机 decoy 伪装站；
# 无域名 dest 直接是目标域名 443。
write_reality_config() {
  local mode transport sni pt uuid priv sid dest dest_port xpath
  mode=$(reality_mode)
  transport=$(reality_transport)
  sni=$(reality_sni)
  pt=$(env_get_from "$REALITY_ENV" REALITY_PORT); pt=${pt:-$REALITY_DEFAULT_PORT}
  uuid=$(env_get_from "$REALITY_ENV" REALITY_UUID)
  priv=$(env_get_from "$REALITY_ENV" REALITY_PRIV)
  sid=$(env_get_from "$REALITY_ENV" REALITY_SID)
  xpath=$(env_get_from "$REALITY_ENV" REALITY_PATH); xpath=${xpath:-/}
  if [ "$mode" = nodomain ]; then
    dest=$(env_get_from "$REALITY_ENV" REALITY_TARGET); dest=${dest:-$sni}
    dest_port=443
  else
    dest=127.0.0.1
    dest_port=$DECOY_PORT
  fi
  mkdir -p "$CFG_DIR"
  if [ "$transport" = xhttp ]; then
    cat > "$SB_CFG" <<EOF
{
  "log": { "loglevel": "error" },
  "inbounds": [
    {
      "tag": "mx-reality",
      "listen": "::",
      "port": $pt,
      "protocol": "vless",
      "settings": {
        "clients": [ { "id": "$uuid" } ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "reality",
        "realitySettings": {
          "show": false,
          "dest": "$dest:$dest_port",
          "xver": 0,
          "serverNames": [ "$sni" ],
          "privateKey": "$priv",
          "shortIds": [ "$sid" ]
        },
        "xhttpSettings": { "path": "$xpath", "mode": "auto" }
      }
    }
  ],
  "outbounds": [ { "protocol": "freedom", "tag": "direct" } ]
}
EOF
  else
    cat > "$SB_CFG" <<EOF
{
  "log": { "level": "error" },
  "inbounds": [
    {
      "type": "vless",
      "tag": "mx-reality",
      "listen": "::",
      "listen_port": $pt,
      "users": [ { "uuid": "$uuid", "flow": "xtls-rprx-vision" } ],
      "tls": {
        "enabled": true,
        "server_name": "$sni",
        "reality": {
          "enabled": true,
          "handshake": { "server": "$dest", "server_port": $dest_port },
          "private_key": "$priv",
          "short_id": [ "$sid" ]
        }
      }
    }
  ],
  "outbounds": [ { "type": "direct", "tag": "direct" } ]
}
EOF
  fi
  chmod 600 "$SB_CFG"
  if [ "$transport" = xhttp ]; then
    if [ -x "$XRAY_BIN" ]; then
      "$XRAY_BIN" run -test -config "$SB_CFG" >/dev/null 2>&1 \
        || die "Xray 配置校验失败，未启动（检查端口/域名/路径）"
    fi
  elif [ -x "$SB_BIN" ]; then
    "$SB_BIN" check -c "$SB_CFG" >/dev/null 2>&1 \
      || die "sing-box 配置校验失败，未启动（检查端口/域名）"
  fi
}

write_reality_services() {
  local mode transport d cert key
  mode=$(reality_mode)
  transport=$(reality_transport)
  if [ "$mode" = nodomain ]; then
    # 无域名：不装/不启 decoy，清掉旧服务与二进制
    stop_service_for "$DECOY_SVC"
    rm -f "$DECOY_BIN"
  else
    d=$(reality_endpoint)
    cert=$(env_get_from "$REALITY_ENV" REALITY_CERT)
    key=$(env_get_from "$REALITY_ENV" REALITY_KEY)
    write_service_for "$DECOY_SVC" "$DECOY_BIN" \
      "-listen 127.0.0.1:$DECOY_PORT -domain $d -cert $cert -key $key" \
      "$REALITY_ENV" "MX-REALITY decoy site"
  fi
  if [ "$transport" = xhttp ]; then
    write_service_for "$REALITY_SVC" "$XRAY_BIN" "run -config $SB_CFG" \
      "$REALITY_ENV" "MX-REALITY node server (Xray XHTTP)"
  else
    write_service_for "$REALITY_SVC" "$SB_BIN" "run -c $SB_CFG" \
      "$REALITY_ENV" "MX-REALITY node server (sing-box Vision)"
  fi
}

restart_reality_verify() {
  if [ "$(reality_mode)" = domain ]; then
    restart_verify "$DECOY_SVC" "MX-REALITY 伪装站" || return 1
  fi
  restart_verify "$REALITY_SVC" MX-REALITY || return 1
}

# REALITY 证书（仅有域名方式）：已有 LE 证书直接同步；
# 没有就申请（standalone 占 80），成功后换真证书重启。
ensure_cert_reality() {
  local domain=$1
  [ "$(reality_mode)" = domain ] || return 0
  if [ -f "$LE_DIR/live/$domain/fullchain.pem" ]; then
    env_set "$REALITY_ENV" REALITY_CERT "$LE_DIR/live/$domain/fullchain.pem"
    env_set "$REALITY_ENV" REALITY_KEY "$LE_DIR/live/$domain/privkey.pem"
    write_reality_services
    restart_reality_verify || true
    echo "证书已由 certbot 管理，自动续期。"
    return 0
  fi
  echo "申请证书（$domain）..."
  if issue_cert "$domain" "$EMAIL"; then
    env_set "$REALITY_ENV" REALITY_CERT "$LE_DIR/live/$domain/fullchain.pem"
    env_set "$REALITY_ENV" REALITY_KEY "$LE_DIR/live/$domain/privkey.pem"
    write_reality_services
    restart_reality_verify || true
    echo "证书已由 certbot 管理，自动续期。"
  else
    echo "警告：证书申请失败，当前使用临时证书，伪装站证书不受信任。请检查域名解析和 80 端口放行后，在菜单选 3 编辑节点，一路回车即可重试。"
  fi
  if [ "$PKG" = apk ]; then
    { crontab -l 2>/dev/null | grep -v 'certbot renew' || true
      echo "17 3 * * * certbot renew --quiet"
    } | crontab - || echo "警告：证书续期 cron 设置失败，请手动加 certbot renew 定时任务。"
  fi
}

# 选择传输方式，结果写全局 TRANSPORT。$1=默认值
choose_transport() {
  local def=${1:-vision} defnum=1 choice
  [ "$def" = xhttp ] && defnum=2
  if [ -n "${TRANSPORT:-}" ]; then
    case "$TRANSPORT" in vision|xhttp) return 0 ;; esac
  fi
  echo "" >&2
  echo "安装节点 · 选择协议" >&2
  echo "  1. Reality Vision" >&2
  echo "  2. Reality XHTTP" >&2
  choice=$(ask_keep "请选择 [1-2]（回车 $defnum）" "$defnum")
  case "$choice" in
    1) TRANSPORT=vision ;;
    2) TRANSPORT=xhttp ;;
    *) TRANSPORT=$def ;;
  esac
}

# 选择域名方式，结果写全局 MODE。$1=默认值
choose_mode() {
  local def=${1:-domain} defnum=1 choice
  [ "$def" = nodomain ] && defnum=2
  if [ -n "${MODE:-}" ]; then
    case "$MODE" in domain|nodomain) return 0 ;; esac
  fi
  echo "" >&2
  echo "安装节点 · 选择域名方式" >&2
  echo "  1. 有域名" >&2
  echo "     Home Media Center 伪装站" >&2
  echo "  2. 无域名" >&2
  echo "     按地区选择目标域名" >&2
  choice=$(ask_keep "请选择 [1-2]（回车 $defnum）" "$defnum")
  case "$choice" in
    1) MODE=domain ;;
    2) MODE=nodomain ;;
    *) MODE=$def ;;
  esac
}

# 生成 uuid：不依赖内核二进制，多路回退。内核文件有问题
# （如 Alpine 误装 glibc 版）也不能卡死在这里。
gen_uuid() {
  local u hex
  if [ -r /proc/sys/kernel/random/uuid ]; then
    u=$(cat /proc/sys/kernel/random/uuid 2>/dev/null | tr -d ' \n')
    case "$u" in ????????-????-????-????-????????????) echo "$u"; return 0 ;; esac
  fi
  hex=$(od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')
  if [ "${#hex}" -ne 32 ] && command -v openssl >/dev/null 2>&1; then
    hex=$(openssl rand -hex 16 2>/dev/null | tr -d ' \n')
  fi
  [ "${#hex}" -eq 32 ] || return 1
  # 置 version=4、variant=8/9/a/b，标准 v4 uuid
  local v
  v=$(printf '%s' "$hex" | cut -c17)
  case "$v" in 0|1|2|3) v=8 ;; 4|5|6|7) v=9 ;; 8|9|a|b) ;; *) v=a ;; esac
  printf '%s-%s-4%s-%s%s-%s\n' \
    "$(printf '%s' "$hex" | cut -c1-8)" "$(printf '%s' "$hex" | cut -c9-12)" \
    "$(printf '%s' "$hex" | cut -c14-16)" "$v" \
    "$(printf '%s' "$hex" | cut -c18-20)" "$(printf '%s' "$hex" | cut -c21-32)"
}

# 生成/沿用凭据，结果写全局 UUID/PRIV/PUB/SID/XPATH
# （切换域名方式/传输方式都不变）。$1=传输方式
ensure_credentials() {
  local transport=${1:-vision} keys out
  UUID=$(env_get_from "$REALITY_ENV" REALITY_UUID)
  PRIV=$(env_get_from "$REALITY_ENV" REALITY_PRIV)
  PUB=$(env_get_from "$REALITY_ENV" REALITY_PUB)
  SID=$(env_get_from "$REALITY_ENV" REALITY_SID)
  XPATH=${XPATH:-$(env_get_from "$REALITY_ENV" REALITY_PATH)}
  if [ -z "$UUID" ]; then
    UUID=$(gen_uuid) || die "生成 uuid 失败（/proc、od、openssl 都不可用）"
  fi
  if [ -z "$PRIV" ] || [ -z "$PUB" ]; then
    if [ "$transport" = xhttp ]; then
      keys=$("$XRAY_BIN" x25519 2>&1) \
        || die "生成 REALITY 密钥失败：$XRAY_BIN x25519 输出：$keys"
      PRIV=$(printf '%s\n' "$keys" | sed -n 's/^PrivateKey: //p')
      PUB=$(printf '%s\n' "$keys" | sed -n 's/^Password (PublicKey): //p')
      [ -n "$PUB" ] || PUB=$(printf '%s\n' "$keys" | sed -n 's/^PublicKey: //p')
    else
      keys=$("$SB_BIN" generate reality-keypair 2>&1) \
        || die "生成 REALITY 密钥失败：$SB_BIN 输出：$keys"
      PRIV=$(printf '%s\n' "$keys" | sed -n 's/^PrivateKey: //p')
      PUB=$(printf '%s\n' "$keys" | sed -n 's/^PublicKey: //p')
    fi
    [ -n "$PRIV" ] && [ -n "$PUB" ] || die "生成 REALITY 密钥失败（输出无法解析：$keys）"
  fi
  if [ -z "$SID" ]; then
    SID=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n') || die "生成 short id 失败"
  fi
  if [ "$transport" = xhttp ]; then
    case "$XPATH" in
      ''|/) XPATH=/$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n') ;;
    esac
  else
    XPATH=""
  fi
}

# 安装 MX-REALITY 节点：字段读全局 MODE/DOMAIN/ENDPOINT/
# REGION/TARGET/PORT/NAME/EMAIL；重装沿用旧 uuid/密钥/sid。
install_reality_node() {
  detect_os
  ensure_shortcut
  fix_mtu
  tune_socket_buffers
  local old_mode old_transport conflict detected_endpoint
  old_mode=$(reality_mode)
  old_transport=$(reality_transport)
  [ -n "${PORT:-}" ] || PORT=$(env_get_from "$REALITY_ENV" REALITY_PORT)
  [ -n "${NAME:-}" ] || NAME=$(env_get_from "$REALITY_ENV" REALITY_NAME)
  choose_transport "$old_transport"
  choose_mode "$old_mode"
  if [ "$MODE" = domain ]; then
    [ -n "${DOMAIN:-}" ] || DOMAIN=$(reality_endpoint)
    if [ -n "$DOMAIN" ] && valid_domain "$DOMAIN"; then
      DOMAIN=$(ask_keep "域名（须已解析到本机，回车沿用 $DOMAIN）" "$DOMAIN")
    else
      DOMAIN=$(ask_keep "域名（须已解析到本机，如 mx.example.org）" "")
    fi
    ENDPOINT=$DOMAIN; SNI=$DOMAIN; TARGET=$DOMAIN; REGION=""; CDN_TYPE=Direct
    valid_domain "$DOMAIN" || die "域名不对：$DOMAIN（须是已解析到本机的域名）"
  else
    [ -n "${ENDPOINT:-}" ] || ENDPOINT=$(reality_endpoint)
    if [ -z "$ENDPOINT" ]; then
      detected_endpoint=$(detect_public_endpoint || true)
      ENDPOINT=$detected_endpoint
    fi
    if [ -n "$ENDPOINT" ]; then
      ENDPOINT=$(ask_keep "连接地址（VPS 公网 IP 或解析到本机的域名，回车沿用 $ENDPOINT）" "$ENDPOINT")
    else
      ENDPOINT=$(ask_keep "连接地址（VPS 公网 IP 或解析到本机的域名）" "")
    fi
    ENDPOINT=$(normalize_endpoint "$ENDPOINT")
    valid_endpoint "$ENDPOINT" || die "连接地址不对：$ENDPOINT"
    DOMAIN=$ENDPOINT
  fi
  PORT=$(ask_keep "端口（可自定义，回车默认 ${PORT:-$REALITY_DEFAULT_PORT}）" "${PORT:-$REALITY_DEFAULT_PORT}")
  PORT=${PORT:-$REALITY_DEFAULT_PORT}
  if [ -z "${NAME:-}" ]; then
    if [ "$MODE" = nodomain ]; then
      NAME=$(normalize_region "${REGION:-$(detect_region)}")
      [ "$NAME" = GLOBAL ] && NAME=MX
    else
      NAME=${DOMAIN%%.*}
    fi
  fi
  NAME=$(ask_keep "名称（回车沿用 $NAME）" "$NAME")
  valid_port "$PORT" || die "端口不对：$PORT（1-65535）"
  valid_name "$NAME" || die "名称不对：不能含空格和 # / ? 等符号"
  conflict=$(port_conflict "$PORT") || die "$conflict"
  [ "$PORT" -ne "$DECOY_PORT" ] || die "端口 $DECOY_PORT 是伪装站本机端口，换一个端口"
  progress 5 "准备安装 MX-REALITY（$(transport_label "$TRANSPORT")，$(mode_label "$MODE")）"
  prepare_install "$MODE" "$TRANSPORT"
  if [ "$MODE" = nodomain ]; then
    # 校验工具已装好后再选目标域名，全部本机实测
    choose_target_domain "${REGION:-}" "${TARGET:-}"
    echo "提醒：云防火墙/安全组放行 TCP $PORT。"
  else
    echo "证书验证走 HTTP-01，需要 80 端口公网可达（安全组/防火墙放行 80 和 $PORT 的 TCP）。"
    progress 35 "下载伪装站"
    ensure_decoy
  fi
  progress 55 "下载 $(core_label "$TRANSPORT") 内核"
  download_core "$TRANSPORT"
  ensure_credentials "$TRANSPORT"
  progress 75 "写入配置"
  if [ "$MODE" = domain ]; then
    pick_cert "$DOMAIN"
  else
    CERT=""; KEY=""
  fi
  write_reality_env "$MODE" "$ENDPOINT" "$PORT" "$NAME" "$UUID" "$PRIV" "$PUB" "$SID" "$CERT" "$KEY" "$SNI" "$TARGET" "${REGION:-}" "${CDN_TYPE:-Direct}" "$TRANSPORT" "$XPATH"
  write_reality_config
  write_reality_services
  progress 85 "启动服务"
  restart_reality_verify || echo "警告：服务启动未确认，请检查端口是否被占用。"
  if [ "$MODE" = domain ]; then
    progress 90 "处理证书"
    ensure_cert_reality "$DOMAIN"
    progress 95 "重启确认"
    restart_reality_verify || true
  fi
  cleanup_unused_core "$TRANSPORT"
  progress 98 "收尾"
  finish_install
  progress 100 "MX-REALITY 安装完成"
  echo ""
  echo "MX-REALITY 安装完成（$(transport_label "$TRANSPORT")，$(core_label "$TRANSPORT") 内核，$(mode_label "$MODE")）。"
  print_reality_node "  "
  echo ""
  echo "提醒：云防火墙/安全组放行 TCP $PORT。链接用第三方客户端（Xray/sing-box 等）导入。"
}

show_reality_node() {
  if ! reality_installed; then
    echo "MX-REALITY 还没安装，先选 1 安装。"
    return 0
  fi
  print_reality_node ""
}

# 编辑 MX-REALITY：可切换有域名/无域名，逐项回车保留；
# uuid/密钥/sid 不变。
edit_reality_node() {
  local old_mode pt nm conflict restarted detected_endpoint
  if ! reality_installed; then
    echo "MX-REALITY 还没安装，先选 1 安装。"
    return 0
  fi
  detect_os
  ensure_shortcut
  old_mode=$(reality_mode)
  local old_transport
  old_transport=$(reality_transport)
  pt=$(env_get_from "$REALITY_ENV" REALITY_PORT); pt=${pt:-$REALITY_DEFAULT_PORT}
  nm=$(env_get_from "$REALITY_ENV" REALITY_NAME)
  echo "当前节点："
  print_reality_node "  "
  echo "逐项修改，回车保留原值。"
  MODE=""; TRANSPORT=""
  choose_transport "$old_transport"
  choose_mode "$old_mode"
  if [ "$MODE" = domain ]; then
    DOMAIN=$(reality_endpoint)
    if valid_domain "$DOMAIN"; then
      DOMAIN=$(ask_keep "域名（回车保留 $DOMAIN）" "$DOMAIN")
    else
      DOMAIN=$(ask_keep "域名（须已解析到本机）" "")
    fi
    valid_domain "$DOMAIN" || { echo "域名不对，未修改。"; return 0; }
    ENDPOINT=$DOMAIN; SNI=$DOMAIN; TARGET=$DOMAIN; REGION=""; CDN_TYPE=Direct
  else
    ENDPOINT=$(reality_endpoint)
    if [ -z "$ENDPOINT" ]; then
      detected_endpoint=$(detect_public_endpoint || true)
      ENDPOINT=$detected_endpoint
    fi
    ENDPOINT=$(ask_keep "连接地址（回车保留 $ENDPOINT）" "$ENDPOINT")
    ENDPOINT=$(normalize_endpoint "$ENDPOINT")
    valid_endpoint "$ENDPOINT" || { echo "连接地址不对，未修改。"; return 0; }
    DOMAIN=$ENDPOINT
    REGION=$(env_get_from "$REALITY_ENV" REALITY_REGION)
    TARGET=""
    # 同方式编辑时先问是否保留原目标域名
    if [ "$old_mode" = nodomain ]; then
      local old_target keep
      old_target=$(env_get_from "$REALITY_ENV" REALITY_TARGET)
      if [ -n "$old_target" ]; then
        keep=$(ask_keep "目标域名（回车保留 $old_target，输入 r 重新按地区选）" "$old_target")
        if [ "$keep" != r ] && [ "$keep" != R ]; then TARGET=$keep; fi
      fi
    fi
  fi
  PORT=$(ask_keep "端口（可自定义，回车保留 $pt）" "$pt")
  NAME=$(ask_keep "名称（回车保留 $nm）" "$nm")
  valid_port "$PORT" || { echo "端口不对，未修改。"; return 0; }
  valid_name "$NAME" || { echo "名称不对，未修改。"; return 0; }
  conflict=$(port_conflict "$PORT") || { echo "$conflict，未修改。"; return 0; }
  [ "$PORT" -ne "$DECOY_PORT" ] || { echo "端口 $DECOY_PORT 是伪装站本机端口，未修改。"; return 0; }
  prepare_install "$MODE" "$TRANSPORT"
  if [ "$MODE" = nodomain ]; then
    choose_target_domain "${REGION:-}" "${TARGET:-}"
  else
    ensure_decoy
  fi
  download_core "$TRANSPORT"
  ensure_credentials "$TRANSPORT"
  if [ "$MODE" = domain ]; then
    pick_cert "$DOMAIN"
  else
    CERT=""; KEY=""
  fi
  write_reality_env "$MODE" "$ENDPOINT" "$PORT" "$NAME" "$UUID" "$PRIV" "$PUB" "$SID" "$CERT" "$KEY" "$SNI" "$TARGET" "${REGION:-}" "${CDN_TYPE:-Direct}" "$TRANSPORT" "$XPATH"
  write_reality_config
  write_reality_services
  restart_reality_verify || true
  if [ "$MODE" = domain ]; then
    EMAIL=""
    ensure_cert_reality "$DOMAIN"
  fi
  restarted=1
  restart_reality_verify || restarted=0
  cleanup_unused_core "$TRANSPORT"
  finish_install
  echo ""
  if [ "$restarted" = 1 ]; then
    echo "编辑完成，服务已重启。"
  else
    echo "编辑已保存，服务未重启成功。"
  fi
  print_reality_node "  "
}

# 卸载 MX-REALITY 节点：停删两服务（mx-reality+mx-decoy）、
# reality.env/reality.json、sing-box、mx-decoy 与节点证书，
# 并清理旧 mx-core 文件。保留 mx 命令。
uninstall_reality_node() {
  local domain mode
  mode=$(reality_mode)
  domain=$(reality_endpoint)
  if ! reality_installed && [ ! -f "$SB_CFG" ]; then
    echo "MX-REALITY 还没安装，不用卸载。"
    return 0
  fi
  stop_service_for "$REALITY_SVC"
  stop_service_for "$DECOY_SVC"
  rm -f "$REALITY_ENV" "$SB_CFG" "$SB_BIN" "$XRAY_BIN" "$DECOY_BIN"
  remove_old_core
  rm -f "$CFG_DIR/temp.crt" "$CFG_DIR/temp.key"
  if [ "$mode" = domain ] && [ -n "$domain" ]; then
    case "$domain" in ''|*/*|*..*) ;;
      *)
        if command -v certbot >/dev/null 2>&1; then
          certbot delete --cert-name "$domain" --non-interactive 2>/dev/null || true
        fi
        rm -rf "$LE_DIR/live/$domain" "$LE_DIR/archive/$domain"
        rm -f "$LE_DIR/renewal/$domain.conf"
        ;;
    esac
  fi
  echo "已卸载 MX-REALITY 节点（服务、内核、伪装站与配置已删除；mx 命令保留，输入 mx 可重新安装）"
}

# 卸载脚本/全部卸载：删 MX-REALITY 全部（两服务/sing-box/
# mx-decoy/配置目录/证书/ACME webroot/续期 cron/MTU/BBR/
# 缓冲调优/mx 命令），并清理旧 mx-core 文件。
# 确认回车=是；取消返回 1。
uninstall_full() {
  local d domain="" ans cron_now
  # 安全护栏：目录变量异常时拒绝递归删除
  for d in "$CFG_DIR" "$ACME_WEBROOT"; do
    case "$d" in ''|/|/usr|/etc|/var|/usr/local|/var/www)
      die "目录异常（$d），拒绝卸载删除" ;;
    esac
  done
  printf '将全部卸载 MX-REALITY：节点、sing-box 内核、伪装站、配置、mx 命令全部删除，确认？[Y/n] '
  read -r ans || ans=""
  case "$ans" in n|N|no|NO|No) echo "已取消。"; return 1 ;; esac

  domain=$(reality_endpoint)
  local mode
  mode=$(reality_mode)

  stop_service_for "$REALITY_SVC"
  stop_service_for "$DECOY_SVC"
  rm -f "$SB_BIN" "$XRAY_BIN" "$DECOY_BIN" "$SHORTCUT" /usr/bin/mx
  remove_old_core
  remove_old_shortcut
  rm -rf "$CFG_DIR"

  # 证书：有域名方式才删节点域名那张
  if [ "$mode" = domain ] && [ -n "$domain" ]; then
    case "$domain" in ''|*/*|*..*) ;;
      *)
        if command -v certbot >/dev/null 2>&1; then
          certbot delete --cert-name "$domain" --non-interactive >/dev/null 2>&1 || true
        fi
        rm -rf "$LE_DIR/live/$domain" "$LE_DIR/archive/$domain"
        rm -f "$LE_DIR/renewal/$domain.conf"
        ;;
    esac
  fi

  # ACME webroot
  rm -rf "$ACME_WEBROOT"

  # Alpine certbot 续期 cron：只删脚本加的那一行
  if command -v crontab >/dev/null 2>&1; then
    cron_now=$(crontab -l 2>/dev/null || true)
    if printf '%s\n' "$cron_now" | grep -qx '17 3 \* \* \* certbot renew --quiet'; then
      printf '%s\n' "$cron_now" | grep -vx '17 3 \* \* \* certbot renew --quiet' | crontab - 2>/dev/null || true
    fi
  fi

  # MTU：删配置，dhcpcd 被注释的 interface_mtu 还原
  rm -f "$MTU_CONF"
  if [ -f "$DHCPCD_CONF" ] && grep -q '^#option interface_mtu' "$DHCPCD_CONF"; then
    sed -i 's/^#option interface_mtu/option interface_mtu/' "$DHCPCD_CONF" 2>/dev/null || true
    rm -f "$DHCPCD_CONF.bak-px-mtu"
  fi

  # BBR：内容与脚本写入完全一致才删（用户自己改过的不动）
  if [ -f "$BBR_CONF" ] && [ "$(cat "$BBR_CONF")" = "net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr" ]; then
    rm -f "$BBR_CONF"
  fi

  # 缓冲上限：同理，内容与脚本写入完全一致才删
  if [ -f "$MX_SYSCTL_CONF" ] && [ "$(cat "$MX_SYSCTL_CONF")" = "net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216" ]; then
    rm -f "$MX_SYSCTL_CONF"
  fi

  echo "已全部卸载 MX-REALITY：服务、内核、伪装站、配置、mx 命令已删除。"
}

# 更新（菜单 7 / update 参数）：脚本 + sing-box + decoy
# 一起更新。有域名方式更新 decoy 伪装站；无域名方式不装/
# 不启 decoy，只更新脚本与 sing-box 并清掉旧 decoy。
# uuid/密钥/short id/端口/连接地址/SNI/链接不变。
update_all() {
  local rc=0 mode transport decoy_ver
  if ! reality_installed; then
    echo "MX-REALITY 还没安装，请先选 1 安装，再更新。"
    return 1
  fi
  ensure_shortcut
  mode=$(reality_mode)
  transport=$(reality_transport)
  install_deps "$mode" "$transport"
  cleanup_tmp
  make_tmp
  trap 'cleanup_tmp' EXIT
  if [ "$mode" = domain ]; then
    echo "正在下载最新 mx-decoy（伪装站）…"
    if ! download_decoy "MX-REALITY" "$DECOY_BIN"; then
      echo "更新失败：最新 mx-decoy 下载或校验失败，已装节点不受影响，凭据不变。"
      cleanup_tmp
      return 1
    fi
  else
    echo "无域名方式：不安装 decoy，只更新脚本与 $(core_label "$transport")。"
  fi
  echo "正在更新 $(core_label "$transport") 内核（$(transport_label "$transport")）…"
  download_core "$transport" || rc=1
  cleanup_unused_core "$transport"
  write_reality_config
  write_reality_services
  echo "正在更新脚本…"
  mkdir -p "$(dirname "$SHORTCUT")" 2>/dev/null || true
  if curl -fsSL --connect-timeout 15 --retry 3 --retry-delay 2 --max-time 60 \
       https://raw.githubusercontent.com/bestmiao/mx/main/server/install-reality.sh \
       -o "$SHORTCUT.tmp" 2>/dev/null \
     && head -1 "$SHORTCUT.tmp" | grep -q '^#!/bin/bash' \
     && bash -n "$SHORTCUT.tmp" 2>/dev/null \
     && chmod +x "$SHORTCUT.tmp" && mv "$SHORTCUT.tmp" "$SHORTCUT" \
     && shortcut_ok "$SHORTCUT"; then
    remove_old_shortcut
  else
    rm -f "$SHORTCUT.tmp"
    echo "警告：脚本更新失败（拉取或校验失败），内核已更新，节点不受影响。"
    rc=1
  fi
  enable_bbr || echo "警告：BBR/缓冲调优未完全成功，节点不受影响。"
  echo "正在重启 MX-REALITY 服务…"
  restart_reality_verify || rc=1
  remove_old_core
  if [ "$mode" = domain ]; then
    decoy_ver=$("$DECOY_BIN" version 2>/dev/null || echo "未知")
    echo "mx-decoy 版本：$decoy_ver"
  fi
  if [ "$transport" = xhttp ] && [ -x "$XRAY_BIN" ]; then
    echo "Xray 版本：$("$XRAY_BIN" version 2>/dev/null | head -1)"
  elif [ -x "$SB_BIN" ]; then
    echo "sing-box 版本：$("$SB_BIN" version 2>/dev/null | head -1)"
  fi
  if [ "$rc" = 0 ]; then
    echo "更新完成：脚本和内核已是最新，凭据/端口/连接地址/SNI/链接不变。"
  else
    echo "更新已执行，但有警告，看上面提示；凭据/端口/连接地址/SNI/链接不变。"
  fi
  cleanup_package_cache
  cleanup_tmp
  return "$rc"
}

menu() {
  local choice
  ensure_shortcut
  while true; do
    echo ""
    echo "mx · MX-REALITY"
    echo "主菜单"
    echo "  1  安装"
    echo "  2  查看节点"
    echo "  3  编辑节点"
    echo "  4  卸载节点"
    echo "  5  卸载脚本"
    echo "  6  开启 BBR"
    echo "  7  更新（脚本 + 内核 + decoy）"
    echo "  0  退出"
    printf "请选择 [0-7]: "
    read -r choice || exit 0
    case "$choice" in
      1) ( TRANSPORT="" XPATH="" MODE="" DOMAIN="" ENDPOINT="" REGION="" TARGET="" SNI="" CDN_TYPE="" PORT="" EMAIL="" NAME=""; install_reality_node ) \
           || echo "安装未完成，看上面错误；改好后重新选 1。" ;;
      2) show_reality_node ;;
      3) ( TRANSPORT="" XPATH="" MODE="" DOMAIN="" ENDPOINT="" REGION="" TARGET="" SNI="" CDN_TYPE="" PORT="" EMAIL="" NAME=""; edit_reality_node ) || echo "编辑未完成，看上面错误。" ;;
      4) ( uninstall_reality_node ) || echo "卸载未完成，看上面错误。" ;;
      5) if ( uninstall_full ); then exit 0; fi ;;
      6) ( enable_bbr ) || echo "开启BBR失败，看上面错误。" ;;
      7) ( update_all ) || echo "更新未完成，看上面错误。" ;;
      0|8) exit 0 ;;
      *) echo "输入不对，请输入 0-7" ;;
    esac
  done
}

usage() {
  echo "用法："
  echo "  bash install-reality.sh       进编号菜单（安装后输入 mx 进菜单）"
  echo "  bash install-reality.sh [--transport vision|xhttp] --mode domain --domain 域名 [--port 端口] [--email 邮箱] [--name 节点名]"
  echo "      有域名：Home Media Center 伪装站"
  echo "  bash install-reality.sh [--transport vision|xhttp] --mode nodomain [--endpoint 连接地址] [--region SG] [--target 目标域名] [--port 端口] [--name 节点名]"
  echo "      无域名：按地区选择目标域名（严格校验不跳转/TLS 1.3/X25519/H2/SNI 与证书匹配）"
  echo "      vision=Reality Vision（sing-box，默认）；xhttp=Reality XHTTP（Xray）"
  echo "  bash install-reality.sh update   更新脚本 + 所选内核 + decoy 并重启服务（凭据/链接不变）"
  echo "  bash install-reality.sh uninstall [reality]"
  echo "      reality=卸载节点（保留 mx 命令）；不带参数=全部卸载，连 mx 命令一起删"
  echo "默认端口：MX-REALITY $REALITY_DEFAULT_PORT（TCP，双栈监听，可手填）"
}

ARG_COUNT=$#
if [ "$ARG_COUNT" -ge 1 ] && [ "$1" = "update" ]; then
  update_all
  exit $?
fi
if [ "$ARG_COUNT" -ge 1 ] && [ "$1" = "uninstall" ]; then
  case "${2:-}" in
    ""|all) uninstall_full ;;
    reality) uninstall_reality_node ;;
    *) usage >&2; die "未知协议 ${2:-}（reality 卸节点保留 mx 命令；不带参数全部卸载）" ;;
  esac
  exit 0
fi
if [ "$ARG_COUNT" -eq 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then usage; exit 0; fi

PROTO=reality TRANSPORT="" XPATH="" MODE="" DOMAIN="" ENDPOINT="" REGION="" TARGET="" SNI="" CDN_TYPE="" PORT="" EMAIL="" NAME=""
while [ $# -gt 0 ]; do
  case "$1" in
    --user|--pass)
      die "$1 不用填：MX-REALITY 凭据是自动生成的 uuid/密钥/short id，重装沿用" ;;
    --proto|--transport|--path|--mode|--domain|--endpoint|--region|--target|--sni|--dest|--port|--email|--name)
      [ $# -ge 2 ] || die "参数 $1 缺少值"
      case "$1" in
        --proto) PROTO=$2 ;;
        --transport)
          case "$2" in
            vision|Vision|1) TRANSPORT=vision ;;
            xhttp|XHTTP|2) TRANSPORT=xhttp ;;
            *) die "协议不对：$2（vision=Reality Vision，xhttp=Reality XHTTP）" ;;
          esac ;;
        --path)
          case "$2" in /*) XPATH=$2 ;; *) die "路径不对：$2（须以 / 开头）" ;; esac
          case "$XPATH" in *[!A-Za-z0-9/_.-]*) die "路径不对：$2（只允许字母数字 / _ . -）" ;; esac ;;
        --mode)
          case "$2" in
            domain|有域名|1) MODE=domain ;;
            nodomain|无域名|2) MODE=nodomain ;;
            *) die "域名方式不对：$2（domain=有域名，nodomain=无域名）" ;;
          esac ;;
        --domain) DOMAIN=$2 ;;
        --endpoint) ENDPOINT=$2 ;;
        --region) REGION=$(normalize_region "$2") ;;
        --target|--sni|--dest) TARGET=$2 ;;
        --port) PORT=$2 ;;
        --email) EMAIL=$2 ;;
        --name) NAME=$2 ;;
      esac
      shift 2 ;;
    *) usage >&2; die "未知参数 $1" ;;
  esac
done
case "$PROTO" in
  reality) PROTO=reality ;;
  *) usage >&2; die "未知协议 $PROTO（--proto reality）" ;;
esac
# 兼容旧命令：只给 --domain 默认有域名；无域名时 --domain 作连接地址
if [ -z "$MODE" ] && [ -n "$DOMAIN" ]; then MODE=domain; fi
if [ "$MODE" = nodomain ] && [ -z "$ENDPOINT" ] && [ -n "$DOMAIN" ]; then
  ENDPOINT=$DOMAIN; DOMAIN=""
fi
if [ "$MODE" = domain ] && [ -n "$TARGET" ]; then
  die "--target 只用于无域名方式；有域名方式 SNI 自动与域名匹配"
fi

# 无参数进编号菜单；带参数直接安装
if [ "$ARG_COUNT" -eq 0 ]; then
  menu
else
  install_reality_node
fi
