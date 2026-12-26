#!/bin/bash
# MX-REALITY 一键安装：单独脚本，只装 MX-REALITY（sing-box
# 内核跑标准 VLESS+REALITY+Vision，链接 vless://，第三方
# 客户端 Xray/sing-box 能连，MX 客户端不支持它）。
# MX-HTTPS 是单独脚本 server/install-mx.sh（装后命令 mx），
# 本脚本不装/不查看/不编辑/不卸载 MX-HTTPS，更新与全部卸载
# 都不碰已装的 MX-HTTPS 服务/配置（共用配置目录
# /usr/local/etc/px-node，只动自己的 reality.env/reality.json；
# mx-core 是两边共用二进制，MX-HTTPS 还在时卸载不删它）。
# REALITY 伪装站用自己的 Home Media Center（mx-core decoy
# 只监听本机 127.0.0.1:8444 作 dest，自己域名证书、不跳转
# 直接 200、TLS1.3+X25519+H2、SNI 与域名必须匹配，
# 不借别人的站）。
# 用法：
#   无参数运行进编号菜单；安装后输入 sb 进菜单
#   安装默认开启 BBR+fq 并持久化，不用手动选菜单（菜单 6 可重开）
#   主菜单：1 安装MX-REALITY / 2 查看节点 / 3 编辑节点 /
#         4 卸载节点（只删节点，保留 sb 命令）/
#         5 卸载脚本/全部卸载（只删 MX-REALITY 与 sb 命令，
#           MX-HTTPS 不受影响，确认回车=是）/
#         6 开启BBR / 7 更新（脚本+sing-box+mx-core 一起更新）/
#         8 退出脚本
#   bash install-reality.sh [--proto reality] [--domain 域名]
#       [--port 端口] [--email 邮箱] [--name 节点名]
#       （MX-HTTPS 用 install-mx.sh；--user/--pass 不用填，
#       REALITY 凭据是自动生成的 uuid/密钥/short id）
#   bash install-reality.sh update   更新脚本+sing-box+mx-core（同菜单 7）
#   bash install-reality.sh uninstall [reality]
#       （reality=卸载节点，保留 sb 命令；不带参数=全部
#       卸载，连 sb 命令一起删；MX-HTTPS 不受影响）
# 默认端口 8443（可手填，如单独装填 443），TCP 双栈监听，
#   纯 IPv6 可用。装时避开已装 MX-HTTPS 的端口（读 node.env）、
#   80 与伪装站本机端口 8444。
# sing-box：官方 Release 固定版本下载并校验 sha256（见
# SB_VERSION/SB_SHA256_*），只装 sing-box 本体一个二进制。
# 证书：节点域名一张 Let's Encrypt 证书（certbot HTTP-01 自动
#   申请/续期，改域名时同步更新）；MX-HTTPS 服务运行时走它
#   80 端口的 webroot 申请，否则 certbot 用 standalone 占 80。
# 重装沿用旧 uuid/密钥/short id，节点链接不失效；新装独立
# 生成凭据，不与其他节点共用。
set -euo pipefail

BIN=${MX_BIN:-/usr/local/bin/mx-core}
# MX-REALITY：sing-box 内核（官方固定版+sha256 校验）+ mx-core decoy 伪装站
SB_BIN=${MX_SB_BIN:-/usr/local/bin/sing-box}
SB_VERSION=${MX_SB_VERSION:-1.14.11}
SB_SHA256_AMD64=4ee312005becc6cdb9315508f42238d2908eac62cde895d2000aa278ec7feeec
SB_SHA256_ARM64=ec4d676f4f92b6f75065eb9b8e5ea9a3f4181d0624ba1517b5bebd4409bf4182
SB_BASE_URL=${MX_SB_BASE_URL:-https://github.com/SagerNet/sing-box/releases/download}
REALITY_SVC=mx-reality
DECOY_SVC=mx-decoy
DECOY_PORT=${MX_DECOY_PORT:-8444}
REALITY_DEFAULT_PORT=8443
CFG_DIR=${MX_CFG_DIR:-${PX_CFG_DIR:-/usr/local/etc/px-node}}
ENV_FILE=$CFG_DIR/node.env
REALITY_ENV=$CFG_DIR/reality.env
SB_CFG=$CFG_DIR/reality.json
SVC=px-node
ACME_WEBROOT=${MX_ACME_WEBROOT:-${PX_ACME_WEBROOT:-/var/www/acme}}
SHORTCUT=${MX_REALITY_SHORTCUT:-/usr/local/bin/sb}
SHORTCUT_OLD=${MX_REALITY_SHORTCUT_OLD:-/usr/local/bin/reality}
BBR_CONF=${MX_BBR_CONF:-${PX_BBR_CONF:-/etc/sysctl.d/99-bbr.conf}}
MTU_CONF=${MX_MTU_CONF:-${PX_MTU_CONF:-/etc/sysctl.d/99-px-mtu.conf}}
MX_SYSCTL_CONF=${MX_SYSCTL_CONF:-/etc/sysctl.d/99-mx.conf}
DHCPCD_CONF=${MX_DHCPCD_CONF:-${PX_DHCPCD_CONF:-/etc/dhcpcd.conf}}
SYSTEMD_DIR=${MX_SYSTEMD_DIR:-${PX_SYSTEMD_DIR:-/etc/systemd/system}}
OPENRC_DIR=${MX_OPENRC_DIR:-${PX_OPENRC_DIR:-/etc/init.d}}
LE_DIR=${MX_LE_DIR:-${PX_LE_DIR:-/etc/letsencrypt}}
RUN_DIR=${MX_RUN_DIR:-/run}
LOG_DIR=${MX_LOG_DIR:-/var/log}
REPO_TARBALL=${MX_REPO_TARBALL:-${PX_REPO_TARBALL:-https://codeload.github.com/bestmiao/mx/tar.gz/refs/heads/main}}
BIN_BASE_URL=${MX_BIN_BASE_URL:-https://github.com/bestmiao/mx/releases/latest/download}
DEFAULT_USER=miao
MX_DEFAULT_PORT=443
MX_UDP_BASE=30000
MX_UDP_HOP=100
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

https_installed() { [ -f "$ENV_FILE" ]; }
reality_installed() { [ -f "$REALITY_ENV" ]; }

# 读某个 env 文件里某个键的值（文件不存在或无此键输出空）
env_get_from() {
  [ -f "$1" ] || return 0
  sed -n "s/^$2=//p" "$1" | head -1
}
env_get() { env_get_from "$ENV_FILE" "$1"; }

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

# 呈现节点信息+链接（安装/查看/编辑共用；从 reality.env 读）
# 节点信息绿色显示（仅终端；非终端不带颜色码。节点链接整行绿色，
# 颜色码在链接前后，终端复制时不带颜色码）
GREEN=""; RESET=""
if [ -t 1 ]; then GREEN=$(printf '\033[32m'); RESET=$(printf '\033[0m'); fi
# MX-REALITY 节点链接：标准 vless://，第三方客户端直接导入
reality_link() { # uuid 域名 端口 公钥 sid 名称
  echo "vless://$1@$2:$3?encryption=none&flow=xtls-rprx-vision&security=reality&sni=$2&fp=chrome&pbk=$4&sid=$5&type=tcp#$6"
}
print_reality_node() { # 前缀
  local pre=$1 d pt nm
  d=$(env_get_from "$REALITY_ENV" REALITY_DOMAIN)
  pt=$(env_get_from "$REALITY_ENV" REALITY_PORT); pt=${pt:-$REALITY_DEFAULT_PORT}
  nm=$(env_get_from "$REALITY_ENV" REALITY_NAME); nm=${nm:-${d%%.*}}
  echo "${GREEN}${pre}协议：MX-REALITY${RESET}"
  echo "${GREEN}${pre}域名：$d${RESET}"
  echo "${GREEN}${pre}端口：$pt${RESET}"
  echo "${GREEN}${pre}名称：$nm${RESET}"
  echo "${GREEN}${pre}节点链接：$(reality_link "$(env_get_from "$REALITY_ENV" REALITY_UUID)" "$d" "$pt" "$(env_get_from "$REALITY_ENV" REALITY_PUB)" "$(env_get_from "$REALITY_ENV" REALITY_SID)" "$nm")${RESET}"
}


# 提问，回车保留原值：标签 原值，结果打到 stdout（提示走 stderr，不污染捕获）
ask_keep() {
  local _input
  printf "%s: " "$1" >&2
  read -r _input || true
  printf "%s" "${_input:-$2}"
}

valid_port() {
  case "$1" in (*[!0-9]*|'') return 1 ;; esac
  [ "${#1}" -le 5 ] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

valid_domain() {
  [[ $1 =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]]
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
# 打到 stdout 并返回 1，调用方拒绝并提示。80 与 UDP 跳段
# 无条件保留（旧 SS 跳段 31000-31099 已随 SS 移除，不再保留）。
port_conflict() { # 端口
  local port=$1
  if [ "$port" -eq 80 ]; then
    echo "端口 80 已被 HTTP 监听/证书申请占用，换一个端口"
    return 1
  fi
  if [ "$port" -ge "$MX_UDP_BASE" ] && [ "$port" -le $((MX_UDP_BASE + MX_UDP_HOP - 1)) ]; then
    echo "端口 $port 落在 MX-HTTPS UDP 跳跃段 $MX_UDP_BASE-$((MX_UDP_BASE + MX_UDP_HOP - 1)) 内，换一个端口"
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
# certbot 申请/续期：域名 方式(webroot|standalone) [额外参数]
# RSA + ISRG Root X1 链：安卓信任库对新 ECDSA YE 链支持差，手机会报证书问题
certbot_issue() {
  local domain=$1 mode=$2
  shift 2
  if [ "$mode" = standalone ]; then
    certbot certonly --cert-name "$domain" --standalone -d "$domain" \
      --non-interactive --agree-tos --key-type rsa --rsa-key-size 2048 \
      --preferred-chain "ISRG Root X1" "$@" --keep-until-expiring >/dev/null 2>&1
  else
    certbot certonly --cert-name "$domain" --webroot -w "$ACME_WEBROOT" -d "$domain" \
      --non-interactive --agree-tos --key-type rsa --rsa-key-size 2048 \
      --preferred-chain "ISRG Root X1" "$@" --keep-until-expiring >/dev/null 2>&1
  fi
}

# 申请证书，自动选方式：服务在运行（占着 80 提供 webroot）走 webroot，
# 否则 standalone 自己占 80；一种失败再试另一种。域名 [邮箱]
issue_cert() {
  local domain=$1 email=${2:-} first=standalone second=webroot
  if https_installed && service_active_for "$SVC"; then
    first=webroot; second=standalone
  fi
  if [ -n "$email" ]; then
    certbot_issue "$domain" "$first" -m "$email" && return 0
    certbot_issue "$domain" "$second" -m "$email" && return 0
  else
    certbot_issue "$domain" "$first" --register-unsafely-without-email && return 0
    certbot_issue "$domain" "$second" --register-unsafely-without-email && return 0
  fi
  return 1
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

# UDP socket 缓冲上限：核心把 QUIC/H3 的 socket 收发缓冲调到
# 4MiB，但系统默认 net.core.rmem_max/wmem_max（常约 200KiB）会
# 把它截断，视频突发时接收缓冲溢出丢包、吞吐上不去。放宽到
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

# 旧快捷键 reality 已改名 sb：确认是本脚本装的才删，避免误删同名文件。
remove_old_shortcut() {
  [ -n "${SHORTCUT_OLD:-}" ] && [ "$SHORTCUT_OLD" != "$SHORTCUT" ] || return 0
  if [ -f "$SHORTCUT_OLD" ] && grep -q 'MX-REALITY' "$SHORTCUT_OLD" 2>/dev/null; then
    rm -f "$SHORTCUT_OLD" 2>/dev/null || true
  fi
}

# 快捷键 sb：把本脚本装到 /usr/local/bin/sb，以后输入
# sb 进菜单（不与 mx 命令冲突）。
# 装不上只警告不中断：不能因为快捷键失败就不呈现节点链接。
install_shortcut() {
  local src dst
  # 一键管道运行时 $0 是 /dev/fd，从仓库重新拉一份装成 sb 命令
  case "$0" in
    /dev/fd/*|/proc/self/fd/*|bash|sh|-bash|-sh)
      mkdir -p "$(dirname "$SHORTCUT")" 2>/dev/null || true
      if curl -fsSL https://raw.githubusercontent.com/bestmiao/mx/main/server/install-reality.sh -o "$SHORTCUT.tmp" \
          && chmod +x "$SHORTCUT.tmp" && mv "$SHORTCUT.tmp" "$SHORTCUT"; then
        remove_old_shortcut
        return 0
      fi
      rm -f "$SHORTCUT.tmp"
      echo "警告：sb 快捷键安装失败（拉取脚本失败），节点本身不受影响。"
      return 0 ;;
  esac
  [ -f "$0" ] || return 0
  src=$(readlink -f "$0" 2>/dev/null || echo "$0")
  dst=$(readlink -f "$SHORTCUT" 2>/dev/null || echo "$SHORTCUT")
  if [ "$src" = "$dst" ]; then
    chmod +x "$SHORTCUT" 2>/dev/null || true
    remove_old_shortcut
    return 0
  fi
  mkdir -p "$(dirname "$SHORTCUT")" 2>/dev/null || true
  if cat "$0" > "$SHORTCUT.tmp" && chmod +x "$SHORTCUT.tmp" && mv "$SHORTCUT.tmp" "$SHORTCUT"; then
    remove_old_shortcut
    return 0
  fi
  rm -f "$SHORTCUT.tmp"
  echo "警告：sb 快捷键安装失败，节点本身不受影响。"
  return 0
}

# ---- 依赖与源码编译 ----
install_deps() {
  detect_os
  if [ "$PKG" = apk ]; then
    apk add --no-cache curl ca-certificates certbot openssl >/dev/null \
      || die "依赖安装失败（apk）"
  else
    { apt-get update -qq && apt-get install -y -qq curl ca-certificates certbot openssl >/dev/null; } \
      || die "依赖安装失败（apt-get）"
  fi
  # 小硬盘省空间：apt 索引和包缓存装完就清（apk 本就 --no-cache）
  if [ "$PKG" = apt ]; then
    apt-get clean >/dev/null 2>&1 || true
    rm -rf /var/lib/apt/lists/* 2>/dev/null || true
  fi
}

# 拉仓库源码到 $TMP/repo（MX_SRC_DIR 指定本地仓库根目录时直接用，调试/离线用；旧 PX_SRC_DIR 兜底）
fetch_src() {
  if [ -n "${MX_SRC_DIR:-${PX_SRC_DIR:-}}" ]; then
    SRC_ROOT=${MX_SRC_DIR:-$PX_SRC_DIR}
    [ -d "$SRC_ROOT" ] || die "MX_SRC_DIR 不存在：$SRC_ROOT"
    return 0
  fi
  curl -fsSL "$REPO_TARBALL" -o "$TMP/mx.tar.gz" || die "源码拉取失败，检查网络"
  tar -xzf "$TMP/mx.tar.gz" -C "$TMP" || die "源码解压失败"
  SRC_ROOT=$TMP/mx-main
  [ -d "$SRC_ROOT" ] || die "源码不完整（没有 mx-main 目录）"
}

# 可用空间（MB）：路径所在文件系统，取不到输出空
free_mb() {
  df -Pk "${1:-/}" 2>/dev/null | awk 'NR == 2 { print int($4 / 1024) }'
}

# 清 Go 缓存：默认位置的旧缓存（以前版本编译留下的，1G 硬盘的大头，
# 模块+构建缓存能占 300MB+）和本次临时缓存都删，删了能重新下，不影响已装服务
clean_go_cache() {
  local d
  if command -v go >/dev/null 2>&1; then
    for d in "$(go env GOCACHE 2>/dev/null)" "$(go env GOMODCACHE 2>/dev/null)"; do
      case "$d" in
        ""|"/"|"$HOME") ;;
        *) rm -rf "$d" 2>/dev/null || true ;;
      esac
    done
  fi
  [ -n "${TMP:-}" ] && rm -rf "$TMP/gocache" "$TMP/gomodcache" "$TMP/gopath" "$TMP/gotmp" "$TMP/mod" "$TMP/build" 2>/dev/null
  [ -n "${BUILD_TMP:-}" ] && rm -rf "$BUILD_TMP" 2>/dev/null
  # 包管理器缓存也是可恢复项，小盘编译前一并清
  rm -rf /var/cache/apk/* /var/cache/apt/archives/*.deb 2>/dev/null || true
  return 0
}

# 回退源码编译时才装 Go（正常下载二进制不装，省 200MB+ 和编译内存）
install_go() {
  command -v go >/dev/null 2>&1 && return 0
  detect_os
  if [ "$PKG" = apk ]; then
    apk add --no-cache go >/dev/null || die "Go 安装失败（apk）"
  else
    { apt-get update -qq && apt-get install -y -qq golang-go >/dev/null; } \
      || die "Go 安装失败（apt-get）"
    apt-get clean >/dev/null 2>&1 || true
    rm -rf /var/lib/apt/lists/* 2>/dev/null || true
  fi
  command -v go >/dev/null || die "Go 安装失败"
}

# 下载预编译核心并校验 sha256：标签 目标二进制；成功返回 0，失败返回 1
# （调用方回退源码编译）。校验文件 sha256sums.txt 只下一次。
download_core() {
  local label=$1 bin=$2 arch name want got
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) return 1 ;;
  esac
  name=mx-core-linux-$arch
  [ -n "$TMP" ] || TMP=$(mktemp -d)
  if [ ! -f "$TMP/sha256sums.txt" ]; then
    curl -fsSL --connect-timeout 15 --retry 3 --retry-delay 2 --max-time 60 \
      "$BIN_BASE_URL/sha256sums.txt" \
      -o "$TMP/sha256sums.txt" 2>/dev/null || return 1
  fi
  want=$(awk -v n="$name" '$2 == n { print $1 }' "$TMP/sha256sums.txt" | head -1)
  [ -n "$want" ] || return 1
  curl -fsSL --connect-timeout 15 --retry 3 --retry-delay 2 --max-time 300 \
    "$BIN_BASE_URL/$name" -o "$TMP/$name" 2>/dev/null || return 1
  if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$TMP/$name" | awk '{ print $1 }')
  else
    got=$(openssl dgst -sha256 "$TMP/$name" | awk '{ print $NF }')
  fi
  [ "$got" = "$want" ] || return 1
  mkdir -p "$(dirname "$bin")"
  install -m 755 "$TMP/$name" "$bin" || return 1
  rm -f "$TMP/$name"
  return 0
}

# 编译核心并安装到目标路径：标签 源码子目录 包路径 目标二进制
# （core 单二进制，子命令 https/version）
# 小硬盘（1G）编译防爆：Go 工具链本身占 200MB+，可用 268MB 时缓存
# 全落磁盘必爆、全放 tmpfs 又挤爆小内存机的内存盘（实测峰值 241MB）。
# 拆开放：构建缓存/临时/产物放 tmpfs（实测约 111MB），模块缓存留磁盘
# （实测峰值约 130MB，268MB 可用装得下）；tmpfs 不可用才全回退磁盘。
# 编译前清旧缓存、编译完立刻清本次缓存，峰值只占一份缓存，不累积；
# 空间不够先停并报数，不装半成品。
build_core() { # 标签 源码子目录 包路径 目标二进制
  local label=$1 dir pkg bin out avail shm_avail need
  pkg=$3
  bin=$4
  # 优先下载预编译二进制（校验 sha256），失败回退源码编译
  if download_core "$label" "$bin"; then
    return 0
  fi
  echo "预编译二进制下载失败，回退源码编译 $label 核心" >&2
  install_go
  [ -n "${SRC_ROOT:-}" ] && [ -d "$SRC_ROOT" ] || fetch_src
  dir=$SRC_ROOT/$2
  if [ ! -d "$dir" ]; then
    die "仓库里没有 $label 源码：缺 $2/ 目录（应放在 bestmiao/mx 仓库根目录下），先把源码推到仓库再装"
  fi
  clean_go_cache
  # 选编译目录：/dev/shm 是 tmpfs 且可用 >=130MB 就用内存盘放构建缓存
  BUILD_TMP=""
  if [ -d /dev/shm ] && [ -w /dev/shm ]; then
    shm_avail=$(free_mb /dev/shm)
    if [ -n "$shm_avail" ] && [ "$shm_avail" -ge 130 ]; then
      BUILD_TMP=$(mktemp -d /dev/shm/mx-build.XXXXXX 2>/dev/null) || BUILD_TMP=""
    fi
  fi
  if [ -n "$BUILD_TMP" ]; then
    need=160  # 磁盘只放模块缓存（约130MB）+二进制，268MB 可用装得下
  else
    BUILD_TMP=$TMP/build
    mkdir -p "$BUILD_TMP"
    need=250  # 全回退磁盘编译：构建+模块缓存峰值约 241MB
  fi
  avail=$(free_mb /)
  if [ -n "$avail" ] && [ "$avail" -lt "$need" ]; then
    clean_go_cache
    die "磁盘空间不足：可用 ${avail}MB，至少需要 ${need}MB，请清理磁盘后重跑（已装节点不受影响、凭据不变）"
  fi
  out=$BUILD_TMP/$(basename "$bin")
  mkdir -p "$BUILD_TMP/gocache" "$BUILD_TMP/gotmp" "$TMP/mod/gomodcache" "$TMP/mod/gopath"
  # GOMEMLIMIT/GOGC 限内存：小内存机编译不 OOM、不把 tmpfs 缓存挤爆
  if ! (cd "$dir" && CGO_ENABLED=0 GOMAXPROCS=1 GOTOOLCHAIN=auto \
      GOMEMLIMIT=256MiB GOGC=50 GOFLAGS=-p=1 \
      GOCACHE="$BUILD_TMP/gocache" GOMODCACHE="$TMP/mod/gomodcache" \
      GOPATH="$TMP/mod/gopath" GOTMPDIR="$BUILD_TMP/gotmp" \
      go build -trimpath -buildvcs=false -ldflags "-s -w" -o "$out" "$pkg"); then
    clean_go_cache
    die "编译失败（磁盘可用 $(free_mb /)MB，清理磁盘后重跑，已装节点凭据不变）"
  fi
  mkdir -p "$(dirname "$bin")"
  if ! install -m 755 "$out" "$bin"; then
    clean_go_cache
    die "写入 $label 二进制失败（可用空间 $(free_mb /)MB，多为磁盘空间不足，清理后重跑，已装节点凭据不变）"
  fi
  clean_go_cache
  BUILD_TMP=""
}

# 安装前准备：依赖只装一次，编译完清缓存，小盘峰值只占一份。
prepare_install() {
  [ "$PREPARED" = 1 ] && return 0
  install_deps
  mkdir -p "$CFG_DIR" "$ACME_WEBROOT/.well-known/acme-challenge"
  chmod 700 "$CFG_DIR"
  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  SRC_ROOT=""
  PREPARED=1
}

# 安装收尾：BBR/调优+sb 快捷键+删临时目录（不动 MX-HTTPS）。
finish_install() {
  # 新装默认开 BBR+fq（+MTU/缓冲调优，enable_bbr 内含）：
  # 以前只有菜单 6 和更新路径开，新节点跑默认 cubic，
  # 高 RTT 视频单流吞吐差一截。失败只警告不中断收尾。
  enable_bbr || echo "警告：BBR/缓冲调优未完全成功，节点不受影响，可稍后选菜单 6 重试。"
  install_shortcut
  [ -n "$TMP" ] && rm -rf "$TMP"
  trap - EXIT
  PREPARED=0
  TMP=""
}

# ---- MX-REALITY（sing-box 内核）----
# 下载官方 sing-box 固定版并校验 sha256，只装本体二进制。
# 已装同版本直接跳过（更新时版本变了才重下）。
download_singbox() {
  local arch want got name
  if [ -x "$SB_BIN" ] && "$SB_BIN" version 2>/dev/null | head -1 | grep -q "sing-box version $SB_VERSION"; then
    return 0
  fi
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64; want=$SB_SHA256_AMD64 ;;
    aarch64|arm64) arch=arm64; want=$SB_SHA256_ARM64 ;;
    *) die "sing-box 不支持这个架构：$(uname -m)" ;;
  esac
  name=sing-box-$SB_VERSION-linux-$arch
  [ -n "$TMP" ] || TMP=$(mktemp -d)
  echo "下载 sing-box 内核 v$SB_VERSION（$arch）…"
  if [ -n "${MX_SB_TARBALL:-}" ]; then
    cp "$MX_SB_TARBALL" "$TMP/$name.tar.gz" || die "sing-box 本地包读取失败"
  else
    curl -fsSL --connect-timeout 15 --retry 3 --retry-delay 2 --max-time 600 \
      "$SB_BASE_URL/v$SB_VERSION/$name.tar.gz" -o "$TMP/$name.tar.gz" \
      || die "sing-box 下载失败，检查网络后重跑（已装节点不受影响）"
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$TMP/$name.tar.gz" | awk '{ print $1 }')
  else
    got=$(openssl dgst -sha256 "$TMP/$name.tar.gz" | awk '{ print $NF }')
  fi
  [ "$got" = "$want" ] || die "sing-box 校验失败（sha256 不对），已拒绝安装"
  rm -rf "$TMP/sb-extract"; mkdir -p "$TMP/sb-extract"
  tar -xzf "$TMP/$name.tar.gz" -C "$TMP/sb-extract" || die "sing-box 解压失败"
  [ -f "$TMP/sb-extract/$name/sing-box" ] || die "sing-box 包里没有本体二进制"
  mkdir -p "$(dirname "$SB_BIN")"
  install -m 755 "$TMP/sb-extract/$name/sing-box" "$SB_BIN" || die "写入 sing-box 失败（磁盘空间不足？）"
  rm -rf "$TMP/sb-extract" "$TMP/$name.tar.gz"
}

# reality.env：值已校验（域名/uuid/密钥/sid 均无空格与 shell 元字符）
write_reality_env() { # 域名 端口 名称 uuid 私钥 公钥 sid 证书 私钥文件
  mkdir -p "$CFG_DIR"
  cat > "$REALITY_ENV" <<EOF
REALITY_DOMAIN=$1
REALITY_PORT=$2
REALITY_NAME=$3
REALITY_UUID=$4
REALITY_PRIV=$5
REALITY_PUB=$6
REALITY_SID=$7
REALITY_CERT=$8
REALITY_KEY=$9
EOF
  chmod 600 "$REALITY_ENV"
}

# sing-box 配置：VLESS+REALITY+Vision，dest 是本机 decoy 伪装站
# （自己域名证书、不跳转、TLS1.3+X25519+H2、SNI=域名）。
write_reality_config() {
  local d pt uuid priv sid
  d=$(env_get_from "$REALITY_ENV" REALITY_DOMAIN)
  pt=$(env_get_from "$REALITY_ENV" REALITY_PORT); pt=${pt:-$REALITY_DEFAULT_PORT}
  uuid=$(env_get_from "$REALITY_ENV" REALITY_UUID)
  priv=$(env_get_from "$REALITY_ENV" REALITY_PRIV)
  sid=$(env_get_from "$REALITY_ENV" REALITY_SID)
  mkdir -p "$CFG_DIR"
  cat > "$SB_CFG" <<EOF
{
  "log": { "level": "warn" },
  "inbounds": [
    {
      "type": "vless",
      "tag": "mx-reality",
      "listen": "::",
      "listen_port": $pt,
      "users": [ { "uuid": "$uuid", "flow": "xtls-rprx-vision" } ],
      "tls": {
        "enabled": true,
        "server_name": "$d",
        "reality": {
          "enabled": true,
          "handshake": { "server": "127.0.0.1", "server_port": $DECOY_PORT },
          "private_key": "$priv",
          "short_id": [ "$sid" ]
        }
      }
    }
  ],
  "outbounds": [ { "type": "direct", "tag": "direct" } ]
}
EOF
  chmod 600 "$SB_CFG"
  if [ -x "$SB_BIN" ]; then
    "$SB_BIN" check -c "$SB_CFG" >/dev/null 2>&1 \
      || die "sing-box 配置校验失败，未启动（检查端口/域名）"
  fi
}

write_reality_services() {
  local d cert key
  d=$(env_get_from "$REALITY_ENV" REALITY_DOMAIN)
  cert=$(env_get_from "$REALITY_ENV" REALITY_CERT)
  key=$(env_get_from "$REALITY_ENV" REALITY_KEY)
  write_service_for "$DECOY_SVC" "$BIN" \
    "decoy -listen 127.0.0.1:$DECOY_PORT -domain $d -cert $cert -key $key" \
    "$REALITY_ENV" "MX-REALITY decoy site"
  write_service_for "$REALITY_SVC" "$SB_BIN" "run -c $SB_CFG" \
    "$REALITY_ENV" "MX-REALITY node server (sing-box)"
}

restart_reality_verify() {
  restart_verify "$DECOY_SVC" "MX-REALITY 伪装站" || return 1
  restart_verify "$REALITY_SVC" MX-REALITY || return 1
}

# REALITY 证书：已有 LE 证书直接同步；没有就申请（MX-HTTPS 在跑
# 走 webroot，否则 standalone 占 80），成功后换真证书重启两服务。
ensure_cert_reality() {
  local domain=$1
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

# 安装 MX-REALITY 节点：字段读全局 DOMAIN/PORT/NAME/EMAIL；
# 重装沿用旧 uuid/密钥/sid，链接不失效。
install_reality_node() {
  detect_os
  fix_mtu
  tune_socket_buffers
  local uuid priv pub sid conflict https_port
  [ -n "$DOMAIN" ] || DOMAIN=$(env_get_from "$REALITY_ENV" REALITY_DOMAIN)
  [ -n "$DOMAIN" ] || DOMAIN=$(env_get NODE_DOMAIN)
  [ -n "$PORT" ] || PORT=$(env_get_from "$REALITY_ENV" REALITY_PORT)
  [ -n "$NAME" ] || NAME=$(env_get_from "$REALITY_ENV" REALITY_NAME)
  if [ -n "$DOMAIN" ]; then
    DOMAIN=$(ask_keep "域名（须已解析到本机，回车沿用 $DOMAIN）" "$DOMAIN")
  else
    DOMAIN=$(ask_keep "域名（须已解析到本机，如 mx.example.org）" "")
  fi
  PORT=$(ask_keep "端口（可自定义，回车默认 ${PORT:-$REALITY_DEFAULT_PORT}）" "${PORT:-$REALITY_DEFAULT_PORT}")
  PORT=${PORT:-$REALITY_DEFAULT_PORT}
  NAME=${NAME:-${DOMAIN%%.*}}
  valid_domain "$DOMAIN" || die "域名不对：$DOMAIN（须是已解析到本机的域名）"
  valid_port "$PORT" || die "端口不对：$PORT（1-65535）"
  valid_name "$NAME" || die "名称不对：不能含空格和 # / ? 等符号"
  conflict=$(port_conflict "$PORT") || die "$conflict"
  [ "$PORT" -ne "$DECOY_PORT" ] || die "端口 $DECOY_PORT 是伪装站本机端口，换一个端口"
  if https_installed; then
    https_port=$(env_get NODE_PORT); https_port=${https_port:-$MX_DEFAULT_PORT}
    [ "$PORT" -ne "$https_port" ] || die "端口 $PORT 已被 MX-HTTPS 占用，换一个端口"
  fi
  echo "证书验证走 HTTP-01，需要 80 端口公网可达（安全组/防火墙放行 80 和 $PORT 的 TCP）。"
  progress 5 "准备安装 MX-REALITY"
  prepare_install
  progress 35 "下载 MX 内核（伪装站）"
  build_core MX-REALITY core . "$BIN"
  progress 55 "下载 sing-box 内核"
  download_singbox
  # 凭据：重装沿用，新装现生成（每节点独立）
  uuid=$(env_get_from "$REALITY_ENV" REALITY_UUID)
  priv=$(env_get_from "$REALITY_ENV" REALITY_PRIV)
  pub=$(env_get_from "$REALITY_ENV" REALITY_PUB)
  sid=$(env_get_from "$REALITY_ENV" REALITY_SID)
  if [ -z "$uuid" ]; then
    uuid=$("$SB_BIN" generate uuid) || die "生成 uuid 失败"
  fi
  if [ -z "$priv" ] || [ -z "$pub" ]; then
    local keys
    keys=$("$SB_BIN" generate reality-keypair) || die "生成 REALITY 密钥失败"
    priv=$(printf '%s\n' "$keys" | sed -n 's/^PrivateKey: //p')
    pub=$(printf '%s\n' "$keys" | sed -n 's/^PublicKey: //p')
    [ -n "$priv" ] && [ -n "$pub" ] || die "生成 REALITY 密钥失败"
  fi
  if [ -z "$sid" ]; then
    sid=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n') || die "生成 short id 失败"
  fi
  progress 75 "写入配置"
  pick_cert "$DOMAIN"
  write_reality_env "$DOMAIN" "$PORT" "$NAME" "$uuid" "$priv" "$pub" "$sid" "$CERT" "$KEY"
  write_reality_config
  write_reality_services
  progress 85 "启动服务"
  restart_reality_verify || echo "警告：服务启动未确认，请检查端口是否被占用。"
  progress 90 "处理证书"
  ensure_cert_reality "$DOMAIN"
  progress 95 "重启确认"
  restart_reality_verify || true
  progress 98 "收尾"
  finish_install
  progress 100 "MX-REALITY 安装完成"
  echo ""
  echo "MX-REALITY 安装完成（sing-box 内核）。"
  print_reality_node "  "
  echo ""
  echo "提醒：云防火墙/安全组放行 TCP $PORT。链接用第三方客户端（Xray/sing-box 等）导入，MX 客户端不支持 MX-REALITY。"
}

show_reality_node() {
  if ! reality_installed; then
    echo "MX-REALITY 还没安装，先选 1 安装MX-REALITY。"
    return 0
  fi
  print_reality_node ""
}

# 编辑 MX-REALITY：域名/端口/名称，回车保留；uuid/密钥/sid 不变
edit_reality_node() {
  local d pt nm nd npt nnm conflict https_port restarted
  if ! reality_installed; then
    echo "MX-REALITY 还没安装，先选 1 安装MX-REALITY。"
    return 0
  fi
  detect_os
  d=$(env_get_from "$REALITY_ENV" REALITY_DOMAIN)
  pt=$(env_get_from "$REALITY_ENV" REALITY_PORT); pt=${pt:-$REALITY_DEFAULT_PORT}
  nm=$(env_get_from "$REALITY_ENV" REALITY_NAME); nm=${nm:-${d%%.*}}
  echo "当前节点："
  print_reality_node "  "
  echo "逐项修改，回车保留原值。"
  nd=$(ask_keep "域名（回车保留 $d）" "$d")
  npt=$(ask_keep "端口（可自定义，回车保留 $pt）" "$pt")
  nnm=$(ask_keep "名称（回车保留 $nm）" "$nm")
  valid_domain "$nd" || { echo "域名不对，未修改。"; return 0; }
  valid_port "$npt" || { echo "端口不对，未修改。"; return 0; }
  valid_name "$nnm" || { echo "名称不对，未修改。"; return 0; }
  conflict=$(port_conflict "$npt") || { echo "$conflict，未修改。"; return 0; }
  [ "$npt" -ne "$DECOY_PORT" ] || { echo "端口 $DECOY_PORT 是伪装站本机端口，未修改。"; return 0; }
  if https_installed; then
    https_port=$(env_get NODE_PORT); https_port=${https_port:-$MX_DEFAULT_PORT}
    [ "$npt" -ne "$https_port" ] || { echo "端口 $npt 已被 MX-HTTPS 占用，未修改。"; return 0; }
  fi
  env_set "$REALITY_ENV" REALITY_DOMAIN "$nd"
  env_set "$REALITY_ENV" REALITY_PORT "$npt"
  env_set "$REALITY_ENV" REALITY_NAME "$nnm"
  pick_cert "$nd"
  env_set "$REALITY_ENV" REALITY_CERT "$CERT"
  env_set "$REALITY_ENV" REALITY_KEY "$KEY"
  write_reality_config
  write_reality_services
  restart_reality_verify || true
  EMAIL=""
  ensure_cert_reality "$nd"
  restarted=1
  restart_reality_verify || restarted=0
  install_shortcut
  echo ""
  if [ "$restarted" = 1 ]; then
    echo "编辑完成，服务已重启。"
  else
    echo "编辑已保存，服务未重启成功。"
  fi
  print_reality_node "  "
}

# 卸载 MX-REALITY 节点：停删两服务（mx-reality+mx-decoy）、
# reality.env/reality.json 与 sing-box。mx-core 是共用二进制：
# MX-HTTPS 还在（node.env 在）就不删它、证书与临时证书也保留；
# MX-HTTPS 不在才连 mx-core/证书一起删。保留 sb 命令。
uninstall_reality_node() {
  local domain
  domain=$(env_get_from "$REALITY_ENV" REALITY_DOMAIN)
  if ! reality_installed && [ ! -f "$SB_CFG" ]; then
    echo "MX-REALITY 还没安装，不用卸载。"
    return 0
  fi
  stop_service_for "$REALITY_SVC"
  stop_service_for "$DECOY_SVC"
  rm -f "$REALITY_ENV" "$SB_CFG" "$SB_BIN"
  if ! https_installed; then
    rm -f "$BIN"
    if [ -n "$domain" ]; then
      rm -f "$CFG_DIR/temp.crt" "$CFG_DIR/temp.key"
      if command -v certbot >/dev/null 2>&1; then
        certbot delete --cert-name "$domain" --non-interactive 2>/dev/null || true
      fi
    fi
  fi
  echo "已卸载 MX-REALITY 节点（服务、sing-box 内核与配置已删除；sb 命令保留，输入 sb 可重新安装；MX-HTTPS 不受影响）"
}

# 卸载脚本/全部卸载：只删 MX-REALITY（两服务/sing-box/配置/
# sb 命令）。已装 MX-HTTPS 时它的服务、node.env、mx-core、
# 同域名证书、ACME webroot 与系统调优全部保留，MX-HTTPS 由
# mx 脚本自己管；MX-HTTPS 不在才连共用项（mx-core/配置目录/
# 证书/webroot/调优）一起清。确认回车=是；取消返回 1。
uninstall_full() {
  local d domain="" https_domain="" ans cron_now
  # 安全护栏：目录变量异常时拒绝递归删除
  for d in "$CFG_DIR" "$ACME_WEBROOT"; do
    case "$d" in ''|/|/usr|/etc|/var|/usr/local|/var/www)
      die "目录异常（$d），拒绝卸载删除" ;;
    esac
  done
  printf '将全部卸载 MX-REALITY：节点、sing-box 内核、配置、sb 命令全部删除（MX-HTTPS 不受影响，由 mx 脚本管理），确认？[Y/n] '
  read -r ans || ans=""
  case "$ans" in n|N|no|NO|No) echo "已取消。"; return 1 ;; esac

  domain=$(env_get_from "$REALITY_ENV" REALITY_DOMAIN)
  https_domain=$(env_get NODE_DOMAIN)

  stop_service_for "$REALITY_SVC"
  stop_service_for "$DECOY_SVC"
  rm -f "$SB_BIN" "$SHORTCUT"
  remove_old_shortcut
  if https_installed; then
    # 共用配置目录只删自己的文件，node.env 保留；mx-core 保留
    rm -f "$REALITY_ENV" "$SB_CFG"
  else
    rm -f "$BIN"
    rm -rf "$CFG_DIR"
  fi

  # 证书：只删 REALITY 域名那张（与 MX-HTTPS 同域名则保留）
  if [ -n "$domain" ] && [ "$domain" != "$https_domain" ]; then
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

  # 以下共享项 MX-HTTPS 还在时保留（它的证书续期/调优还在用）
  if ! https_installed; then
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

    # UDP 缓冲上限：同理，内容与脚本写入完全一致才删
    if [ -f "$MX_SYSCTL_CONF" ] && [ "$(cat "$MX_SYSCTL_CONF")" = "net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216" ]; then
      rm -f "$MX_SYSCTL_CONF"
    fi
  fi

  echo "已全部卸载 MX-REALITY：服务、sing-box 内核、配置、sb 命令已删除。MX-HTTPS 不受影响（由 mx 脚本管理）。"
}

# 更新（菜单 7 / update 参数）：脚本本身（本地 sb 命令）+
# sing-box 内核 + mx-core（伪装站）一起换最新，两服务强制
# 重启并验证；uuid/密钥/short id/端口/域名/链接不变
# （不动 reality.env 配置）。MX-HTTPS 不更新、不重启
# （mx 脚本管；mx-core 二进制换新后它旧进程继续跑，
# 下次 mx 更新/重启时用新核心）。
update_all() {
  local rc=0
  if ! reality_installed; then
    echo "MX-REALITY 还没安装，请先选 1 安装，再更新。"
    return 1
  fi
  command -v curl >/dev/null 2>&1 || install_deps
  # 清掉本进程先前操作留下的 TMP/sha 缓存：旧 sha256sums
  # 会让 download_core 拿旧校验值比新核心，更新必失败/装旧版。
  if [ -n "$TMP" ]; then
    rm -f "$TMP/sha256sums.txt" "$TMP"/mx-core-linux-amd64 "$TMP"/mx-core-linux-arm64 2>/dev/null || true
  else
    TMP=$(mktemp -d)
  fi
  echo "正在下载最新 mx-core（伪装站）…"
  if ! download_core "MX-REALITY" "$BIN"; then
    echo "更新失败：最新 mx-core 下载或校验失败，已装节点不受影响，凭据不变。"
    return 1
  fi
  echo "正在更新 sing-box 内核…"
  download_singbox || rc=1
  write_reality_config
  write_reality_services
  echo "正在更新脚本…"
  mkdir -p "$(dirname "$SHORTCUT")" 2>/dev/null || true
  if curl -fsSL --connect-timeout 15 --retry 3 --retry-delay 2 --max-time 60 \
       https://raw.githubusercontent.com/bestmiao/mx/main/server/install-reality.sh \
       -o "$SHORTCUT.tmp" 2>/dev/null \
     && head -1 "$SHORTCUT.tmp" | grep -q '^#!/bin/bash' \
     && bash -n "$SHORTCUT.tmp" 2>/dev/null \
     && chmod +x "$SHORTCUT.tmp" && mv "$SHORTCUT.tmp" "$SHORTCUT"; then
    remove_old_shortcut
  else
    rm -f "$SHORTCUT.tmp"
    echo "警告：脚本更新失败（拉取或校验失败），内核已更新，节点不受影响。"
    rc=1
  fi
  # 更新顺带开 BBR + 调 socket/TCP 缓冲（enable_bbr 内含
  # fix_mtu 与 tune_socket_buffers），失败不中断更新。
  enable_bbr || echo "警告：BBR/缓冲调优未完全成功，节点不受影响。"
  echo "正在重启 MX-REALITY 服务…"
  restart_reality_verify || rc=1
  # 版本证据：mx-core version + sing-box version，
  # 一眼确认真换上了新内核。
  local core_ver
  core_ver=$("$BIN" version 2>/dev/null || echo "未知（旧核心）")
  echo "mx-core 版本：$core_ver"
  if [ -x "$SB_BIN" ]; then
    echo "sing-box 版本：$("$SB_BIN" version 2>/dev/null | head -1)"
  fi
  if [ "$rc" = 0 ]; then
    echo "更新完成：脚本和内核已是最新，凭据/端口/域名/链接不变。MX-HTTPS 未动。"
  else
    echo "更新已执行，但有警告，看上面提示；凭据/端口/域名/链接不变。"
  fi
  return "$rc"
}

menu() {
  local choice
  while true; do
    echo ""
    echo "MX-REALITY 节点管理"
    echo "1. 安装MX-REALITY"
    echo "2. 查看节点"
    echo "3. 编辑节点"
    echo "4. 卸载节点（保留 sb 命令）"
    echo "5. 卸载脚本/全部卸载（连 sb 命令一起删，MX-HTTPS 不受影响）"
    echo "6. 开启BBR"
    echo "7. 更新（内核+脚本）"
    echo "8. 退出脚本"
    printf "请选择 [1-8]: "
    read -r choice || exit 0
    case "$choice" in
      1) ( DOMAIN="" PORT="" EMAIL="" NAME=""; install_reality_node ) \
           || echo "安装未完成，看上面错误；改好后重新选 1。" ;;
      2) show_reality_node ;;
      3) ( edit_reality_node ) || echo "编辑未完成，看上面错误。" ;;
      4) ( uninstall_reality_node ) || echo "卸载未完成，看上面错误。" ;;
      5) # 全部卸载成功后 sb 命令已删，直接退出脚本；取消则回菜单
         if ( uninstall_full ); then exit 0; fi ;;
      6) ( enable_bbr ) || echo "开启BBR失败，看上面错误。" ;;
      7) ( update_all ) || echo "更新未完成，看上面错误。" ;;
      8) exit 0 ;;
      *) echo "输入不对，请输入 1-8" ;;
    esac
  done
}

usage() {
  echo "用法："
  echo "  bash install-reality.sh       进编号菜单（安装后输入 sb 进菜单）"
  echo "  bash install-reality.sh [--proto reality] [--domain 域名] [--port 端口] [--email 邮箱] [--name 节点名]"
  echo "      只装 MX-REALITY（sing-box 内核）；MX-HTTPS 用单独脚本 install-mx.sh（命令 mx）"
  echo "  bash install-reality.sh update   更新脚本+sing-box+mx-core 并重启服务（凭据/链接不变，MX-HTTPS 不动）"
  echo "  bash install-reality.sh uninstall [reality]"
  echo "      reality=卸载节点（保留 sb 命令）；不带参数=全部卸载，连 sb 命令一起删（MX-HTTPS 不受影响）"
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
    mx|px|mxpx|https) die "MX-HTTPS 由单独脚本管理：输入 mx 进菜单卸载，或跑 install-mx.sh uninstall mx" ;;
    *) usage >&2; die "未知协议 ${2:-}（reality 卸节点保留 sb 命令；不带参数全部卸载）" ;;
  esac
  exit 0
fi
if [ "$ARG_COUNT" -eq 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then usage; exit 0; fi

PROTO=reality DOMAIN="" PORT="" EMAIL="" NAME=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dest|--sni)
      die "$1 不用填：MX-REALITY 伪装站用自己域名，SNI 自动与域名匹配" ;;
    --user|--pass)
      die "$1 不用填：MX-REALITY 凭据是自动生成的 uuid/密钥/short id，重装沿用" ;;
    --proto|--domain|--port|--email|--name)
      [ $# -ge 2 ] || die "参数 $1 缺少值"
      case "$1" in
        --proto) PROTO=$2 ;;
        --domain) DOMAIN=$2 ;;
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
  mx|px|mxpx|https|all) usage >&2; die "MX-HTTPS 已拆单独脚本：bash <(curl -fsSL https://raw.githubusercontent.com/bestmiao/mx/main/server/install-mx.sh 2>/dev/null || wget -qO- https://raw.githubusercontent.com/bestmiao/mx/main/server/install-mx.sh)" ;;
  ss|vless) usage >&2; die "SS 已移除（本脚本只装 MX-REALITY，MX-HTTPS 用 install-mx.sh）" ;;
  *) usage >&2; die "未知协议 $PROTO（--proto reality）" ;;
esac

# 无参数进编号菜单；带参数直接安装
if [ "$ARG_COUNT" -eq 0 ]; then
  menu
else
  install_reality_node
fi
