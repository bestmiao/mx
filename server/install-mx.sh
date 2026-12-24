#!/bin/bash
# MX 一键安装：HTTPS + SS 两协议（自研 Go 核心，优先下载预编译二进制，
# 下载失败回退源码编译；小内存/小硬盘机不再机上编译）
# 用法：
#   无参数运行进编号菜单；安装后输入 mx 进菜单（旧命令 px/mxpx 也可）
#   主菜单：1 安装节点 / 2 查看节点 / 3 编辑节点 /
#         4 卸载节点（只删节点，保留 mx 命令）/
#         5 卸载脚本/全部卸载（节点+配置+证书+mx/px/mxpx 命令全删，确认回车=是）/
#         6 开启BBR / 7 更新（脚本+核心一起更新，重启已装服务）/ 8 退出脚本
#   安装子菜单：1 HTTPS / 2 SS / 3 全部安装（串行装两协议）/ 4 返回
#   查看/编辑子菜单：1 HTTPS / 2 SS / 3 返回（查看无「查看全部」）
#   卸载节点子菜单：1 HTTPS / 2 SS / 3 全部节点（保留 mx 命令）/ 4 返回
#   bash install-mx.sh --proto mx|ss|all [--domain 域名] [--port 端口]
#       [--user 账号] [--pass 密码] [--email 邮箱] [--name 节点名]
#       （不带 --proto 默认 mx=HTTPS，旧 --proto px/mxpx 同 mx；
#       --proto ss 装 SS（--pass 为 PSK，缺省自动生成/沿用旧的）；
#       --proto all 串行全部安装，--port/--pass 指 HTTPS，SS 用默认/
#       沿用端口与 PSK；旧协议已移除，--proto vless 直接报错）
#   bash install-mx.sh uninstall [mx|ss|vless]
#       （mx=只卸载 HTTPS 节点、ss=只卸载 SS 节点，均保留 mx 命令；
#       vless=只清理旧版服务残留；不带参数=全部卸载，连 mx 命令一起删）
# 默认端口：HTTPS 443（TCP + UDP 真 HTTP/3，混淆 QUIC 跳跃 UDP 30000-30099）；
#   SS 8443（TCP + UDP 跳跃 31000-31099，UDP 只回应能证明 PSK 的包：
#   SS TCP 认证敲门或有效 PSK 的 UDP 包本身，错包静默丢弃不回应）
# 证书：两协议共用节点域名一张 Let's Encrypt 证书（certbot HTTP-01
#   自动申请/续期，改域名时同步更新）；服务运行时走 80 端口 webroot
#   申请，否则 certbot 用 standalone 占 80 申请。
# 旧版残留：旧协议已移除，不再安装/查看/编辑；安装成功后与全部卸载时
#   自动清理其旧服务/二进制/配置残留（见 cleanup_legacy_*）。
# 仓库路径设计（bestmiao/mx 仓库根目录；核心优先从 Release 下载
# mx-core-linux-amd64|arm64 并校验 sha256sums.txt，失败才拉
# main 分支 tarball 源码编译）：
#   server/install-mx.sh 本脚本
#   core/                           MX 内核单二进制（子命令 https/ss，服务仍两进程）
#   evo/ + ss/                      两协议源码（core 合并编译）
#   源码目录不在仓库里时直接报错并指明缺哪个路径，不装半成品。
# 特性：伪装网站（Home Media Center）+ 防主动探测 + 防爆破 + MTU 修复，
#   见 evo/server 与 ss 源码；重装沿用旧账号/密码/PSK，节点不失效；
#   新装独立生成凭据，不与其他节点共用。
set -euo pipefail

BIN=${MX_BIN:-/usr/local/bin/mx-core}
OLD_BIN=${MX_OLD_BIN:-${PX_BIN:-/usr/local/bin/px-node-server}}
CFG_DIR=${MX_CFG_DIR:-${PX_CFG_DIR:-/usr/local/etc/px-node}}
ENV_FILE=$CFG_DIR/node.env
SVC=px-node
SS_BIN=${MX_SS_BIN:-/usr/local/bin/mx-core}
OLD_SS_BIN=${MX_OLD_SS_BIN2:-${PX_SS_BIN:-/usr/local/bin/ss-server}}
SS_ENV_FILE=$CFG_DIR/ss.env
SS_SVC=mx-ss
# 旧版协议已移除：以下仅供清理旧服务残留（cleanup_legacy_*），不再
# 安装/查看/编辑。含更早旧名时代的服务/二进制名，一并清理；SS 现行
# 服务 mx-ss / mx-core / ss.env 不在此列，正常安装/卸载。
LEGACY_VLESS_BINS="${MX_VL_BIN:-${PX_VL_BIN:-/usr/local/bin/vless-server}} ${MX_OLD_VL_BIN:-/usr/local/bin/vlessplus-server}"
LEGACY_VLESS_SVCS="mx-vless vlessplus"
LEGACY_VLESS_ENV=$CFG_DIR/vless.env
LEGACY_SSOLD_BINS="${MX_OLD_SS_BIN:-/usr/local/bin/ssplus-server}"
LEGACY_SSOLD_SVCS="ssplus"
ACME_WEBROOT=${MX_ACME_WEBROOT:-${PX_ACME_WEBROOT:-/var/www/acme}}
SHORTCUT=${MX_SHORTCUT:-${PX_SHORTCUT:-/usr/local/bin/mx}}
SHORTCUT_ALIAS_OLD=${MX_SHORTCUT_ALIAS_OLD:-/usr/local/bin/mxpx}
SHORTCUT_ALIAS=${MX_SHORTCUT_ALIAS:-${PX_SHORTCUT_ALIAS:-/usr/local/bin/px}}
BBR_CONF=${MX_BBR_CONF:-${PX_BBR_CONF:-/etc/sysctl.d/99-bbr.conf}}
MTU_CONF=${MX_MTU_CONF:-${PX_MTU_CONF:-/etc/sysctl.d/99-px-mtu.conf}}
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
SS_DEFAULT_PORT=8443
SS_UDP_BASE=31000
SS_UDP_HOP=100
ALL_MODE=0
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
ss_installed() { [ -f "$SS_ENV_FILE" ]; }
installed() { https_installed; }

# 读某个 env 文件里某个键的值（文件不存在或无此键输出空）
env_get_from() {
  [ -f "$1" ] || return 0
  sed -n "s/^$2=//p" "$1" | head -1
}
env_get() { env_get_from "$ENV_FILE" "$1"; }
ss_env_get() { env_get_from "$SS_ENV_FILE" "$1"; }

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

# env 文件（值已由 valid_* 校验，systemd EnvironmentFile 与
# OpenRC 的 `. env` 两种读法都安全）
write_env() { # 域名 账号 密码 端口 名称 证书 私钥
  mkdir -p "$CFG_DIR"
  cat > "$ENV_FILE" <<EOF
NODE_DOMAIN=$1
NODE_USER=$2
NODE_PASS=$3
NODE_PORT=$4
NODE_NAME=$5
NODE_CERT=$6
NODE_KEY=$7
EOF
  chmod 600 "$ENV_FILE"
}

# SS env：域名 PSK 端口 名称 证书 私钥（SS_PSK 供 ss-server 读取）
write_ss_env() {
  mkdir -p "$CFG_DIR"
  cat > "$SS_ENV_FILE" <<EOF
SS_DOMAIN=$1
SS_PSK=$2
SS_PORT=$3
SS_NAME=$4
SS_CERT=$5
SS_KEY=$6
EOF
  chmod 600 "$SS_ENV_FILE"
}

# URL 编码（账号/密码含 @ : / 等符号时链接才不会解析错位；普通字符原样）
url_encode() {
  local s=$1 out="" c i
  local LC_ALL=C
  for ((i = 0; i < ${#s}; i++)); do
    c=${s:i:1}
    case "$c" in
      [A-Za-z0-9._~-]) out+=$c ;;
      *) printf -v c '%%%02X' "'$c"; out+=$c ;;
    esac
  done
  printf "%s" "$out"
}

mx_link() { echo "https://$(url_encode "$1"):$(url_encode "$2")@$3:$4#$5"; }

# 呈现节点信息+链接（安装/查看/编辑共用；从 env 文件读）
# 节点信息绿色显示（仅终端；非终端不带颜色码。链接本身保持纯文本，
# 只有标签绿色，复制链接不污染）
GREEN=""; RESET=""
if [ -t 1 ]; then GREEN=$(printf '\033[32m'); RESET=$(printf '\033[0m'); fi
print_node() { # 前缀
  local pre=$1 d pt nm
  d=$(env_get NODE_DOMAIN); pt=$(env_get NODE_PORT); nm=$(env_get NODE_NAME)
  pt=${pt:-$MX_DEFAULT_PORT}; nm=${nm:-${d%%.*}}
  echo "${GREEN}${pre}协议：HTTPS${RESET}"
  echo "${GREEN}${pre}域名：$d${RESET}"
  echo "${GREEN}${pre}端口：$pt${RESET}"
  echo "${GREEN}${pre}账号：$(env_get NODE_USER)${RESET}"
  echo "${GREEN}${pre}密码：$(env_get NODE_PASS)${RESET}"
  echo "${GREEN}${pre}名称：$nm${RESET}"
  echo "${GREEN}${pre}节点链接：${RESET}$(mx_link "$(env_get NODE_USER)" "$(env_get NODE_PASS)" "$d" "$pt" "$nm")"
}

# SS 节点链接：PSK 转 raw-url base64，带 UDP 跳跃段参数
ss_link() { # PSK 域名 端口 名称
  local psk
  psk=$(printf %s "$1" | tr '+/' '-_' | tr -d '=')
  echo "ss://$psk@$2:$3?udp=$SS_UDP_BASE-$((SS_UDP_BASE + SS_UDP_HOP - 1))#$4"
}

print_ss_node() { # 前缀
  local pre=$1 d pt nm
  d=$(ss_env_get SS_DOMAIN); pt=$(ss_env_get SS_PORT); nm=$(ss_env_get SS_NAME)
  pt=${pt:-$SS_DEFAULT_PORT}; nm=${nm:-${d%%.*}}
  echo "${GREEN}${pre}协议：SS${RESET}"
  echo "${GREEN}${pre}域名：$d${RESET}"
  echo "${GREEN}${pre}端口：$pt${RESET}"
  echo "${GREEN}${pre}PSK：$(ss_env_get SS_PSK)${RESET}"
  echo "${GREEN}${pre}名称：$nm${RESET}"
  echo "${GREEN}${pre}节点链接：${RESET}$(ss_link "$(ss_env_get SS_PSK)" "$d" "$pt" "$nm")"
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

# SS PSK：32 字节 base64（标准或 raw-url 写法都收，统一存标准写法）
normalize_psk() {
  local p=$1
  p=$(printf %s "$p" | tr -- '-_' '+/')
  case ${#p} in
    43) p="$p=" ;;
    44) ;;
    *) return 1 ;;
  esac
  case "$p" in (*[!A-Za-z0-9+/=]*) return 1 ;; esac
  printf %s "$p"
}

# 端口冲突检查（安装/编辑共用）：端口 协议；无冲突返回 0，冲突时把原因
# 打到 stdout 并返回 1，调用方拒绝并提示。80 与两协议 UDP 跳段无条件
# 保留，两协议主端口也不能相同。
port_conflict() { # 端口 协议(https|ss)
  local port=$1 proto=${2:-https} other=""
  if [ "$port" -eq 80 ]; then
    echo "端口 80 已被 HTTP 监听/证书申请占用，换一个端口"
    return 1
  fi
  if [ "$port" -ge "$MX_UDP_BASE" ] && [ "$port" -le $((MX_UDP_BASE + MX_UDP_HOP - 1)) ]; then
    echo "端口 $port 落在 HTTPS UDP 跳跃段 $MX_UDP_BASE-$((MX_UDP_BASE + MX_UDP_HOP - 1)) 内，换一个端口"
    return 1
  fi
  if [ "$port" -ge "$SS_UDP_BASE" ] && [ "$port" -le $((SS_UDP_BASE + SS_UDP_HOP - 1)) ]; then
    echo "端口 $port 落在 SS UDP 跳跃段 $SS_UDP_BASE-$((SS_UDP_BASE + SS_UDP_HOP - 1)) 内，换一个端口"
    return 1
  fi
  if [ "$proto" = ss ]; then
    https_installed && other=$(env_get NODE_PORT)
    if [ -n "$other" ] && [ "$port" -eq "$other" ]; then
      echo "端口 $port 已被 HTTPS 节点占用，换一个端口"
      return 1
    fi
  else
    ss_installed && other=$(ss_env_get SS_PORT)
    if [ -n "$other" ] && [ "$port" -eq "$other" ]; then
      echo "端口 $port 已被 SS 节点占用，换一个端口"
      return 1
    fi
  fi
  return 0
}

# ---- 服务定义（按 env 文件生成，安装/编辑/证书同步共用）----
svc_file() { # 服务名
  detect_os
  if [ "$PKG" = apk ]; then echo "$OPENRC_DIR/$1"
  else echo "$SYSTEMD_DIR/$1.service"; fi
}

# HTTPS 启动参数：读 env 现值。端口 TCP=HTTPS、UDP=真 HTTP/3（-h3-listen）；
# 混淆 QUIC 让出该 UDP 端口，基础端口挪到跳跃段首（-quic-listen 兼作总
# 开关，跳跃循环自动跳过与基础重合的端口），实际只监听跳跃段。
service_args() {
  local pt cert key
  pt=$(env_get NODE_PORT); pt=${pt:-$MX_DEFAULT_PORT}
  cert=$(env_get NODE_CERT); key=$(env_get NODE_KEY)
  echo "https -listen :$pt -h3-listen :$pt -quic-listen :$MX_UDP_BASE -quic-ports $MX_UDP_BASE-$((MX_UDP_BASE + MX_UDP_HOP - 1)) -http-listen :80 -cert $cert -key $key -acme-webroot $ACME_WEBROOT"
}

# SS 启动参数：TCP 主端口 + UDP 跳跃段（敲门门控在服务端内）；PSK 走 env。
ss_service_args() {
  local pt cert key
  pt=$(ss_env_get SS_PORT); pt=${pt:-$SS_DEFAULT_PORT}
  cert=$(ss_env_get SS_CERT); key=$(ss_env_get SS_KEY)
  echo "ss -listen :$pt -udp $SS_UDP_BASE -hop $SS_UDP_HOP -cert $cert -key $key"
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

write_service() { write_service_for "$SVC" "$BIN" "$(service_args)" "$ENV_FILE" "HTTPS node server"; }
write_ss_service() { write_service_for "$SS_SVC" "$SS_BIN" "$(ss_service_args)" "$SS_ENV_FILE" "SS node server"; }

restart_service_for() { # 服务名
  detect_os
  if [ "$PKG" = apk ]; then
    rc-service "$1" restart
  else
    systemctl daemon-reload
    systemctl restart "$1"
  fi
}
restart_service() { restart_service_for "$SVC"; }
restart_ss_service() { restart_service_for "$SS_SVC"; }

service_active_for() { # 服务名
  detect_os
  if [ "$PKG" = apk ]; then
    rc-service "$1" status >/dev/null 2>&1
  else
    systemctl is-active --quiet "$1"
  fi
}
service_active() { service_active_for "$SVC"; }
ss_service_active() { service_active_for "$SS_SVC"; }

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
stop_service() { stop_service_for "$SVC"; }
stop_ss_service() { stop_service_for "$SS_SVC"; }

# 清理旧版已移除协议的服务残留：服务名列表 二进制列表 env文件。
# 停删服务（systemd/OpenRC 按当前系统）、删服务定义/pid/日志、二进制与
# env 配置；失败不中断。证书是节点域名那张，HTTPS 还在用时不能删，
# 故此处不碰证书（全部卸载时由 uninstall_full 删）。
cleanup_legacy_services() {
  local svc bin
  detect_os
  for svc in $1; do
    if [ "$PKG" = apk ]; then
      rc-service "$svc" stop >/dev/null 2>&1 || true
      rc-update del "$svc" default >/dev/null 2>&1 || true
    else
      systemctl stop "$svc" >/dev/null 2>&1 || true
      systemctl disable "$svc" >/dev/null 2>&1 || true
    fi
    rm -f "$SYSTEMD_DIR/$svc.service" "$OPENRC_DIR/$svc" \
          "$RUN_DIR/$svc.pid" "$LOG_DIR/$svc.log"
  done
  [ "$PKG" = apk ] || systemctl daemon-reload >/dev/null 2>&1 || true
  for bin in $2; do rm -f "$bin"; done
  rm -f "$3"
}
# 旧版 VLESS Reality 残留清理（协议已移除，仅清理，不再安装）
cleanup_legacy_vless() {
  cleanup_legacy_services "$LEGACY_VLESS_SVCS" "$LEGACY_VLESS_BINS" "$LEGACY_VLESS_ENV"
}
# SS 更早旧名时代的残留清理（现行 mx-ss 服务不动）
cleanup_legacy_ssold() {
  cleanup_legacy_services "$LEGACY_SSOLD_SVCS" "$LEGACY_SSOLD_BINS" "$CFG_DIR/.ssold-none"
}
cleanup_legacy_all() {
  cleanup_legacy_vless
  cleanup_legacy_ssold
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
  if https_installed && service_active; then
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

# 把域名/证书同步到 env 与服务定义：域名 证书 私钥 [restart] [协议]
# 指定协议的 env 无条件更新；另一协议若同域名（共用一张证书）一并更新。
sync_cert() {
  local domain=$1 cert=$2 key=$3 restart=${4:-} proto=${5:-https} did_https=0 did_ss=0
  if https_installed && { [ "$proto" = https ] || [ "$(env_get NODE_DOMAIN)" = "$domain" ]; }; then
    env_set "$ENV_FILE" NODE_DOMAIN "$domain"
    env_set "$ENV_FILE" NODE_CERT "$cert"
    env_set "$ENV_FILE" NODE_KEY "$key"
    write_service
    did_https=1
  fi
  if ss_installed && { [ "$proto" = ss ] || [ "$(ss_env_get SS_DOMAIN)" = "$domain" ]; }; then
    env_set "$SS_ENV_FILE" SS_DOMAIN "$domain"
    env_set "$SS_ENV_FILE" SS_CERT "$cert"
    env_set "$SS_ENV_FILE" SS_KEY "$key"
    write_ss_service
    did_ss=1
  fi
  if [ "$restart" = restart ]; then
    local rc=0
    [ "$did_https" = 1 ] && { restart_verify "$SVC" HTTPS || rc=1; }
    [ "$did_ss" = 1 ] && { restart_verify "$SS_SVC" SS || rc=1; }
    return $rc
  fi
  return 0
}

# 域名/证书变更后申请真证书并同步：域名 [邮箱] [协议]；成功返回 0
# 调用前服务须已按新域名（临时证书）起好，80 端口才有着落
apply_cert() {
  local domain=$1 email=${2:-} proto=${3:-https}
  echo "申请证书（$domain）..."
  if issue_cert "$domain" "$email"; then
    if ! sync_cert "$domain" "$LE_DIR/live/$domain/fullchain.pem" \
        "$LE_DIR/live/$domain/privkey.pem" restart "$proto"; then
      echo "警告：证书已签发，但服务重启未确认，收尾会再重启一次。"
      return 1
    fi
    echo "证书已由 certbot 管理，自动续期。"
    return 0
  fi
  echo "警告：证书申请失败，当前使用临时证书。请检查域名解析和 80 端口放行后，在菜单选 3 编辑节点，一路回车即可重试。"
  return 1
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
}

# 快捷键 mx：把本脚本装到 /usr/local/bin/mx，以后输入 mx 进菜单（旧命令 px/mxpx 做别名）。
# 装不上只警告不中断：不能因为快捷键失败就不呈现节点链接。
make_shortcut_alias() { # 旧命令 px/mxpx 别名指向 mx
  local alias
  for alias in "$SHORTCUT_ALIAS" "$SHORTCUT_ALIAS_OLD"; do
    [ "$alias" = "$SHORTCUT" ] && continue
    mkdir -p "$(dirname "$alias")" 2>/dev/null || true
    ln -sf "$SHORTCUT" "$alias" 2>/dev/null || true
  done
}

install_shortcut() {
  local src dst
  # 一键管道运行时 $0 是 /dev/fd，从仓库重新拉一份装成 mx 命令
  case "$0" in
    /dev/fd/*|/proc/self/fd/*|bash|sh|-bash|-sh)
      mkdir -p "$(dirname "$SHORTCUT")" 2>/dev/null || true
      if curl -fsSL https://raw.githubusercontent.com/bestmiao/mx/main/server/install-mx.sh -o "$SHORTCUT.tmp" \
          && chmod +x "$SHORTCUT.tmp" && mv "$SHORTCUT.tmp" "$SHORTCUT"; then
        make_shortcut_alias
        return 0
      fi
      rm -f "$SHORTCUT.tmp"
      echo "警告：mx 快捷键安装失败（拉取脚本失败），节点本身不受影响。"
      return 0 ;;
  esac
  [ -f "$0" ] || return 0
  src=$(readlink -f "$0" 2>/dev/null || echo "$0")
  dst=$(readlink -f "$SHORTCUT" 2>/dev/null || echo "$SHORTCUT")
  if [ "$src" = "$dst" ]; then
    chmod +x "$SHORTCUT" 2>/dev/null || true
    make_shortcut_alias
    return 0
  fi
  mkdir -p "$(dirname "$SHORTCUT")" 2>/dev/null || true
  if cat "$0" > "$SHORTCUT.tmp" && chmod +x "$SHORTCUT.tmp" && mv "$SHORTCUT.tmp" "$SHORTCUT"; then
    make_shortcut_alias
    return 0
  fi
  rm -f "$SHORTCUT.tmp"
  echo "警告：mx 快捷键安装失败，节点本身不受影响。"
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
# （调用方回退源码编译）。校验文件 sha256sums.txt 两协议共用，只下一次。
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
    curl -fsSL --connect-timeout 15 "$BIN_BASE_URL/sha256sums.txt" \
      -o "$TMP/sha256sums.txt" 2>/dev/null || return 1
  fi
  want=$(awk -v n="$name" '$2 == n { print $1 }' "$TMP/sha256sums.txt" | head -1)
  [ -n "$want" ] || return 1
  curl -fsSL --connect-timeout 15 "$BIN_BASE_URL/$name" -o "$TMP/$name" 2>/dev/null || return 1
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
# （core 合并编译，子命令 https/ss）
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

# 从旧 sing-box config.json 里取一个字符串字段：文件 键名（取不到输出空）
json_field() {
  grep -o "\"$2\": *\"[^\"]*\"" "$1" 2>/dev/null | head -1 | sed 's/.*: *"//;s/"$//' || true
}

# 安装前共用准备：依赖+源码只做一次（全部安装两协议共用，串行编译、
# 每协议编译完清缓存，小盘峰值只占一份）。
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

# 安装收尾：快捷键+旧残留清理+删临时目录。全部安装时只在最后做一次。
finish_install() {
  install_shortcut
  cleanup_legacy_all
  [ -n "$TMP" ] && rm -rf "$TMP"
  trap - EXIT
  PREPARED=0
  TMP=""
}

# 证书处理（两协议共用一张）：协议。已有 LE 证书只同步不重申请；
# Alpine 加每日续期 cron。
ensure_cert() { # 协议(https|ss)
  if [ -f "$LE_DIR/live/$DOMAIN/fullchain.pem" ]; then
    sync_cert "$DOMAIN" "$LE_DIR/live/$DOMAIN/fullchain.pem" \
      "$LE_DIR/live/$DOMAIN/privkey.pem" restart "$1"
    echo "证书已由 certbot 管理，自动续期。"
  else
    apply_cert "$DOMAIN" "$EMAIL" "$1" || true
  fi
  if [ "$PKG" = apk ]; then
    { crontab -l 2>/dev/null | grep -v 'certbot renew' || true
      echo "17 3 * * * certbot renew --quiet"
    } | crontab - || echo "警告：证书续期 cron 设置失败，请手动加 certbot renew 定时任务。"
  fi
}

# 安装 HTTPS 节点：字段读全局 DOMAIN/PORT/USER_NAME/PASS/EMAIL/NAME
# （菜单模式全空走交互提问，参数模式预填；回车沿用旧值/默认值）
install_https_node() {
  detect_os
  fix_mtu

  # 沿用旧配置：本节点 env > 旧版已移除协议 env 里的域名（迁移沿用，
  # 装完清理其残留）> 旧 sing-box config.json
  [ -n "$DOMAIN" ] || DOMAIN=$(env_get NODE_DOMAIN)
  [ -n "$DOMAIN" ] || DOMAIN=$(ss_env_get SS_DOMAIN)
  [ -n "$DOMAIN" ] || DOMAIN=$(env_get_from "$LEGACY_VLESS_ENV" VLESS_DOMAIN)
  [ -n "$PORT" ] || PORT=$(env_get NODE_PORT)
  [ -n "$USER_NAME" ] || USER_NAME=$(env_get NODE_USER)
  [ -n "$PASS" ] || PASS=$(env_get NODE_PASS)
  [ -n "$NAME" ] || NAME=$(env_get NODE_NAME)
  if [ -f "$CFG_DIR/config.json" ]; then
    [ -n "$USER_NAME" ] || USER_NAME=$(json_field "$CFG_DIR/config.json" username)
    [ -n "$PASS" ] || PASS=$(json_field "$CFG_DIR/config.json" password)
    [ -n "$DOMAIN" ] || DOMAIN=$(json_field "$CFG_DIR/config.json" server_name)
  fi

  # 交互提问（回车用默认值/沿用旧值）
  if [ -n "$DOMAIN" ]; then
    DOMAIN=$(ask_keep "域名（须已解析到本机，回车沿用 $DOMAIN）" "$DOMAIN")
  else
    DOMAIN=$(ask_keep "域名（须已解析到本机，如 mx.example.org）" "")
  fi
  PORT=$(ask_keep "端口（可自定义，回车默认 ${PORT:-$MX_DEFAULT_PORT}）" "${PORT:-$MX_DEFAULT_PORT}")
  PORT=${PORT:-$MX_DEFAULT_PORT}
  NAME=${NAME:-${DOMAIN%%.*}}
  USER_NAME=$(ask_keep "账号（回车默认 ${USER_NAME:-$DEFAULT_USER}）" "${USER_NAME:-$DEFAULT_USER}")

  # 校验
  valid_domain "$DOMAIN" || die "域名不对：$DOMAIN（须是已解析到本机的域名）"
  valid_port "$PORT" || die "端口不对：$PORT（1-65535）"
  valid_name "$NAME" || die "名称不对：不能含空格和 # / ? 等符号"
  valid_credential "$USER_NAME" || die "账号不对：不能含空格和 \$ \` \" ' \\ ; & | 等符号"
  if [ -z "$PASS" ]; then
    # 每节点独立随机密码：新装现生成，不与任何已有节点共用
    PASS=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n') || die "生成随机密码失败"
    [ -n "$PASS" ] || die "生成随机密码失败"
  fi
  valid_credential "$PASS" || die "密码不对：不能含空格和 \$ \` \" ' \\ ; & | 等符号"
  # 端口冲突：80 / UDP 跳段，撞上拒绝安装
  local conflict
  conflict=$(port_conflict "$PORT" https) || die "$conflict"

  echo "证书验证走 HTTP-01，需要 80 端口公网可达（安全组/防火墙放行 80、$PORT 的 TCP 和 UDP，UDP 给 HTTP/3 用；混淆 QUIC 端口跳跃还要放行 UDP 30000-30099，没放行时 QUIC 传输不可用，HTTPS/HTTP3 不受影响）。"

  progress 5 "准备安装 HTTPS"
  progress 10 "安装依赖与下载源码"
  prepare_install
  progress 35 "依赖与源码就绪"
  progress 45 "下载 MX 内核"
  build_core HTTPS core . "$BIN"
  progress 70 "核心就绪，写入配置"

  # 写 env（凭据：重装沿用旧的，新装现生成）
  pick_cert "$DOMAIN"
  write_env "$DOMAIN" "$USER_NAME" "$PASS" "$PORT" "$NAME" "$CERT" "$KEY"

  progress 75 "写入服务"
  write_service
  if [ -f "$CFG_DIR/config.json" ]; then
    cp -a "$CFG_DIR/config.json" "$CFG_DIR/config.sing-box.json.bak"
  fi
  progress 85 "启动服务"
  restart_service \
    || echo "警告：服务启动失败，请检查端口是否被占用、服务状态是否正常。"
  sleep 2
  service_active \
    || echo "警告：服务未在运行，请检查服务状态后重跑本脚本。"

  progress 90 "处理证书"
  ensure_cert https

  # 收尾强制重启+验证：确保证书同步后跑的是新进程（新 env/新证书），
  # 不是证书切换前那个旧进程。
  progress 95 "重启确认"
  restart_verify "$SVC" HTTPS || true

  progress_end
  progress 98 "收尾"
  [ "$ALL_MODE" = 1 ] || finish_install
  progress 100 "HTTPS 安装完成"
  progress_end
  echo ""
  echo "HTTPS 安装完成。"
  print_node "  "
  echo ""
  echo "提醒：云防火墙/安全组放行 UDP $PORT（HTTP/3）和 UDP 30000-30099（混淆 QUIC 端口跳跃段）；跳跃段没放行时 QUIC 传输不可用，HTTPS/HTTP3 不受影响。"
}

# 安装 SS 节点：字段读全局 DOMAIN/PORT/PASS(PSK)/EMAIL/NAME
# （菜单模式全空走交互提问，参数模式预填；回车沿用旧值/默认值；
# 全部安装时域名/名称与 HTTPS 共用，不再重复问）
install_ss_node() {
  detect_os
  fix_mtu
  local conflict psk

  [ -n "$DOMAIN" ] || DOMAIN=$(ss_env_get SS_DOMAIN)
  [ -n "$DOMAIN" ] || DOMAIN=$(env_get NODE_DOMAIN)
  [ -n "$DOMAIN" ] || DOMAIN=$(env_get_from "$LEGACY_VLESS_ENV" VLESS_DOMAIN)
  [ -n "$PORT" ] || PORT=$(ss_env_get SS_PORT)
  [ -n "$PASS" ] || PASS=$(ss_env_get SS_PSK)
  [ -n "$NAME" ] || NAME=$(ss_env_get SS_NAME)

  if [ "$ALL_MODE" != 1 ]; then
    if [ -n "$DOMAIN" ]; then
      DOMAIN=$(ask_keep "域名（须已解析到本机，回车沿用 $DOMAIN）" "$DOMAIN")
    else
      DOMAIN=$(ask_keep "域名（须已解析到本机，如 mx.example.org）" "")
    fi
  fi
  PORT=$(ask_keep "SS 端口（可自定义，回车默认 ${PORT:-$SS_DEFAULT_PORT}）" "${PORT:-$SS_DEFAULT_PORT}")
  PORT=${PORT:-$SS_DEFAULT_PORT}
  NAME=${NAME:-${DOMAIN%%.*}}

  valid_domain "$DOMAIN" || die "域名不对：$DOMAIN（须是已解析到本机域名）"
  valid_port "$PORT" || die "端口不对：$PORT（1-65535）"
  valid_name "$NAME" || die "名称不对：不能含空格和 # / ? 等符号"
  if [ -z "$PASS" ]; then
    # 每节点独立随机 PSK：新装现生成，不与任何已有节点共用
    PASS=$(head -c 32 /dev/urandom | base64 | tr -d '\n') || die "生成随机 PSK 失败"
    [ -n "$PASS" ] || die "生成随机 PSK 失败"
  fi
  psk=$(normalize_psk "$PASS") || die "PSK 不对：须是 32 字节的 base64（缺省自动生成）"
  PASS=$psk
  conflict=$(port_conflict "$PORT" ss) || die "$conflict"

  echo "证书验证走 HTTP-01，需要 80 端口公网可达（安全组/防火墙放行 80、SS 的 TCP $PORT 和 UDP $SS_UDP_BASE-$((SS_UDP_BASE + SS_UDP_HOP - 1))；SS UDP 只回应能证明 PSK 的包，错包静默丢弃）。"

  progress 5 "准备安装 SS"
  progress 10 "安装依赖与下载源码"
  prepare_install
  progress 35 "依赖与源码就绪"
  progress 45 "下载 MX 内核"
  build_core SS core . "$SS_BIN"
  progress 70 "核心就绪，写入配置"

  pick_cert "$DOMAIN"
  write_ss_env "$DOMAIN" "$PASS" "$PORT" "$NAME" "$CERT" "$KEY"

  progress 75 "写入服务"
  write_ss_service
  progress 85 "启动服务"
  restart_ss_service \
    || echo "警告：SS 服务启动失败，请检查端口是否被占用、服务状态是否正常。"
  sleep 2
  ss_service_active \
    || echo "警告：SS 服务未在运行，请检查服务状态后重跑本脚本。"

  progress 90 "处理证书"
  ensure_cert ss

  # 收尾强制重启+验证：确保证书同步后跑的是新进程（新 env/新证书），
  # 不是证书切换前那个旧进程。
  progress 95 "重启确认"
  restart_verify "$SS_SVC" SS || true

  progress_end
  progress 98 "收尾"
  [ "$ALL_MODE" = 1 ] || finish_install
  progress 100 "SS 安装完成"
  progress_end
  echo ""
  echo "SS 安装完成。"
  print_ss_node "  "
  echo ""
  echo "提醒：云防火墙/安全组放行 SS 的 TCP $PORT 和 UDP $SS_UDP_BASE-$((SS_UDP_BASE + SS_UDP_HOP - 1))（UDP 跳跃段，只回应能证明 PSK 的包）。"
}

# 全部安装：HTTPS 与 SS 串行装（一个装完确认服务再装下一个），
# 依赖/源码/证书共用。
install_all() {
  local domain email name
  ALL_MODE=1
  install_https_node
  if ! service_active; then
    ALL_MODE=0
    die "HTTPS 服务未确认运行，停止全部安装（SS 未装）；检查后重跑，凭据不变"
  fi
  domain=$DOMAIN; email=$EMAIL; name=$NAME
  DOMAIN=$domain; EMAIL=$email; NAME=$name
  PORT=""; USER_NAME=""; PASS=""
  install_ss_node
  finish_install
  ALL_MODE=0
  if ! ss_service_active; then
    echo "警告：SS 服务未确认运行，请检查服务状态后重跑本脚本。"
  fi
  echo ""
  echo "全部安装完成（HTTPS + SS）。"
}

# ---- 查看 / 编辑 ----
show_https_node() {
  if ! https_installed; then
    echo "HTTPS 还没安装，先选 1 安装节点。"
    return 0
  fi
  print_node ""
}

show_ss_node() {
  if ! ss_installed; then
    echo "SS 还没安装，先选 1 安装节点。"
    return 0
  fi
  print_ss_node ""
}

# 编辑 HTTPS 节点：逐项提问，回车保留原值；改域名同步证书
edit_https_node() {
  local d pt nm nd npt nnm u pw nu npw restarted conflict
  if ! https_installed; then
    echo "HTTPS 还没安装，先选 1 安装节点。"
    return 0
  fi
  d=$(env_get NODE_DOMAIN)
  pt=$(env_get NODE_PORT); nm=$(env_get NODE_NAME)
  pt=${pt:-$MX_DEFAULT_PORT}; nm=${nm:-${d%%.*}}
  echo "当前节点："
  print_node "  "
  echo "逐项修改，回车保留原值。"
  nd=$(ask_keep "域名（回车保留 $d）" "$d")
  npt=$(ask_keep "端口（可自定义，回车保留 $pt）" "$pt")
  nnm=$(ask_keep "名称（回车保留 $nm）" "$nm")
  valid_domain "$nd" || { echo "域名不对，未修改。"; return 0; }
  valid_port "$npt" || { echo "端口不对，未修改。"; return 0; }
  valid_name "$nnm" || { echo "名称不对，未修改。"; return 0; }
  conflict=$(port_conflict "$npt" https) || { echo "$conflict，未修改。"; return 0; }
  u=$(env_get NODE_USER); pw=$(env_get NODE_PASS)
  nu=$(ask_keep "账号（回车保留 $u）" "$u")
  npw=$(ask_keep "密码（回车保留原密码）" "$pw")
  valid_credential "$nu" || { echo "账号不对，未修改。"; return 0; }
  valid_credential "$npw" || { echo "密码不对，未修改。"; return 0; }

  env_set "$ENV_FILE" NODE_USER "$nu"
  env_set "$ENV_FILE" NODE_PASS "$npw"
  env_set "$ENV_FILE" NODE_PORT "$npt"
  env_set "$ENV_FILE" NODE_NAME "$nnm"

  pick_cert "$nd"
  sync_cert "$nd" "$CERT" "$KEY" "" https
  if [ "$CERT" != "$LE_DIR/live/$nd/fullchain.pem" ]; then
    # 先按临时证书起服务给 certbot webroot 用，再申请真证书
    restart_verify "$SVC" HTTPS || true
    apply_cert "$nd" "" https || true
  fi
  # 最后强制重启+验证，确保新 env/新证书被新进程加载
  restarted=1
  restart_verify "$SVC" HTTPS || restarted=0
  [ "$restarted" = 1 ] \
    || echo "警告：配置已保存，但服务重启失败，请检查端口是否被占用、服务状态是否正常。"
  install_shortcut
  echo ""
  if [ "$restarted" = 1 ]; then
    echo "编辑完成，服务已重启。"
  else
    echo "编辑已保存，服务未重启成功。"
  fi
  print_node "  "
}

# 编辑 SS 节点：逐项提问，回车保留原值；改域名同步证书
edit_ss_node() {
  local d pt nm nd npt nnm psk npsk restarted conflict
  if ! ss_installed; then
    echo "SS 还没安装，先选 1 安装节点。"
    return 0
  fi
  d=$(ss_env_get SS_DOMAIN)
  pt=$(ss_env_get SS_PORT); nm=$(ss_env_get SS_NAME)
  pt=${pt:-$SS_DEFAULT_PORT}; nm=${nm:-${d%%.*}}
  echo "当前节点："
  print_ss_node "  "
  echo "逐项修改，回车保留原值。"
  nd=$(ask_keep "域名（回车保留 $d）" "$d")
  npt=$(ask_keep "端口（可自定义，回车保留 $pt）" "$pt")
  nnm=$(ask_keep "名称（回车保留 $nm）" "$nm")
  valid_domain "$nd" || { echo "域名不对，未修改。"; return 0; }
  valid_port "$npt" || { echo "端口不对，未修改。"; return 0; }
  valid_name "$nnm" || { echo "名称不对，未修改。"; return 0; }
  conflict=$(port_conflict "$npt" ss) || { echo "$conflict，未修改。"; return 0; }
  psk=$(ss_env_get SS_PSK)
  npsk=$(ask_keep "PSK（回车保留原 PSK）" "$psk")
  npsk=$(normalize_psk "$npsk") || { echo "PSK 不对，未修改。"; return 0; }

  env_set "$SS_ENV_FILE" SS_PSK "$npsk"
  env_set "$SS_ENV_FILE" SS_PORT "$npt"
  env_set "$SS_ENV_FILE" SS_NAME "$nnm"

  pick_cert "$nd"
  sync_cert "$nd" "$CERT" "$KEY" "" ss
  if [ "$CERT" != "$LE_DIR/live/$nd/fullchain.pem" ]; then
    # 先按临时证书起服务给 certbot webroot 用，再申请真证书
    restart_verify "$SS_SVC" SS || true
    apply_cert "$nd" "" ss || true
  fi
  # 最后强制重启+验证，确保新 env/新证书被新进程加载
  restarted=1
  restart_verify "$SS_SVC" SS || restarted=0
  [ "$restarted" = 1 ] \
    || echo "警告：配置已保存，但 SS 服务重启失败，请检查端口是否被占用、服务状态是否正常。"
  install_shortcut
  echo ""
  if [ "$restarted" = 1 ]; then
    echo "编辑完成，服务已重启。"
  else
    echo "编辑已保存，服务未重启成功。"
  fi
  print_ss_node "  "
}

# ---- 卸载 ----
# 证书是否还被另一协议同域名节点使用：域名 另一协议(https|ss)
cert_shared_with() {
  if [ "$2" = ss ]; then
    ss_installed && [ "$(ss_env_get SS_DOMAIN)" = "$1" ]
  else
    https_installed && [ "$(env_get NODE_DOMAIN)" = "$1" ]
  fi
}

# 卸载 HTTPS 节点：只删该节点（服务/二进制/env；证书与另一协议
# 共用时保留），保留 mx 命令。与全部卸载（uninstall_full）区分。
uninstall_https_node() {
  local domain
  if ! https_installed && [ ! -f "$BIN" ]; then
    echo "HTTPS 还没安装，不用卸载。"
    return 0
  fi
  domain=$(env_get NODE_DOMAIN)
  stop_service
  ss_installed || rm -f "$BIN"
  rm -f "$OLD_BIN" "$ENV_FILE"
  if [ -n "$domain" ] && ! cert_shared_with "$domain" ss; then
    rm -f "$CFG_DIR/temp.crt" "$CFG_DIR/temp.key"
    if command -v certbot >/dev/null 2>&1; then
      certbot delete --cert-name "$domain" --non-interactive 2>/dev/null || true
    fi
  fi
  echo "已卸载 HTTPS 节点（服务、二进制、配置已删除；mx 命令保留，输入 mx 可重新安装）"
}

# 卸载 SS 节点：同上，只删 SS，HTTPS 与 mx 命令保留。
uninstall_ss_node() {
  local domain
  if ! ss_installed && [ ! -f "$SS_BIN" ]; then
    echo "SS 还没安装，不用卸载。"
    return 0
  fi
  domain=$(ss_env_get SS_DOMAIN)
  stop_ss_service
  https_installed || rm -f "$SS_BIN"
  rm -f "$OLD_SS_BIN" "$SS_ENV_FILE"
  if [ -n "$domain" ] && ! cert_shared_with "$domain" https; then
    rm -f "$CFG_DIR/temp.crt" "$CFG_DIR/temp.key"
    if command -v certbot >/dev/null 2>&1; then
      certbot delete --cert-name "$domain" --non-interactive 2>/dev/null || true
    fi
  fi
  echo "已卸载 SS 节点（服务、二进制、配置已删除；mx 命令保留，输入 mx 可重新安装）"
}

# 卸载全部节点（HTTPS + SS），保留 mx 命令
uninstall_all_nodes() {
  uninstall_https_node
  uninstall_ss_node
}

# 只清旧版已移除协议的残留（uninstall vless）：两协议节点与 mx 命令保留
uninstall_legacy() { # vless
  cleanup_legacy_vless
  cleanup_legacy_ssold
  echo "已清理旧版服务残留（服务、二进制、配置已删除；HTTPS/SS 节点与 mx 命令保留）"
}

# 卸载脚本/全部卸载：完整清理，服务/二进制/配置/证书/mx 命令全清，
# 并清旧版已移除协议残留、ACME webroot、续期 cron、MTU/BBR 配置
# （与 uninstall-mx.sh 同范围）。确认回车=是；取消返回 1。
uninstall_full() {
  local d domains="" f ans cron_now
  # 安全护栏：目录变量异常时拒绝递归删除
  for d in "$CFG_DIR" "$ACME_WEBROOT"; do
    case "$d" in ''|/|/usr|/etc|/var|/usr/local|/var/www)
      die "目录异常（$d），拒绝卸载删除" ;;
    esac
  done
  printf '将全部卸载：HTTPS 与 SS 节点、旧版协议残留、配置、证书、mx/px/mxpx 命令全部删除（与「卸载节点」不同，卸载后 mx 命令也没了），确认？[Y/n] '
  read -r ans || ans=""
  case "$ans" in n|N|no|NO|No) echo "已取消。"; return 1 ;; esac

  # 先收集节点域名（删配置前），证书只删这些域名
  for f in "$ENV_FILE" "$SS_ENV_FILE" "$LEGACY_VLESS_ENV"; do
    [ -f "$f" ] || continue
    d=$(sed -n 's/^[A-Z_]*DOMAIN=//p' "$f" | head -1 | tr -d '"'"'"' \r')
    case " $domains " in *" $d "*) ;; *) [ -n "$d" ] && domains="$domains $d" ;; esac
  done

  stop_service
  stop_ss_service
  cleanup_legacy_all
  rm -f "$BIN" "$SS_BIN" "$OLD_BIN" "$OLD_SS_BIN"
  rm -rf "$CFG_DIR"
  rm -f "$SHORTCUT" "$SHORTCUT_ALIAS" "$SHORTCUT_ALIAS_OLD"

  # 证书：只删节点域名那张（certbot 优先，没有 certbot 时手动删该域名目录）
  for d in $domains; do
    case "$d" in ''|*/*|*..*) continue ;; esac
    if command -v certbot >/dev/null 2>&1; then
      certbot delete --cert-name "$d" --non-interactive >/dev/null 2>&1 || true
    fi
    rm -rf "$LE_DIR/live/$d" "$LE_DIR/archive/$d"
    rm -f "$LE_DIR/renewal/$d.conf"
  done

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

  echo "已全部卸载：HTTPS 与 SS 服务、二进制、配置、证书、mx/px/mxpx 命令、旧版协议残留及相关配置全部删除。"
}


# ---- 菜单 ----
# 子菜单在子 shell 里跑（主菜单 case 处）：单项失败只回子菜单/主菜单。
menu_install() {
  local choice
  while true; do
    echo ""
    echo "安装节点"
    echo "1. HTTPS"
    echo "2. SS"
    echo "3. 全部安装"
    echo "4. 返回"
    printf "请选择 [1-4]: "
    read -r choice || return 0
    case "$choice" in
      1) ( DOMAIN="" PORT="" USER_NAME="" PASS="" EMAIL="" NAME=""; install_https_node ) \
           || echo "安装未完成，看上面错误；改好后重新选 1。" ;;
      2) ( DOMAIN="" PORT="" USER_NAME="" PASS="" EMAIL="" NAME=""; install_ss_node ) \
           || echo "安装未完成，看上面错误；改好后重新选 2。" ;;
      3) ( DOMAIN="" PORT="" USER_NAME="" PASS="" EMAIL="" NAME=""; install_all ) \
           || echo "全部安装未完成，看上面错误；改好后重新选 3（已装好的凭据不变）。" ;;
      4) return 0 ;;
      *) echo "输入不对，请输入 1-4" ;;
    esac
  done
}

menu_show() {
  local choice
  while true; do
    echo ""
    echo "查看节点"
    echo "1. HTTPS"
    echo "2. SS"
    echo "3. 返回"
    printf "请选择 [1-3]: "
    read -r choice || return 0
    case "$choice" in
      1) show_https_node ;;
      2) show_ss_node ;;
      3) return 0 ;;
      *) echo "输入不对，请输入 1-3" ;;
    esac
  done
}

menu_edit() {
  local choice
  while true; do
    echo ""
    echo "编辑节点"
    echo "1. HTTPS"
    echo "2. SS"
    echo "3. 返回"
    printf "请选择 [1-3]: "
    read -r choice || return 0
    case "$choice" in
      1) ( edit_https_node ) || echo "编辑未完成，看上面错误。" ;;
      2) ( edit_ss_node ) || echo "编辑未完成，看上面错误。" ;;
      3) return 0 ;;
      *) echo "输入不对，请输入 1-3" ;;
    esac
  done
}

menu_uninstall_node() {
  local choice
  while true; do
    echo ""
    echo "卸载节点（保留 mx 命令）"
    echo "1. HTTPS"
    echo "2. SS"
    echo "3. 全部节点"
    echo "4. 返回"
    printf "请选择 [1-4]: "
    read -r choice || return 0
    case "$choice" in
      1) ( uninstall_https_node ) || echo "卸载未完成，看上面错误。" ;;
      2) ( uninstall_ss_node ) || echo "卸载未完成，看上面错误。" ;;
      3) ( uninstall_all_nodes ) || echo "卸载未完成，看上面错误。" ;;
      4) return 0 ;;
      *) echo "输入不对，请输入 1-4" ;;
    esac
  done
}

# 更新：脚本本身（本地 mx 命令）+ mx-core 核心一起换最新，
# 已装的 HTTPS/SS 服务强制重启并验证；凭据/端口/域名/链接不变
# （不动 env 配置）。没装任何节点先提示安装。
update_all() {
  local rc=0
  if ! https_installed && ! ss_installed; then
    echo "还没安装节点，请先选「安装节点」安装，再更新。"
    return 1
  fi
  command -v curl >/dev/null 2>&1 || install_deps
  [ -n "$TMP" ] || TMP=$(mktemp -d)
  echo "正在下载最新核心…"
  if ! download_core "MX" "$BIN"; then
    echo "更新失败：最新核心下载或校验失败，已装节点不受影响，凭据不变。"
    return 1
  fi
  # SS 与 HTTPS 共用同一 mx-core；路径被改成不同时同步一份过去
  if [ "$SS_BIN" != "$BIN" ]; then
    mkdir -p "$(dirname "$SS_BIN")"
    install -m 755 "$BIN" "$SS_BIN" || rc=1
  fi
  echo "正在更新脚本…"
  mkdir -p "$(dirname "$SHORTCUT")" 2>/dev/null || true
  if curl -fsSL https://raw.githubusercontent.com/bestmiao/mx/main/server/install-mx.sh \
       -o "$SHORTCUT.tmp" 2>/dev/null \
     && head -1 "$SHORTCUT.tmp" | grep -q '^#!/bin/bash' \
     && bash -n "$SHORTCUT.tmp" 2>/dev/null \
     && chmod +x "$SHORTCUT.tmp" && mv "$SHORTCUT.tmp" "$SHORTCUT"; then
    make_shortcut_alias
  else
    rm -f "$SHORTCUT.tmp"
    echo "警告：脚本更新失败（拉取或校验失败），核心已更新，节点不受影响。"
    rc=1
  fi
  echo "正在重启已装服务…"
  https_installed && { restart_verify "$SVC" HTTPS || rc=1; }
  ss_installed && { restart_verify "$SS_SVC" SS || rc=1; }
  if [ "$rc" = 0 ]; then
    echo "更新完成：脚本和核心已是最新，凭据/端口/域名/链接不变。"
  else
    echo "更新已执行，但有警告，看上面提示；凭据/端口/域名/链接不变。"
  fi
  return "$rc"
}

menu() {
  local choice
  while true; do
    echo ""
    echo "MX 节点管理"
    echo "1. 安装节点"
    echo "2. 查看节点"
    echo "3. 编辑节点"
    echo "4. 卸载节点（保留 mx 命令）"
    echo "5. 卸载脚本/全部卸载（连 mx 命令一起删）"
    echo "6. 开启BBR"
    echo "7. 更新"
    echo "8. 退出脚本"
    printf "请选择 [1-8]: "
    read -r choice || exit 0
    case "$choice" in
      1) menu_install ;;
      2) menu_show ;;
      3) menu_edit ;;
      4) menu_uninstall_node ;;
      5) # 全部卸载成功后 mx 命令已删，直接退出脚本；取消则回菜单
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
  echo "  bash install-mx.sh            进编号菜单（安装后输入 mx 进菜单，旧 px/mxpx 也可）"
  echo "  bash install-mx.sh --proto mx|ss|all [--domain 域名] [--port 端口] [--user 账号] [--pass 密码] [--email 邮箱] [--name 节点名]"
  echo "      mx=HTTPS（旧 px/mxpx 同 mx）；ss=SS（--pass 为 PSK）；all=全部安装"
  echo "  bash install-mx.sh update     更新脚本+核心并重启已装服务（凭据/链接不变）"
  echo "  bash install-mx.sh uninstall [mx|ss|vless]"
  echo "      mx=只卸载 HTTPS 节点、ss=只卸载 SS 节点（均保留 mx 命令）；"
  echo "      vless=只清理旧版服务残留；不带参数=全部卸载，连 mx 命令一起删"
  echo "默认端口：HTTPS $MX_DEFAULT_PORT（TCP+UDP，混淆 QUIC 跳跃 UDP 30000-30099）；SS $SS_DEFAULT_PORT（TCP+UDP 跳跃 $SS_UDP_BASE-$((SS_UDP_BASE + SS_UDP_HOP - 1))，UDP 只回应能证明 PSK 的包）"
}

ARG_COUNT=$#
if [ "$ARG_COUNT" -ge 1 ] && [ "$1" = "update" ]; then
  update_all
  exit $?
fi
if [ "$ARG_COUNT" -ge 1 ] && [ "$1" = "uninstall" ]; then
  case "${2:-}" in
    ""|all) uninstall_full ;;
    mx|px|mxpx|https) uninstall_https_node ;;
    ss) uninstall_ss_node ;;
    vless) uninstall_legacy ;;
    *) usage >&2; die "未知协议 ${2:-}（mx/ss 只卸对应节点保留 mx 命令；不带参数全部卸载；vless 仅清旧残留）" ;;
  esac
  exit 0
fi
if [ "$ARG_COUNT" -eq 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then usage; exit 0; fi

PROTO=mx DOMAIN="" PORT="" USER_NAME="" PASS="" EMAIL="" NAME=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dest|--sni)
      die "旧协议已移除，$1 不再支持（只剩 HTTPS + SS）" ;;
    --proto|--domain|--port|--user|--pass|--email|--name)
      [ $# -ge 2 ] || die "参数 $1 缺少值"
      case "$1" in
        --proto) PROTO=$2 ;;
        --domain) DOMAIN=$2 ;;
        --port) PORT=$2 ;;
        --user) USER_NAME=$2 ;;
        --pass) PASS=$2 ;;
        --email) EMAIL=$2 ;;
        --name) NAME=$2 ;;
      esac
      shift 2 ;;
    *) usage >&2; die "未知参数 $1" ;;
  esac
done
case "$PROTO" in
  px|mxpx|https) PROTO=mx ;;
  mx|ss|all) ;;
  vless) usage >&2; die "旧协议已移除，只剩 HTTPS + SS（--proto mx|ss|all，旧 px/mxpx 同 mx）；清旧残留用 uninstall vless" ;;
  *) usage >&2; die "未知协议 $PROTO（--proto mx|ss|all，旧 px/mxpx 同 mx）" ;;
esac

# 无参数进编号菜单；带参数直接安装
if [ "$ARG_COUNT" -eq 0 ]; then
  menu
else
  case "$PROTO" in
    mx) install_https_node ;;
    ss) install_ss_node ;;
    all) install_all ;;
  esac
fi
