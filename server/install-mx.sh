#!/bin/bash
# MX 两协议统一一键安装：HTTPS / VLESS Reality（自研 Go 核心，源码编译）
# 用法：
#   无参数运行进编号菜单；安装后输入 mx 进菜单（旧命令 px/mxpx 也可）
#   菜单 1 安装节点 -> 二级选协议：1 HTTPS / 2 VLESS Reality / 3 全部安装 / 4 返回
#   查看 / 编辑 / 卸载先选协议（1 HTTPS / 2 VLESS Reality / 3 返回）；5 开启BBR；6 退出脚本
#   bash install-mx.sh --proto mx|vless|all [--domain 域名] [--port 端口]
#       （all=两协议全部安装，域名问一次、两端口各问一次回车默认）
#       [--user 账号] [--pass 密码] [--email 邮箱] [--name 节点名]
#       [--dest 伪装站:443] [--sni 域名]         （不带 --proto 默认 mx，旧 --proto px/mxpx 同 mx 兼容旧用法；
#       VLESS 默认 dest=自己域名:443、SNI=自己域名，一般不用传 --dest/--sni）
#   bash install-mx.sh uninstall [mx|vless]   （不带协议=两协议全卸，并清理旧版
#       SS 服务残留 mx-ss/ssplus，见 cleanup_legacy_ss；uninstall ss 只清该残留）
# 默认端口：HTTPS 443（TCP + UDP 真 HTTP/3，混淆 QUIC 只走跳跃 UDP 30000-30099）
#           VLESS Reality 8443（TCP）
# 域名共享：两协议共用一个域名；HTTPS 用 Let's Encrypt 证书
#   （certbot HTTP-01 自动申请/续期，改域名时同步更新两个服务）；
#   VLESS Reality 不用自己的证书：伪装偷自己域名，dest=自己域名:443
#   （本机 HTTPS 伪装站，真证书+Home Media Center 伪装站）、SNI=自己域名，链接 sni=域名；
#   HTTPS 占 443、VLESS 默认 8443，dest 指本机 443 才不回环（VLESS 若也用
#   443 会 splice 回自己，脚本与核心都拦截）。装 VLESS 自动沿用已装
#   协议的共享域名生成 dest/SNI；HTTPS 没装时 443 无伪装站，脚本会警告
#   先装 HTTPS。改共享域名/HTTPS 端口时，自己域名式 dest/SNI 自动跟随同步。
#   HTTPS 在运行时走 HTTPS 的 80 端口 webroot 申请证书，否则 certbot
#   用 standalone 占 80 申请，互不打架。
# 仓库路径设计（bestmiao/mx 仓库根目录，脚本拉 main 分支 tarball 编译所选核心）：
#   server/install-mx.sh 本脚本
#   evo/                            MX 核心（go build ./server）
#   vless/                          VLESS Reality 核心（go build ./cmd/vless）
#   所选协议源码目录不在仓库里时直接报错并指明缺哪个路径，不装半成品。
# 特性（MX 沿用旧版）：伪装网站 + 防主动探测 + 报到信任 + 防爆破 + MTU 修复，
#   见 evo/server 源码；重装同一协议沿用旧账号/密码/UUID/密钥，节点不失效；
#   每协议新装独立生成凭据，不与其他节点共用。
set -euo pipefail

BIN=${MX_BIN:-${PX_BIN:-/usr/local/bin/px-node-server}}
VL_BIN=${MX_VL_BIN:-${PX_VL_BIN:-/usr/local/bin/vless-server}}
# 旧版 SS 已移除：以下仅供卸载时清理旧 SS 服务残留（见 cleanup_legacy_ss），
# 不再安装/查看/编辑 SS。旧版 VLESS（plus 时代）服务/二进制名：重装时自动迁移清理，凭据沿用
LEGACY_SS_BINS="/usr/local/bin/ss-server /usr/local/bin/ssplus-server"
LEGACY_SS_SVCS="mx-ss ssplus"
OLD_VL_BIN=/usr/local/bin/vlessplus-server
CFG_DIR=${MX_CFG_DIR:-${PX_CFG_DIR:-/usr/local/etc/px-node}}
ENV_FILE=$CFG_DIR/node.env
LEGACY_SS_ENV=$CFG_DIR/ss.env
VL_ENV_FILE=$CFG_DIR/vless.env
SVC=px-node
VL_SVC=mx-vless
OLD_VL_SVC=vlessplus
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
REPO_TARBALL=${MX_REPO_TARBALL:-${PX_REPO_TARBALL:-https://codeload.github.com/bestmiao/mx/tar.gz/refs/heads/main}}
DEFAULT_USER=miao
MX_DEFAULT_PORT=443
VL_DEFAULT_PORT=8443
MX_UDP_BASE=30000
MX_UDP_HOP=100
PKG=""

# ---- 安装进度条：单行刷新不刷屏；全部安装时每协议进度映射到总进度 ----
# PROG_BASE/PROG_SPAN 由 install_all 导出（子 shell 继承），单装默认 0/100。
PROG_PCT=""
progress() { # 本协议百分比 阶段说明
  local pct=$1 label=$2 total filled bar i
  total=$(( ${PROG_BASE:-0} + pct * ${PROG_SPAN:-100} / 100 ))
  [ "$total" -gt 100 ] && total=100
  PROG_PCT=$total
  filled=$(( total * 30 / 100 ))
  bar=""
  i=0; while [ "$i" -lt 30 ]; do
    if [ "$i" -lt "$filled" ]; then bar="${bar}#"; else bar="${bar}-"; fi
    i=$((i + 1))
  done
  if [ -t 1 ]; then
    printf '\r\033[K[%s] %3d%% %s' "$bar" "$total" "$label"
  else
    printf '[%s] %3d%% %s\n' "$bar" "$total" "$label"
  fi
}
progress_end() { # 收尾换行（进度条占的单行结束）
  [ -n "$PROG_PCT" ] && [ -t 1 ] && printf '\n'
  PROG_PCT=""
}
die() {
  if [ -n "${PROG_PCT:-}" ]; then
    [ -t 1 ] && printf '\n'
    echo "安装停在 ${PROG_PCT}%，错误：$*" >&2
  else
    echo "错误：$*" >&2
  fi
  exit 1
}
[ "$(id -u)" = "0" ] || [ -n "${MX_ALLOW_NONROOT:-${PX_ALLOW_NONROOT:-}}" ] || die "请用 root 运行"

detect_os() {
  [ -n "$PKG" ] && return 0
  if command -v apk >/dev/null 2>&1; then PKG=apk
  elif command -v apt-get >/dev/null 2>&1; then PKG=apt
  else die "只支持 Debian/Ubuntu 和 Alpine"; fi
}

# ---- 协议元信息 ----
proto_label() {
  case "$1" in
    mx) echo "HTTPS" ;;
    vless) echo "VLESS Reality" ;;
  esac
}
proto_svc() {
  case "$1" in
    mx) echo "$SVC" ;;
    vless) echo "$VL_SVC" ;;
  esac
}
proto_bin() {
  case "$1" in
    mx) echo "$BIN" ;;
    vless) echo "$VL_BIN" ;;
  esac
}
proto_env_file() {
  case "$1" in
    mx) echo "$ENV_FILE" ;;
    vless) echo "$VL_ENV_FILE" ;;
  esac
}
proto_default_port() {
  case "$1" in
    mx) echo "$MX_DEFAULT_PORT" ;;
    vless) echo "$VL_DEFAULT_PORT" ;;
  esac
}
proto_installed() { [ -f "$(proto_env_file "$1")" ]; }
any_installed() { proto_installed mx || proto_installed vless; }
# 除某协议外还有没有别的协议装着
other_installed() {
  local p
  for p in mx vless; do
    [ "$p" = "$1" ] && continue
    proto_installed "$p" && return 0
  done
  return 1
}

# 读某个 env 文件里某个键的值（文件不存在或无此键输出空）
env_get_from() {
  [ -f "$1" ] || return 0
  sed -n "s/^$2=//p" "$1" | head -1
}
env_get() { env_get_from "$ENV_FILE" "$1"; }
# 读新键名，旧装（plus 时代键名）兜底：文件 新键 旧键
env_get2() {
  local v
  v=$(env_get_from "$1" "$2")
  [ -n "$v" ] || v=$(env_get_from "$1" "$3")
  printf '%s' "$v"
}
vl_priv() { env_get2 "$VL_ENV_FILE" VLESS_PRIVATE_KEY VLESSPLUS_PRIVATE_KEY; }

# 改某个 env 文件里某个键（有则替换，无则追加）；值已校验不含空格/引号/$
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

# 各协议 env 文件（值已由 valid_* 校验，systemd EnvironmentFile 与
# OpenRC 的 `. env` 两种读法都安全；密钥键名与核心读的环境变量一致）
write_mx_env() { # 域名 账号 密码 端口 名称 证书 私钥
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
write_vl_env() { # 域名 端口 UUID 私钥 公钥 short-id dest sni 名称
  mkdir -p "$CFG_DIR"
  cat > "$VL_ENV_FILE" <<EOF
VLESS_DOMAIN=$1
VLESS_PORT=$2
VLESS_UUID=$3
VLESS_PRIVATE_KEY=$4
VLESS_PUBLIC_KEY=$5
VLESS_SHORT_ID=$6
VLESS_DEST=$7
VLESS_SNI=$8
VLESS_NAME=$9
EOF
  chmod 600 "$VL_ENV_FILE"
}

# 某协议 env 里的域名（未装输出空）
proto_domain() {
  case "$1" in
    mx) env_get_from "$ENV_FILE" NODE_DOMAIN ;;
    vless) env_get_from "$VL_ENV_FILE" VLESS_DOMAIN ;;
  esac
}
# 共享域名：任一已装协议的域名（两协议共用）
shared_domain() {
  local p d
  for p in mx vless; do
    d=$(proto_domain "$p")
    [ -n "$d" ] && { echo "$d"; return 0; }
  done
  return 0
}

# MX 当前端口（未装按默认 443）：VLESS 自己域名式 dest 的端口
mx_port() {
  local pt
  pt=$(env_get NODE_PORT)
  echo "${pt:-$MX_DEFAULT_PORT}"
}
vl_dest_host() { echo "${1%:*}"; }
vl_dest_port() { echo "${1##*:}"; }
# 回环检查：dest 域名=自己域名且 dest 端口=VLESS 端口时返回 1
# （探测流量 splice 回 VLESS 自己、无限转发；HTTPS 占 443 作伪装站，
# VLESS 必须用别的端口，默认 8443）
vl_check_loop() { # 自己域名 dest VLESS端口
  [ "$(vl_dest_host "$2")" = "$1" ] && [ "$(vl_dest_port "$2")" = "$3" ] && return 1
  return 0
}
# 共享域名变更时，自己域名式 dest/SNI 跟随换新域名（显式改过的外站
# dest/SNI 不动）；有改动输出 1。旧域名 新域名
vl_follow_domain() {
  local old=$1 new=$2 dest sni changed=0
  proto_installed vless || return 0
  [ -n "$old" ] && [ "$old" != "$new" ] || return 0
  dest=$(env_get_from "$VL_ENV_FILE" VLESS_DEST)
  sni=$(env_get_from "$VL_ENV_FILE" VLESS_SNI)
  if [ "$(vl_dest_host "$dest")" = "$old" ]; then
    env_set "$VL_ENV_FILE" VLESS_DEST "$new:$(vl_dest_port "$dest")"
    changed=1
  fi
  if [ "$sni" = "$old" ]; then
    env_set "$VL_ENV_FILE" VLESS_SNI "$new"
    changed=1
  fi
  [ "$changed" = 1 ] && echo 1
  return 0
}
# HTTPS 端口变更后，自己域名式 dest 的端口跟着改并重启 VLESS：新 HTTPS 端口
vl_sync_mx_port() {
  proto_installed vless || return 0
  local domain dest vpt
  domain=$(proto_domain vless)
  dest=$(env_get_from "$VL_ENV_FILE" VLESS_DEST)
  [ -n "$domain" ] && [ "$(vl_dest_host "$dest")" = "$domain" ] || return 0
  [ "$(vl_dest_port "$dest")" = "$1" ] && return 0
  vpt=$(env_get_from "$VL_ENV_FILE" VLESS_PORT); vpt=${vpt:-$VL_DEFAULT_PORT}
  if [ "$1" = "$vpt" ]; then
    echo "警告：HTTPS 端口 $1 与 VLESS 端口相同，VLESS 伪装站未同步（dest 指回 VLESS 自己会回环）；请给 HTTPS/VLESS Reality 换不同端口。"
    return 0
  fi
  env_set "$VL_ENV_FILE" VLESS_DEST "$domain:$1"
  write_service vless
  restart_proto vless >/dev/null 2>&1 \
    || echo "警告：VLESS 伪装站已同步为 $domain:$1，但 VLESS 重启失败，请检查服务状态。"
  echo "VLESS 伪装站已同步为 $domain:$1（跟随 HTTPS 端口）。"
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

# 节点链接
mx_link() { echo "https://$(url_encode "$1"):$(url_encode "$2")@$3:$4#$5"; }
vl_link() { # UUID 域名 端口 公钥 short-id sni 名称
  echo "vless://$1@$2:$3?encryption=none&security=reality&sni=$6&fp=chrome&pbk=$4&sid=$5&type=tcp#$7"
}

# 呈现节点信息+链接（安装/查看/编辑共用；从 env 文件读）
print_node() { # 协议 前缀
  local proto=$1 pre=$2 d pt nm dest sni
  case "$proto" in
    mx)
      d=$(env_get NODE_DOMAIN); pt=$(env_get NODE_PORT); nm=$(env_get NODE_NAME)
      pt=${pt:-$MX_DEFAULT_PORT}; nm=${nm:-${d%%.*}}
      echo "${pre}协议：HTTPS"
      echo "${pre}域名：$d"
      echo "${pre}端口：$pt"
      echo "${pre}账号：$(env_get NODE_USER)"
      echo "${pre}密码：$(env_get NODE_PASS)"
      echo "${pre}名称：$nm"
      echo "${pre}节点链接：$(mx_link "$(env_get NODE_USER)" "$(env_get NODE_PASS)" "$d" "$pt" "$nm")"
      ;;
    vless)
      d=$(env_get_from "$VL_ENV_FILE" VLESS_DOMAIN)
      pt=$(env_get_from "$VL_ENV_FILE" VLESS_PORT); pt=${pt:-$VL_DEFAULT_PORT}
      nm=$(env_get_from "$VL_ENV_FILE" VLESS_NAME); nm=${nm:-${d%%.*}}
      echo "${pre}协议：VLESS Reality"
      echo "${pre}域名：$d"
      echo "${pre}端口：$pt"
      dest=$(env_get_from "$VL_ENV_FILE" VLESS_DEST); dest=${dest:-$d:443}
      sni=$(env_get_from "$VL_ENV_FILE" VLESS_SNI); sni=${sni:-$d}
      echo "${pre}UUID：$(env_get_from "$VL_ENV_FILE" VLESS_UUID)"
      echo "${pre}伪装站：$dest（SNI $sni）"
      echo "${pre}名称：$nm"
      echo "${pre}节点链接：$(vl_link "$(env_get_from "$VL_ENV_FILE" VLESS_UUID)" "$d" "$pt" \
        "$(env_get_from "$VL_ENV_FILE" VLESS_PUBLIC_KEY)" \
        "$(env_get_from "$VL_ENV_FILE" VLESS_SHORT_ID)" \
        "$sni" "$nm")"
      ;;
  esac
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

valid_uuid() {
  [[ $1 =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]
}

# short ID：0-16 位偶数长度 hex（可空）
valid_short_id() {
  case "$1" in (*[!0-9a-fA-F]*) return 1 ;; esac
  [ "${#1}" -le 16 ] && [ $(( ${#1} % 2 )) -eq 0 ]
}

# dest：域名:端口
valid_dest() {
  local host=${1%:*} port=${1##*:}
  [ "$host" != "$1" ] && valid_domain "$host" && valid_port "$port"
}

# 端口冲突检查（安装/编辑共用）：协议 端口；无冲突返回 0，冲突时把
# 原因打到 stdout 并返回 1，调用方拒绝并提示。80 与 UDP 跳段无条件
# 保留：80 是 HTTPS 的 HTTP 监听/证书申请口，30000-30099 是 HTTPS 的
# QUIC 跳段，主端口落进去现在或将来装另一协议时都会撞上；另一协议
# 已装的主端口同样不能撞。
port_conflict() {
  local proto=$1 port=$2 p op
  if [ "$port" -eq 80 ]; then
    echo "端口 80 已被 HTTPS 的 HTTP 监听/证书申请占用，换一个端口"
    return 1
  fi
  if [ "$port" -ge "$MX_UDP_BASE" ] && [ "$port" -le $((MX_UDP_BASE + MX_UDP_HOP - 1)) ]; then
    echo "端口 $port 落在 HTTPS 的 UDP 跳跃段 $MX_UDP_BASE-$((MX_UDP_BASE + MX_UDP_HOP - 1)) 内，换一个端口"
    return 1
  fi
  for p in mx vless; do
    [ "$p" = "$proto" ] && continue
    proto_installed "$p" || continue
    case "$p" in
      mx) op=$(env_get NODE_PORT) ;;
      vless) op=$(env_get_from "$VL_ENV_FILE" VLESS_PORT) ;;
    esac
    op=${op:-$(proto_default_port "$p")}
    if valid_port "$op" && [ "$port" -eq "$op" ]; then
      echo "端口 $port 已被 $(proto_label "$p") 占用，换一个端口"
      return 1
    fi
  done
  return 0
}

# ---- 服务定义（按 env 文件生成，安装/编辑/证书同步共用）----
svc_file_for() { # 协议
  detect_os
  if [ "$PKG" = apk ]; then echo "$OPENRC_DIR/$(proto_svc "$1")"
  else echo "$SYSTEMD_DIR/$(proto_svc "$1").service"; fi
}

# 某协议的启动命令（不含二进制路径与子命令由调用方拼）：读 env 现值
proto_exec_args() {
  local pt cert key domain dest sni
  case "$1" in
    mx)
      pt=$(env_get NODE_PORT); pt=${pt:-$MX_DEFAULT_PORT}
      cert=$(env_get NODE_CERT); key=$(env_get NODE_KEY)
      # HTTPS 端口 TCP=HTTPS、UDP=真 HTTP/3（-h3-listen）；混淆 QUIC
      # 让出该 UDP 端口，基础端口挪到跳跃段首（-quic-listen 兼作总开关，
      # 跳跃循环自动跳过与基础重合的端口），实际只监听跳跃段。
      echo "-listen :$pt -h3-listen :$pt -quic-listen :$MX_UDP_BASE -quic-ports $MX_UDP_BASE-$((MX_UDP_BASE + MX_UDP_HOP - 1)) -http-listen :80 -cert $cert -key $key -acme-webroot $ACME_WEBROOT"
      ;;
    vless)
      pt=$(env_get_from "$VL_ENV_FILE" VLESS_PORT); pt=${pt:-$VL_DEFAULT_PORT}
      domain=$(proto_domain vless)
      dest=$(env_get_from "$VL_ENV_FILE" VLESS_DEST); dest=${dest:-$domain:$(mx_port)}
      sni=$(env_get_from "$VL_ENV_FILE" VLESS_SNI); sni=${sni:-$domain}
      echo "server -listen :$pt -uuid $(env_get_from "$VL_ENV_FILE" VLESS_UUID) -short-id $(env_get_from "$VL_ENV_FILE" VLESS_SHORT_ID) -dest $dest -server-names $sni"
      ;;
  esac
}

# 旧装迁移（编辑/同步时新二进制还没装）：旧二进制拷到新路径、
# env 补新键名（旧键保留同值给旧核心读）、停旧服务删旧定义。
# 重装安装时 build_core 已装新二进制，此处无操作，旧键随
# write_*_env 重写文件消失。
migrate_old_bin() { # 协议
  local old_bin=""
  case "$1" in
    vless) old_bin=$OLD_VL_BIN ;;
    *) return 0 ;;
  esac
  [ -f "$(proto_bin "$1")" ] && return 0
  [ -f "$old_bin" ] || return 0
  mkdir -p "$(dirname "$(proto_bin "$1")")"
  cp -a "$old_bin" "$(proto_bin "$1")"
  env_set "$VL_ENV_FILE" VLESS_PRIVATE_KEY "$(vl_priv)"
  cleanup_old_svc "$1"
}

write_service() { # 协议
  local proto=$1 svc bin envf args f
  detect_os
  migrate_old_bin "$proto"
  svc=$(proto_svc "$proto"); bin=$(proto_bin "$proto")
  envf=$(proto_env_file "$proto"); args=$(proto_exec_args "$proto")
  f=$(svc_file_for "$proto")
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
Description=$(proto_label "$proto") node server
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

restart_proto() { # 协议
  detect_os
  if [ "$PKG" = apk ]; then
    rc-service "$(proto_svc "$1")" restart
  else
    systemctl daemon-reload
    systemctl restart "$(proto_svc "$1")"
  fi
}

proto_active() { # 协议
  detect_os
  if [ "$PKG" = apk ]; then
    rc-service "$(proto_svc "$1")" status >/dev/null 2>&1
  else
    systemctl is-active --quiet "$(proto_svc "$1")"
  fi
}

stop_proto() { # 协议（卸载用，失败不中断）
  detect_os
  if [ "$PKG" = apk ]; then
    rc-service "$(proto_svc "$1")" stop 2>/dev/null || true
    rc-update del "$(proto_svc "$1")" default 2>/dev/null || true
  else
    systemctl stop "$(proto_svc "$1")" 2>/dev/null || true
    systemctl disable "$(proto_svc "$1")" 2>/dev/null || true
  fi
  rm -f "$(svc_file_for "$1")"
  [ "$PKG" = apk ] || systemctl daemon-reload 2>/dev/null || true
  cleanup_old_svc "$1"
}

# 清理旧版（plus 时代）服务与二进制：协议。重装迁移用，
# 凭据已在 env 里沿用，只停旧服务、删旧定义与旧二进制。
cleanup_old_svc() {
  local old_svc="" old_bin=""
  case "$1" in
    vless) old_svc=$OLD_VL_SVC; old_bin=$OLD_VL_BIN ;;
    *) return 0 ;;
  esac
  detect_os
  if [ "$PKG" = apk ]; then
    rc-service "$old_svc" stop >/dev/null 2>&1 || true
    rc-update del "$old_svc" default >/dev/null 2>&1 || true
    rm -f "$OPENRC_DIR/$old_svc"
  else
    systemctl stop "$old_svc" >/dev/null 2>&1 || true
    systemctl disable "$old_svc" >/dev/null 2>&1 || true
    rm -f "$SYSTEMD_DIR/$old_svc.service"
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  [ "$old_bin" = "$(proto_bin "$1")" ] || rm -f "$old_bin"
}

# 清理旧版 SS 服务残留（SS 协议已移除，仅卸载/清理时调用，不再安装）：
# 停删 mx-ss / ssplus 服务（systemd + OpenRC 都试）、删 ss-server /
# ssplus-server 二进制与 ss.env 配置；失败不中断。证书是共享域名那张，
# HTTPS 还在用时不能删，故此处不碰证书（全卸时由 uninstall_proto mx 删，
# 只清 SS 残留且 HTTPS 未装时由调用方决定）。
cleanup_legacy_ss() {
  local svc bin
  detect_os
  for svc in $LEGACY_SS_SVCS; do
    if [ "$PKG" = apk ]; then
      rc-service "$svc" stop >/dev/null 2>&1 || true
      rc-update del "$svc" default >/dev/null 2>&1 || true
      rm -f "$OPENRC_DIR/$svc"
    else
      systemctl stop "$svc" >/dev/null 2>&1 || true
      systemctl disable "$svc" >/dev/null 2>&1 || true
      rm -f "$SYSTEMD_DIR/$svc.service"
    fi
  done
  [ "$PKG" = apk ] || systemctl daemon-reload >/dev/null 2>&1 || true
  for bin in $LEGACY_SS_BINS; do rm -f "$bin"; done
  rm -f "$LEGACY_SS_ENV"
}

# ---- 共享证书 ----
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

# 申请证书，自动选方式：MX 在运行（占着 80 提供 webroot）走 webroot，
# 否则 standalone 自己占 80；一种失败再试另一种。域名 [邮箱]
issue_cert() {
  local domain=$1 email=${2:-} first=standalone second=webroot
  if proto_installed mx && proto_active mx; then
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

# 把共享域名/证书同步到所有已装协议：域名 证书 私钥 [要重启的协议...]
# HTTPS 更新 env + 服务定义并重启；VLESS 更新域名，自己域名式
# dest/SNI 跟随换新域名并重启 VLESS（显式外站 dest/SNI 不动）
sync_shared() {
  local domain=$1 cert=$2 key=$3
  shift 3
  if proto_installed mx; then
    env_set "$ENV_FILE" NODE_DOMAIN "$domain"
    env_set "$ENV_FILE" NODE_CERT "$cert"
    env_set "$ENV_FILE" NODE_KEY "$key"
    write_service mx
  fi
  if proto_installed vless; then
    local vl_old vl_changed
    vl_old=$(proto_domain vless)
    vl_changed=$(vl_follow_domain "$vl_old" "$domain")
    env_set "$VL_ENV_FILE" VLESS_DOMAIN "$domain"
    if [ "$vl_changed" = 1 ]; then
      write_service vless
      restart_proto vless >/dev/null 2>&1 || true
    fi
  fi
  local p
  for p in "$@"; do
    proto_installed "$p" && restart_proto "$p" >/dev/null 2>&1 || true
  done
  return 0
}

# 域名/证书变更后申请真证书并同步：域名 [邮箱]；成功返回 0
# 调用前 HTTPS 服务须已按新域名（临时证书）起好，80 端口才有着落
apply_cert() {
  local domain=$1 email=${2:-}
  echo "申请证书（$domain）..."
  if issue_cert "$domain" "$email"; then
    sync_shared "$domain" "$LE_DIR/live/$domain/fullchain.pem" \
      "$LE_DIR/live/$domain/privkey.pem" mx
    sleep 1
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
install_deps() { # 协议（VLESS 不用证书，免装 certbot/openssl）
  # 全部安装串行复用：依赖只装一次，后续协议直接跳过（小内存机防重复 apt/apk 吃 CPU/内存）
  if [ -n "${MX_SHARED:-}" ] && [ -f "$MX_SHARED/deps-done" ]; then
    command -v go >/dev/null || die "Go 安装失败"
    return 0
  fi
  detect_os
  if [ "$PKG" = apk ]; then
    if [ "$1" = vless ]; then
      apk add --no-cache curl ca-certificates go >/dev/null || die "依赖安装失败（apk）"
    else
      apk add --no-cache curl ca-certificates go certbot openssl >/dev/null || die "依赖安装失败（apk）"
    fi
  else
    if [ "$1" = vless ]; then
      { apt-get update -qq && apt-get install -y -qq curl ca-certificates golang-go >/dev/null; } \
        || die "依赖安装失败（apt-get）"
    else
      { apt-get update -qq && apt-get install -y -qq curl ca-certificates golang-go certbot openssl >/dev/null; } \
        || die "依赖安装失败（apt-get）"
    fi
  fi
  command -v go >/dev/null || die "Go 安装失败"
  # 小硬盘省空间：apt 索引和包缓存装完就清（apk 本就 --no-cache）
  if [ "$PKG" = apt ]; then
    apt-get clean >/dev/null 2>&1 || true
    rm -rf /var/lib/apt/lists/* 2>/dev/null || true
  fi
  [ -n "${MX_SHARED:-}" ] && touch "$MX_SHARED/deps-done" 2>/dev/null || true
}

# 拉仓库源码到 $TMP/repo（MX_SRC_DIR 指定本地仓库根目录时直接用，调试/离线用；旧 PX_SRC_DIR 兜底）
fetch_src() {
  # 全部安装串行复用：源码只拉一次，两协议共用同一份
  if [ -n "${MX_SHARED:-}" ] && [ -d "$MX_SHARED/repo" ]; then
    SRC_ROOT=$MX_SHARED/repo
    return 0
  fi
  if [ -n "${MX_SRC_DIR:-${PX_SRC_DIR:-}}" ]; then
    SRC_ROOT=${MX_SRC_DIR:-$PX_SRC_DIR}
    [ -d "$SRC_ROOT" ] || die "MX_SRC_DIR 不存在：$SRC_ROOT"
    return 0
  fi
  curl -fsSL "$REPO_TARBALL" -o "$TMP/mx.tar.gz" || die "源码拉取失败，检查网络"
  tar -xzf "$TMP/mx.tar.gz" -C "$TMP" || die "源码解压失败"
  SRC_ROOT=$TMP/mx-main
  [ -d "$SRC_ROOT" ] || die "源码不完整（没有 mx-main 目录）"
  if [ -n "${MX_SHARED:-}" ]; then
    mv "$SRC_ROOT" "$MX_SHARED/repo" && SRC_ROOT=$MX_SHARED/repo
  fi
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

# 编译所选核心并安装到目标路径：协议
# 仓库路径：MX=evo/（./server） VLESS=vless/（./cmd/vless）
# 小硬盘（1G）编译防爆：Go 工具链本身占 200MB+，可用 268MB 时缓存
# 全落磁盘必爆、全放 tmpfs 又挤爆小内存机的内存盘（实测峰值 241MB）。
# 拆开放：构建缓存/临时/产物放 tmpfs（实测约 111MB），模块缓存留磁盘
# （实测峰值约 130MB，268MB 可用装得下）；tmpfs 不可用才全回退磁盘。
# 两协议逐个装、逐个清，峰值只占一个协议的缓存，不累积。
build_core() {
  local proto=$1 dir pkg out avail shm_avail need
  case "$proto" in
    mx)    dir=$SRC_ROOT/evo;       pkg=./server ;;
    vless) dir=$SRC_ROOT/vless;     pkg=./cmd/vless ;;
  esac
  if [ ! -d "$dir" ]; then
    die "仓库里没有 $(proto_label "$proto") 源码：缺 ${dir#"$SRC_ROOT"/}/ 目录（应放在 bestmiao/mx 仓库根目录下），先把源码推到仓库再装"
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
    die "磁盘空间不足：可用 ${avail}MB，至少需要 ${need}MB，请清理磁盘后重跑（已装协议不受影响、凭据不变）"
  fi
  out=$BUILD_TMP/$(basename "$(proto_bin "$proto")")
  mkdir -p "$BUILD_TMP/gocache" "$BUILD_TMP/gotmp" "$TMP/mod/gomodcache" "$TMP/mod/gopath"
  # GOMEMLIMIT/GOGC 限内存：小内存机编译不 OOM、不把 tmpfs 缓存挤爆
  if ! (cd "$dir" && CGO_ENABLED=0 GOMAXPROCS=1 GOTOOLCHAIN=auto \
      GOMEMLIMIT=256MiB GOGC=50 GOFLAGS=-p=1 \
      GOCACHE="$BUILD_TMP/gocache" GOMODCACHE="$TMP/mod/gomodcache" \
      GOPATH="$TMP/mod/gopath" GOTMPDIR="$BUILD_TMP/gotmp" \
      go build -trimpath -buildvcs=false -ldflags "-s -w" -o "$out" "$pkg"); then
    clean_go_cache
    die "编译失败（磁盘可用 $(free_mb /)MB，清理磁盘后重跑，已装协议凭据不变）"
  fi
  mkdir -p "$(dirname "$(proto_bin "$proto")")"
  if ! install -m 755 "$out" "$(proto_bin "$proto")"; then
    clean_go_cache
    die "写入 $(proto_label "$proto") 二进制失败（可用空间 $(free_mb /)MB，多为磁盘空间不足，清理后重跑，已装协议凭据不变）"
  fi
  clean_go_cache
  BUILD_TMP=""
}

# 从旧 sing-box config.json 里取一个字符串字段：文件 键名（取不到输出空）
json_field() {
  grep -o "\"$2\": *\"[^\"]*\"" "$1" 2>/dev/null | head -1 | sed 's/.*: *"//;s/"$//' || true
}

# 安装一个协议：协议；其余字段读全局 DOMAIN/PORT/USER_NAME/PASS/EMAIL/NAME/DEST/SNI
# （菜单模式全空走交互提问，参数模式预填；回车沿用旧值/默认值）
install_proto() {
  local proto=$1 label old_domain
  label=$(proto_label "$proto")
  detect_os
  fix_mtu

  # 沿用旧配置：本协议 env > 共享域名 > 旧 sing-box config.json（仅 MX）
  old_domain=$(proto_domain "$proto")
  [ -n "$DOMAIN" ] || DOMAIN=${old_domain:-$(shared_domain)}
  case "$proto" in
    mx)
      [ -n "$PORT" ] || PORT=$(env_get NODE_PORT)
      [ -n "$USER_NAME" ] || USER_NAME=$(env_get NODE_USER)
      [ -n "$PASS" ] || PASS=$(env_get NODE_PASS)
      [ -n "$NAME" ] || NAME=$(env_get NODE_NAME)
      if [ -f "$CFG_DIR/config.json" ]; then
        [ -n "$USER_NAME" ] || USER_NAME=$(json_field "$CFG_DIR/config.json" username)
        [ -n "$PASS" ] || PASS=$(json_field "$CFG_DIR/config.json" password)
        [ -n "$DOMAIN" ] || DOMAIN=$(json_field "$CFG_DIR/config.json" server_name)
      fi
      ;;
    vless)
      [ -n "$PORT" ] || PORT=$(env_get_from "$VL_ENV_FILE" VLESS_PORT)
      [ -n "$NAME" ] || NAME=$(env_get_from "$VL_ENV_FILE" VLESS_NAME)
      # 旧版默认借微软站：重装迁移到自己域名默认；显式 --dest/--sni
      # 或自己改过的外站值保留
      if [ -z "$DEST" ]; then
        DEST=$(env_get_from "$VL_ENV_FILE" VLESS_DEST)
        [ "$DEST" = "www.microsoft.com:443" ] && DEST=""
      fi
      if [ -z "$SNI" ]; then
        SNI=$(env_get_from "$VL_ENV_FILE" VLESS_SNI)
        [ "$SNI" = "www.microsoft.com" ] && SNI=""
      fi
      ;;
  esac

  # 交互提问（回车用默认值/沿用旧值）；全部安装（MX_BATCH）时域名与
  # 端口已在 install_all 问过，这里不再重复问，账号/名称/伪装用默认或旧值
  if [ -z "${MX_BATCH:-}" ]; then
    if [ -n "$DOMAIN" ]; then
      DOMAIN=$(ask_keep "域名（两协议共用，须已解析到本机，回车沿用 $DOMAIN）" "$DOMAIN")
    else
      DOMAIN=$(ask_keep "域名（两协议共用，须已解析到本机，如 mx.example.org）" "")
    fi
    PORT=$(ask_keep "端口（可自定义，回车默认 ${PORT:-$(proto_default_port "$proto")}）" "${PORT:-$(proto_default_port "$proto")}")
  fi
  PORT=${PORT:-$(proto_default_port "$proto")}
  NAME=${NAME:-${DOMAIN%%.*}}
  if [ "$proto" = mx ]; then
    if [ -n "${MX_BATCH:-}" ]; then
      USER_NAME=${USER_NAME:-$DEFAULT_USER}
    else
      USER_NAME=$(ask_keep "账号（回车默认 ${USER_NAME:-$DEFAULT_USER}）" "${USER_NAME:-$DEFAULT_USER}")
    fi
  fi
  if [ "$proto" = vless ]; then
    # 默认偷自己域名：dest=域名:MX端口（MX 默认 443 本机伪装站）、
    # SNI=域名。域名自动沿用已装协议的共享域名（上面 DOMAIN 已填），
    # 提问里改了域名且旧 dest/SNI 是自己域名式时跟着换新域名。
    if [ -n "$DEST" ] && [ -n "$old_domain" ] && [ "$(vl_dest_host "$DEST")" = "$old_domain" ]; then
      DEST="$DOMAIN:$(vl_dest_port "$DEST")"
    fi
    DEST=${DEST:-$DOMAIN:$(mx_port)}
    if [ -n "$SNI" ] && [ -n "$old_domain" ] && [ "$SNI" = "$old_domain" ]; then
      SNI=$DOMAIN
    fi
    SNI=${SNI:-$DOMAIN}
    if [ -z "${MX_BATCH:-}" ]; then
      DEST=$(ask_keep "伪装站（回车默认偷自己域名 $DEST，即本机 HTTPS 伪装站）" "$DEST")
      SNI=$(ask_keep "SNI（回车默认自己域名 $SNI）" "$SNI")
    fi
  fi

  # 校验
  valid_domain "$DOMAIN" || die "域名不对：$DOMAIN（须是已解析到本机的域名）"
  valid_port "$PORT" || die "端口不对：$PORT（1-65535）"
  valid_name "$NAME" || die "名称不对：不能含空格和 # / ? 等符号"
  if [ "$proto" = mx ]; then
    valid_credential "$USER_NAME" || die "账号不对：不能含空格和 \$ \` \" ' \\ ; & | 等符号"
    if [ -z "$PASS" ]; then
      # 每节点独立随机密码：新装现生成，不与任何已有节点共用
      PASS=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n') || die "生成随机密码失败"
      [ -n "$PASS" ] || die "生成随机密码失败"
    fi
    valid_credential "$PASS" || die "密码不对：不能含空格和 \$ \` \" ' \\ ; & | 等符号"
  fi
  if [ "$proto" = vless ]; then
    valid_dest "$DEST" || die "伪装站不对：$DEST（格式 域名:端口，如 $DOMAIN:443）"
    valid_domain "$SNI" || die "SNI 不对：$SNI"
    vl_check_loop "$DOMAIN" "$DEST" "$PORT" \
      || die "伪装站 $DEST 指向自己域名且端口与 VLESS 端口 $PORT 相同，探测流量会 splice 回 VLESS 自己无限回环；HTTPS 占 443 作伪装站，VLESS 请用别的端口（默认 $VL_DEFAULT_PORT）"
    if [ "$(vl_dest_host "$DEST")" = "$DOMAIN" ]; then
      if ! proto_installed mx; then
        echo "警告：HTTPS 还没安装，伪装站 $DEST 现在无人应答，探测流量连接失败、伪装不成立；请先装 HTTPS（443）或装完 VLESS 后补装 HTTPS，VLESS 本身可先用。"
      elif [ "$(vl_dest_port "$DEST")" != "$(mx_port)" ]; then
        echo "警告：伪装站 $DEST 的端口与 HTTPS 端口 $(mx_port) 不一致，探测流量到不了 HTTPS 伪装站；默认应为 $DOMAIN:$(mx_port)。"
      fi
      [ "$SNI" = "$DOMAIN" ] \
        || echo "警告：SNI $SNI 与自己域名 $DOMAIN 不一致，HTTPS 证书是 $DOMAIN 的，探测者校验证书会发现对不上；默认 SNI 应为 $DOMAIN。"
    fi
  fi
  # 端口冲突：另一协议主端口 / 80 / UDP 跳段，撞上拒绝安装
  local conflict
  conflict=$(port_conflict "$proto" "$PORT") || die "$conflict"

  case "$proto" in
    mx) echo "证书验证走 HTTP-01，需要 80 端口公网可达（安全组/防火墙放行 80、$PORT 的 TCP 和 UDP，UDP 给 HTTP/3 用；混淆 QUIC 端口跳跃还要放行 UDP 30000-30099，没放行时 QUIC 传输不可用，HTTPS/HTTP3 不受影响）。" ;;
    vless) echo "安全组/防火墙放行 TCP $PORT。VLESS 伪装偷自己域名（dest $DEST、SNI $SNI），不用自己的证书、不用放行 80；443 的 HTTPS 伪装站需已放行。" ;;
  esac

  progress 5 "准备安装 $label"
  progress 10 "安装依赖"
  install_deps "$proto"
  progress 30 "依赖就绪"
  mkdir -p "$CFG_DIR" "$ACME_WEBROOT/.well-known/acme-challenge"
  chmod 700 "$CFG_DIR"

  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  progress 35 "下载源码"
  fetch_src
  progress 45 "编译 $label 核心"
  build_core "$proto"
  progress 70 "编译完成，写入配置"

  # 写 env（凭据：重装沿用旧的，新装现生成，每协议独立）
  case "$proto" in
    mx)
      pick_cert "$DOMAIN"
      write_mx_env "$DOMAIN" "$USER_NAME" "$PASS" "$PORT" "$NAME" "$CERT" "$KEY"
      ;;
    vless)
      local uuid priv pub sid gen
      uuid=$(env_get_from "$VL_ENV_FILE" VLESS_UUID)
      priv=$(vl_priv)
      pub=$(env_get_from "$VL_ENV_FILE" VLESS_PUBLIC_KEY)
      sid=$(env_get_from "$VL_ENV_FILE" VLESS_SHORT_ID)
      if [ -z "$uuid" ] || [ -z "$priv" ] || [ -z "$pub" ]; then
        gen=$("$VL_BIN" genkey) || die "生成密钥失败"
        priv=$(printf '%s\n' "$gen" | sed -n 's/^Private key: *//p')
        pub=$(printf '%s\n' "$gen" | sed -n 's/^Public key: *//p')
        sid=$(printf '%s\n' "$gen" | sed -n 's/^Short ID: *//p')
        uuid=$(printf '%s\n' "$gen" | sed -n 's/^UUID: *//p')
        [ -n "$priv" ] && [ -n "$pub" ] && [ -n "$uuid" ] || die "生成密钥失败"
      fi
      write_vl_env "$DOMAIN" "$PORT" "$uuid" "$priv" "$pub" "$sid" "$DEST" "$SNI" "$NAME"
      ;;
  esac

  progress 75 "写入服务"
  cleanup_old_svc "$proto"
  write_service "$proto"
  if [ "$proto" = mx ] && [ -f "$CFG_DIR/config.json" ]; then
    cp -a "$CFG_DIR/config.json" "$CFG_DIR/config.sing-box.json.bak"
  fi
  progress 85 "启动服务"
  restart_proto "$proto" \
    || echo "警告：服务启动失败，请检查端口是否被占用、服务状态是否正常。"
  sleep 2
  proto_active "$proto" \
    || echo "警告：服务未在运行，请检查服务状态后重跑本脚本。"

  # 证书（HTTPS 用；VLESS 跳过）。已有 LE 证书只同步不重申请。
  progress 90 "处理证书"
  if [ "$proto" != vless ]; then
    if [ -f "$LE_DIR/live/$DOMAIN/fullchain.pem" ]; then
      sync_shared "$DOMAIN" "$LE_DIR/live/$DOMAIN/fullchain.pem" \
        "$LE_DIR/live/$DOMAIN/privkey.pem" mx
      echo "证书已由 certbot 管理，自动续期。"
    elif [ -n "${MX_SHARED:-}" ] && [ -f "$MX_SHARED/cert-tried" ]; then
      echo "证书已在本次全部安装中申请过，不重复申请。"
    else
      [ -n "${MX_SHARED:-}" ] && touch "$MX_SHARED/cert-tried" 2>/dev/null || true
      apply_cert "$DOMAIN" "$EMAIL" || true
    fi
    # Alpine 没有 certbot systemd timer，加每日 cron 续期
    if [ "$PKG" = apk ]; then
      { crontab -l 2>/dev/null | grep -v 'certbot renew' || true
        echo "17 3 * * * certbot renew --quiet"
      } | crontab - || echo "警告：证书续期 cron 设置失败，请手动加 certbot renew 定时任务。"
    fi
  else
    # VLESS 只提示共享域名与 HTTPS 不一致（不碰 HTTPS 的证书/服务）
    if proto_installed mx && [ "$(proto_domain mx)" != "$DOMAIN" ]; then
      echo "提示：HTTPS 的域名还是 $(proto_domain mx)，与本次 $DOMAIN 不一致；两协议共用域名，要统一请编辑 HTTPS 改域名。"
    fi
  fi

  progress_end
  # HTTPS 端口变了时，自己域名式 VLESS dest 跟着改端口
  [ "$proto" = mx ] && vl_sync_mx_port "$PORT"
  progress 98 "收尾"
  install_shortcut
  rm -rf "$TMP"
  trap - EXIT
  progress 100 "$label 安装完成"
  progress_end
  echo ""
  echo "$label 安装完成。"
  print_node "$proto" "  "
  case "$proto" in
    mx) echo ""; echo "提醒：云防火墙/安全组放行 UDP $PORT（HTTP/3）和 UDP 30000-30099（混淆 QUIC 端口跳跃段）；跳跃段没放行时 QUIC 传输不可用，HTTPS/HTTP3 不受影响。" ;;
  esac
  echo "以后输入 mx 进菜单（旧 px/mxpx 也可）。"
}

# 全部安装：HTTPS+VLESS Reality 一次装齐。域名只问一次（两协议
# 共用），两端口各问一次（回车默认/沿用已装值），其余用默认或沿用
# 旧凭据；已装协议重装更新、凭据不变。
# 顺序 HTTPS -> VLESS：VLESS 伪装 dest 默认指本机 HTTPS 端口，
# HTTPS 先装好 dest 才成立。单协议失败不挡另一协议，最后汇总两条链接。
# 进度条：HTTPS 占总进度 0-50%，VLESS 占 50-100%。
install_all() {
  local domain port_mx port_vl p port failed=""
  detect_os
  domain=${DOMAIN:-$(shared_domain)}
  if [ -n "$domain" ]; then
    domain=$(ask_keep "域名（两协议共用，须已解析到本机，回车沿用 $domain）" "$domain")
  else
    domain=$(ask_keep "域名（两协议共用，须已解析到本机，如 mx.example.org）" "")
  fi
  valid_domain "$domain" || die "域名不对：$domain（须是已解析到本机的域名）"
  port_mx=$(env_get NODE_PORT); port_mx=${port_mx:-$MX_DEFAULT_PORT}
  port_vl=$(env_get_from "$VL_ENV_FILE" VLESS_PORT); port_vl=${port_vl:-$VL_DEFAULT_PORT}
  port_mx=$(ask_keep "HTTPS 端口（可自定义，回车默认 $port_mx）" "$port_mx")
  port_vl=$(ask_keep "VLESS Reality 端口（可自定义，回车默认 $port_vl）" "$port_vl")
  for port in "$port_mx" "$port_vl"; do
    valid_port "$port" || die "端口不对：$port（1-65535）"
  done
  [ "$port_mx" != "$port_vl" ] \
    || die "两协议端口不能相同：HTTPS $port_mx / VLESS Reality $port_vl"
  echo ""
  echo "全部安装（一个一个顺序安装，装完一个再装下一个）：HTTPS :$port_mx / VLESS Reality :$port_vl，域名 $domain"
  echo "安全组/防火墙放行 TCP $port_mx、$port_vl、80，UDP $port_mx（HTTP/3）、30000-30099（QUIC 跳跃）。"
  # 严格串行：共享目录复用依赖/源码/证书申请标记，逐个装、逐个确认服务
  MX_SHARED=$(mktemp -d) || die "创建临时目录失败"
  export MX_SHARED
  for p in mx vless; do
    case "$p" in
      mx) port=$port_mx; PROG_BASE=0; PROG_SPAN=50 ;;
      vless) port=$port_vl; PROG_BASE=50; PROG_SPAN=50 ;;
    esac
    export PROG_BASE PROG_SPAN
    echo ""
    echo "==== 安装 $(proto_label "$p") ===="
    ( DOMAIN="$domain" PORT="$port" USER_NAME="" PASS="" EMAIL="${EMAIL:-}" \
        NAME="" DEST="" SNI="" MX_BATCH=1; install_proto "$p" ) \
      || failed="$failed $(proto_label "$p")"
    # 装完一个确认服务起来，再装下一个
    if proto_installed "$p"; then
      local tries=0
      while [ "$tries" -lt 5 ] && ! proto_active "$p"; do sleep 2; tries=$((tries + 1)); done
      proto_active "$p" && echo "$(proto_label "$p") 服务已运行，继续下一个。" \
        || echo "警告：$(proto_label "$p") 服务未确认运行，继续安装下一个，装完请检查。"
    fi
  done
  rm -rf "$MX_SHARED"
  unset MX_SHARED PROG_BASE PROG_SPAN
  if [ -z "$failed" ]; then
    PROG_BASE=0 PROG_SPAN=100 progress 100 "全部安装完成"
    progress_end
  fi
  echo ""
  if [ -n "$failed" ]; then
    echo "全部安装未全部完成，失败：$failed（看上面错误，改好后重新选全部安装，已装好的凭据不变）。"
  else
    echo "全部安装完成，两条节点链接："
  fi
  show_all
  [ -z "$failed" ]
}

# ---- 查看 / 编辑 / 卸载（按协议）----
show_proto() { # 协议
  if ! proto_installed "$1"; then
    echo "$(proto_label "$1") 还没安装，先选 1 安装节点。"
    return 0
  fi
  print_node "$1" ""
}

show_all() {
  local p first=1
  if ! any_installed; then
    echo "还没安装任何节点，先选 1 安装节点。"
    return 0
  fi
  for p in mx vless; do
    [ "$first" = 1 ] || echo ""
    first=0
    if proto_installed "$p"; then
      print_node "$p" ""
    else
      echo "协议：$(proto_label "$p")（未安装）"
    fi
  done
}

# 编辑一个协议：逐项提问，回车保留原值；改域名同步共享域名/证书到其他协议
edit_proto() { # 协议
  local proto=$1 label d pt nm nd npt nnm restarted
  label=$(proto_label "$proto")
  if ! proto_installed "$proto"; then
    echo "$label 还没安装，先选 1 安装节点。"
    return 0
  fi
  d=$(proto_domain "$proto")
  case "$proto" in
    mx) pt=$(env_get NODE_PORT); nm=$(env_get NODE_NAME) ;;
    vless) pt=$(env_get_from "$VL_ENV_FILE" VLESS_PORT); nm=$(env_get_from "$VL_ENV_FILE" VLESS_NAME) ;;
  esac
  pt=${pt:-$(proto_default_port "$proto")}; nm=${nm:-${d%%.*}}
  echo "当前节点："
  print_node "$proto" "  "
  echo "逐项修改，回车保留原值。"
  nd=$(ask_keep "域名（两协议共用，改了其他协议同步改；回车保留 $d）" "$d")
  npt=$(ask_keep "端口（可自定义，回车保留 $pt）" "$pt")
  nnm=$(ask_keep "名称（回车保留 $nm）" "$nm")
  valid_domain "$nd" || { echo "域名不对，未修改。"; return 0; }
  valid_port "$npt" || { echo "端口不对，未修改。"; return 0; }
  valid_name "$nnm" || { echo "名称不对，未修改。"; return 0; }
  # 端口冲突：另一协议主端口 / 80 / UDP 跳段，撞上拒绝（不写任何配置）
  local conflict
  conflict=$(port_conflict "$proto" "$npt") || { echo "$conflict，未修改。"; return 0; }

  case "$proto" in
    mx)
      local u pw nu npw
      u=$(env_get NODE_USER); pw=$(env_get NODE_PASS)
      nu=$(ask_keep "账号（回车保留 $u）" "$u")
      npw=$(ask_keep "密码（回车保留原密码）" "$pw")
      valid_credential "$nu" || { echo "账号不对，未修改。"; return 0; }
      valid_credential "$npw" || { echo "密码不对，未修改。"; return 0; }
      env_set "$ENV_FILE" NODE_USER "$nu"
      env_set "$ENV_FILE" NODE_PASS "$npw"
      env_set "$ENV_FILE" NODE_PORT "$npt"
      env_set "$ENV_FILE" NODE_NAME "$nnm"
      vl_sync_mx_port "$npt"
      ;;
    vless)
      local uuid dest sni sid nuuid ndest nsni nsid
      uuid=$(env_get_from "$VL_ENV_FILE" VLESS_UUID)
      dest=$(env_get_from "$VL_ENV_FILE" VLESS_DEST)
      sni=$(env_get_from "$VL_ENV_FILE" VLESS_SNI)
      sid=$(env_get_from "$VL_ENV_FILE" VLESS_SHORT_ID)
      # 旧版微软默认迁移到自己域名；域名改了且 dest/SNI 是自己
      # 域名式时默认跟着换新域名（回车即生效），外站值保留
      [ "$dest" = "www.microsoft.com:443" ] && dest=""
      [ "$sni" = "www.microsoft.com" ] && sni=""
      if [ "$(vl_dest_host "$dest")" = "$d" ]; then dest="$nd:$(vl_dest_port "$dest")"; fi
      [ "$sni" = "$d" ] && sni=$nd
      dest=${dest:-$nd:$(mx_port)}; sni=${sni:-$nd}
      nuuid=$(ask_keep "UUID（回车保留 $uuid）" "$uuid")
      ndest=$(ask_keep "伪装站（回车保留 $dest）" "$dest")
      nsni=$(ask_keep "SNI（回车保留 $sni）" "$sni")
      nsid=$(ask_keep "Short ID（回车保留 $sid）" "$sid")
      valid_uuid "$nuuid" || { echo "UUID 不对，未修改。"; return 0; }
      valid_dest "$ndest" || { echo "伪装站不对，未修改。"; return 0; }
      valid_domain "$nsni" || { echo "SNI 不对，未修改。"; return 0; }
      vl_check_loop "$nd" "$ndest" "$npt" \
        || { echo "伪装站 $ndest 指向自己域名且端口与 VLESS 端口 $npt 相同，会 splice 回自己无限回环，未修改；HTTPS 占 443 作伪装站，VLESS 请用别的端口（默认 $VL_DEFAULT_PORT）。"; return 0; }
      if [ "$(vl_dest_host "$ndest")" = "$nd" ] && ! proto_installed mx; then
        echo "警告：HTTPS 还没安装，伪装站 $ndest 现在无人应答，探测伪装不成立；请先装 HTTPS（443），VLESS 本身可先用。"
      fi
      valid_short_id "$nsid" || { echo "Short ID 不对，未修改。"; return 0; }
      env_set "$VL_ENV_FILE" VLESS_UUID "$nuuid"
      env_set "$VL_ENV_FILE" VLESS_DEST "$ndest"
      env_set "$VL_ENV_FILE" VLESS_SNI "$nsni"
      env_set "$VL_ENV_FILE" VLESS_SHORT_ID "$nsid"
      env_set "$VL_ENV_FILE" VLESS_PORT "$npt"
      env_set "$VL_ENV_FILE" VLESS_NAME "$nnm"
      ;;
  esac

  # 共享域名/证书：域名没变且已有 LE 证书，只同步服务定义；否则先临时证书
  # 起服务再申请真证书，VLESS 改域名也要给 HTTPS 同步
  if [ "$nd" = "$d" ] && [ -f "$LE_DIR/live/$nd/fullchain.pem" ]; then
    sync_shared "$nd" "$LE_DIR/live/$nd/fullchain.pem" "$LE_DIR/live/$nd/privkey.pem"
  elif proto_installed mx; then
    pick_cert "$nd"
    sync_shared "$nd" "$CERT" "$KEY" mx
    if [ "$CERT" != "$LE_DIR/live/$nd/fullchain.pem" ]; then
      apply_cert "$nd" "" || true
    fi
  else
    env_set "$VL_ENV_FILE" VLESS_DOMAIN "$nd"
  fi

  write_service "$proto"
  restarted=1
  if restart_proto "$proto"; then
    sleep 1
    proto_active "$proto" || restarted=0
  else
    restarted=0
  fi
  [ "$restarted" = 1 ] \
    || echo "警告：配置已保存，但服务重启失败，请检查端口是否被占用、服务状态是否正常。"
  install_shortcut
  echo ""
  if [ "$restarted" = 1 ]; then
    echo "编辑完成，服务已重启。"
  else
    echo "编辑已保存，服务未重启成功。"
  fi
  print_node "$proto" "  "
}

# 卸载一个协议：删服务/二进制/env；卸载 HTTPS 时删共享域名证书
# （只有 HTTPS 用证书，VLESS 不用）；mx/px/mxpx 快捷键和配置目录
# 只在两协议都卸完时删
uninstall_proto() { # 协议
  local proto=$1 label domain
  label=$(proto_label "$proto")
  case "$CFG_DIR" in
    ''|/) die "配置目录异常（$CFG_DIR），拒绝卸载删除" ;;
  esac
  if ! proto_installed "$proto" && [ ! -f "$(proto_bin "$proto")" ]; then
    echo "$label 还没安装，不用卸载。"
    return 0
  fi
  domain=$(proto_domain "$proto")
  if [ "$proto" = mx ] && [ -z "${UNINSTALL_ALL:-}" ] && proto_installed vless \
      && [ "$(vl_dest_host "$(env_get_from "$VL_ENV_FILE" VLESS_DEST)")" = "$(proto_domain vless)" ]; then
    echo "警告：VLESS 伪装站指向本机 MX（$(env_get_from "$VL_ENV_FILE" VLESS_DEST)），卸载 HTTPS 后探测流量无伪装站可去、伪装不成立，VLESS 本身仍可用。"
  fi
  stop_proto "$proto"
  rm -f "$(proto_bin "$proto")" "$(proto_env_file "$proto")"
  if [ "$proto" = mx ] && [ -n "$domain" ] && command -v certbot >/dev/null 2>&1; then
    certbot delete --cert-name "$domain" --non-interactive 2>/dev/null || true
  fi
  if ! any_installed; then
    rm -rf "$CFG_DIR"
    rm -f "$SHORTCUT" "$SHORTCUT_ALIAS" "$SHORTCUT_ALIAS_OLD"
    echo "已卸载 $label（服务、二进制、配置、证书和 mx/px/mxpx 快捷键全部删除）"
  else
    echo "已卸载 $label（服务、二进制、配置已删除；其他协议保留）"
  fi
}

# 只清旧版 SS 残留（uninstall ss）：SS 已移除，不再有 SS 节点可卸，
# 此入口仅为清掉旧装的 mx-ss/ssplus 服务、二进制与 ss.env。
uninstall_legacy_ss() {
  cleanup_legacy_ss
  if ! any_installed; then
    case "$CFG_DIR" in ''|/) die "配置目录异常（$CFG_DIR），拒绝卸载删除" ;; esac
    rm -rf "$CFG_DIR"
    rm -f "$SHORTCUT" "$SHORTCUT_ALIAS" "$SHORTCUT_ALIAS_OLD"
    echo "已清理旧版 SS 服务残留（mx-ss/ssplus 服务、二进制、配置和 mx/px/mxpx 快捷键全部删除）"
  else
    echo "已清理旧版 SS 服务残留（mx-ss/ssplus 服务、二进制、ss.env 已删除；HTTPS/VLESS Reality 保留）"
  fi
}

uninstall_all() {
  local p
  UNINSTALL_ALL=1
  # 全卸顺带清旧版 SS 服务残留（SS 已移除，旧装可能还留着）
  cleanup_legacy_ss
  for p in mx vless; do
    proto_installed "$p" || [ -f "$(proto_bin "$p")" ] || continue
    uninstall_proto "$p"
  done
  # 一个都没装时也清掉残留快捷键/配置目录（兼容旧版全卸行为）
  if ! any_installed; then
    case "$CFG_DIR" in ''|/) die "配置目录异常（$CFG_DIR），拒绝卸载删除" ;; esac
    rm -rf "$CFG_DIR"
    rm -f "$SHORTCUT" "$SHORTCUT_ALIAS" "$SHORTCUT_ALIAS_OLD"
  fi
}

# 二级选协议：动作名；选完把协议名打到 stdout（菜单走 stderr），返回时输出空
# 安装：1 HTTPS / 2 VLESS Reality / 3 全部安装 / 4 返回
# 查看/编辑/卸载：1 HTTPS / 2 VLESS Reality / 3 返回
pick_proto() {
  local choice
  while true; do
    echo "" >&2
    echo "$1哪个协议？" >&2
    echo "1. HTTPS（默认端口 $MX_DEFAULT_PORT）" >&2
    echo "2. VLESS Reality（默认端口 $VL_DEFAULT_PORT）" >&2
    if [ "$1" = "安装" ]; then
      echo "3. 全部安装" >&2
      echo "4. 返回" >&2
      printf "请选择 [1-4]: " >&2
    else
      echo "3. 返回" >&2
      printf "请选择 [1-3]: " >&2
    fi
    read -r choice || return 0
    case "$choice" in
      1) echo mx; return 0 ;;
      2) echo vless; return 0 ;;
      3) if [ "$1" = "安装" ]; then echo all; else echo ""; fi; return 0 ;;
      4) if [ "$1" = "安装" ]; then echo ""; return 0; fi
         echo "输入不对，请输入 1-3" >&2 ;;
      *) echo "输入不对" >&2 ;;
    esac
  done
}

menu() {
  local choice proto
  while true; do
    echo ""
    echo "MX 节点管理"
    echo "1. 安装节点"
    echo "2. 查看节点"
    echo "3. 编辑节点"
    echo "4. 卸载节点"
    echo "5. 开启BBR"
    echo "6. 退出脚本"
    printf "请选择 [1-6]: "
    read -r choice || exit 0
    # 每项在子 shell 里跑：单项失败（die/set -e）只回到菜单，不把整个脚本带走
    case "$choice" in
      1) proto=$(pick_proto "安装")
         if [ "$proto" = "all" ]; then
           ( DOMAIN="" PORT="" USER_NAME="" PASS="" EMAIL="" NAME="" DEST="" SNI=""; install_all ) \
             || echo "全部安装未全部完成，看上面错误；改好后重新选 1。"
         elif [ -n "$proto" ]; then
           ( DOMAIN="" PORT="" USER_NAME="" PASS="" EMAIL="" NAME="" DEST="" SNI=""; install_proto "$proto" ) \
             || echo "安装未完成，看上面错误；改好后重新选 1。"
         fi ;;
      2) proto=$(pick_proto "查看")
         case "$proto" in
           "") ;;
           *) ( show_proto "$proto" ) || echo "查看失败。" ;;
         esac ;;
      3) proto=$(pick_proto "编辑")
         if [ -n "$proto" ]; then
           ( edit_proto "$proto" ) || echo "编辑未完成，看上面错误。"
         fi ;;
      4) proto=$(pick_proto "卸载")
         if [ -n "$proto" ]; then
           ( uninstall_proto "$proto" ) || echo "卸载未完成，看上面错误。"
         fi ;;
      5) ( enable_bbr ) || echo "开启BBR失败，看上面错误。" ;;
      6) exit 0 ;;
      *) echo "输入不对，请输入 1-6" ;;
    esac
  done
}

usage() {
  echo "用法："
  echo "  bash install-mx.sh            进编号菜单（安装后输入 mx 进菜单，旧 px/mxpx 也可）"
  echo "  bash install-mx.sh --proto mx|vless|all [--domain 域名] [--port 端口] [--user 账号] [--pass 密码] [--email 邮箱] [--name 节点名] [--dest 伪装站:443] [--sni 域名]"
  echo "  --proto all = HTTPS+VLESS Reality 全部安装（域名共用，端口各默认/可改）"
  echo "  bash install-mx.sh uninstall [mx|vless]  卸载（不带协议=全卸并清旧 SS 残留；uninstall ss 只清旧 SS 残留）"
  echo "默认端口：HTTPS $MX_DEFAULT_PORT / VLESS Reality $VL_DEFAULT_PORT"
  echo "VLESS 伪装默认偷自己域名：dest=自己域名:443（本机 HTTPS 伪装站）、SNI=自己域名，装时自动沿用已装共享域名；HTTPS 占 443 防回环。"
}

ARG_COUNT=$#
if [ "$ARG_COUNT" -ge 1 ] && [ "$1" = "uninstall" ]; then
  case "${2:-}" in
    "") uninstall_all ;;
    mx|px|mxpx) uninstall_proto mx ;;
    vless) uninstall_proto vless ;;
    ss) uninstall_legacy_ss ;;
    *) usage >&2; die "未知协议 ${2:-}（mx|vless，旧 px/mxpx 同 mx；ss 仅清旧残留）" ;;
  esac
  exit 0
fi
if [ "$ARG_COUNT" -eq 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then usage; exit 0; fi

PROTO=mx DOMAIN="" PORT="" USER_NAME="" PASS="" EMAIL="" NAME="" DEST="" SNI=""
while [ $# -gt 0 ]; do
  case "$1" in
    --proto|--domain|--port|--user|--pass|--email|--name|--dest|--sni)
      [ $# -ge 2 ] || die "参数 $1 缺少值"
      case "$1" in
        --proto) PROTO=$2 ;;
        --domain) DOMAIN=$2 ;;
        --port) PORT=$2 ;;
        --user) USER_NAME=$2 ;;
        --pass) PASS=$2 ;;
        --email) EMAIL=$2 ;;
        --name) NAME=$2 ;;
        --dest) DEST=$2 ;;
        --sni) SNI=$2 ;;
      esac
      shift 2 ;;
    *) usage >&2; die "未知参数 $1" ;;
  esac
done
case "$PROTO" in
  px|mxpx) PROTO=mx ;;
  mx|vless|all) ;;
  ss) usage >&2; die "SS 协议已移除，只剩 HTTPS / VLESS Reality（--proto mx|vless|all）；清旧 SS 残留用 uninstall ss" ;;
  *) usage >&2; die "未知协议 $PROTO（mx|vless|all，旧 px/mxpx 同 mx）" ;;
esac

# 无参数进编号菜单；带参数直接安装所选协议
if [ "$ARG_COUNT" -eq 0 ]; then
  menu
elif [ "$PROTO" = "all" ]; then
  install_all
else
  install_proto "$PROTO"
fi
