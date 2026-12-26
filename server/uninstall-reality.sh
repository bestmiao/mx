#!/usr/bin/env bash
# MX-REALITY 卸载脚本：只卸载 MX-REALITY（sing-box 内核 +
# mx-core decoy 伪装站）。MX-HTTPS 是单独脚本
# （install-mx.sh / uninstall-mx.sh，命令 mx），本脚本不碰
# 它的服务（px-node）、node.env 与 mx 命令；MX-HTTPS 还在时
# 共用的 mx-core、同域名证书、配置目录、ACME webroot 与系统
# 调优也保留。
# 一键运行：
#   bash <(curl -fsSL https://raw.githubusercontent.com/bestmiao/mx/main/server/uninstall-reality.sh 2>/dev/null || wget -qO- https://raw.githubusercontent.com/bestmiao/mx/main/server/uninstall-reality.sh)
# 跳过确认：加参数 -y（或环境变量 MX_UNINSTALL_YES=1）
#
# 清理范围（只动 MX-REALITY 自己装的东西，用户其他文件/服务不动）：
#   服务 mx-reality（sing-box）与 mx-decoy（伪装站）、
#   sing-box 二进制、reality.env / reality.json、sb 命令；
#   MX-HTTPS 不在时再清共用项：mx-core、配置目录
#   /usr/local/etc/px-node、节点域名证书、ACME webroot、
#   Alpine certbot 续期 cron 行、MTU 配置与 dhcpcd
#   interface_mtu 还原、BBR 配置（内容一致才删）
set -u

BIN=${MX_BIN:-/usr/local/bin/mx-core}
SB_BIN=${MX_SB_BIN:-/usr/local/bin/sing-box}
CFG_DIR=${MX_CFG_DIR:-${PX_CFG_DIR:-/usr/local/etc/px-node}}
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

# mx-reality / mx-decoy 为 MX-REALITY 两服务；px-node 不碰。
SERVICES="mx-reality mx-decoy"

die() { echo "错误：$*" >&2; exit 1; }

# 安全护栏：目录变量异常时拒绝递归删除
for d in "$CFG_DIR" "$ACME_WEBROOT"; do
  case "$d" in ''|/|/usr|/etc|/var|/usr/local|/var/www)
    die "目录异常（$d），拒绝卸载删除" ;;
  esac
done

if [ "${1:-}" != "-y" ] && [ "${1:-}" != "--yes" ] && [ "${MX_UNINSTALL_YES:-}" != "1" ]; then
  printf '将全部卸载 MX-REALITY（节点、sing-box 内核、配置、sb 命令全删；MX-HTTPS 不受影响），确认？[Y/n] '
  read -r ans || ans=""
  case "$ans" in n|N|no|NO) echo "已取消。"; exit 0 ;; esac
fi

# MX-HTTPS 还在不在（node.env 在就算），决定共用项删不删
HTTPS_INSTALLED=0
[ -f "$CFG_DIR/node.env" ] && HTTPS_INSTALLED=1
HTTPS_DOMAIN=""
if [ "$HTTPS_INSTALLED" = 1 ]; then
  HTTPS_DOMAIN=$(sed -n 's/^NODE_DOMAIN=//p' "$CFG_DIR/node.env" | head -1 | tr -d '"'\'" \r")
fi
REALITY_DOMAIN=""
if [ -f "$CFG_DIR/reality.env" ]; then
  REALITY_DOMAIN=$(sed -n 's/^REALITY_DOMAIN=//p' "$CFG_DIR/reality.env" | head -1 | tr -d '"'\'" \r")
fi

# 停删服务（systemd 与 OpenRC 都试，失败不中断）
for svc in $SERVICES; do
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop "$svc" >/dev/null 2>&1 || true
    systemctl disable "$svc" >/dev/null 2>&1 || true
    systemctl reset-failed "$svc" >/dev/null 2>&1 || true
  fi
  if command -v rc-service >/dev/null 2>&1; then
    rc-service "$svc" stop >/dev/null 2>&1 || true
  fi
  if command -v rc-update >/dev/null 2>&1; then
    rc-update del "$svc" default >/dev/null 2>&1 || true
  fi
  # pidfile 残留进程兜底
  if [ -f "$RUN_DIR/$svc.pid" ]; then
    pid=$(cat "$RUN_DIR/$svc.pid" 2>/dev/null || true)
    case "$pid" in ''|*[!0-9]*) ;; *) kill "$pid" >/dev/null 2>&1 || true ;; esac
  fi
  rm -f "$SYSTEMD_DIR/$svc.service" "$OPENRC_DIR/$svc" \
        "$RUN_DIR/$svc.pid" "$LOG_DIR/$svc.log"
done
command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload >/dev/null 2>&1 || true

# 二进制、配置、命令（mx-core 是 MX-HTTPS 在用的共用二进制，
# 它还在就不删；配置目录同理只删自己的文件）
rm -f "$SB_BIN" "$SHORTCUT"
# 旧快捷键 reality 一并清（确认是本脚本装的才删）
if [ -n "${SHORTCUT_OLD:-}" ] && [ "$SHORTCUT_OLD" != "$SHORTCUT" ] \
   && [ -f "$SHORTCUT_OLD" ] && grep -q 'MX-REALITY' "$SHORTCUT_OLD" 2>/dev/null; then
  rm -f "$SHORTCUT_OLD"
fi
if [ "$HTTPS_INSTALLED" = 1 ]; then
  rm -f "$CFG_DIR/reality.env" "$CFG_DIR/reality.json"
else
  rm -f "$BIN"
  rm -rf "$CFG_DIR"
fi

# 证书：只删 REALITY 域名那张（与 MX-HTTPS 同域名则保留；
# certbot 优先，没有时手动删该域名目录）
if [ -n "$REALITY_DOMAIN" ] && [ "$REALITY_DOMAIN" != "$HTTPS_DOMAIN" ]; then
  case "$REALITY_DOMAIN" in ''|*/*|*..*) ;;
    *)
      if command -v certbot >/dev/null 2>&1; then
        certbot delete --cert-name "$REALITY_DOMAIN" --non-interactive >/dev/null 2>&1 || true
      fi
      rm -rf "$LE_DIR/live/$REALITY_DOMAIN" "$LE_DIR/archive/$REALITY_DOMAIN"
      rm -f "$LE_DIR/renewal/$REALITY_DOMAIN.conf"
      ;;
  esac
fi

# 以下共享项 MX-HTTPS 还在时保留（它的证书续期/调优还在用）
if [ "$HTTPS_INSTALLED" = 0 ]; then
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

echo "MX-REALITY 已全部卸载干净：服务、sing-box 内核、配置、sb 命令已删除。MX-HTTPS 不受影响（由 mx 脚本管理）。"
