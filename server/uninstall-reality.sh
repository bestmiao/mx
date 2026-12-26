#!/usr/bin/env bash
# MX-REALITY 卸载脚本：全部卸载 MX-REALITY（sing-box 内核 +
# mx-decoy 伪装站），并清理旧 mx-core 文件。
# 一键运行：
#   bash <(curl -fsSL https://raw.githubusercontent.com/bestmiao/mx/main/server/uninstall-reality.sh 2>/dev/null || wget -qO- https://raw.githubusercontent.com/bestmiao/mx/main/server/uninstall-reality.sh)
# 跳过确认：加参数 -y（或环境变量 MX_UNINSTALL_YES=1）
#
# 清理范围（只动本脚本装的东西，用户其他文件/服务不动）：
#   服务 mx-reality（sing-box）与 mx-decoy（伪装站）、
#   sing-box 与 mx-decoy 二进制、配置目录
#   /usr/local/etc/px-node、节点域名证书、ACME webroot、
#   Alpine certbot 续期 cron 行、MTU 配置与 dhcpcd
#   interface_mtu 还原、BBR/缓冲配置（内容一致才删）、
#   mx 命令、旧 mx-core 文件
set -u

DECOY_BIN=${MX_DECOY_BIN:-/usr/local/bin/mx-decoy}
OLD_BIN=${MX_OLD_BIN:-/usr/local/bin/mx-core}
SB_BIN=${MX_SB_BIN:-/usr/local/bin/sing-box}
XRAY_BIN=${MX_XRAY_BIN:-/usr/local/bin/xray}
CFG_DIR=${MX_CFG_DIR:-${PX_CFG_DIR:-/usr/local/etc/px-node}}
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

# mx-reality / mx-decoy 为 MX-REALITY 两服务。
SERVICES="mx-reality mx-decoy"

die() { echo "错误：$*" >&2; exit 1; }

# 安全护栏：目录变量异常时拒绝递归删除
for d in "$CFG_DIR" "$ACME_WEBROOT"; do
  case "$d" in ''|/|/usr|/etc|/var|/usr/local|/var/www)
    die "目录异常（$d），拒绝卸载删除" ;;
  esac
done

if [ "${1:-}" != "-y" ] && [ "${1:-}" != "--yes" ] && [ "${MX_UNINSTALL_YES:-}" != "1" ]; then
  printf '将全部卸载 MX-REALITY（节点、sing-box 内核、伪装站、配置、mx 命令全删），确认？[Y/n] '
  read -r ans || ans=""
  case "$ans" in n|N|no|NO) echo "已取消。"; exit 0 ;; esac
fi

REALITY_DOMAIN=""
REALITY_MODE=""
if [ -f "$CFG_DIR/reality.env" ]; then
  REALITY_MODE=$(sed -n 's/^REALITY_MODE=//p' "$CFG_DIR/reality.env" | head -1 | tr -d '"'\'" \r")
  REALITY_DOMAIN=$(sed -n 's/^REALITY_ENDPOINT=//p' "$CFG_DIR/reality.env" | head -1 | tr -d '"'\'" \r")
  [ -n "$REALITY_DOMAIN" ] || REALITY_DOMAIN=$(sed -n 's/^REALITY_DOMAIN=//p' "$CFG_DIR/reality.env" | head -1 | tr -d '"'\'" \r")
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

# 二进制、配置、命令（含清理旧 mx-core 文件）
rm -f "$SB_BIN" "$XRAY_BIN" "$DECOY_BIN" "$SHORTCUT" /usr/bin/mx
if [ -n "${OLD_BIN:-}" ] && [ "$OLD_BIN" != "$DECOY_BIN" ]; then
  rm -f "$OLD_BIN"
fi
# 旧快捷键 sb/reality 一并清（确认是本脚本装的才删）
for old in "${SHORTCUT_OLD:-}" "${SHORTCUT_OLD2:-}" /usr/bin/sb; do
  if [ -n "$old" ] && [ "$old" != "$SHORTCUT" ] \
     && [ -f "$old" ] && grep -q 'MX-REALITY' "$old" 2>/dev/null; then
    rm -f "$old"
  fi
done
rm -rf "$CFG_DIR"

# 证书：有域名方式才删节点域名那张（无域名不申请证书）
if [ "$REALITY_MODE" != "nodomain" ] && [ -n "$REALITY_DOMAIN" ]; then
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

echo "MX-REALITY 已全部卸载干净：服务、sing-box 内核、伪装站、配置、mx 命令已删除。"
