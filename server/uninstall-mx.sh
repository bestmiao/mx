#!/usr/bin/env bash
# MX 卸载脚本：HTTPS + SS 节点全部卸载干净，并清理旧版协议服务残留（旧协议已移除，仅清理）。
# 一键运行：
#   bash <(curl -fsSL https://raw.githubusercontent.com/bestmiao/mx/main/server/uninstall-mx.sh 2>/dev/null || wget -qO- https://raw.githubusercontent.com/bestmiao/mx/main/server/uninstall-mx.sh)
# 跳过确认：加参数 -y（或环境变量 MX_UNINSTALL_YES=1）
#
# 清理范围（只动 MX 自己装的东西，用户其他文件/服务不动）：
#   服务 px-node（HTTPS）与 mx-ss（SS，systemd + OpenRC）；
#   旧版协议已移除，其残留服务 mx-vless / vlessplus / ssplus 与
#   对应二进制、vless.env 配置一并清理（仅清理）
#   二进制、配置目录 /usr/local/etc/px-node、mx/px/mxpx 命令
#   共享域名证书（只删节点域名那张）、ACME webroot、Alpine certbot 续期 cron 行
#   MTU 配置与 dhcpcd interface_mtu 还原、BBR 配置（内容与脚本写入一致才删）
set -u

BIN=${MX_BIN:-/usr/local/bin/mx-core}
OLD_BIN=${MX_OLD_BIN:-${PX_BIN:-/usr/local/bin/px-node-server}}
# SS 现行二进制；旧版协议残留二进制（仅清理用）：
SS_BIN=${MX_SS_BIN:-/usr/local/bin/mx-core}
OLD_SS_BIN=${MX_OLD_SS_BIN2:-${PX_SS_BIN:-/usr/local/bin/ss-server}}
VL_BIN=${MX_VL_BIN:-${PX_VL_BIN:-/usr/local/bin/vless-server}}
SSPLUS_BIN=${MX_OLD_SS_BIN:-/usr/local/bin/ssplus-server}
OLD_VL_BIN=${MX_OLD_VL_BIN:-/usr/local/bin/vlessplus-server}
CFG_DIR=${MX_CFG_DIR:-${PX_CFG_DIR:-/usr/local/etc/px-node}}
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

# px-node / mx-ss 为现行服务；mx-vless / vlessplus / ssplus 为旧版残留，一并停删
SERVICES="px-node mx-vless vlessplus mx-ss ssplus"

die() { echo "错误：$*" >&2; exit 1; }

# 安全护栏：目录变量异常时拒绝递归删除
for d in "$CFG_DIR" "$ACME_WEBROOT"; do
  case "$d" in ''|/|/usr|/etc|/var|/usr/local|/var/www)
    die "目录异常（$d），拒绝卸载删除" ;;
  esac
done

if [ "${1:-}" != "-y" ] && [ "${1:-}" != "--yes" ] && [ "${MX_UNINSTALL_YES:-}" != "1" ]; then
  printf '将全部卸载 MX（HTTPS 与 SS 节点及旧版协议残留，服务/配置/证书/mx 命令全删），确认？[Y/n] '
  read -r ans || ans=""
  case "$ans" in n|N|no|NO) echo "已取消。"; exit 0 ;; esac
fi

# 先收集节点域名（删配置前），证书只删这些域名
DOMAINS=""
for f in "$CFG_DIR/node.env" "$CFG_DIR/ss.env" "$CFG_DIR/vless.env"; do
  [ -f "$f" ] || continue
  d=$(sed -n 's/^[A-Z_]*DOMAIN=//p' "$f" | head -1 | tr -d '"'"'"' \r')
  case " $DOMAINS " in *" $d "*) ;; *) [ -n "$d" ] && DOMAINS="$DOMAINS $d" ;; esac
done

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

# 二进制、配置、命令
rm -f "$BIN" "$SS_BIN" "$VL_BIN" "$OLD_BIN" "$OLD_SS_BIN" "$SSPLUS_BIN" "$OLD_VL_BIN"
rm -rf "$CFG_DIR"
rm -f "$SHORTCUT" "$SHORTCUT_ALIAS" "$SHORTCUT_ALIAS_OLD"

# 证书：只删节点域名那张（certbot 优先，没有 certbot 时手动删该域名目录）
for d in $DOMAINS; do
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

echo "MX 已全部卸载干净：HTTPS 与 SS 服务、二进制、配置、证书、mx/px/mxpx 命令、旧版协议残留及相关配置全部删除。"
