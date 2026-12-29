#!/bin/sh
# ==============================================================================
# eshopvpn Universal OpenWrt Installer (OpenWrt 22.03 / 23.05 / 24.10 / 25.x)
# Supports both `apk` (OpenWrt 25+) and `opkg`, UCI + LuCI, TCP BBR & Multi-Core
# Developer: @aass554411 (https://t.me/aass554411)
# Channel:   https://t.me/eshop_2
#
# Usage on OpenWrt router:
#   sh install.sh              # Install / Upgrade eshopvpn + LuCI app
#   sh install.sh --uninstall  # Stop and cleanly remove eshopvpn + LuCI app
#
# Optional remote download URL override:
#   ESHOPVPN_BASE_URL="https://example.com/releases/latest" sh install.sh
# ==============================================================================

set -eu

BIN_DEST="/usr/bin/eshopvpn"
INIT_DEST="/etc/init.d/eshopvpn"
UCI_DEST="/etc/config/eshopvpn"
CONF_DIR="/etc/eshopvpn"
TPROXY_DEST="${CONF_DIR}/tproxy.sh"
PORT_FILE="/tmp/eshopvpn.port"

LUCI_MENU_DEST="/usr/share/luci/menu.d/luci-app-eshopvpn.json"
LUCI_ACL_DEST="/usr/share/rpcd/acl.d/luci-app-eshopvpn.json"
LUCI_VIEW_DIR="/www/luci-static/resources/view/eshopvpn"
LUCI_VIEW_DEST="${LUCI_VIEW_DIR}/index.js"

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

print_banner() {
	cat <<'EOF'
============================================================
               _                                    
     ___  ___ | |__    ___   _ __ __   __ _ __  _ __
    / _ \/ __|| '_ \  / _ \ | '_ \\ \ / /| '_ \| '_ \
   |  __/\__ \| | | || (_) || |_) |\ V / | |_) | | | |
    \___||___/|_| |_| \___/ | .__/  \_/  | .__/|_| |_|
                            |_|          |_|          
   OpenWrt High-Speed Xray-Core & nftables TProxy Manager
   Developer : @aass554411  (https://t.me/aass554411)
   Channel   : https://t.me/eshop_2
============================================================
EOF
}

detect_arch() {
	raw_arch="$(uname -m 2>/dev/null || echo unknown)"
	case "$raw_arch" in
		aarch64|arm64)
			echo "arm64"
			return 0
			;;
		armv7l|armv7*|arm)
			echo "armv7"
			return 0
			;;
		x86_64|amd64)
			echo "amd64"
			return 0
			;;
		mipsel|mipsle)
			echo "mipsle"
			return 0
			;;
		mips|mips64)
			# On OpenWrt (e.g., MT7621 ramips), `uname -m` often reports "mips" even on little-endian mipsel!
			# Check /etc/openwrt_release, apk/opkg arch string, and ELF endianness byte 5 of /bin/sh (1=LE, 2=BE).
			if [ -f /etc/openwrt_release ] && grep -qi "mipsel" /etc/openwrt_release 2>/dev/null; then
				echo "mipsle"
				return 0
			fi
			if command -v apk >/dev/null 2>&1 && apk --print-arch 2>/dev/null | grep -qi "mipsel"; then
				echo "mipsle"
				return 0
			fi
			if command -v opkg >/dev/null 2>&1 && opkg print-architecture 2>/dev/null | grep -qi "mipsel"; then
				echo "mipsle"
				return 0
			fi
			if command -v od >/dev/null 2>&1 && [ -r /bin/sh ]; then
				endian_byte="$(od -An -t u1 -j 5 -N 1 /bin/sh 2>/dev/null | tr -d ' \n\r\t')"
				if [ "$endian_byte" = "1" ]; then
					echo "mipsle"
					return 0
				fi
			fi
			echo "mips"
			return 0
			;;
		*)
			echo "unsupported:$raw_arch"
			return 1
			;;
	esac
}

refresh_luci_cache() {
	rm -rf /tmp/luci-indexcache /tmp/luci-indexcache.* /tmp/luci-modulecache/* 2>/dev/null || true
	if [ -x /etc/init.d/rpcd ]; then
		/etc/init.d/rpcd restart >/dev/null 2>&1 || true
	fi
}

uninstall_eshopvpn() {
	print_banner
	echo "[eshopvpn] Uninstalling eshopvpn..."
	if [ -x "$INIT_DEST" ]; then
		"$INIT_DEST" stop >/dev/null 2>&1 || true
		"$INIT_DEST" disable >/dev/null 2>&1 || true
	fi
	if [ -x "$TPROXY_DEST" ]; then
		"$TPROXY_DEST" stop >/dev/null 2>&1 || true
	fi
	rm -f "$INIT_DEST" "$BIN_DEST" "$TPROXY_DEST" "$PORT_FILE" "$UCI_DEST"
	rm -f "$LUCI_MENU_DEST" "$LUCI_ACL_DEST" "$LUCI_VIEW_DEST"
	rmdir "$LUCI_VIEW_DIR" 2>/dev/null || true
	rm -rf /tmp/eshopvpn
	refresh_luci_cache
	echo "[eshopvpn] Removed binary, service scripts, and LuCI menu. (Nodes preserved in ${CONF_DIR}/data.json)"
	exit 0
}

if [ "${1:-}" = "--uninstall" ] || [ "${1:-}" = "uninstall" ]; then
	uninstall_eshopvpn
fi

print_banner

if [ "$(id -u)" != "0" ]; then
	echo "[eshopvpn] ERROR: Please run install.sh as root on your OpenWrt router." >&2
	exit 1
fi

ARCH="$(detect_arch || true)"
case "$ARCH" in
	arm64|armv7|mipsle|mips|amd64)
		echo "[eshopvpn] Detected router architecture: ${ARCH} (uname -m: $(uname -m))"
		;;
	*)
		echo "[eshopvpn] ERROR: Unsupported router architecture ($(uname -m))." >&2
		echo "           Supported: arm64, armv7, mipsle, mips, amd64." >&2
		exit 1
		;;
esac

# 1. Auto-detect OpenWrt package manager (`apk` on OpenWrt 25+ vs `opkg` on 22.03-24.10)
REQ_PKGS="xray-core kmod-nft-tproxy kmod-nft-socket ip-full ca-bundle"
PKG_MGR=""
if command -v apk >/dev/null 2>&1; then
	PKG_MGR="apk"
	echo "[eshopvpn] Detected OpenWrt 25+ 'apk' package manager — installing dependencies..."
	apk update || echo "[eshopvpn] WARN: apk update reported warnings; continuing..."
	apk add $REQ_PKGS || echo "[eshopvpn] WARN: apk add reported warnings; continuing..."
elif command -v opkg >/dev/null 2>&1; then
	PKG_MGR="opkg"
	echo "[eshopvpn] Detected OpenWrt 'opkg' package manager — installing dependencies..."
	opkg update || echo "[eshopvpn] WARN: opkg update reported warnings; continuing..."
	opkg install $REQ_PKGS || echo "[eshopvpn] WARN: opkg install reported warnings; continuing..."
fi

# Immediately load nftables TProxy & Socket kernel modules so nft never hits missing module errors
if command -v kmodloader >/dev/null 2>&1; then
	kmodloader >/dev/null 2>&1 || true
fi
if command -v modprobe >/dev/null 2>&1; then
	modprobe nft_tproxy >/dev/null 2>&1 || true
	modprobe nft_socket >/dev/null 2>&1 || true
fi

# 2. Best-Effort High-Speed TCP BBR Congestion Control Optimization
if [ "$PKG_MGR" = "apk" ]; then
	apk add kmod-tcp-bbr >/dev/null 2>&1 || true
elif [ "$PKG_MGR" = "opkg" ]; then
	opkg install kmod-tcp-bbr >/dev/null 2>&1 || true
fi
if command -v kmodloader >/dev/null 2>&1; then
	kmodloader >/dev/null 2>&1 || true
fi
if command -v modprobe >/dev/null 2>&1 && modprobe tcp_bbr >/dev/null 2>&1; then
	if [ ! -r /proc/sys/net/ipv4/tcp_available_congestion_control ] || \
	   grep -qw "bbr" /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
		touch /etc/sysctl.conf
		if ! grep -q "^[[:space:]]*net\.core\.default_qdisc[[:space:]]*=" /etc/sysctl.conf 2>/dev/null; then
			echo "net.core.default_qdisc=fq_codel" >> /etc/sysctl.conf
		fi
		if ! grep -q "^[[:space:]]*net\.ipv4\.tcp_congestion_control[[:space:]]*=" /etc/sysctl.conf 2>/dev/null; then
			echo "net.ipv4.tcp_congestion_control=bbr" >> /etc/sysctl.conf
		fi
		sysctl -p >/dev/null 2>&1 || true
		echo "[eshopvpn] Enabled TCP BBR congestion control (fq_codel + bbr)"
	fi
fi

# 3. Auto-Enable Multi-Core Packet Steering (without restarting full network service so SSH stays live)
CPU_CORES="1"
if [ -r /proc/cpuinfo ]; then
	detected_cores="$(grep -c '^processor' /proc/cpuinfo 2>/dev/null || true)"
	if [ -n "$detected_cores" ] && [ "$detected_cores" -gt 0 ] 2>/dev/null; then
		CPU_CORES="$detected_cores"
	fi
fi
if [ "$CPU_CORES" -gt 1 ] 2>/dev/null && command -v uci >/dev/null 2>&1; then
	uci -q get network.globals >/dev/null 2>&1 || uci -q set network.globals='globals' || true
	if uci -q set network.globals.packet_steering='1' && uci -q commit network; then
		/etc/init.d/packet_steering restart 2>/dev/null || true
		echo "[eshopvpn] Enabled Packet Steering across ${CPU_CORES} CPU cores"
	fi
fi

fetch_asset() {
	src_name="$1"
	dest_path="$2"

	for candidate in \
		"${SCRIPT_DIR}/${src_name}" \
		"${SCRIPT_DIR}/dist/${src_name}" \
		"${SCRIPT_DIR}/scripts/${src_name}" \
		"${SCRIPT_DIR}/luci/${src_name}"; do
		if [ -f "$candidate" ]; then
			cp "$candidate" "$dest_path"
			return 0
		fi
	done

	base_url="${ESHOPVPN_BASE_URL:-https://raw.githubusercontent.com/MuntazerVpn/eshopvpn/main/dist}"
	if [ -n "$base_url" ]; then
		url="${base_url%/}/${src_name}"
		echo "[eshopvpn] Downloading ${url} ..."
		if command -v uclient-fetch >/dev/null 2>&1; then
			uclient-fetch -q -O "$dest_path" "$url"
			return 0
		elif command -v wget >/dev/null 2>&1; then
			wget -q -O "$dest_path" "$url"
			return 0
		elif command -v curl >/dev/null 2>&1; then
			curl -fsSL -o "$dest_path" "$url"
			return 0
		fi
	fi

	echo "[eshopvpn] ERROR: Could not find '${src_name}' locally or download from ${base_url}." >&2
	exit 1
}

# Stop running service cleanly before replacing binary
if [ -x "$INIT_DEST" ]; then
	"$INIT_DEST" stop >/dev/null 2>&1 || true
fi

mkdir -p "$CONF_DIR" /tmp/eshopvpn /etc/config
chmod 700 "$CONF_DIR" /tmp/eshopvpn

# 4. Install architecture-matched static binary
BIN_ASSET="eshopvpn-linux-${ARCH}"
if [ ! -f "${SCRIPT_DIR}/${BIN_ASSET}" ] && [ ! -f "${SCRIPT_DIR}/dist/${BIN_ASSET}" ] && [ -f "${SCRIPT_DIR}/eshopvpn" ] && [ -z "${ESHOPVPN_BASE_URL:-}" ]; then
	cp "${SCRIPT_DIR}/eshopvpn" "${BIN_DEST}.new"
else
	fetch_asset "$BIN_ASSET" "${BIN_DEST}.new"
fi
chmod 0755 "${BIN_DEST}.new"
mv "${BIN_DEST}.new" "$BIN_DEST"
echo "[eshopvpn] Installed binary      -> ${BIN_DEST}"

# 5. Install nftables TProxy script & procd init script
fetch_asset "tproxy.sh" "$TPROXY_DEST"
chmod 0755 "$TPROXY_DEST"
echo "[eshopvpn] Installed TProxy      -> ${TPROXY_DEST}"

fetch_asset "eshopvpn.init" "$INIT_DEST"
chmod 0755 "$INIT_DEST"
echo "[eshopvpn] Installed init script -> ${INIT_DEST}"

# 6. Install UCI Configuration (/etc/config/eshopvpn) & ucitrack hook
if [ ! -f "$UCI_DEST" ]; then
	fetch_asset "eshopvpn.uci" "$UCI_DEST"
	chmod 0644 "$UCI_DEST"
elif command -v uci >/dev/null 2>&1; then
	if ! uci -q get eshopvpn.config >/dev/null 2>&1; then
		uci -q set eshopvpn.config='eshopvpn' || true
		uci -q set eshopvpn.config.enabled='1' || true
		uci -q set eshopvpn.config.port='2017' || true
		uci -q commit eshopvpn || true
	fi
fi
if [ -f /etc/config/ucitrack ] && command -v uci >/dev/null 2>&1; then
	if ! uci -q show ucitrack 2>/dev/null | grep -q "init='eshopvpn'"; then
		uci -q add ucitrack eshopvpn >/dev/null 2>&1 || true
		uci -q set ucitrack.@eshopvpn[-1].init='eshopvpn' >/dev/null 2>&1 || true
		uci -q commit ucitrack >/dev/null 2>&1 || true
	fi
fi
echo "[eshopvpn] Installed UCI config  -> ${UCI_DEST}"

# 7. Install LuCI Integration (Services -> eshopvpn) & Refresh LuCI / rpcd Cache
mkdir -p /usr/share/luci/menu.d /usr/share/rpcd/acl.d "$LUCI_VIEW_DIR"
fetch_asset "luci-app-eshopvpn.menu.json" "$LUCI_MENU_DEST"
chmod 0644 "$LUCI_MENU_DEST"
fetch_asset "luci-app-eshopvpn.acl.json" "$LUCI_ACL_DEST"
chmod 0644 "$LUCI_ACL_DEST"
fetch_asset "luci-eshopvpn-view.js" "$LUCI_VIEW_DEST"
chmod 0644 "$LUCI_VIEW_DEST"
refresh_luci_cache
echo "[eshopvpn] Installed LuCI menu   -> Services -> eshopvpn"

# 8. Enable & Start Service via OpenWrt procd
if [ -f /etc/rc.common ]; then
	"$INIT_DEST" enable >/dev/null 2>&1 || true
	"$INIT_DEST" restart
fi

# Wait up to 3 seconds for eshopvpn to write active port to /tmp/eshopvpn.port
ACTIVE_PORT="2017"
if command -v uci >/dev/null 2>&1; then
	cfg_port="$(uci -q get eshopvpn.config.port 2>/dev/null || true)"
	[ -n "$cfg_port" ] && ACTIVE_PORT="$cfg_port"
fi
i=0
while [ "$i" -lt 15 ]; do
	if [ -s "$PORT_FILE" ]; then
		ACTIVE_PORT="$(tr -d ' \n\r\t' < "$PORT_FILE")"
		break
	fi
	sleep 0.2 2>/dev/null || sleep 1
	i=$((i + 1))
done

LAN_IP="192.168.1.1"
if command -v uci >/dev/null 2>&1; then
	uci_ip="$(uci -q get network.lan.ipaddr 2>/dev/null | cut -d'/' -f1 || true)"
	[ -n "$uci_ip" ] && LAN_IP="$uci_ip"
fi

echo "============================================================"
echo "  eshopvpn installed successfully!"
echo "  Web Panel : http://${LAN_IP}:${ACTIVE_PORT}"
echo "  LuCI Menu : http://${LAN_IP}/cgi-bin/luci/admin/services/eshopvpn"
echo "  Port File : ${PORT_FILE} (Active Port: ${ACTIVE_PORT})"
echo "  Developer : @aass554411 (https://t.me/aass554411)"
echo "  Channel   : https://t.me/eshop_2"
echo "============================================================"
