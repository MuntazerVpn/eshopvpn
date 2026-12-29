#!/bin/sh
# ==============================================================================
# eshopvpn Universal OpenWrt Installer & Architecture Auto-Detector
# Developer: @aass554411 (https://t.me/aass554411)
# Channel:   https://t.me/eshop_2
#
# Usage on OpenWrt router:
#   sh install.sh              # Install / Upgrade eshopvpn
#   sh install.sh --uninstall  # Stop and cleanly remove eshopvpn
#
# Optional remote download URL override:
#   ESHOPVPN_BASE_URL="https://example.com/releases/latest" sh install.sh
# ==============================================================================

set -eu

BIN_DEST="/usr/bin/eshopvpn"
INIT_DEST="/etc/init.d/eshopvpn"
CONF_DIR="/etc/eshopvpn"
TPROXY_DEST="${CONF_DIR}/tproxy.sh"
PORT_FILE="/tmp/eshopvpn.port"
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
			# Check /etc/openwrt_release DISTRIB_ARCH first, then ELF endianness byte 5 of /bin/sh (1=LE, 2=BE).
			if [ -f /etc/openwrt_release ] && grep -qi "mipsel" /etc/openwrt_release 2>/dev/null; then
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
	rm -f "$INIT_DEST" "$BIN_DEST" "$TPROXY_DEST" "$PORT_FILE"
	rm -rf /tmp/eshopvpn
	echo "[eshopvpn] Removed binary and service scripts. (Config preserved in ${CONF_DIR}/data.json)"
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

# 1. Install missing OpenWrt dependencies if opkg / apk is present
if command -v opkg >/dev/null 2>&1; then
	MISSING_PKGS=""
	command -v xray >/dev/null 2>&1 || MISSING_PKGS="$MISSING_PKGS xray-core"
	[ -f /etc/ssl/certs/ca-certificates.crt ] || MISSING_PKGS="$MISSING_PKGS ca-bundle"
	ip rule show >/dev/null 2>&1 || MISSING_PKGS="$MISSING_PKGS ip-full"
	if ! lsmod 2>/dev/null | grep -q "nft_tproxy" && ! [ -d /sys/module/nft_tproxy ]; then
		MISSING_PKGS="$MISSING_PKGS kmod-nft-tproxy kmod-nft-socket"
	fi
	if [ -n "$MISSING_PKGS" ]; then
		echo "[eshopvpn] Installing OpenWrt packages:${MISSING_PKGS}"
		opkg update && opkg install $MISSING_PKGS || echo "[eshopvpn] WARN: opkg install had warnings; continuing..."
	fi
fi

fetch_asset() {
	src_name="$1"
	dest_path="$2"

	for candidate in \
		"${SCRIPT_DIR}/${src_name}" \
		"${SCRIPT_DIR}/dist/${src_name}" \
		"${SCRIPT_DIR}/scripts/${src_name}"; do
		if [ -f "$candidate" ]; then
			cp "$candidate" "$dest_path"
			return 0
		fi
	done

	base_url="${ESHOPVPN_BASE_URL:-https://github.com/MuntazerVpn/eshopvpn/releases/latest/download}"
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

mkdir -p "$CONF_DIR" /tmp/eshopvpn
chmod 700 "$CONF_DIR" /tmp/eshopvpn

# 2. Install architecture-matched static binary
BIN_ASSET="eshopvpn-linux-${ARCH}"
if [ ! -f "${SCRIPT_DIR}/${BIN_ASSET}" ] && [ ! -f "${SCRIPT_DIR}/dist/${BIN_ASSET}" ] && [ -f "${SCRIPT_DIR}/eshopvpn" ] && [ -z "${ESHOPVPN_BASE_URL:-}" ]; then
	cp "${SCRIPT_DIR}/eshopvpn" "${BIN_DEST}.new"
else
	fetch_asset "$BIN_ASSET" "${BIN_DEST}.new"
fi
chmod 0755 "${BIN_DEST}.new"
mv "${BIN_DEST}.new" "$BIN_DEST"
echo "[eshopvpn] Installed binary      -> ${BIN_DEST}"

# 3. Install nftables TProxy script & procd init script
fetch_asset "tproxy.sh" "$TPROXY_DEST"
chmod 0755 "$TPROXY_DEST"
echo "[eshopvpn] Installed TProxy      -> ${TPROXY_DEST}"

fetch_asset "eshopvpn.init" "$INIT_DEST"
chmod 0755 "$INIT_DEST"
echo "[eshopvpn] Installed init script -> ${INIT_DEST}"

# 4. Enable & Start Service via OpenWrt procd
if [ -f /etc/rc.common ]; then
	"$INIT_DEST" enable >/dev/null 2>&1 || true
	"$INIT_DEST" restart
fi

# Wait up to 3 seconds for eshopvpn to write active port to /tmp/eshopvpn.port
ACTIVE_PORT="2017"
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
echo "  Port File : ${PORT_FILE} (Active Port: ${ACTIVE_PORT})"
echo "  Developer : @aass554411 (https://t.me/aass554411)"
echo "  Channel   : https://t.me/eshop_2"
echo "============================================================"
