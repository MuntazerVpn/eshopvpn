#!/bin/sh
# ==============================================================================
# eshopvpn Universal OpenWrt Installer (OpenWrt 22.03 / 23.05 / 24.10 / 25.x)
# Supports both `apk` (OpenWrt 25+) and `opkg`, Flash Space Guard, UCI + LuCI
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
HOTPLUG_DEST="/etc/hotplug.d/iface/99-eshopvpn"
PORT_FILE="/tmp/eshopvpn.port"

LUCI_MENU_DEST="/usr/share/luci/menu.d/luci-app-eshopvpn.json"
LUCI_ACL_DEST="/usr/share/rpcd/acl.d/luci-app-eshopvpn.json"
LUCI_VIEW_DIR="/www/luci-static/resources/view/eshopvpn"
LUCI_VIEW_DEST="${LUCI_VIEW_DIR}/index.js"

# Minimum free space required on /overlay (in KiB) before installing (~10 MiB default: ~7.5 MiB binary + >2 MiB safety buffer)
MIN_OVERLAY_FREE_KB="${ESHOPVPN_MIN_FREE_KB:-10240}"
SAFETY_HEADROOM_KB=2048

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
STAGE_DIR="/tmp/eshopvpn-stage.$$"

cleanup_stage() {
	rm -rf "$STAGE_DIR" 2>/dev/null || true
}
trap cleanup_stage EXIT INT TERM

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
		armv7l|armv7*)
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

validate_json_file() {
	jfile="$1"
	if [ ! -s "$jfile" ]; then
		echo "[eshopvpn] ERROR: JSON file '${jfile}' is missing or empty." >&2
		return 1
	fi
	first_char="$(sed -n 's/^[[:space:]]*\(.\).*/\1/p' "$jfile" | head -n 1)"
	if [ "$first_char" != "{" ]; then
		echo "[eshopvpn] ERROR: JSON file '${jfile}' does not start with a JSON object '{'." >&2
		return 1
	fi
	if command -v jsonfilter >/dev/null 2>&1; then
		if ! jsonfilter -i "$jfile" -e '@' >/dev/null 2>&1; then
			echo "[eshopvpn] ERROR: Invalid JSON syntax detected in '${jfile}' (jsonfilter)." >&2
			return 1
		fi
		return 0
	fi
	if command -v ucode >/dev/null 2>&1; then
		if ! ucode -e "let d = json(readfile('${jfile}')); if (type(d) != 'object') exit(1);" >/dev/null 2>&1; then
			echo "[eshopvpn] ERROR: Invalid JSON syntax detected in '${jfile}' (ucode)." >&2
			return 1
		fi
		return 0
	fi
	if command -v jq >/dev/null 2>&1; then
		if ! jq -e 'type == "object"' "$jfile" >/dev/null 2>&1; then
			echo "[eshopvpn] ERROR: Invalid JSON syntax detected in '${jfile}' (jq)." >&2
			return 1
		fi
		return 0
	fi
	if command -v python3 >/dev/null 2>&1; then
		if ! python3 -c "import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if isinstance(d,dict) else 1)" "$jfile" >/dev/null 2>&1; then
			echo "[eshopvpn] ERROR: Invalid JSON syntax detected in '${jfile}' (python3)." >&2
			return 1
		fi
		return 0
	fi
	return 0
}

get_target_flash_mount() {
	if [ -r /proc/mounts ] && awk '$2 == "/overlay" {found=1} END {exit !found}' /proc/mounts 2>/dev/null; then
		echo "/overlay"
		return 0
	fi
	if [ -d /overlay ] && df -k /overlay >/dev/null 2>&1; then
		ov_dev="$(df -k /overlay 2>/dev/null | awk 'NR==2 {print $1}')"
		tmp_dev="$(df -k /tmp 2>/dev/null | awk 'NR==2 {print $1}')"
		if [ -n "$ov_dev" ] && [ "$ov_dev" != "$tmp_dev" ]; then
			echo "/overlay"
			return 0
		fi
	fi
	if [ -d /usr/bin ]; then
		echo "/usr/bin"
	else
		echo "/"
	fi
}

get_mount_free_kb() {
	mnt="$1"
	df -k "$mnt" 2>/dev/null | awk 'NR > 1 && NF >= 4 { avail = $(NF - 2) } END { if (avail ~ /^[0-9]+$/) print avail }'
}

get_reclaimable_bin_kb() {
	if [ -f "/overlay/upper${BIN_DEST}" ]; then
		du -k "/overlay/upper${BIN_DEST}" 2>/dev/null | awk '{print $1}'
	elif [ -f "$BIN_DEST" ] && [ ! -d /rom ]; then
		du -k "$BIN_DEST" 2>/dev/null | awk '{print $1}'
	else
		echo "0"
	fi
}

check_flash_space() {
	required_kb="$1"
	phase_label="$2"
	flash_mnt="$(get_target_flash_mount)"
	free_kb="$(get_mount_free_kb "$flash_mnt" || true)"
	case "$free_kb" in
		''|*[!0-9]*)
			return 0
			;;
	esac
	reclaim_kb="$(get_reclaimable_bin_kb || true)"
	case "$reclaim_kb" in
		''|*[!0-9]*) reclaim_kb=0 ;;
	esac
	effective_free_kb=$((free_kb + reclaim_kb))
	if [ "$effective_free_kb" -lt "$required_kb" ]; then
		echo "[eshopvpn] ERROR: Insufficient flash space on ${flash_mnt} (${phase_label})!" >&2
		echo "           Available: ${free_kb} KiB (+${reclaim_kb} KiB reclaimable) | Required: >= ${required_kb} KiB" >&2
		echo "           Aborting safely so /overlay never fills to 100% or freezes OpenWrt/LuCI." >&2
		exit 1
	fi
	echo "[eshopvpn] Flash space check OK on ${flash_mnt}: ${free_kb} KiB free (required >= ${required_kb} KiB)"
}

is_eshopvpn_running() {
	if command -v pidof >/dev/null 2>&1 && pidof eshopvpn >/dev/null 2>&1; then
		return 0
	fi
	for pid_dir in /proc/[0-9]*; do
		[ -r "${pid_dir}/cmdline" ] || continue
		pid="${pid_dir#/proc/}"
		[ "$pid" = "$$" ] && continue
		cmdline="$(tr '\000' ' ' < "${pid_dir}/cmdline" 2>/dev/null || true)"
		case "$cmdline" in
			*"$BIN_DEST"*|eshopvpn\ *)
				return 0
				;;
		esac
	done
	return 1
}

verify_mandatory_deps() {
	missing_bins=""
	for req_bin in xray nft ip; do
		if ! command -v "$req_bin" >/dev/null 2>&1; then
			missing_bins="${missing_bins} ${req_bin}"
		fi
	done
	if [ -n "$missing_bins" ]; then
		echo "[eshopvpn] ERROR: Required dependency binaries are missing:${missing_bins}" >&2
		echo "           Please verify router internet access and install: ${REQ_PKGS}" >&2
		exit 1
	fi
	if ! ip -4 rule show >/dev/null 2>&1; then
		echo "[eshopvpn] ERROR: 'ip -4 rule show' is not supported by installed 'ip' utility (please install 'ip-full')." >&2
		exit 1
	fi
}

refresh_luci_cache() {
	# Validate installed JSON files before restarting rpcd/uhttpd so malformed JSON never crashes LuCI
	if [ -f "$LUCI_MENU_DEST" ] && ! validate_json_file "$LUCI_MENU_DEST"; then
		echo "[eshopvpn] ERROR: Removing invalid LuCI menu JSON ${LUCI_MENU_DEST} to protect LuCI" >&2
		rm -f "$LUCI_MENU_DEST"
		exit 1
	fi
	if [ -f "$LUCI_ACL_DEST" ] && ! validate_json_file "$LUCI_ACL_DEST"; then
		echo "[eshopvpn] ERROR: Removing invalid rpcd ACL JSON ${LUCI_ACL_DEST} to protect rpcd" >&2
		rm -f "$LUCI_ACL_DEST"
		exit 1
	fi

	rm -rf /tmp/luci-indexcache /tmp/luci-indexcache* /tmp/luci-modulecache/ 2>/dev/null || true

	if [ -x /etc/init.d/rpcd ]; then
		/etc/init.d/rpcd reload >/dev/null 2>&1 || /etc/init.d/rpcd restart >/dev/null 2>&1 || true
	fi
	if [ -x /etc/init.d/uhttpd ]; then
		/etc/init.d/uhttpd reload >/dev/null 2>&1 || true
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
	rm -f /etc/rc.d/S*eshopvpn /etc/rc.d/K*eshopvpn 2>/dev/null || true
	rm -f "$INIT_DEST" "$BIN_DEST" "$TPROXY_DEST" "$HOTPLUG_DEST" "$PORT_FILE" "$UCI_DEST"
	rm -f "$LUCI_MENU_DEST" "$LUCI_ACL_DEST" "$LUCI_VIEW_DEST"
	rmdir "$LUCI_VIEW_DIR" 2>/dev/null || true
	rm -rf /tmp/eshopvpn

	if [ -f /etc/config/ucitrack ] && command -v uci >/dev/null 2>&1; then
		while uci -q delete ucitrack.@eshopvpn[0] >/dev/null 2>&1; do :; done
		uci -q commit ucitrack >/dev/null 2>&1 || true
	fi

	refresh_luci_cache
	echo "[eshopvpn] Removed binary, service scripts, hotplug hook, ucitrack entry, and LuCI menu. (Nodes preserved in ${CONF_DIR}/data.json)"
	exit 0
}

if [ "$(id -u)" != "0" ]; then
	echo "[eshopvpn] ERROR: Please run install.sh as root on your OpenWrt router." >&2
	exit 1
fi

if [ "${1:-}" = "--uninstall" ] || [ "${1:-}" = "uninstall" ]; then
	uninstall_eshopvpn
fi

print_banner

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

# 0. Pre-install /overlay flash space check BEFORE installing packages or writing binaries
PREFLIGHT_REQ_KB="$MIN_OVERLAY_FREE_KB"
if ! command -v xray >/dev/null 2>&1 && [ ! -x /usr/bin/xray ]; then
	# xray-core is not yet installed; ensure enough space for both xray-core and eshopvpn unless overridden
	if [ -z "${ESHOPVPN_MIN_FREE_KB:-}" ]; then
		PREFLIGHT_REQ_KB=18432
	fi
fi
check_flash_space "$PREFLIGHT_REQ_KB" "pre-install check"

# 1. Auto-detect OpenWrt package manager (`apk` on OpenWrt 25+ vs `opkg` on 22.03-24.10)
REQ_PKGS="xray-core kmod-nft-tproxy kmod-nft-socket ip-full ca-bundle"
OPT_KMODS="kmod-nft-fib"
PKG_MGR=""
if command -v apk >/dev/null 2>&1; then
	PKG_MGR="apk"
	echo "[eshopvpn] Detected OpenWrt 25+ 'apk' package manager — installing dependencies..."
	apk update || echo "[eshopvpn] WARN: apk update reported warnings; continuing..."
	if ! apk add $REQ_PKGS; then
		echo "[eshopvpn] WARN: batch 'apk add' failed; retrying required packages individually..."
		for pkg in $REQ_PKGS; do
			apk add "$pkg" || echo "[eshopvpn] WARN: 'apk add ${pkg}' did not succeed (checking runtime availability next)..."
		done
	fi
	for opt_pkg in $OPT_KMODS; do
		apk add "$opt_pkg" >/dev/null 2>&1 || true
	done
elif command -v opkg >/dev/null 2>&1; then
	PKG_MGR="opkg"
	echo "[eshopvpn] Detected OpenWrt 'opkg' package manager — installing dependencies..."
	opkg update || echo "[eshopvpn] WARN: opkg update reported warnings; continuing..."
	if ! opkg install $REQ_PKGS; then
		echo "[eshopvpn] WARN: batch 'opkg install' failed; retrying required packages individually..."
		for pkg in $REQ_PKGS; do
			opkg install "$pkg" || echo "[eshopvpn] WARN: 'opkg install ${pkg}' did not succeed (checking runtime availability next)..."
		done
	fi
	for opt_pkg in $OPT_KMODS; do
		opkg install "$opt_pkg" >/dev/null 2>&1 || true
	done
fi

# Immediately load nftables TProxy, Socket & FIB kernel modules so nft never hits missing module errors
if command -v kmodloader >/dev/null 2>&1; then
	kmodloader >/dev/null 2>&1 || true
fi
if command -v modprobe >/dev/null 2>&1; then
	modprobe nft_tproxy >/dev/null 2>&1 || true
	modprobe nft_socket >/dev/null 2>&1 || true
	modprobe nft_fib >/dev/null 2>&1 || true
	modprobe nft_fib_inet >/dev/null 2>&1 || true
fi

# Strictly verify mandatory runtime dependencies (`xray`, `nft`, `ip` + `ip rule`)
verify_mandatory_deps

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
		if grep -q "^[[:space:]]*net\.core\.default_qdisc[[:space:]]*=" /etc/sysctl.conf 2>/dev/null; then
			sed -i 's/^[[:space:]]*net\.core\.default_qdisc[[:space:]]*=.*/net.core.default_qdisc=fq_codel/' /etc/sysctl.conf 2>/dev/null || true
		else
			echo "net.core.default_qdisc=fq_codel" >> /etc/sysctl.conf
		fi
		if grep -q "^[[:space:]]*net\.ipv4\.tcp_congestion_control[[:space:]]*=" /etc/sysctl.conf 2>/dev/null; then
			sed -i 's/^[[:space:]]*net\.ipv4\.tcp_congestion_control[[:space:]]*=.*/net.ipv4.tcp_congestion_control=bbr/' /etc/sysctl.conf 2>/dev/null || true
		else
			echo "net.ipv4.tcp_congestion_control=bbr" >> /etc/sysctl.conf
		fi
		sysctl -p >/dev/null 2>&1 || true
		sysctl -w net.core.default_qdisc=fq_codel >/dev/null 2>&1 || true
		sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1 || true
		active_cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || true)"
		if [ "$active_cc" = "bbr" ]; then
			echo "[eshopvpn] Enabled TCP BBR congestion control (fq_codel + bbr)"
		fi
	fi
fi

# 3. Multi-Core Packet Steering (opt-in on OpenWrt 25+ where kernel IRQ affinity is pre-tuned)
CPU_CORES="1"
if [ -r /proc/cpuinfo ]; then
	detected_cores="$(grep -c '^processor' /proc/cpuinfo 2>/dev/null || true)"
	if [ -n "$detected_cores" ] && [ "$detected_cores" -gt 0 ] 2>/dev/null; then
		CPU_CORES="$detected_cores"
	fi
fi
if [ "$CPU_CORES" -gt 1 ] 2>/dev/null && command -v uci >/dev/null 2>&1; then
	if [ "$PKG_MGR" != "apk" ] || [ "${ESHOPVPN_ENABLE_PACKET_STEERING:-0}" = "1" ]; then
		uci -q get network.globals >/dev/null 2>&1 || uci -q set network.globals='globals' || true
		if uci -q set network.globals.packet_steering='1' && uci -q commit network; then
			/etc/init.d/packet_steering restart 2>/dev/null || true
			echo "[eshopvpn] Enabled Packet Steering across ${CPU_CORES} CPU cores"
		fi
	fi
fi

mkdir -p "$STAGE_DIR"
chmod 700 "$STAGE_DIR"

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
			if uclient-fetch -q -O "$dest_path" "$url" && [ -s "$dest_path" ]; then
				return 0
			fi
		elif command -v wget >/dev/null 2>&1; then
			if wget -q -O "$dest_path" "$url" && [ -s "$dest_path" ]; then
				return 0
			fi
		elif command -v curl >/dev/null 2>&1; then
			if curl -fsSL -o "$dest_path" "$url" && [ -s "$dest_path" ]; then
				return 0
			fi
		fi
		rm -f "$dest_path" 2>/dev/null || true
	fi

	echo "[eshopvpn] ERROR: Could not find '${src_name}' locally or download from ${base_url}." >&2
	exit 1
}

# 4. Stage all assets in /tmp (RAM tmpfs) and validate syntax & flash space BEFORE writing to /overlay
BIN_ASSET="eshopvpn-linux-${ARCH}"
STAGED_BIN="${STAGE_DIR}/${BIN_ASSET}"
if [ ! -f "${SCRIPT_DIR}/${BIN_ASSET}" ] && [ ! -f "${SCRIPT_DIR}/dist/${BIN_ASSET}" ] && [ -f "${SCRIPT_DIR}/eshopvpn" ] && [ -z "${ESHOPVPN_BASE_URL:-}" ]; then
	cp "${SCRIPT_DIR}/eshopvpn" "$STAGED_BIN"
else
	fetch_asset "$BIN_ASSET" "$STAGED_BIN"
fi

if [ ! -s "$STAGED_BIN" ]; then
	echo "[eshopvpn] ERROR: Staged binary '${STAGED_BIN}' is empty." >&2
	exit 1
fi
if command -v od >/dev/null 2>&1; then
	elf_magic="$(od -An -t x1 -N 4 "$STAGED_BIN" 2>/dev/null | tr -d ' \n\r\t')"
	if [ "$elf_magic" != "7f454c46" ]; then
		echo "[eshopvpn] ERROR: Downloaded binary is not a valid ELF executable (got header '${elf_magic}')." >&2
		exit 1
	fi
fi

STAGED_TPROXY="${STAGE_DIR}/tproxy.sh"
STAGED_INIT="${STAGE_DIR}/eshopvpn.init"
STAGED_HOTPLUG="${STAGE_DIR}/eshopvpn.hotplug"
STAGED_UCI="${STAGE_DIR}/eshopvpn.uci"
STAGED_MENU="${STAGE_DIR}/luci-app-eshopvpn.menu.json"
STAGED_ACL="${STAGE_DIR}/luci-app-eshopvpn.acl.json"
STAGED_VIEW="${STAGE_DIR}/luci-eshopvpn-view.js"

fetch_asset "tproxy.sh" "$STAGED_TPROXY"
fetch_asset "eshopvpn.init" "$STAGED_INIT"
fetch_asset "eshopvpn.hotplug" "$STAGED_HOTPLUG"
fetch_asset "eshopvpn.uci" "$STAGED_UCI"
fetch_asset "luci-app-eshopvpn.menu.json" "$STAGED_MENU"
fetch_asset "luci-app-eshopvpn.acl.json" "$STAGED_ACL"
fetch_asset "luci-eshopvpn-view.js" "$STAGED_VIEW"

# Validate shell scripts and LuCI JSON files BEFORE touching /etc or /usr/share
sh -n "$STAGED_TPROXY"
sh -n "$STAGED_INIT"
sh -n "$STAGED_HOTPLUG"
validate_json_file "$STAGED_MENU"
validate_json_file "$STAGED_ACL"

# Verify exact binary size + safety headroom fits on /overlay after package installation
BIN_SIZE_KB="$(du -k "$STAGED_BIN" 2>/dev/null | awk '{print $1}')"
case "$BIN_SIZE_KB" in
	''|*[!0-9]*) BIN_SIZE_KB=8192 ;;
esac
EXACT_REQ_KB=$((BIN_SIZE_KB + SAFETY_HEADROOM_KB))
check_flash_space "$EXACT_REQ_KB" "binary extraction check"

# Stop running service cleanly before replacing binary
if [ -x "$INIT_DEST" ]; then
	"$INIT_DEST" stop >/dev/null 2>&1 || true
fi
if [ -x "$TPROXY_DEST" ]; then
	"$TPROXY_DEST" stop >/dev/null 2>&1 || true
fi

mkdir -p "$CONF_DIR" /tmp/eshopvpn /etc/config /etc/hotplug.d/iface
chmod 700 "$CONF_DIR" /tmp/eshopvpn

# Remove previous /usr/bin/eshopvpn first so upgrade never requires 2x binary space on /overlay
rm -f "$BIN_DEST" "${BIN_DEST}.new" 2>/dev/null || true
cp "$STAGED_BIN" "${BIN_DEST}.new"
chmod 0755 "${BIN_DEST}.new"
mv "${BIN_DEST}.new" "$BIN_DEST"
echo "[eshopvpn] Installed binary      -> ${BIN_DEST}"

# 5. Install nftables TProxy script, procd init script, & WAN hotplug refresh hook
cp "$STAGED_TPROXY" "$TPROXY_DEST"
chmod 0755 "$TPROXY_DEST"
echo "[eshopvpn] Installed TProxy      -> ${TPROXY_DEST}"

cp "$STAGED_INIT" "$INIT_DEST"
chmod 0755 "$INIT_DEST"
echo "[eshopvpn] Installed init script -> ${INIT_DEST}"

cp "$STAGED_HOTPLUG" "$HOTPLUG_DEST"
chmod 0755 "$HOTPLUG_DEST"
echo "[eshopvpn] Installed hotplug     -> ${HOTPLUG_DEST}"

# 6. Install UCI Configuration (/etc/config/eshopvpn) & ucitrack hook
if [ ! -f "$UCI_DEST" ]; then
	cp "$STAGED_UCI" "$UCI_DEST"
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

# 7. Install Validated LuCI Integration (Services -> eshopvpn) & Refresh LuCI / rpcd Cache
mkdir -p /usr/share/luci/menu.d /usr/share/rpcd/acl.d "$LUCI_VIEW_DIR"
cp "$STAGED_MENU" "${LUCI_MENU_DEST}.tmp"
chmod 0644 "${LUCI_MENU_DEST}.tmp"
mv "${LUCI_MENU_DEST}.tmp" "$LUCI_MENU_DEST"

cp "$STAGED_ACL" "${LUCI_ACL_DEST}.tmp"
chmod 0644 "${LUCI_ACL_DEST}.tmp"
mv "${LUCI_ACL_DEST}.tmp" "$LUCI_ACL_DEST"

cp "$STAGED_VIEW" "${LUCI_VIEW_DEST}.tmp"
chmod 0644 "${LUCI_VIEW_DEST}.tmp"
mv "${LUCI_VIEW_DEST}.tmp" "$LUCI_VIEW_DEST"

cleanup_stage
refresh_luci_cache
echo "[eshopvpn] Installed LuCI menu   -> Services -> eshopvpn"

# 8. Enable & Start Service via OpenWrt procd
ACTIVE_PORT="2017"
if command -v uci >/dev/null 2>&1; then
	cfg_port="$(uci -q get eshopvpn.config.port 2>/dev/null || true)"
	[ -n "$cfg_port" ] && ACTIVE_PORT="$cfg_port"
fi

if [ -f /etc/rc.common ]; then
	rm -f "$PORT_FILE" 2>/dev/null || true
	"$INIT_DEST" enable >/dev/null 2>&1 || true
	"$INIT_DEST" restart

	# Wait up to 5 seconds using integer sleep (BusyBox compatible) for active port file & running process
	started_ok=0
	i=0
	while [ "$i" -lt 5 ]; do
		if [ -s "$PORT_FILE" ] && is_eshopvpn_running; then
			ACTIVE_PORT="$(tr -d ' \n\r\t' < "$PORT_FILE")"
			started_ok=1
			break
		fi
		sleep 1
		i=$((i + 1))
	done
	if [ "$started_ok" -ne 1 ] && [ -s "$PORT_FILE" ] && is_eshopvpn_running; then
		ACTIVE_PORT="$(tr -d ' \n\r\t' < "$PORT_FILE")"
		started_ok=1
	fi
	if [ "$started_ok" -ne 1 ]; then
		uci_enabled="1"
		if command -v uci >/dev/null 2>&1; then
			uci_enabled="$(uci -q get eshopvpn.config.enabled 2>/dev/null || echo 1)"
		fi
		if [ "$uci_enabled" != "0" ]; then
			echo "[eshopvpn] ERROR: eshopvpn service did not start within 5s (check 'logread -e eshopvpn')." >&2
			exit 1
		fi
	fi
fi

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
