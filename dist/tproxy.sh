#!/bin/sh
# ==============================================================================
# eshopvpn Native nftables Transparent Proxy Script (OpenWrt 22.03+ / 25.x / fw4)
# Developer: @aass554411 (https://t.me/aass554411)
# Channel:   https://t.me/eshop_2
#
# Zero-copy kernel TProxy (no TUN user-space packet copy overhead).
# Required OpenWrt packages:
#   opkg: opkg update && opkg install xray-core kmod-nft-tproxy kmod-nft-socket kmod-nft-fib ip-full ca-bundle
#   apk : apk update  && apk add xray-core kmod-nft-tproxy kmod-nft-socket kmod-nft-fib ip-full ca-bundle
# ==============================================================================

set -u

TPROXY_PORT="${TPROXY_PORT:-12345}"
# SO_MARK stamped on Xray-core egress sockets (must match settings.fwmark in eshopvpn)
XRAY_MARK="${XRAY_MARK:-255}"
# Kernel routing fwmark used to steer intercepted packets into local TProxy socket via table 100
FWMARK="${FWMARK:-1}"
ROUTE_TABLE="${ROUTE_TABLE:-100}"
ROUTE_TABLE_HEX="64"
# Explicit rule priority > 0 so kernel rule `0: from all lookup local` always wins first
ROUTE_PREF="${ROUTE_PREF:-100}"
# Active eshopvpn Web UI port (2017 default, or runtime port from /tmp/eshopvpn.port)
PANEL_PORT="${PANEL_PORT:-2017}"
PORT_FILE="${PORT_FILE:-/tmp/eshopvpn.port}"
# Set ENABLE_IPV6=1 to transparently proxy LAN IPv6 TCP/UDP in addition to IPv4
ENABLE_IPV6="${ENABLE_IPV6:-0}"
# Set BLOCK_IPV6=1 (default when ENABLE_IPV6=0) to reject/block WAN IPv6 leaks & eliminate iOS/Android IPv6 fallback lag
BLOCK_IPV6="${BLOCK_IPV6:-1}"
# Set BLOCK_QUIC=1 to drop external UDP/443 QUIC; default 0 preserves WhatsApp VoIP UDP/443 media relay & WireGuard
BLOCK_QUIC="${BLOCK_QUIC:-0}"
# Default 0: cleanly bypass router-originated traffic and only intercept LAN client traffic
PROXY_ROUTER_SELF="${PROXY_ROUTER_SELF:-0}"

NFT_TABLE="eshopvpn"

normalize_uint() {
	val="${1:-0}"
	case "$val" in
		0x*|0X*)
			printf '%d' "$val" 2>/dev/null || echo 0
			;;
		''|*[!0-9]*)
			echo 0
			;;
		*)
			echo "$val"
			;;
	esac
}

resolve_marks_and_ports() {
	xray_m="$(normalize_uint "$XRAY_MARK")"
	[ "$xray_m" -le 0 ] && xray_m=255
	XRAY_MARK="$xray_m"

	fw_m="$(normalize_uint "$FWMARK")"
	[ "$fw_m" -le 0 ] && fw_m=1
	# Prevent infinite kernel routing loop if XRAY_MARK and FWMARK were configured to the same value
	if [ "$fw_m" -eq "$xray_m" ]; then
		if [ "$xray_m" -eq 1 ]; then
			fw_m=254
		else
			fw_m=1
		fi
	fi
	FWMARK="$fw_m"

	rt_num="$(normalize_uint "$ROUTE_TABLE")"
	[ "$rt_num" -le 0 ] && rt_num=100
	ROUTE_TABLE="$rt_num"
	ROUTE_TABLE_HEX="$(printf '%x' "$ROUTE_TABLE" 2>/dev/null || echo 64)"

	if [ -s "$PORT_FILE" ]; then
		pf_port="$(tr -d ' \n\r\t' < "$PORT_FILE" 2>/dev/null || true)"
		case "$pf_port" in
			''|*[!0-9]*) ;;
			*)
				if [ "$pf_port" -ge 1 ] && [ "$pf_port" -le 65535 ]; then
					PANEL_PORT="$pf_port"
				fi
				;;
		esac
	elif command -v uci >/dev/null 2>&1; then
		uci_port="$(uci -q get eshopvpn.config.port 2>/dev/null || true)"
		case "$uci_port" in
			''|*[!0-9]*) ;;
			*)
				if [ "$uci_port" -ge 1 ] && [ "$uci_port" -le 65535 ]; then
					PANEL_PORT="$uci_port"
				fi
				;;
		esac
	fi

	MGMT_PORTS="22, 80, 443, 2017"
	case "$PANEL_PORT" in
		''|*[!0-9]*|22|80|443|2017) ;;
		*)
			if [ "$PANEL_PORT" -ge 1 ] && [ "$PANEL_PORT" -le 65535 ]; then
				MGMT_PORTS="22, 80, 443, 2017, ${PANEL_PORT}"
			fi
			;;
	esac
}

collect_local_v4_elements() {
	ip -4 -o addr show 2>/dev/null | awk '
	BEGIN {
		seen["127.0.0.1"] = 1
		out = "127.0.0.1"
	}
	{
		for (i = 1; i <= NF; i++) {
			if ($i == "inet" && (i + 1) <= NF) {
				addr = $(i + 1)
				sub(/\/.*/, "", addr)
				if (addr ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && !(addr in seen)) {
					seen[addr] = 1
					out = out ", " addr
				}
			}
		}
	}
	END { print out }
	'
}

collect_local_v6_elements() {
	ip -6 -o addr show 2>/dev/null | awk '
	BEGIN {
		seen["::1"] = 1
		out = "::1"
	}
	{
		for (i = 1; i <= NF; i++) {
			if ($i == "inet6" && (i + 1) <= NF) {
				addr = $(i + 1)
				sub(/\/.*/, "", addr)
				sub(/%.*/, "", addr)
				if (addr ~ /^[0-9a-fA-F:]+$/ && addr ~ /:/ && !(addr in seen)) {
					seen[addr] = 1
					out = out ", " addr
				}
			}
		}
	}
	END { print out }
	'
}

# Detect LAN interfaces to strictly scope TProxy interception when kmod-nft-fib is absent (use_fib=0).
collect_lan_ifaces() {
	{
		if command -v uci >/dev/null 2>&1; then
			ldev="$(uci -q get network.lan.device 2>/dev/null || uci -q get network.lan.ifname 2>/dev/null || true)"
			for d in $ldev; do
				echo "$d"
			done
		fi
		[ -d /sys/class/net/br-lan ] && echo "br-lan"
	} | awk '
	/^[a-zA-Z0-9_.:-]+$/ {
		if ($1 != "lo" && !($1 in seen)) {
			seen[$1] = 1
			out = (out == "" ? "\"" $1 "\"" : out ", \"" $1 "\"")
		}
	}
	END { print out }
	'
}

# Detect dedicated WAN egress interfaces (excluding any LAN interface so one-arm / side-router setups stay intact)
# used as an additional safeguard when kmod-nft-fib is absent (use_fib=0).
collect_wan_ifaces() {
	lan_csv="${1:-}"
	{
		ip -4 route show default 2>/dev/null
		ip -6 route show default 2>/dev/null
		if command -v uci >/dev/null 2>&1; then
			for wsec in wan wan6 wwan modem; do
				wdev="$(uci -q get "network.${wsec}.device" 2>/dev/null || uci -q get "network.${wsec}.ifname" 2>/dev/null || true)"
				[ -n "$wdev" ] && echo "dev $wdev"
			done
		fi
	} | awk -v lan_raw="$lan_csv" '
	BEGIN {
		gsub(/"/, "", lan_raw)
		gsub(/ /, "", lan_raw)
		n = split(lan_raw, arr, ",")
		for (k = 1; k <= n; k++) {
			if (arr[k] != "") is_lan[arr[k]] = 1
		}
		is_lan["br-lan"] = 1
		is_lan["lo"] = 1
	}
	{
		for (i = 1; i <= NF; i++) {
			if ($i == "dev" && (i + 1) <= NF) {
				iface = $(i + 1)
				if (iface ~ /^[a-zA-Z0-9_.:-]+$/ && !(iface in is_lan) && !(iface in seen)) {
					seen[iface] = 1
					out = (out == "" ? "\"" iface "\"" : out ", \"" iface "\"")
				}
			}
		}
	}
	END { print out }
	'
}

load_kmods() {
	if command -v kmodloader >/dev/null 2>&1; then
		if [ ! -d /sys/module/nft_tproxy ] || [ ! -d /sys/module/nft_socket ]; then
			kmodloader >/dev/null 2>&1 || true
		fi
	fi
	if command -v modprobe >/dev/null 2>&1; then
		modprobe nft_tproxy >/dev/null 2>&1 || true
		modprobe nft_socket >/dev/null 2>&1 || true
		modprobe nft_fib >/dev/null 2>&1 || true
		modprobe nft_fib_inet >/dev/null 2>&1 || true
		modprobe nft_fib_ipv4 >/dev/null 2>&1 || true
		modprobe nft_fib_ipv6 >/dev/null 2>&1 || true
		modprobe nft_reject >/dev/null 2>&1 || true
		modprobe nft_reject_inet >/dev/null 2>&1 || true
	fi
}

check_deps() {
	for bin in nft ip; do
		if ! command -v "$bin" >/dev/null 2>&1; then
			echo "[eshopvpn-tproxy] ERROR: required binary '$bin' not found" >&2
			exit 1
		fi
	done
	load_kmods
}

cleanup_rules() {
	# 1. Delete isolated nftables table (leaves OpenWrt fw4 table untouched)
	if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
		nft delete table inet "$NFT_TABLE" >/dev/null 2>&1 || true
	fi

	# 2. Clean IPv4 policy routing rule & local delivery route (bounded loop prevents hangs)
	i=0
	while [ "$i" -lt 16 ] && ip -4 rule show 2>/dev/null | grep -Eq "lookup (${ROUTE_TABLE}|0x0*${ROUTE_TABLE_HEX})([[:space:]]|$)"; do
		ip -4 rule del table "$ROUTE_TABLE" 2>/dev/null || \
		ip -4 rule del fwmark "$FWMARK" table "$ROUTE_TABLE" 2>/dev/null || break
		i=$((i + 1))
	done
	ip -4 route flush table "$ROUTE_TABLE" 2>/dev/null || true

	# 3. Clean IPv6 policy routing rule & local delivery route if present
	i=0
	while [ "$i" -lt 16 ] && ip -6 rule show 2>/dev/null | grep -Eq "lookup (${ROUTE_TABLE}|0x0*${ROUTE_TABLE_HEX})([[:space:]]|$)"; do
		ip -6 rule del table "$ROUTE_TABLE" 2>/dev/null || \
		ip -6 rule del fwmark "$FWMARK" table "$ROUTE_TABLE" 2>/dev/null || break
		i=$((i + 1))
	done
	ip -6 route flush table "$ROUTE_TABLE" 2>/dev/null || true
}

apply_nft_ruleset() {
	v6_block_mode="$1"
	use_fib="${2:-1}"

	FIB_PREROUTING_RULES=""
	FIB_FORWARD_RULE=""
	FIB_OUTPUT_RULE=""
	IFACE_FALLBACK_RULES=""

	if [ "$use_fib" = "1" ]; then
		FIB_PREROUTING_RULES="
		fib daddr type local tcp dport { $MGMT_PORTS } return
		fib daddr type local udp dport { $MGMT_PORTS } return
		fib saddr type local tcp sport { $MGMT_PORTS } return
		fib saddr type local udp sport { $MGMT_PORTS } return
		fib daddr type { local, broadcast, multicast, anycast } return"
		FIB_FORWARD_RULE="fib daddr type { local, broadcast, multicast, anycast } return"
		FIB_OUTPUT_RULE="fib daddr type { local, broadcast, multicast, anycast } return"
	else
		# When kmod-nft-fib is absent, bypass dedicated WAN ingress interfaces and restrict interception
		# to LAN interfaces (plus marked lo) so WAN reply packets after PPPoE/DHCP renewal never loop.
		if [ -n "$WAN_IFACE_ELEMENTS" ]; then
			IFACE_FALLBACK_RULES="iifname { $WAN_IFACE_ELEMENTS } return"
		fi
		if [ -n "$LAN_IFACE_ELEMENTS" ]; then
			IFACE_FALLBACK_RULES="${IFACE_FALLBACK_RULES}
		iifname != { \"lo\", $LAN_IFACE_ELEMENTS } return"
		fi
	fi

	QUIC_RULE="# QUIC (UDP 443) allowed by default (BLOCK_QUIC=0) to preserve WhatsApp VoIP calls & UDP/443 media"
	if [ "$BLOCK_QUIC" = "1" ]; then
		QUIC_RULE="udp dport 443 drop"
	fi

	FORWARD_CHAIN=""
	if [ "$ENABLE_IPV6" != "1" ] && [ "$BLOCK_IPV6" = "1" ]; then
		if [ "$v6_block_mode" = "reject" ]; then
			FORWARD_CHAIN="
	chain forward {
		type filter hook forward priority filter - 5; policy accept;
		ip6 daddr @local_addr_v6 return
		ip6 daddr @reserved_v6 return
		$FIB_FORWARD_RULE
		meta nfproto ipv6 meta l4proto tcp reject with tcp reset
		meta nfproto ipv6 reject
	}"
		else
			FORWARD_CHAIN="
	chain forward {
		type filter hook forward priority filter - 5; policy accept;
		ip6 daddr @local_addr_v6 return
		ip6 daddr @reserved_v6 return
		$FIB_FORWARD_RULE
		meta nfproto ipv6 drop
	}"
		fi
	fi

	OUTPUT_CHAIN=""
	if [ "$PROXY_ROUTER_SELF" = "1" ]; then
		OUTPUT_CHAIN="
	chain output {
		type route hook output priority mangle; policy accept;
		meta mark $XRAY_MARK return
		oifname \"lo\" return
		ip daddr 127.0.0.0/8 return
		ip6 daddr ::1/128 return
		tcp sport { $MGMT_PORTS } return
		udp sport { $MGMT_PORTS } return
		ip daddr @local_addr_v4 return
		ip6 daddr @local_addr_v6 return
		$FIB_OUTPUT_RULE
		ip daddr @reserved_v4 return
		ip6 daddr @reserved_v6 return
		udp dport { 53, 67, 68, 123, 546, 547, 3478 } return
		tcp dport 53 return
		meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set $FWMARK
		$IPV6_OUTPUT_RULE
	}"
	fi

	# Load atomic nftables TProxy ruleset in isolated `table inet eshopvpn`
	# Note: 240.0.0.0/4 covers 240.0.0.0 - 255.255.255.255 (including 255.255.255.255/32),
	# avoiding nftables interval overlap errors across all kernel/nft versions.
	if ! nft -f - <<EOF
table inet $NFT_TABLE {
	set local_addr_v4 {
		type ipv4_addr
		elements = { $LOCAL_V4_ELEMENTS }
	}

	set local_addr_v6 {
		type ipv6_addr
		elements = { $LOCAL_V6_ELEMENTS }
	}

	set reserved_v4 {
		type ipv4_addr
		flags interval
		elements = {
			0.0.0.0/8,
			10.0.0.0/8,
			100.64.0.0/10,
			127.0.0.0/8,
			169.254.0.0/16,
			172.16.0.0/12,
			192.0.0.0/24,
			192.0.2.0/24,
			192.168.0.0/16,
			198.18.0.0/15,
			198.51.100.0/24,
			203.0.113.0/24,
			224.0.0.0/4,
			240.0.0.0/4
		}
	}

	set reserved_v6 {
		type ipv6_addr
		flags interval
		elements = {
			::/128,
			::1/128,
			fc00::/7,
			fe80::/10,
			ff00::/8
		}
	}

	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;

		# 1. Loop prevention: immediately bypass packets emitted by Xray (SO_MARK = $XRAY_MARK)
		meta mark $XRAY_MARK return

		# 2. Strictly bypass loopback interface, WAN ingress replies, & loopback subnets (127.0.0.0/8, ::1/128) at very top
		iifname "lo" meta mark != $FWMARK return
		$IFACE_FALLBACK_RULES
		ip daddr 127.0.0.0/8 return
		ip saddr 127.0.0.0/8 return
		ip6 daddr ::1/128 return
		ip6 saddr ::1/128 return

		# 3. Strictly bypass management ports (SSH 22, LuCI HTTP/HTTPS 80/443, eshopvpn 2017) & all local router IPs
		ip daddr @local_addr_v4 tcp dport { $MGMT_PORTS } return
		ip daddr @local_addr_v4 udp dport { $MGMT_PORTS } return
		ip6 daddr @local_addr_v6 tcp dport { $MGMT_PORTS } return
		ip6 daddr @local_addr_v6 udp dport { $MGMT_PORTS } return
		ip daddr @local_addr_v4 return
		ip6 daddr @local_addr_v6 return
		$FIB_PREROUTING_RULES

		# 4. Strictly bypass DHCPv4/DHCPv6 and all LAN/private/reserved subnets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7, fe80::/10)
		udp dport { 67, 68, 546, 547 } return
		ip daddr @reserved_v4 return
		ip6 daddr @reserved_v6 return

		# 5. Direct bypass for WhatsApp / STUN / TURN VoIP signaling & media (prevents one-way audio on calls)
		udp dport 3478 return

		# 6. Optional QUIC / HTTP3 (UDP 443) block (disabled by default via BLOCK_QUIC=0 for WhatsApp calls & WireGuard)
		$QUIC_RULE

		# 7. Fast-path established transparent TCP sockets already accepted by Xray (TCP only so write-only UDP reply sockets never swallow DNS)
		meta l4proto tcp socket transparent 1 meta mark set $FWMARK accept

		# 8. Zero-copy TProxy redirect for external WAN TCP & UDP (including external UDP DNS)
		meta nfproto ipv4 meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:$TPROXY_PORT meta mark set $FWMARK accept
		$IPV6_PREROUTING_RULE
	}
	$FORWARD_CHAIN
	$OUTPUT_CHAIN
}
EOF
	then
		return 1
	fi
	return 0
}

add_policy_rule_v4() {
	if ip -4 rule add pref "$ROUTE_PREF" fwmark "$FWMARK" table "$ROUTE_TABLE" 2>/dev/null; then
		return 0
	fi
	ip -4 rule add fwmark "$FWMARK" table "$ROUTE_TABLE"
}

add_policy_rule_v6() {
	if ip -6 rule add pref "$ROUTE_PREF" fwmark "$FWMARK" table "$ROUTE_TABLE" 2>/dev/null; then
		return 0
	fi
	ip -6 rule add fwmark "$FWMARK" table "$ROUTE_TABLE"
}

start_tproxy() {
	resolve_marks_and_ports
	check_deps
	cleanup_rules

	LOCAL_V4_ELEMENTS="$(collect_local_v4_elements)"
	[ -z "$LOCAL_V4_ELEMENTS" ] && LOCAL_V4_ELEMENTS="127.0.0.1"
	LOCAL_V6_ELEMENTS="$(collect_local_v6_elements)"
	[ -z "$LOCAL_V6_ELEMENTS" ] && LOCAL_V6_ELEMENTS="::1"
	LAN_IFACE_ELEMENTS="$(collect_lan_ifaces)"
	WAN_IFACE_ELEMENTS="$(collect_wan_ifaces "$LAN_IFACE_ELEMENTS")"

	# 1. Policy routing (priority > 0 after `lookup local`) so marked packets deliver locally to Xray dokodemo-door
	if ! add_policy_rule_v4; then
		echo "[eshopvpn-tproxy] ERROR: 'ip -4 rule add' failed (is ip-full installed?)" >&2
		cleanup_rules
		exit 1
	fi
	if ! ip -4 route replace local 0.0.0.0/0 dev lo table "$ROUTE_TABLE" 2>/dev/null && \
	   ! ip -4 route add local 0.0.0.0/0 dev lo table "$ROUTE_TABLE"; then
		echo "[eshopvpn-tproxy] ERROR: 'ip -4 route add local' failed" >&2
		cleanup_rules
		exit 1
	fi

	IPV6_PREROUTING_RULE=""
	IPV6_OUTPUT_RULE=""
	if [ "$ENABLE_IPV6" = "1" ]; then
		if ! add_policy_rule_v6 || \
		   { ! ip -6 route replace local ::/0 dev lo table "$ROUTE_TABLE" 2>/dev/null && \
		     ! ip -6 route add local ::/0 dev lo table "$ROUTE_TABLE"; }; then
			echo "[eshopvpn-tproxy] ERROR: IPv6 policy routing setup failed" >&2
			cleanup_rules
			exit 1
		fi
		IPV6_PREROUTING_RULE="meta nfproto ipv6 meta l4proto { tcp, udp } tproxy ip6 to [::1]:$TPROXY_PORT meta mark set $FWMARK accept"
		IPV6_OUTPUT_RULE="meta nfproto ipv6 meta l4proto { tcp, udp } meta mark set $FWMARK"
	fi

	# 2. Load atomic nftables ruleset (prefer fib + reject; fallback gracefully if optional kmods are absent)
	loaded=0
	for fib_mode in 1 0; do
		for v6_mode in reject drop; do
			nft delete table inet "$NFT_TABLE" >/dev/null 2>&1 || true
			if apply_nft_ruleset "$v6_mode" "$fib_mode" 2>/dev/null; then
				loaded=1
				break 2
			fi
		done
	done

	if [ "$loaded" -ne 1 ]; then
		nft delete table inet "$NFT_TABLE" >/dev/null 2>&1 || true
		if ! apply_nft_ruleset "drop" "0"; then
			echo "[eshopvpn-tproxy] ERROR: nftables failed to load TProxy ruleset (ensure kmod-nft-tproxy and kmod-nft-socket are installed)" >&2
			cleanup_rules
			exit 1
		fi
	fi

	if ! nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
		echo "[eshopvpn-tproxy] ERROR: nftables table '$NFT_TABLE' not present after load" >&2
		cleanup_rules
		exit 1
	fi

	echo "[eshopvpn-tproxy] ACTIVE (port=$TPROXY_PORT, panel_port=$PANEL_PORT, xray_mark=$XRAY_MARK, fwmark=$FWMARK, table=$ROUTE_TABLE, pref=$ROUTE_PREF, block_ipv6=$BLOCK_IPV6, block_quic=$BLOCK_QUIC)"
}

status_tproxy() {
	resolve_marks_and_ports
	if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
		echo "[eshopvpn-tproxy] Status: ACTIVE"
		nft list table inet "$NFT_TABLE"
		ip -4 rule show | grep -E "lookup (${ROUTE_TABLE}|0x0*${ROUTE_TABLE_HEX})([[:space:]]|$)" || true
		return 0
	else
		echo "[eshopvpn-tproxy] Status: STOPPED"
		return 1
	fi
}

case "${1:-}" in
	start)
		start_tproxy
		;;
	stop)
		resolve_marks_and_ports
		cleanup_rules
		echo "[eshopvpn-tproxy] STOPPED"
		;;
	restart)
		resolve_marks_and_ports
		cleanup_rules
		start_tproxy
		;;
	status)
		status_tproxy
		;;
	*)
		echo "Usage: $0 {start|stop|restart|status}" >&2
		exit 1
		;;
esac
