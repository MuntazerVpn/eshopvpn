#!/bin/sh
# ==============================================================================
# eshopvpn Native nftables Transparent Proxy Script (OpenWrt 22.03+ / fw4)
# Developer: @aass554411 (https://t.me/aass554411)
# Channel:   https://t.me/eshop_2
#
# Zero-copy kernel TProxy (no TUN user-space packet copy overhead).
# Required OpenWrt packages:
#   opkg update && opkg install xray-core kmod-nft-tproxy kmod-nft-socket ip-full ca-bundle
# ==============================================================================

set -u

TPROXY_PORT="${TPROXY_PORT:-12345}"
# SO_MARK stamped on Xray-core egress sockets (must match settings.fwmark in eshopvpn)
XRAY_MARK="${XRAY_MARK:-255}"
# Kernel routing fwmark used to steer intercepted packets into local TProxy socket via table 100
FWMARK="${FWMARK:-1}"
ROUTE_TABLE="${ROUTE_TABLE:-100}"
# Set ENABLE_IPV6=1 to transparently proxy LAN IPv6 TCP/UDP in addition to IPv4
ENABLE_IPV6="${ENABLE_IPV6:-0}"
# Default 0: cleanly bypass router-originated traffic and only intercept LAN client traffic
PROXY_ROUTER_SELF="${PROXY_ROUTER_SELF:-0}"

NFT_TABLE="eshopvpn"

check_deps() {
	for bin in nft ip; do
		if ! command -v "$bin" >/dev/null 2>&1; then
			echo "[eshopvpn-tproxy] ERROR: required binary '$bin' not found" >&2
			exit 1
		fi
	done
	if command -v modprobe >/dev/null 2>&1; then
		modprobe nft_tproxy 2>/dev/null || true
		modprobe nft_socket 2>/dev/null || true
	fi
}

cleanup_rules() {
	# 1. Delete isolated nftables table (leaves OpenWrt fw4 table untouched)
	nft list table inet "$NFT_TABLE" >/dev/null 2>&1 && nft delete table inet "$NFT_TABLE"

	# 2. Clean IPv4 policy routing rule & local delivery route
	while ip -4 rule show | grep -q "lookup $ROUTE_TABLE"; do
		ip -4 rule del fwmark "$FWMARK" table "$ROUTE_TABLE" 2>/dev/null || break
	done
	ip -4 route flush table "$ROUTE_TABLE" 2>/dev/null || true

	# 3. Clean IPv6 policy routing rule & local delivery route if present
	while ip -6 rule show 2>/dev/null | grep -q "lookup $ROUTE_TABLE"; do
		ip -6 rule del fwmark "$FWMARK" table "$ROUTE_TABLE" 2>/dev/null || break
	done
	ip -6 route flush table "$ROUTE_TABLE" 2>/dev/null || true
}

start_tproxy() {
	check_deps
	cleanup_rules

	# 1. Policy routing so packets marked with FWMARK deliver locally to Xray dokodemo-door
	ip -4 rule add fwmark "$FWMARK" table "$ROUTE_TABLE"
	ip -4 route add local 0.0.0.0/0 dev lo table "$ROUTE_TABLE"

	IPV6_PREROUTING_RULE=""
	IPV6_OUTPUT_RULE=""
	if [ "$ENABLE_IPV6" = "1" ]; then
		ip -6 rule add fwmark "$FWMARK" table "$ROUTE_TABLE"
		ip -6 route add local ::/0 dev lo table "$ROUTE_TABLE"
		IPV6_PREROUTING_RULE="meta nfproto ipv6 meta l4proto { tcp, udp } tproxy ip6 to [::1]:$TPROXY_PORT meta mark set $FWMARK accept"
		IPV6_OUTPUT_RULE="meta nfproto ipv6 meta l4proto { tcp, udp } meta mark set $FWMARK"
	fi

	OUTPUT_CHAIN=""
	if [ "$PROXY_ROUTER_SELF" = "1" ]; then
		OUTPUT_CHAIN="
	chain output {
		type route hook output priority mangle; policy accept;
		meta mark $XRAY_MARK return
		fib daddr type { local, broadcast, multicast, anycast } return
		ip daddr @reserved_v4 return
		ip6 daddr @reserved_v6 return
		udp dport 53 return
		tcp dport 53 return
		meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set $FWMARK
		$IPV6_OUTPUT_RULE
	}"
	fi

	# 2. Load atomic nftables TProxy ruleset in isolated `table inet eshopvpn`
	nft -f - <<EOF
table inet $NFT_TABLE {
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
			240.0.0.0/4,
			255.255.255.255/32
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

		# 2. Bypass router-originated traffic on loopback
		iifname "lo" return

		# 3. Fast-path established transparent sockets already bound by Xray
		meta l4proto { tcp, udp } socket transparent 1 meta mark set $FWMARK accept

		# 4. Bypass all router-owned local IPs (LuCI, SSH, dnsmasq :53, DHCP, eshopvpn :2017, WAN IP)
		fib daddr type { local, broadcast, multicast, anycast } return

		# 5. Bypass private LAN, CGNAT, loopback, link-local, and multicast subnets
		ip daddr @reserved_v4 return
		ip6 daddr @reserved_v6 return

		# 6. Zero-copy TProxy redirect for LAN TCP & UDP (including external UDP DNS & QUIC)
		meta nfproto ipv4 meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:$TPROXY_PORT meta mark set $FWMARK accept
		$IPV6_PREROUTING_RULE
	}
	$OUTPUT_CHAIN
}
EOF

	echo "[eshopvpn-tproxy] ACTIVE (port=$TPROXY_PORT, xray_mark=$XRAY_MARK, fwmark=$FWMARK, table=$ROUTE_TABLE)"
}

status_tproxy() {
	if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
		echo "[eshopvpn-tproxy] Status: ACTIVE"
		nft list table inet "$NFT_TABLE"
		ip -4 rule show | grep "lookup $ROUTE_TABLE" || true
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
		cleanup_rules
		echo "[eshopvpn-tproxy] STOPPED"
		;;
	restart)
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
