#!/bin/sh
# ==============================================================================
# eshopvpn Multi-Architecture Static Cross-Compilation Script
# Developer: @aass554411 (https://t.me/aass554411)
# Channel:   https://t.me/eshop_2
#
# Builds stripped static Go binaries (CGO_ENABLED=0, -ldflags="-s -w") for:
#   1. arm64  (aarch64: MediaTek Filogic, Rockchip, Qualcomm IPQ, RPi4/5)
#   2. armv7  (GOARM=7: IPQ40xx, Armada, BCM53xx)
#   3. mipsle (GOMIPS=softfloat: MT7621, MT7628, Xiaomi/Keenetic/GL.iNet MIPSEL)
#   4. mips   (GOMIPS=softfloat: Atheros AR71xx / Ath79 / QCA95xx big-endian)
#   5. amd64  (x86_64: Mini-PCs, Proxmox/VMware/KVM OpenWrt routers)
# ==============================================================================

set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$SCRIPT_DIR"

OUT_DIR="${OUT_DIR:-dist}"
LDFLAGS="-s -w -buildid="

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

echo "============================================================"
echo "  Building eshopvpn static binaries for OpenWrt"
echo "  Developer: @aass554411 (https://t.me/aass554411)"
echo "  Channel:   https://t.me/eshop_2"
echo "============================================================"

build_target() {
	label="$1"
	goarch="$2"
	goarm="$3"
	gomips="$4"
	out_bin="${OUT_DIR}/eshopvpn-linux-${label}"

	printf "  -> Compiling %-8s (GOARCH=%-6s) ... " "$label" "$goarch"
	CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" GOARM="$goarm" GOMIPS="$gomips" \
		go build -trimpath -ldflags="$LDFLAGS" -o "$out_bin" .

	chmod +x "$out_bin"
	size_h="$(du -h "$out_bin" | awk '{print $1}')"
	echo "OK (${size_h}) -> ${out_bin}"
}

build_target "arm64"  "arm64"  ""  ""
build_target "armv7"  "arm"    "7" ""
build_target "mipsle" "mipsle" ""  "softfloat"
build_target "mips"   "mips"   ""  "softfloat"
build_target "amd64"  "amd64"  ""  ""

# Optional UPX compression when UPX=1 is explicitly requested
if [ "${UPX:-0}" = "1" ] && command -v upx >/dev/null 2>&1; then
	echo "  -> Applying optional UPX --best --lzma compression..."
	upx --best --lzma "${OUT_DIR}"/eshopvpn-linux-*
fi

# Bundle deployment scripts, hotplug hook, UCI config, and LuCI integration files for universal install.sh
cp scripts/tproxy.sh "${OUT_DIR}/tproxy.sh"
cp scripts/eshopvpn.init "${OUT_DIR}/eshopvpn.init"
cp scripts/eshopvpn.hotplug "${OUT_DIR}/eshopvpn.hotplug"
cp luci/eshopvpn.uci "${OUT_DIR}/eshopvpn.uci"
cp luci/luci-app-eshopvpn.menu.json "${OUT_DIR}/luci-app-eshopvpn.menu.json"
cp luci/luci-app-eshopvpn.acl.json "${OUT_DIR}/luci-app-eshopvpn.acl.json"
cp luci/luci-eshopvpn-view.js "${OUT_DIR}/luci-eshopvpn-view.js"
[ -f install.sh ] && cp install.sh "${OUT_DIR}/install.sh"

chmod +x "${OUT_DIR}/tproxy.sh" "${OUT_DIR}/eshopvpn.init" "${OUT_DIR}/eshopvpn.hotplug"
[ -f "${OUT_DIR}/install.sh" ] && chmod +x "${OUT_DIR}/install.sh"

(
	cd "$OUT_DIR"
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum \
			eshopvpn-linux-* \
			tproxy.sh \
			eshopvpn.init \
			eshopvpn.hotplug \
			eshopvpn.uci \
			luci-app-eshopvpn.menu.json \
			luci-app-eshopvpn.acl.json \
			luci-eshopvpn-view.js \
			install.sh > SHA256SUMS
	fi
	tar -czf eshopvpn-openwrt-bundle.tar.gz \
		eshopvpn-linux-* \
		tproxy.sh \
		eshopvpn.init \
		eshopvpn.hotplug \
		eshopvpn.uci \
		luci-app-eshopvpn.menu.json \
		luci-app-eshopvpn.acl.json \
		luci-eshopvpn-view.js \
		install.sh \
		SHA256SUMS
)

echo "============================================================"
echo "  Build complete! Artifacts ready in: ${SCRIPT_DIR}/${OUT_DIR}"
echo "============================================================"
