# eshopvpn

**Lightweight, High-Speed OpenWrt (`22.03+` / `23.05` / `24.10` / `25.x` / `fw4` / `nftables` TProxy) Web & LuCI Manager for `xray-core` — Written in Go.**

- **Developer:** [@aass554411](https://t.me/aass554411)
- **Telegram Channel:** [https://t.me/eshop_2](https://t.me/eshop_2)

---

## Key Features

- **Single Static Binary (`embed.FS`):** Zero external runtime dependencies (no Node.js, Python, or SQLite).
- **Full OpenWrt LuCI Integration (`Services -> eshopvpn`):**
  - Live **`eshopvpn RUNNING`** / **`eshopvpn NOT RUNNING`** status banner.
  - UCI **Enable** checkbox (`/etc/config/eshopvpn`) to completely turn `eshopvpn`, `xray-core`, boot startup, and `nftables` rules On or Off via **Save & Apply**.
  - Configurable **Listening Port** (default `2017`, auto-fallbacks if busy and shows active port from `/tmp/eshopvpn.port`).
  - One-click **"Open eshopvpn Web Panel"** button (`http://<router-ip>:<active-port>`).
- **100% Plug-and-Play Installer (`opkg` & OpenWrt 25.x `apk`):**
  - Automatically detects `apk` (OpenWrt 25.12+ / Snapshot) or `opkg` (OpenWrt 22.03–24.10), installs `xray-core kmod-nft-tproxy kmod-nft-socket ip-full ca-bundle`, and loads kernel modules cleanly.
  - Best-effort **TCP BBR** (`fq_codel` + `bbr`) and multi-core **Packet Steering** activation without dropping active SSH sessions.
- **Extreme Low-RAM & Low-CPU Profile (`<64 MB` Free RAM):**
  - Enforces `GOGC=20` / `GOMEMLIMIT=15MiB` for `eshopvpn` and `GOGC=20` / `GOMEMLIMIT=30MiB` for `xray-core`.
  - Disables Xray per-connection access logging (`"access": "none"`, `"loglevel": "warning"`).
  - Zero `geosite.dat` or `geoip.dat` loaded into RAM by default (uses inline RFC1918/CGNAT/ULA CIDR LAN bypass).
- **Maximum Speed, Video Streaming & Lowest Ping:**
  - Native kernel `nftables` TProxy (`table inet eshopvpn`) for LAN TCP & UDP (no TUN user-space copy overhead).
  - Blocks QUIC / HTTP3 (`udp dport 443 drop`) in `prerouting` so YouTube, TikTok, and Instagram lock onto stable TCP 443 without stalling.
  - `domainStrategy: "AsIs"`, `tcpNoDelay: true`, `tcpKeepAliveIdle: 300`, optimized `["http", "tls"]` `routeOnly: true` sniffing, and `xtls-rprx-vision` zero-copy flow.
- **Customizable DNS & AdBlock / DoH Support:**
  - Built-in **DNS Settings** presets (`Cloudflare`, `Google`, `AdGuard AdBlock`, `Quad9`, and `Custom` IPv4 / DoH `https://.../dns-query`) routed cleanly via Xray's `"dns"` (`"queryStrategy": "UseIPv4"`) with live restart on save.
- **CDN / Bug-Host, Batch HTTP 204 & Smart Auto-Failover:**
  - **TLS Fragment** toggle (`tlshello`, length `10-20`, interval `10-20`) chained cleanly with `SO_MARK` loop protection.
  - **Test All (HTTP 204)** batch tester, **Sort: Best**, and one-tap **Auto-Pick Fastest** server selector alongside **TCP Ping All**.
  - **Smart Auto-Failover** watchdog that automatically switches to the fastest working backup server when the active server drops.
  - **Block IPv6 Leak & App Lag** (`nftables` WAN IPv6 reject/block) so iPhone & Android devices lock onto fast IPv4 TProxy with zero delay.
  - Full `ws` and `httpupgrade` support over plain HTTP (port `80`) and TLS (port `443`) with custom Clean IP / Bug Host, `Host`, and `SNI`.
- **Universal Protocol Parser & One-Tap Share URI Exporter:**
  - Imports and exports `vless://` (Vision & XTLS-Reality), `vmess://`, `trojan://`, `ss://` (Legacy, SIP002, **Shadowsocks-2022**, SIP008 JSON), `wireguard://`, `socks://`, and `http(s)://`.
  - Every server card includes a **Share** modal exporting the live edited fields with reliable non-HTTPS clipboard copy (`http://192.168.31.1:2017` on iOS/Android/Desktop).
- **Zero-Overhead Live WAN Speed & Data Usage (`Home` Tab):**
  - Reads `/proc/net/dev` and auto-detects the active WAN interface from `/proc/net/route` strictly on-demand (0% background CPU when idle or when the tab is hidden).

---

## Quick Install on OpenWrt (One Command)

SSH into your OpenWrt router as `root` and run:

```sh
wget -qO /tmp/install.sh https://raw.githubusercontent.com/MuntazerVpn/eshopvpn/main/install.sh && sh /tmp/install.sh
```

*(Supports `arm64` / `aarch64`, `armv7`, `mipsle` softfloat, `mips` softfloat, and `amd64` / `x86_64` on both `opkg` and OpenWrt 25 `apk` automatically.)*

### Offline Installation (Release Bundle)

Download [`dist/eshopvpn-openwrt-bundle.tar.gz`](https://raw.githubusercontent.com/MuntazerVpn/eshopvpn/main/dist/eshopvpn-openwrt-bundle.tar.gz), copy it to `/tmp` on your router, and run:

```sh
cd /tmp
tar -xzf eshopvpn-openwrt-bundle.tar.gz
sh install.sh
```

---

## Build from Source (All 5 OpenWrt Architectures)

```sh
chmod +x build.sh
./build.sh
```

Static binaries (`CGO_ENABLED=0`, `-ldflags="-s -w"`) and LuCI/UCI deployment assets are emitted to `dist/`:
- `dist/eshopvpn-linux-arm64`
- `dist/eshopvpn-linux-armv7`
- `dist/eshopvpn-linux-mipsle`
- `dist/eshopvpn-linux-mips`
- `dist/eshopvpn-linux-amd64`

---

## Service & UCI Management on OpenWrt

```sh
# Control via LuCI: Services -> eshopvpn
# Or via UCI / procd CLI:
uci set eshopvpn.config.enabled='1'
uci set eshopvpn.config.port='2017'
uci commit eshopvpn
/etc/init.d/eshopvpn restart

cat /tmp/eshopvpn.port
```
