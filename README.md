# eshopvpn

**Lightweight, High-Speed OpenWrt (`22.03+` / `fw4` / `nftables` TProxy) Web Manager for `xray-core` — Written in Go.**

- **Developer:** [@aass554411](https://t.me/aass554411)
- **Telegram Channel:** [https://t.me/eshop_2](https://t.me/eshop_2)

---

## Features

- **Single Static Binary (`embed.FS`):** Zero external runtime dependencies (no Node.js, Python, or SQLite).
- **Extreme Low-RAM Profile (`<64 MB` Free RAM):**
  - Enforces `GOGC=20` / `GOMEMLIMIT=15MiB` for `eshopvpn` and `GOGC=20` / `GOMEMLIMIT=30MiB` for `xray-core`.
  - Zero `geosite.dat` or `geoip.dat` loaded into RAM by default (uses inline RFC1918/CGNAT/ULA CIDR LAN bypass).
  - Fixed 50-line circular RAM log buffer with on-demand HTTP fetch (zero WebSockets or idle background polling).
- **Maximum Speed & Lowest Ping:**
  - Native kernel `nftables` TProxy (`table inet eshopvpn`) for LAN TCP & UDP (no TUN user-space copy overhead).
  - `domainStrategy: "AsIs"`, `tcpNoDelay: true`, `tcpKeepAliveIdle: 300`, `routeOnly: true` sniffing, and `xtls-rprx-vision` zero-copy flow.
- **CDN / Bug-Host & ISP DPI Bypass:**
  - **TLS Fragment** toggle (`tlshello`, length `10-20`, interval `10-20`) chained cleanly with `SO_MARK` loop protection.
  - **Real HTTP 204 Delay Test** (`http://cp.cloudflare.com/generate_204` through `xray-core`) alongside **TCP Ping**.
  - Full `ws` and `httpupgrade` support over both plain HTTP (port `80`) and TLS (port `443`) with custom Clean IP / Bug Host, `Host`, and `SNI`.
- **Universal Protocol & Subscription Parser:**
  - `vless://` (Vision & XTLS-Reality), `vmess://`, `trojan://`, `ss://` (Legacy, SIP002, **Shadowsocks-2022**, SIP008 JSON), `wireguard://`, `socks://`, and `http(s)://`.
- **Mobile-First 3-Tab Web UI:**
  - `Home`, `Configs`, and `Settings` tabs + floating one-tap **START / STOP** Power button and Simplified 3-Card Server Editor.
- **Automatic Port Fallback:**
  - Binds `:2017` by default; automatically scans `2018`–`2099` (or OS free port) if busy and writes the active port to `/tmp/eshopvpn.port`.

---

## Quick Install on OpenWrt (One Command)

SSH into your OpenWrt router as `root` and run:

```sh
wget -qO /tmp/install.sh https://raw.githubusercontent.com/MuntazerVpn/eshopvpn/main/install.sh && sh /tmp/install.sh
```

*(Supports `arm64` / `aarch64`, `armv7`, `mipsle` softfloat, `mips` softfloat, and `amd64` / `x86_64` automatically.)*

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

Static binaries (`CGO_ENABLED=0`, `-ldflags="-s -w"`) are emitted to `dist/`:
- `dist/eshopvpn-linux-arm64`
- `dist/eshopvpn-linux-armv7`
- `dist/eshopvpn-linux-mipsle`
- `dist/eshopvpn-linux-mips`
- `dist/eshopvpn-linux-amd64`

---

## Service Management on OpenWrt

```sh
/etc/init.d/eshopvpn status
/etc/init.d/eshopvpn restart
/etc/init.d/eshopvpn stop
cat /tmp/eshopvpn.port
```
