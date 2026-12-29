package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestUniversalProtocolAndSubscriptionParser(t *testing.T) {
	// 1. VLESS + XTLS-Vision + Reality
	vlessReality := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@198.51.100.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM&sid=a1b2c3d4&spx=%2F&type=tcp#VLESS-Reality"
	n1, err := ParseLink(vlessReality, "manual")
	if err != nil {
		t.Fatalf("VLESS Reality parse failed: %v", err)
	}
	if n1.Protocol != "vless" || n1.TLS != "reality" || n1.Net != "tcp" {
		t.Fatalf("unexpected VLESS Reality metadata: %+v", n1)
	}

	// 2. VLESS + WS over Port 80 Plain HTTP (CDN Bug-Host)
	vlessWS80 := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@104.16.1.1:80?type=ws&security=none&host=cdn.bughost.example&path=%2Fws#BugHost-WS80"
	n2, err := ParseLink(vlessWS80, "manual")
	if err != nil {
		t.Fatalf("VLESS WS port 80 parse failed: %v", err)
	}
	if n2.Port != 80 || n2.TLS != "none" || n2.Outbound.StreamSettings.WSSettings.Host != "cdn.bughost.example" {
		t.Fatalf("unexpected VLESS WS80 settings: %+v", n2.Outbound.StreamSettings)
	}

	// 3. Trojan + HTTPUpgrade over Port 443 TLS with custom Host/SNI
	trojanHU := "trojan://secretpass@104.18.2.2:443?type=httpupgrade&security=tls&host=app.example.com&sni=sni.example.com&path=%2Fup#Trojan-HU"
	n3, err := ParseLink(trojanHU, "manual")
	if err != nil {
		t.Fatalf("Trojan HTTPUpgrade parse failed: %v", err)
	}
	if n3.Outbound.StreamSettings.HTTPUpgradeSettings.Host != "app.example.com" ||
		n3.Outbound.StreamSettings.TLSSettings.ServerName != "sni.example.com" {
		t.Fatalf("unexpected Trojan HTTPUpgrade settings")
	}

	// 4. VMess Base64 JSON
	vmessJSON := `{"v":"2","ps":"VMess-WS","add":"172.67.1.1","port":"443","id":"27848739-7e62-4138-9fd3-098a63964b6b","aid":"0","scy":"auto","net":"ws","type":"none","host":"vm.example.com","path":"/v2","tls":"tls","sni":"vm.example.com"}`
	vmessURI := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))
	if _, err := ParseLink(vmessURI, "manual"); err != nil {
		t.Fatalf("VMess Base64 parse failed: %v", err)
	}

	// 5. Shadowsocks-2022
	key16 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	ss2022 := fmt.Sprintf("ss://2022-blake3-aes-128-gcm:%s@203.0.113.5:8388#SS2022", key16)
	nSS, err := ParseLink(ss2022, "manual")
	if err != nil || nSS.Badge != "SS-2022" {
		t.Fatalf("SS-2022 parse failed: err=%v badge=%s", err, nSS.Badge)
	}

	// 6. WireGuard + SOCKS5 + HTTP
	wgKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	wgPub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 32))
	wgURI := fmt.Sprintf("wireguard://%s@162.159.192.1:2408?publickey=%s&address=172.16.0.2/32&mtu=1280#WARP", wgKey, wgPub)
	if _, err := ParseLink(wgURI, "manual"); err != nil {
		t.Fatalf("WireGuard parse failed: %v", err)
	}
	if _, err := ParseLink("socks://user:pass@198.51.100.9:1080#SocksNode", "manual"); err != nil {
		t.Fatalf("SOCKS parse failed: %v", err)
	}
	if _, err := ParseLink("http://user:pass@198.51.100.9:8080#HTTPNode", "manual"); err != nil {
		t.Fatalf("HTTP proxy parse failed: %v", err)
	}

	// 7. Base64 Subscription Auto-Detection
	blob := base64.StdEncoding.EncodeToString([]byte(strings.Join([]string{vlessReality, vlessWS80, trojanHU}, "\n")))
	nodes, _, err := ParseSubscriptionContent([]byte(blob), "sub1")
	if err != nil || len(nodes) != 3 {
		t.Fatalf("Base64 subscription parse failed: len=%d err=%v", len(nodes), err)
	}
}

func TestLowRAMSpeedAndTLSFragmentConfig(t *testing.T) {
	node, err := ParseLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@104.16.1.1:443?type=ws&security=tls&host=cdn.example.com&sni=cdn.example.com&path=%2Fws#FastCDN", "manual")
	if err != nil {
		t.Fatal(err)
	}

	d := AppData{
		ActiveNodeID: node.ID,
		Settings:     DefaultSettings(),
		Nodes:        []Node{*node},
	}
	d.Settings.EnableFragment = true
	d.Settings.FragmentPackets = "tlshello"
	d.Settings.FragmentLength = "10-20"
	d.Settings.FragmentInterval = "10-20"

	cfgBytes, _, err := GenerateXrayConfig(d, 25)
	if err != nil {
		t.Fatalf("GenerateXrayConfig failed: %v", err)
	}
	cfgStr := string(cfgBytes)

	// Requirement 3: Do NOT load geosite.dat or geoip.dat by default
	if strings.Contains(cfgStr, "geosite:") || strings.Contains(cfgStr, "geoip:") {
		t.Fatalf("default config.json must not reference geosite.dat or geoip.dat:\n%s", cfgStr)
	}

	var parsed XrayFullConfig
	if err := json.Unmarshal(cfgBytes, &parsed); err != nil {
		t.Fatalf("unmarshal generated config: %v", err)
	}

	// Requirement 5: log.access = "none", log.loglevel = "warning"
	if parsed.Log.Access != "none" || parsed.Log.Loglevel != "warning" {
		t.Fatalf("expected log={access:none, loglevel:warning}, got %+v", parsed.Log)
	}

	// Requirement 4 & 5: domainStrategy "AsIs", sniffing destOverride=["http","tls"] & routeOnly=true
	if parsed.Routing.DomainStrategy != "AsIs" {
		t.Fatalf("expected routing.domainStrategy=AsIs, got %q", parsed.Routing.DomainStrategy)
	}
	if len(parsed.Inbounds) == 0 || parsed.Inbounds[0].Sniffing == nil || !parsed.Inbounds[0].Sniffing.RouteOnly {
		t.Fatalf("expected dokodemo-door tproxy-in sniffing routeOnly=true")
	}
	gotDest := strings.Join(parsed.Inbounds[0].Sniffing.DestOverride, ",")
	if gotDest != "http,tls" {
		t.Fatalf("expected tproxy-in sniffing destOverride=http,tls, got %q", gotDest)
	}

	var proxyOut, fragOut *XrayOutbound
	for i := range parsed.Outbounds {
		switch parsed.Outbounds[i].Tag {
		case "proxy":
			proxyOut = &parsed.Outbounds[i]
		case "fragment":
			fragOut = &parsed.Outbounds[i]
		}
	}
	if proxyOut == nil || proxyOut.StreamSettings == nil || proxyOut.StreamSettings.Sockopt == nil {
		t.Fatalf("missing proxy outbound sockopt")
	}
	ps := proxyOut.StreamSettings.Sockopt
	if !ps.TCPNoDelay || ps.TCPKeepAliveIdle != 300 || ps.DomainStrategy != "AsIs" || ps.Mark != 255 {
		t.Fatalf("unexpected proxy sockopt: %+v", ps)
	}
	if ps.DialerProxy != "fragment" {
		t.Fatalf("expected proxy sockopt.dialerProxy=fragment, got %q", ps.DialerProxy)
	}
	if fragOut == nil || fragOut.StreamSettings == nil || fragOut.StreamSettings.Sockopt == nil || fragOut.StreamSettings.Sockopt.Mark != 255 {
		t.Fatalf("fragment outbound must exist and stamp mark=255 to prevent TProxy loops")
	}
}

func TestSimplifiedEditAPIAndBugHostConfigs(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := LoadDataStore(filepath.Join(tmpDir, "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &AppServer{store: store, xray: NewXrayManager(), activePort: 2017}
	ts := httptest.NewServer(srv.buildRoutes())
	defer ts.Close()

	// 1. Create a Port 80 Plain HTTP WebSocket server via Simplified Server Edit API
	createSpec := NodeEditSpec{
		Protocol:   "vless",
		Remarks:    "Port80-BugHost",
		Address:    "104.16.99.1",
		Port:       80,
		Credential: "b831381d-6324-4d53-ad4f-8cda48b30811",
		Network:    "ws",
		Host:       "free.isp-bughost.com",
		Path:       "/ws-fast",
		Security:   "none",
	}
	body, _ := json.Marshal(createSpec)
	resp, err := http.Post(ts.URL+"/api/nodes/save", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("save node HTTP %d: %s", resp.StatusCode, string(b))
	}

	snap := store.Snapshot()
	if len(snap.Nodes) != 1 || snap.Nodes[0].Port != 80 || snap.Nodes[0].TLS != "none" {
		t.Fatalf("unexpected saved node: %+v", snap.Nodes)
	}
	nodeID := snap.Nodes[0].ID

	// 2. Edit existing node to Port 443 TLS HTTPUpgrade with ALPN pills and AllowInsecure
	editResp, err := http.Get(ts.URL + "/api/nodes/edit?id=" + nodeID)
	if err != nil {
		t.Fatal(err)
	}
	var editPayload struct {
		OK   bool         `json:"ok"`
		Spec NodeEditSpec `json:"spec"`
	}
	_ = json.NewDecoder(editResp.Body).Decode(&editPayload)
	_ = editResp.Body.Close()

	editPayload.Spec.Port = 443
	editPayload.Spec.Network = "httpupgrade"
	editPayload.Spec.Security = "tls"
	editPayload.Spec.SNI = "sni.bughost.com"
	editPayload.Spec.Fingerprint = "safari"
	editPayload.Spec.ALPN = []string{"http/1.1"}
	editPayload.Spec.AllowInsecure = true

	body2, _ := json.Marshal(editPayload.Spec)
	resp2, err := http.Post(ts.URL+"/api/nodes/save", "application/json", bytes.NewReader(body2))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("update node failed with HTTP %d", resp2.StatusCode)
	}

	snap2 := store.Snapshot()
	updated := snap2.Nodes[0]
	if updated.ID != nodeID || updated.Net != "httpupgrade" || updated.TLS != "tls" ||
		updated.Outbound.StreamSettings.TLSSettings == nil ||
		!updated.Outbound.StreamSettings.TLSSettings.AllowInsecure ||
		updated.Outbound.StreamSettings.TLSSettings.Fingerprint != "safari" {
		t.Fatalf("updated node mismatch: %+v", updated.Outbound.StreamSettings)
	}
}

func TestRealHTTP204DelayTester(t *testing.T) {
	// Start a local generate_204 target HTTP server
	target204 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target204.Close()

	// 1. Test via local HTTP forward proxy
	httpProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, err := http.Get(target204.URL)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
	}))
	defer httpProxy.Close()

	proxyHostPort := strings.TrimPrefix(httpProxy.URL, "http://")
	ms, err := measureHTTPDelayViaProxy(context.Background(), proxyHostPort, false, target204.URL+"/generate_204", 3*time.Second)
	if err != nil || ms < 1 {
		t.Fatalf("HTTP proxy 204 delay test failed: ms=%d err=%v", ms, err)
	}

	// 2. Test via minimal local SOCKS5 server
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	go func() {
		conn, aErr := socksLn.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 260)
		_, _ = io.ReadFull(conn, buf[:3])
		_, _ = conn.Write([]byte{0x05, 0x00})
		_, _ = io.ReadFull(conn, buf[:4])
		var host string
		switch buf[3] {
		case 0x01:
			_, _ = io.ReadFull(conn, buf[:6])
			host = net.IP(buf[:4]).String()
			port := binary.BigEndian.Uint16(buf[4:6])
			targetConn, dErr := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
			if dErr != nil {
				return
			}
			defer targetConn.Close()
			_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
			go io.Copy(targetConn, conn)
			_, _ = io.Copy(conn, targetConn)
		}
	}()

	msSocks, err := measureHTTPDelayViaProxy(context.Background(), socksLn.Addr().String(), true, target204.URL+"/generate_204", 3*time.Second)
	if err != nil || msSocks < 1 {
		t.Fatalf("SOCKS5 204 delay test failed: ms=%d err=%v", msSocks, err)
	}
}

func TestAutomaticPortFallback(t *testing.T) {
	// Occupy an arbitrary port or test fallback behavior when preferred port is busy
	blocker, err := net.Listen("tcp", "127.0.0.1:2017")
	if err != nil {
		// If 2017 is already occupied on host, bindWithFallback should still fall back cleanly!
		blocker = nil
	} else {
		defer blocker.Close()
	}

	portFile := filepath.Join(t.TempDir(), "eshopvpn.port")
	ln, boundAddr, actualPort, usedFallback, err := bindWithFallback("127.0.0.1:2017", portFile)
	if err != nil {
		t.Fatalf("bindWithFallback failed: %v", err)
	}
	defer ln.Close()

	if !usedFallback || actualPort == 2017 {
		t.Fatalf("expected fallback from busy port 2017, got port=%d usedFallback=%v addr=%s", actualPort, usedFallback, boundAddr)
	}
	if actualPort < 2018 {
		t.Fatalf("expected fallback port >= 2018, got %d", actualPort)
	}

	savedBytes, err := os.ReadFile(portFile)
	if err != nil {
		t.Fatalf("failed reading port file: %v", err)
	}
	if strings.TrimSpace(string(savedBytes)) != strconv.Itoa(actualPort) {
		t.Fatalf("port file content %q != %d", string(savedBytes), actualPort)
	}
}

func TestRingBufferAndEmbeddedUICredits(t *testing.T) {
	rb := NewLogRingBuffer(50)
	for i := 1; i <= 85; i++ {
		rb.Addf("line-%d", i)
	}
	lines := rb.Snapshot()
	if len(lines) != 50 {
		t.Fatalf("expected 50 lines in ring buffer, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "line-36") || !strings.Contains(lines[49], "line-85") {
		t.Fatalf("unexpected ring buffer window: first=%q last=%q", lines[0], lines[49])
	}

	store, err := LoadDataStore(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &AppServer{store: store, xray: NewXrayManager(), activePort: 2017}
	ts := httptest.NewServer(srv.buildRoutes())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	html := string(htmlBytes)

	for _, required := range []string{
		"<title>eshopvpn</title>",
		"https://t.me/aass554411",
		"@aass554411",
		"https://t.me/eshop_2",
		"Starting...",
		"Stopping...",
		"fetchStatus",
		"/api/start",
		"/api/stop",
		"AbortController",
	} {
		if !strings.Contains(html, required) {
			t.Fatalf("embedded Web UI missing %q", required)
		}
	}
	if strings.Contains(html, "setInterval(") || strings.Contains(html, "new WebSocket") {
		t.Fatalf("embedded Web UI must not contain background setInterval polling or WebSocket log streaming")
	}
}

func TestStartStopLifecycleAndConcurrency(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a mock xray binary supporting `version`, `run -test -c`, and `run -c`
	mockXray := filepath.Join(tmpDir, "mock-xray")
	mockScript := `#!/bin/sh
if [ "${1:-}" = "version" ]; then
	echo "Xray 25.1.30 (Xray, Penetrates Everything.)"
	exit 0
fi
if [ "${1:-}" = "run" ] && [ "${2:-}" = "-test" ]; then
	exit 0
fi
trap 'exit 0' TERM INT
while :; do
	sleep 1
done
`
	if err := os.WriteFile(mockXray, []byte(mockScript), 0755); err != nil {
		t.Fatal(err)
	}

	store, err := LoadDataStore(filepath.Join(tmpDir, "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	node, err := ParseLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@104.16.1.1:443?type=ws&security=tls&sni=example.com#Node1", "manual")
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Update(true, func(d *AppData) error {
		d.Settings.XrayBin = mockXray
		d.Settings.XrayConfPath = filepath.Join(tmpDir, "xray-config.json")
		d.Settings.EnableTProxy = false
		d.Nodes = []Node{*node}
		d.ActiveNodeID = node.ID
		return nil
	})

	srv := &AppServer{store: store, xray: NewXrayManager(), activePort: 2017}
	ts := httptest.NewServer(srv.buildRoutes())
	defer ts.Close()
	defer srv.xray.Stop()

	// 1. Start via POST /api/start and verify immediate status response
	startResp, err := http.Post(ts.URL+"/api/start", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(startResp.Header.Get("Cache-Control"), "no-store") {
		t.Fatalf("expected Cache-Control: no-store, got %q", startResp.Header.Get("Cache-Control"))
	}
	var startBody struct {
		OK     bool          `json:"ok"`
		Status ServiceStatus `json:"status"`
	}
	_ = json.NewDecoder(startResp.Body).Decode(&startBody)
	_ = startResp.Body.Close()
	if !startBody.OK || !startBody.Status.Running || startBody.Status.PID <= 0 {
		t.Fatalf("expected running status after /api/start, got %+v", startBody)
	}
	startedPID := startBody.Status.PID

	// 2. Rapid concurrent taps on /api/start, /api/stop, and /api/status must not race or corrupt state
	done := make(chan struct{}, 6)
	for i := 0; i < 6; i++ {
		idx := i
		go func() {
			defer func() { done <- struct{}{} }()
			ep := "/api/start"
			if idx%2 == 1 {
				ep = "/api/stop"
			}
			r, rErr := http.Post(ts.URL+ep, "application/json", strings.NewReader("{}"))
			if rErr == nil {
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()
			}
		}()
	}
	for i := 0; i < 6; i++ {
		<-done
	}

	// 3. Final Stop via POST /api/stop must guarantee process termination and running=false immediately
	stopResp, err := http.Post(ts.URL+"/api/stop", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	var stopBody struct {
		OK     bool          `json:"ok"`
		Status ServiceStatus `json:"status"`
	}
	_ = json.NewDecoder(stopResp.Body).Decode(&stopBody)
	_ = stopResp.Body.Close()
	if !stopBody.OK || stopBody.Status.Running {
		t.Fatalf("expected stopped status after /api/stop, got %+v", stopBody)
	}
	if isPIDAlive(startedPID) {
		t.Fatalf("expected initial xray PID %d to be terminated", startedPID)
	}
}

func TestTProxyLuCIAndInstallerAssets(t *testing.T) {
	// 1. Validate tproxy.sh interval fix & QUIC UDP/443 drop
	tpBytes, err := os.ReadFile("scripts/tproxy.sh")
	if err != nil {
		t.Fatal(err)
	}
	tp := string(tpBytes)
	// Ensure 255.255.255.255/32 is not inside set elements (comments mentioning it are fine, check element line)
	for _, line := range strings.Split(tp, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(trimmed, "255.255.255.255/32") {
			t.Fatalf("scripts/tproxy.sh must not contain 255.255.255.255/32 in nftables ruleset: %s", trimmed)
		}
	}
	for _, mustContain := range []string{
		"udp dport 443 drop",
		"modprobe nft_tproxy",
		"modprobe nft_socket",
		"if ! nft -f -",
	} {
		if !strings.Contains(tp, mustContain) {
			t.Fatalf("scripts/tproxy.sh missing %q", mustContain)
		}
	}

	// 2. Validate LuCI JSON files parse cleanly
	for _, jsonPath := range []string{
		"luci/luci-app-eshopvpn.menu.json",
		"luci/luci-app-eshopvpn.acl.json",
	} {
		raw, rErr := os.ReadFile(jsonPath)
		if rErr != nil {
			t.Fatalf("read %s: %v", jsonPath, rErr)
		}
		var obj map[string]any
		if jErr := json.Unmarshal(raw, &obj); jErr != nil {
			t.Fatalf("invalid JSON in %s: %v", jsonPath, jErr)
		}
	}

	// 3. Validate LuCI JS view and UCI config
	viewBytes, err := os.ReadFile("luci/luci-eshopvpn-view.js")
	if err != nil {
		t.Fatal(err)
	}
	viewStr := string(viewBytes)
	for _, mustContain := range []string{
		"eshopvpn RUNNING",
		"eshopvpn NOT RUNNING",
		"Open eshopvpn Web Panel",
		"Listening Port",
		"/tmp/eshopvpn.port",
		"/etc/init.d/eshopvpn",
	} {
		if !strings.Contains(viewStr, mustContain) {
			t.Fatalf("LuCI view missing %q", mustContain)
		}
	}

	// 4. Validate install.sh apk + opkg + BBR + Packet Steering + LuCI cache flush
	instBytes, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	instStr := string(instBytes)
	for _, mustContain := range []string{
		"apk update",
		"apk add",
		"opkg update",
		"opkg install",
		"xray-core kmod-nft-tproxy kmod-nft-socket ip-full ca-bundle",
		"kmod-tcp-bbr",
		"net.core.default_qdisc=fq_codel",
		"net.ipv4.tcp_congestion_control=bbr",
		"network.globals.packet_steering='1'",
		"/tmp/luci-indexcache",
	} {
		if !strings.Contains(instStr, mustContain) {
			t.Fatalf("install.sh missing %q", mustContain)
		}
	}
}

func TestDNSSettingsValidationConfigAndLiveRestart(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Backward compatibility: legacy data.json without primaryDns / secondaryDns must default to 1.1.1.1 / 8.8.8.8
	legacyPath := filepath.Join(tmpDir, "legacy-data.json")
	legacyJSON := `{"active_node_id":"","settings":{"listen_addr":"0.0.0.0:2017","tproxy_port":12345},"subscriptions":[],"nodes":[]}`
	if err := os.WriteFile(legacyPath, []byte(legacyJSON), 0600); err != nil {
		t.Fatal(err)
	}
	legacyStore, err := LoadDataStore(legacyPath)
	if err != nil {
		t.Fatalf("LoadDataStore legacy failed: %v", err)
	}
	snapLegacy := legacyStore.Snapshot()
	if snapLegacy.Settings.PrimaryDNS != "1.1.1.1" || snapLegacy.Settings.SecondaryDNS != "8.8.8.8" {
		t.Fatalf("expected backward-compatible defaults 1.1.1.1 / 8.8.8.8, got %q / %q",
			snapLegacy.Settings.PrimaryDNS, snapLegacy.Settings.SecondaryDNS)
	}

	// 2. DNS validator: accept IPv4, DoH URLs, and optional empty secondary; reject malformed values
	validCases := [][2]string{
		{"1.1.1.1", "1.0.0.1"},
		{"8.8.8.8", "8.8.4.4"},
		{"94.140.14.14", "94.140.15.15"},
		{"9.9.9.9", "149.112.112.112"},
		{"https://1.1.1.1/dns-query", ""},
		{"https://dns.adguard-dns.com/dns-query", "94.140.14.14"},
	}
	for _, tc := range validCases {
		if _, _, vErr := ValidateDNSSettings(tc[0], tc[1]); vErr != nil {
			t.Fatalf("expected DNS pair (%q, %q) to be valid, got error: %v", tc[0], tc[1], vErr)
		}
	}

	invalidCases := [][2]string{
		{"", "8.8.8.8"},
		{"999.999.999.999", "8.8.8.8"},
		{"1.1.1.256", ""},
		{"0.0.0.0", ""},
		{"255.255.255.255", ""},
		{"dns.google", ""},
		{"http://1.1.1.1/dns-query", ""},
		{"https://1.1.1.1", ""},
		{"https://1.1.1.1/", ""},
		{"https://1.1.1.999/dns-query", ""},
		{"1.1.1.1", "bad_secondary_dns"},
	}
	for _, tc := range invalidCases {
		if _, _, vErr := ValidateDNSSettings(tc[0], tc[1]); vErr == nil {
			t.Fatalf("expected DNS pair (%q, %q) to be rejected", tc[0], tc[1])
		}
	}

	// 3. Live settings save: verify Xray config "dns" block generation and smooth automatic xray-core restart
	mockXray := filepath.Join(tmpDir, "mock-xray")
	mockScript := `#!/bin/sh
if [ "${1:-}" = "version" ]; then
	echo "Xray 25.1.30 (Xray, Penetrates Everything.)"
	exit 0
fi
if [ "${1:-}" = "run" ] && [ "${2:-}" = "-test" ]; then
	exit 0
fi
trap 'exit 0' TERM INT
while :; do
	sleep 1
done
`
	if err := os.WriteFile(mockXray, []byte(mockScript), 0755); err != nil {
		t.Fatal(err)
	}

	confPath := filepath.Join(tmpDir, "xray-config.json")
	dataPath := filepath.Join(tmpDir, "data.json")
	store, err := LoadDataStore(dataPath)
	if err != nil {
		t.Fatal(err)
	}
	node, err := ParseLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@104.16.1.1:443?type=ws&security=tls&sni=example.com#DNSNode", "manual")
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Update(true, func(d *AppData) error {
		d.Settings.XrayBin = mockXray
		d.Settings.XrayConfPath = confPath
		d.Settings.EnableTProxy = false
		d.Nodes = []Node{*node}
		d.ActiveNodeID = node.ID
		return nil
	})

	srv := &AppServer{store: store, xray: NewXrayManager(), activePort: 2017}
	ts := httptest.NewServer(srv.buildRoutes())
	defer ts.Close()
	defer srv.xray.Stop()

	// Verify Web UI contains DNS Settings card & presets
	uiResp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	uiHTMLBytes, _ := io.ReadAll(uiResp.Body)
	_ = uiResp.Body.Close()
	uiHTML := string(uiHTMLBytes)
	for _, token := range []string{
		"DNS Settings",
		"Cloudflare (1.1.1.1 / 1.0.0.1)",
		"Google (8.8.8.8 / 8.8.4.4)",
		"AdGuard AdBlock (94.140.14.14 / 94.140.15.15)",
		"Quad9 (9.9.9.9 / 149.112.112.112)",
		"Custom",
		"primaryDns",
		"secondaryDns",
	} {
		if !strings.Contains(uiHTML, token) {
			t.Fatalf("Web UI missing DNS UI element %q", token)
		}
	}

	// Start Xray and capture initial PID
	sResp, err := http.Post(ts.URL+"/api/start", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	var sBody struct {
		OK     bool          `json:"ok"`
		Status ServiceStatus `json:"status"`
	}
	_ = json.NewDecoder(sResp.Body).Decode(&sBody)
	_ = sResp.Body.Close()
	if !sBody.OK || !sBody.Status.Running {
		t.Fatalf("failed initial start: %+v", sBody)
	}
	initialPID := sBody.Status.PID

	// Save new DNS (DoH primary + optional empty secondary) while running -> must restart xray-core smoothly
	curSet := store.Snapshot().Settings
	curSet.PrimaryDNS = "https://1.1.1.1/dns-query"
	curSet.SecondaryDNS = ""
	payBytes, _ := json.Marshal(curSet)
	saveResp, err := http.Post(ts.URL+"/api/settings", "application/json", bytes.NewReader(payBytes))
	if err != nil {
		t.Fatal(err)
	}
	var saveBody struct {
		OK           bool          `json:"ok"`
		Restarted    bool          `json:"restarted"`
		RestartError string        `json:"restart_error"`
		Status       ServiceStatus `json:"status"`
	}
	_ = json.NewDecoder(saveResp.Body).Decode(&saveBody)
	_ = saveResp.Body.Close()
	if saveResp.StatusCode != http.StatusOK || !saveBody.OK || !saveBody.Restarted || saveBody.RestartError != "" {
		t.Fatalf("expected smooth restart on DNS save, got code=%d body=%+v", saveResp.StatusCode, saveBody)
	}
	if !saveBody.Status.Running || saveBody.Status.PID == initialPID {
		t.Fatalf("expected new running PID after restart (old=%d, new=%d)", initialPID, saveBody.Status.PID)
	}
	newPID := saveBody.Status.PID

	// Verify generated xray-config.json contains exact "dns" section with UseIPv4
	rawXrayCfg, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	var genCfg XrayFullConfig
	if err := json.Unmarshal(rawXrayCfg, &genCfg); err != nil {
		t.Fatal(err)
	}
	if genCfg.DNS == nil || genCfg.DNS.QueryStrategy != "UseIPv4" ||
		len(genCfg.DNS.Servers) != 1 || genCfg.DNS.Servers[0] != "https://1.1.1.1/dns-query" {
		t.Fatalf("unexpected generated Xray DNS config: %+v", genCfg.DNS)
	}

	// Verify reloaded store keeps optional empty secondaryDns=""
	reloadedStore, err := LoadDataStore(dataPath)
	if err != nil {
		t.Fatal(err)
	}
	if reloadedStore.Snapshot().Settings.SecondaryDNS != "" {
		t.Fatalf("expected empty optional secondaryDns to persist across reload, got %q", reloadedStore.Snapshot().Settings.SecondaryDNS)
	}

	// Attempt to save invalid DNS -> must return HTTP 400 and leave running xray-core untouched
	badSet := store.Snapshot().Settings
	badSet.PrimaryDNS = "http://invalid-plain-http/dns-query"
	badBytes, _ := json.Marshal(badSet)
	badResp, err := http.Post(ts.URL+"/api/settings", "application/json", bytes.NewReader(badBytes))
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 on invalid DNS, got %d", badResp.StatusCode)
	}
	if !srv.xray.IsRunning() || srv.xray.Status(mockXray).PID != newPID {
		t.Fatalf("invalid DNS request must not disrupt running xray-core instance")
	}
}
