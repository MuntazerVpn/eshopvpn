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

func TestShareURIExportAndEditPreservation(t *testing.T) {
	// 1. VLESS WS + TLS + AllowInsecure + ALPN http/1.1 + Fingerprint
	vlessOrig := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@104.16.1.1:443?allowInsecure=1&host=cdn.example.com&encryption=none&security=tls&insecure=1&alpn=http%2F1.1&path=%2Fws%3Fed%3D2048&type=ws&sni=sni.example.com&fp=chrome#My-VLESS"
	nVLESS, err := ParseLink(vlessOrig, "manual")
	if err != nil {
		t.Fatalf("parse vless failed: %v", err)
	}
	sharedVLESS, err := BuildShareURI(*nVLESS)
	if err != nil {
		t.Fatalf("BuildShareURI vless failed: %v", err)
	}
	for _, wantSub := range []string{
		"vless://b831381d-6324-4d53-ad4f-8cda48b30811@104.16.1.1:443?",
		"encryption=none",
		"security=tls",
		"type=ws",
		"host=cdn.example.com",
		"path=%2Fws%3Fed%3D2048",
		"sni=sni.example.com",
		"fp=chrome",
		"alpn=http%2F1.1",
		"allowInsecure=1",
		"insecure=1",
		"#My-VLESS",
	} {
		if !strings.Contains(sharedVLESS, wantSub) {
			t.Fatalf("exported VLESS URI %q missing expected token %q", sharedVLESS, wantSub)
		}
	}
	rtVLESS, err := ParseLink(sharedVLESS, "manual")
	if err != nil || rtVLESS.Name != "My-VLESS" || !rtVLESS.Outbound.StreamSettings.TLSSettings.AllowInsecure ||
		rtVLESS.Outbound.StreamSettings.WSSettings.Host != "cdn.example.com" {
		t.Fatalf("round-trip VLESS mismatch: err=%v node=%+v", err, rtVLESS)
	}

	// 2. VLESS TCP + XTLS-Vision + Reality (flow, pbk, sid, spx)
	vlessReality := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@198.51.100.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM&sid=a1b2c3d4&spx=%2Fspider&type=tcp#Reality+Fast"
	nReal, err := ParseLink(vlessReality, "manual")
	if err != nil {
		t.Fatal(err)
	}
	sharedReal, err := BuildShareURI(*nReal)
	if err != nil {
		t.Fatal(err)
	}
	for _, wantSub := range []string{
		"flow=xtls-rprx-vision",
		"security=reality",
		"pbk=cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM",
		"sid=a1b2c3d4",
		"spx=%2Fspider",
	} {
		if !strings.Contains(sharedReal, wantSub) {
			t.Fatalf("exported Reality URI %q missing %q", sharedReal, wantSub)
		}
	}
	rtReal, err := ParseLink(sharedReal, "manual")
	if err != nil || rtReal.Name != "Reality+Fast" ||
		rtReal.Outbound.StreamSettings.RealitySettings.PublicKey != "cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM" ||
		rtReal.Outbound.StreamSettings.RealitySettings.ShortID != "a1b2c3d4" ||
		rtReal.Outbound.StreamSettings.RealitySettings.SpiderX != "/spider" {
		t.Fatalf("round-trip Reality mismatch: err=%v", err)
	}

	// 3. Trojan, VMess, Classic Shadowsocks, and Shadowsocks-2022 round-trips
	key16 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	vmessSample := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"VMess Node","add":"172.67.1.2","port":"443","id":"27848739-7e62-4138-9fd3-098a63964b6b","aid":"0","scy":"auto","net":"ws","type":"none","host":"vm.host.io","path":"/v2","tls":"tls","sni":"vm.sni.io","alpn":"h2,http/1.1","fp":"firefox","allowInsecure":true}`))
	cases := []string{
		"trojan://p%40ss%3Aword123@104.18.2.2:443?type=httpupgrade&security=tls&host=tr.example.com&sni=sni.tr.example.com&fp=safari&alpn=http%2F1.1&allowInsecure=1&path=%2Fup#Trojan%20Server",
		vmessSample,
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:mySecretPass!")) + "@203.0.113.8:8388#Classic-SS",
		fmt.Sprintf("ss://2022-blake3-aes-128-gcm:%s@203.0.113.9:8388#Modern-SS2022", key16),
	}
	for _, rawLink := range cases {
		parsedNode, pErr := ParseLink(rawLink, "manual")
		if pErr != nil {
			t.Fatalf("ParseLink(%q) failed: %v", rawLink, pErr)
		}
		exported, eErr := BuildShareURI(*parsedNode)
		if eErr != nil {
			t.Fatalf("BuildShareURI(%s) failed: %v", parsedNode.Protocol, eErr)
		}
		reParsed, rErr := ParseLink(exported, "manual")
		if rErr != nil {
			t.Fatalf("re-parse exported %s URI %q failed: %v", parsedNode.Protocol, exported, rErr)
		}
		if reParsed.Protocol != parsedNode.Protocol || reParsed.Address != parsedNode.Address ||
			reParsed.Port != parsedNode.Port || reParsed.Name != parsedNode.Name {
			t.Fatalf("round-trip metadata mismatch for %s: got %+v want %+v", parsedNode.Protocol, reParsed, parsedNode)
		}
	}

	// 4. End-to-end API test: Import -> Edit via /api/nodes/save -> Export via /api/nodes/share must reflect edits
	store, err := LoadDataStore(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &AppServer{store: store, xray: NewXrayManager(), activePort: 2017}
	ts := httptest.NewServer(srv.buildRoutes())
	defer ts.Close()

	impPayload, _ := json.Marshal(map[string]string{"input": vlessOrig})
	impResp, err := http.Post(ts.URL+"/api/import", "application/json", bytes.NewReader(impPayload))
	if err != nil {
		t.Fatal(err)
	}
	_ = impResp.Body.Close()
	nodeID := store.Snapshot().Nodes[0].ID

	editSpec := ExtractNodeEditSpec(store.Snapshot().Nodes[0])
	editSpec.Remarks = "Edited-BugHost"
	editSpec.Address = "104.21.88.99"
	editSpec.Port = 8443
	editSpec.Host = "new-bug.isp.example"
	editSpec.SNI = "new-sni.isp.example"
	editSpec.Path = "/new-ws"
	editSpec.ALPN = []string{"http/1.1"}
	editSpec.AllowInsecure = true
	editSpec.Fingerprint = "firefox"

	saveBytes, _ := json.Marshal(editSpec)
	saveResp, err := http.Post(ts.URL+"/api/nodes/save", "application/json", bytes.NewReader(saveBytes))
	if err != nil {
		t.Fatal(err)
	}
	_ = saveResp.Body.Close()

	shareResp, err := http.Get(ts.URL + "/api/nodes/share?id=" + nodeID)
	if err != nil {
		t.Fatal(err)
	}
	var shareBody struct {
		OK  bool   `json:"ok"`
		URI string `json:"uri"`
	}
	_ = json.NewDecoder(shareResp.Body).Decode(&shareBody)
	_ = shareResp.Body.Close()
	if shareResp.StatusCode != http.StatusOK || !shareBody.OK {
		t.Fatalf("GET /api/nodes/share failed: status=%d body=%+v", shareResp.StatusCode, shareBody)
	}
	for _, editedToken := range []string{
		"@104.21.88.99:8443?",
		"host=new-bug.isp.example",
		"sni=new-sni.isp.example",
		"path=%2Fnew-ws",
		"fp=firefox",
		"alpn=http%2F1.1",
		"allowInsecure=1",
		"#Edited-BugHost",
	} {
		if !strings.Contains(shareBody.URI, editedToken) {
			t.Fatalf("shared URI after Edit did not reflect edited field %q: %s", editedToken, shareBody.URI)
		}
	}
}

func TestTProxyOnlyInboundsAndLegacySettingsCompat(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Legacy data.json containing old socks_port/http_port/lan_access & camelCase variants must load without error
	legacyFile := filepath.Join(tmpDir, "legacy.json")
	legacyContent := `{
		"active_node_id": "",
		"settings": {
			"listen_addr": "0.0.0.0:2017",
			"tproxy_port": 12345,
			"socks_port": 10808,
			"http_port": 10809,
			"lan_access": true,
			"socksPort": 10808,
			"httpPort": 10809,
			"allowLan": true
		},
		"subscriptions": [],
		"nodes": []
	}`
	if err := os.WriteFile(legacyFile, []byte(legacyContent), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := LoadDataStore(legacyFile)
	if err != nil {
		t.Fatalf("expected legacy config with removed SOCKS/HTTP fields to load cleanly, got: %v", err)
	}

	node, err := ParseLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@104.16.1.1:443?type=ws&security=tls&sni=example.com#TProxyOnly", "manual")
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Update(true, func(d *AppData) error {
		d.Nodes = []Node{*node}
		d.ActiveNodeID = node.ID
		return nil
	})

	// 2. Generated xray-config.json must contain ONLY tproxy-in on port 12345 (no socks or http inbound)
	cfgBytes, _, err := GenerateXrayConfig(store.Snapshot(), 25)
	if err != nil {
		t.Fatal(err)
	}
	var cfg XrayFullConfig
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Inbounds) != 1 || cfg.Inbounds[0].Tag != "tproxy-in" || cfg.Inbounds[0].Port != 12345 || cfg.Inbounds[0].Protocol != "dokodemo-door" {
		t.Fatalf("expected single tproxy-in inbound on port 12345, got %+v", cfg.Inbounds)
	}
	if strings.Contains(string(cfgBytes), "socks-in") || strings.Contains(string(cfgBytes), "http-in") {
		t.Fatalf("generated xray-config.json must not contain socks-in or http-in:\n%s", string(cfgBytes))
	}

	// 3. Verify Web UI HTML has Share modal, Copy fallback, Live Traffic widget, and no manual SOCKS/HTTP settings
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

	for _, mustHave := range []string{
		"openShareModal(",
		"Copy Link",
		"execCommand('copy')",
		"Copied!",
		"Live Traffic",
		"/api/traffic",
		"document.visibilityState === 'visible'",
		"Total ↓",
		"Total ↑",
	} {
		if !strings.Contains(html, mustHave) {
			t.Fatalf("Web UI missing expected element %q", mustHave)
		}
	}
	for _, mustNotHave := range []string{
		"Allow LAN SOCKS5",
		"setLANAccess",
		"setSocksPort",
		"setHTTPPort",
		"10808",
		"10809",
	} {
		if strings.Contains(html, mustNotHave) {
			t.Fatalf("Web UI must not contain removed SOCKS5/HTTP element %q", mustNotHave)
		}
	}
}

func TestOnDemandWANTrafficDetectionAndEndpoint(t *testing.T) {
	tmpDir := t.TempDir()
	devPath := filepath.Join(tmpDir, "dev")
	routePath := filepath.Join(tmpDir, "route")

	// Include >4GiB counters and no-space-after-colon formatting to verify robust 64-bit /proc/net/dev parsing
	devContent := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 50000      120    0    0    0     0          0         0    50000      120    0    0    0     0       0          0
br-lan: 104857600 9000    0    0    0     0          0         0 209715200    9500    0    0    0     0       0          0
  eth0: 5368709120 40000  0    0    0     0          0         0 1073741824  30000    0    0    0     0       0          0
pppoe-wan:8589934592 80000 0   0    0     0          0         0 2147483648  60000    0    0    0     0       0          0
`
	if err := os.WriteFile(devPath, []byte(devContent), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Default route points to eth0 (metric 10) vs pppoe-wan (metric 5) -> must pick lowest-metric active default route pppoe-wan
	routeContent := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
br-lan	001FA8C0	00000000	0001	0	0	0	00FFFFFF	0	0	0
eth0	00000000	0101A8C0	0003	0	0	10	00000000	0	0	0
pppoe-wan	00000000	010010AC	0003	0	0	5	00000000	0	0	0
`
	if err := os.WriteFile(routePath, []byte(routeContent), 0600); err != nil {
		t.Fatal(err)
	}

	sample, err := readWANTrafficFromProc(routePath, devPath)
	if err != nil {
		t.Fatalf("readWANTrafficFromProc failed: %v", err)
	}
	if !sample.OK || sample.Interface != "pppoe-wan" || sample.RxBytes != 8589934592 || sample.TxBytes != 2147483648 || sample.TimestampMs <= 0 {
		t.Fatalf("unexpected WAN sample from default route: %+v", sample)
	}

	// 2. When /proc/net/route has no default route, fallback order must pick pppoe-wan -> wan -> eth0 -> eth1
	noDefaultRoute := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
br-lan	001FA8C0	00000000	0001	0	0	0	00FFFFFF	0	0	0
`
	_ = os.WriteFile(routePath, []byte(noDefaultRoute), 0600)
	devEthOnly := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0
  eth1: 999 2 0 0 0 0 0 0 888 2 0 0 0 0 0 0
  eth0: 777 2 0 0 0 0 0 0 666 2 0 0 0 0 0 0
`
	_ = os.WriteFile(devPath, []byte(devEthOnly), 0600)

	fbSample, err := readWANTrafficFromProc(routePath, devPath)
	if err != nil {
		t.Fatal(err)
	}
	if fbSample.Interface != "eth0" || fbSample.RxBytes != 777 || fbSample.TxBytes != 666 {
		t.Fatalf("expected fallback to eth0 ahead of eth1, got %+v", fbSample)
	}

	// 3. Live GET /api/traffic HTTP endpoint test against real Linux /proc/net/dev
	store, err := LoadDataStore(filepath.Join(tmpDir, "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &AppServer{store: store, xray: NewXrayManager(), activePort: 2017}
	ts := httptest.NewServer(srv.buildRoutes())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/traffic")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/traffic HTTP %d", resp.StatusCode)
	}
	var liveSample WANTrafficSample
	if err := json.NewDecoder(resp.Body).Decode(&liveSample); err != nil {
		t.Fatal(err)
	}
	if !liveSample.OK || liveSample.Interface == "" || liveSample.TimestampMs <= 0 {
		t.Fatalf("unexpected live /api/traffic payload: %+v", liveSample)
	}
}

func TestBatchRealHTTP204AutoPickAndSmartFailover(t *testing.T) {
	tmpDir := t.TempDir()

	// Python3 mock xray binary that honors both live tproxy-in configs and single/batch test HTTP proxy inbounds,
	// simulating distinct per-server latencies based on outbound target address:
	//   - 198.51.100.1 -> Dead server (HTTP 502)
	//   - 198.51.100.2 -> Slow working server (~160 ms, HTTP 204)
	//   - 198.51.100.3 -> Fast working server (~10 ms, HTTP 204)
	mockXray := filepath.Join(tmpDir, "mock-xray-smart")
	pyMock := `#!/usr/bin/env python3
import json, signal, socket, sys, threading, time

args = sys.argv[1:]
if len(args) >= 1 and args[0] == "version":
    print("Xray 25.1.30 (Xray, Penetrates Everything.)")
    sys.exit(0)
if "-test" in args:
    sys.exit(0)

conf_path = args[args.index("-c") + 1]
with open(conf_path, "r") as f:
    cfg = json.load(f)

out_addr = {}
for ob in cfg.get("outbounds", []):
    tag = ob.get("tag", "")
    vnext = ob.get("settings", {}).get("vnext", [])
    if vnext:
        out_addr[tag] = vnext[0].get("address", "")

in_to_out = {}
for rule in cfg.get("routing", {}).get("rules", []):
    for itag in rule.get("inboundTag", []):
        in_to_out[itag] = rule.get("outboundTag", "proxy")

def serve_http_inbound(port, target_ip):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)
    while True:
        try:
            conn, _ = srv.accept()
        except Exception:
            return
        def handle(c, ip):
            try:
                c.recv(4096)
                if ip == "198.51.100.1":
                    c.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                elif ip == "198.51.100.2":
                    time.sleep(0.16)
                    c.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                else:
                    time.sleep(0.01)
                    c.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            finally:
                c.close()
        threading.Thread(target=handle, args=(conn, target_ip), daemon=True).start()

for ib in cfg.get("inbounds", []):
    if ib.get("protocol") == "http":
        itag = ib.get("tag", "")
        otag = in_to_out.get(itag, "proxy")
        ip = out_addr.get(otag, "")
        threading.Thread(target=serve_http_inbound, args=(int(ib["port"]), ip), daemon=True).start()

signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
while True:
    time.sleep(1)
`
	if err := os.WriteFile(mockXray, []byte(pyMock), 0755); err != nil {
		t.Fatal(err)
	}

	nDead, err := ParseLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@198.51.100.1:443?type=ws&security=tls&sni=example.com#DeadServer", "manual")
	if err != nil {
		t.Fatal(err)
	}
	nDead.ID = "node-dead"

	nSlow, err := ParseLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@198.51.100.2:443?type=ws&security=tls&sni=example.com#SlowServer", "manual")
	if err != nil {
		t.Fatal(err)
	}
	nSlow.ID = "node-slow"

	nFast, err := ParseLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@198.51.100.3:443?type=ws&security=tls&sni=example.com#FastServer", "manual")
	if err != nil {
		t.Fatal(err)
	}
	nFast.ID = "node-fast"

	store, err := LoadDataStore(filepath.Join(tmpDir, "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Update(true, func(d *AppData) error {
		d.Settings.XrayBin = mockXray
		d.Settings.XrayConfPath = filepath.Join(tmpDir, "xray-config.json")
		d.Settings.EnableTProxy = false
		d.Settings.EnableFailover = true
		d.Settings.FailoverIntervalSec = 30
		d.Settings.FailoverThreshold = 2
		d.Nodes = []Node{*nDead, *nSlow, *nFast}
		d.ActiveNodeID = nDead.ID
		return nil
	})

	srv := &AppServer{store: store, xray: NewXrayManager(), activePort: 2017}
	ts := httptest.NewServer(srv.buildRoutes())
	defer ts.Close()
	defer srv.xray.Stop()

	// 1. Batch Real HTTP 204 test (/api/nodes/realping-all)
	batchReq, _ := json.Marshal(map[string]any{"url": "http://cp.cloudflare.com/generate_204"})
	batchResp, err := http.Post(ts.URL+"/api/nodes/realping-all", "application/json", bytes.NewReader(batchReq))
	if err != nil {
		t.Fatal(err)
	}
	var batchBody struct {
		OK       bool           `json:"ok"`
		Tested   int            `json:"tested"`
		Passed   int            `json:"passed"`
		Results  map[string]int `json:"results"`
		BestID   string         `json:"best_id"`
		BestName string         `json:"best_name"`
		BestMs   int            `json:"best_ms"`
	}
	_ = json.NewDecoder(batchResp.Body).Decode(&batchBody)
	_ = batchResp.Body.Close()

	if !batchBody.OK || batchBody.Tested != 3 || batchBody.Passed != 2 {
		t.Fatalf("unexpected batch HTTP 204 summary: %+v", batchBody)
	}
	if batchBody.Results["node-dead"] != -1 {
		t.Fatalf("expected dead server to report -1, got %d", batchBody.Results["node-dead"])
	}
	if batchBody.BestID != "node-fast" || batchBody.Results["node-fast"] >= batchBody.Results["node-slow"] {
		t.Fatalf("expected node-fast to win over node-slow: results=%+v best=%s", batchBody.Results, batchBody.BestID)
	}

	// 2. Auto-Pick Fastest (/api/nodes/autopick) must select node-fast immediately
	pickResp, err := http.Post(ts.URL+"/api/nodes/autopick", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	var pickBody struct {
		OK       bool   `json:"ok"`
		BestID   string `json:"best_id"`
		BestName string `json:"best_name"`
	}
	_ = json.NewDecoder(pickResp.Body).Decode(&pickBody)
	_ = pickResp.Body.Close()
	if !pickBody.OK || pickBody.BestID != "node-fast" || store.Snapshot().ActiveNodeID != "node-fast" {
		t.Fatalf("Auto-Pick Fastest did not select node-fast: body=%+v active=%s", pickBody, store.Snapshot().ActiveNodeID)
	}

	// 3. Smart Auto-Failover Watchdog: switch active node back to node-dead, start tunnel, and trigger 2 strikes
	_ = store.Update(true, func(d *AppData) error {
		d.ActiveNodeID = "node-dead"
		return nil
	})
	startResp, err := http.Post(ts.URL+"/api/start", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = startResp.Body.Close()
	if !srv.xray.IsRunning() {
		t.Fatalf("expected tunnel to be running before failover test")
	}
	oldPID := srv.xray.Status(mockXray).PID

	// Strike 1 (below threshold=2): must NOT switch yet
	switched1, cur1, _ := srv.evaluateFailoverOnce(context.Background(), "http://cp.cloudflare.com/generate_204")
	if switched1 || cur1 != "node-dead" || store.Snapshot().ActiveNodeID != "node-dead" {
		t.Fatalf("expected strike 1/2 to keep node-dead, got switched=%v cur=%s", switched1, cur1)
	}

	// Strike 2 (reaches threshold=2): must probe backups and switch automatically to fastest server (node-fast)
	switched2, newID, fErr := srv.evaluateFailoverOnce(context.Background(), "http://cp.cloudflare.com/generate_204")
	if fErr != nil || !switched2 || newID != "node-fast" {
		t.Fatalf("expected strike 2/2 to auto-failover to node-fast, got switched=%v newID=%s err=%v", switched2, newID, fErr)
	}
	if store.Snapshot().ActiveNodeID != "node-fast" {
		t.Fatalf("store ActiveNodeID not updated to node-fast: %s", store.Snapshot().ActiveNodeID)
	}
	stAfter := srv.xray.Status(mockXray)
	if !stAfter.Running || stAfter.ActiveNodeID != "node-fast" || stAfter.PID == oldPID {
		t.Fatalf("expected xray-core to restart onto node-fast (oldPID=%d status=%+v)", oldPID, stAfter)
	}
}

func TestIPv6LeakProtectionAssetsAndSettings(t *testing.T) {
	// 1. Default settings must enable BlockIPv6 by default
	def := DefaultSettings()
	if !def.BlockIPv6 {
		t.Fatalf("expected DefaultSettings().BlockIPv6 to be true")
	}
	if def.EnableFailover || def.FailoverIntervalSec != 60 || def.FailoverThreshold != 2 {
		t.Fatalf("unexpected default failover settings: %+v", def)
	}

	// 2. Verify scripts/tproxy.sh implements BLOCK_IPV6 forward reject + drop fallback while preserving reserved_v6
	tpBytes, err := os.ReadFile("scripts/tproxy.sh")
	if err != nil {
		t.Fatal(err)
	}
	tp := string(tpBytes)
	for _, token := range []string{
		`BLOCK_IPV6="${BLOCK_IPV6:-1}"`,
		"chain forward",
		"ip6 daddr @reserved_v6 return",
		"meta nfproto ipv6 meta l4proto tcp reject with tcp reset",
		"meta nfproto ipv6 drop",
	} {
		if !strings.Contains(tp, token) {
			t.Fatalf("scripts/tproxy.sh missing IPv6 leak protection rule %q", token)
		}
	}

	// 3. Verify Web UI exposes Test All (204), Sort: Best, Auto-Pick Fastest, Smart Auto-Failover, and Block IPv6 Leak
	htmlBytes, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	for _, token := range []string{
		"Test All (204)",
		"Sort: Best",
		"Auto-Pick Fastest",
		"/api/nodes/realping-all",
		"/api/nodes/autopick",
		"Smart Auto-Failover",
		"setEnableFailover",
		"Block IPv6 Leak",
		"setBlockIPv6",
	} {
		if !strings.Contains(html, token) {
			t.Fatalf("web/index.html missing expected UI token %q", token)
		}
	}
}

func TestOpenWrt25CompatibilityHardening(t *testing.T) {
	// 1. Verify tproxy.sh places all local/loopback/LAN/management bypasses strictly BEFORE QUIC drop, socket transparent, and tproxy rules
	tpBytes, err := os.ReadFile("scripts/tproxy.sh")
	if err != nil {
		t.Fatal(err)
	}
	tp := string(tpBytes)

	preroutingStart := strings.Index(tp, "chain prerouting {")
	if preroutingStart < 0 {
		t.Fatalf("chain prerouting not found in scripts/tproxy.sh")
	}
	preroutingBlock := tp[preroutingStart:]
	if endIdx := strings.Index(preroutingBlock, "$FORWARD_CHAIN"); endIdx > 0 {
		preroutingBlock = preroutingBlock[:endIdx]
	}

	firstInterceptIdx := len(preroutingBlock)
	for _, interceptToken := range []string{
		"$QUIC_RULE",
		"socket transparent 1",
		"tproxy ip to 127.0.0.1:",
	} {
		idx := strings.Index(preroutingBlock, interceptToken)
		if idx < 0 {
			t.Fatalf("missing %q in chain prerouting", interceptToken)
		}
		if idx < firstInterceptIdx {
			firstInterceptIdx = idx
		}
	}

	for _, topBypassToken := range []string{
		"meta mark $XRAY_MARK return",
		"$IFACE_FALLBACK_RULES",
		"ip daddr 127.0.0.0/8 return",
		"ip6 daddr ::1/128 return",
		"ip daddr @local_addr_v4 tcp dport { $MGMT_PORTS } return",
		"ip daddr @local_addr_v4 return",
		"ip6 daddr @local_addr_v6 return",
		"$FIB_PREROUTING_RULES",
		"ip daddr @reserved_v4 return",
		"ip6 daddr @reserved_v6 return",
		"udp dport 3478 return",
	} {
		bIdx := strings.Index(preroutingBlock, topBypassToken)
		if bIdx < 0 {
			t.Fatalf("missing top-of-chain bypass %q in chain prerouting", topBypassToken)
		}
		if bIdx >= firstInterceptIdx {
			t.Fatalf("bypass %q (pos %d) must appear strictly BEFORE any QUIC/mark/tproxy rule (pos %d)",
				topBypassToken, bIdx, firstInterceptIdx)
		}
	}

	for _, mustTP := range []string{
		`MGMT_PORTS="22, 80, 443, 2017"`,
		`BLOCK_QUIC="${BLOCK_QUIC:-0}"`,
		`ROUTE_TABLE_HEX="$(printf '%x' "$ROUTE_TABLE"`,
		`if ! apply_nft_ruleset "drop" "0"; then`,
	} {
		if !strings.Contains(tp, mustTP) {
			t.Fatalf("scripts/tproxy.sh missing expected fix %q", mustTP)
		}
	}
	if strings.Contains(tp, "0x0*64") {
		t.Fatalf("scripts/tproxy.sh must not contain hardcoded 0x0*64 for ROUTE_TABLE")
	}
	if strings.Contains(preroutingBlock, "udp dport 443 drop") {
		t.Fatalf("udp dport 443 drop must not be hardcoded in chain prerouting (must use configurable $QUIC_RULE)")
	}
	if strings.Contains(preroutingBlock, "meta l4proto { tcp, udp } socket transparent 1") {
		t.Fatalf("socket transparent shortcut must apply to TCP only so write-only UDP reply sockets never swallow DNS")
	}
	if !strings.Contains(preroutingBlock, "meta l4proto tcp socket transparent 1") {
		t.Fatalf("expected TCP-only socket transparent rule in chain prerouting")
	}

	// Verify hotplug script exists for refreshing @local_addr_v4 on WAN PPPoE/DHCP renewals
	hpBytes, err := os.ReadFile("scripts/eshopvpn.hotplug")
	if err != nil {
		t.Fatalf("missing scripts/eshopvpn.hotplug: %v", err)
	}
	if !strings.Contains(string(hpBytes), "ifupdate") || !strings.Contains(string(hpBytes), `"$TPROXY_SCRIPT" restart`) {
		t.Fatalf("scripts/eshopvpn.hotplug missing WAN ifup/ifupdate refresh logic")
	}

	// 2. Verify DefaultSettings().BlockQUIC is false and FWMark=1 sanitizes to 255
	s := DefaultSettings()
	if s.BlockQUIC {
		t.Fatalf("expected DefaultSettings().BlockQUIC to be false so WhatsApp VoIP calls work out of the box")
	}
	s.FWMark = 1
	sanitizeSettings(&s)
	if s.FWMark != 255 {
		t.Fatalf("expected FWMark=1 to be sanitized to 255 to avoid colliding with kernel TProxy FWMARK=1, got %d", s.FWMark)
	}

	// 3. Verify LuCI ACL, Menu, and View fixes
	aclRaw, err := os.ReadFile("luci/luci-app-eshopvpn.acl.json")
	if err != nil {
		t.Fatal(err)
	}
	var aclDoc map[string]struct {
		Description string `json:"description"`
		Read        struct {
			File map[string][]string `json:"file"`
			Ubus map[string][]string `json:"ubus"`
			UCI  []string            `json:"uci"`
		} `json:"read"`
		Write struct {
			File map[string][]string `json:"file"`
			Ubus map[string][]string `json:"ubus"`
			UCI  []string            `json:"uci"`
		} `json:"write"`
	}
	if err := json.Unmarshal(aclRaw, &aclDoc); err != nil {
		t.Fatalf("unmarshal luci-app-eshopvpn.acl.json: %v", err)
	}
	aclEntry, ok := aclDoc["luci-app-eshopvpn"]
	if !ok {
		t.Fatalf("missing luci-app-eshopvpn root key in ACL JSON")
	}
	for path, perms := range aclEntry.Read.File {
		if strings.Contains(path, "*") {
			t.Fatalf("wildcard path %q forbidden in OpenWrt 25 read ACL", path)
		}
		for _, p := range perms {
			if p == "exec" {
				t.Fatalf("exec grant on %q must not appear in read ACL scope", path)
			}
		}
	}

	viewRaw, err := os.ReadFile("luci/luci-eshopvpn-view.js")
	if err != nil {
		t.Fatal(err)
	}
	viewJS := string(viewRaw)
	if !strings.Contains(viewJS, "st && st.running && st.activePort") {
		t.Fatalf("luci-eshopvpn-view.js must check st.running && st.activePort before showing (Running)")
	}
	if !strings.Contains(viewJS, "if (!hasPendingChanges)") {
		t.Fatalf("luci-eshopvpn-view.js must avoid duplicate reload when ucitrack already reloads pending UCI changes")
	}

	// 4. Verify eshopvpn.init checks @.settings.xray_bin BEFORE default `command -v xray` and manages K${STOP}eshopvpn
	initRaw, err := os.ReadFile("scripts/eshopvpn.init")
	if err != nil {
		t.Fatal(err)
	}
	initSh := string(initRaw)
	customBinIdx := strings.Index(initSh, "@.settings.xray_bin")
	defaultBinIdx := strings.Index(initSh, "command -v xray ")
	if customBinIdx < 0 || defaultBinIdx < 0 || customBinIdx >= defaultBinIdx {
		t.Fatalf("scripts/eshopvpn.init must check @.settings.xray_bin (%d) BEFORE default command -v xray (%d)", customBinIdx, defaultBinIdx)
	}
	if !strings.Contains(initSh, "K${STOP}eshopvpn") || !strings.Contains(initSh, "/etc/rc.d/K*eshopvpn") {
		t.Fatalf("scripts/eshopvpn.init must manage both S and K rc.d symlinks consistently")
	}

	// 5. Verify install.sh fixes: root check before --uninstall, strict armv7 match, mandatory dep verification, integer sleep, ucitrack cleanup
	instRaw, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	inst := string(instRaw)
	for _, token := range []string{
		"detect_openwrt_version",
		"create_rollback_snapshot",
		"rollback_on_failure",
		"restore_backed_up_system_configs",
		"PREFLIGHT_REQ_KB=46080",
		"validate_json_file",
		"check_flash_space",
		"verify_mandatory_deps",
		"armv7l|armv7*)",
		"ucitrack.@eshopvpn[0]",
		"/etc/hotplug.d/iface/99-eshopvpn",
		"/overlay",
		"/tmp/luci-indexcache*",
		"/tmp/luci-modulecache/",
		"/etc/init.d/uhttpd",
	} {
		if !strings.Contains(inst, token) {
			t.Fatalf("install.sh missing safeguard %q", token)
		}
	}
	if strings.Contains(inst, "armv7l|armv7*|arm)") {
		t.Fatalf("install.sh must not match bare 'arm' (ARMv5/ARMv6) to armv7 binary")
	}
	if strings.Contains(inst, "sleep 0.2") {
		t.Fatalf("install.sh must use BusyBox-compatible integer sleep instead of sleep 0.2")
	}
	rootCheckIdx := strings.Index(inst, `if [ "$(id -u)" != "0" ]; then`)
	uninstallIdx := strings.Index(inst, `if [ "${1:-}" = "--uninstall" ]`)
	if rootCheckIdx < 0 || uninstallIdx < 0 || rootCheckIdx >= uninstallIdx {
		t.Fatalf("install.sh root check (%d) must appear BEFORE --uninstall handler (%d)", rootCheckIdx, uninstallIdx)
	}

	// 6. Verify XrayManager.CanAutoStart rejects missing binary or missing active node
	mgr := NewXrayManager()
	emptyData := AppData{Settings: DefaultSettings()}
	emptyData.Settings.XrayBin = "/nonexistent/xray-binary-check"
	if err := mgr.CanAutoStart(emptyData); err == nil {
		t.Fatalf("expected CanAutoStart to fail when xray binary does not exist")
	}
}




