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

	// Requirement 4: domainStrategy "AsIs", sniffing routeOnly: true, tcpNoDelay: true, tcpKeepAliveIdle: 300
	if parsed.Routing.DomainStrategy != "AsIs" {
		t.Fatalf("expected routing.domainStrategy=AsIs, got %q", parsed.Routing.DomainStrategy)
	}
	if len(parsed.Inbounds) == 0 || parsed.Inbounds[0].Sniffing == nil || !parsed.Inbounds[0].Sniffing.RouteOnly {
		t.Fatalf("expected dokodemo-door tproxy-in sniffing routeOnly=true")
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
	} {
		if !strings.Contains(html, required) {
			t.Fatalf("embedded Web UI missing %q", required)
		}
	}
	if strings.Contains(html, "setInterval(") || strings.Contains(html, "new WebSocket") {
		t.Fatalf("embedded Web UI must not contain background setInterval polling or WebSocket log streaming")
	}
}
