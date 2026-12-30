package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxSubscriptionBytes caps HTTP subscription responses at 16 MiB to protect
// low-RAM OpenWrt routers (64-256 MiB total RAM) from OOM kills.
const maxSubscriptionBytes = 16 * 1024 * 1024

// defaultSubUserAgent identifies as an Xray/v2rayN-compatible client so upstream
// subscription panels emit modern links (VLESS-Reality, XHTTP, SS-2022, WireGuard).
const defaultSubUserAgent = "eshopvpn/1.0 (Xray-core; OpenWrt; v2rayN/7.24)"

// ============================================================================
// Core Domain & Xray-Core Outbound Data Models
// ============================================================================

// Node represents a single parsed proxy server persisted in data.json and rendered in the UI.
type Node struct {
	ID            string       `json:"id"`
	SubID         string       `json:"sub_id,omitempty"` // "manual" or Subscription.ID
	Name          string       `json:"name"`
	Protocol      string       `json:"protocol"` // vless, vmess, trojan, shadowsocks, wireguard, socks, http
	Badge         string       `json:"badge"`    // VLESS, VMess, Trojan, SS, SS-2022, WG, SOCKS5, HTTP, HTTPS
	Address       string       `json:"address"`  // Bare IPv4, IPv6 (no brackets), or hostname
	Port          int          `json:"port"`
	Net           string       `json:"net,omitempty"` // tcp, ws, grpc, httpupgrade, xhttp, kcp, h2, udp
	TLS           string       `json:"tls,omitempty"` // none, tls, reality
	RawURI        string       `json:"raw_uri,omitempty"`
	LatencyMs     int          `json:"latency_ms"`      // 0 = untested, -1 = timeout/unreachable, >0 = TCP RTT in ms
	RealLatencyMs int          `json:"real_latency_ms"` // 0 = untested, -1 = failed, >0 = Real HTTP 204 RTT via Xray in ms
	Outbound      XrayOutbound `json:"outbound"`
}

// Subscription represents a remote subscription feed persisted in data.json.
type Subscription struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	Enabled   bool   `json:"enabled"`
	UpdatedAt int64  `json:"updated_at"`
	NodeCount int    `json:"node_count"`
	Upload    int64  `json:"upload,omitempty"`
	Download  int64  `json:"download,omitempty"`
	Total     int64  `json:"total,omitempty"`
	Expire    int64  `json:"expire,omitempty"`
	LastError string `json:"last_error,omitempty"`
}

// XrayOutbound models an entry in Xray-core's "outbounds" configuration array.
type XrayOutbound struct {
	Tag            string          `json:"tag"`
	Protocol       string          `json:"protocol"`
	Settings       json.RawMessage `json:"settings"`
	StreamSettings *StreamSettings `json:"streamSettings,omitempty"`
	Mux            *MuxSettings    `json:"mux,omitempty"`
}

// MuxSettings configures Xray stream multiplexing when explicitly enabled.
type MuxSettings struct {
	Enabled         bool   `json:"enabled"`
	Concurrency     int    `json:"concurrency,omitempty"`
	XUDPConcurrency int    `json:"xudpConcurrency,omitempty"`
	XUDPProxyUDP443 string `json:"xudpProxyUDP443,omitempty"`
}

// StreamSettings configures Xray transport and TLS/REALITY security layers.
type StreamSettings struct {
	Network             string               `json:"network,omitempty"`  // tcp, ws, grpc, httpupgrade, xhttp, kcp, http
	Security            string               `json:"security,omitempty"` // none, tls, reality
	TLSSettings         *TLSSettings         `json:"tlsSettings,omitempty"`
	RealitySettings     *RealitySettings     `json:"realitySettings,omitempty"`
	TCPSettings         *TCPSettings         `json:"tcpSettings,omitempty"`
	WSSettings          *WSSettings          `json:"wsSettings,omitempty"`
	GRPCSettings        *GRPCSettings        `json:"grpcSettings,omitempty"`
	HTTPUpgradeSettings *HTTPUpgradeSettings `json:"httpupgradeSettings,omitempty"`
	XHTTPSettings       map[string]any       `json:"xhttpSettings,omitempty"`
	KCPSettings         *KCPSettings         `json:"kcpSettings,omitempty"`
	HTTPSettings        *H2Settings          `json:"httpSettings,omitempty"`
	Sockopt             *Sockopt             `json:"sockopt,omitempty"`
}

// Sockopt configures Linux socket options (SO_MARK for nftables loop prevention,
// TCP_NODELAY + keepalive for lowest latency, and dialerProxy for TLS fragmentation).
type Sockopt struct {
	Mark                 int    `json:"mark,omitempty"`
	TProxy               string `json:"tproxy,omitempty"` // "tproxy", "redirect", "off"
	TCPFastOpen          bool   `json:"tcpFastOpen,omitempty"`
	TCPNoDelay           bool   `json:"tcpNoDelay,omitempty"`
	TCPKeepAliveIdle     int    `json:"tcpKeepAliveIdle,omitempty"`
	TCPKeepAliveInterval int    `json:"tcpKeepAliveInterval,omitempty"`
	DomainStrategy       string `json:"domainStrategy,omitempty"`
	DialerProxy          string `json:"dialerProxy,omitempty"`
}

// TLSSettings configures TLS and uTLS client fingerprinting.
// Supports both legacy allowInsecure and Xray v26+ pinnedPeerCertSha256 (pcs) / verifyPeerCertByName (vcn).
type TLSSettings struct {
	ServerName           string   `json:"serverName,omitempty"`
	AllowInsecure        bool     `json:"allowInsecure,omitempty"`
	ALPN                 []string `json:"alpn,omitempty"`
	Fingerprint          string   `json:"fingerprint,omitempty"`
	PinnedPeerCertSha256 string   `json:"pinnedPeerCertSha256,omitempty"`
	VerifyPeerCertByName string   `json:"verifyPeerCertByName,omitempty"`
	ECHConfigList        string   `json:"echConfigList,omitempty"`
}

// RealitySettings configures XTLS-REALITY client parameters.
type RealitySettings struct {
	Show          bool   `json:"show,omitempty"`
	Fingerprint   string `json:"fingerprint"`             // Required by Xray-core (defaults to "chrome")
	ServerName    string `json:"serverName"`              // Target SNI
	PublicKey     string `json:"publicKey"`               // Server x25519 public key (pbk)
	ShortID       string `json:"shortId"`                 // Hex shortId (sid, 0-16 hex chars)
	SpiderX       string `json:"spiderX,omitempty"`       // Crawler path (spx)
	MLDSA65Verify string `json:"mldsa65Verify,omitempty"` // Optional post-quantum verification key (pqv)
}

type TCPSettings struct {
	Header *TCPHeader `json:"header,omitempty"`
}

type TCPHeader struct {
	Type    string          `json:"type"` // "none" or "http"
	Request *TCPHTTPRequest `json:"request,omitempty"`
}

type TCPHTTPRequest struct {
	Version string              `json:"version,omitempty"`
	Method  string              `json:"method,omitempty"`
	Path    []string            `json:"path,omitempty"`
	Headers map[string][]string `json:"headers,omitempty"`
}

// WSSettings configures WebSocket transport using Xray's top-level Host field.
type WSSettings struct {
	Path            string            `json:"path,omitempty"`
	Host            string            `json:"host,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	HeartbeatPeriod uint32            `json:"heartbeatPeriod,omitempty"`
}

// GRPCSettings configures gRPC (gun / multiMode) transport.
type GRPCSettings struct {
	Authority           string `json:"authority,omitempty"`
	ServiceName         string `json:"serviceName"`
	MultiMode           bool   `json:"multiMode,omitempty"`
	IdleTimeout         int    `json:"idle_timeout,omitempty"`
	HealthCheckTimeout  int    `json:"health_check_timeout,omitempty"`
	PermitWithoutStream bool   `json:"permit_without_stream,omitempty"`
	UserAgent           string `json:"user_agent,omitempty"`
}

// HTTPUpgradeSettings configures HTTP/1.1 Upgrade transport (top-level Host required by Xray).
type HTTPUpgradeSettings struct {
	Path    string            `json:"path,omitempty"`
	Host    string            `json:"host,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

// KCPSettings configures mKCP UDP transport.
type KCPSettings struct {
	MTU              int        `json:"mtu,omitempty"`
	TTI              int        `json:"tti,omitempty"`
	UplinkCapacity   int        `json:"uplinkCapacity,omitempty"`
	DownlinkCapacity int        `json:"downlinkCapacity,omitempty"`
	Congestion       bool       `json:"congestion,omitempty"`
	ReadBufferSize   int        `json:"readBufferSize,omitempty"`
	WriteBufferSize  int        `json:"writeBufferSize,omitempty"`
	Header           *KCPHeader `json:"header,omitempty"`
	Seed             string     `json:"seed,omitempty"`
}

type KCPHeader struct {
	Type   string `json:"type"` // none, srtp, utp, wechat-video, dtls, wireguard, dns
	Domain string `json:"domain,omitempty"`
}

// H2Settings configures legacy HTTP/2 transport (auto-migrated to XHTTP on Xray >= v24.9).
type H2Settings struct {
	Host    []string            `json:"host,omitempty"`
	Path    string              `json:"path,omitempty"`
	Headers map[string][]string `json:"headers,omitempty"`
}

// --- Protocol-Specific Outbound Settings ---

type VLESSOutboundSettings struct {
	VNext []VLESSServer `json:"vnext"`
}
type VLESSServer struct {
	Address string      `json:"address"`
	Port    int         `json:"port"`
	Users   []VLESSUser `json:"users"`
}
type VLESSUser struct {
	ID         string `json:"id"`
	Encryption string `json:"encryption"`
	Flow       string `json:"flow,omitempty"`
	Level      int    `json:"level,omitempty"`
}

type VMessOutboundSettings struct {
	VNext []VMessServer `json:"vnext"`
}
type VMessServer struct {
	Address string      `json:"address"`
	Port    int         `json:"port"`
	Users   []VMessUser `json:"users"`
}
type VMessUser struct {
	ID       string `json:"id"`
	AlterID  int    `json:"alterId"`
	Security string `json:"security"`
	Level    int    `json:"level,omitempty"`
}

type TrojanOutboundSettings struct {
	Servers []TrojanServer `json:"servers"`
}
type TrojanServer struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Password string `json:"password"`
	Level    int    `json:"level,omitempty"`
}

type ShadowsocksOutboundSettings struct {
	Servers []ShadowsocksServer `json:"servers"`
}
type ShadowsocksServer struct {
	Address    string `json:"address"`
	Port       int    `json:"port"`
	Method     string `json:"method"`
	Password   string `json:"password"`
	UoT        bool   `json:"uot,omitempty"`
	UoTVersion int    `json:"uotVersion,omitempty"`
	Level      int    `json:"level,omitempty"`
}

type WireGuardOutboundSettings struct {
	SecretKey   string          `json:"secretKey"`
	Address     []string        `json:"address,omitempty"`
	Peers       []WireGuardPeer `json:"peers"`
	MTU         int             `json:"mtu,omitempty"`
	Reserved    []int           `json:"reserved,omitempty"` // Empty or exact 3-byte array [b0, b1, b2]
	RemoteDNS   []string        `json:"remoteDNS,omitempty"`
	NoKernelTun bool            `json:"noKernelTun"` // True forces Xray userspace stack so netifd/fw4 is untouched
}
type WireGuardPeer struct {
	PublicKey    string   `json:"publicKey"`
	PreSharedKey string   `json:"preSharedKey,omitempty"`
	Endpoint     string   `json:"endpoint"`
	KeepAlive    int      `json:"keepAlive,omitempty"`
	AllowedIPs   []string `json:"allowedIPs,omitempty"`
}

type ProxyServerOutboundSettings struct {
	Servers []ProxyEndpoint `json:"servers"`
}
type ProxyEndpoint struct {
	Address string      `json:"address"`
	Port    int         `json:"port"`
	Users   []ProxyAuth `json:"users,omitempty"`
}
type ProxyAuth struct {
	User  string `json:"user"`
	Pass  string `json:"pass"`
	Level int    `json:"level,omitempty"`
}

// ============================================================================
// Universal Link & Subscription Parser Entry Points
// ============================================================================

// ParseLink parses a single share URI (vless, vmess, trojan, ss, wireguard/wg,
// socks/socks5/socks5h, http, https) or a raw WireGuard [Interface]/[Peer] block
// into a Node containing a valid Xray-core outbound configuration.
func ParseLink(raw string, subID string) (*Node, error) {
	line := strings.TrimSpace(raw)
	if line == "" {
		return nil, errors.New("empty link")
	}

	if strings.Contains(line, "[Interface]") && strings.Contains(line, "[Peer]") {
		return parseWireGuardConf(line, subID)
	}

	idx := strings.Index(line, "://")
	if idx <= 0 {
		return nil, errors.New("missing URI scheme in link")
	}
	scheme := strings.ToLower(strings.TrimSpace(line[:idx]))

	var (
		node *Node
		err  error
	)
	switch scheme {
	case "vless":
		node, err = parseVLESS(line)
	case "vmess":
		node, err = parseVMess(line)
	case "trojan":
		node, err = parseTrojan(line)
	case "ss":
		node, err = parseShadowsocks(line)
	case "wireguard", "wg":
		node, err = parseWireGuardURI(line)
	case "socks", "socks5", "socks5h":
		node, err = parseSocks(line)
	case "http", "https":
		node, err = parseHTTPProxy(line, scheme == "https")
	default:
		return nil, fmt.Errorf("unsupported protocol scheme %q", scheme)
	}
	if err != nil {
		return nil, err
	}

	node.SubID = subID
	node.RawURI = line
	if strings.TrimSpace(node.Name) == "" {
		node.Name = fmt.Sprintf("%s-%s:%d", node.Badge, node.Address, node.Port)
	}
	node.ID = generateNodeID(subID, node)
	return node, nil
}

// IsLikelySubscriptionURL distinguishes an HTTP/HTTPS subscription endpoint from an
// HTTP/HTTPS forward proxy node URI in the unified "Add Link or Subscription" input.
func IsLikelySubscriptionURL(input string) bool {
	trimmed := strings.TrimSpace(input)
	if strings.ContainsAny(trimmed, "\r\n") {
		return false
	}
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return false
	}
	if u.User != nil && (u.Path == "" || u.Path == "/") && u.RawQuery == "" {
		return false
	}
	return (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Port() == ""
}

// SubFetchResult holds parsed nodes and optional traffic/title metadata from a subscription fetch.
type SubFetchResult struct {
	Nodes    []Node
	Warnings []string
	Title    string
	Upload   int64
	Download int64
	Total    int64
	Expire   int64
}

// FetchSubscription downloads a subscription URL with strict memory and timeout bounds,
// extracts Subscription-Userinfo headers, and auto-detects Base64, Plain-Text, or SIP008 JSON.
func FetchSubscription(ctx context.Context, subURL string, subID string) (*SubFetchResult, error) {
	u, err := url.Parse(strings.TrimSpace(subURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid subscription URL %q", subURL)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", defaultSubUserAgent)
	req.Header.Set("Accept", "*/*")

	client := &http.Client{Timeout: 25 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("subscription HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("subscription server returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionBytes))
	if err != nil {
		return nil, fmt.Errorf("failed reading subscription body: %w", err)
	}

	nodes, warnings, err := ParseSubscriptionContent(body, subID)
	if err != nil {
		return nil, err
	}

	res := &SubFetchResult{Nodes: nodes, Warnings: warnings}
	parseSubHeaders(resp.Header, res)
	return res, nil
}

// ParseSubscriptionContent auto-detects and parses:
//  1. SIP008 Shadowsocks JSON ({"version": 1, "servers": [...]}) or raw JSON array of SIP008 servers
//  2. Base64-encoded URI lists (standard/URL-safe, padded/unpadded)
//  3. Plain-text newline-separated URI lists or raw wg-quick blocks
func ParseSubscriptionContent(raw []byte, subID string) ([]Node, []string, error) {
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(raw), []byte{0xEF, 0xBB, 0xBF})
	if len(trimmed) == 0 {
		return nil, nil, errors.New("subscription content is empty")
	}

	if trimmed[0] == '{' || trimmed[0] == '[' {
		nodes, warnings, err := parseJSONSubscription(trimmed, subID)
		if err != nil {
			return nil, warnings, fmt.Errorf("invalid JSON subscription: %w", err)
		}
		return nodes, warnings, nil
	}

	text := string(trimmed)
	if !containsKnownScheme(text) && !(strings.Contains(text, "[Interface]") && strings.Contains(text, "[Peer]")) {
		decoded, err := decodeBase64Flexible(text)
		if err != nil {
			return nil, nil, fmt.Errorf("content is neither known proxy URIs nor valid Base64: %w", err)
		}
		decTrim := bytes.TrimSpace(decoded)
		if len(decTrim) > 0 && (decTrim[0] == '{' || decTrim[0] == '[') {
			return parseJSONSubscription(decTrim, subID)
		}
		text = string(decTrim)
	}

	if strings.Contains(text, "[Interface]") && strings.Contains(text, "[Peer]") && !containsKnownScheme(text) {
		node, err := parseWireGuardConf(text, subID)
		if err != nil {
			return nil, nil, err
		}
		return []Node{*node}, nil, nil
	}

	var (
		nodes    []Node
		warnings []string
	)
	lines := strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' })
	for idx, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		node, err := ParseLink(line, subID)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("line %d: %v", idx+1, err))
			continue
		}
		nodes = append(nodes, *node)
	}

	if len(nodes) == 0 {
		if len(warnings) > 0 {
			return nil, warnings, fmt.Errorf("no valid nodes parsed (%s)", warnings[0])
		}
		return nil, nil, errors.New("no proxy nodes found in subscription")
	}
	return nodes, warnings, nil
}

// ============================================================================
// 1. VLESS Parser (vless://)
// ============================================================================

func parseVLESS(rawURI string) (*Node, error) {
	p, err := parseStandardProxyURI(rawURI)
	if err != nil {
		return nil, fmt.Errorf("vless URI error: %w", err)
	}
	if p.User == "" {
		return nil, errors.New("vless missing UUID")
	}

	encryption := firstNonEmpty(p.Query.Get("encryption"), "none")
	flow := strings.TrimSpace(p.Query.Get("flow"))

	stream, netLabel, tlsLabel, err := buildStreamSettingsFromQuery(p.Query, p.Host, "")
	if err != nil {
		return nil, fmt.Errorf("vless streamSettings: %w", err)
	}

	// XTLS-Vision flow is only valid on raw TCP (TLS/REALITY) or with VLESS native encryption.
	if strings.Contains(strings.ToLower(flow), "vision") && encryption == "none" && stream.Network != "tcp" {
		flow = ""
	}

	rawSettings, err := json.Marshal(VLESSOutboundSettings{
		VNext: []VLESSServer{{
			Address: p.Host,
			Port:    p.Port,
			Users:   []VLESSUser{{ID: p.User, Encryption: encryption, Flow: flow}},
		}},
	})
	if err != nil {
		return nil, err
	}

	return &Node{
		Name: p.Remark, Protocol: "vless", Badge: "VLESS",
		Address: p.Host, Port: p.Port, Net: netLabel, TLS: tlsLabel,
		Outbound: XrayOutbound{Tag: "proxy", Protocol: "vless", Settings: rawSettings, StreamSettings: stream},
	}, nil
}

// ============================================================================
// 2. VMess Parser (Base64 v2rayN JSON + Modern RFC3986 URI + Shadowrocket)
// ============================================================================

type vmessJSON struct {
	V             flexString `json:"v"`
	PS            string     `json:"ps"`
	Add           string     `json:"add"`
	Port          flexInt    `json:"port"`
	ID            string     `json:"id"`
	Aid           flexInt    `json:"aid"`
	Scy           string     `json:"scy"`
	Security      string     `json:"security"`
	Net           string     `json:"net"`
	Type          string     `json:"type"`
	Host          string     `json:"host"`
	Path          string     `json:"path"`
	TLS           flexString `json:"tls"`
	SNI           string     `json:"sni"`
	ALPN          string     `json:"alpn"`
	FP            string     `json:"fp"`
	AllowInsecure flexBool   `json:"allowInsecure"`
	Insecure      flexBool   `json:"insecure"`
	Mode          string     `json:"mode"`
	Authority     string     `json:"authority"`
	ServiceName   string     `json:"serviceName"`
	Extra         string     `json:"extra"`
}

func parseVMess(rawURI string) (*Node, error) {
	rest := strings.TrimSpace(rawURI[len("vmess://"):])
	if rest == "" {
		return nil, errors.New("empty vmess link")
	}

	var fragmentRemark string
	if hashIdx := strings.IndexByte(rest, '#'); hashIdx >= 0 {
		fragmentRemark = safeQueryUnescape(rest[hashIdx+1:])
		rest = rest[:hashIdx]
	}

	mainPart := rest
	var rawQuery string
	if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
		mainPart = rest[:qIdx]
		rawQuery = rest[qIdx+1:]
	}

	if strings.Contains(mainPart, "@") {
		return parseVMessModernURI(rawURI)
	}

	decoded, err := decodeBase64Flexible(mainPart)
	if err != nil {
		return nil, fmt.Errorf("invalid vmess base64 payload: %w", err)
	}
	decodedTrim := bytes.TrimSpace(decoded)
	if len(decodedTrim) == 0 {
		return nil, errors.New("decoded vmess payload is empty")
	}
	if decodedTrim[0] == '{' {
		return parseVMessV2rayNJSON(decodedTrim, fragmentRemark)
	}
	return parseVMessShadowrocket(string(decodedTrim), rawQuery, fragmentRemark)
}

func parseVMessV2rayNJSON(jsonBytes []byte, remarkOverride string) (*Node, error) {
	var vj vmessJSON
	if err := json.Unmarshal(jsonBytes, &vj); err != nil {
		return nil, fmt.Errorf("invalid vmess JSON: %w", err)
	}

	host := stripIPv6Brackets(strings.TrimSpace(vj.Add))
	port := int(vj.Port)
	uuid := strings.TrimSpace(vj.ID)
	if host == "" || port <= 0 || port > 65535 || uuid == "" {
		return nil, fmt.Errorf("vmess JSON missing valid address/port/id (host=%q, port=%d)", host, port)
	}

	q := make(url.Values)
	netType := strings.ToLower(strings.TrimSpace(firstNonEmpty(vj.Net, "tcp")))
	q.Set("type", netType)
	if vj.Host != "" {
		q.Set("host", vj.Host)
	}
	if vj.Path != "" {
		q.Set("path", vj.Path)
	}
	if vj.Type != "" {
		switch netType {
		case "grpc":
			q.Set("mode", vj.Type)
		case "xhttp", "splithttp":
			if vj.Mode == "" && vj.Type != "none" {
				q.Set("mode", vj.Type)
			}
		default:
			q.Set("headerType", vj.Type)
		}
	}
	if vj.Mode != "" {
		q.Set("mode", vj.Mode)
	}
	if sn := firstNonEmpty(vj.ServiceName); sn != "" {
		q.Set("serviceName", sn)
	} else if netType == "grpc" && vj.Path != "" {
		q.Set("serviceName", vj.Path)
	}
	if vj.Authority != "" {
		q.Set("authority", vj.Authority)
	}
	if (netType == "kcp" || netType == "mkcp") && vj.Path != "" {
		q.Set("seed", vj.Path)
	}
	if vj.Extra != "" {
		q.Set("extra", vj.Extra)
	}

	switch strings.ToLower(strings.TrimSpace(string(vj.TLS))) {
	case "tls", "1", "true":
		q.Set("security", "tls")
	case "reality":
		q.Set("security", "reality")
	default:
		q.Set("security", "none")
	}
	if vj.SNI != "" {
		q.Set("sni", vj.SNI)
	}
	if vj.ALPN != "" {
		q.Set("alpn", vj.ALPN)
	}
	if vj.FP != "" {
		q.Set("fp", vj.FP)
	}
	if bool(vj.AllowInsecure) || bool(vj.Insecure) {
		q.Set("allowInsecure", "1")
	}

	remark := firstNonEmpty(vj.PS, remarkOverride)
	cipher := normalizeVMessCipher(firstNonEmpty(vj.Scy, vj.Security, "auto"))
	return finishVMessNode(remark, host, port, uuid, int(vj.Aid), cipher, q)
}

func parseVMessModernURI(rawURI string) (*Node, error) {
	p, err := parseStandardProxyURI(rawURI)
	if err != nil {
		return nil, fmt.Errorf("vmess URI error: %w", err)
	}
	if p.User == "" {
		return nil, errors.New("vmess URI missing UUID")
	}

	alterID := 0
	if p.HasPass {
		if aid, err := strconv.Atoi(p.Pass); err == nil && aid >= 0 {
			alterID = aid
		}
	}
	if aidStr := p.Query.Get("aid"); aidStr != "" {
		if aid, err := strconv.Atoi(aidStr); err == nil && aid >= 0 {
			alterID = aid
		}
	}
	cipher := normalizeVMessCipher(firstNonEmpty(p.Query.Get("encryption"), p.Query.Get("scy"), "auto"))
	return finishVMessNode(p.Remark, p.Host, p.Port, p.User, alterID, cipher, p.Query)
}

func parseVMessShadowrocket(decodedAuthHost, rawQuery, fragmentRemark string) (*Node, error) {
	atIdx := strings.LastIndex(decodedAuthHost, "@")
	if atIdx <= 0 {
		return nil, errors.New("invalid legacy vmess payload")
	}
	userPart, hostPart := decodedAuthHost[:atIdx], decodedAuthHost[atIdx+1:]
	host, port, err := splitHostPortStrict(hostPart)
	if err != nil {
		return nil, fmt.Errorf("legacy vmess host:port: %w", err)
	}

	cipher, uuid := "auto", userPart
	if colonIdx := strings.IndexByte(userPart, ':'); colonIdx > 0 {
		cipher = normalizeVMessCipher(userPart[:colonIdx])
		uuid = userPart[colonIdx+1:]
	}

	sq, _ := url.ParseQuery(rawQuery)
	q := make(url.Values)
	switch strings.ToLower(sq.Get("obfs")) {
	case "websocket", "ws":
		q.Set("type", "ws")
	case "http":
		q.Set("type", "tcp")
		q.Set("headerType", "http")
	case "grpc":
		q.Set("type", "grpc")
	case "h2":
		q.Set("type", "h2")
	default:
		q.Set("type", "tcp")
	}
	if v := firstNonEmpty(sq.Get("obfsParam"), sq.Get("host")); v != "" {
		q.Set("host", v)
	}
	if v := sq.Get("path"); v != "" {
		q.Set("path", v)
	}
	if parseBoolParam(sq.Get("tls")) {
		q.Set("security", "tls")
	}
	if v := firstNonEmpty(sq.Get("peer"), sq.Get("sni")); v != "" {
		q.Set("sni", v)
	}
	if parseBoolParam(sq.Get("allowInsecure")) {
		q.Set("allowInsecure", "1")
	}

	alterID, _ := strconv.Atoi(sq.Get("alterId"))
	return finishVMessNode(firstNonEmpty(sq.Get("remarks"), fragmentRemark), host, port, uuid, alterID, cipher, q)
}

func finishVMessNode(remark, host string, port int, uuid string, alterID int, cipher string, q url.Values) (*Node, error) {
	stream, netLabel, tlsLabel, err := buildStreamSettingsFromQuery(q, host, "")
	if err != nil {
		return nil, fmt.Errorf("vmess streamSettings: %w", err)
	}
	rawSettings, err := json.Marshal(VMessOutboundSettings{
		VNext: []VMessServer{{
			Address: host,
			Port:    port,
			Users:   []VMessUser{{ID: uuid, AlterID: alterID, Security: cipher}},
		}},
	})
	if err != nil {
		return nil, err
	}
	return &Node{
		Name: remark, Protocol: "vmess", Badge: "VMess",
		Address: host, Port: port, Net: netLabel, TLS: tlsLabel,
		Outbound: XrayOutbound{Tag: "proxy", Protocol: "vmess", Settings: rawSettings, StreamSettings: stream},
	}, nil
}

func normalizeVMessCipher(c string) string {
	switch s := strings.ToLower(strings.TrimSpace(c)); s {
	case "auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero":
		return s
	case "chacha20-ietf-poly1305":
		return "chacha20-poly1305"
	default:
		return "auto"
	}
}

// ============================================================================
// 3. Trojan Parser (trojan://)
// ============================================================================

func parseTrojan(rawURI string) (*Node, error) {
	p, err := parseStandardProxyURI(rawURI)
	if err != nil {
		return nil, fmt.Errorf("trojan URI error: %w", err)
	}
	if p.RawUserInfo == "" {
		return nil, errors.New("trojan missing password")
	}

	// Trojan uses TLS by default unless ?security=none or ?security=reality is explicitly set.
	stream, netLabel, tlsLabel, err := buildStreamSettingsFromQuery(p.Query, p.Host, "tls")
	if err != nil {
		return nil, fmt.Errorf("trojan streamSettings: %w", err)
	}

	rawSettings, err := json.Marshal(TrojanOutboundSettings{
		Servers: []TrojanServer{{Address: p.Host, Port: p.Port, Password: p.RawUserInfo}},
	})
	if err != nil {
		return nil, err
	}

	return &Node{
		Name: p.Remark, Protocol: "trojan", Badge: "Trojan",
		Address: p.Host, Port: p.Port, Net: netLabel, TLS: tlsLabel,
		Outbound: XrayOutbound{Tag: "proxy", Protocol: "trojan", Settings: rawSettings, StreamSettings: stream},
	}, nil
}

// ============================================================================
// 4. Shadowsocks Parser (Legacy + SIP002 + Shadowsocks-2022 + SIP008)
// ============================================================================

func parseShadowsocks(rawURI string) (*Node, error) {
	rest := strings.TrimSpace(rawURI[len("ss://"):])
	if rest == "" {
		return nil, errors.New("empty shadowsocks link")
	}

	var remark string
	if hashIdx := strings.IndexByte(rest, '#'); hashIdx >= 0 {
		remark = safeQueryUnescape(rest[hashIdx+1:])
		rest = rest[:hashIdx]
	}

	var rawQuery string
	if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
		rawQuery = rest[qIdx+1:]
		rest = rest[:qIdx]
	}
	rest = strings.TrimSuffix(rest, "/")

	var (
		method, password, host string
		port                   int
		err                    error
	)

	if atIdx := strings.LastIndex(rest, "@"); atIdx > 0 {
		rawUser, hostPort := rest[:atIdx], rest[atIdx+1:]
		if host, port, err = splitHostPortStrict(hostPort); err != nil {
			return nil, fmt.Errorf("ss host:port error: %w", err)
		}

		// Base64 never contains ':'. Presence of ':' after URL-unescaping indicates plain
		// method:password (including SS-2022 multi-user EIH method:serverPSK:userPSK).
		unescapedUser := safePathUnescape(rawUser)
		if strings.Contains(unescapedUser, ":") {
			parts := strings.SplitN(unescapedUser, ":", 2)
			method, password = strings.TrimSpace(parts[0]), parts[1]
		} else {
			decoded, decErr := decodeBase64Flexible(rawUser)
			if decErr != nil {
				return nil, fmt.Errorf("ss userinfo base64 decode failed: %w", decErr)
			}
			parts := strings.SplitN(string(decoded), ":", 2)
			if len(parts) != 2 {
				return nil, errors.New("ss decoded userinfo missing method:password")
			}
			method, password = strings.TrimSpace(parts[0]), parts[1]
		}
	} else {
		decoded, decErr := decodeBase64Flexible(rest)
		if decErr != nil {
			return nil, fmt.Errorf("ss legacy base64 decode failed: %w", decErr)
		}
		decStr := strings.TrimSpace(string(decoded))
		lastAt := strings.LastIndex(decStr, "@")
		if lastAt <= 0 {
			return nil, errors.New("ss legacy payload missing '@'")
		}
		parts := strings.SplitN(decStr[:lastAt], ":", 2)
		if len(parts) != 2 {
			return nil, errors.New("ss legacy payload missing method:password")
		}
		method, password = strings.TrimSpace(parts[0]), parts[1]
		if host, port, err = splitHostPortStrict(decStr[lastAt+1:]); err != nil {
			return nil, fmt.Errorf("ss legacy host:port error: %w", err)
		}
	}

	q, _ := url.ParseQuery(rawQuery)
	return buildShadowsocksNode(remark, host, port, method, password, q)
}

func buildShadowsocksNode(remark, host string, port int, method, password string, q url.Values) (*Node, error) {
	normMethod, is2022, err := validateShadowsocksCipherAndKey(method, password)
	if err != nil {
		return nil, err
	}

	uot := parseBoolParam(firstNonEmpty(q.Get("uot"), q.Get("udp-over-tcp")))
	effectiveQuery := cloneValues(q)
	if pluginRaw := q.Get("plugin"); pluginRaw != "" {
		applyShadowsocksPluginToQuery(pluginRaw, "", effectiveQuery)
	}

	stream, netLabel, tlsLabel, err := buildStreamSettingsFromQuery(effectiveQuery, host, "")
	if err != nil {
		return nil, fmt.Errorf("ss streamSettings: %w", err)
	}

	srv := ShadowsocksServer{Address: host, Port: port, Method: normMethod, Password: password, UoT: uot}
	if uot {
		srv.UoTVersion = 2
	}
	rawSettings, err := json.Marshal(ShadowsocksOutboundSettings{Servers: []ShadowsocksServer{srv}})
	if err != nil {
		return nil, err
	}

	badge := "SS"
	if is2022 {
		badge = "SS-2022"
	}
	return &Node{
		Name: remark, Protocol: "shadowsocks", Badge: badge,
		Address: host, Port: port, Net: netLabel, TLS: tlsLabel,
		Outbound: XrayOutbound{Tag: "proxy", Protocol: "shadowsocks", Settings: rawSettings, StreamSettings: stream},
	}, nil
}

// validateShadowsocksCipherAndKey verifies Xray-supported AEAD and Shadowsocks-2022 ciphers,
// enforcing exact Base64 PSK byte lengths (16B or 32B) for SS-2022 so bad keys never abort Xray.
func validateShadowsocksCipherAndKey(method, password string) (string, bool, error) {
	m := strings.ToLower(strings.TrimSpace(method))
	if password == "" && m != "none" && m != "plain" {
		return "", false, errors.New("shadowsocks password is empty")
	}

	var wantKeyLen int
	switch m {
	case "2022-blake3-aes-128-gcm":
		wantKeyLen = 16
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		wantKeyLen = 32
	}
	if wantKeyLen > 0 {
		for i, part := range strings.Split(password, ":") {
			keyBytes, err := decodeBase64Flexible(part)
			if err != nil {
				return "", true, fmt.Errorf("ss-2022 key part %d is invalid base64: %w", i+1, err)
			}
			if len(keyBytes) != wantKeyLen {
				return "", true, fmt.Errorf("ss-2022 %s requires %d-byte key, got %d bytes", m, wantKeyLen, len(keyBytes))
			}
		}
		return m, true, nil
	}

	switch m {
	case "aes-128-gcm", "aes-256-gcm",
		"chacha20-poly1305", "chacha20-ietf-poly1305",
		"xchacha20-poly1305", "xchacha20-ietf-poly1305",
		"none", "plain":
		return m, false, nil
	default:
		return "", false, fmt.Errorf("unsupported shadowsocks cipher %q in Xray-core", method)
	}
}

// applyShadowsocksPluginToQuery translates SIP002/SIP008 v2ray-plugin and simple-obfs/obfs-local
// parameters into native Xray streamSettings so zero external plugin binaries are needed on OpenWrt.
func applyShadowsocksPluginToQuery(pluginSpec, separateOpts string, q url.Values) {
	full := pluginSpec
	if separateOpts != "" && !strings.Contains(pluginSpec, ";") {
		full = pluginSpec + ";" + separateOpts
	}
	parts := strings.Split(full, ";")
	pluginName := strings.ToLower(strings.TrimSpace(parts[0]))
	opts := make(map[string]string)
	hasTLSFlag := false

	for _, seg := range parts[1:] {
		seg = strings.TrimSpace(seg)
		if kv := strings.SplitN(seg, "=", 2); len(kv) == 2 {
			opts[strings.ToLower(strings.TrimSpace(kv[0]))] = strings.TrimSpace(kv[1])
		} else if strings.EqualFold(seg, "tls") {
			hasTLSFlag = true
		}
	}

	switch {
	case strings.Contains(pluginName, "v2ray"):
		if strings.EqualFold(opts["mode"], "grpc") {
			q.Set("type", "grpc")
			if sn := firstNonEmpty(opts["servicename"], opts["path"]); sn != "" {
				q.Set("serviceName", strings.TrimPrefix(sn, "/"))
			}
		} else {
			q.Set("type", "ws")
			if p := opts["path"]; p != "" {
				q.Set("path", p)
			}
		}
		if h := opts["host"]; h != "" {
			q.Set("host", h)
		}
		if hasTLSFlag {
			q.Set("security", "tls")
			if sni := firstNonEmpty(opts["sni"], opts["host"]); sni != "" {
				q.Set("sni", sni)
			}
		}
	case strings.Contains(pluginName, "obfs"):
		switch strings.ToLower(opts["obfs"]) {
		case "http":
			q.Set("type", "tcp")
			q.Set("headerType", "http")
			if h := opts["obfs-host"]; h != "" {
				q.Set("host", h)
			}
			if u := opts["obfs-uri"]; u != "" {
				q.Set("path", u)
			}
		case "tls":
			q.Set("security", "tls")
			if h := opts["obfs-host"]; h != "" {
				q.Set("sni", h)
			}
		}
	}
}

// ============================================================================
// 5. WireGuard Parser (wireguard:// & wg:// URIs + wg-quick [Interface]/[Peer])
// ============================================================================

func parseWireGuardURI(rawURI string) (*Node, error) {
	p, err := parseStandardProxyURI(rawURI)
	if err != nil {
		return nil, fmt.Errorf("wireguard URI error: %w", err)
	}
	q := p.Query

	secretKey := firstNonEmpty(p.RawUserInfo, queryGetCI(q, "privatekey", "private_key", "secretkey", "secret_key"))
	publicKey := queryGetCI(q, "publickey", "public_key", "peer_public_key", "pbk")
	psk := queryGetCI(q, "presharedkey", "pre_shared_key", "psk")

	mtu := 1420
	if v, err := strconv.Atoi(queryGetCI(q, "mtu")); err == nil && v >= 576 && v <= 9000 {
		mtu = v
	}
	keepAlive := 0
	if v, err := strconv.Atoi(queryGetCI(q, "keepalive", "persistentkeepalive", "persistent_keepalive")); err == nil && v >= 0 {
		keepAlive = v
	}
	var reserved []int
	if resRaw := queryGetCI(q, "reserved"); resRaw != "" {
		if reserved, err = parseWireGuardReserved(resRaw); err != nil {
			return nil, err
		}
	}

	noKernelTun := true
	if nkt := queryGetCI(q, "nokerneltun", "no_kernel_tun"); nkt != "" {
		noKernelTun = parseBoolParam(nkt)
	} else if kt := queryGetCI(q, "kerneltun"); kt != "" {
		noKernelTun = !parseBoolParam(kt)
	}

	return finishWireGuardNode(
		p.Remark, p.Host, p.Port, secretKey, publicKey, psk,
		splitCSVNonEmpty(queryGetCI(q, "address", "ip")),
		splitCSVNonEmpty(queryGetCI(q, "allowedips", "allowed_ips")),
		splitCSVNonEmpty(queryGetCI(q, "dns", "remotedns", "remote_dns")),
		mtu, keepAlive, reserved, noKernelTun,
	)
}

func parseWireGuardConf(conf string, subID string) (*Node, error) {
	var (
		section, secretKey, publicKey, psk, endpoint, remark string
		addresses, allowedIPs, dnsList                       []string
		reserved                                             []int
		mtu                                                  = 1420
		keepAlive                                            int
	)

	for _, rawLine := range strings.Split(conf, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			if remark == "" {
				remark = strings.TrimSpace(strings.TrimLeft(line, "#;"))
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k, v := strings.ToLower(strings.TrimSpace(kv[0])), strings.TrimSpace(kv[1])
		switch section {
		case "interface":
			switch k {
			case "privatekey":
				secretKey = v
			case "address":
				addresses = append(addresses, splitCSVNonEmpty(v)...)
			case "dns":
				dnsList = append(dnsList, splitCSVNonEmpty(v)...)
			case "mtu":
				if n, err := strconv.Atoi(v); err == nil && n >= 576 {
					mtu = n
				}
			case "reserved":
				if r, err := parseWireGuardReserved(v); err == nil {
					reserved = r
				}
			}
		case "peer":
			switch k {
			case "publickey":
				publicKey = v
			case "presharedkey":
				psk = v
			case "endpoint":
				endpoint = v
			case "allowedips":
				allowedIPs = append(allowedIPs, splitCSVNonEmpty(v)...)
			case "persistentkeepalive":
				if n, err := strconv.Atoi(v); err == nil && n >= 0 {
					keepAlive = n
				}
			}
		}
	}

	if endpoint == "" {
		return nil, errors.New("wg-quick config missing Endpoint")
	}
	host, port, err := splitHostPortStrict(endpoint)
	if err != nil {
		return nil, fmt.Errorf("wg-quick invalid Endpoint: %w", err)
	}

	node, err := finishWireGuardNode(remark, host, port, secretKey, publicKey, psk, addresses, allowedIPs, dnsList, mtu, keepAlive, reserved, true)
	if err != nil {
		return nil, err
	}
	node.SubID = subID
	node.RawURI = conf
	if node.Name == "" {
		node.Name = fmt.Sprintf("WG-%s:%d", host, port)
	}
	node.ID = generateNodeID(subID, node)
	return node, nil
}

func finishWireGuardNode(
	remark, host string, port int,
	secretKey, publicKey, psk string,
	addresses, allowedIPs, rawDNS []string,
	mtu, keepAlive int, reserved []int, noKernelTun bool,
) (*Node, error) {
	if secretKey == "" || publicKey == "" {
		return nil, errors.New("wireguard requires both client secretKey and peer publicKey")
	}
	if err := validateWireGuardKey(secretKey); err != nil {
		return nil, fmt.Errorf("wireguard invalid secretKey: %w", err)
	}
	if err := validateWireGuardKey(publicKey); err != nil {
		return nil, fmt.Errorf("wireguard invalid publicKey: %w", err)
	}
	if psk != "" {
		if err := validateWireGuardKey(psk); err != nil {
			return nil, fmt.Errorf("wireguard invalid preSharedKey: %w", err)
		}
	}
	if len(addresses) == 0 {
		addresses = []string{"10.0.0.2/32"}
	}
	if len(allowedIPs) == 0 {
		allowedIPs = []string{"0.0.0.0/0", "::/0"}
	}

	var remoteDNS []string
	for _, d := range rawDNS {
		if net.ParseIP(d) != nil {
			remoteDNS = append(remoteDNS, d)
		}
	}

	rawSettings, err := json.Marshal(WireGuardOutboundSettings{
		SecretKey: secretKey,
		Address:   addresses,
		Peers: []WireGuardPeer{{
			PublicKey:    publicKey,
			PreSharedKey: psk,
			Endpoint:     net.JoinHostPort(host, strconv.Itoa(port)),
			KeepAlive:    keepAlive,
			AllowedIPs:   allowedIPs,
		}},
		MTU:         mtu,
		Reserved:    reserved,
		RemoteDNS:   remoteDNS,
		NoKernelTun: noKernelTun,
	})
	if err != nil {
		return nil, err
	}

	return &Node{
		Name: remark, Protocol: "wireguard", Badge: "WG",
		Address: host, Port: port, Net: "udp", TLS: "none",
		Outbound: XrayOutbound{Tag: "proxy", Protocol: "wireguard", Settings: rawSettings},
	}, nil
}

func validateWireGuardKey(k string) error {
	if len(k) == 64 {
		if _, err := hex.DecodeString(k); err == nil {
			return nil
		}
	}
	b, err := decodeBase64Flexible(k)
	if err != nil || len(b) != 32 {
		return errors.New("must be a 32-byte base64 or 64-char hex Curve25519 key")
	}
	return nil
}

func parseWireGuardReserved(raw string) ([]int, error) {
	s := strings.TrimSpace(strings.Trim(raw, "[]"))
	if s == "" {
		return nil, nil
	}
	if strings.Contains(s, ",") {
		parts := strings.Split(s, ",")
		if len(parts) != 3 {
			return nil, fmt.Errorf("wireguard reserved must contain 3 bytes, got %d", len(parts))
		}
		out := make([]int, 3)
		for i, p := range parts {
			v, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil || v < 0 || v > 255 {
				return nil, fmt.Errorf("invalid wireguard reserved byte %q", p)
			}
			out[i] = v
		}
		return out, nil
	}
	b, err := decodeBase64Flexible(s)
	if err != nil || len(b) != 3 {
		return nil, fmt.Errorf("wireguard reserved %q must be 3 comma-separated bytes or 3-byte base64", raw)
	}
	return []int{int(b[0]), int(b[1]), int(b[2])}, nil
}

// ============================================================================
// 6. SOCKS5 & HTTP/HTTPS Proxy Parsers (socks://, http://, https://)
// ============================================================================

func parseSocks(rawURI string) (*Node, error) {
	colonIdx := strings.Index(rawURI, "://")
	body := strings.TrimSpace(rawURI[colonIdx+3:])

	// Support full-Base64 socks://BASE64(user:pass@host:port)#remark links (v2rayN).
	checkPart := body
	if h := strings.IndexByte(checkPart, '#'); h >= 0 {
		checkPart = checkPart[:h]
	}
	if q := strings.IndexByte(checkPart, '?'); q >= 0 {
		checkPart = checkPart[:q]
	}
	if !strings.Contains(checkPart, "@") && !strings.Contains(checkPart, ":") {
		if dec, err := decodeBase64Flexible(checkPart); err == nil && bytes.Contains(dec, []byte(":")) {
			rawURI = "socks://" + string(dec) + body[len(checkPart):]
		}
	}

	p, err := parseStandardProxyURI(rawURI)
	if err != nil {
		return nil, fmt.Errorf("socks URI error: %w", err)
	}

	user, pass, hasAuth := p.User, p.Pass, p.User != "" || p.HasPass
	if p.User != "" && !p.HasPass {
		if dec, decErr := decodeBase64Flexible(p.RawUserInfo); decErr == nil && bytes.Contains(dec, []byte(":")) {
			parts := strings.SplitN(string(dec), ":", 2)
			user, pass, hasAuth = parts[0], parts[1], true
		}
	}

	stream, netLabel, tlsLabel, err := buildStreamSettingsFromQuery(p.Query, p.Host, "")
	if err != nil {
		return nil, fmt.Errorf("socks streamSettings: %w", err)
	}

	ep := ProxyEndpoint{Address: p.Host, Port: p.Port}
	if hasAuth && (user != "" || pass != "") && !(user == "null" && pass == "null") {
		ep.Users = []ProxyAuth{{User: user, Pass: pass}}
	}
	rawSettings, err := json.Marshal(ProxyServerOutboundSettings{Servers: []ProxyEndpoint{ep}})
	if err != nil {
		return nil, err
	}

	return &Node{
		Name: p.Remark, Protocol: "socks", Badge: "SOCKS5",
		Address: p.Host, Port: p.Port, Net: netLabel, TLS: tlsLabel,
		Outbound: XrayOutbound{Tag: "proxy", Protocol: "socks", Settings: rawSettings, StreamSettings: stream},
	}, nil
}

func parseHTTPProxy(rawURI string, isTLS bool) (*Node, error) {
	defPort, defSec, badge := 80, "none", "HTTP"
	if isTLS {
		defPort, defSec, badge = 443, "tls", "HTTPS"
	}
	p, err := parseStandardProxyURIWithDefaultPort(rawURI, defPort)
	if err != nil {
		return nil, fmt.Errorf("http proxy URI error: %w", err)
	}

	stream, netLabel, tlsLabel, err := buildStreamSettingsFromQuery(p.Query, p.Host, defSec)
	if err != nil {
		return nil, fmt.Errorf("http proxy streamSettings: %w", err)
	}

	ep := ProxyEndpoint{Address: p.Host, Port: p.Port}
	if p.User != "" || p.Pass != "" {
		ep.Users = []ProxyAuth{{User: p.User, Pass: p.Pass}}
	}
	rawSettings, err := json.Marshal(ProxyServerOutboundSettings{Servers: []ProxyEndpoint{ep}})
	if err != nil {
		return nil, err
	}

	return &Node{
		Name: p.Remark, Protocol: "http", Badge: badge,
		Address: p.Host, Port: p.Port, Net: netLabel, TLS: tlsLabel,
		Outbound: XrayOutbound{Tag: "proxy", Protocol: "http", Settings: rawSettings, StreamSettings: stream},
	}, nil
}

// ============================================================================
// Unified Transport & Security (TLS / REALITY) Builder
// ============================================================================

// buildStreamSettingsFromQuery constructs Xray StreamSettings across all transports:
// tcp (raw), ws, grpc, httpupgrade, xhttp / splithttp, kcp (mkcp), and h2 (http),
// and security layers: none, tls, reality.
func buildStreamSettingsFromQuery(q url.Values, serverHost, defaultSecurity string) (*StreamSettings, string, string, error) {
	rawNet := strings.ToLower(strings.TrimSpace(firstNonEmpty(q.Get("type"), q.Get("network"), "tcp")))
	rawSec := strings.ToLower(strings.TrimSpace(firstNonEmpty(q.Get("security"), defaultSecurity, "none")))
	hostParam := strings.TrimSpace(firstNonEmpty(q.Get("host"), q.Get("authority")))
	pathParam := strings.TrimSpace(q.Get("path"))

	ss := &StreamSettings{}
	var netLabel string

	switch rawNet {
	case "tcp", "raw", "":
		ss.Network, netLabel = "tcp", "tcp"
		if strings.EqualFold(strings.TrimSpace(q.Get("headerType")), "http") {
			paths := splitCSVNonEmpty(pathParam)
			if len(paths) == 0 {
				paths = []string{"/"}
			}
			headers := map[string][]string{
				"User-Agent":      {"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
				"Accept-Encoding": {"gzip, deflate"},
				"Connection":      {"keep-alive"},
				"Pragma":          {"no-cache"},
			}
			if hosts := splitCSVNonEmpty(hostParam); len(hosts) > 0 {
				headers["Host"] = hosts
			}
			ss.TCPSettings = &TCPSettings{
				Header: &TCPHeader{
					Type:    "http",
					Request: &TCPHTTPRequest{Version: "1.1", Method: "GET", Path: paths, Headers: headers},
				},
			}
		}

	case "ws", "websocket":
		ss.Network, netLabel = "ws", "ws"
		ss.WSSettings = &WSSettings{Path: appendEarlyDataParam(firstNonEmpty(pathParam, "/"), q.Get("ed")), Host: hostParam}

	case "grpc", "gun":
		ss.Network, netLabel = "grpc", "grpc"
		ss.GRPCSettings = &GRPCSettings{
			Authority:   strings.TrimSpace(q.Get("authority")),
			ServiceName: firstNonEmpty(q.Get("serviceName"), pathParam),
			MultiMode:   strings.EqualFold(strings.TrimSpace(q.Get("mode")), "multi"),
		}

	case "httpupgrade":
		ss.Network, netLabel = "httpupgrade", "httpupgrade"
		ss.HTTPUpgradeSettings = &HTTPUpgradeSettings{Path: appendEarlyDataParam(firstNonEmpty(pathParam, "/"), q.Get("ed")), Host: hostParam}

	case "xhttp", "splithttp":
		ss.Network, netLabel = "xhttp", "xhttp"
		xhttpCfg := make(map[string]any)
		if extraRaw := strings.TrimSpace(q.Get("extra")); extraRaw != "" {
			if err := json.Unmarshal([]byte(extraRaw), &xhttpCfg); err != nil {
				unesc, uErr := url.QueryUnescape(extraRaw)
				if uErr != nil || json.Unmarshal([]byte(unesc), &xhttpCfg) != nil {
					return nil, "", "", fmt.Errorf("invalid xhttp extra JSON: %w", err)
				}
			}
		}
		xhttpCfg["path"] = firstNonEmpty(pathParam, "/")
		xhttpCfg["mode"] = firstNonEmpty(q.Get("mode"), "auto")
		if hostParam != "" {
			xhttpCfg["host"] = hostParam
		}
		ss.XHTTPSettings = xhttpCfg

	case "kcp", "mkcp":
		ss.Network, netLabel = "kcp", "kcp"
		hdrType := strings.ToLower(firstNonEmpty(q.Get("headerType"), "none"))
		hdr := &KCPHeader{Type: hdrType}
		if hdrType == "dns" && hostParam != "" {
			hdr.Domain = hostParam
		}
		ss.KCPSettings = &KCPSettings{
			MTU: 1350, TTI: 50, UplinkCapacity: 12, DownlinkCapacity: 100,
			ReadBufferSize: 2, WriteBufferSize: 2, Header: hdr,
			Seed: firstNonEmpty(q.Get("seed"), pathParam),
		}

	case "h2", "http":
		ss.Network, netLabel = "http", "h2"
		hosts := splitCSVNonEmpty(hostParam)
		if len(hosts) == 0 && serverHost != "" {
			hosts = []string{serverHost}
		}
		ss.HTTPSettings = &H2Settings{Host: hosts, Path: firstNonEmpty(pathParam, "/")}
		if rawSec == "none" && q.Get("security") == "" {
			rawSec = "tls"
		}

	default:
		return nil, "", "", fmt.Errorf("unsupported transport network %q", rawNet)
	}

	switch rawSec {
	case "", "none":
		ss.Security = "none"

	case "tls", "xtls":
		ss.Security = "tls"
		alpns := splitCSVNonEmpty(q.Get("alpn"))
		// Default ALPN to http/1.1 on WS and HTTPUpgrade so CDN HTTP/2 negotiation doesn't break upgrade handshakes.
		if len(alpns) == 0 && (ss.Network == "ws" || ss.Network == "httpupgrade") {
			alpns = []string{"http/1.1"}
		}
		ss.TLSSettings = &TLSSettings{
			ServerName:           firstNonEmpty(q.Get("sni"), q.Get("peer"), hostParam, serverHost),
			AllowInsecure:        parseBoolParam(firstNonEmpty(q.Get("allowInsecure"), q.Get("insecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))),
			ALPN:                 alpns,
			Fingerprint:          firstNonEmpty(q.Get("fp"), q.Get("fingerprint")),
			PinnedPeerCertSha256: firstNonEmpty(q.Get("pcs"), q.Get("pinnedPeerCertSha256")),
			VerifyPeerCertByName: firstNonEmpty(q.Get("vcn"), q.Get("verifyPeerCertByName")),
			ECHConfigList:        strings.TrimSpace(q.Get("ech")),
		}

	case "reality":
		ss.Security = "reality"
		pbk := firstNonEmpty(q.Get("pbk"), q.Get("publicKey"), q.Get("public_key"))
		if pbk == "" {
			return nil, "", "", errors.New("reality security requires public key (pbk)")
		}
		sni := firstNonEmpty(q.Get("sni"), q.Get("peer"), hostParam)
		if sni == "" {
			return nil, "", "", errors.New("reality security requires target serverName (sni)")
		}
		sid := firstNonEmpty(q.Get("sid"), q.Get("shortId"), q.Get("short_id"))
		if len(sid) > 16 {
			return nil, "", "", fmt.Errorf("reality shortId %q exceeds 16 hex chars", sid)
		}
		if sid != "" {
			if _, err := hex.DecodeString(padEvenHex(sid)); err != nil {
				return nil, "", "", fmt.Errorf("reality shortId %q is not valid hex", sid)
			}
		}
		ss.RealitySettings = &RealitySettings{
			Fingerprint:   firstNonEmpty(q.Get("fp"), q.Get("fingerprint"), "chrome"),
			ServerName:    sni,
			PublicKey:     pbk,
			ShortID:       sid,
			SpiderX:       firstNonEmpty(q.Get("spx"), q.Get("spiderX")),
			MLDSA65Verify: firstNonEmpty(q.Get("pqv"), q.Get("mldsa65Verify")),
		}

	default:
		return nil, "", "", fmt.Errorf("unsupported security layer %q", rawSec)
	}

	return ss, netLabel, ss.Security, nil
}

// NormalizeOutboundForXrayVersion adapts an outbound for the installed xray-core version,
// applies low-latency socket tuning (tcpNoDelay, tcpKeepAliveIdle=300, domainStrategy=AsIs),
// stamps sockopt.mark (fwmark) so nftables TProxy bypasses Xray's egress sockets,
// and optionally chains TCP-based transports through the "fragment" freedom outbound.
func NormalizeOutboundForXrayVersion(in XrayOutbound, xrayMajorVersion int, fwmark int, useFragment bool) XrayOutbound {
	out := in
	var ss StreamSettings
	if in.StreamSettings != nil {
		ss = *in.StreamSettings
	}

	if xrayMajorVersion >= 24 && ss.Network == "http" && ss.HTTPSettings != nil {
		xCfg := map[string]any{"mode": "stream-one", "path": firstNonEmpty(ss.HTTPSettings.Path, "/")}
		if len(ss.HTTPSettings.Host) > 0 && ss.HTTPSettings.Host[0] != "" {
			xCfg["host"] = ss.HTTPSettings.Host[0]
		}
		ss.Network, ss.XHTTPSettings, ss.HTTPSettings = "xhttp", xCfg, nil
	}

	if xrayMajorVersion >= 26 && ss.TLSSettings != nil && ss.TLSSettings.AllowInsecure {
		tlsCopy := *ss.TLSSettings
		tlsCopy.AllowInsecure = false
		ss.TLSSettings = &tlsCopy
	}

	var sock Sockopt
	if ss.Sockopt != nil {
		sock = *ss.Sockopt
	}
	if fwmark > 0 {
		sock.Mark = fwmark
	}
	sock.TCPNoDelay = true
	sock.TCPKeepAliveIdle = 300
	sock.DomainStrategy = "AsIs"
	if useFragment && in.Protocol != "wireguard" && ss.Network != "kcp" {
		sock.DialerProxy = "fragment"
	} else {
		sock.DialerProxy = ""
	}
	ss.Sockopt = &sock
	out.StreamSettings = &ss
	return out
}

// ============================================================================
// SIP008 JSON Subscription Parser & Low-Level URI/Base64/JSON Helpers
// ============================================================================

type sip008Document struct {
	Version int            `json:"version"`
	Servers []sip008Server `json:"servers"`
}

type sip008Server struct {
	ID         string  `json:"id"`
	Remarks    string  `json:"remarks"`
	Server     string  `json:"server"`
	ServerPort flexInt `json:"server_port"`
	Password   string  `json:"password"`
	Method     string  `json:"method"`
	Plugin     string  `json:"plugin,omitempty"`
	PluginOpts string  `json:"plugin_opts,omitempty"`
}

func parseJSONSubscription(raw []byte, subID string) ([]Node, []string, error) {
	var (
		servers  []sip008Server
		warnings []string
	)
	if raw[0] == '{' {
		var doc sip008Document
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, nil, err
		}
		servers = doc.Servers
	} else if err := json.Unmarshal(raw, &servers); err != nil {
		return nil, nil, err
	}
	if len(servers) == 0 {
		return nil, nil, errors.New("JSON subscription contains no SIP008 servers")
	}

	var nodes []Node
	for i, srv := range servers {
		host, port := stripIPv6Brackets(strings.TrimSpace(srv.Server)), int(srv.ServerPort)
		if host == "" || port <= 0 || port > 65535 {
			warnings = append(warnings, fmt.Sprintf("sip008 server[%d]: invalid host/port", i))
			continue
		}
		q := make(url.Values)
		if srv.Plugin != "" {
			applyShadowsocksPluginToQuery(srv.Plugin, srv.PluginOpts, q)
		}
		node, err := buildShadowsocksNode(strings.TrimSpace(srv.Remarks), host, port, srv.Method, srv.Password, q)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("sip008 server[%d]: %v", i, err))
			continue
		}
		node.SubID = subID
		if node.Name == "" {
			node.Name = fmt.Sprintf("%s-%s:%d", node.Badge, host, port)
		}
		node.ID = generateNodeID(subID, node)
		nodes = append(nodes, *node)
	}
	if len(nodes) == 0 {
		return nil, warnings, errors.New("no valid servers found in SIP008 JSON")
	}
	return nodes, warnings, nil
}

type parsedStandardURI struct {
	Scheme, RawUserInfo, User, Pass, Host, Path, Remark string
	HasPass                                             bool
	Port                                                int
	Query                                               url.Values
}

func parseStandardProxyURI(rawURI string) (*parsedStandardURI, error) {
	return parseStandardProxyURIWithDefaultPort(rawURI, 0)
}

func parseStandardProxyURIWithDefaultPort(rawURI string, defaultPort int) (*parsedStandardURI, error) {
	s := strings.TrimSpace(rawURI)
	schemeEnd := strings.Index(s, "://")
	if schemeEnd <= 0 {
		return nil, errors.New("missing scheme")
	}
	scheme, rest := strings.ToLower(s[:schemeEnd]), s[schemeEnd+3:]

	var remark, rawQuery, pathPart string
	if hashIdx := strings.IndexByte(rest, '#'); hashIdx >= 0 {
		remark, rest = safeQueryUnescape(rest[hashIdx+1:]), rest[:hashIdx]
	}
	if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
		rawQuery, rest = rest[qIdx+1:], rest[:qIdx]
	}
	if slashIdx := strings.IndexByte(rest, '/'); slashIdx >= 0 {
		pathPart, rest = rest[slashIdx:], rest[:slashIdx]
	}

	var rawUserInfo, user, pass string
	var hasPass bool
	hostPort := rest
	if atIdx := strings.LastIndex(rest, "@"); atIdx >= 0 {
		userField := rest[:atIdx]
		rawUserInfo, hostPort = safePathUnescape(userField), rest[atIdx+1:]
		if colonIdx := strings.IndexByte(userField, ':'); colonIdx >= 0 {
			user, pass, hasPass = safePathUnescape(userField[:colonIdx]), safePathUnescape(userField[colonIdx+1:]), true
		} else {
			user = rawUserInfo
		}
	}

	host, port, err := splitHostPortWithDefault(hostPort, defaultPort)
	if err != nil {
		return nil, err
	}
	q, _ := url.ParseQuery(rawQuery)
	return &parsedStandardURI{
		Scheme: scheme, RawUserInfo: rawUserInfo, User: user, Pass: pass, HasPass: hasPass,
		Host: host, Port: port, Path: pathPart, Query: q, Remark: strings.TrimSpace(remark),
	}, nil
}

func splitHostPortStrict(hostPort string) (string, int, error) {
	return splitHostPortWithDefault(hostPort, 0)
}

func splitHostPortWithDefault(hostPort string, defaultPort int) (string, int, error) {
	hp := strings.TrimSpace(strings.TrimSuffix(hostPort, "/"))
	if hp == "" {
		return "", 0, errors.New("empty host")
	}

	var host, portStr string
	if strings.HasPrefix(hp, "[") {
		endBracket := strings.IndexByte(hp, ']')
		if endBracket < 0 {
			return "", 0, errors.New("malformed IPv6 brackets")
		}
		host = hp[1:endBracket]
		if rem := hp[endBracket+1:]; strings.HasPrefix(rem, ":") {
			portStr = rem[1:]
		}
	} else if h, p, err := net.SplitHostPort(hp); err == nil {
		host, portStr = h, p
	} else if !strings.Contains(hp, ":") {
		host = hp
	} else {
		return "", 0, fmt.Errorf("invalid host:port %q", hostPort)
	}

	host = stripIPv6Brackets(strings.TrimSpace(host))
	if host == "" {
		return "", 0, errors.New("empty hostname")
	}
	if portStr == "" {
		if defaultPort <= 0 {
			return "", 0, fmt.Errorf("missing port in %q", hostPort)
		}
		return host, defaultPort, nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q (must be 1..65535)", portStr)
	}
	return host, port, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n', '=':
			continue
		case '-':
			b.WriteByte('+')
		case '_':
			b.WriteByte('/')
		default:
			b.WriteByte(s[i])
		}
	}
	if b.Len() == 0 {
		return nil, errors.New("empty base64 input")
	}
	return base64.RawStdEncoding.DecodeString(b.String())
}

func containsKnownScheme(text string) bool {
	lower := strings.ToLower(text)
	for _, p := range []string{"vless://", "vmess://", "trojan://", "ss://", "wireguard://", "wg://", "socks://", "socks5://", "socks5h://", "http://", "https://"} {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

func parseSubHeaders(h http.Header, res *SubFetchResult) {
	if info := h.Get("Subscription-Userinfo"); info != "" {
		for _, part := range strings.Split(info, ";") {
			kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
			if len(kv) != 2 {
				continue
			}
			val, err := strconv.ParseInt(strings.TrimSpace(kv[1]), 10, 64)
			if err != nil {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(kv[0])) {
			case "upload":
				res.Upload = val
			case "download":
				res.Download = val
			case "total":
				res.Total = val
			case "expire":
				res.Expire = val
			}
		}
	}
	if title := strings.TrimSpace(h.Get("Profile-Title")); title != "" {
		if strings.HasPrefix(strings.ToLower(title), "base64:") {
			if dec, err := decodeBase64Flexible(title[7:]); err == nil {
				res.Title = strings.TrimSpace(string(dec))
				return
			}
		}
		res.Title = title
	}
}

func generateNodeID(subID string, n *Node) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%s:%d|%s|", subID, n.Protocol, n.Address, n.Port, n.Name)
	_, _ = h.Write(n.Outbound.Settings)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func appendEarlyDataParam(pathStr, ed string) string {
	ed = strings.TrimSpace(ed)
	if ed == "" || strings.Contains(pathStr, "ed=") {
		return pathStr
	}
	if strings.Contains(pathStr, "?") {
		return pathStr + "&ed=" + ed
	}
	return pathStr + "?ed=" + ed
}

func safeQueryUnescape(s string) string {
	if u, err := url.QueryUnescape(strings.ReplaceAll(s, "+", "%2B")); err == nil {
		return u
	}
	return s
}

func safePathUnescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

func stripIPv6Brackets(host string) string {
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return host[1 : len(host)-1]
	}
	return host
}

func padEvenHex(s string) string {
	if len(s)%2 == 1 {
		return "0" + s
	}
	return s
}

func splitCSVNonEmpty(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func parseBoolParam(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func queryGetCI(q url.Values, keys ...string) string {
	for _, want := range keys {
		if v := q.Get(want); v != "" {
			return v
		}
		for k, vals := range q {
			if strings.EqualFold(k, want) && len(vals) > 0 && vals[0] != "" {
				return vals[0]
			}
		}
	}
	return ""
}

func cloneValues(q url.Values) url.Values {
	out := make(url.Values, len(q))
	for k, v := range q {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

type flexInt int

func (fi *flexInt) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		*fi = 0
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		if s = strings.TrimSpace(s); s == "" {
			*fi = 0
			return nil
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return err
		}
		*fi = flexInt(n)
		return nil
	}
	var n int
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*fi = flexInt(n)
	return nil
}

type flexString string

func (fs *flexString) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		*fs = ""
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*fs = flexString(s)
		return nil
	}
	*fs = flexString(string(b))
	return nil
}

type flexBool bool

func (fb *flexBool) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		*fb = false
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*fb = flexBool(parseBoolParam(s))
		return nil
	}
	var v bool
	if err := json.Unmarshal(b, &v); err == nil {
		*fb = flexBool(v)
		return nil
	}
	var n int
	if err := json.Unmarshal(b, &n); err == nil {
		*fb = flexBool(n != 0)
		return nil
	}
	return fmt.Errorf("cannot unmarshal %s as bool", string(b))
}

// ============================================================================
// Simplified Server Edit Screen Data Models & Round-Trip Converter
// ============================================================================

// NodeEditSpec represents the simplified, mobile-first Server Edit Screen payload
// (Basic, Transport, and Security cards) while omitting obscure fields like
// ECHConfigList, VerifyPeerCertByName, and PinnedPeerCertSha256.
type NodeEditSpec struct {
	ID       string `json:"id,omitempty"`
	Protocol string `json:"protocol"` // vless, vmess, trojan, shadowsocks, wireguard, socks, http

	// Basic Card
	Remarks       string `json:"remarks"`
	Address       string `json:"address"`                   // Clean IP or Bug Host
	Port          int    `json:"port"`                      // e.g. 80, 443, 8080, 8443
	Credential    string `json:"credential"`                // UUID / Password / WireGuard PrivateKey
	Username      string `json:"username,omitempty"`        // Optional username for socks/http
	Method        string `json:"method,omitempty"`          // Optional cipher for ss/vmess
	PeerPublicKey string `json:"peer_public_key,omitempty"` // Optional peer public key for wireguard
	Flow          string `json:"flow,omitempty"`            // "", "xtls-rprx-vision", "xtls-rprx-vision-udp443"

	// Transport Card
	Network string `json:"network"` // ws, tcp, grpc, httpupgrade, xhttp
	Host    string `json:"host"`
	Path    string `json:"path"`

	// Security Card (None | TLS | Reality)
	Security       string   `json:"security"`                   // none, tls, reality
	SNI            string   `json:"sni"`                        // ServerName
	Fingerprint    string   `json:"fingerprint"`                // chrome, safari, firefox, random, none
	ALPN           []string `json:"alpn"`                       // h3, h2, http/1.1
	AllowInsecure  bool     `json:"allow_insecure"`             // ON / OFF
	RealityPubKey  string   `json:"reality_pub_key,omitempty"`  // Reality publicKey (pbk)
	RealityShortID string   `json:"reality_short_id,omitempty"` // Reality shortId (sid)
}

// ExtractNodeEditSpec converts a stored Node into a NodeEditSpec for the Simplified Server Edit Screen.
func ExtractNodeEditSpec(n Node) NodeEditSpec {
	spec := NodeEditSpec{
		ID:          n.ID,
		Protocol:    strings.ToLower(strings.TrimSpace(n.Protocol)),
		Remarks:     n.Name,
		Address:     n.Address,
		Port:        n.Port,
		Network:     "tcp",
		Security:    "none",
		Fingerprint: "chrome",
		ALPN:        []string{},
	}

	switch spec.Protocol {
	case "vless":
		var cfg VLESSOutboundSettings
		if json.Unmarshal(n.Outbound.Settings, &cfg) == nil && len(cfg.VNext) > 0 && len(cfg.VNext[0].Users) > 0 {
			spec.Credential = cfg.VNext[0].Users[0].ID
			spec.Flow = cfg.VNext[0].Users[0].Flow
		}
	case "vmess":
		var cfg VMessOutboundSettings
		if json.Unmarshal(n.Outbound.Settings, &cfg) == nil && len(cfg.VNext) > 0 && len(cfg.VNext[0].Users) > 0 {
			spec.Credential = cfg.VNext[0].Users[0].ID
			spec.Method = cfg.VNext[0].Users[0].Security
		}
	case "trojan":
		var cfg TrojanOutboundSettings
		if json.Unmarshal(n.Outbound.Settings, &cfg) == nil && len(cfg.Servers) > 0 {
			spec.Credential = cfg.Servers[0].Password
		}
	case "shadowsocks":
		var cfg ShadowsocksOutboundSettings
		if json.Unmarshal(n.Outbound.Settings, &cfg) == nil && len(cfg.Servers) > 0 {
			spec.Credential = cfg.Servers[0].Password
			spec.Method = cfg.Servers[0].Method
		}
	case "wireguard":
		var cfg WireGuardOutboundSettings
		if json.Unmarshal(n.Outbound.Settings, &cfg) == nil {
			spec.Credential = cfg.SecretKey
			if len(cfg.Peers) > 0 {
				spec.PeerPublicKey = cfg.Peers[0].PublicKey
			}
		}
	case "socks", "http":
		var cfg ProxyServerOutboundSettings
		if json.Unmarshal(n.Outbound.Settings, &cfg) == nil && len(cfg.Servers) > 0 && len(cfg.Servers[0].Users) > 0 {
			spec.Username = cfg.Servers[0].Users[0].User
			spec.Credential = cfg.Servers[0].Users[0].Pass
		}
	}

	if ss := n.Outbound.StreamSettings; ss != nil {
		switch strings.ToLower(ss.Network) {
		case "ws":
			spec.Network = "ws"
			if ss.WSSettings != nil {
				spec.Host = ss.WSSettings.Host
				if spec.Host == "" && ss.WSSettings.Headers != nil {
					spec.Host = ss.WSSettings.Headers["Host"]
				}
				spec.Path = ss.WSSettings.Path
			}
		case "httpupgrade":
			spec.Network = "httpupgrade"
			if ss.HTTPUpgradeSettings != nil {
				spec.Host = ss.HTTPUpgradeSettings.Host
				spec.Path = ss.HTTPUpgradeSettings.Path
			}
		case "grpc":
			spec.Network = "grpc"
			if ss.GRPCSettings != nil {
				spec.Host = ss.GRPCSettings.Authority
				spec.Path = ss.GRPCSettings.ServiceName
			}
		case "xhttp":
			spec.Network = "xhttp"
			if ss.XHTTPSettings != nil {
				if h, ok := ss.XHTTPSettings["host"].(string); ok {
					spec.Host = h
				}
				if p, ok := ss.XHTTPSettings["path"].(string); ok {
					spec.Path = p
				}
			}
		case "http":
			spec.Network = "xhttp"
			if ss.HTTPSettings != nil {
				if len(ss.HTTPSettings.Host) > 0 {
					spec.Host = ss.HTTPSettings.Host[0]
				}
				spec.Path = ss.HTTPSettings.Path
			}
		case "kcp":
			spec.Network = "kcp"
			if ss.KCPSettings != nil {
				spec.Path = ss.KCPSettings.Seed
				if ss.KCPSettings.Header != nil {
					spec.Host = ss.KCPSettings.Header.Domain
				}
			}
		default:
			spec.Network = "tcp"
			if ss.TCPSettings != nil && ss.TCPSettings.Header != nil && ss.TCPSettings.Header.Request != nil {
				req := ss.TCPSettings.Header.Request
				if hosts := req.Headers["Host"]; len(hosts) > 0 {
					spec.Host = hosts[0]
				}
				if len(req.Path) > 0 {
					spec.Path = req.Path[0]
				}
			}
		}

		switch strings.ToLower(ss.Security) {
		case "tls":
			spec.Security = "tls"
			if ss.TLSSettings != nil {
				spec.SNI = ss.TLSSettings.ServerName
				if ss.TLSSettings.Fingerprint == "" {
					spec.Fingerprint = "none"
				} else {
					spec.Fingerprint = ss.TLSSettings.Fingerprint
				}
				if len(ss.TLSSettings.ALPN) > 0 {
					spec.ALPN = append([]string(nil), ss.TLSSettings.ALPN...)
				}
				spec.AllowInsecure = ss.TLSSettings.AllowInsecure
			}
		case "reality":
			spec.Security = "reality"
			if ss.RealitySettings != nil {
				spec.SNI = ss.RealitySettings.ServerName
				spec.Fingerprint = firstNonEmpty(ss.RealitySettings.Fingerprint, "chrome")
				spec.RealityPubKey = ss.RealitySettings.PublicKey
				spec.RealityShortID = ss.RealitySettings.ShortID
			}
		default:
			spec.Security = "none"
		}
	}

	return spec
}

// BuildNodeFromEditSpec constructs or updates a Node from a Simplified Server Edit Screen submission.
// Supports WebSocket and HTTPUpgrade over both plain HTTP (port 80, security="none") and TLS (port 443,
// security="tls") with custom Bug-Host / Host / SNI, as well as VLESS XTLS-Vision + Reality.
func BuildNodeFromEditSpec(existing *Node, spec NodeEditSpec) (*Node, error) {
	proto := strings.ToLower(strings.TrimSpace(spec.Protocol))
	if proto == "" && existing != nil {
		proto = existing.Protocol
	}
	if proto == "" {
		proto = "vless"
	}

	addr := stripIPv6Brackets(strings.TrimSpace(spec.Address))
	if addr == "" {
		return nil, errors.New("server address (IP or host) is required")
	}
	if spec.Port <= 0 || spec.Port > 65535 {
		return nil, errors.New("port must be between 1 and 65535")
	}

	cred := strings.TrimSpace(spec.Credential)
	flow := strings.TrimSpace(spec.Flow)
	network := strings.ToLower(strings.TrimSpace(firstNonEmpty(spec.Network, "tcp")))
	host := strings.TrimSpace(spec.Host)
	path := strings.TrimSpace(spec.Path)
	sec := strings.ToLower(strings.TrimSpace(firstNonEmpty(spec.Security, "none")))

	// Build StreamSettings for stream-capable protocols (all except native WireGuard).
	var (
		ss       *StreamSettings
		netLabel string
		tlsLabel string
	)

	if proto == "wireguard" {
		netLabel = "udp"
		tlsLabel = "none"
	} else {
		ss = &StreamSettings{}
		switch network {
		case "ws":
			ss.Network, netLabel = "ws", "ws"
			wsPath := firstNonEmpty(path, "/")
			if existing != nil && existing.Outbound.StreamSettings != nil && existing.Outbound.StreamSettings.WSSettings != nil {
				wsCopy := *existing.Outbound.StreamSettings.WSSettings
				wsCopy.Path = wsPath
				wsCopy.Host = host
				ss.WSSettings = &wsCopy
			} else {
				ss.WSSettings = &WSSettings{Path: wsPath, Host: host}
			}
		case "httpupgrade":
			ss.Network, netLabel = "httpupgrade", "httpupgrade"
			ss.HTTPUpgradeSettings = &HTTPUpgradeSettings{
				Path: firstNonEmpty(path, "/"),
				Host: host,
			}
		case "grpc":
			ss.Network, netLabel = "grpc", "grpc"
			var grpcCfg GRPCSettings
			if existing != nil && existing.Outbound.StreamSettings != nil && existing.Outbound.StreamSettings.GRPCSettings != nil {
				grpcCfg = *existing.Outbound.StreamSettings.GRPCSettings
			}
			grpcCfg.Authority = host
			grpcCfg.ServiceName = path
			ss.GRPCSettings = &grpcCfg
		case "xhttp", "splithttp":
			ss.Network, netLabel = "xhttp", "xhttp"
			xCfg := map[string]any{"mode": "auto"}
			if existing != nil && existing.Outbound.StreamSettings != nil && existing.Outbound.StreamSettings.XHTTPSettings != nil {
				for k, v := range existing.Outbound.StreamSettings.XHTTPSettings {
					xCfg[k] = v
				}
			}
			xCfg["path"] = firstNonEmpty(path, "/")
			if host != "" {
				xCfg["host"] = host
			} else {
				delete(xCfg, "host")
			}
			ss.XHTTPSettings = xCfg
		case "kcp":
			ss.Network, netLabel = "kcp", "kcp"
			if existing != nil && existing.Outbound.StreamSettings != nil && existing.Outbound.StreamSettings.KCPSettings != nil {
				kcpCopy := *existing.Outbound.StreamSettings.KCPSettings
				kcpCopy.Seed = path
				ss.KCPSettings = &kcpCopy
			} else {
				ss.KCPSettings = &KCPSettings{
					MTU: 1350, TTI: 50, UplinkCapacity: 12, DownlinkCapacity: 100,
					ReadBufferSize: 2, WriteBufferSize: 2,
					Header: &KCPHeader{Type: "none"},
					Seed:   path,
				}
			}
		default:
			ss.Network, netLabel = "tcp", "tcp"
			if host != "" || (path != "" && path != "/") {
				reqPath := firstNonEmpty(path, "/")
				headers := map[string][]string{
					"User-Agent":      {"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
					"Accept-Encoding": {"gzip, deflate"},
					"Connection":      {"keep-alive"},
					"Pragma":          {"no-cache"},
				}
				if host != "" {
					headers["Host"] = splitCSVNonEmpty(host)
				}
				ss.TCPSettings = &TCPSettings{
					Header: &TCPHeader{
						Type:    "http",
						Request: &TCPHTTPRequest{Version: "1.1", Method: "GET", Path: splitCSVNonEmpty(reqPath), Headers: headers},
					},
				}
			}
		}

		switch sec {
		case "none", "off", "":
			ss.Security, tlsLabel = "none", "none"
		case "tls", "on":
			ss.Security, tlsLabel = "tls", "tls"
			fp := strings.ToLower(strings.TrimSpace(spec.Fingerprint))
			if fp == "none" {
				fp = ""
			}
			var alpns []string
			for _, a := range spec.ALPN {
				if t := strings.TrimSpace(a); t != "" {
					alpns = append(alpns, t)
				}
			}
			ss.TLSSettings = &TLSSettings{
				ServerName:    firstNonEmpty(strings.TrimSpace(spec.SNI), host, addr),
				Fingerprint:   fp,
				ALPN:          alpns,
				AllowInsecure: spec.AllowInsecure,
			}
		case "reality":
			ss.Security, tlsLabel = "reality", "reality"
			pbk := strings.TrimSpace(spec.RealityPubKey)
			sid := strings.TrimSpace(spec.RealityShortID)
			var spiderX, pqv string
			if existing != nil && existing.Outbound.StreamSettings != nil && existing.Outbound.StreamSettings.RealitySettings != nil {
				prevR := existing.Outbound.StreamSettings.RealitySettings
				if pbk == "" {
					pbk = prevR.PublicKey
				}
				spiderX = prevR.SpiderX
				pqv = prevR.MLDSA65Verify
			}
			if pbk == "" {
				return nil, errors.New("Reality security requires Public Key (pbk)")
			}
			sni := firstNonEmpty(strings.TrimSpace(spec.SNI), host)
			if sni == "" {
				return nil, errors.New("Reality security requires SNI (ServerName)")
			}
			if len(sid) > 16 {
				return nil, errors.New("Reality ShortID must be 0-16 hex characters")
			}
			if sid != "" {
				if _, err := hex.DecodeString(padEvenHex(sid)); err != nil {
					return nil, errors.New("Reality ShortID must be valid hexadecimal")
				}
			}
			fp := strings.ToLower(strings.TrimSpace(spec.Fingerprint))
			if fp == "" || fp == "none" {
				fp = "chrome"
			}
			ss.RealitySettings = &RealitySettings{
				Fingerprint:   fp,
				ServerName:    sni,
				PublicKey:     pbk,
				ShortID:       sid,
				SpiderX:       spiderX,
				MLDSA65Verify: pqv,
			}
		default:
			return nil, fmt.Errorf("unsupported security mode %q", sec)
		}
	}

	var (
		rawSettings []byte
		badge       string
		err         error
	)

	switch proto {
	case "vless":
		if cred == "" {
			return nil, errors.New("VLESS UUID is required")
		}
		enc := "none"
		if existing != nil && existing.Protocol == "vless" {
			var prev VLESSOutboundSettings
			if json.Unmarshal(existing.Outbound.Settings, &prev) == nil && len(prev.VNext) > 0 && len(prev.VNext[0].Users) > 0 {
				enc = firstNonEmpty(prev.VNext[0].Users[0].Encryption, "none")
			}
		}
		// Preserve zero-copy xtls-rprx-vision flow only on compatible TCP + TLS/Reality (or native VLESS encryption).
		if strings.Contains(strings.ToLower(flow), "vision") {
			if ss == nil || ss.Network != "tcp" || (enc == "none" && ss.Security == "none") {
				flow = ""
			}
		}
		rawSettings, err = json.Marshal(VLESSOutboundSettings{
			VNext: []VLESSServer{{
				Address: addr,
				Port:    spec.Port,
				Users:   []VLESSUser{{ID: cred, Encryption: enc, Flow: flow}},
			}},
		})
		badge = "VLESS"

	case "vmess":
		if cred == "" {
			return nil, errors.New("VMess UUID is required")
		}
		alterID := 0
		cipher := normalizeVMessCipher(firstNonEmpty(spec.Method, "auto"))
		if existing != nil && existing.Protocol == "vmess" {
			var prev VMessOutboundSettings
			if json.Unmarshal(existing.Outbound.Settings, &prev) == nil && len(prev.VNext) > 0 && len(prev.VNext[0].Users) > 0 {
				alterID = prev.VNext[0].Users[0].AlterID
				if spec.Method == "" {
					cipher = firstNonEmpty(prev.VNext[0].Users[0].Security, "auto")
				}
			}
		}
		rawSettings, err = json.Marshal(VMessOutboundSettings{
			VNext: []VMessServer{{
				Address: addr,
				Port:    spec.Port,
				Users:   []VMessUser{{ID: cred, AlterID: alterID, Security: cipher}},
			}},
		})
		badge = "VMess"

	case "trojan":
		if cred == "" {
			return nil, errors.New("Trojan password is required")
		}
		rawSettings, err = json.Marshal(TrojanOutboundSettings{
			Servers: []TrojanServer{{Address: addr, Port: spec.Port, Password: cred}},
		})
		badge = "Trojan"

	case "shadowsocks":
		if cred == "" {
			return nil, errors.New("Shadowsocks password/key is required")
		}
		method := strings.TrimSpace(spec.Method)
		uot := false
		if existing != nil && existing.Protocol == "shadowsocks" {
			var prev ShadowsocksOutboundSettings
			if json.Unmarshal(existing.Outbound.Settings, &prev) == nil && len(prev.Servers) > 0 {
				if method == "" {
					method = prev.Servers[0].Method
				}
				uot = prev.Servers[0].UoT
			}
		}
		if method == "" {
			method = "chacha20-ietf-poly1305"
		}
		normMethod, is2022, vErr := validateShadowsocksCipherAndKey(method, cred)
		if vErr != nil {
			return nil, vErr
		}
		srv := ShadowsocksServer{Address: addr, Port: spec.Port, Method: normMethod, Password: cred, UoT: uot}
		if uot {
			srv.UoTVersion = 2
		}
		rawSettings, err = json.Marshal(ShadowsocksOutboundSettings{Servers: []ShadowsocksServer{srv}})
		badge = "SS"
		if is2022 {
			badge = "SS-2022"
		}

	case "wireguard":
		if cred == "" {
			return nil, errors.New("WireGuard private key is required")
		}
		var wgCfg WireGuardOutboundSettings
		if existing != nil && existing.Protocol == "wireguard" {
			_ = json.Unmarshal(existing.Outbound.Settings, &wgCfg)
		}
		wgCfg.SecretKey = cred
		wgCfg.NoKernelTun = true
		if len(wgCfg.Address) == 0 {
			wgCfg.Address = []string{"172.16.0.2/32"}
		}
		if wgCfg.MTU <= 0 {
			wgCfg.MTU = 1280
		}
		peerPub := strings.TrimSpace(spec.PeerPublicKey)
		if peerPub == "" && len(wgCfg.Peers) > 0 {
			peerPub = wgCfg.Peers[0].PublicKey
		}
		if peerPub == "" {
			return nil, errors.New("WireGuard peer public key is required")
		}
		endpoint := net.JoinHostPort(addr, strconv.Itoa(spec.Port))
		if len(wgCfg.Peers) > 0 {
			wgCfg.Peers[0].PublicKey = peerPub
			wgCfg.Peers[0].Endpoint = endpoint
		} else {
			wgCfg.Peers = []WireGuardPeer{{PublicKey: peerPub, Endpoint: endpoint, KeepAlive: 25}}
		}
		rawSettings, err = json.Marshal(wgCfg)
		badge = "WG"

	case "socks", "http":
		var users []ProxyAuth
		if strings.TrimSpace(spec.Username) != "" || cred != "" {
			users = []ProxyAuth{{User: strings.TrimSpace(spec.Username), Pass: cred}}
		}
		rawSettings, err = json.Marshal(ProxyServerOutboundSettings{
			Servers: []ProxyEndpoint{{Address: addr, Port: spec.Port, Users: users}},
		})
		if proto == "socks" {
			badge = "SOCKS5"
		} else if tlsLabel == "tls" {
			badge = "HTTPS"
		} else {
			badge = "HTTP"
		}

	default:
		return nil, fmt.Errorf("unsupported protocol %q", proto)
	}
	if err != nil {
		return nil, err
	}

	subID := "manual"
	if existing != nil && existing.SubID != "" {
		subID = existing.SubID
	}
	remarks := strings.TrimSpace(spec.Remarks)
	if remarks == "" {
		remarks = fmt.Sprintf("%s-%s:%d", badge, addr, spec.Port)
	}

	node := &Node{
		SubID:    subID,
		Name:     remarks,
		Protocol: proto,
		Badge:    badge,
		Address:  addr,
		Port:     spec.Port,
		Net:      netLabel,
		TLS:      tlsLabel,
		Outbound: XrayOutbound{
			Tag:            "proxy",
			Protocol:       proto,
			Settings:       rawSettings,
			StreamSettings: ss,
		},
	}
	if existing != nil && existing.ID != "" {
		node.ID = existing.ID
		node.LatencyMs = existing.LatencyMs
		node.RealLatencyMs = existing.RealLatencyMs
	} else {
		node.ID = generateNodeID(subID, node)
	}
	return node, nil
}

// ============================================================================
// Shareable URI Exporter (Reflects Live Stored & Edited Server Fields)
// ============================================================================

type uriQueryPair struct {
	key string
	val string
}

type uriQueryBuilder struct {
	pairs []uriQueryPair
}

func (b *uriQueryBuilder) Add(key, val string) {
	if val != "" {
		b.pairs = append(b.pairs, uriQueryPair{key: key, val: val})
	}
}

func (b *uriQueryBuilder) Encode() string {
	if len(b.pairs) == 0 {
		return ""
	}
	var sb strings.Builder
	for i, p := range b.pairs {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(encodeURIQueryComponent(p.key))
		sb.WriteByte('=')
		sb.WriteString(encodeURIQueryComponent(p.val))
	}
	return sb.String()
}

// encodeURIQueryComponent percent-encodes query keys/values using %20 (instead of '+')
// for universal compatibility across v2rayN, Shadowrocket, Streisand, Nekobox, and Sing-box.
func encodeURIQueryComponent(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// encodeURIUserComponent percent-encodes a single userinfo token (UUID, password, username, method)
// including '@', ':', '+', '#', '?', and '/'.
func encodeURIUserComponent(s string) string {
	enc := url.PathEscape(s)
	enc = strings.ReplaceAll(enc, "+", "%2B")
	enc = strings.ReplaceAll(enc, "@", "%40")
	enc = strings.ReplaceAll(enc, ":", "%3A")
	return enc
}

// encodeURIFragment formats the trailing #<Remark> fragment with clean RFC 3986 percent-encoding.
func encodeURIFragment(remark string) string {
	r := strings.TrimSpace(remark)
	if r == "" {
		return ""
	}
	return "#" + strings.ReplaceAll(url.PathEscape(r), "+", "%2B")
}

type extractedStreamParams struct {
	netType       string
	headerType    string
	host          string
	path          string
	authority     string
	serviceName   string
	grpcMulti     bool
	xhttpMode     string
	kcpSeed       string
	security      string
	sni           string
	fp            string
	alpn          string
	allowInsecure bool
	pbk           string
	sid           string
	spx           string
	pqv           string
}

func extractStreamShareParams(ss *StreamSettings) extractedStreamParams {
	p := extractedStreamParams{
		netType:  "tcp",
		security: "none",
	}
	if ss == nil {
		return p
	}

	switch strings.ToLower(strings.TrimSpace(ss.Network)) {
	case "ws", "websocket":
		p.netType = "ws"
		p.path = "/"
		if ss.WSSettings != nil {
			p.host = strings.TrimSpace(ss.WSSettings.Host)
			if p.host == "" && ss.WSSettings.Headers != nil {
				p.host = strings.TrimSpace(ss.WSSettings.Headers["Host"])
			}
			if strings.TrimSpace(ss.WSSettings.Path) != "" {
				p.path = strings.TrimSpace(ss.WSSettings.Path)
			}
		}
	case "httpupgrade":
		p.netType = "httpupgrade"
		p.path = "/"
		if ss.HTTPUpgradeSettings != nil {
			p.host = strings.TrimSpace(ss.HTTPUpgradeSettings.Host)
			if strings.TrimSpace(ss.HTTPUpgradeSettings.Path) != "" {
				p.path = strings.TrimSpace(ss.HTTPUpgradeSettings.Path)
			}
		}
	case "grpc", "gun":
		p.netType = "grpc"
		if ss.GRPCSettings != nil {
			p.authority = strings.TrimSpace(ss.GRPCSettings.Authority)
			p.host = p.authority
			p.serviceName = strings.TrimSpace(ss.GRPCSettings.ServiceName)
			p.path = p.serviceName
			p.grpcMulti = ss.GRPCSettings.MultiMode
		}
	case "xhttp", "splithttp":
		p.netType = "xhttp"
		p.path = "/"
		if ss.XHTTPSettings != nil {
			if h, ok := ss.XHTTPSettings["host"].(string); ok {
				p.host = strings.TrimSpace(h)
			}
			if pt, ok := ss.XHTTPSettings["path"].(string); ok && strings.TrimSpace(pt) != "" {
				p.path = strings.TrimSpace(pt)
			}
			if m, ok := ss.XHTTPSettings["mode"].(string); ok {
				p.xhttpMode = strings.TrimSpace(m)
			}
		}
	case "http", "h2":
		p.netType = "h2"
		p.path = "/"
		if ss.HTTPSettings != nil {
			if len(ss.HTTPSettings.Host) > 0 {
				p.host = strings.Join(ss.HTTPSettings.Host, ",")
			}
			if strings.TrimSpace(ss.HTTPSettings.Path) != "" {
				p.path = strings.TrimSpace(ss.HTTPSettings.Path)
			}
		}
	case "kcp", "mkcp":
		p.netType = "kcp"
		if ss.KCPSettings != nil {
			p.kcpSeed = strings.TrimSpace(ss.KCPSettings.Seed)
			p.path = p.kcpSeed
			if ss.KCPSettings.Header != nil {
				if ht := strings.ToLower(strings.TrimSpace(ss.KCPSettings.Header.Type)); ht != "" && ht != "none" {
					p.headerType = ht
				}
				p.host = strings.TrimSpace(ss.KCPSettings.Header.Domain)
			}
		}
	default:
		p.netType = "tcp"
		if ss.TCPSettings != nil && ss.TCPSettings.Header != nil && strings.EqualFold(ss.TCPSettings.Header.Type, "http") {
			p.headerType = "http"
			if req := ss.TCPSettings.Header.Request; req != nil {
				if len(req.Headers["Host"]) > 0 {
					p.host = strings.Join(req.Headers["Host"], ",")
				}
				if len(req.Path) > 0 {
					p.path = strings.Join(req.Path, ",")
				}
			}
		}
	}

	switch strings.ToLower(strings.TrimSpace(ss.Security)) {
	case "tls", "xtls":
		p.security = "tls"
		if ss.TLSSettings != nil {
			p.sni = strings.TrimSpace(ss.TLSSettings.ServerName)
			fp := strings.TrimSpace(ss.TLSSettings.Fingerprint)
			if !strings.EqualFold(fp, "none") {
				p.fp = fp
			}
			if len(ss.TLSSettings.ALPN) > 0 {
				p.alpn = strings.Join(ss.TLSSettings.ALPN, ",")
			}
			p.allowInsecure = ss.TLSSettings.AllowInsecure
		}
	case "reality":
		p.security = "reality"
		if ss.RealitySettings != nil {
			p.sni = strings.TrimSpace(ss.RealitySettings.ServerName)
			fp := strings.TrimSpace(ss.RealitySettings.Fingerprint)
			if !strings.EqualFold(fp, "none") {
				p.fp = fp
			}
			p.pbk = strings.TrimSpace(ss.RealitySettings.PublicKey)
			p.sid = strings.TrimSpace(ss.RealitySettings.ShortID)
			p.spx = strings.TrimSpace(ss.RealitySettings.SpiderX)
			p.pqv = strings.TrimSpace(ss.RealitySettings.MLDSA65Verify)
		}
	default:
		p.security = "none"
	}

	return p
}

func appendStandardStreamQuery(qb *uriQueryBuilder, sp extractedStreamParams, includeEncryption string, flow string) {
	if includeEncryption != "" {
		qb.Add("encryption", includeEncryption)
	}
	if flow != "" {
		qb.Add("flow", flow)
	}
	qb.Add("security", sp.security)
	qb.Add("type", sp.netType)

	switch sp.netType {
	case "grpc":
		qb.Add("serviceName", sp.serviceName)
		qb.Add("authority", sp.authority)
		if sp.grpcMulti {
			qb.Add("mode", "multi")
		} else if sp.serviceName != "" {
			qb.Add("mode", "gun")
		}
	case "kcp":
		qb.Add("headerType", sp.headerType)
		qb.Add("host", sp.host)
		qb.Add("seed", sp.kcpSeed)
	default:
		qb.Add("headerType", sp.headerType)
		if sp.netType == "xhttp" && sp.xhttpMode != "" && sp.xhttpMode != "auto" {
			qb.Add("mode", sp.xhttpMode)
		}
		qb.Add("host", sp.host)
		qb.Add("path", sp.path)
	}

	switch sp.security {
	case "tls":
		qb.Add("sni", sp.sni)
		qb.Add("fp", sp.fp)
		qb.Add("alpn", sp.alpn)
		if sp.allowInsecure {
			qb.Add("allowInsecure", "1")
			qb.Add("insecure", "1")
		}
	case "reality":
		qb.Add("sni", sp.sni)
		qb.Add("fp", sp.fp)
		qb.Add("pbk", sp.pbk)
		qb.Add("sid", sp.sid)
		qb.Add("spx", sp.spx)
		qb.Add("pqv", sp.pqv)
	}
}

type vmessShareJSON struct {
	V             string `json:"v"`
	PS            string `json:"ps"`
	Add           string `json:"add"`
	Port          string `json:"port"`
	ID            string `json:"id"`
	Aid           string `json:"aid"`
	Scy           string `json:"scy"`
	Net           string `json:"net"`
	Type          string `json:"type"`
	Host          string `json:"host"`
	Path          string `json:"path"`
	TLS           string `json:"tls"`
	SNI           string `json:"sni"`
	ALPN          string `json:"alpn"`
	FP            string `json:"fp"`
	Authority     string `json:"authority,omitempty"`
	ServiceName   string `json:"serviceName,omitempty"`
	AllowInsecure bool   `json:"allowInsecure,omitempty"`
}

// BuildShareURI generates a standard shareable proxy URI (vless://, vmess://, trojan://,
// ss://, wireguard://, socks://, http://, https://) directly from the Node's current stored
// fields so any edits made via the Web UI Edit screen are reflected immediately.
func BuildShareURI(n Node) (string, error) {
	proto := strings.ToLower(strings.TrimSpace(firstNonEmpty(n.Protocol, n.Outbound.Protocol)))
	addr := stripIPv6Brackets(strings.TrimSpace(n.Address))
	port := n.Port
	remark := strings.TrimSpace(n.Name)
	sp := extractStreamShareParams(n.Outbound.StreamSettings)

	switch proto {
	case "vless":
		var cfg VLESSOutboundSettings
		if err := json.Unmarshal(n.Outbound.Settings, &cfg); err != nil || len(cfg.VNext) == 0 || len(cfg.VNext[0].Users) == 0 {
			return "", errors.New("invalid VLESS outbound settings")
		}
		srv := cfg.VNext[0]
		usr := srv.Users[0]
		if addr == "" {
			addr = stripIPv6Brackets(strings.TrimSpace(srv.Address))
		}
		if port <= 0 {
			port = srv.Port
		}
		if addr == "" || port <= 0 || strings.TrimSpace(usr.ID) == "" {
			return "", errors.New("VLESS node missing address, port, or UUID")
		}

		var qb uriQueryBuilder
		appendStandardStreamQuery(&qb, sp, firstNonEmpty(strings.TrimSpace(usr.Encryption), "none"), strings.TrimSpace(usr.Flow))

		hostPort := net.JoinHostPort(addr, strconv.Itoa(port))
		return fmt.Sprintf("vless://%s@%s?%s%s",
			encodeURIUserComponent(strings.TrimSpace(usr.ID)),
			hostPort,
			qb.Encode(),
			encodeURIFragment(remark),
		), nil

	case "trojan":
		var cfg TrojanOutboundSettings
		if err := json.Unmarshal(n.Outbound.Settings, &cfg); err != nil || len(cfg.Servers) == 0 {
			return "", errors.New("invalid Trojan outbound settings")
		}
		srv := cfg.Servers[0]
		if addr == "" {
			addr = stripIPv6Brackets(strings.TrimSpace(srv.Address))
		}
		if port <= 0 {
			port = srv.Port
		}
		if addr == "" || port <= 0 || srv.Password == "" {
			return "", errors.New("Trojan node missing address, port, or password")
		}

		var qb uriQueryBuilder
		appendStandardStreamQuery(&qb, sp, "", "")

		hostPort := net.JoinHostPort(addr, strconv.Itoa(port))
		return fmt.Sprintf("trojan://%s@%s?%s%s",
			encodeURIUserComponent(srv.Password),
			hostPort,
			qb.Encode(),
			encodeURIFragment(remark),
		), nil

	case "vmess":
		var cfg VMessOutboundSettings
		if err := json.Unmarshal(n.Outbound.Settings, &cfg); err != nil || len(cfg.VNext) == 0 || len(cfg.VNext[0].Users) == 0 {
			return "", errors.New("invalid VMess outbound settings")
		}
		srv := cfg.VNext[0]
		usr := srv.Users[0]
		if addr == "" {
			addr = stripIPv6Brackets(strings.TrimSpace(srv.Address))
		}
		if port <= 0 {
			port = srv.Port
		}
		if addr == "" || port <= 0 || strings.TrimSpace(usr.ID) == "" {
			return "", errors.New("VMess node missing address, port, or UUID")
		}

		hdrType := "none"
		switch sp.netType {
		case "tcp":
			if sp.headerType == "http" {
				hdrType = "http"
			}
		case "grpc":
			if sp.grpcMulti {
				hdrType = "multi"
			} else {
				hdrType = "gun"
			}
		case "kcp":
			if sp.headerType != "" {
				hdrType = sp.headerType
			}
		case "xhttp":
			if sp.xhttpMode != "" && sp.xhttpMode != "auto" {
				hdrType = sp.xhttpMode
			}
		}

		tlsField := ""
		var sniField, alpnField, fpField string
		var insecureField bool
		if sp.security == "tls" {
			tlsField = "tls"
			sniField = sp.sni
			alpnField = sp.alpn
			fpField = sp.fp
			insecureField = sp.allowInsecure
		} else if sp.security == "reality" {
			tlsField = "reality"
			sniField = sp.sni
			fpField = sp.fp
		}

		vj := vmessShareJSON{
			V:             "2",
			PS:            remark,
			Add:           addr,
			Port:          strconv.Itoa(port),
			ID:            strings.TrimSpace(usr.ID),
			Aid:           strconv.Itoa(usr.AlterID),
			Scy:           normalizeVMessCipher(firstNonEmpty(usr.Security, "auto")),
			Net:           sp.netType,
			Type:          hdrType,
			Host:          sp.host,
			Path:          sp.path,
			TLS:           tlsField,
			SNI:           sniField,
			ALPN:          alpnField,
			FP:            fpField,
			AllowInsecure: insecureField,
		}
		if sp.netType == "grpc" {
			vj.Authority = sp.authority
			vj.ServiceName = sp.serviceName
		}

		rawJSON, err := json.Marshal(vj)
		if err != nil {
			return "", err
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(rawJSON), nil

	case "shadowsocks":
		var cfg ShadowsocksOutboundSettings
		if err := json.Unmarshal(n.Outbound.Settings, &cfg); err != nil || len(cfg.Servers) == 0 {
			return "", errors.New("invalid Shadowsocks outbound settings")
		}
		srv := cfg.Servers[0]
		if addr == "" {
			addr = stripIPv6Brackets(strings.TrimSpace(srv.Address))
		}
		if port <= 0 {
			port = srv.Port
		}
		method := strings.TrimSpace(srv.Method)
		if addr == "" || port <= 0 || method == "" {
			return "", errors.New("Shadowsocks node missing address, port, or cipher method")
		}

		var userInfo string
		if strings.HasPrefix(strings.ToLower(method), "2022-") {
			encPass := strings.ReplaceAll(url.PathEscape(srv.Password), "+", "%2B")
			encPass = strings.ReplaceAll(encPass, "@", "%40")
			userInfo = encodeURIUserComponent(method) + ":" + encPass
		} else {
			userInfo = base64.RawURLEncoding.EncodeToString([]byte(method + ":" + srv.Password))
		}

		var qb uriQueryBuilder
		hasCustomStream := sp.netType != "tcp" || sp.headerType != "" || sp.security != "none"
		if hasCustomStream {
			appendStandardStreamQuery(&qb, sp, "", "")
		}
		if srv.UoT {
			qb.Add("uot", "1")
		}

		hostPort := net.JoinHostPort(addr, strconv.Itoa(port))
		if qs := qb.Encode(); qs != "" {
			return fmt.Sprintf("ss://%s@%s?%s%s", userInfo, hostPort, qs, encodeURIFragment(remark)), nil
		}
		return fmt.Sprintf("ss://%s@%s%s", userInfo, hostPort, encodeURIFragment(remark)), nil

	case "wireguard":
		var cfg WireGuardOutboundSettings
		if err := json.Unmarshal(n.Outbound.Settings, &cfg); err != nil || len(cfg.Peers) == 0 {
			return "", errors.New("invalid WireGuard outbound settings")
		}
		peer := cfg.Peers[0]
		if addr == "" || port <= 0 {
			if h, p, sErr := splitHostPortStrict(peer.Endpoint); sErr == nil {
				if addr == "" {
					addr = h
				}
				if port <= 0 {
					port = p
				}
			}
		}
		if addr == "" || port <= 0 || strings.TrimSpace(cfg.SecretKey) == "" {
			return "", errors.New("WireGuard node missing endpoint or private key")
		}

		var qb uriQueryBuilder
		qb.Add("publickey", strings.TrimSpace(peer.PublicKey))
		qb.Add("psk", strings.TrimSpace(peer.PreSharedKey))
		if len(cfg.Address) > 0 {
			qb.Add("address", strings.Join(cfg.Address, ","))
		}
		if cfg.MTU > 0 {
			qb.Add("mtu", strconv.Itoa(cfg.MTU))
		}
		if peer.KeepAlive > 0 {
			qb.Add("keepalive", strconv.Itoa(peer.KeepAlive))
		}
		if len(cfg.Reserved) == 3 {
			qb.Add("reserved", fmt.Sprintf("%d,%d,%d", cfg.Reserved[0], cfg.Reserved[1], cfg.Reserved[2]))
		}

		hostPort := net.JoinHostPort(addr, strconv.Itoa(port))
		return fmt.Sprintf("wireguard://%s@%s?%s%s",
			encodeURIUserComponent(strings.TrimSpace(cfg.SecretKey)),
			hostPort,
			qb.Encode(),
			encodeURIFragment(remark),
		), nil

	case "socks", "http":
		var cfg ProxyServerOutboundSettings
		if err := json.Unmarshal(n.Outbound.Settings, &cfg); err != nil || len(cfg.Servers) == 0 {
			return "", fmt.Errorf("invalid %s outbound settings", proto)
		}
		srv := cfg.Servers[0]
		if addr == "" {
			addr = stripIPv6Brackets(strings.TrimSpace(srv.Address))
		}
		if port <= 0 {
			port = srv.Port
		}
		if addr == "" || port <= 0 {
			return "", fmt.Errorf("%s node missing address or port", proto)
		}

		scheme := proto
		if proto == "http" && sp.security == "tls" {
			scheme = "https"
		}

		authPrefix := ""
		if len(srv.Users) > 0 && (srv.Users[0].User != "" || srv.Users[0].Pass != "") {
			authPrefix = encodeURIUserComponent(srv.Users[0].User) + ":" + encodeURIUserComponent(srv.Users[0].Pass) + "@"
		}

		var qb uriQueryBuilder
		if (proto == "socks" && (sp.netType != "tcp" || sp.security != "none")) ||
			(proto == "http" && sp.security == "tls" && (sp.sni != "" || sp.allowInsecure)) {
			appendStandardStreamQuery(&qb, sp, "", "")
		}

		hostPort := net.JoinHostPort(addr, strconv.Itoa(port))
		if qs := qb.Encode(); qs != "" {
			return fmt.Sprintf("%s://%s%s?%s%s", scheme, authPrefix, hostPort, qs, encodeURIFragment(remark)), nil
		}
		return fmt.Sprintf("%s://%s%s%s", scheme, authPrefix, hostPort, encodeURIFragment(remark)), nil

	default:
		return "", fmt.Errorf("share URI export is not supported for protocol %q", proto)
	}
}

