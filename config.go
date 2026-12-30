package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// DefaultPortFile stores the active HTTP listener port on tmpfs (/tmp/eshopvpn.port).
const (
	DefaultPortFile     = "/tmp/eshopvpn.port"
	DefaultPrimaryDNS   = "1.1.1.1"
	DefaultSecondaryDNS = "8.8.8.8"
)

// privateIPCIDRs defines all RFC1918, RFC6598 (CGNAT), loopback, link-local,
// multicast, and IPv6 ULA/link-local ranges so Xray bypasses LAN/private traffic
// inline without loading heavy geoip.dat or geosite.dat files into RAM (<64MB routers).
var privateIPCIDRs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
}

// localDirectDomains defines lightweight local LAN DNS suffixes bypassed directly
// without requiring geosite.dat.
var localDirectDomains = []string{
	"domain:lan",
	"domain:local",
	"domain:home.arpa",
	"domain:localhost",
}

// AppSettings stores persistent service, port, authentication, TProxy, TLS Fragment, and routing options.
type AppSettings struct {
	ListenAddr       string   `json:"listen_addr"`
	AuthUser         string   `json:"auth_user"`
	AuthPass         string   `json:"auth_pass"`
	XrayBin          string   `json:"xray_bin"`
	XrayConfPath     string   `json:"xray_conf_path"` // Stored in /tmp (RAM tmpfs) to avoid flash wear
	TProxyScript     string   `json:"tproxy_script"`
	EnableTProxy        bool     `json:"enable_tproxy"`
	TProxyPort          int      `json:"tproxy_port"`
	BlockIPv6           bool     `json:"block_ipv6"`
	BlockQUIC           bool     `json:"block_quic"`
	FWMark              int      `json:"fwmark"` // SO_MARK stamped on Xray egress sockets (default 255 / 0xff)
	LogLevel            string   `json:"log_level"`
	AutoStart           bool     `json:"auto_start"`
	AutoUpdateMins      int      `json:"auto_update_mins"` // 0 = disabled, e.g. 720 = every 12h
	EnableFailover      bool     `json:"enable_failover"`
	FailoverIntervalSec int      `json:"failover_interval_sec"` // Health check interval in seconds (default 60)
	FailoverThreshold   int      `json:"failover_threshold"`    // Consecutive failures before switching (default 2)
	EnableFragment      bool     `json:"enable_fragment"`
	FragmentPackets     string   `json:"fragment_packets"`  // e.g. "tlshello" or "1-3"
	FragmentLength      string   `json:"fragment_length"`   // e.g. "10-20"
	FragmentInterval    string   `json:"fragment_interval"` // e.g. "10-20"
	PrimaryDNS          string   `json:"primaryDns"`
	SecondaryDNS        string   `json:"secondaryDns"`
	DirectDomains       []string `json:"direct_domains,omitempty"`
	ProxyDomains        []string `json:"proxy_domains,omitempty"`
	BlockDomains        []string `json:"block_domains,omitempty"`
	DirectIPs           []string `json:"direct_ips,omitempty"`
}

// AppData is the single persistent JSON document saved to /etc/eshopvpn/data.json.
type AppData struct {
	ActiveNodeID  string         `json:"active_node_id"`
	Settings      AppSettings    `json:"settings"`
	Subscriptions []Subscription `json:"subscriptions"`
	Nodes         []Node         `json:"nodes"`
}

// DefaultSettings returns OpenWrt-optimized defaults branded for eshopvpn.
func DefaultSettings() AppSettings {
	return AppSettings{
		ListenAddr:          "0.0.0.0:2017",
		AuthUser:            "admin",
		AuthPass:            "",
		XrayBin:             "/usr/bin/xray",
		XrayConfPath:        "/tmp/eshopvpn/xray-config.json",
		TProxyScript:        "/etc/eshopvpn/tproxy.sh",
		EnableTProxy:        true,
		TProxyPort:          12345,
		BlockIPv6:           true,
		BlockQUIC:           false,
		FWMark:              255,
		LogLevel:            "warning",
		AutoStart:           true,
		AutoUpdateMins:      720,
		EnableFailover:      false,
		FailoverIntervalSec: 60,
		FailoverThreshold:   2,
		EnableFragment:      false,
		FragmentPackets:     "tlshello",
		FragmentLength:      "10-20",
		FragmentInterval:    "10-20",
		PrimaryDNS:          DefaultPrimaryDNS,
		SecondaryDNS:        DefaultSecondaryDNS,
	}
}

// DataStore manages thread-safe in-memory state and atomic persistence to data.json.
type DataStore struct {
	mu   sync.RWMutex
	path string
	data AppData
}

// LoadDataStore reads data.json from disk or initializes a clean store with defaults.
func LoadDataStore(path string) (*DataStore, error) {
	ds := &DataStore{
		path: path,
		data: AppData{
			Settings:      DefaultSettings(),
			Subscriptions: []Subscription{},
			Nodes:         []Node{},
		},
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if err := ds.Save(); err != nil {
				return nil, err
			}
			return ds, nil
		}
		return nil, fmt.Errorf("failed reading %s: %w", path, err)
	}

	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &ds.data); err != nil {
			return nil, fmt.Errorf("corrupt %s: %w", path, err)
		}
	}
	sanitizeSettings(&ds.data.Settings)
	if ds.data.Subscriptions == nil {
		ds.data.Subscriptions = []Subscription{}
	}
	if ds.data.Nodes == nil {
		ds.data.Nodes = []Node{}
	}
	return ds, nil
}

func isValidUnicastDNSIP(ip net.IP) bool {
	return ip != nil && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.Equal(net.IPv4bcast)
}

func isValidDNSHost(host string) bool {
	h := strings.TrimSpace(strings.TrimPrefix(strings.TrimSuffix(host, "]"), "["))
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return isValidUnicastDNSIP(ip)
	}
	if len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	for i, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		allDigits := true
		for j := 0; j < len(lbl); j++ {
			c := lbl[j]
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			isDigit := c >= '0' && c <= '9'
			if !isAlpha && !isDigit && c != '-' {
				return false
			}
			if !isDigit {
				allDigits = false
			}
		}
		// Reject all-numeric TLDs so invalid IPv4 strings like 1.1.1.999 are never mistaken for domains.
		if i == len(labels)-1 && allDigits {
			return false
		}
	}
	return true
}

// ValidateDNSServer validates and normalizes a single Xray-compatible DNS server entry
// (IPv4/IPv6 literal, "localhost", DoH https://.../dns-query, https+local://..., tcp://..., or quic+local://...).
func ValidateDNSServer(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("DNS address cannot be empty")
	}
	if strings.ContainsAny(s, " \t\r\n\"'\\") {
		return "", fmt.Errorf("DNS address %q contains invalid characters", s)
	}

	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", fmt.Errorf("malformed DNS URL %q: %w", s, err)
		}
		if u.User != nil || u.Fragment != "" {
			return "", fmt.Errorf("DNS URL %q must not contain credentials or fragments", s)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme == "http" {
			return "", errors.New("plain http:// DNS is not supported by xray-core; use https:// for DoH (e.g. https://1.1.1.1/dns-query)")
		}
		if !isValidDNSHost(u.Hostname()) {
			return "", fmt.Errorf("invalid DNS host %q in %q", u.Hostname(), s)
		}
		if portStr := u.Port(); portStr != "" {
			p, pErr := strconv.Atoi(portStr)
			if pErr != nil || p < 1 || p > 65535 {
				return "", fmt.Errorf("invalid DNS port %q in %q", portStr, s)
			}
		}
		switch scheme {
		case "https", "https+local":
			if u.Path == "" || u.Path == "/" {
				return "", fmt.Errorf("DoH URL %q must include a query path such as /dns-query", s)
			}
			return s, nil
		case "tcp", "tcp+local", "quic+local":
			if u.Path != "" && u.Path != "/" {
				return "", fmt.Errorf("%s DNS URL %q must not include a URL path", scheme, s)
			}
			return s, nil
		default:
			return "", fmt.Errorf("unsupported DNS URL scheme %q (use IPv4 or https://.../dns-query)", u.Scheme)
		}
	}

	if strings.EqualFold(s, "localhost") {
		return "localhost", nil
	}

	// Normalize optional ":53" suffix on bare IPv4/IPv6 inputs; reject non-53 bare host:port without tcp:// scheme.
	if h, pStr, err := net.SplitHostPort(s); err == nil {
		ip := net.ParseIP(strings.TrimPrefix(strings.TrimSuffix(h, "]"), "["))
		if !isValidUnicastDNSIP(ip) {
			return "", fmt.Errorf("invalid DNS IP address %q", h)
		}
		if pStr != "53" {
			return "", fmt.Errorf("custom DNS port %s requires tcp://%s (or DoH https://...)", pStr, s)
		}
		return ip.String(), nil
	}

	ip := net.ParseIP(strings.TrimPrefix(strings.TrimSuffix(s, "]"), "["))
	if !isValidUnicastDNSIP(ip) {
		return "", fmt.Errorf("invalid DNS server %q (enter an IPv4 address like 1.1.1.1 or a DoH URL like https://1.1.1.1/dns-query)", s)
	}
	return ip.String(), nil
}

// ValidateDNSSettings validates primary (required) and secondary (optional) DNS inputs before saving.
func ValidateDNSSettings(primary, secondary string) (string, string, error) {
	pNorm, err := ValidateDNSServer(primary)
	if err != nil {
		return "", "", fmt.Errorf("Primary DNS: %w", err)
	}
	secTrim := strings.TrimSpace(secondary)
	if secTrim == "" {
		return pNorm, "", nil
	}
	sNorm, err := ValidateDNSServer(secTrim)
	if err != nil {
		return "", "", fmt.Errorf("Secondary DNS: %w", err)
	}
	return pNorm, sNorm, nil
}

func sanitizeSettings(s *AppSettings) {
	def := DefaultSettings()
	if strings.TrimSpace(s.ListenAddr) == "" {
		s.ListenAddr = def.ListenAddr
	}
	if strings.TrimSpace(s.AuthUser) == "" {
		s.AuthUser = def.AuthUser
	}
	if strings.TrimSpace(s.XrayBin) == "" {
		s.XrayBin = def.XrayBin
	}
	if strings.TrimSpace(s.XrayConfPath) == "" {
		s.XrayConfPath = def.XrayConfPath
	}
	if strings.TrimSpace(s.TProxyScript) == "" {
		s.TProxyScript = def.TProxyScript
	}
	if s.TProxyPort <= 0 || s.TProxyPort > 65535 {
		s.TProxyPort = def.TProxyPort
	}
	if s.FWMark <= 0 || s.FWMark > 65535 || s.FWMark == 1 {
		s.FWMark = def.FWMark
	}
	switch strings.ToLower(strings.TrimSpace(s.LogLevel)) {
	case "debug", "info", "warning", "error", "none":
		s.LogLevel = strings.ToLower(strings.TrimSpace(s.LogLevel))
	default:
		s.LogLevel = def.LogLevel
	}
	if s.AutoUpdateMins < 0 {
		s.AutoUpdateMins = 0
	}
	if s.FailoverIntervalSec <= 0 {
		s.FailoverIntervalSec = def.FailoverIntervalSec
	} else if s.FailoverIntervalSec < 15 {
		s.FailoverIntervalSec = 15
	} else if s.FailoverIntervalSec > 600 {
		s.FailoverIntervalSec = 600
	}
	if s.FailoverThreshold <= 0 {
		s.FailoverThreshold = def.FailoverThreshold
	} else if s.FailoverThreshold > 10 {
		s.FailoverThreshold = 10
	}
	if strings.TrimSpace(s.FragmentPackets) == "" {
		s.FragmentPackets = def.FragmentPackets
	} else {
		s.FragmentPackets = strings.TrimSpace(s.FragmentPackets)
	}
	if strings.TrimSpace(s.FragmentLength) == "" {
		s.FragmentLength = def.FragmentLength
	} else {
		s.FragmentLength = strings.TrimSpace(s.FragmentLength)
	}
	if strings.TrimSpace(s.FragmentInterval) == "" {
		s.FragmentInterval = def.FragmentInterval
	} else {
		s.FragmentInterval = strings.TrimSpace(s.FragmentInterval)
	}
	s.PrimaryDNS = strings.TrimSpace(s.PrimaryDNS)
	s.SecondaryDNS = strings.TrimSpace(s.SecondaryDNS)
	if s.PrimaryDNS == "" {
		s.PrimaryDNS = def.PrimaryDNS
		if s.SecondaryDNS == "" {
			s.SecondaryDNS = def.SecondaryDNS
		}
	} else if normP, pErr := ValidateDNSServer(s.PrimaryDNS); pErr == nil {
		s.PrimaryDNS = normP
	} else {
		s.PrimaryDNS = def.PrimaryDNS
	}
	if s.SecondaryDNS != "" {
		if normS, sErr := ValidateDNSServer(s.SecondaryDNS); sErr == nil {
			s.SecondaryDNS = normS
		} else {
			s.SecondaryDNS = def.SecondaryDNS
		}
	}
	s.DirectDomains = cleanRuleSlice(s.DirectDomains)
	s.ProxyDomains = cleanRuleSlice(s.ProxyDomains)
	s.BlockDomains = cleanRuleSlice(s.BlockDomains)
	s.DirectIPs = cleanRuleSlice(s.DirectIPs)
}

func cleanRuleSlice(in []string) []string {
	var out []string
	seen := make(map[string]struct{}, len(in))
	for _, item := range in {
		t := strings.TrimSpace(item)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if _, ok := seen[t]; !ok {
			seen[t] = struct{}{}
			out = append(out, t)
		}
	}
	return out
}

// Snapshot returns a value copy of current AppData for safe concurrent read access.
func (ds *DataStore) Snapshot() AppData {
	ds.mu.RLock()
	defer ds.mu.RUnlock()

	cp := ds.data
	cp.Subscriptions = make([]Subscription, len(ds.data.Subscriptions))
	copy(cp.Subscriptions, ds.data.Subscriptions)
	cp.Nodes = make([]Node, len(ds.data.Nodes))
	copy(cp.Nodes, ds.data.Nodes)
	cp.Settings.DirectDomains = append([]string(nil), ds.data.Settings.DirectDomains...)
	cp.Settings.ProxyDomains = append([]string(nil), ds.data.Settings.ProxyDomains...)
	cp.Settings.BlockDomains = append([]string(nil), ds.data.Settings.BlockDomains...)
	cp.Settings.DirectIPs = append([]string(nil), ds.data.Settings.DirectIPs...)
	return cp
}

// Update mutates AppData under a write lock and atomically persists to disk when persist is true.
func (ds *DataStore) Update(persist bool, fn func(d *AppData) error) error {
	ds.mu.Lock()
	defer ds.mu.Unlock()

	if err := fn(&ds.data); err != nil {
		return err
	}
	sanitizeSettings(&ds.data.Settings)
	if !persist {
		return nil
	}
	return ds.saveLocked()
}

// Save writes the current state atomically to disk.
func (ds *DataStore) Save() error {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return ds.saveLocked()
}

func (ds *DataStore) saveLocked() error {
	dir := filepath.Dir(ds.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}

	payload, err := json.MarshalIndent(ds.data, "", "  ")
	if err != nil {
		return err
	}

	tmpPath := ds.path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("open temp data file: %w", err)
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, ds.path)
}

// GetActiveNode finds the currently selected Node from an AppData snapshot.
func GetActiveNode(d AppData) (*Node, error) {
	if len(d.Nodes) == 0 {
		return nil, errors.New("no proxy nodes configured")
	}
	if d.ActiveNodeID == "" {
		return nil, errors.New("no active proxy node selected")
	}
	for i := range d.Nodes {
		if d.Nodes[i].ID == d.ActiveNodeID {
			n := d.Nodes[i]
			return &n, nil
		}
	}
	return nil, fmt.Errorf("selected active node %q no longer exists", d.ActiveNodeID)
}

// ============================================================================
// Xray-Core Full Configuration Generator (Low-RAM, Low-Latency, TLS Fragment)
// ============================================================================

type XrayFullConfig struct {
	Log       XrayLogConfig     `json:"log"`
	DNS       *XrayDNSConfig    `json:"dns,omitempty"`
	Inbounds  []XrayInbound     `json:"inbounds"`
	Outbounds []XrayOutbound    `json:"outbounds"`
	Routing   XrayRoutingConfig `json:"routing"`
}

type XrayLogConfig struct {
	Access   string `json:"access"`
	Loglevel string `json:"loglevel"`
}

type XrayDNSConfig struct {
	Servers       []string `json:"servers"`
	QueryStrategy string   `json:"queryStrategy"`
}

// BuildXrayDNSServers returns the deduplicated list of validated DNS servers for xray-core.
func BuildXrayDNSServers(s AppSettings) []string {
	primary := strings.TrimSpace(s.PrimaryDNS)
	if primary == "" {
		primary = DefaultPrimaryDNS
	}
	servers := []string{primary}
	secondary := strings.TrimSpace(s.SecondaryDNS)
	if secondary != "" && !strings.EqualFold(secondary, primary) {
		servers = append(servers, secondary)
	}
	return servers
}

type XrayInbound struct {
	Tag            string          `json:"tag"`
	Listen         string          `json:"listen,omitempty"`
	Port           int             `json:"port"`
	Protocol       string          `json:"protocol"`
	Settings       any             `json:"settings"`
	Sniffing       *XraySniffing   `json:"sniffing,omitempty"`
	StreamSettings *StreamSettings `json:"streamSettings,omitempty"`
}

type XraySniffing struct {
	Enabled      bool     `json:"enabled"`
	DestOverride []string `json:"destOverride"`
	RouteOnly    bool     `json:"routeOnly,omitempty"`
}

type XrayRoutingConfig struct {
	DomainStrategy string            `json:"domainStrategy"`
	Rules          []XrayRoutingRule `json:"rules"`
}

type XrayRoutingRule struct {
	Type        string   `json:"type"`
	InboundTag  []string `json:"inboundTag,omitempty"`
	Domain      []string `json:"domain,omitempty"`
	IP          []string `json:"ip,omitempty"`
	Port        string   `json:"port,omitempty"`
	Network     string   `json:"network,omitempty"`
	OutboundTag string   `json:"outboundTag"`
}

func buildFragmentOutbound(s AppSettings) XrayOutbound {
	fragSettings, _ := json.Marshal(map[string]any{
		"domainStrategy": "AsIs",
		"fragment": map[string]any{
			"packets":  firstNonEmpty(s.FragmentPackets, "tlshello"),
			"length":   firstNonEmpty(s.FragmentLength, "10-20"),
			"interval": firstNonEmpty(s.FragmentInterval, "10-20"),
		},
	})
	return XrayOutbound{
		Tag:      "fragment",
		Protocol: "freedom",
		Settings: fragSettings,
		StreamSettings: &StreamSettings{
			Sockopt: &Sockopt{
				Mark:             s.FWMark,
				TCPNoDelay:       true,
				TCPKeepAliveIdle: 300,
				DomainStrategy:   "AsIs",
			},
		},
	}
}

// GenerateXrayConfig builds a lightweight, maximum-speed Xray-core JSON configuration:
//   - Zero geosite.dat / geoip.dat loading by default (<64MB RAM friendly)
//   - Custom DNS block ("queryStrategy": "UseIPv4") + port 53 dns-out interceptor (supports IPv4 & DoH)
//   - dokodemo-door TProxy inbound (TCP+UDP) with sniffing routeOnly: true
//   - domainStrategy: "AsIs" + tcpNoDelay: true + tcpKeepAliveIdle: 300
//   - Optional TLS Fragment freedom outbound chained via dialerProxy: "fragment"
func GenerateXrayConfig(d AppData, xrayMajorVersion int) ([]byte, *Node, error) {
	activeNode, err := GetActiveNode(d)
	if err != nil {
		return nil, nil, err
	}

	s := d.Settings
	sanitizeSettings(&s)

	sniff := &XraySniffing{
		Enabled:      true,
		DestOverride: []string{"http", "tls"},
		RouteOnly:    true,
	}

	// Single native nftables TProxy Inbound (TCP + UDP including DNS).
	inbounds := []XrayInbound{{
		Tag:      "tproxy-in",
		Listen:   "0.0.0.0",
		Port:     s.TProxyPort,
		Protocol: "dokodemo-door",
		Settings: map[string]any{
			"network":        "tcp,udp",
			"followRedirect": true,
		},
		Sniffing: sniff,
		StreamSettings: &StreamSettings{
			Sockopt: &Sockopt{
				TProxy:           "tproxy",
				Mark:             s.FWMark,
				TCPNoDelay:       true,
				TCPKeepAliveIdle: 300,
			},
		},
	}}

	// --- Outbounds ---
	proxyOutbound := NormalizeOutboundForXrayVersion(activeNode.Outbound, xrayMajorVersion, s.FWMark, s.EnableFragment)
	proxyOutbound.Tag = "proxy"

	directSettings, _ := json.Marshal(map[string]any{"domainStrategy": "AsIs"})
	directOutbound := XrayOutbound{
		Tag:      "direct",
		Protocol: "freedom",
		Settings: directSettings,
		StreamSettings: &StreamSettings{
			Sockopt: &Sockopt{
				Mark:             s.FWMark,
				TCPNoDelay:       true,
				TCPKeepAliveIdle: 300,
				DomainStrategy:   "AsIs",
			},
		},
	}

	blockSettings, _ := json.Marshal(map[string]any{})
	blockOutbound := XrayOutbound{
		Tag:      "block",
		Protocol: "blackhole",
		Settings: blockSettings,
	}

	dnsSettings, _ := json.Marshal(map[string]any{})
	dnsOutbound := XrayOutbound{
		Tag:      "dns-out",
		Protocol: "dns",
		Settings: dnsSettings,
	}

	outbounds := []XrayOutbound{proxyOutbound, directOutbound, blockOutbound, dnsOutbound}
	if s.EnableFragment {
		outbounds = append(outbounds, buildFragmentOutbound(s))
	}

	// --- Lightweight Geo-Free Routing Rules ---
	var rules []XrayRoutingRule

	if len(s.BlockDomains) > 0 {
		rules = append(rules, XrayRoutingRule{
			Type:        "field",
			Domain:      s.BlockDomains,
			OutboundTag: "block",
		})
	}

	if len(s.ProxyDomains) > 0 {
		rules = append(rules, XrayRoutingRule{
			Type:        "field",
			Domain:      s.ProxyDomains,
			OutboundTag: "proxy",
		})
	}

	directDomains := append([]string(nil), localDirectDomains...)
	directDomains = append(directDomains, s.DirectDomains...)
	rules = append(rules, XrayRoutingRule{
		Type:        "field",
		Domain:      directDomains,
		OutboundTag: "direct",
	})

	directIPs := append([]string(nil), privateIPCIDRs...)
	directIPs = append(directIPs, s.DirectIPs...)
	rules = append(rules, XrayRoutingRule{
		Type:        "field",
		IP:          directIPs,
		OutboundTag: "direct",
	})

	// Intercept WAN port 53 DNS queries from TProxy clients so Xray resolves them
	// via the configured DNS servers (IPv4 or DoH, e.g. Cloudflare / AdGuard AdBlock / Quad9).
	rules = append(rules, XrayRoutingRule{
		Type:        "field",
		InboundTag:  []string{"tproxy-in"},
		Port:        "53",
		OutboundTag: "dns-out",
	})

	// Default Catch-All -> Proxy all WAN TCP & UDP traffic with zero DNS lookup delay.
	rules = append(rules, XrayRoutingRule{
		Type:        "field",
		Network:     "tcp,udp",
		OutboundTag: "proxy",
	})

	dnsCfg := &XrayDNSConfig{
		Servers:       BuildXrayDNSServers(s),
		QueryStrategy: "UseIPv4",
	}

	cfg := XrayFullConfig{
		Log: XrayLogConfig{
			Access:   "none",
			Loglevel: s.LogLevel,
		},
		DNS:       dnsCfg,
		Inbounds:  inbounds,
		Outbounds: outbounds,
		Routing: XrayRoutingConfig{
			DomainStrategy: "AsIs",
			Rules:          rules,
		},
	}

	outBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return outBytes, activeNode, nil
}

// GenerateEphemeralTestConfig creates an ultra-minimal single-inbound Xray configuration
// for testing real HTTP 204 tunnel reachability on an arbitrary node.
func GenerateEphemeralTestConfig(s AppSettings, target Node, localHTTPPort int, xrayMajorVersion int) ([]byte, error) {
	sanitizeSettings(&s)
	proxyOutbound := NormalizeOutboundForXrayVersion(target.Outbound, xrayMajorVersion, s.FWMark, s.EnableFragment)
	proxyOutbound.Tag = "proxy"

	outbounds := []XrayOutbound{proxyOutbound}
	if s.EnableFragment {
		outbounds = append(outbounds, buildFragmentOutbound(s))
	}

	cfg := XrayFullConfig{
		Log: XrayLogConfig{
			Access:   "none",
			Loglevel: "none",
		},
		DNS: &XrayDNSConfig{
			Servers:       BuildXrayDNSServers(s),
			QueryStrategy: "UseIPv4",
		},
		Inbounds: []XrayInbound{{
			Tag:      "test-http",
			Listen:   "127.0.0.1",
			Port:     localHTTPPort,
			Protocol: "http",
			Settings: map[string]any{"allowTransparent": false},
		}},
		Outbounds: outbounds,
		Routing: XrayRoutingConfig{
			DomainStrategy: "AsIs",
			Rules: []XrayRoutingRule{{
				Type:        "field",
				Network:     "tcp,udp",
				OutboundTag: "proxy",
			}},
		},
	}
	return json.Marshal(cfg)
}

// GenerateEphemeralBatchTestConfig creates a multi-inbound Xray configuration mapping each
// 127.0.0.1:localPorts[i] HTTP proxy inbound to targets[i], allowing a single temporary
// low-RAM xray-core process to benchmark an entire batch of servers concurrently.
func GenerateEphemeralBatchTestConfig(s AppSettings, targets []Node, localPorts []int, xrayMajorVersion int) ([]byte, error) {
	if len(targets) == 0 || len(targets) != len(localPorts) {
		return nil, errors.New("batch test targets and localPorts length mismatch")
	}
	sanitizeSettings(&s)

	inbounds := make([]XrayInbound, 0, len(targets))
	outbounds := make([]XrayOutbound, 0, len(targets)+1)
	rules := make([]XrayRoutingRule, 0, len(targets))

	for i, target := range targets {
		inTag := fmt.Sprintf("test-in-%d", i)
		outTag := fmt.Sprintf("test-out-%d", i)

		inbounds = append(inbounds, XrayInbound{
			Tag:      inTag,
			Listen:   "127.0.0.1",
			Port:     localPorts[i],
			Protocol: "http",
			Settings: map[string]any{"allowTransparent": false},
		})

		proxyOut := NormalizeOutboundForXrayVersion(target.Outbound, xrayMajorVersion, s.FWMark, s.EnableFragment)
		proxyOut.Tag = outTag
		outbounds = append(outbounds, proxyOut)

		rules = append(rules, XrayRoutingRule{
			Type:        "field",
			InboundTag:  []string{inTag},
			OutboundTag: outTag,
		})
	}

	if s.EnableFragment {
		outbounds = append(outbounds, buildFragmentOutbound(s))
	}

	cfg := XrayFullConfig{
		Log: XrayLogConfig{
			Access:   "none",
			Loglevel: "none",
		},
		DNS: &XrayDNSConfig{
			Servers:       BuildXrayDNSServers(s),
			QueryStrategy: "UseIPv4",
		},
		Inbounds:  inbounds,
		Outbounds: outbounds,
		Routing: XrayRoutingConfig{
			DomainStrategy: "AsIs",
			Rules:          rules,
		},
	}
	return json.Marshal(cfg)
}
