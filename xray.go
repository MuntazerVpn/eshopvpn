package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxLogLines        = 50
	DefaultRealPingURL = "http://cp.cloudflare.com/generate_204"
)

// LogRingBuffer stores a fixed-capacity circular buffer of recent Xray and supervisor log lines
// in RAM (max 50 lines) so zero flash storage is consumed on OpenWrt routers.
type LogRingBuffer struct {
	mu    sync.Mutex
	lines []string
	head  int
	count int
	cap   int
}

func NewLogRingBuffer(capacity int) *LogRingBuffer {
	if capacity <= 0 {
		capacity = maxLogLines
	}
	return &LogRingBuffer{
		lines: make([]string, capacity),
		cap:   capacity,
	}
}

func (rb *LogRingBuffer) Add(line string) {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	idx := (rb.head + rb.count) % rb.cap
	if rb.count == rb.cap {
		rb.lines[rb.head] = line
		rb.head = (rb.head + 1) % rb.cap
	} else {
		rb.lines[idx] = line
		rb.count++
	}
}

func (rb *LogRingBuffer) Addf(format string, args ...any) {
	ts := time.Now().Format("15:04:05")
	rb.Add(fmt.Sprintf("%s [eshopvpn] %s", ts, fmt.Sprintf(format, args...)))
}

func (rb *LogRingBuffer) Snapshot() []string {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	out := make([]string, rb.count)
	for i := 0; i < rb.count; i++ {
		out[i] = rb.lines[(rb.head+i)%rb.cap]
	}
	return out
}

func (rb *LogRingBuffer) Clear() {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	rb.head = 0
	rb.count = 0
}

// ServiceStatus describes the live state of xray-core and nftables TProxy.
type ServiceStatus struct {
	Running         bool   `json:"running"`
	PID             int    `json:"pid"`
	UptimeSec       int64  `json:"uptime_sec"`
	XrayVersion     string `json:"xray_version"`
	XrayMajor       int    `json:"xray_major"`
	ActiveNodeID    string `json:"active_node_id"`
	ActiveNodeName  string `json:"active_node_name"`
	TProxyActive    bool   `json:"tproxy_active"`
	BlockIPv6Active bool   `json:"block_ipv6_active"`
	FailoverActive  bool   `json:"failover_active"`
	FragmentActive  bool   `json:"fragment_active"`
	LastError       string `json:"last_error,omitempty"`
}

// XrayManager supervises the xray-core child process, coordinates nftables TProxy setup/teardown,
// and executes Real HTTP 204 tunnel delay checks within strict <64MB RAM limits.
type XrayManager struct {
	opMu         sync.Mutex // Serializes Start / Stop / Restart / Toggle so rapid taps never corrupt state
	mu           sync.Mutex // Guards fast non-blocking state reads (Status / IsRunning)
	realPingMu   sync.Mutex
	cmd          *exec.Cmd
	doneCh       chan error
	startedAt    time.Time
	stopping     bool
	tproxyActive bool
	activeNodeID string
	activeName   string
	lastErr      string
	lastSettings AppSettings
	logs         *LogRingBuffer
}

func NewXrayManager() *XrayManager {
	return &XrayManager{
		logs: NewLogRingBuffer(maxLogLines),
	}
}

// Logs returns the last 50 lines captured from xray-core and the process supervisor.
func (m *XrayManager) Logs() []string {
	return m.logs.Snapshot()
}

// ClearLogs resets the in-memory ring buffer.
func (m *XrayManager) ClearLogs() {
	m.logs.Clear()
}

// Logf appends an operational message into the UI-visible log ring buffer.
func (m *XrayManager) Logf(format string, args ...any) {
	m.logs.Addf(format, args...)
}

var (
	xrayVerMu      sync.Mutex
	cachedVerBin   string
	cachedVerMtime int64
	cachedVerStr   string
	cachedVerMaj   int
)

// DetectXrayVersion queries `xray version` once per binary mtime and caches the result
// so status fetches do not fork redundant subprocesses on low-RAM routers.
func DetectXrayVersion(binPath string) (string, int) {
	resolved, err := exec.LookPath(binPath)
	if err != nil {
		return "not found", 0
	}
	var mtime int64
	if st, sErr := os.Stat(resolved); sErr == nil {
		mtime = st.ModTime().UnixNano()
	}

	xrayVerMu.Lock()
	if resolved == cachedVerBin && mtime == cachedVerMtime && cachedVerStr != "" {
		v, maj := cachedVerStr, cachedVerMaj
		xrayVerMu.Unlock()
		return v, maj
	}
	xrayVerMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, resolved, "version").CombinedOutput()
	if err != nil {
		return "not found", 0
	}
	firstLine := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	verStr, maj := "unknown", 0
	for _, f := range strings.Fields(firstLine) {
		f = strings.TrimPrefix(f, "v")
		if len(f) > 0 && f[0] >= '0' && f[0] <= '9' && strings.Contains(f, ".") {
			dot := strings.IndexByte(f, '.')
			maj, _ = strconv.Atoi(f[:dot])
			verStr = f
			break
		}
	}
	if verStr == "unknown" && firstLine != "" {
		verStr = firstLine
	}

	xrayVerMu.Lock()
	cachedVerBin = resolved
	cachedVerMtime = mtime
	cachedVerStr = verStr
	cachedVerMaj = maj
	xrayVerMu.Unlock()

	return verStr, maj
}

// buildXrayEnv returns an environment slice constraining xray-core's Go runtime garbage collector
// (GOGC=20, GOMEMLIMIT=30MiB) so routers with <64MB free RAM never OOM.
func buildXrayEnv(gogc, gomemlimit string) []string {
	base := os.Environ()
	out := make([]string, 0, len(base)+2)
	for _, kv := range base {
		if strings.HasPrefix(kv, "GOGC=") || strings.HasPrefix(kv, "GOMEMLIMIT=") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "GOGC="+gogc, "GOMEMLIMIT="+gomemlimit)
	return out
}

// isPIDAlive checks whether a Linux process is alive and not in zombie ('Z') state.
func isPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if err := syscall.Kill(pid, 0); err != nil {
		return false
	}
	if statBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err == nil {
		s := string(statBytes)
		if idx := strings.LastIndexByte(s, ')'); idx >= 0 && idx+2 < len(s) {
			stateChar := s[idx+2]
			if stateChar == 'Z' || stateChar == 'X' {
				return false
			}
		}
	}
	return true
}

// killOrphanXrayProcesses terminates any untracked xray-core process using confPath.
func killOrphanXrayProcesses(confPath string, excludePID int) {
	confPath = strings.TrimSpace(confPath)
	if confPath == "" {
		return
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	selfPID := os.Getpid()
	var targets []int
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, pErr := strconv.Atoi(ent.Name())
		if pErr != nil || pid <= 1 || pid == selfPID || pid == excludePID {
			continue
		}
		cmdline, rErr := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if rErr != nil || len(cmdline) == 0 {
			continue
		}
		cmdStr := strings.ReplaceAll(string(cmdline), "\x00", " ")
		if strings.Contains(cmdStr, confPath) && strings.Contains(cmdStr, "xray") {
			targets = append(targets, pid)
		}
	}
	if len(targets) == 0 {
		return
	}
	for _, pid := range targets {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		alive := false
		for _, pid := range targets {
			if isPIDAlive(pid) {
				alive = true
				break
			}
		}
		if !alive {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, pid := range targets {
		if isPIDAlive(pid) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

// Status returns a thread-safe snapshot of the xray-core process and TProxy state.
func (m *XrayManager) Status(binPath string) ServiceStatus {
	verStr, maj := DetectXrayVersion(binPath)

	m.mu.Lock()
	defer m.mu.Unlock()

	st := ServiceStatus{
		XrayVersion:  verStr,
		XrayMajor:    maj,
		TProxyActive: m.tproxyActive,
		LastError:    m.lastErr,
	}
	if m.cmd != nil && m.cmd.Process != nil && !m.stopping && isPIDAlive(m.cmd.Process.Pid) {
		st.Running = true
		st.PID = m.cmd.Process.Pid
		st.UptimeSec = int64(time.Since(m.startedAt).Seconds())
		st.ActiveNodeID = m.activeNodeID
		st.ActiveNodeName = m.activeName
		st.BlockIPv6Active = m.tproxyActive && m.lastSettings.BlockIPv6
		st.FailoverActive = m.lastSettings.EnableFailover
		st.FragmentActive = m.lastSettings.EnableFragment
	}
	return st
}

// IsRunning reports whether xray-core is currently active.
func (m *XrayManager) IsRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cmd != nil && m.cmd.Process != nil && !m.stopping && isPIDAlive(m.cmd.Process.Pid)
}

// CanAutoStart verifies that the xray-core binary exists and a valid active node is configured
// before attempting automatic startup on boot/init.
func (m *XrayManager) CanAutoStart(d AppData) error {
	if strings.TrimSpace(d.Settings.XrayBin) == "" {
		return errors.New("xray_bin path is empty")
	}
	if _, err := exec.LookPath(d.Settings.XrayBin); err != nil {
		return fmt.Errorf("xray binary %q not ready: %w", d.Settings.XrayBin, err)
	}
	if _, err := GetActiveNode(d); err != nil {
		return err
	}
	return nil
}

// Start serializes lifecycle transitions and launches xray-core + nftables TProxy.
func (m *XrayManager) Start(d AppData) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.startLocked(d)
}

// Stop serializes lifecycle transitions, tears down TProxy, and terminates xray-core cleanly.
func (m *XrayManager) Stop() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.stopLocked(nil)
}

// StopWithSettings stops xray-core and ensures TProxy cleanup even if settings were not yet cached.
func (m *XrayManager) StopWithSettings(s AppSettings) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.stopLocked(&s)
}

// Restart atomically stops any running xray-core instance and starts a fresh one under opMu.
func (m *XrayManager) Restart(d AppData) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if err := m.stopLocked(&d.Settings); err != nil {
		return err
	}
	return m.startLocked(d)
}

// Toggle atomically toggles the tunnel state under opMu so rapid taps cannot race.
func (m *XrayManager) Toggle(d AppData) (string, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if m.IsRunning() {
		return "stop", m.stopLocked(&d.Settings)
	}
	return "start", m.startLocked(d)
}

// startLocked generates config.json in RAM (/tmp), launches xray-core with GOGC=20 & GOMEMLIMIT=30MiB,
// verifies startup stability, and applies nftables TProxy rules if enabled. Caller must hold m.opMu.
func (m *XrayManager) startLocked(d AppData) error {
	m.mu.Lock()
	alreadyRunning := m.cmd != nil && m.cmd.Process != nil && !m.stopping && isPIDAlive(m.cmd.Process.Pid)
	sameNode := m.activeNodeID == d.ActiveNodeID
	m.mu.Unlock()

	if alreadyRunning {
		if sameNode {
			return nil
		}
		if err := m.stopLocked(&d.Settings); err != nil {
			return err
		}
	} else {
		killOrphanXrayProcesses(d.Settings.XrayConfPath, 0)
	}

	binPath, err := exec.LookPath(d.Settings.XrayBin)
	if err != nil {
		m.setLastError(fmt.Sprintf("xray binary not found at %q", d.Settings.XrayBin))
		m.Logf("ERROR: xray binary not found at %s", d.Settings.XrayBin)
		return fmt.Errorf("xray binary not found at %q: %w", d.Settings.XrayBin, err)
	}

	_, xrayMajor := DetectXrayVersion(binPath)
	cfgBytes, activeNode, err := GenerateXrayConfig(d, xrayMajor)
	if err != nil {
		m.setLastError(err.Error())
		m.Logf("ERROR generating config: %v", err)
		return err
	}

	if xrayMajor >= 26 && activeNode.Outbound.StreamSettings != nil &&
		activeNode.Outbound.StreamSettings.TLSSettings != nil &&
		activeNode.Outbound.StreamSettings.TLSSettings.AllowInsecure {
		m.Logf("NOTE: Xray v%d+ forbids allowInsecure=true; cleared automatically for startup compatibility", xrayMajor)
	}

	confPath := d.Settings.XrayConfPath
	if err := os.MkdirAll(filepath.Dir(confPath), 0700); err != nil {
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(confPath), err)
	}
	if err := os.WriteFile(confPath, cfgBytes, 0600); err != nil {
		return fmt.Errorf("write %s: %w", confPath, err)
	}

	xEnv := buildXrayEnv("20", "30MiB")

	// Pre-validate generated JSON with `xray run -test -c` before touching live network rules.
	testCtx, testCancel := context.WithTimeout(context.Background(), 4*time.Second)
	testCmd := exec.CommandContext(testCtx, binPath, "run", "-test", "-c", confPath)
	testCmd.Env = xEnv
	testOut, testErr := testCmd.CombinedOutput()
	testCancel()
	if testErr != nil {
		msg := strings.TrimSpace(string(testOut))
		if msg == "" {
			msg = testErr.Error()
		}
		for _, line := range strings.Split(msg, "\n") {
			if t := strings.TrimSpace(line); t != "" {
				m.logs.Add(t)
			}
		}
		m.setLastError("xray config validation failed")
		return fmt.Errorf("xray config validation failed: %s", lastLineOf(msg))
	}

	cmd := exec.Command(binPath, "run", "-c", confPath)
	cmd.Env = xEnv
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return err
	}

	if err := cmd.Start(); err != nil {
		m.setLastError(err.Error())
		m.Logf("ERROR starting xray: %v", err)
		return fmt.Errorf("failed to start xray-core: %w", err)
	}

	doneCh := make(chan error, 1)
	go m.pipeReader(stdoutPipe)
	go m.pipeReader(stderrPipe)
	go func() {
		doneCh <- cmd.Wait()
	}()

	// Wait briefly (250ms) to catch immediate port-binding or runtime startup failures.
	select {
	case waitErr := <-doneCh:
		errMsg := "xray-core exited immediately after start"
		if waitErr != nil {
			errMsg = fmt.Sprintf("xray-core exited immediately: %v", waitErr)
		}
		m.setLastError(errMsg)
		m.Logf("ERROR: %s", errMsg)
		return errors.New(errMsg)
	case <-time.After(250 * time.Millisecond):
	}

	pid := cmd.Process.Pid
	if !isPIDAlive(pid) {
		errMsg := "xray-core process is not alive; skipping nftables TProxy setup"
		m.setLastError(errMsg)
		m.Logf("ERROR: %s", errMsg)
		return errors.New(errMsg)
	}

	if d.Settings.EnableTProxy {
		if tpErr := m.runTProxyScriptWithTimeout(d.Settings, "start", 8*time.Second); tpErr != nil {
			if os.Geteuid() == 0 {
				// Running as root on OpenWrt: fail cleanly and stop xray-core so UI immediately displays the TProxy error.
				_ = syscall.Kill(-pid, syscall.SIGTERM)
				_ = cmd.Process.Signal(syscall.SIGTERM)
				select {
				case <-doneCh:
				case <-time.After(1500 * time.Millisecond):
					_ = syscall.Kill(-pid, syscall.SIGKILL)
					_ = cmd.Process.Kill()
					<-doneCh
				}
				errMsg := fmt.Sprintf("nftables TProxy failed: %v", tpErr)
				m.setLastError(errMsg)
				m.Logf("ERROR: %s", errMsg)
				return errors.New(errMsg)
			}
			m.Logf("WARN: TProxy skipped (%v)", tpErr)
		} else {
			m.mu.Lock()
			m.tproxyActive = true
			m.mu.Unlock()
			v6Note := "IPv6-Leak-Blocked"
			if !d.Settings.BlockIPv6 {
				v6Note = "IPv6-Bypass"
			}
			quicNote := "QUIC UDP/443 allowed (VoIP-safe)"
			if d.Settings.BlockQUIC {
				quicNote = "QUIC UDP/443 blocked"
			}
			m.Logf("Applied nftables TProxy rules (port %d, mark 0x%x, %s, %s)",
				d.Settings.TProxyPort, d.Settings.FWMark, quicNote, v6Note)
		}
	}

	m.mu.Lock()
	m.cmd = cmd
	m.doneCh = doneCh
	m.startedAt = time.Now()
	m.stopping = false
	m.activeNodeID = activeNode.ID
	m.activeName = activeNode.Name
	m.lastErr = ""
	m.lastSettings = d.Settings
	m.mu.Unlock()

	fragNote := ""
	if d.Settings.EnableFragment {
		fragNote = " [TLS-Fragment ON]"
	}
	m.Logf("Started xray-core (PID %d, GOMEMLIMIT=30MiB)%s -> [%s] %s (%s:%d)",
		pid, fragNote, activeNode.Badge, activeNode.Name, activeNode.Address, activeNode.Port)

	go m.watchProcess(cmd, doneCh, d.Settings)
	return nil
}

func (m *XrayManager) watchProcess(cmd *exec.Cmd, doneCh chan error, settings AppSettings) {
	waitErr := <-doneCh

	m.mu.Lock()
	if m.cmd != cmd {
		m.mu.Unlock()
		return
	}
	wasStopping := m.stopping
	wasTProxy := m.tproxyActive
	m.cmd = nil
	m.doneCh = nil
	m.stopping = false
	m.tproxyActive = false
	if !wasStopping {
		if waitErr != nil {
			m.lastErr = fmt.Sprintf("xray exited unexpectedly: %v", waitErr)
		} else {
			m.lastErr = "xray exited unexpectedly"
		}
	}
	m.mu.Unlock()

	if !wasStopping {
		m.Logf("WARN: xray-core exited unexpectedly (%v)", waitErr)
		if wasTProxy {
			_ = m.runTProxyScriptWithTimeout(settings, "stop", 5*time.Second)
			m.Logf("Removed nftables TProxy rules after unexpected xray exit to preserve LAN internet")
		}
	}
}

// stopLocked tears down nftables TProxy rules with a timeout, terminates xray-core cleanly
// (SIGTERM -> wait up to 2s -> SIGKILL if still alive), and verifies the process has stopped.
// Caller must hold m.opMu.
func (m *XrayManager) stopLocked(fallbackSettings *AppSettings) error {
	m.mu.Lock()
	cmd := m.cmd
	doneCh := m.doneCh
	wasTProxy := m.tproxyActive
	settings := m.lastSettings
	if settings.TProxyScript == "" && fallbackSettings != nil {
		settings = *fallbackSettings
	}
	if settings.XrayConfPath == "" && fallbackSettings != nil {
		settings.XrayConfPath = fallbackSettings.XrayConfPath
	}
	var pid int
	if cmd != nil && cmd.Process != nil {
		pid = cmd.Process.Pid
		m.stopping = true
	}
	m.tproxyActive = false
	m.mu.Unlock()

	// 1. Always tear down TProxy rules first (with 5s timeout) so LAN traffic never stalls.
	if wasTProxy || os.Geteuid() == 0 {
		if strings.TrimSpace(settings.TProxyScript) != "" {
			if err := m.runTProxyScriptWithTimeout(settings, "stop", 5*time.Second); err != nil {
				if wasTProxy {
					m.Logf("WARN: TProxy stop returned: %v", err)
				}
			} else if wasTProxy {
				m.Logf("Removed nftables TProxy rules")
			}
		}
	}

	// 2. Terminate tracked xray-core process: SIGTERM -> wait up to 2s -> SIGKILL.
	if cmd != nil && cmd.Process != nil {
		_ = syscall.Kill(-pid, syscall.SIGTERM)
		_ = cmd.Process.Signal(syscall.SIGTERM)

		if doneCh != nil {
			select {
			case <-doneCh:
			case <-time.After(2 * time.Second):
				_ = syscall.Kill(-pid, syscall.SIGKILL)
				_ = cmd.Process.Kill()
				select {
				case <-doneCh:
				case <-time.After(1 * time.Second):
				}
			}
		} else {
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) && isPIDAlive(pid) {
				time.Sleep(40 * time.Millisecond)
			}
			if isPIDAlive(pid) {
				_ = syscall.Kill(-pid, syscall.SIGKILL)
				_ = cmd.Process.Kill()
			}
		}
	}

	// 3. Ensure no orphan xray-core process holding our runtime config remains alive.
	killOrphanXrayProcesses(settings.XrayConfPath, pid)

	// 4. Verify tracked PID is completely terminated.
	if pid > 0 && isPIDAlive(pid) {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) && isPIDAlive(pid) {
			time.Sleep(25 * time.Millisecond)
		}
	}

	stillAlive := pid > 0 && isPIDAlive(pid)

	m.mu.Lock()
	if !stillAlive {
		if m.cmd == cmd {
			m.cmd = nil
			m.doneCh = nil
		}
		m.stopping = false
		m.tproxyActive = false
		m.lastErr = ""
	} else {
		m.stopping = false
		m.lastErr = fmt.Sprintf("failed to terminate xray-core PID %d", pid)
	}
	m.mu.Unlock()

	if stillAlive {
		return fmt.Errorf("xray-core (PID %d) is still alive after SIGKILL", pid)
	}
	if pid > 0 {
		m.Logf("Stopped xray-core (PID %d)", pid)
	}
	return nil
}

func (m *XrayManager) pipeReader(r io.Reader) {
	scanner := bufio.NewScanner(r)
	buf := make([]byte, 0, 4096)
	scanner.Buffer(buf, 64*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			m.logs.Add(line)
		}
	}
}

func (m *XrayManager) runTProxyScriptWithTimeout(s AppSettings, action string, timeout time.Duration) error {
	scriptPath := strings.TrimSpace(s.TProxyScript)
	if scriptPath == "" {
		return errors.New("tproxy_script path is empty")
	}
	st, err := os.Stat(scriptPath)
	if err != nil || st.IsDir() {
		return fmt.Errorf("tproxy script %q not found", scriptPath)
	}
	if os.Geteuid() != 0 {
		return errors.New("root privileges required to manage nftables TProxy")
	}
	if timeout <= 0 {
		timeout = 6 * time.Second
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	blockV6 := 0
	if s.BlockIPv6 {
		blockV6 = 1
	}
	blockQUIC := 0
	if s.BlockQUIC {
		blockQUIC = 1
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", scriptPath, action)
	cmd.Env = append(os.Environ(),
		fmt.Sprintf("TPROXY_PORT=%d", s.TProxyPort),
		fmt.Sprintf("XRAY_MARK=%d", s.FWMark),
		fmt.Sprintf("BLOCK_IPV6=%d", blockV6),
		fmt.Sprintf("BLOCK_QUIC=%d", blockQUIC),
	)
	out, err := cmd.CombinedOutput()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("tproxy.sh %s timed out after %s", action, timeout)
	}
	if err != nil {
		return fmt.Errorf("%v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// SyncUCIPortFromListenAddr synchronizes /etc/config/eshopvpn `option port` when listen_addr is updated
// via the Web UI on OpenWrt, preventing `/etc/init.d/eshopvpn` from overriding `listen_addr` on restart.
func SyncUCIPortFromListenAddr(listenAddr string) {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		return
	}
	portStr := ""
	if _, p, err := net.SplitHostPort(addr); err == nil {
		portStr = p
	} else if strings.HasPrefix(addr, ":") {
		portStr = strings.TrimPrefix(addr, ":")
	} else {
		portStr = addr
	}
	portNum, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || portNum < 1 || portNum > 65535 {
		return
	}
	if _, sErr := os.Stat("/etc/config/eshopvpn"); sErr != nil {
		return
	}
	uciBin, lErr := exec.LookPath("uci")
	if lErr != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if setErr := exec.CommandContext(ctx, uciBin, "-q", "set", fmt.Sprintf("eshopvpn.config.port=%d", portNum)).Run(); setErr == nil {
		_ = exec.CommandContext(ctx, uciBin, "-q", "commit", "eshopvpn").Run()
	}
}

func (m *XrayManager) setLastError(msg string) {
	m.mu.Lock()
	m.lastErr = msg
	m.mu.Unlock()
}

func lastLineOf(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(lines[i]); t != "" {
			return t
		}
	}
	return s
}

// ============================================================================
// TCP Ping, Batch Real HTTP 204 Tunnel Tester & Fastest Server Selector
// ============================================================================

// PingNodeTCP measures raw TCP handshake RTT in milliseconds (returns -1 on timeout/refusal).
func PingNodeTCP(ctx context.Context, address string, port int, timeout time.Duration) int {
	if address == "" || port <= 0 || port > 65535 {
		return -1
	}
	if timeout <= 0 {
		timeout = 3500 * time.Millisecond
	}
	target := net.JoinHostPort(stripIPv6Brackets(address), strconv.Itoa(port))
	dialer := net.Dialer{Timeout: timeout}

	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return -1
	}
	elapsed := time.Since(start).Milliseconds()
	_ = conn.Close()
	if elapsed < 1 {
		return 1
	}
	return int(elapsed)
}

// PingNodesBatch concurrently pings a slice of nodes using at most 8 worker goroutines
// so low-resource OpenWrt routers never exhaust file descriptors or conntrack entries.
func PingNodesBatch(ctx context.Context, nodes []Node) map[string]int {
	results := make(map[string]int, len(nodes))
	if len(nodes) == 0 {
		return results
	}

	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, 8)
	)

	for _, n := range nodes {
		node := n
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			ms := PingNodeTCP(ctx, node.Address, node.Port, 3*time.Second)
			mu.Lock()
			results[node.ID] = ms
			mu.Unlock()
		}()
	}

	wg.Wait()
	return results
}

func allocateLocalTCPPorts(n int) ([]int, error) {
	if n <= 0 {
		return nil, nil
	}
	listeners := make([]net.Listener, 0, n)
	ports := make([]int, 0, n)
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			for _, l := range listeners {
				_ = l.Close()
			}
			return nil, fmt.Errorf("allocate local test port: %w", err)
		}
		listeners = append(listeners, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	for _, l := range listeners {
		_ = l.Close()
	}
	return ports, nil
}

// PickFastestNode returns a copy of the fastest verified server from nodes.
// It prioritizes positive RealLatencyMs (HTTP 204), and only falls back to positive
// LatencyMs (TCP Ping) when requireReal204 is false.
func PickFastestNode(nodes []Node, requireReal204 bool) *Node {
	var bestReal *Node
	for i := range nodes {
		ms := nodes[i].RealLatencyMs
		if ms > 0 && (bestReal == nil || ms < bestReal.RealLatencyMs) {
			cp := nodes[i]
			bestReal = &cp
		}
	}
	if bestReal != nil || requireReal204 {
		return bestReal
	}
	var bestTCP *Node
	for i := range nodes {
		ms := nodes[i].LatencyMs
		if ms > 0 && (bestTCP == nil || ms < bestTCP.LatencyMs) {
			cp := nodes[i]
			bestTCP = &cp
		}
	}
	return bestTCP
}

// TestNodeRealHTTPDelay verifies whether a proxy tunnel genuinely passes internet HTTP traffic
// by fetching http://cp.cloudflare.com/generate_204 through xray-core.
//
// Optimization for <64MB RAM routers:
//   - Serializes a single short-lived ephemeral xray-core instance on 127.0.0.1
//     with GOGC=20 and GOMEMLIMIT=20MiB, measures the HTTP 204 round-trip, and exits immediately.
func (m *XrayManager) TestNodeRealHTTPDelay(ctx context.Context, d AppData, target Node, testURL string) (int, error) {
	if strings.TrimSpace(testURL) == "" {
		testURL = DefaultRealPingURL
	}

	m.realPingMu.Lock()
	defer m.realPingMu.Unlock()

	return m.testSingleNodeRealHTTPDelayLocked(ctx, d, target, testURL)
}

func (m *XrayManager) testSingleNodeRealHTTPDelayLocked(ctx context.Context, d AppData, target Node, testURL string) (int, error) {
	binPath, err := exec.LookPath(d.Settings.XrayBin)
	if err != nil {
		return -1, fmt.Errorf("xray binary not found at %q", d.Settings.XrayBin)
	}

	ports, err := allocateLocalTCPPorts(1)
	if err != nil {
		return -1, err
	}
	testPort := ports[0]

	_, xrayMajor := DetectXrayVersion(binPath)
	cfgBytes, err := GenerateEphemeralTestConfig(d.Settings, target, testPort, xrayMajor)
	if err != nil {
		return -1, err
	}

	tmpDir := filepath.Dir(d.Settings.XrayConfPath)
	if tmpDir == "" || tmpDir == "." {
		tmpDir = "/tmp/eshopvpn"
	}
	if err := os.MkdirAll(tmpDir, 0700); err != nil {
		return -1, err
	}
	tmpConf := filepath.Join(tmpDir, fmt.Sprintf("realping-%d.json", testPort))
	if err := os.WriteFile(tmpConf, cfgBytes, 0600); err != nil {
		return -1, err
	}
	defer os.Remove(tmpConf)

	runCtx, runCancel := context.WithTimeout(ctx, 11*time.Second)
	defer runCancel()

	cmd := exec.CommandContext(runCtx, binPath, "run", "-c", tmpConf)
	cmd.Env = buildXrayEnv("20", "20MiB")
	var stderrBuf strings.Builder
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return -1, fmt.Errorf("start test xray: %w", err)
	}
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- cmd.Wait()
	}()
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-doneCh:
		case <-time.After(1 * time.Second):
		}
	}()

	proxyAddr := fmt.Sprintf("127.0.0.1:%d", testPort)
	readyDeadline := time.Now().Add(2500 * time.Millisecond)
	ready := false
	for time.Now().Before(readyDeadline) {
		select {
		case waitErr := <-doneCh:
			errText := lastLineOf(stderrBuf.String())
			if errText == "" && waitErr != nil {
				errText = waitErr.Error()
			}
			return -1, fmt.Errorf("xray test process exited: %s", errText)
		default:
		}
		c, dErr := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond)
		if dErr == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(35 * time.Millisecond)
	}
	if !ready {
		return -1, errors.New("timed out waiting for local xray test inbound")
	}

	return measureHTTPDelayViaProxy(runCtx, proxyAddr, false, testURL, 8*time.Second)
}

// TestNodesBatchRealHTTPDelay benchmarks multiple nodes via Real HTTP 204 in low-RAM chunks
// (max 10 nodes per ephemeral xray-core process, GOGC=20, GOMEMLIMIT=24MiB, 4 concurrent HTTP workers).
// If a multi-node config is rejected due to one incompatible node, it transparently falls back
// to per-node testing for that chunk so all valid servers are accurately measured.
func (m *XrayManager) TestNodesBatchRealHTTPDelay(ctx context.Context, d AppData, targets []Node, testURL string) (map[string]int, error) {
	if strings.TrimSpace(testURL) == "" {
		testURL = DefaultRealPingURL
	}
	results := make(map[string]int, len(targets))
	for _, n := range targets {
		results[n.ID] = -1
	}
	if len(targets) == 0 {
		return results, nil
	}

	if _, err := exec.LookPath(d.Settings.XrayBin); err != nil {
		return results, fmt.Errorf("xray binary not found at %q", d.Settings.XrayBin)
	}

	const chunkSize = 10
	for start := 0; start < len(targets); start += chunkSize {
		if ctx.Err() != nil {
			break
		}
		end := start + chunkSize
		if end > len(targets) {
			end = len(targets)
		}
		chunk := targets[start:end]

		chunkRes := m.testChunkRealHTTPDelay(ctx, d, chunk, testURL)
		for id, ms := range chunkRes {
			results[id] = ms
		}
	}
	return results, nil
}

func (m *XrayManager) testChunkRealHTTPDelay(ctx context.Context, d AppData, chunk []Node, testURL string) map[string]int {
	m.realPingMu.Lock()
	defer m.realPingMu.Unlock()

	out := make(map[string]int, len(chunk))
	for _, n := range chunk {
		out[n.ID] = -1
	}
	if len(chunk) == 0 || ctx.Err() != nil {
		return out
	}
	if len(chunk) == 1 {
		if ms, err := m.testSingleNodeRealHTTPDelayLocked(ctx, d, chunk[0], testURL); err == nil && ms > 0 {
			out[chunk[0].ID] = ms
		}
		return out
	}

	binPath, err := exec.LookPath(d.Settings.XrayBin)
	if err != nil {
		return out
	}
	ports, err := allocateLocalTCPPorts(len(chunk))
	if err != nil {
		return out
	}

	_, xrayMajor := DetectXrayVersion(binPath)
	cfgBytes, err := GenerateEphemeralBatchTestConfig(d.Settings, chunk, ports, xrayMajor)
	if err != nil {
		for _, n := range chunk {
			if ctx.Err() != nil {
				break
			}
			if ms, sErr := m.testSingleNodeRealHTTPDelayLocked(ctx, d, n, testURL); sErr == nil && ms > 0 {
				out[n.ID] = ms
			}
		}
		return out
	}

	tmpDir := filepath.Dir(d.Settings.XrayConfPath)
	if tmpDir == "" || tmpDir == "." {
		tmpDir = "/tmp/eshopvpn"
	}
	if err := os.MkdirAll(tmpDir, 0700); err != nil {
		return out
	}
	tmpConf := filepath.Join(tmpDir, fmt.Sprintf("realping-batch-%d.json", ports[0]))
	if err := os.WriteFile(tmpConf, cfgBytes, 0600); err != nil {
		return out
	}
	defer os.Remove(tmpConf)

	chunkTimeout := 18 * time.Second
	runCtx, runCancel := context.WithTimeout(ctx, chunkTimeout)
	defer runCancel()

	cmd := exec.CommandContext(runCtx, binPath, "run", "-c", tmpConf)
	cmd.Env = buildXrayEnv("20", "24MiB")

	if err := cmd.Start(); err != nil {
		return out
	}
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- cmd.Wait()
	}()
	cleanupProc := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-doneCh:
		case <-time.After(1 * time.Second):
		}
	}

	firstAddr := fmt.Sprintf("127.0.0.1:%d", ports[0])
	readyDeadline := time.Now().Add(2500 * time.Millisecond)
	ready := false
	exitedEarly := false
	for time.Now().Before(readyDeadline) {
		select {
		case <-doneCh:
			exitedEarly = true
		default:
		}
		if exitedEarly {
			break
		}
		c, dErr := net.DialTimeout("tcp", firstAddr, 100*time.Millisecond)
		if dErr == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(35 * time.Millisecond)
	}

	if !ready {
		cleanupProc()
		// Fallback to isolated per-node checks if one bad node caused batch startup exit
		if exitedEarly {
			for _, n := range chunk {
				if ctx.Err() != nil {
					break
				}
				if ms, sErr := m.testSingleNodeRealHTTPDelayLocked(ctx, d, n, testURL); sErr == nil && ms > 0 {
					out[n.ID] = ms
				}
			}
		}
		return out
	}

	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, 4)
	)
	for i := range chunk {
		idx := i
		node := chunk[idx]
		proxyAddr := fmt.Sprintf("127.0.0.1:%d", ports[idx])
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-runCtx.Done():
				return
			}
			ms, mErr := measureHTTPDelayViaProxy(runCtx, proxyAddr, false, testURL, 6500*time.Millisecond)
			if mErr != nil || ms <= 0 {
				ms = -1
			}
			mu.Lock()
			out[node.ID] = ms
			mu.Unlock()
		}()
	}
	wg.Wait()
	cleanupProc()
	return out
}

// measureHTTPDelayViaProxy sends an HTTP GET (e.g. http://cp.cloudflare.com/generate_204)
// through either an HTTP proxy or a SOCKS5 proxy on 127.0.0.1 and returns the round-trip time in ms.
func measureHTTPDelayViaProxy(ctx context.Context, proxyAddr string, useSocks5 bool, testURL string, timeout time.Duration) (int, error) {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	tr := &http.Transport{
		DisableKeepAlives: true,
	}
	if useSocks5 {
		tr.DialContext = func(dCtx context.Context, network, addr string) (net.Conn, error) {
			return dialViaSOCKS5(dCtx, proxyAddr, addr, timeout)
		}
	} else {
		pURL, err := url.Parse("http://" + proxyAddr)
		if err != nil {
			return -1, err
		}
		tr.Proxy = http.ProxyURL(pURL)
	}
	defer tr.CloseIdleConnections()

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, testURL, nil)
	if err != nil {
		return -1, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; OpenWrt; eshopvpn)")
	req.Header.Set("Cache-Control", "no-cache")

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return -1, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	elapsed := int(time.Since(start).Milliseconds())
	if resp.StatusCode != http.StatusNoContent && (resp.StatusCode < 200 || resp.StatusCode >= 400) {
		return -1, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	if elapsed < 1 {
		elapsed = 1
	}
	return elapsed, nil
}

// dialViaSOCKS5 performs a zero-dependency RFC 1928 SOCKS5 CONNECT handshake (no-auth).
func dialViaSOCKS5(ctx context.Context, socksAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}

	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 1. Greeting: VER=5, NMETHODS=1, METHOD=0x00 (No Auth)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if methodResp[0] != 0x05 || methodResp[1] != 0x00 {
		_ = conn.Close()
		return nil, errors.New("SOCKS5 server rejected no-auth method")
	}

	// 2. CONNECT Request
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(stripIPv6Brackets(host)); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			_ = conn.Close()
			return nil, errors.New("SOCKS5 target domain exceeds 255 bytes")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port))
	req = append(req, portBytes[:]...)

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect failed (code 0x%02x)", hdr[1])
	}

	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var domLen [1]byte
		if _, err := io.ReadFull(conn, domLen[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		skip = int(domLen[0]) + 2
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 unknown atyp 0x%02x", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip)); err != nil {
		_ = conn.Close()
		return nil, err
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
