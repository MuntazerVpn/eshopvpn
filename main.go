package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed web/*
var embeddedWebFS embed.FS

type AppServer struct {
	store      *DataStore
	xray       *XrayManager
	activePort int

	failoverMu       sync.Mutex
	failoverNodeID   string
	failoverStrikes  int
	failoverSwitches int
}

func applyLowRAMRuntimeDefaults() {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(20)
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(15 * 1024 * 1024) // 15 MiB ceiling for <64MB OpenWrt routers
	}
}

// bindWithFallback attempts to bind the configured host:port (default 0.0.0.0:2017).
// If the preferred port is already in use, it automatically scans 2018-2099, and finally
// falls back to an OS-assigned free port (:0). The active port is saved to portFile (/tmp/eshopvpn.port).
func bindWithFallback(configuredAddr string, portFile string) (net.Listener, string, int, bool, error) {
	addr := strings.TrimSpace(configuredAddr)
	if addr == "" {
		addr = "0.0.0.0:2017"
	}

	host := "0.0.0.0"
	preferredPort := 2017
	if h, pStr, err := net.SplitHostPort(addr); err == nil {
		host = h
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p >= 0 && p <= 65535 {
			preferredPort = p
		}
	} else if p, pErr := strconv.Atoi(strings.TrimPrefix(addr, ":")); pErr == nil && p >= 0 && p <= 65535 {
		preferredPort = p
	}

	tryListen := func(p int) (net.Listener, int, error) {
		ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(p)))
		if err != nil {
			return nil, 0, err
		}
		tcpAddr, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			_ = ln.Close()
			return nil, 0, errors.New("unexpected non-TCP listener address")
		}
		return ln, tcpAddr.Port, nil
	}

	var (
		ln          net.Listener
		actualPort  int
		usedFallback bool
		err         error
	)

	// 1. Try preferred port first (default 2017, or UCI-configured port).
	ln, actualPort, err = tryListen(preferredPort)
	if err != nil && preferredPort != 0 {
		usedFallback = true
		// 2. Scan immediately adjacent ports (preferredPort+1 .. preferredPort+82) first.
		maxAdj := preferredPort + 82
		if maxAdj > 65535 {
			maxAdj = 65535
		}
		for candidate := preferredPort + 1; candidate <= maxAdj; candidate++ {
			if ln, actualPort, err = tryListen(candidate); err == nil {
				break
			}
		}
		// 3. Scan standard fallback range 2018..2099 if still unbound.
		if ln == nil {
			for candidate := 2018; candidate <= 2099; candidate++ {
				if candidate == preferredPort {
					continue
				}
				if ln, actualPort, err = tryListen(candidate); err == nil {
					break
				}
			}
		}
		// 4. Final fallback: OS-assigned ephemeral free port.
		if ln == nil {
			ln, actualPort, err = tryListen(0)
		}
	}
	if err != nil || ln == nil {
		return nil, "", 0, false, fmt.Errorf("unable to bind HTTP listener (tried %d, next ports, 2018-2099, and :0): %w", preferredPort, err)
	}

	if strings.TrimSpace(portFile) != "" {
		_ = os.MkdirAll(filepath.Dir(portFile), 0755)
		_ = os.WriteFile(portFile, []byte(fmt.Sprintf("%d\n", actualPort)), 0644)
	}

	boundHost := host
	if boundHost == "" {
		boundHost = "0.0.0.0"
	}
	return ln, net.JoinHostPort(boundHost, strconv.Itoa(actualPort)), actualPort, usedFallback, nil
}

func main() {
	applyLowRAMRuntimeDefaults()

	var (
		dataPathFlag   = flag.String("data", "/etc/eshopvpn/data.json", "Path to persistent data.json file")
		portFileFlag   = flag.String("portfile", DefaultPortFile, "Path to write active HTTP port (/tmp/eshopvpn.port)")
		listenFlag     = flag.String("listen", "", "Override HTTP listen address (default 0.0.0.0:2017)")
		xrayBinFlag    = flag.String("xray", "", "Override xray-core binary path")
		tproxyPathFlag = flag.String("tproxy", "", "Override nftables tproxy.sh script path")
		authUserFlag   = flag.String("user", "", "Optional Basic Auth username override")
		authPassFlag   = flag.String("pass", "", "Optional Basic Auth password override")
	)
	flag.Parse()

	store, err := LoadDataStore(*dataPathFlag)
	if err != nil {
		log.Fatalf("[eshopvpn] fatal: %v", err)
	}

	if *listenFlag != "" || *xrayBinFlag != "" || *tproxyPathFlag != "" || *authUserFlag != "" || *authPassFlag != "" {
		_ = store.Update(true, func(d *AppData) error {
			if *listenFlag != "" {
				d.Settings.ListenAddr = *listenFlag
			}
			if *xrayBinFlag != "" {
				d.Settings.XrayBin = *xrayBinFlag
			}
			if *tproxyPathFlag != "" {
				d.Settings.TProxyScript = *tproxyPathFlag
			}
			if *authUserFlag != "" {
				d.Settings.AuthUser = *authUserFlag
			}
			if *authPassFlag != "" {
				d.Settings.AuthPass = *authPassFlag
			}
			return nil
		})
	}

	snap := store.Snapshot()
	ln, boundAddr, actualPort, usedFallback, err := bindWithFallback(snap.Settings.ListenAddr, *portFileFlag)
	if err != nil {
		log.Fatalf("[eshopvpn] fatal bind error: %v", err)
	}

	xrayMgr := NewXrayManager()
	srv := &AppServer{
		store:      store,
		xray:       xrayMgr,
		activePort: actualPort,
	}

	if usedFallback {
		log.Printf("[eshopvpn] preferred address %s was in use; fell back to http://%s", snap.Settings.ListenAddr, boundAddr)
		xrayMgr.Logf("Port fallback active: %s busy -> bound http://%s (saved to %s)", snap.Settings.ListenAddr, boundAddr, *portFileFlag)
	} else {
		xrayMgr.Logf("eshopvpn initialized on http://%s (port file: %s)", boundAddr, *portFileFlag)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if os.Getenv("ESHOPVPN_SKIP_AUTOSTART") != "1" && snap.Settings.AutoStart && snap.ActiveNodeID != "" && len(snap.Nodes) > 0 {
		bootDelaySec, _ := strconv.Atoi(strings.TrimSpace(os.Getenv("ESHOPVPN_BOOT_DELAY")))
		if bootDelaySec < 0 {
			bootDelaySec = 0
		} else if bootDelaySec > 30 {
			bootDelaySec = 30
		}
		go func(delaySec int) {
			if delaySec > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Duration(delaySec) * time.Second):
				}
			}
			curSnap := store.Snapshot()
			if !curSnap.Settings.AutoStart {
				return
			}
			if err := xrayMgr.CanAutoStart(curSnap); err != nil {
				log.Printf("[eshopvpn] auto-start skipped (not ready): %v", err)
				xrayMgr.Logf("Auto-start skipped: %v", err)
				return
			}
			if err := xrayMgr.Start(curSnap); err != nil {
				log.Printf("[eshopvpn] auto-start skipped/failed: %v", err)
			}
		}(bootDelaySec)
	}

	go srv.subscriptionSchedulerLoop(ctx)
	go srv.failoverWatchdogLoop(ctx)

	mux := srv.buildRoutes()
	httpServer := &http.Server{
		Addr:              boundAddr,
		Handler:           srv.basicAuthMiddleware(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      130 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		log.Printf("[eshopvpn] received signal %v, shutting down cleanly...", sig)
		cancel()
		_ = xrayMgr.StopWithSettings(store.Snapshot().Settings)
		if *portFileFlag != "" {
			_ = os.Remove(*portFileFlag)
		}
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = httpServer.Shutdown(shutCtx)
	}()

	log.Printf("[eshopvpn] Web UI active at http://%s (port %d written to %s)", boundAddr, actualPort, *portFileFlag)
	if err := httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("[eshopvpn] HTTP server failed: %v", err)
	}
}

func (s *AppServer) buildRoutes() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/traffic", s.handleTraffic)
	mux.HandleFunc("/api/start", s.handleStart)
	mux.HandleFunc("/api/stop", s.handleStop)
	mux.HandleFunc("/api/restart", s.handleRestart)
	mux.HandleFunc("/api/service", s.handleServiceControl)
	mux.HandleFunc("/api/import", s.handleImport)
	mux.HandleFunc("/api/subscriptions/update", s.handleSubscriptionsUpdate)
	mux.HandleFunc("/api/subscriptions", s.handleSubscriptionsDelete)
	mux.HandleFunc("/api/nodes/edit", s.handleNodeEditGet)
	mux.HandleFunc("/api/nodes/save", s.handleNodeEditSave)
	mux.HandleFunc("/api/nodes/share", s.handleNodeShare)
	mux.HandleFunc("/api/nodes/select", s.handleNodeSelect)
	mux.HandleFunc("/api/nodes/autopick", s.handleNodeAutoPick)
	mux.HandleFunc("/api/nodes/ping", s.handleNodesPing)
	mux.HandleFunc("/api/nodes/realping-all", s.handleNodesRealPingAll)
	mux.HandleFunc("/api/nodes/realping", s.handleNodesRealPing)
	mux.HandleFunc("/api/nodes", s.handleNodesDelete)
	mux.HandleFunc("/api/logs", s.handleLogs)
	mux.HandleFunc("/api/config/preview", s.handleConfigPreview)
	mux.HandleFunc("/api/settings", s.handleSettings)

	webRoot, err := fs.Sub(embeddedWebFS, "web")
	if err != nil {
		log.Fatalf("embedded web fs error: %v", err)
	}
	fileServer := http.FileServer(http.FS(webRoot))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		fileServer.ServeHTTP(w, r)
	}))

	return mux
}

// basicAuthMiddleware enforces constant-time HTTP Basic Authentication whenever AuthPass is configured.
func (s *AppServer) basicAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		snap := s.store.Snapshot()
		wantPass := snap.Settings.AuthPass
		if wantPass == "" {
			next.ServeHTTP(w, r)
			return
		}
		wantUser := snap.Settings.AuthUser
		if wantUser == "" {
			wantUser = "admin"
		}

		gotUser, gotPass, ok := r.BasicAuth()
		userHashGot := sha256.Sum256([]byte(gotUser))
		userHashWant := sha256.Sum256([]byte(wantUser))
		passHashGot := sha256.Sum256([]byte(gotPass))
		passHashWant := sha256.Sum256([]byte(wantPass))

		userOK := subtle.ConstantTimeCompare(userHashGot[:], userHashWant[:]) == 1
		passOK := subtle.ConstantTimeCompare(passHashGot[:], passHashWant[:]) == 1

		if !ok || !userOK || !passOK {
			w.Header().Set("WWW-Authenticate", `Basic realm="eshopvpn"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ============================================================================
// REST API Handlers (Strictly On-Demand, Zero Background Polling / WebSockets)
// ============================================================================

func (s *AppServer) handleState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	snap := s.store.Snapshot()
	st := s.xray.Status(snap.Settings.XrayBin)

	authEnabled := snap.Settings.AuthPass != ""
	snap.Settings.AuthPass = ""

	writeJSON(w, http.StatusOK, map[string]any{
		"status":         st,
		"active_port":    s.activePort,
		"active_node_id": snap.ActiveNodeID,
		"auth_enabled":   authEnabled,
		"settings":       snap.Settings,
		"subscriptions":  snap.Subscriptions,
		"nodes":          snap.Nodes,
	})
}

func (s *AppServer) handleImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Input string `json:"input"`
		Name  string `json:"name"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	input := strings.TrimSpace(req.Input)
	if input == "" {
		writeJSONError(w, http.StatusBadRequest, "input link or subscription URL is empty")
		return
	}

	if IsLikelySubscriptionURL(input) {
		subID := shortHash("sub|" + input)
		res, err := FetchSubscription(r.Context(), input, subID)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("subscription fetch failed: %v", err))
			return
		}

		subName := strings.TrimSpace(req.Name)
		if subName == "" {
			subName = res.Title
		}
		if subName == "" {
			if u, err := url.Parse(input); err == nil && u.Host != "" {
				subName = u.Hostname()
			} else {
				subName = "Subscription"
			}
		}

		err = s.store.Update(true, func(d *AppData) error {
			now := time.Now().Unix()
			subObj := Subscription{
				ID:        subID,
				Name:      subName,
				URL:       input,
				Enabled:   true,
				UpdatedAt: now,
				NodeCount: len(res.Nodes),
				Upload:    res.Upload,
				Download:  res.Download,
				Total:     res.Total,
				Expire:    res.Expire,
			}
			replaced := false
			for i := range d.Subscriptions {
				if d.Subscriptions[i].ID == subID || d.Subscriptions[i].URL == input {
					subObj.ID = d.Subscriptions[i].ID
					d.Subscriptions[i] = subObj
					subID = subObj.ID
					replaced = true
					break
				}
			}
			if !replaced {
				d.Subscriptions = append(d.Subscriptions, subObj)
			}

			for i := range res.Nodes {
				res.Nodes[i].SubID = subID
				res.Nodes[i].ID = generateNodeID(subID, &res.Nodes[i])
			}
			kept := make([]Node, 0, len(d.Nodes)+len(res.Nodes))
			for _, existing := range d.Nodes {
				if existing.SubID != subID {
					kept = append(kept, existing)
				}
			}
			d.Nodes = append(kept, res.Nodes...)
			ensureValidActiveNode(d)
			return nil
		})
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}

		s.xray.Logf("Imported subscription %q (%d nodes)", subName, len(res.Nodes))
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"type":     "subscription",
			"sub_id":   subID,
			"added":    len(res.Nodes),
			"warnings": res.Warnings,
		})
		return
	}

	nodes, warnings, err := ParseSubscriptionContent([]byte(input), "manual")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if customName := strings.TrimSpace(req.Name); customName != "" && len(nodes) == 1 {
		nodes[0].Name = customName
		nodes[0].ID = generateNodeID("manual", &nodes[0])
	}

	err = s.store.Update(true, func(d *AppData) error {
		indexByID := make(map[string]int, len(d.Nodes))
		for i, n := range d.Nodes {
			indexByID[n.ID] = i
		}
		for _, n := range nodes {
			n.SubID = "manual"
			if idx, exists := indexByID[n.ID]; exists {
				d.Nodes[idx] = n
			} else {
				d.Nodes = append(d.Nodes, n)
				indexByID[n.ID] = len(d.Nodes) - 1
			}
		}
		ensureValidActiveNode(d)
		return nil
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.xray.Logf("Imported %d node(s)", len(nodes))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"type":     "nodes",
		"added":    len(nodes),
		"warnings": warnings,
	})
}

func (s *AppServer) handleNodeEditGet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true,
			"spec": NodeEditSpec{
				Protocol:    "vless",
				Port:        443,
				Network:     "ws",
				Path:        "/",
				Security:    "tls",
				Fingerprint: "chrome",
				ALPN:        []string{"http/1.1"},
			},
		})
		return
	}

	snap := s.store.Snapshot()
	for _, n := range snap.Nodes {
		if n.ID == id {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":   true,
				"spec": ExtractNodeEditSpec(n),
			})
			return
		}
	}
	writeJSONError(w, http.StatusNotFound, "server node not found")
}

func (s *AppServer) handleNodeShare(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing node id")
		return
	}

	snap := s.store.Snapshot()
	for _, n := range snap.Nodes {
		if n.ID == id {
			uri, err := BuildShareURI(n)
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":       true,
				"id":       n.ID,
				"name":     n.Name,
				"protocol": n.Protocol,
				"uri":      uri,
			})
			return
		}
	}
	writeJSONError(w, http.StatusNotFound, "server node not found")
}

func (s *AppServer) handleNodeEditSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var spec NodeEditSpec
	if err := decodeJSONBody(r, &spec); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	var savedNode *Node
	var wasActive bool
	err := s.store.Update(true, func(d *AppData) error {
		var existing *Node
		existingIdx := -1
		if strings.TrimSpace(spec.ID) != "" {
			for i := range d.Nodes {
				if d.Nodes[i].ID == spec.ID {
					nCopy := d.Nodes[i]
					existing = &nCopy
					existingIdx = i
					break
				}
			}
		}

		built, bErr := BuildNodeFromEditSpec(existing, spec)
		if bErr != nil {
			return bErr
		}
		savedNode = built

		if existingIdx >= 0 {
			d.Nodes[existingIdx] = *built
			wasActive = (d.ActiveNodeID == built.ID)
		} else {
			d.Nodes = append(d.Nodes, *built)
		}
		ensureValidActiveNode(d)
		return nil
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.xray.Logf("Saved server [%s] %s (%s:%d)", savedNode.Badge, savedNode.Name, savedNode.Address, savedNode.Port)

	var restartErr string
	if wasActive && s.xray.IsRunning() {
		if rErr := s.xray.Restart(s.store.Snapshot()); rErr != nil {
			restartErr = rErr.Error()
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"node":          savedNode,
		"restart_error": restartErr,
	})
}

func (s *AppServer) handleSubscriptionsUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	_ = decodeJSONBody(r, &req)

	updatedCount, totalNodes, errs := s.refreshSubscriptions(r.Context(), strings.TrimSpace(req.ID))
	if updatedCount == 0 && len(errs) > 0 {
		writeJSONError(w, http.StatusBadGateway, strings.Join(errs, "; "))
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"updated":     updatedCount,
		"total_nodes": totalNodes,
		"errors":      errs,
	})
}

func (s *AppServer) refreshSubscriptions(ctx context.Context, targetID string) (int, int, []string) {
	snap := s.store.Snapshot()
	var targets []Subscription
	for _, sub := range snap.Subscriptions {
		if targetID != "" {
			if sub.ID == targetID {
				targets = append(targets, sub)
			}
		} else if sub.Enabled {
			targets = append(targets, sub)
		}
	}

	var (
		updatedCount int
		totalNodes   int
		errs         []string
		activeSubHit bool
	)

	for _, sub := range targets {
		res, err := FetchSubscription(ctx, sub.URL, sub.ID)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", sub.Name, err))
			_ = s.store.Update(true, func(d *AppData) error {
				for i := range d.Subscriptions {
					if d.Subscriptions[i].ID == sub.ID {
						d.Subscriptions[i].LastError = err.Error()
					}
				}
				return nil
			})
			continue
		}

		_ = s.store.Update(true, func(d *AppData) error {
			for i := range d.Subscriptions {
				if d.Subscriptions[i].ID == sub.ID {
					d.Subscriptions[i].UpdatedAt = time.Now().Unix()
					d.Subscriptions[i].NodeCount = len(res.Nodes)
					d.Subscriptions[i].LastError = ""
					if res.Total > 0 {
						d.Subscriptions[i].Upload = res.Upload
						d.Subscriptions[i].Download = res.Download
						d.Subscriptions[i].Total = res.Total
						d.Subscriptions[i].Expire = res.Expire
					}
					break
				}
			}

			type latPair struct{ tcp, real int }
			prevLat := make(map[string]latPair)
			kept := make([]Node, 0, len(d.Nodes)+len(res.Nodes))
			for _, existing := range d.Nodes {
				if existing.SubID == sub.ID {
					prevLat[existing.ID] = latPair{existing.LatencyMs, existing.RealLatencyMs}
					if existing.ID == d.ActiveNodeID {
						activeSubHit = true
					}
				} else {
					kept = append(kept, existing)
				}
			}
			for i := range res.Nodes {
				if lp, ok := prevLat[res.Nodes[i].ID]; ok {
					res.Nodes[i].LatencyMs = lp.tcp
					res.Nodes[i].RealLatencyMs = lp.real
				}
			}
			d.Nodes = append(kept, res.Nodes...)
			ensureValidActiveNode(d)
			return nil
		})

		updatedCount++
		totalNodes += len(res.Nodes)
		s.xray.Logf("Updated subscription %q (%d nodes)", sub.Name, len(res.Nodes))
	}

	if activeSubHit && s.xray.IsRunning() {
		_ = s.xray.Restart(s.store.Snapshot())
	}

	return updatedCount, totalNodes, errs
}

func (s *AppServer) handleSubscriptionsDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	subID := strings.TrimSpace(r.URL.Query().Get("id"))
	if subID == "" {
		writeJSONError(w, http.StatusBadRequest, "missing subscription id")
		return
	}

	err := s.store.Update(true, func(d *AppData) error {
		subs := make([]Subscription, 0, len(d.Subscriptions))
		for _, sub := range d.Subscriptions {
			if sub.ID != subID {
				subs = append(subs, sub)
			}
		}
		d.Subscriptions = subs

		nodes := make([]Node, 0, len(d.Nodes))
		for _, n := range d.Nodes {
			if n.SubID != subID {
				nodes = append(nodes, n)
			}
		}
		d.Nodes = nodes
		ensureValidActiveNode(d)
		return nil
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *AppServer) handleNodesDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	nodeID := strings.TrimSpace(r.URL.Query().Get("id"))
	subID := strings.TrimSpace(r.URL.Query().Get("sub_id"))
	if nodeID == "" && subID == "" {
		writeJSONError(w, http.StatusBadRequest, "specify node id or sub_id")
		return
	}

	err := s.store.Update(true, func(d *AppData) error {
		kept := make([]Node, 0, len(d.Nodes))
		for _, n := range d.Nodes {
			if nodeID != "" && n.ID == nodeID {
				continue
			}
			if subID != "" && (n.SubID == subID || (subID == "manual" && n.SubID == "")) {
				continue
			}
			kept = append(kept, n)
		}
		d.Nodes = kept
		ensureValidActiveNode(d)
		return nil
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *AppServer) handleNodeSelect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSONBody(r, &req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeJSONError(w, http.StatusBadRequest, "missing node id")
		return
	}

	err := s.store.Update(true, func(d *AppData) error {
		for _, n := range d.Nodes {
			if n.ID == req.ID {
				d.ActiveNodeID = req.ID
				return nil
			}
		}
		return fmt.Errorf("node %q not found", req.ID)
	})
	if err != nil {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}

	snap := s.store.Snapshot()
	var restartErr string
	if s.xray.IsRunning() {
		if err := s.xray.Restart(snap); err != nil {
			restartErr = err.Error()
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"active_node":   req.ID,
		"status":        s.xray.Status(snap.Settings.XrayBin),
		"restart_error": restartErr,
	})
}

func (s *AppServer) handleNodesPing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		ID    string `json:"id"`
		SubID string `json:"sub_id"`
	}
	_ = decodeJSONBody(r, &req)

	snap := s.store.Snapshot()
	var targets []Node
	for _, n := range snap.Nodes {
		if req.ID != "" {
			if n.ID == req.ID {
				targets = append(targets, n)
			}
		} else if req.SubID != "" {
			group := n.SubID
			if group == "" {
				group = "manual"
			}
			if group == req.SubID {
				targets = append(targets, n)
			}
		} else {
			targets = append(targets, n)
		}
	}

	pingCtx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	results := PingNodesBatch(pingCtx, targets)

	// Update latencies in memory ONLY (persist=false) to prevent flash wear on OpenWrt.
	_ = s.store.Update(false, func(d *AppData) error {
		for i := range d.Nodes {
			if ms, ok := results[d.Nodes[i].ID]; ok {
				d.Nodes[i].LatencyMs = ms
			}
		}
		return nil
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"results": results,
	})
}

func (s *AppServer) handleNodesRealPing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		ID  string `json:"id"`
		URL string `json:"url"`
	}
	_ = decodeJSONBody(r, &req)

	snap := s.store.Snapshot()
	targetID := strings.TrimSpace(req.ID)
	if targetID == "" {
		targetID = snap.ActiveNodeID
	}
	if targetID == "" {
		writeJSONError(w, http.StatusBadRequest, "no server selected for Real HTTP Delay test")
		return
	}

	var target *Node
	for i := range snap.Nodes {
		if snap.Nodes[i].ID == targetID {
			nCopy := snap.Nodes[i]
			target = &nCopy
			break
		}
	}
	if target == nil {
		writeJSONError(w, http.StatusNotFound, "server node not found")
		return
	}

	testURL := strings.TrimSpace(req.URL)
	if testURL == "" {
		testURL = DefaultRealPingURL
	}

	ms, err := s.xray.TestNodeRealHTTPDelay(r.Context(), snap, *target, testURL)
	if err != nil {
		ms = -1
	}

	_ = s.store.Update(false, func(d *AppData) error {
		for i := range d.Nodes {
			if d.Nodes[i].ID == target.ID {
				d.Nodes[i].RealLatencyMs = ms
				break
			}
		}
		return nil
	})

	errStr := ""
	if err != nil {
		errStr = err.Error()
		s.xray.Logf("Real HTTP 204 test FAILED for %s: %v", target.Name, err)
	} else {
		s.xray.Logf("Real HTTP 204 test OK for %s: %d ms (%s)", target.Name, ms, testURL)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    err == nil,
		"id":    target.ID,
		"ms":    ms,
		"url":   testURL,
		"error": errStr,
	})
}

func filterNodesByGroup(nodes []Node, subID string) []Node {
	groupFilter := strings.TrimSpace(subID)
	if groupFilter == "" || groupFilter == "all" {
		out := make([]Node, len(nodes))
		copy(out, nodes)
		return out
	}
	out := make([]Node, 0, len(nodes))
	for _, n := range nodes {
		g := n.SubID
		if g == "" {
			g = "manual"
		}
		if g == groupFilter {
			out = append(out, n)
		}
	}
	return out
}

func (s *AppServer) handleNodesRealPingAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		SubID    string `json:"sub_id"`
		URL      string `json:"url"`
		AutoPick bool   `json:"auto_pick"`
	}
	_ = decodeJSONBody(r, &req)

	snap := s.store.Snapshot()
	targets := filterNodesByGroup(snap.Nodes, req.SubID)
	if len(targets) == 0 {
		writeJSONError(w, http.StatusBadRequest, "no servers found in this group")
		return
	}

	testURL := strings.TrimSpace(req.URL)
	if testURL == "" {
		testURL = DefaultRealPingURL
	}

	timeoutSec := 25 + len(targets)*3
	if timeoutSec > 120 {
		timeoutSec = 120
	}
	batchCtx, cancel := context.WithTimeout(r.Context(), time.Duration(timeoutSec)*time.Second)
	defer cancel()

	results, err := s.xray.TestNodesBatchRealHTTPDelay(batchCtx, snap, targets, testURL)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	_ = s.store.Update(false, func(d *AppData) error {
		for i := range d.Nodes {
			if ms, ok := results[d.Nodes[i].ID]; ok {
				d.Nodes[i].RealLatencyMs = ms
			}
		}
		return nil
	})

	passed := 0
	var bestNode *Node
	for i := range targets {
		ms := results[targets[i].ID]
		targets[i].RealLatencyMs = ms
		if ms > 0 {
			passed++
			if bestNode == nil || ms < bestNode.RealLatencyMs {
				cp := targets[i]
				bestNode = &cp
			}
		}
	}

	selectedID := ""
	restartErr := ""
	if req.AutoPick && bestNode != nil {
		_ = s.store.Update(true, func(d *AppData) error {
			d.ActiveNodeID = bestNode.ID
			return nil
		})
		selectedID = bestNode.ID
		if s.xray.IsRunning() {
			if rErr := s.xray.Restart(s.store.Snapshot()); rErr != nil {
				restartErr = rErr.Error()
			}
		}
	}

	bestID, bestName, bestMs := "", "", -1
	if bestNode != nil {
		bestID = bestNode.ID
		bestName = bestNode.Name
		bestMs = bestNode.RealLatencyMs
		s.xray.Logf("Batch HTTP 204 test: %d/%d reachable (fastest: %s @ %d ms)", passed, len(targets), bestName, bestMs)
	} else {
		s.xray.Logf("Batch HTTP 204 test: 0/%d servers reachable", len(targets))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"tested":        len(targets),
		"passed":        passed,
		"results":       results,
		"best_id":       bestID,
		"best_name":     bestName,
		"best_ms":       bestMs,
		"selected_id":   selectedID,
		"restart_error": restartErr,
	})
}

func (s *AppServer) handleNodeAutoPick(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		SubID string `json:"sub_id"`
		URL   string `json:"url"`
	}
	_ = decodeJSONBody(r, &req)

	snap := s.store.Snapshot()
	targets := filterNodesByGroup(snap.Nodes, req.SubID)
	if len(targets) == 0 {
		writeJSONError(w, http.StatusBadRequest, "no servers available to pick from")
		return
	}

	best := PickFastestNode(targets, true)
	testedNow := false

	// If no server in this group has a positive Real HTTP 204 result yet, run the batch test automatically.
	if best == nil {
		testedNow = true
		testURL := strings.TrimSpace(req.URL)
		if testURL == "" {
			testURL = DefaultRealPingURL
		}
		timeoutSec := 25 + len(targets)*3
		if timeoutSec > 120 {
			timeoutSec = 120
		}
		batchCtx, cancel := context.WithTimeout(r.Context(), time.Duration(timeoutSec)*time.Second)
		results, err := s.xray.TestNodesBatchRealHTTPDelay(batchCtx, snap, targets, testURL)
		cancel()
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = s.store.Update(false, func(d *AppData) error {
			for i := range d.Nodes {
				if ms, ok := results[d.Nodes[i].ID]; ok {
					d.Nodes[i].RealLatencyMs = ms
				}
			}
			return nil
		})
		for i := range targets {
			targets[i].RealLatencyMs = results[targets[i].ID]
		}
		best = PickFastestNode(targets, true)
	}

	if best == nil {
		writeJSONError(w, http.StatusBadGateway, "no working server passed the Real HTTP 204 check")
		return
	}

	_ = s.store.Update(true, func(d *AppData) error {
		d.ActiveNodeID = best.ID
		return nil
	})

	updatedSnap := s.store.Snapshot()
	restartErr := ""
	if s.xray.IsRunning() {
		if rErr := s.xray.Restart(updatedSnap); rErr != nil {
			restartErr = rErr.Error()
		}
	}
	s.xray.Logf("Auto-Picked fastest server: [%s] %s (%d ms)", best.Badge, best.Name, best.RealLatencyMs)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"tested_now":    testedNow,
		"best_id":       best.ID,
		"best_name":     best.Name,
		"best_ms":       best.RealLatencyMs,
		"status":        s.xray.Status(updatedSnap.Settings.XrayBin),
		"restart_error": restartErr,
	})
}

func (s *AppServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	snap := s.store.Snapshot()
	st := s.xray.Status(snap.Settings.XrayBin)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"status":         st,
		"active_port":    s.activePort,
		"active_node_id": snap.ActiveNodeID,
	})
}

// WANTrafficSample holds an on-demand byte counter snapshot read directly from /proc/net/dev.
type WANTrafficSample struct {
	OK          bool   `json:"ok"`
	Interface   string `json:"interface"`
	RxBytes     uint64 `json:"rxBytes"`
	TxBytes     uint64 `json:"txBytes"`
	TimestampMs int64  `json:"timestampMs"`
}

type netDevCounters struct {
	rx uint64
	tx uint64
}

// readWANTrafficFromProc detects the active WAN interface from the default route
// (Destination == 00000000 in /proc/net/route, falling back to pppoe-wan, wan, eth0, eth1)
// and returns its current receive/transmit byte counters from /proc/net/dev.
func readWANTrafficFromProc(routePath, devPath string) (WANTrafficSample, error) {
	devRaw, err := os.ReadFile(devPath)
	if err != nil {
		return WANTrafficSample{}, fmt.Errorf("read %s: %w", devPath, err)
	}

	counters := make(map[string]netDevCounters, 8)
	var devOrder []string

	for _, line := range strings.Split(string(devRaw), "\n") {
		colonIdx := strings.IndexByte(line, ':')
		if colonIdx <= 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colonIdx])
		if iface == "" {
			continue
		}
		cols := strings.Fields(line[colonIdx+1:])
		if len(cols) < 9 {
			continue
		}
		rx, rxErr := strconv.ParseUint(cols[0], 10, 64)
		tx, txErr := strconv.ParseUint(cols[8], 10, 64)
		if rxErr != nil || txErr != nil {
			continue
		}
		counters[iface] = netDevCounters{rx: rx, tx: tx}
		devOrder = append(devOrder, iface)
	}

	bestIface := ""
	bestMetric := int(^uint(0) >> 1)

	if routeRaw, rErr := os.ReadFile(routePath); rErr == nil {
		lines := strings.Split(string(routeRaw), "\n")
		for i := 1; i < len(lines); i++ {
			fields := strings.Fields(lines[i])
			if len(fields) < 4 {
				continue
			}
			iface := fields[0]
			dest := fields[1]
			if dest != "00000000" || iface == "lo" {
				continue
			}
			if flags, fErr := strconv.ParseUint(fields[3], 16, 32); fErr == nil && (flags&0x1) == 0 {
				continue // Ignore routes without RTF_UP
			}
			if _, exists := counters[iface]; !exists {
				continue
			}
			metric := 0
			if len(fields) >= 7 {
				if m, mErr := strconv.Atoi(fields[6]); mErr == nil {
					metric = m
				}
			}
			if bestIface == "" || metric < bestMetric {
				bestIface = iface
				bestMetric = metric
			}
		}
	}

	// Primary fallback sequence: pppoe-wan -> wan -> eth0 -> eth1
	if bestIface == "" {
		for _, candidate := range []string{"pppoe-wan", "wan", "eth0", "eth1", "eth0.2", "wwan0", "usb0"} {
			if _, ok := counters[candidate]; ok {
				bestIface = candidate
				break
			}
		}
	}

	// Secondary fallback for custom interface naming (e.g. enp1s0 / ens3): pick non-lo, non-LAN interface.
	if bestIface == "" {
		var highestTotal uint64
		for _, iface := range devOrder {
			if iface == "lo" || iface == "br-lan" || strings.HasPrefix(iface, "lan") || strings.HasPrefix(iface, "wlan") || strings.HasPrefix(iface, "phy") {
				continue
			}
			c := counters[iface]
			tot := c.rx + c.tx
			if bestIface == "" || tot > highestTotal {
				bestIface = iface
				highestTotal = tot
			}
		}
	}
	if bestIface == "" {
		for _, iface := range devOrder {
			if iface != "lo" {
				bestIface = iface
				break
			}
		}
	}
	if bestIface == "" {
		bestIface = "wan"
	}

	c := counters[bestIface]
	return WANTrafficSample{
		OK:          true,
		Interface:   bestIface,
		RxBytes:     c.rx,
		TxBytes:     c.tx,
		TimestampMs: time.Now().UnixMilli(),
	}, nil
}

// ReadWANTraffic reads live WAN byte counters on-demand from Linux procfs.
func ReadWANTraffic() (WANTrafficSample, error) {
	return readWANTrafficFromProc("/proc/net/route", "/proc/net/dev")
}

func (s *AppServer) handleTraffic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	sample, err := ReadWANTraffic()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sample)
}

func (s *AppServer) handleStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.executeServiceAction(w, "start")
}

func (s *AppServer) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.executeServiceAction(w, "stop")
}

func (s *AppServer) handleRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.executeServiceAction(w, "restart")
}

func (s *AppServer) handleServiceControl(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Action string `json:"action"` // start, stop, restart, toggle
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.executeServiceAction(w, strings.ToLower(strings.TrimSpace(req.Action)))
}

func (s *AppServer) executeServiceAction(w http.ResponseWriter, action string) {
	snap := s.store.Snapshot()
	resolvedAction := action
	var err error

	switch action {
	case "start":
		err = s.xray.Start(snap)
	case "stop":
		err = s.xray.StopWithSettings(snap.Settings)
	case "restart":
		err = s.xray.Restart(snap)
	case "toggle":
		resolvedAction, err = s.xray.Toggle(snap)
	default:
		writeJSONError(w, http.StatusBadRequest, "action must be start, stop, restart, or toggle")
		return
	}

	st := s.xray.Status(snap.Settings.XrayBin)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"ok":             false,
			"action":         resolvedAction,
			"error":          err.Error(),
			"status":         st,
			"active_port":    s.activePort,
			"active_node_id": snap.ActiveNodeID,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"action":         resolvedAction,
		"status":         st,
		"active_port":    s.activePort,
		"active_node_id": snap.ActiveNodeID,
	})
}

func (s *AppServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"lines": s.xray.Logs(),
		})
	case http.MethodDelete:
		s.xray.ClearLogs()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *AppServer) handleConfigPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	snap := s.store.Snapshot()
	_, maj := DetectXrayVersion(snap.Settings.XrayBin)
	cfgBytes, _, err := GenerateXrayConfig(snap, maj)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config": string(cfgBytes),
	})
}

func (s *AppServer) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		AppSettings
		PrimaryDNSSnake   string `json:"primary_dns"`
		SecondaryDNSSnake string `json:"secondary_dns"`
		NewPassword       string `json:"new_password"`
		ClearPassword     bool   `json:"clear_password"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if strings.TrimSpace(req.PrimaryDNS) == "" && strings.TrimSpace(req.PrimaryDNSSnake) != "" {
		req.PrimaryDNS = req.PrimaryDNSSnake
	}
	if strings.TrimSpace(req.SecondaryDNS) == "" && strings.TrimSpace(req.SecondaryDNSSnake) != "" {
		req.SecondaryDNS = req.SecondaryDNSSnake
	}

	validPrimary, validSecondary, dnsErr := ValidateDNSSettings(req.PrimaryDNS, req.SecondaryDNS)
	if dnsErr != nil {
		writeJSONError(w, http.StatusBadRequest, dnsErr.Error())
		return
	}
	req.PrimaryDNS = validPrimary
	req.SecondaryDNS = validSecondary

	var prevListenAddr string
	err := s.store.Update(true, func(d *AppData) error {
		existingPass := d.Settings.AuthPass
		existingListen := d.Settings.ListenAddr
		prevListenAddr = existingListen
		d.Settings = req.AppSettings
		if strings.TrimSpace(d.Settings.ListenAddr) == "" {
			d.Settings.ListenAddr = existingListen
		}
		switch {
		case req.ClearPassword:
			d.Settings.AuthPass = ""
		case req.NewPassword != "":
			d.Settings.AuthPass = req.NewPassword
		default:
			d.Settings.AuthPass = existingPass
		}
		return nil
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	snap := s.store.Snapshot()
	if snap.Settings.ListenAddr != prevListenAddr {
		SyncUCIPortFromListenAddr(snap.Settings.ListenAddr)
	}
	s.xray.Logf("Settings saved (DNS: %s)", strings.Join(BuildXrayDNSServers(snap.Settings), ", "))

	var restartErr string
	restarted := false
	if s.xray.IsRunning() {
		if err := s.xray.Restart(snap); err != nil {
			restartErr = err.Error()
		} else {
			restarted = true
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"restarted":     restarted,
		"restart_error": restartErr,
		"settings":      func() AppSettings { cp := snap.Settings; cp.AuthPass = ""; return cp }(),
		"status":        s.xray.Status(snap.Settings.XrayBin),
	})
}

// ============================================================================
// Scheduled Subscription Auto-Updater & Helpers
// ============================================================================

func (s *AppServer) subscriptionSchedulerLoop(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			snap := s.store.Snapshot()
			intervalMins := snap.Settings.AutoUpdateMins
			if intervalMins <= 0 || len(snap.Subscriptions) == 0 {
				continue
			}
			threshold := time.Now().Unix() - int64(intervalMins*60)
			for _, sub := range snap.Subscriptions {
				if sub.Enabled && sub.UpdatedAt <= threshold {
					subCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
					_, _, _ = s.refreshSubscriptions(subCtx, sub.ID)
					cancel()
				}
			}
		}
	}
}

// failoverWatchdogLoop monitors the active tunnel only when Smart Auto-Failover is enabled
// and xray-core is running (0% CPU when disabled or stopped).
func (s *AppServer) failoverWatchdogLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	var lastCheck time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			snap := s.store.Snapshot()
			if !snap.Settings.EnableFailover || !s.xray.IsRunning() || len(snap.Nodes) < 2 {
				continue
			}
			interval := time.Duration(snap.Settings.FailoverIntervalSec) * time.Second
			if interval < 15*time.Second {
				interval = 60 * time.Second
			}
			if !lastCheck.IsZero() && time.Since(lastCheck) < interval {
				continue
			}
			lastCheck = time.Now()

			checkCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
			_, _, _ = s.evaluateFailoverOnce(checkCtx, DefaultRealPingURL)
			cancel()
		}
	}
}

// evaluateFailoverOnce checks the active node via HTTP 204 and, once consecutive failures
// reach FailoverThreshold, switches automatically to the fastest reachable backup server.
func (s *AppServer) evaluateFailoverOnce(ctx context.Context, testURL string) (bool, string, error) {
	s.failoverMu.Lock()
	defer s.failoverMu.Unlock()

	snap := s.store.Snapshot()
	if !snap.Settings.EnableFailover || !s.xray.IsRunning() || len(snap.Nodes) < 2 {
		s.failoverStrikes = 0
		return false, "", nil
	}

	activeNode, err := GetActiveNode(snap)
	if err != nil {
		return false, "", err
	}

	if s.failoverNodeID != activeNode.ID {
		s.failoverNodeID = activeNode.ID
		s.failoverStrikes = 0
	}

	if strings.TrimSpace(testURL) == "" {
		testURL = DefaultRealPingURL
	}

	ms, checkErr := s.xray.TestNodeRealHTTPDelay(ctx, snap, *activeNode, testURL)
	if checkErr != nil || ms <= 0 {
		ms = -1
	}
	_ = s.store.Update(false, func(d *AppData) error {
		for i := range d.Nodes {
			if d.Nodes[i].ID == activeNode.ID {
				d.Nodes[i].RealLatencyMs = ms
				break
			}
		}
		return nil
	})

	if checkErr == nil && ms > 0 {
		if s.failoverStrikes > 0 {
			s.xray.Logf("Auto-Failover: active server %q recovered (%d ms)", activeNode.Name, ms)
		}
		s.failoverStrikes = 0
		return false, activeNode.ID, nil
	}

	s.failoverStrikes++
	threshold := snap.Settings.FailoverThreshold
	if threshold <= 0 {
		threshold = 2
	}
	s.xray.Logf("Auto-Failover: active server %q failed HTTP 204 check (%d/%d)",
		activeNode.Name, s.failoverStrikes, threshold)

	if s.failoverStrikes < threshold {
		return false, activeNode.ID, checkErr
	}

	// Build candidate list excluding the failing active node, prioritizing previously fast servers.
	candidates := make([]Node, 0, len(snap.Nodes)-1)
	for _, n := range snap.Nodes {
		if n.ID != activeNode.ID {
			candidates = append(candidates, n)
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		ri, rj := candidates[i].RealLatencyMs, candidates[j].RealLatencyMs
		if ri > 0 && rj > 0 {
			return ri < rj
		}
		if ri > 0 || rj > 0 {
			return ri > 0
		}
		ti, tj := candidates[i].LatencyMs, candidates[j].LatencyMs
		if ti > 0 && tj > 0 {
			return ti < tj
		}
		if ti > 0 || tj > 0 {
			return ti > 0
		}
		return false
	})

	var chosen *Node
	const probeBatchSize = 8
	for start := 0; start < len(candidates); start += probeBatchSize {
		if ctx.Err() != nil {
			break
		}
		end := start + probeBatchSize
		if end > len(candidates) {
			end = len(candidates)
		}
		batch := candidates[start:end]

		resMap, bErr := s.xray.TestNodesBatchRealHTTPDelay(ctx, snap, batch, testURL)
		if bErr != nil {
			break
		}
		_ = s.store.Update(false, func(d *AppData) error {
			for i := range d.Nodes {
				if v, ok := resMap[d.Nodes[i].ID]; ok {
					d.Nodes[i].RealLatencyMs = v
				}
			}
			return nil
		})
		for i := range batch {
			batch[i].RealLatencyMs = resMap[batch[i].ID]
		}
		if best := PickFastestNode(batch, true); best != nil {
			chosen = best
			break
		}
	}

	if chosen == nil {
		s.failoverStrikes = threshold
		s.xray.Logf("Auto-Failover: all %d backup servers failed HTTP 204 check (WAN may be offline); keeping %q",
			len(candidates), activeNode.Name)
		return false, activeNode.ID, errors.New("no reachable backup server available")
	}

	// Abort switch if the user manually stopped the tunnel or switched server during probing.
	latestSnap := s.store.Snapshot()
	if !s.xray.IsRunning() || latestSnap.ActiveNodeID != activeNode.ID {
		s.failoverStrikes = 0
		return false, latestSnap.ActiveNodeID, nil
	}

	if uErr := s.store.Update(true, func(d *AppData) error {
		d.ActiveNodeID = chosen.ID
		return nil
	}); uErr != nil {
		return false, activeNode.ID, uErr
	}

	s.failoverNodeID = chosen.ID
	s.failoverStrikes = 0
	s.failoverSwitches++

	rErr := s.xray.Restart(s.store.Snapshot())
	if rErr != nil {
		s.xray.Logf("Auto-Failover: selected %q (%d ms) but restart failed: %v", chosen.Name, chosen.RealLatencyMs, rErr)
		return true, chosen.ID, rErr
	}
	s.xray.Logf("Auto-Failover: switched from %q to fastest working server %q (%d ms)",
		activeNode.Name, chosen.Name, chosen.RealLatencyMs)
	return true, chosen.ID, nil
}

func ensureValidActiveNode(d *AppData) {
	if len(d.Nodes) == 0 {
		d.ActiveNodeID = ""
		return
	}
	for _, n := range d.Nodes {
		if n.ID == d.ActiveNodeID {
			return
		}
	}
	d.ActiveNodeID = d.Nodes[0].ID
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func decodeJSONBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 4*1024*1024))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, code int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{
		"ok":    false,
		"error": msg,
	})
}
