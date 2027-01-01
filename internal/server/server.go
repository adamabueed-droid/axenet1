package server

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"axenet/internal/ai"
	"axenet/internal/diag"
	"axenet/internal/dnsdiag"
	"axenet/internal/firewall"
	"axenet/internal/model"
	"axenet/internal/monitor"
	"axenet/internal/netinfo"
	"axenet/internal/portscan"
	"axenet/internal/report"
	"axenet/internal/scanner"
	"axenet/internal/speedtest"
	"axenet/internal/voip"
)

// Server wires all AXENET diagnostic engines and the embedded web UI.
type Server struct {
	ListenAddr string
	StartedAt  time.Time
	StaticFS   fs.FS
	Store      *report.Store
	Monitor    *monitor.Service
	AllowLAN   bool
}

func New(listenAddr string, staticFS fs.FS, defaultCIDR string, allowLAN bool) *Server {
	return &Server{
		ListenAddr: listenAddr,
		StartedAt:  time.Now().UTC(),
		StaticFS:   staticFS,
		Store:      report.NewStore(),
		Monitor:    monitor.New(defaultCIDR),
		AllowLAN:   allowLAN,
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Health & platform info
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/platform", s.handlePlatform)
	mux.HandleFunc("/api/platform/android-netinfo", s.handleAndroidNetInfo)

	// 1. Network Information
	mux.HandleFunc("/api/netinfo", s.handleNetInfo)

	// 2. Network Scanner
	mux.HandleFunc("/api/scan", s.handleScan)

	// 3. Connection Diagnostics (Ping, Continuous Ping SSE, Traceroute, MTR)
	mux.HandleFunc("/api/diag/ping", s.handlePing)
	mux.HandleFunc("/api/diag/ping/stream", s.handlePingStream)
	mux.HandleFunc("/api/diag/trace", s.handleTrace)

	// 4. Port Scanner
	mux.HandleFunc("/api/ports/scan", s.handlePortScan)

	// 5. Continuous Watchdog Monitor (ports + network + problem device detection)
	mux.HandleFunc("/api/monitor", s.handleMonitorGet)
	mux.HandleFunc("/api/monitor/start", s.handleMonitorStart)
	mux.HandleFunc("/api/monitor/stop", s.handleMonitorStop)
	mux.HandleFunc("/api/monitor/scan", s.handleMonitorScanNow)
	mux.HandleFunc("/api/monitor/config", s.handleMonitorConfig)
	mux.HandleFunc("/api/monitor/baseline", s.handleMonitorBaseline)
	mux.HandleFunc("/api/monitor/ack", s.handleMonitorAck)
	mux.HandleFunc("/api/monitor/alerts/clear", s.handleMonitorClearAlerts)
	mux.HandleFunc("/api/monitor/stream", s.handleMonitorStream)

	// 6. DNS Diagnostics
	mux.HandleFunc("/api/dns", s.handleDNS)

	// 7. Speed Test (+ local loopback sink/upload)
	mux.HandleFunc("/api/speedtest", s.handleSpeedTest)
	mux.HandleFunc("/api/speedtest/sink", s.handleSpeedSink)
	mux.HandleFunc("/api/speedtest/upload", s.handleSpeedUpload)

	// 8. VoIP Diagnostics
	mux.HandleFunc("/api/voip", s.handleVoIP)

	// 9. Firewall Diagnostics
	mux.HandleFunc("/api/firewall", s.handleFirewall)

	// 10. AI-Assisted Troubleshooting
	mux.HandleFunc("/api/ai/analyze", s.handleAI)

	// 11. Diagnostic Reports
	mux.HandleFunc("/api/reports", s.handleReportsList)
	mux.HandleFunc("/api/reports/clear", s.handleReportsClear)
	mux.HandleFunc("/api/reports/export", s.handleReportsExport)

	// Embedded Web UI
	if s.StaticFS != nil {
		fileServer := http.FileServer(http.FS(s.StaticFS))
		mux.Handle("/", fileServer)
	}

	return s.middleware(mux)
}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		if s.AllowLAN {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) platformInfo() model.PlatformInfo {
	host, _ := os.Hostname()
	return model.PlatformInfo{
		AppName:    "AXENET Network Toolkit",
		Version:    "1.2.0",
		Tagline:    "Discover. Diagnose. Resolve.",
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		Hostname:   host,
		GoVersion:  runtime.Version(),
		StartedAt:  s.StartedAt.Format(time.RFC3339),
		UptimeSec:  int64(time.Since(s.StartedAt).Seconds()),
		ListenAddr: s.ListenAddr,
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "app": "axenet", "version": "1.2.0"})
}

func (s *Server) handlePlatform(w http.ResponseWriter, r *http.Request) {
	ni := netinfo.Collect(r.Context(), false)
	writeJSON(w, http.StatusOK, map[string]any{
		"platform":     s.platformInfo(),
		"default_cidr": netinfo.PrimaryCIDR(ni),
		"gateway":      ni.Gateway,
	})
}

func (s *Server) handleAndroidNetInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var ni model.NetworkInfo
	if err := json.NewDecoder(r.Body).Decode(&ni); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	netinfo.SetNativeOverride(ni)
	cidr := netinfo.PrimaryCIDR(netinfo.Collect(r.Context(), false))
	snap := s.Monitor.Snapshot()
	if !snap.Running && cidr != "" && (snap.CycleCount == 0 || snap.Config.CIDR == "" || snap.Config.CIDR == "192.168.1.0/24") {
		cfg := snap.Config
		cfg.CIDR = cidr
		s.Monitor.UpdateConfig(cfg)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "primary_cidr": cidr})
}

func (s *Server) handleNetInfo(w http.ResponseWriter, r *http.Request) {
	fetchPub := r.URL.Query().Get("public") != "false"
	info := netinfo.Collect(r.Context(), fetchPub)
	status := "ok"
	if info.Gateway == "" {
		status = "warn"
	}
	s.Store.Add("netinfo", "Network Information Snapshot", info.Hostname, status,
		fmt.Sprintf("Gateway %s · %d adapter(s) · Public IP %s", nonEmpty(info.Gateway, "none"), len(info.Adapters), nonEmpty(info.PublicIP, "n/a")), info)
	writeJSON(w, http.StatusOK, map[string]any{
		"info":         info,
		"primary_cidr": netinfo.PrimaryCIDR(info),
	})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req model.ScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	ni := netinfo.Collect(r.Context(), false)
	if strings.TrimSpace(req.CIDR) == "" {
		req.CIDR = netinfo.PrimaryCIDR(ni)
	}
	res, err := scanner.Scan(r.Context(), req, ni.Gateway)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	status := "ok"
	if res.AliveCount == 0 {
		status = "warn"
	}
	s.Store.Add("scanner", "Network Discovery Scan", res.CIDR, status,
		fmt.Sprintf("Discovered %d active host(s) across %d IP(s) in %d ms", res.AliveCount, res.TotalIPs, res.DurationMs), res)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Target     string `json:"target"`
		Count      int    `json:"count"`
		IntervalMs int    `json:"interval_ms"`
		TimeoutMs  int    `json:"timeout_ms"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	if strings.TrimSpace(req.Target) == "" {
		writeErr(w, http.StatusBadRequest, "target is required")
		return
	}
	res := diag.PingBatch(r.Context(), req.Target, req.Count, req.IntervalMs, req.TimeoutMs)
	status := "ok"
	if res.LossPct == 100 {
		status = "error"
	} else if res.LossPct > 0 || res.AvgMs > 120 {
		status = "warn"
	}
	s.Store.Add("ping", "Ping Diagnostics", res.Target, status,
		fmt.Sprintf("Sent %d, Recv %d (%.1f%% loss) · Avg %.1f ms · Jitter %.1f ms", res.Sent, res.Received, res.LossPct, res.AvgMs, res.JitterMs), res)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePingStream(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "" {
		writeErr(w, http.StatusBadRequest, "target query param required")
		return
	}
	intervalMs, _ := strconv.Atoi(r.URL.Query().Get("interval_ms"))
	if intervalMs < 300 || intervalMs > 5000 {
		intervalMs = 1000
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	seq := 0
	for {
		if r.Context().Err() != nil {
			return
		}
		seq++
		sample := diag.PingOnce(r.Context(), target, seq, 1400*time.Millisecond)
		b, _ := json.Marshal(sample)
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
		if seq >= 300 {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(time.Duration(intervalMs) * time.Millisecond):
		}
	}
}

func (s *Server) handleTrace(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Target  string `json:"target"`
		Mode    string `json:"mode"`
		MaxHops int    `json:"max_hops"`
		Cycles  int    `json:"cycles"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	if strings.TrimSpace(req.Target) == "" {
		writeErr(w, http.StatusBadRequest, "target is required")
		return
	}
	res := diag.Traceroute(r.Context(), req.Target, req.MaxHops, req.Mode, req.Cycles)
	status := "ok"
	if len(res.Hops) == 0 {
		status = "error"
	} else {
		for _, h := range res.Hops {
			if h.LossPct >= 50 {
				status = "warn"
				break
			}
		}
	}
	s.Store.Add(res.Mode, strings.ToUpper(res.Mode)+" Path Diagnostics", res.Target, status,
		fmt.Sprintf("%d hop(s) traced via %s in %d ms", len(res.Hops), res.Method, res.DurationMs), res)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePortScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req model.PortScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	res, err := portscan.Scan(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	status := "ok"
	riskyFound := 0
	for _, p := range res.Results {
		if p.State == "open" && (p.Risk == "high" || p.Risk == "medium") {
			riskyFound++
		}
	}
	if riskyFound > 0 {
		status = "warn"
	}
	s.Store.Add("portscan", "TCP Port Scan", res.Target, status,
		fmt.Sprintf("%d open / %d scanned (%d risky) in %d ms", res.OpenCount, res.Scanned, riskyFound, res.DurationMs), res)
	writeJSON(w, http.StatusOK, res)
}

// Monitor endpoints
func (s *Server) handleMonitorGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Monitor.Snapshot())
}

func (s *Server) handleMonitorStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var cfg monitor.Config
	var cfgPtr *monitor.Config
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&cfg); err == nil {
			cfgPtr = &cfg
		}
	}
	snap := s.Monitor.Start(cfgPtr)
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleMonitorStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	writeJSON(w, http.StatusOK, s.Monitor.Stop())
}

func (s *Server) handleMonitorScanNow(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	snap := s.Monitor.RunOnce(r.Context())
	status := "ok"
	if snap.CriticalAlerts > 0 {
		status = "error"
	} else if snap.WarningAlerts > 0 || snap.ProblemDevices > 0 {
		status = "warn"
	}
	s.Store.Add("monitor", "Watchdog Port & Network Sweep", snap.Config.CIDR, status,
		fmt.Sprintf("%d online / %d tracked · %d problem device(s) · %d critical alert(s)", snap.OnlineDevices, snap.TotalDevices, snap.ProblemDevices, snap.CriticalAlerts), snap)
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleMonitorConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var cfg monitor.Config
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	writeJSON(w, http.StatusOK, s.Monitor.UpdateConfig(cfg))
}

func (s *Server) handleMonitorBaseline(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	writeJSON(w, http.StatusOK, s.Monitor.AcceptBaseline())
}

func (s *Server) handleMonitorAck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	writeJSON(w, http.StatusOK, s.Monitor.AckAlert(req.ID))
}

func (s *Server) handleMonitorClearAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	all := r.URL.Query().Get("all") == "true"
	writeJSON(w, http.StatusOK, s.Monitor.ClearAlerts(all))
}

func (s *Server) handleMonitorStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch, unsub := s.Monitor.Subscribe()
	defer unsub()

	// Send current snapshot immediately.
	initBytes, _ := json.Marshal(s.Monitor.Snapshot())
	fmt.Fprintf(w, "data: %s\n\n", initBytes)
	flusher.Flush()

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case snap, ok := <-ch:
			if !ok {
				return
			}
			b, _ := json.Marshal(snap)
			fmt.Fprintf(w, "data: %s\n\n", b)
			flusher.Flush()
		case <-keepalive.C:
			fmt.Fprintf(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) handleDNS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Query     string   `json:"query"`
		Resolver  string   `json:"resolver"`
		Selectors []string `json:"selectors"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	res := dnsdiag.Diagnose(r.Context(), req.Query, req.Resolver, req.Selectors)
	status := "ok"
	if res.SPF.Status == "fail" || res.DMARC.Status == "fail" {
		status = "error"
	} else if res.SPF.Status == "missing" || res.DMARC.Status == "missing" || res.SPF.Status == "warn" || res.DMARC.Status == "warn" {
		status = "warn"
	}
	s.Store.Add("dns", "DNS & Email Auth Diagnostics", res.Query, status,
		fmt.Sprintf("%d record(s) · SPF: %s · DMARC: %s · %.1f ms", len(res.Records), res.SPF.Status, res.DMARC.Status, res.LatencyMs), res)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSpeedTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req model.SpeedTestRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	listen := s.ListenAddr
	if strings.HasPrefix(listen, "0.0.0.0:") || strings.HasPrefix(listen, ":") {
		parts := strings.Split(listen, ":")
		listen = "127.0.0.1:" + parts[len(parts)-1]
	}
	res := speedtest.Run(r.Context(), req, listen)
	status := "ok"
	if res.DownloadMbps == 0 {
		status = "error"
	} else if res.DownloadMbps < 15 || res.JitterMs > 30 {
		status = "warn"
	}
	s.Store.Add("speedtest", "Speed & Jitter Test", res.Mode, status,
		fmt.Sprintf("Down %.1f Mbps · Up %.1f Mbps · Latency %.1f ms · Jitter %.1f ms (%s)", res.DownloadMbps, res.UploadMbps, res.LatencyMs, res.JitterMs, res.QualityGrade), res)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSpeedSink(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
	if n <= 0 || n > 64*1024*1024 {
		n = 16 * 1024 * 1024
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(n))
	chunk := make([]byte, 64*1024)
	remaining := n
	for remaining > 0 {
		toWrite := len(chunk)
		if remaining < toWrite {
			toWrite = remaining
		}
		if _, err := w.Write(chunk[:toWrite]); err != nil {
			return
		}
		remaining -= toWrite
	}
}

func (s *Server) handleSpeedUpload(w http.ResponseWriter, r *http.Request) {
	n, _ := io.Copy(io.Discard, r.Body)
	writeJSON(w, http.StatusOK, map[string]any{"received_bytes": n})
}

func (s *Server) handleVoIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req model.VoIPRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	res := voip.Diagnose(r.Context(), req)
	status := "ok"
	if !res.Reachable {
		status = "error"
	} else if res.JitterMs > 30 || res.PacketLossPct > 2 || res.AvgRTTMs > 150 {
		status = "warn"
	}
	s.Store.Add("voip", "VoIP / SIP Diagnostics", fmt.Sprintf("%s:%d", res.Server, res.Port), status,
		fmt.Sprintf("Reachable: %v · SIP %d · RTT %.1f ms · Jitter %.1f ms · MOS %.2f", res.Reachable, res.SIPStatusCode, res.AvgRTTMs, res.JitterMs, res.MOS), res)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFirewall(w http.ResponseWriter, r *http.Request) {
	res := firewall.Diagnose(r.Context())
	status := "ok"
	if len(res.Issues) > 0 {
		status = "warn"
	}
	s.Store.Add("firewall", "Firewall & Routing Diagnostics", "local", status,
		fmt.Sprintf("%d route(s) · VPN: %v · %s · %d issue(s)", len(res.Routes), res.VPN.Detected, res.FirewallState, len(res.Issues)), res)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req model.AIRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	ni := netinfo.Collect(r.Context(), false)
	mon := s.Monitor.Snapshot()
	res := ai.Analyze(r.Context(), req, &ni, &mon, s.Store.List())
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleReportsList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"items": s.Store.List()})
}

func (s *Server) handleReportsClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	s.Store.Clear()
	writeJSON(w, http.StatusOK, map[string]any{"cleared": true})
}

func (s *Server) handleReportsExport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = "html"
	}
	title := nonEmpty(r.URL.Query().Get("title"), "Diagnostic Report")
	customer := r.URL.Query().Get("customer")
	tech := r.URL.Query().Get("technician")
	notes := r.URL.Query().Get("notes")

	items := s.Store.List()
	ni := netinfo.Collect(r.Context(), false)
	mon := s.Monitor.Snapshot()
	aiRes := ai.Analyze(r.Context(), model.AIRequest{}, &ni, &mon, items)

	exp := model.ReportExport{
		Title:       title,
		Customer:    customer,
		Technician:  tech,
		Notes:       notes,
		GeneratedAt: time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		Platform:    s.platformInfo(),
		Network:     &ni,
		AIAnalysis:  &aiRes,
		Items:       items,
	}

	switch format {
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="axenet-report.json"`)
		w.Write(report.RenderJSON(exp, &mon))
	case "csv":
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", `attachment; filename="axenet-report.csv"`)
		w.Write([]byte(report.RenderCSV(items)))
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Query().Get("download") == "true" {
			w.Header().Set("Content-Disposition", `attachment; filename="axenet-report.html"`)
		}
		w.Write([]byte(report.RenderHTML(exp, &mon)))
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, model.APIError{Error: msg})
}

func nonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
