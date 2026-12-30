package monitor

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"axenet/internal/diag"
	"axenet/internal/model"
	"axenet/internal/netinfo"
	"axenet/internal/portscan"
	"axenet/internal/scanner"
)

// RiskyPorts flags exposed TCP ports that commonly indicate misconfiguration or problem devices.
var RiskyPorts = map[int]string{
	21:   "FTP (cleartext credentials)",
	23:   "Telnet (unencrypted remote shell)",
	135:  "MS-RPC exposed",
	139:  "NetBIOS exposed",
	445:  "SMB file sharing exposed",
	1433: "MS SQL database exposed",
	3306: "MySQL database exposed",
	3389: "RDP remote desktop exposed",
	5060: "SIP VoIP unencrypted signaling",
	5432: "PostgreSQL database exposed",
	5900: "VNC remote desktop exposed",
	6379: "Redis exposed (often unauthenticated)",
}

// Config controls continuous network & port monitoring behavior.
type Config struct {
	Enabled         bool     `json:"enabled"`
	CIDR            string   `json:"cidr"`
	IntervalSec     int      `json:"interval_sec"`
	WatchPorts      []int    `json:"watch_ports"`
	CriticalPorts   []int    `json:"critical_ports"`
	LatencyWarnMs   float64  `json:"latency_warn_ms"`
	LatencyCritMs   float64  `json:"latency_crit_ms"`
	LossWarnPct     float64  `json:"loss_warn_pct"`
	AlertNewDevices bool     `json:"alert_new_devices"`
	CustomTargets   []string `json:"custom_targets"`
}

// Alert represents a detected problem or anomaly on a device or port.
type Alert struct {
	ID         string    `json:"id"`
	Severity   string    `json:"severity"` // "critical", "warning", "info"
	Category   string    `json:"category"` // "rogue_device", "mac_change", "ip_conflict", "device_offline", "flapping", "latency", "packet_loss", "risky_port", "port_changed", "port_down"
	DeviceIP   string    `json:"device_ip"`
	DeviceMAC  string    `json:"device_mac,omitempty"`
	Title      string    `json:"title"`
	Detail     string    `json:"detail"`
	Port       int       `json:"port,omitempty"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	Acked      bool      `json:"acked"`
	Occurrence int       `json:"occurrence"`
}

// MonitoredDevice tracks health, port state, baseline, and problem score for one host.
type MonitoredDevice struct {
	IP            string   `json:"ip"`
	MAC           string   `json:"mac"`
	Vendor        string   `json:"vendor"`
	Hostname      string   `json:"hostname"`
	IsGateway     bool     `json:"is_gateway"`
	IsLocalHost   bool     `json:"is_local_host"`
	IsKnown       bool     `json:"is_known"`
	Online        bool     `json:"online"`
	LastSeen      string   `json:"last_seen"`
	FirstSeen     string   `json:"first_seen"`
	LastRTTMs     float64  `json:"last_rtt_ms"`
	AvgRTTMs      float64  `json:"avg_rtt_ms"`
	LossPct       float64  `json:"loss_pct"`
	ChecksTotal   int      `json:"checks_total"`
	ChecksFailed  int      `json:"checks_failed"`
	FlapCount     int      `json:"flap_count"`
	OpenPorts     []int    `json:"open_ports"`
	BaselinePorts []int    `json:"baseline_ports"`
	RiskyOpen     []int    `json:"risky_open"`
	NewPorts      []int    `json:"new_ports"`
	MissingPorts  []int    `json:"missing_ports"`
	ProblemScore  int      `json:"problem_score"` // 0 (clean) - 100 (severe)
	Status        string   `json:"status"`        // "healthy", "warning", "critical", "offline"
	Reasons       []string `json:"reasons"`
}

// Snapshot is the complete real-time state of the continuous monitor.
type Snapshot struct {
	Running        bool              `json:"running"`
	Config         Config            `json:"config"`
	CycleCount     int               `json:"cycle_count"`
	LastScanAt     string            `json:"last_scan_at,omitempty"`
	LastDurationMs int64             `json:"last_duration_ms"`
	NextScanInSec  int               `json:"next_scan_in_sec"`
	TotalDevices   int               `json:"total_devices"`
	OnlineDevices  int               `json:"online_devices"`
	ProblemDevices int               `json:"problem_devices"`
	CriticalAlerts int               `json:"critical_alerts"`
	WarningAlerts  int               `json:"warning_alerts"`
	Devices        []MonitoredDevice `json:"devices"`
	Alerts         []Alert           `json:"alerts"`
}

type internalDev struct {
	dev      MonitoredDevice
	rttHist  []float64
	failHist []bool
}

// Service runs background network & port monitoring to detect problematic devices.
type Service struct {
	mu           sync.RWMutex
	cfg          Config
	running      bool
	cancel       context.CancelFunc
	cycleCount   int
	lastScanAt   time.Time
	lastDurMs    int64
	devices      map[string]*internalDev
	macToIP      map[string]string
	alerts       []Alert
	alertIndex   map[string]int
	baselineInit bool
	subscribers  map[chan Snapshot]struct{}
	seq          int64
}

// New creates a monitor service with sensible technician defaults.
func New(defaultCIDR string) *Service {
	if defaultCIDR == "" {
		defaultCIDR = "192.168.1.0/24"
	}
	return &Service{
		cfg: Config{
			Enabled:         false,
			CIDR:            defaultCIDR,
			IntervalSec:     20,
			WatchPorts:      []int{21, 22, 23, 53, 80, 135, 139, 443, 445, 1433, 3306, 3389, 5060, 5432, 5900, 6379, 8080, 8443},
			CriticalPorts:   []int{53, 80, 443, 22},
			LatencyWarnMs:   100,
			LatencyCritMs:   250,
			LossWarnPct:     15,
			AlertNewDevices: true,
			CustomTargets:   []string{},
		},
		devices:     map[string]*internalDev{},
		macToIP:     map[string]string{},
		alertIndex:  map[string]int{},
		subscribers: map[chan Snapshot]struct{}{},
	}
}

// Start begins periodic background scanning & port watching.
func (s *Service) Start(cfg *Config) Snapshot {
	s.mu.Lock()
	if cfg != nil {
		s.applyConfigLocked(*cfg)
	}
	if s.running {
		snap := s.snapshotLocked()
		s.mu.Unlock()
		return snap
	}
	s.cfg.Enabled = true
	s.running = true
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.mu.Unlock()

	go s.loop(ctx)
	return s.Snapshot()
}

// Stop halts background monitoring while preserving collected history & alerts.
func (s *Service) Stop() Snapshot {
	s.mu.Lock()
	s.cfg.Enabled = false
	s.running = false
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	snap := s.snapshotLocked()
	s.mu.Unlock()
	s.broadcast(snap)
	return snap
}

// UpdateConfig adjusts watch targets, ports, thresholds, or interval.
func (s *Service) UpdateConfig(cfg Config) Snapshot {
	s.mu.Lock()
	s.applyConfigLocked(cfg)
	snap := s.snapshotLocked()
	s.mu.Unlock()
	s.broadcast(snap)
	return snap
}

func (s *Service) applyConfigLocked(cfg Config) {
	if strings.TrimSpace(cfg.CIDR) != "" {
		s.cfg.CIDR = strings.TrimSpace(cfg.CIDR)
	}
	if cfg.IntervalSec >= 5 && cfg.IntervalSec <= 600 {
		s.cfg.IntervalSec = cfg.IntervalSec
	}
	if len(cfg.WatchPorts) > 0 {
		s.cfg.WatchPorts = dedupePorts(cfg.WatchPorts)
	}
	if cfg.CriticalPorts != nil {
		s.cfg.CriticalPorts = dedupePorts(cfg.CriticalPorts)
	}
	if cfg.LatencyWarnMs > 0 {
		s.cfg.LatencyWarnMs = cfg.LatencyWarnMs
	}
	if cfg.LatencyCritMs > 0 {
		s.cfg.LatencyCritMs = cfg.LatencyCritMs
	}
	if cfg.LossWarnPct >= 0 && cfg.LossWarnPct <= 100 {
		s.cfg.LossWarnPct = cfg.LossWarnPct
	}
	s.cfg.AlertNewDevices = cfg.AlertNewDevices
	if cfg.CustomTargets != nil {
		var clean []string
		for _, t := range cfg.CustomTargets {
			t = strings.TrimSpace(t)
			if t != "" {
				clean = append(clean, t)
			}
		}
		s.cfg.CustomTargets = clean
	}
}

// RunOnce executes a single monitoring cycle synchronously.
func (s *Service) RunOnce(ctx context.Context) Snapshot {
	s.runCycle(ctx)
	return s.Snapshot()
}

// AcceptBaseline marks all currently seen devices and their open ports as trusted baseline.
func (s *Service) AcceptBaseline() Snapshot {
	s.mu.Lock()
	for _, id := range s.devices {
		id.dev.IsKnown = true
		id.dev.BaselinePorts = append([]int(nil), id.dev.OpenPorts...)
		id.dev.NewPorts = nil
		id.dev.MissingPorts = nil
		id.dev.FlapCount = 0
		s.scoreDeviceLocked(id)
	}
	s.baselineInit = true
	snap := s.snapshotLocked()
	s.mu.Unlock()
	s.broadcast(snap)
	return snap
}

// AckAlert acknowledges a specific alert by ID.
func (s *Service) AckAlert(id string) Snapshot {
	s.mu.Lock()
	for i := range s.alerts {
		if s.alerts[i].ID == id || id == "all" {
			s.alerts[i].Acked = true
		}
	}
	snap := s.snapshotLocked()
	s.mu.Unlock()
	s.broadcast(snap)
	return snap
}

// ClearAlerts removes acknowledged alerts (or all if all==true).
func (s *Service) ClearAlerts(all bool) Snapshot {
	s.mu.Lock()
	if all {
		s.alerts = nil
		s.alertIndex = map[string]int{}
	} else {
		var kept []Alert
		idx := map[string]int{}
		for _, a := range s.alerts {
			if !a.Acked {
				key := alertKey(a.Category, a.DeviceIP, a.Port)
				idx[key] = len(kept)
				kept = append(kept, a)
			}
		}
		s.alerts = kept
		s.alertIndex = idx
	}
	snap := s.snapshotLocked()
	s.mu.Unlock()
	s.broadcast(snap)
	return snap
}

// Subscribe registers a channel receiving live Snapshot updates.
func (s *Service) Subscribe() (chan Snapshot, func()) {
	ch := make(chan Snapshot, 4)
	s.mu.Lock()
	s.subscribers[ch] = struct{}{}
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		delete(s.subscribers, ch)
		close(ch)
		s.mu.Unlock()
	}
}

// Snapshot returns the latest monitor state sorted with highest-problem devices first.
func (s *Service) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snapshotLocked()
}

func (s *Service) snapshotLocked() Snapshot {
	snap := Snapshot{
		Running:        s.running,
		Config:         s.cfg,
		CycleCount:     s.cycleCount,
		LastDurationMs: s.lastDurMs,
		Devices:        make([]MonitoredDevice, 0, len(s.devices)),
		Alerts:         make([]Alert, len(s.alerts)),
	}
	if !s.lastScanAt.IsZero() {
		snap.LastScanAt = s.lastScanAt.UTC().Format(time.RFC3339)
		if s.running {
			next := int(time.Until(s.lastScanAt.Add(time.Duration(s.cfg.IntervalSec) * time.Second)).Seconds())
			if next < 0 {
				next = 0
			}
			snap.NextScanInSec = next
		}
	}
	copy(snap.Alerts, s.alerts)
	sort.Slice(snap.Alerts, func(i, j int) bool {
		if snap.Alerts[i].Acked != snap.Alerts[j].Acked {
			return !snap.Alerts[i].Acked
		}
		if sevRank(snap.Alerts[i].Severity) != sevRank(snap.Alerts[j].Severity) {
			return sevRank(snap.Alerts[i].Severity) > sevRank(snap.Alerts[j].Severity)
		}
		return snap.Alerts[i].LastSeen.After(snap.Alerts[j].LastSeen)
	})

	for _, a := range snap.Alerts {
		if a.Acked {
			continue
		}
		if a.Severity == "critical" {
			snap.CriticalAlerts++
		} else if a.Severity == "warning" {
			snap.WarningAlerts++
		}
	}

	for _, id := range s.devices {
		d := id.dev
		snap.TotalDevices++
		if d.Online {
			snap.OnlineDevices++
		}
		if d.ProblemScore > 0 || d.Status == "warning" || d.Status == "critical" || d.Status == "offline" {
			snap.ProblemDevices++
		}
		snap.Devices = append(snap.Devices, d)
	}
	sort.Slice(snap.Devices, func(i, j int) bool {
		if snap.Devices[i].ProblemScore != snap.Devices[j].ProblemScore {
			return snap.Devices[i].ProblemScore > snap.Devices[j].ProblemScore
		}
		if snap.Devices[i].Online != snap.Devices[j].Online {
			return !snap.Devices[i].Online
		}
		return snap.Devices[i].IP < snap.Devices[j].IP
	})
	return snap
}

func (s *Service) loop(ctx context.Context) {
	s.runCycle(ctx)
	for {
		s.mu.RLock()
		interval := time.Duration(s.cfg.IntervalSec) * time.Second
		s.mu.RUnlock()
		if interval < 5*time.Second {
			interval = 5 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
			s.runCycle(ctx)
		}
	}
}

func (s *Service) runCycle(ctx context.Context) {
	start := time.Now()
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	ni := netinfo.Collect(ctx, false)
	cidr := cfg.CIDR
	if cidr == "" {
		cidr = netinfo.PrimaryCIDR(ni)
	}

	scanRes, _ := scanner.Scan(ctx, model.ScanRequest{
		CIDR:       cidr,
		TimeoutMs:  300,
		QuickPorts: false,
		ResolveDNS: true,
	}, ni.Gateway)

	// Build map of currently discovered hosts + custom watched targets.
	seenNow := map[string]model.DiscoveredDevice{}
	for _, d := range scanRes.Devices {
		seenNow[d.IP] = d
	}
	for _, t := range cfg.CustomTargets {
		if _, exists := seenNow[t]; exists {
			continue
		}
		p := diag.PingOnce(ctx, t, 1, 800*time.Millisecond)
		if p.Success {
			seenNow[t] = model.DiscoveredDevice{
				IP:           t,
				Vendor:       "Custom Target",
				Hostname:     t,
				Alive:        true,
				Method:       p.Method,
				RTTMs:        p.RTTMs,
				IsGateway:    t == ni.Gateway,
				DiscoveredAt: time.Now().UTC().Format(time.RFC3339),
			}
		}
	}

	// Scan configured WatchPorts on each live host (capped to keep cycles snappy).
	portsSpec := intsToCSV(cfg.WatchPorts)
	openByIP := map[string][]int{}
	scannedCount := 0
	for ip := range seenNow {
		if ctx.Err() != nil || scannedCount >= 32 {
			break
		}
		scannedCount++
		pr, err := portscan.Scan(ctx, model.PortScanRequest{
			Target:      ip,
			Ports:       portsSpec,
			TimeoutMs:   220,
			GrabBanners: false,
		})
		if err != nil {
			continue
		}
		var opens []int
		for _, r := range pr.Results {
			if r.State == "open" {
				opens = append(opens, r.Port)
			}
		}
		sort.Ints(opens)
		openByIP[ip] = opens
	}

	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)

	s.mu.Lock()
	isFirstBaseline := !s.baselineInit
	s.cycleCount++
	s.lastScanAt = now

	// Update or add currently visible devices.
	for ip, disc := range seenNow {
		id, exists := s.devices[ip]
		opens := openByIP[ip]
		if !exists {
			dev := MonitoredDevice{
				IP:            ip,
				MAC:           disc.MAC,
				Vendor:        disc.Vendor,
				Hostname:      disc.Hostname,
				IsGateway:     disc.IsGateway,
				IsLocalHost:   disc.IsLocalHost,
				IsKnown:       isFirstBaseline,
				Online:        true,
				FirstSeen:     nowStr,
				LastSeen:      nowStr,
				LastRTTMs:     disc.RTTMs,
				AvgRTTMs:      disc.RTTMs,
				ChecksTotal:   1,
				OpenPorts:     opens,
				BaselinePorts: append([]int(nil), opens...),
			}
			id = &internalDev{dev: dev}
			if disc.RTTMs > 0 {
				id.rttHist = append(id.rttHist, disc.RTTMs)
			}
			id.failHist = append(id.failHist, false)
			s.devices[ip] = id

			if !isFirstBaseline && cfg.AlertNewDevices {
				s.raiseAlertLocked("warning", "rogue_device", ip, disc.MAC, 0,
					"New / Unrecognized Device Detected",
					fmt.Sprintf("Host %s (%s, MAC %s) appeared on %s.", ip, nonEmpty(disc.Vendor, "Unknown"), nonEmpty(disc.MAC, "N/A"), cidr), now)
			}
		} else {
			wasOnline := id.dev.Online
			oldMAC := id.dev.MAC
			id.dev.Online = true
			id.dev.LastSeen = nowStr
			id.dev.ChecksTotal++
			id.dev.LastRTTMs = disc.RTTMs
			if disc.Hostname != "" {
				id.dev.Hostname = disc.Hostname
			}
			if disc.Vendor != "" && disc.Vendor != "Unknown Vendor" {
				id.dev.Vendor = disc.Vendor
			}
			if !wasOnline {
				id.dev.FlapCount++
				if id.dev.FlapCount >= 2 {
					s.raiseAlertLocked("warning", "flapping", ip, id.dev.MAC, 0,
						"Device Connection Flapping",
						fmt.Sprintf("%s changed online/offline state %d times.", ip, id.dev.FlapCount), now)
				}
			}
			// Detect MAC address change on same IP (possible ARP spoof / IP conflict / DHCP reuse).
			if oldMAC != "" && disc.MAC != "" && !strings.EqualFold(oldMAC, disc.MAC) {
				s.raiseAlertLocked("critical", "mac_change", ip, disc.MAC, 0,
					"Possible IP Conflict / MAC Spoofing",
					fmt.Sprintf("IP %s changed MAC from %s to %s.", ip, oldMAC, disc.MAC), now)
			}
			if disc.MAC != "" {
				id.dev.MAC = disc.MAC
			}
			// History tracking.
			if disc.RTTMs > 0 {
				id.rttHist = appendTrim(id.rttHist, disc.RTTMs, 20)
				id.dev.AvgRTTMs = avg(id.rttHist)
			}
			id.failHist = appendTrimBool(id.failHist, false, 20)
			id.dev.LossPct = failPct(id.failHist)

			// Port diff detection.
			if opens != nil {
				id.dev.OpenPorts = opens
				if isFirstBaseline {
					id.dev.BaselinePorts = append([]int(nil), opens...)
				} else {
					id.dev.NewPorts = diffPorts(opens, id.dev.BaselinePorts)
					id.dev.MissingPorts = diffPorts(id.dev.BaselinePorts, opens)
					for _, p := range id.dev.NewPorts {
						sev := "warning"
						if _, risky := RiskyPorts[p]; risky {
							sev = "critical"
						}
						s.raiseAlertLocked(sev, "port_changed", ip, id.dev.MAC, p,
							fmt.Sprintf("New Open Port TCP/%d (%s)", p, portscan.ServiceName(p)),
							fmt.Sprintf("Host %s unexpectedly opened TCP/%d after baseline.", ip, p), now)
					}
					for _, p := range id.dev.MissingPorts {
						if containsInt(cfg.CriticalPorts, p) {
							s.raiseAlertLocked("critical", "port_down", ip, id.dev.MAC, p,
								fmt.Sprintf("Critical Service Down: TCP/%d (%s)", p, portscan.ServiceName(p)),
								fmt.Sprintf("Baseline port TCP/%d on %s is no longer responding.", p, ip), now)
						}
					}
				}
			}
		}

		// Check duplicate MAC claiming multiple IPs.
		if id.dev.MAC != "" && !id.dev.IsLocalHost {
			macKey := strings.ToUpper(id.dev.MAC)
			if prevIP, ok := s.macToIP[macKey]; ok && prevIP != ip {
				if prevDev, exists := s.devices[prevIP]; exists && prevDev.dev.Online {
					s.raiseAlertLocked("warning", "ip_conflict", ip, macKey, 0,
						"Duplicate MAC Across Multiple IPs",
						fmt.Sprintf("MAC %s is active on both %s and %s (proxy ARP, VM, or rogue bridge).", macKey, prevIP, ip), now)
				}
			}
			s.macToIP[macKey] = ip
		}

		// Check risky exposed ports.
		var risky []int
		for _, p := range id.dev.OpenPorts {
			if desc, bad := RiskyPorts[p]; bad {
				risky = append(risky, p)
				if id.dev.IsKnown || !isFirstBaseline {
					sev := "warning"
					if p == 23 || p == 21 || p == 5900 || p == 6379 {
						sev = "critical"
					}
					s.raiseAlertLocked(sev, "risky_port", ip, id.dev.MAC, p,
						fmt.Sprintf("Risky Exposed Port TCP/%d (%s)", p, portscan.ServiceName(p)),
						fmt.Sprintf("Host %s exposes TCP/%d — %s.", ip, p, desc), now)
				}
			}
		}
		id.dev.RiskyOpen = risky

		// Check latency & packet loss anomalies.
		if id.dev.LastRTTMs >= cfg.LatencyCritMs {
			s.raiseAlertLocked("critical", "latency", ip, id.dev.MAC, 0,
				fmt.Sprintf("Critical Latency on %s (%.1f ms)", ip, id.dev.LastRTTMs),
				fmt.Sprintf("RTT %.1f ms exceeds critical threshold (%.0f ms).", id.dev.LastRTTMs, cfg.LatencyCritMs), now)
		} else if id.dev.LastRTTMs >= cfg.LatencyWarnMs {
			s.raiseAlertLocked("warning", "latency", ip, id.dev.MAC, 0,
				fmt.Sprintf("Elevated Latency on %s (%.1f ms)", ip, id.dev.LastRTTMs),
				fmt.Sprintf("RTT %.1f ms exceeds warning threshold (%.0f ms).", id.dev.LastRTTMs, cfg.LatencyWarnMs), now)
		}
		if id.dev.ChecksTotal >= 3 && id.dev.LossPct >= cfg.LossWarnPct && cfg.LossWarnPct > 0 {
			s.raiseAlertLocked("warning", "packet_loss", ip, id.dev.MAC, 0,
				fmt.Sprintf("Packet Loss / Drops on %s (%.0f%%)", ip, id.dev.LossPct),
				fmt.Sprintf("Missed %.0f%% of recent availability checks.", id.dev.LossPct), now)
		}

		s.scoreDeviceLocked(id)
	}

	// Mark missing previously seen devices offline.
	for ip, id := range s.devices {
		if _, ok := seenNow[ip]; ok {
			continue
		}
		wasOnline := id.dev.Online
		id.dev.Online = false
		id.dev.ChecksTotal++
		id.dev.ChecksFailed++
		id.failHist = appendTrimBool(id.failHist, true, 20)
		id.dev.LossPct = failPct(id.failHist)
		if wasOnline {
			id.dev.FlapCount++
			sev := "warning"
			title := "Device Went Offline"
			if id.dev.IsGateway {
				sev = "critical"
				title = "Default Gateway Unreachable"
			}
			s.raiseAlertLocked(sev, "device_offline", ip, id.dev.MAC, 0,
				title, fmt.Sprintf("Host %s (%s) stopped responding during monitor sweep.", ip, nonEmpty(id.dev.Hostname, id.dev.Vendor)), now)
		}
		s.scoreDeviceLocked(id)
	}

	if isFirstBaseline && len(s.devices) > 0 {
		s.baselineInit = true
	}
	s.lastDurMs = time.Since(start).Milliseconds()
	snap := s.snapshotLocked()
	s.mu.Unlock()

	s.broadcast(snap)
}

func (s *Service) scoreDeviceLocked(id *internalDev) {
	d := &id.dev
	score := 0
	var reasons []string

	if !d.Online {
		if d.IsGateway {
			score += 65
			reasons = append(reasons, "Gateway offline")
		} else {
			score += 30
			reasons = append(reasons, "Device offline")
		}
	}
	if !d.IsKnown {
		score += 25
		reasons = append(reasons, "New / unbaselined device")
	}
	if d.FlapCount >= 2 {
		score += 20
		reasons = append(reasons, fmt.Sprintf("Flapping (%dx state changes)", d.FlapCount))
	}
	if d.LastRTTMs >= s.cfg.LatencyCritMs {
		score += 30
		reasons = append(reasons, fmt.Sprintf("Critical latency (%.0f ms)", d.LastRTTMs))
	} else if d.LastRTTMs >= s.cfg.LatencyWarnMs {
		score += 15
		reasons = append(reasons, fmt.Sprintf("High latency (%.0f ms)", d.LastRTTMs))
	}
	if d.ChecksTotal >= 3 && d.LossPct >= s.cfg.LossWarnPct && s.cfg.LossWarnPct > 0 {
		score += 20
		reasons = append(reasons, fmt.Sprintf("%.0f%% drop rate", d.LossPct))
	}
	for _, p := range d.RiskyOpen {
		if p == 23 || p == 21 || p == 5900 || p == 6379 {
			score += 25
			reasons = append(reasons, fmt.Sprintf("Critical risky port %d", p))
		} else {
			score += 10
			reasons = append(reasons, fmt.Sprintf("Exposed port %d", p))
		}
	}
	if len(d.NewPorts) > 0 {
		score += 15
		reasons = append(reasons, fmt.Sprintf("%d new unexpected port(s)", len(d.NewPorts)))
	}
	if len(d.MissingPorts) > 0 {
		for _, p := range d.MissingPorts {
			if containsInt(s.cfg.CriticalPorts, p) {
				score += 25
				reasons = append(reasons, fmt.Sprintf("Critical port %d down", p))
			}
		}
	}
	// Boost score if active unacked MAC/IP conflict exists.
	for _, a := range s.alerts {
		if !a.Acked && a.DeviceIP == d.IP && (a.Category == "mac_change" || a.Category == "ip_conflict") {
			score += 40
			reasons = append(reasons, a.Title)
			break
		}
	}

	if score > 100 {
		score = 100
	}
	d.ProblemScore = score
	d.Reasons = reasons

	switch {
	case score >= 50:
		d.Status = "critical"
	case score >= 20:
		d.Status = "warning"
	case !d.Online:
		d.Status = "offline"
	default:
		d.Status = "healthy"
	}
}

func (s *Service) raiseAlertLocked(severity, category, ip, mac string, port int, title, detail string, now time.Time) {
	key := alertKey(category, ip, port)
	if idx, exists := s.alertIndex[key]; exists && idx < len(s.alerts) {
		a := &s.alerts[idx]
		a.LastSeen = now
		a.Occurrence++
		a.Detail = detail
		a.Severity = severity
		return
	}
	s.seq++
	a := Alert{
		ID:         fmt.Sprintf("alert-%d", s.seq),
		Severity:   severity,
		Category:   category,
		DeviceIP:   ip,
		DeviceMAC:  mac,
		Title:      title,
		Detail:     detail,
		Port:       port,
		FirstSeen:  now,
		LastSeen:   now,
		Occurrence: 1,
	}
	if len(s.alerts) >= 200 {
		s.alerts = s.alerts[1:]
		s.alertIndex = map[string]int{}
		for i, item := range s.alerts {
			s.alertIndex[alertKey(item.Category, item.DeviceIP, item.Port)] = i
		}
	}
	s.alertIndex[key] = len(s.alerts)
	s.alerts = append(s.alerts, a)
}

func (s *Service) broadcast(snap Snapshot) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subscribers {
		select {
		case ch <- snap:
		default:
		}
	}
}

func alertKey(cat, ip string, port int) string {
	return fmt.Sprintf("%s|%s|%d", cat, ip, port)
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 3
	case "warning":
		return 2
	default:
		return 1
	}
}

func dedupePorts(ports []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, p := range ports {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

func diffPorts(a, b []int) []int {
	bm := map[int]bool{}
	for _, p := range b {
		bm[p] = true
	}
	var diff []int
	for _, p := range a {
		if !bm[p] {
			diff = append(diff, p)
		}
	}
	return diff
}

func containsInt(slice []int, v int) bool {
	for _, x := range slice {
		if x == v {
			return true
		}
	}
	return false
}

func intsToCSV(vals []int) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = fmt.Sprintf("%d", v)
	}
	return strings.Join(parts, ",")
}

func appendTrim(s []float64, v float64, max int) []float64 {
	s = append(s, v)
	if len(s) > max {
		return s[len(s)-max:]
	}
	return s
}

func appendTrimBool(s []bool, v bool, max int) []bool {
	s = append(s, v)
	if len(s) > max {
		return s[len(s)-max:]
	}
	return s
}

func avg(s []float64) float64 {
	if len(s) == 0 {
		return 0
	}
	sum := 0.0
	for _, v := range s {
		sum += v
	}
	return float64(int((sum/float64(len(s)))*100+0.5)) / 100
}

func failPct(s []bool) float64 {
	if len(s) == 0 {
		return 0
	}
	f := 0
	for _, b := range s {
		if b {
			f++
		}
	}
	return float64(int((float64(f)/float64(len(s))*100)*10+0.5)) / 10
}

func nonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
