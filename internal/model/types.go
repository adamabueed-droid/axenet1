package model

import "time"

// PlatformInfo describes the running AXENET node and host environment.
type PlatformInfo struct {
	AppName    string `json:"app_name"`
	Version    string `json:"version"`
	Tagline    string `json:"tagline"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	Hostname   string `json:"hostname"`
	GoVersion  string `json:"go_version"`
	StartedAt  string `json:"started_at"`
	UptimeSec  int64  `json:"uptime_sec"`
	ListenAddr string `json:"listen_addr"`
}

// AdapterInfo represents a local network interface.
type AdapterInfo struct {
	Name      string   `json:"name"`
	Index     int      `json:"index"`
	MAC       string   `json:"mac"`
	MTU       int      `json:"mtu"`
	Flags     []string `json:"flags"`
	IsUp      bool     `json:"is_up"`
	IsLoop    bool     `json:"is_loopback"`
	IPv4      []string `json:"ipv4"`
	IPv6      []string `json:"ipv6"`
	CIDRs     []string `json:"cidrs"`
	IsVirtual bool     `json:"is_virtual"`
}

// NetworkInfo aggregates local network configuration and public IP info.
type NetworkInfo struct {
	Timestamp      string        `json:"timestamp"`
	Hostname       string        `json:"hostname"`
	LocalIP        string        `json:"local_ip,omitempty"`
	ConnectionType string        `json:"connection_type,omitempty"`
	WifiSSID       string        `json:"wifi_ssid,omitempty"`
	WifiRSSI       int           `json:"wifi_rssi,omitempty"`
	WifiLinkMbps   int           `json:"wifi_link_mbps,omitempty"`
	Gateway        string        `json:"gateway"`
	Subnet         string        `json:"subnet"`
	DHCPServer     string        `json:"dhcp_server"`
	DNSServers     []string      `json:"dns_servers"`
	PublicIP       string        `json:"public_ip"`
	PublicISP      string        `json:"public_isp,omitempty"`
	PublicLoc      string        `json:"public_location,omitempty"`
	Adapters       []AdapterInfo `json:"adapters"`
	Source         string        `json:"source,omitempty"`
	Warnings       []string      `json:"warnings,omitempty"`
}

// DiscoveredDevice represents a host found on the local subnet.
type DiscoveredDevice struct {
	IP           string  `json:"ip"`
	MAC          string  `json:"mac"`
	Vendor       string  `json:"vendor"`
	Hostname     string  `json:"hostname"`
	Alive        bool    `json:"alive"`
	Method       string  `json:"method"`
	RTTMs        float64 `json:"rtt_ms"`
	OpenPorts    []int   `json:"open_ports,omitempty"`
	IsGateway    bool    `json:"is_gateway,omitempty"`
	IsLocalHost  bool    `json:"is_local_host,omitempty"`
	DiscoveredAt string  `json:"discovered_at"`
}

// ScanRequest configures a subnet discovery scan.
type ScanRequest struct {
	CIDR       string `json:"cidr"`
	TimeoutMs  int    `json:"timeout_ms"`
	QuickPorts bool   `json:"quick_ports"`
	ResolveDNS bool   `json:"resolve_dns"`
}

// ScanResult holds the output of a network scan.
type ScanResult struct {
	ID         string             `json:"id"`
	CIDR       string             `json:"cidr"`
	StartedAt  string             `json:"started_at"`
	DurationMs int64              `json:"duration_ms"`
	TotalIPs   int                `json:"total_ips"`
	AliveCount int                `json:"alive_count"`
	Devices    []DiscoveredDevice `json:"devices"`
	Notes      []string           `json:"notes,omitempty"`
}

// PingSample is one probe measurement.
type PingSample struct {
	Seq       int     `json:"seq"`
	Target    string  `json:"target"`
	Resolved  string  `json:"resolved,omitempty"`
	Success   bool    `json:"success"`
	RTTMs     float64 `json:"rtt_ms"`
	Method    string  `json:"method"`
	TTL       int     `json:"ttl,omitempty"`
	Error     string  `json:"error,omitempty"`
	Timestamp string  `json:"timestamp"`
}

// PingSummary summarizes a ping batch or session.
type PingSummary struct {
	Target     string       `json:"target"`
	Resolved   string       `json:"resolved,omitempty"`
	Sent       int          `json:"sent"`
	Received   int          `json:"received"`
	LossPct    float64      `json:"loss_pct"`
	MinMs      float64      `json:"min_ms"`
	AvgMs      float64      `json:"avg_ms"`
	MaxMs      float64      `json:"max_ms"`
	JitterMs   float64      `json:"jitter_ms"`
	Method     string       `json:"method"`
	Samples    []PingSample `json:"samples"`
	StartedAt  string       `json:"started_at"`
	DurationMs int64        `json:"duration_ms"`
}

// TraceHop represents one hop in traceroute or MTR.
type TraceHop struct {
	Hop      int     `json:"hop"`
	IP       string  `json:"ip"`
	Hostname string  `json:"hostname,omitempty"`
	Sent     int     `json:"sent"`
	Received int     `json:"received"`
	LossPct  float64 `json:"loss_pct"`
	LastMs   float64 `json:"last_ms"`
	AvgMs    float64 `json:"avg_ms"`
	BestMs   float64 `json:"best_ms"`
	WorstMs  float64 `json:"worst_ms"`
	StDevMs  float64 `json:"stdev_ms"`
	RawLine  string  `json:"raw,omitempty"`
}

// TraceResult represents a traceroute or MTR report.
type TraceResult struct {
	Mode       string     `json:"mode"` // "traceroute" or "mtr"
	Target     string     `json:"target"`
	Resolved   string     `json:"resolved,omitempty"`
	Hops       []TraceHop `json:"hops"`
	StartedAt  string     `json:"started_at"`
	DurationMs int64      `json:"duration_ms"`
	Method     string     `json:"method"`
	Notes      []string   `json:"notes,omitempty"`
}

// PortResult describes a single TCP port probe.
type PortResult struct {
	Port     int     `json:"port"`
	Protocol string  `json:"protocol"`
	State    string  `json:"state"` // "open", "closed", "filtered"
	Service  string  `json:"service"`
	Banner   string  `json:"banner,omitempty"`
	RTTMs    float64 `json:"rtt_ms"`
	Risk     string  `json:"risk,omitempty"` // "info", "low", "medium", "high"
}

// PortScanRequest configures a TCP port scan.
type PortScanRequest struct {
	Target      string `json:"target"`
	Ports       string `json:"ports"` // e.g. "22,80,443" or "1-1024" or "common"
	TimeoutMs   int    `json:"timeout_ms"`
	GrabBanners bool   `json:"grab_banners"`
}

// PortScanResult aggregates TCP port scan results.
type PortScanResult struct {
	Target      string       `json:"target"`
	Resolved    string       `json:"resolved"`
	PortsSpec   string       `json:"ports_spec"`
	Scanned     int          `json:"scanned"`
	OpenCount   int          `json:"open_count"`
	Results     []PortResult `json:"results"`
	StartedAt   string       `json:"started_at"`
	DurationMs  int64        `json:"duration_ms"`
}

// DNSRecord represents a parsed DNS answer.
type DNSRecord struct {
	Type     string `json:"type"`
	Name     string `json:"name"`
	Value    string `json:"value"`
	Priority int    `json:"priority,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// EmailAuthCheck represents SPF/DKIM/DMARC evaluation.
type EmailAuthCheck struct {
	Status  string   `json:"status"` // "pass", "warn", "fail", "missing"
	Record  string   `json:"record,omitempty"`
	Summary string   `json:"summary"`
	Issues  []string `json:"issues,omitempty"`
}

// DNSResult holds full DNS & email authentication diagnostics.
type DNSResult struct {
	Query      string                    `json:"query"`
	Resolver   string                    `json:"resolver"`
	LatencyMs  float64                   `json:"latency_ms"`
	Records    []DNSRecord               `json:"records"`
	ReversePTR []string                  `json:"reverse_ptr,omitempty"`
	SPF        EmailAuthCheck            `json:"spf"`
	DMARC      EmailAuthCheck            `json:"dmarc"`
	DKIM       map[string]EmailAuthCheck `json:"dkim"`
	Notes      []string                  `json:"notes,omitempty"`
	StartedAt  string                    `json:"started_at"`
}

// SpeedTestRequest configures a speed test run.
type SpeedTestRequest struct {
	Mode       string `json:"mode"` // "auto", "internet", "loopback"
	ServerURL  string `json:"server_url,omitempty"`
	PayloadMB  int    `json:"payload_mb,omitempty"`
	PingTarget string `json:"ping_target,omitempty"`
}

// SpeedTestResult reports throughput and latency metrics.
type SpeedTestResult struct {
	Mode           string  `json:"mode"`
	Server         string  `json:"server"`
	DownloadMbps   float64 `json:"download_mbps"`
	UploadMbps     float64 `json:"upload_mbps"`
	LatencyMs      float64 `json:"latency_ms"`
	MinLatencyMs   float64 `json:"min_latency_ms"`
	MaxLatencyMs   float64 `json:"max_latency_ms"`
	JitterMs       float64 `json:"jitter_ms"`
	DownloadedByte int64   `json:"downloaded_bytes"`
	UploadedByte   int64   `json:"uploaded_bytes"`
	QualityGrade   string  `json:"quality_grade"`
	StartedAt      string  `json:"started_at"`
	DurationMs     int64   `json:"duration_ms"`
	Notes          []string `json:"notes,omitempty"`
}

// VoIPRequest configures SIP / VoIP diagnostics.
type VoIPRequest struct {
	Server    string `json:"server"`
	Port      int    `json:"port"`
	Transport string `json:"transport"` // "udp", "tcp"
	Username  string `json:"username,omitempty"`
	Domain    string `json:"domain,omitempty"`
	Probes    int    `json:"probes"`
	TimeoutMs int    `json:"timeout_ms"`
}

// VoIPResult captures SIP signaling and RTP-style latency/jitter checks.
type VoIPResult struct {
	Server           string   `json:"server"`
	Port             int      `json:"port"`
	Transport        string   `json:"transport"`
	Reachable        bool     `json:"reachable"`
	SIPStatusCode    int      `json:"sip_status_code,omitempty"`
	SIPStatusText    string   `json:"sip_status_text,omitempty"`
	UserAgent        string   `json:"user_agent,omitempty"`
	AuthChallenge    string   `json:"auth_challenge,omitempty"`
	RegistrationHint string   `json:"registration_hint"`
	AvgRTTMs         float64  `json:"avg_rtt_ms"`
	MinRTTMs         float64  `json:"min_rtt_ms"`
	MaxRTTMs         float64  `json:"max_rtt_ms"`
	JitterMs         float64  `json:"jitter_ms"`
	PacketLossPct    float64  `json:"packet_loss_pct"`
	MOS              float64  `json:"estimated_mos"`
	NATWarnings      []string `json:"nat_warnings,omitempty"`
	RawResponse      string   `json:"raw_response,omitempty"`
	StartedAt        string   `json:"started_at"`
	DurationMs       int64    `json:"duration_ms"`
}

// RouteEntry represents an OS routing table entry.
type RouteEntry struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Netmask     string `json:"netmask,omitempty"`
	Interface   string `json:"interface"`
	Metric      string `json:"metric,omitempty"`
	Flags       string `json:"flags,omitempty"`
	IsDefault   bool   `json:"is_default,omitempty"`
}

// VPNStatus represents a detected VPN interface or tunnel indicator.
type VPNStatus struct {
	Detected   bool     `json:"detected"`
	Interfaces []string `json:"interfaces"`
	Indicators []string `json:"indicators"`
}

// EgressCheck tests whether a specific outbound port/service can escape the firewall.
type EgressCheck struct {
	Name      string  `json:"name"`
	Host      string  `json:"host"`
	Port      int     `json:"port"`
	Protocol  string  `json:"protocol"`
	Allowed   bool    `json:"allowed"`
	RTTMs     float64 `json:"rtt_ms"`
	Error     string  `json:"error,omitempty"`
}

// FirewallResult summarizes routing, VPN, egress, and local firewall checks.
type FirewallResult struct {
	StartedAt     string        `json:"started_at"`
	Routes        []RouteEntry  `json:"routes"`
	VPN           VPNStatus     `json:"vpn"`
	EgressChecks  []EgressCheck `json:"egress_checks"`
	FirewallState string        `json:"firewall_state"`
	RulesPreview  []string      `json:"rules_preview"`
	Issues        []string      `json:"issues,omitempty"`
}

// DiagnosticFinding is a structured AI/expert troubleshooting finding.
type DiagnosticFinding struct {
	Severity       string `json:"severity"` // "critical", "warning", "info", "ok"
	Category       string `json:"category"`
	Title          string `json:"title"`
	Evidence       string `json:"evidence"`
	Recommendation string `json:"recommendation"`
}

// AIRequest runs AI-assisted troubleshooting over collected session data and an optional question.
type AIRequest struct {
	Question    string `json:"question"`
	Provider    string `json:"provider,omitempty"` // "local", "openai", "gemini", "anthropic"
	APIKey      string `json:"api_key,omitempty"`
	Model       string `json:"model,omitempty"`
	Endpoint    string `json:"endpoint,omitempty"`
	TargetHint  string `json:"target_hint,omitempty"`
}

// AIResponse returns root-cause analysis, severity score, and concrete next steps.
type AIResponse struct {
	Engine       string              `json:"engine"`
	HealthScore  int                 `json:"health_score"` // 0-100
	Summary      string              `json:"summary"`
	Findings     []DiagnosticFinding `json:"findings"`
	NextSteps    []string            `json:"next_steps"`
	GeneratedAt  string              `json:"generated_at"`
	LLMUsed      bool                `json:"llm_used"`
	LLMError     string              `json:"llm_error,omitempty"`
}

// ReportItem records a completed diagnostic run in session history.
type ReportItem struct {
	ID        string    `json:"id"`
	Module    string    `json:"module"`
	Title     string    `json:"title"`
	Target    string    `json:"target,omitempty"`
	Status    string    `json:"status"` // "ok", "warn", "error"
	Summary   string    `json:"summary"`
	Timestamp time.Time `json:"timestamp"`
	Data      any       `json:"data"`
}

// ReportExport bundles all diagnostic items and metadata for customer/technician delivery.
type ReportExport struct {
	Title       string       `json:"title"`
	Customer    string       `json:"customer,omitempty"`
	Technician  string       `json:"technician,omitempty"`
	Notes       string       `json:"notes,omitempty"`
	GeneratedAt string       `json:"generated_at"`
	Platform    PlatformInfo `json:"platform"`
	Network     *NetworkInfo `json:"network,omitempty"`
	AIAnalysis  *AIResponse  `json:"ai_analysis,omitempty"`
	Items       []ReportItem `json:"items"`
}

// APIError is a standard JSON error envelope.
type APIError struct {
	Error string `json:"error"`
}
