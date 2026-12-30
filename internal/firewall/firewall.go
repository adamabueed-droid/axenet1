package firewall

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"axenet/internal/model"
)

var vpnNameHints = []string{"tun", "tap", "wg", "wireguard", "vpn", "tailscale", "zerotier", "nordlynx", "ppp", "utun", "ipsec", "openvpn", "cisco", "anyconnect", "forti", "globalprotect"}

// Diagnose inspects routes, VPN interfaces, outbound egress connectivity, and local firewall state.
func Diagnose(ctx context.Context) model.FirewallResult {
	res := model.FirewallResult{
		StartedAt:    time.Now().UTC().Format(time.RFC3339),
		Routes:       []model.RouteEntry{},
		EgressChecks: []model.EgressCheck{},
		RulesPreview: []string{},
	}

	if runtime.GOOS == "windows" {
		res.Routes = parseWindowsRoutes(ctx)
		res.FirewallState, res.RulesPreview = inspectWindowsFirewall(ctx)
	} else {
		res.Routes = parseUnixRoutes(ctx)
		res.FirewallState, res.RulesPreview = inspectUnixFirewall(ctx)
	}

	res.VPN = detectVPN(res.Routes)
	res.EgressChecks = runEgressChecks(ctx)

	// Identify common routing/firewall issues.
	hasDefault := false
	for _, r := range res.Routes {
		if r.IsDefault {
			hasDefault = true
			break
		}
	}
	if !hasDefault {
		res.Issues = append(res.Issues, "No default route (0.0.0.0/0) detected — outbound internet access may be unavailable.")
	}
	blocked := 0
	for _, ec := range res.EgressChecks {
		if !ec.Allowed {
			blocked++
		}
	}
	if blocked == len(res.EgressChecks) && len(res.EgressChecks) > 0 {
		res.Issues = append(res.Issues, "All outbound egress checks failed — verify firewall egress rules, proxy settings, or WAN connectivity.")
	} else if blocked > 0 {
		res.Issues = append(res.Issues, fmt.Sprintf("%d of %d outbound egress probes were blocked or timed out.", blocked, len(res.EgressChecks)))
	}
	return res
}

func detectVPN(routes []model.RouteEntry) model.VPNStatus {
	vs := model.VPNStatus{}
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 {
				continue
			}
			low := strings.ToLower(iface.Name)
			for _, h := range vpnNameHints {
				if strings.Contains(low, h) {
					vs.Detected = true
					vs.Interfaces = append(vs.Interfaces, iface.Name)
					vs.Indicators = append(vs.Indicators, fmt.Sprintf("Active tunnel/VPN interface %q detected", iface.Name))
					break
				}
			}
		}
	}
	for _, r := range routes {
		if r.IsDefault {
			low := strings.ToLower(r.Interface)
			for _, h := range vpnNameHints {
				if strings.Contains(low, h) {
					vs.Detected = true
					vs.Indicators = append(vs.Indicators, fmt.Sprintf("Default route traverses VPN interface %q", r.Interface))
					break
				}
			}
		}
	}
	return vs
}

func runEgressChecks(ctx context.Context) []model.EgressCheck {
	targets := []struct {
		name string
		host string
		port int
	}{
		{"HTTPS (Web/TLS)", "1.1.1.1", 443},
		{"DNS over TCP", "8.8.8.8", 53},
		{"HTTP (Web)", "1.1.1.1", 80},
		{"SSH Outbound", "github.com", 22},
		{"SMTP Submission", "smtp.gmail.com", 587},
		{"NTP / Time Check", "time.google.com", 443},
	}

	checks := make([]model.EgressCheck, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(idx int, name, host string, port int) {
			defer wg.Done()
			ec := model.EgressCheck{Name: name, Host: host, Port: port, Protocol: "TCP"}
			d := net.Dialer{Timeout: 1800 * time.Millisecond}
			t0 := time.Now()
			conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
			if err != nil {
				ec.Allowed = false
				ec.Error = err.Error()
			} else {
				conn.Close()
				ec.Allowed = true
				ec.RTTMs = float64(time.Since(t0).Microseconds()) / 1000.0
				ec.RTTMs = float64(int(ec.RTTMs*100+0.5)) / 100
			}
			checks[idx] = ec
		}(i, t.name, t.host, t.port)
	}
	wg.Wait()
	return checks
}

func parseUnixRoutes(ctx context.Context) []model.RouteEntry {
	var routes []model.RouteEntry
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(cctx, "ip", "route", "show").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			re := model.RouteEntry{
				Destination: fields[0],
				IsDefault:   fields[0] == "default" || fields[0] == "0.0.0.0/0",
			}
			for i := 1; i < len(fields)-1; i++ {
				switch fields[i] {
				case "via":
					re.Gateway = fields[i+1]
				case "dev":
					re.Interface = fields[i+1]
				case "metric":
					re.Metric = fields[i+1]
				}
			}
			routes = append(routes, re)
		}
		return routes
	}

	// Fallback to /proc/net/route
	if b, err := os.ReadFile("/proc/net/route"); err == nil {
		for i, line := range strings.Split(string(b), "\n") {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 8 {
				continue
			}
			dest := hexToIPv4(fields[1])
			gw := hexToIPv4(fields[2])
			mask := hexToIPv4(fields[7])
			routes = append(routes, model.RouteEntry{
				Destination: dest,
				Gateway:     gw,
				Netmask:     mask,
				Interface:   fields[0],
				Metric:      fields[6],
				IsDefault:   fields[1] == "00000000",
			})
		}
	}
	return routes
}

func parseWindowsRoutes(ctx context.Context) []model.RouteEntry {
	var routes []model.RouteEntry
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "route", "print", "-4").Output()
	if err != nil {
		return routes
	}
	inActive := false
	for _, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(raw)
		if strings.Contains(line, "Network Destination") {
			inActive = true
			continue
		}
		if inActive && (strings.HasPrefix(line, "===") || strings.HasPrefix(line, "Persistent Routes")) {
			break
		}
		if !inActive || line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 5 && strings.Count(fields[0], ".") == 3 {
			routes = append(routes, model.RouteEntry{
				Destination: fields[0],
				Netmask:     fields[1],
				Gateway:     fields[2],
				Interface:   fields[3],
				Metric:      fields[4],
				IsDefault:   fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0",
			})
		}
	}
	return routes
}

func inspectUnixFirewall(ctx context.Context) (string, []string) {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(cctx, "ufw", "status").CombinedOutput(); err == nil {
		lines := nonEmptyLines(string(out), 25)
		state := "ufw detected"
		if len(lines) > 0 {
			state = lines[0]
		}
		return state, lines
	}
	if out, err := exec.CommandContext(cctx, "nft", "list", "ruleset").CombinedOutput(); err == nil && len(out) > 0 {
		return "nftables active", nonEmptyLines(string(out), 25)
	}
	if out, err := exec.CommandContext(cctx, "iptables", "-S").CombinedOutput(); err == nil && len(out) > 0 {
		return "iptables readable", nonEmptyLines(string(out), 25)
	}
	return "Unprivileged / Not readable (requires admin/root for local rule dump)", []string{
		"Egress TCP probes ran normally without elevated privileges.",
		"Run as root/sudo or check host firewall (`ufw status`, `nft list ruleset`, or `iptables -S`) to inspect local packet rules.",
	}
}

func inspectWindowsFirewall(ctx context.Context) (string, []string) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "netsh", "advfirewall", "show", "allprofiles", "state").CombinedOutput()
	if err != nil {
		return "Unable to query Windows Defender Firewall", []string{err.Error()}
	}
	lines := nonEmptyLines(string(out), 30)
	state := "Windows Firewall queried"
	for _, l := range lines {
		if strings.Contains(strings.ToLower(l), "state") {
			state = l
			break
		}
	}
	return state, lines
}

func hexToIPv4(h string) string {
	if len(h) != 8 {
		return h
	}
	var b [4]byte
	for i := 0; i < 4; i++ {
		var v uint8
		fmt.Sscanf(h[i*2:i*2+2], "%02x", &v)
		b[3-i] = v
	}
	return net.IPv4(b[0], b[1], b[2], b[3]).String()
}

func nonEmptyLines(s string, max int) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		out = append(out, l)
		if len(out) >= max {
			break
		}
	}
	return out
}
