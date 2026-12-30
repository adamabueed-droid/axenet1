package portscan

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"axenet/internal/diag"
	"axenet/internal/model"
)

var commonPorts = []int{
	21, 22, 23, 25, 53, 67, 69, 80, 110, 123, 135, 139, 143, 161, 389,
	443, 445, 465, 500, 514, 587, 636, 993, 995, 1433, 1521, 1723, 3306,
	3389, 4500, 5060, 5061, 5432, 5900, 6379, 8000, 8080, 8443, 8888, 9100,
}

var serviceNames = map[int]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
	67: "DHCP", 69: "TFTP", 80: "HTTP", 110: "POP3", 123: "NTP",
	135: "MS-RPC", 139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP",
	443: "HTTPS", 445: "SMB", 465: "SMTPS", 500: "IKE/IPsec", 514: "Syslog",
	587: "SMTP Submission", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
	1433: "MS SQL", 1521: "Oracle DB", 1723: "PPTP VPN", 3306: "MySQL",
	3389: "RDP", 4500: "IPsec NAT-T", 5060: "SIP", 5061: "SIP TLS",
	5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8000: "HTTP Alt",
	8080: "HTTP Proxy/Alt", 8443: "HTTPS Alt", 8888: "HTTP Alt", 9100: "JetDirect Print",
}

// ServiceName returns a human-readable service name for a TCP port.
func ServiceName(port int) string {
	if s, ok := serviceNames[port]; ok {
		return s
	}
	return "TCP Service"
}

func portRisk(port int) string {
	switch port {
	case 23, 21, 5900, 6379:
		return "high"
	case 445, 3389, 139, 135, 3306, 5432, 1433, 5060:
		return "medium"
	case 22, 25, 53, 80, 8080:
		return "low"
	default:
		return "info"
	}
}

// ParsePorts parses "common", comma lists, and dash ranges into sorted unique ports (capped at 1024).
func ParsePorts(spec string) ([]int, error) {
	s := strings.TrimSpace(strings.ToLower(spec))
	if s == "" || s == "common" {
		out := make([]int, len(commonPorts))
		copy(out, commonPorts)
		return out, nil
	}
	seen := map[int]bool{}
	var ports []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			a, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			b, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			for p := a; p <= b; p++ {
				if !seen[p] {
					seen[p] = true
					ports = append(ports, p)
					if len(ports) >= 1024 {
						sort.Ints(ports)
						return ports, nil
					}
				}
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q", part)
			}
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no valid ports specified")
	}
	sort.Ints(ports)
	return ports, nil
}

// Scan probes TCP ports concurrently on the target host.
func Scan(ctx context.Context, req model.PortScanRequest) (model.PortScanResult, error) {
	start := time.Now()
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return model.PortScanResult{}, fmt.Errorf("target host is required")
	}
	ports, err := ParsePorts(req.Ports)
	if err != nil {
		return model.PortScanResult{}, err
	}
	resolved, err := diag.ResolveHost(ctx, target)
	if err != nil {
		return model.PortScanResult{}, err
	}
	timeoutMs := req.TimeoutMs
	if timeoutMs < 100 || timeoutMs > 5000 {
		timeoutMs = 500
	}
	spec := req.Ports
	if strings.TrimSpace(spec) == "" {
		spec = "common"
	}

	res := model.PortScanResult{
		Target:    target,
		Resolved:  resolved,
		PortsSpec: spec,
		Scanned:   len(ports),
		Results:   []model.PortResult{},
		StartedAt: start.UTC().Format(time.RFC3339),
	}

	jobs := make(chan int, len(ports))
	out := make(chan model.PortResult, len(ports))

	workers := 64
	if len(ports) < workers {
		workers = len(ports)
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				if ctx.Err() != nil {
					return
				}
				pr := probePort(ctx, resolved, p, time.Duration(timeoutMs)*time.Millisecond, req.GrabBanners)
				out <- pr
			}
		}()
	}

	for _, p := range ports {
		jobs <- p
	}
	close(jobs)
	wg.Wait()
	close(out)

	for pr := range out {
		if pr.State == "open" {
			res.OpenCount++
		}
		res.Results = append(res.Results, pr)
	}
	sort.Slice(res.Results, func(i, j int) bool {
		if res.Results[i].State != res.Results[j].State {
			if res.Results[i].State == "open" {
				return true
			}
			if res.Results[j].State == "open" {
				return false
			}
		}
		return res.Results[i].Port < res.Results[j].Port
	})
	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

func probePort(ctx context.Context, host string, port int, timeout time.Duration, grabBanner bool) model.PortResult {
	pr := model.PortResult{
		Port:     port,
		Protocol: "TCP",
		Service:  ServiceName(port),
		Risk:     portRisk(port),
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	t0 := time.Now()
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "refused") {
			pr.State = "closed"
		} else {
			pr.State = "filtered"
		}
		return pr
	}
	defer conn.Close()
	pr.State = "open"
	pr.RTTMs = float64(time.Since(t0).Microseconds()) / 1000.0
	pr.RTTMs = float64(int(pr.RTTMs*100+0.5)) / 100

	if grabBanner {
		conn.SetDeadline(time.Now().Add(450 * time.Millisecond))
		if port == 80 || port == 8080 || port == 8000 || port == 8888 {
			fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n", host)
		}
		rd := bufio.NewReader(conn)
		line, err := rd.ReadString('\n')
		if err == nil || len(line) > 0 {
			clean := strings.TrimSpace(line)
			if len(clean) > 120 {
				clean = clean[:120]
			}
			pr.Banner = clean
		}
	}
	return pr
}
