package netinfo

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"axenet/internal/model"
)

var (
	overrideMu     sync.RWMutex
	nativeOverride *model.NetworkInfo
)

// SetNativeOverride stores live network details pushed from a native wrapper (e.g., Android ConnectivityManager).
func SetNativeOverride(info model.NetworkInfo) {
	info.Timestamp = time.Now().UTC().Format(time.RFC3339)
	if info.Source == "" {
		info.Source = "android-native"
	}
	cp := info
	overrideMu.Lock()
	nativeOverride = &cp
	overrideMu.Unlock()

	if len(info.DNSServers) > 0 {
		ApplyNativeDNS(info.DNSServers)
	}
}

// ApplyNativeDNS configures Go's pure-Go resolver with the phone's real DNS servers (plus safe fallbacks).
func ApplyNativeDNS(servers []string) {
	var clean []string
	seen := map[string]bool{}
	for _, s := range servers {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		if net.ParseIP(s) == nil {
			continue
		}
		seen[s] = true
		if strings.Contains(s, ":") {
			clean = append(clean, "["+s+"]:53")
		} else {
			clean = append(clean, s+":53")
		}
	}
	clean = append(clean, "1.1.1.1:53", "8.8.8.8:53")
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2500 * time.Millisecond}
			var lastErr error
			for _, addr := range clean {
				conn, err := d.DialContext(ctx, "udp", addr)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

var virtualHints = []string{
	"docker", "veth", "virbr", "br-", "tun", "tap", "wg", "wireguard",
	"vpn", "tailscale", "zerotier", "vmware", "vmnet", "vbox", "hyper-v",
	"wsl", "utun", "nordlynx", "ppp", "lo",
}

// Collect gathers local network interface configuration, routing/DHCP/DNS hints, and optional public IP.
func Collect(ctx context.Context, fetchPublic bool) model.NetworkInfo {
	hostname, _ := os.Hostname()
	info := model.NetworkInfo{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Hostname:  hostname,
		Adapters:  []model.AdapterInfo{},
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		info.Warnings = append(info.Warnings, fmt.Sprintf("Failed to enumerate interfaces: %v", err))
	} else {
		for _, iface := range ifaces {
			ai := model.AdapterInfo{
				Name:   iface.Name,
				Index:  iface.Index,
				MAC:    strings.ToUpper(iface.HardwareAddr.String()),
				MTU:    iface.MTU,
				IsUp:   iface.Flags&net.FlagUp != 0,
				IsLoop: iface.Flags&net.FlagLoopback != 0,
			}
			for _, f := range []struct {
				bit  net.Flags
				name string
			}{
				{net.FlagUp, "UP"},
				{net.FlagBroadcast, "BROADCAST"},
				{net.FlagLoopback, "LOOPBACK"},
				{net.FlagPointToPoint, "P2P"},
				{net.FlagMulticast, "MULTICAST"},
			} {
				if iface.Flags&f.bit != 0 {
					ai.Flags = append(ai.Flags, f.name)
				}
			}
			lower := strings.ToLower(iface.Name)
			for _, h := range virtualHints {
				if strings.Contains(lower, h) {
					ai.IsVirtual = true
					break
				}
			}

			addrs, err := iface.Addrs()
			if err == nil {
				for _, addr := range addrs {
					ipNet, ok := addr.(*net.IPNet)
					if !ok {
						continue
					}
					ai.CIDRs = append(ai.CIDRs, ipNet.String())
					if ip4 := ipNet.IP.To4(); ip4 != nil {
						ai.IPv4 = append(ai.IPv4, ip4.String())
						if !ai.IsLoop && ai.IsUp && !ai.IsVirtual && info.LocalIP == "" {
							info.LocalIP = ip4.String()
						}
						if info.Subnet == "" && !ai.IsLoop && ai.IsUp && !ai.IsVirtual {
							ones, bits := ipNet.Mask.Size()
							if bits > 0 {
								network := ip4.Mask(ipNet.Mask)
								info.Subnet = fmt.Sprintf("%s/%d (%s)", network.String(), ones, net.IP(ipNet.Mask).String())
							}
						}
					} else {
						ai.IPv6 = append(ai.IPv6, ipNet.IP.String())
					}
				}
			}
			info.Adapters = append(info.Adapters, ai)
		}
	}

	sort.Slice(info.Adapters, func(i, j int) bool {
		if info.Adapters[i].IsUp != info.Adapters[j].IsUp {
			return info.Adapters[i].IsUp
		}
		if info.Adapters[i].IsLoop != info.Adapters[j].IsLoop {
			return !info.Adapters[i].IsLoop
		}
		return info.Adapters[i].Name < info.Adapters[j].Name
	})

	// Fallback subnet/localIP if only virtual/other non-loopback exists.
	if info.Subnet == "" || info.LocalIP == "" {
		for _, a := range info.Adapters {
			if a.IsUp && !a.IsLoop && len(a.CIDRs) > 0 {
				if info.LocalIP == "" && len(a.IPv4) > 0 {
					info.LocalIP = a.IPv4[0]
				}
				if info.Subnet == "" {
					for _, c := range a.CIDRs {
						if !strings.Contains(c, ":") {
							info.Subnet = c
							break
						}
					}
				}
			}
		}
	}

	// OS-specific gateway, DHCP, and DNS inspection.
	if runtime.GOOS == "windows" {
		parseWindowsIPConfig(ctx, &info)
	} else {
		parseUnixNetInfo(ctx, &info)
	}

	// Merge live native Android ConnectivityManager data when present.
	overrideMu.RLock()
	ov := nativeOverride
	overrideMu.RUnlock()
	if ov != nil {
		info.Source = ov.Source
		if ov.Hostname != "" {
			info.Hostname = ov.Hostname
		}
		if ov.LocalIP != "" {
			info.LocalIP = ov.LocalIP
		}
		if ov.ConnectionType != "" {
			info.ConnectionType = ov.ConnectionType
		}
		if ov.WifiSSID != "" {
			info.WifiSSID = ov.WifiSSID
		}
		if ov.WifiRSSI != 0 {
			info.WifiRSSI = ov.WifiRSSI
		}
		if ov.WifiLinkMbps != 0 {
			info.WifiLinkMbps = ov.WifiLinkMbps
		}
		if ov.Gateway != "" {
			info.Gateway = ov.Gateway
		}
		if ov.Subnet != "" {
			info.Subnet = ov.Subnet
		}
		if ov.DHCPServer != "" {
			info.DHCPServer = ov.DHCPServer
		}
		if len(ov.DNSServers) > 0 {
			info.DNSServers = ov.DNSServers
		}
		if len(ov.Adapters) > 0 {
			info.Adapters = ov.Adapters
		}
		if ov.PublicIP != "" && !strings.EqualFold(ov.PublicIP, "Unavailable") {
			info.PublicIP = ov.PublicIP
			if ov.PublicISP != "" {
				info.PublicISP = ov.PublicISP
			}
			if ov.PublicLoc != "" {
				info.PublicLoc = ov.PublicLoc
			}
		}
		// Remove stale SELinux warnings once native Android data fills in the values.
		info.Warnings = nil
	}

	if len(info.DNSServers) == 0 {
		info.Warnings = append(info.Warnings, "No system DNS servers detected; using fallback resolver hints where needed.")
	}

	if fetchPublic && (info.PublicIP == "" || strings.EqualFold(info.PublicIP, "Unavailable")) {
		pubIP, isp, loc, err := lookupPublicIP(ctx)
		if err != nil {
			info.PublicIP = "Unavailable"
			info.Warnings = append(info.Warnings, fmt.Sprintf("Public IP lookup unavailable: %v", err))
		} else {
			info.PublicIP = pubIP
			info.PublicISP = isp
			info.PublicLoc = loc
		}
	}

	return info
}

// PrimaryCIDR returns the best non-loopback IPv4 CIDR to suggest for subnet scanning.
func PrimaryCIDR(info model.NetworkInfo) string {
	for _, a := range info.Adapters {
		if a.IsUp && !a.IsLoop && !a.IsVirtual {
			for _, c := range a.CIDRs {
				if ip, ipNet, err := net.ParseCIDR(c); err == nil && ip.To4() != nil {
					ones, _ := ipNet.Mask.Size()
					if ones < 24 {
						// Cap default scan suggestion to /24 around local IP to keep scans fast.
						ip4 := ip.To4()
						return fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2])
					}
					return ipNet.String()
				}
			}
		}
	}
	for _, a := range info.Adapters {
		if a.IsUp && !a.IsLoop {
			for _, c := range a.CIDRs {
				if ip, ipNet, err := net.ParseCIDR(c); err == nil && ip.To4() != nil {
					ones, _ := ipNet.Mask.Size()
					if ones < 24 {
						ip4 := ip.To4()
						return fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2])
					}
					return ipNet.String()
				}
			}
		}
	}
	return "192.168.1.0/24"
}

func parseUnixNetInfo(ctx context.Context, info *model.NetworkInfo) {
	// Parse /etc/resolv.conf for DNS servers.
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		seen := map[string]bool{}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "nameserver") {
				fields := strings.Fields(line)
				if len(fields) >= 2 && !seen[fields[1]] {
					seen[fields[1]] = true
					info.DNSServers = append(info.DNSServers, fields[1])
				}
			}
		}
	}

	// Default gateway via `ip route show default` or `route -n`.
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(cctx, "ip", "route", "show", "default").Output(); err == nil {
		fields := strings.Fields(string(out))
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "via" && info.Gateway == "" {
				info.Gateway = fields[i+1]
				break
			}
		}
	}
	if info.Gateway == "" {
		if b, err := os.ReadFile("/proc/net/route"); err == nil {
			for i, line := range strings.Split(string(b), "\n") {
				if i == 0 {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) >= 3 && fields[1] == "00000000" && fields[2] != "00000000" {
					info.Gateway = parseHexIPv4LE(fields[2])
					break
				}
			}
		}
	}

	// DHCP lease hint on Linux.
	if info.DHCPServer == "" {
		for _, p := range []string{"/var/lib/dhcp/dhclient.leases", "/run/systemd/netif/leases"} {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				if b, err := os.ReadFile(p); err == nil {
					re := regexp.MustCompile(`dhcp-server-identifier\s+([0-9.]+)`)
					matches := re.FindAllStringSubmatch(string(b), -1)
					if len(matches) > 0 {
						info.DHCPServer = matches[len(matches)-1][1]
						break
					}
				}
			}
		}
	}
	if info.DHCPServer == "" && info.Gateway != "" {
		info.DHCPServer = info.Gateway + " (inferred/not directly exposed)"
	}
}

func parseWindowsIPConfig(ctx context.Context, info *model.NetworkInfo) {
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "ipconfig", "/all").Output()
	if err != nil {
		return
	}
	text := string(out)
	ipRe := regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})`)
	dnsSeen := map[string]bool{}
	inDNS := false

	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)

		if strings.Contains(lower, "default gateway") {
			inDNS = false
			if m := ipRe.FindString(trimmed); m != "" && info.Gateway == "" {
				info.Gateway = m
			}
			continue
		}
		if strings.Contains(lower, "dhcp server") {
			inDNS = false
			if m := ipRe.FindString(trimmed); m != "" && info.DHCPServer == "" {
				info.DHCPServer = m
			}
			continue
		}
		if strings.Contains(lower, "dns servers") {
			inDNS = true
			if m := ipRe.FindString(trimmed); m != "" && !dnsSeen[m] {
				dnsSeen[m] = true
				info.DNSServers = append(info.DNSServers, m)
			}
			continue
		}
		if inDNS {
			if strings.Contains(trimmed, ":") && !strings.Contains(trimmed, "::") {
				inDNS = false
			} else if m := ipRe.FindString(trimmed); m != "" && !dnsSeen[m] {
				dnsSeen[m] = true
				info.DNSServers = append(info.DNSServers, m)
			}
		}
	}
}

func parseHexIPv4LE(hexStr string) string {
	if len(hexStr) != 8 {
		return ""
	}
	var b [4]byte
	for i := 0; i < 4; i++ {
		var v uint8
		fmt.Sscanf(hexStr[i*2:i*2+2], "%02x", &v)
		b[3-i] = v
	}
	return net.IPv4(b[0], b[1], b[2], b[3]).String()
}

func lookupPublicIP(ctx context.Context) (string, string, string, error) {
	client := &http.Client{Timeout: 3 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipinfo.io/json", nil)
	if err != nil {
		return "", "", "", err
	}
	req.Header.Set("User-Agent", "AXENET-Toolkit/1.0")
	resp, err := client.Do(req)
	if err != nil {
		// Secondary plain-text IP fallback.
		req2, err2 := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipify.org?format=json", nil)
		if err2 != nil {
			return "", "", "", err
		}
		resp2, err2 := client.Do(req2)
		if err2 != nil {
			return "", "", "", err
		}
		defer resp2.Body.Close()
		var simple struct {
			IP string `json:"ip"`
		}
		if decErr := json.NewDecoder(resp2.Body).Decode(&simple); decErr != nil || simple.IP == "" {
			return "", "", "", err
		}
		return simple.IP, "", "", nil
	}
	defer resp.Body.Close()
	var data struct {
		IP      string `json:"ip"`
		Org     string `json:"org"`
		City    string `json:"city"`
		Country string `json:"country"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil || data.IP == "" {
		return "", "", "", fmt.Errorf("invalid public IP response")
	}
	loc := strings.Trim(strings.Join([]string{data.City, data.Country}, ", "), ", ")
	return data.IP, data.Org, loc, nil
}
