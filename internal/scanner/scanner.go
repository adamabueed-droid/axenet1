package scanner

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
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

// Common OUI prefixes (first 3 bytes uppercase colon-separated) -> manufacturer name.
var ouiVendors = map[string]string{
	"00:00:0C": "Cisco Systems",
	"00:1A:2B": "Cisco Systems",
	"00:1B:44": "SanDisk / Western Digital",
	"00:1C:B3": "Apple",
	"00:25:00": "Apple",
	"3C:07:54": "Apple",
	"A4:83:E7": "Apple",
	"F0:18:98": "Apple",
	"00:50:56": "VMware",
	"00:0C:29": "VMware",
	"08:00:27": "Oracle VirtualBox",
	"52:54:00": "QEMU / KVM",
	"00:15:5D": "Microsoft Hyper-V",
	"B8:27:EB": "Raspberry Pi Foundation",
	"DC:A6:32": "Raspberry Pi Trading",
	"E4:5F:01": "Raspberry Pi Trading",
	"28:CF:E9": "Apple",
	"00:1E:67": "Intel",
	"3C:97:0E": "Intel",
	"A0:36:9F": "Intel",
	"D4:3D:7E": "Micro-Star (MSI)",
	"18:C0:4D": "Giga-Byte",
	"00:1A:A0": "Dell",
	"14:FE:B5": "Dell",
	"F8:BC:12": "Dell",
	"00:1D:09": "Dell",
	"3C:D9:2B": "Hewlett Packard",
	"94:57:A5": "Hewlett Packard",
	"00:17:A4": "HP Enterprise",
	"F4:CE:46": "HP",
	"00:04:4B": "NVIDIA",
	"00:26:B9": "Dell",
	"00:14:22": "Dell",
	"00:18:8B": "Dell",
	"70:85:C2": "ASRock",
	"04:D4:C4": "ASUSTek",
	"2C:FD:A1": "ASUSTek",
	"AC:22:0B": "ASUSTek",
	"00:0F:E2": "H3C / HP",
	"24:5E:BE": "QNAP",
	"00:11:32": "Synology",
	"90:09:D0": "Synology",
	"00:1F:C6": "ASUSTek",
	"78:45:C4": "Dell",
	"80:EE:73": "Shuttle",
	"74:DA:38": "Edimax",
	"C0:56:27": "Belkin",
	"18:E8:29": "Ubiquiti",
	"24:A4:3C": "Ubiquiti",
	"44:D9:E7": "Ubiquiti",
	"78:8A:20": "Ubiquiti",
	"80:2A:A8": "Ubiquiti",
	"B4:FB:E4": "Ubiquiti",
	"F0:9F:C2": "Ubiquiti",
	"00:18:0A": "Cisco Meraki",
	"0C:8D:DB": "Cisco Meraki",
	"E0:55:3D": "Cisco Meraki",
	"00:0B:82": "Grandstream (VoIP)",
	"00:15:65": "Yealink (VoIP)",
	"80:5E:C0": "Yealink (VoIP)",
	"00:04:F2": "Polycom (VoIP)",
	"64:16:7F": "Polycom (VoIP)",
	"00:0E:08": "Cisco Linksys",
	"C4:6E:1F": "TP-Link",
	"50:C7:BF": "TP-Link",
	"E8:DE:27": "TP-Link",
	"A4:2B:B0": "TP-Link",
	"98:DE:D0": "TP-Link",
	"B0:BE:76": "TP-Link",
	"00:24:D7": "Intel",
	"00:1B:63": "Apple",
	"C8:D7:19": "Cisco / Linksys",
	"00:23:69": "Cisco / Linksys",
	"00:18:F8": "Cisco / Linksys",
	"20:4E:7F": "Netgear",
	"A0:04:60": "Netgear",
	"C4:04:15": "Netgear",
	"E4:F4:C6": "Netgear",
	"00:09:5B": "Netgear",
	"48:F8:B3": "Linksys",
	"6C:B0:CE": "Netgear",
	"00:1D:7E": "Cisco / Linksys",
	"E0:3F:49": "ASUSTek",
	"48:5B:39": "ASUSTek",
	"D8:50:E6": "ASUSTek",
	"30:85:A9": "ASUSTek",
	"1C:87:2C": "ASUSTek",
	"2C:4D:54": "ASUSTek",
	"40:16:7E": "ASUSTek",
	"00:0C:43": "Ralink / MediaTek",
	"00:E0:4C": "Realtek",
	"54:E1:AD": "Lenovo",
	"00:21:CC": "Lenovo",
	"F4:8C:50": "Intel",
	"4C:CC:6A": "Micro-Star (MSI)",
	"D0:50:99": "ASRock",
	"40:8D:5C": "Giga-Byte",
	"00:1D:60": "ASUSTek",
	"00:24:8C": "ASUSTek",
	"00:01:4A": "Sony",
	"00:D9:D1": "Sony PlayStation",
	"00:50:F2": "Microsoft",
	"28:18:78": "Microsoft",
	"7C:1E:52": "Microsoft",
	"00:17:88": "Philips Hue",
	"B8:AE:ED": "Intel",
	"68:05:CA": "Intel",
	"34:97:F6": "ASUSTek",
	"00:1C:14": "VMware",
	"02:42:AC": "Docker Container",
	"4C:5E:0C": "MikroTik",
	"64:D1:54": "MikroTik",
	"B8:69:F4": "MikroTik",
	"CC:2D:E0": "MikroTik",
	"D4:CA:6D": "MikroTik",
	"E4:8D:8C": "MikroTik",
	"00:26:5A": "D-Link",
	"28:10:7B": "D-Link",
	"00:1B:11": "D-Link",
	"1C:7E:E5": "D-Link",
	"90:94:E4": "D-Link",
	"00:11:95": "D-Link",
	"00:16:B6": "Cisco / Linksys",
	"14:91:82": "Belkin / Linksys",
	"FC:EC:DA": "Ubiquiti",
	"00:27:22": "Ubiquiti",
	"DC:9F:DB": "Ubiquiti",
	"68:72:51": "Ubiquiti",
	"74:83:C2": "Ubiquiti",
	"00:0C:6E": "ASUSTek",
	"F8:E4:3B": "ASIX Electronics",
	"00:0E:C6": "ASIX Electronics",
	"AC:1F:6B": "Supermicro",
	"0C:C4:7A": "Supermicro",
	"00:25:90": "Supermicro",
	"00:30:48": "Supermicro",
	"00:1B:21": "Intel",
	"90:E2:BA": "Intel",
	"A0:36:BC": "ASUSTek",
	"D8:CB:8A": "Micro-Star (MSI)",
	"30:9C:23": "Micro-Star (MSI)",
	"F8:32:E4": "ASUSTek",
	"00:13:72": "Dell",
	"D4:BE:D9": "Dell",
	"B8:AC:6F": "Dell",
	"F0:4D:A2": "Dell",
	"00:22:19": "Dell",
	"00:21:9B": "Dell",
	"00:1E:4F": "Dell",
	"84:2B:2B": "Dell",
	"5C:26:0A": "Dell",
	"A4:1F:72": "Dell",
	"24:B6:FD": "Dell",
	"54:9F:35": "Dell",
	"00:1C:23": "Dell",
	"D0:67:E5": "Dell",
	"E4:11:5B": "HP",
	"10:1F:74": "HP",
	"3C:4A:92": "HP",
	"A0:D3:C1": "HP",
	"6C:3B:E5": "HP",
	"28:92:4A": "HP",
	"9C:8E:99": "HP",
	"00:23:7D": "HP",
	"00:21:5A": "HP",
	"78:E7:D1": "HP",
	"00:25:B3": "HP",
	"00:1F:29": "HP",
	"00:1E:0B": "HP",
	"00:1A:4B": "HP",
	"00:17:08": "HP",
	"D8:9D:67": "HP",
	"EC:B1:D7": "HP",
	"18:A9:05": "HP",
	"38:EA:A7": "HP",
	"00:24:81": "HP",
	"C8:CB:B8": "HP",
	"00:16:3E": "Xen Virtual",
	"00:05:69": "VMware",
	"00:03:FF": "Microsoft",
	"00:12:3F": "Dell",
	"00:06:5B": "Dell",
	"00:08:74": "Dell",
	"00:0B:DB": "Dell",
	"00:0D:56": "Dell",
	"00:10:E3": "HP",
	"00:11:85": "HP",
	"00:12:79": "HP",
	"00:13:21": "HP",
	"00:14:38": "HP",
	"00:14:C2": "HP",
	"00:15:60": "HP",
	"00:16:35": "HP",
	"00:17:C5": "SonicWall",
	"00:06:B1": "SonicWall",
	"00:90:7F": "WatchGuard",
	"00:09:0F": "Fortinet",
	"70:4C:A5": "Fortinet",
	"90:6C:AC": "Fortinet",
	"00:1B:17": "Palo Alto Networks",
	"00:86:9C": "Palo Alto Networks",
	"00:19:E3": "Apple",
	"00:1E:C2": "Apple",
	"00:21:E9": "Apple",
	"00:22:41": "Apple",
	"00:23:12": "Apple",
	"00:23:32": "Apple",
	"00:23:6C": "Apple",
	"00:23:DF": "Apple",
	"00:24:36": "Apple",
	"00:25:4B": "Apple",
	"00:25:BC": "Apple",
	"00:26:08": "Apple",
	"00:26:4A": "Apple",
	"00:26:B0": "Apple",
	"00:26:BB": "Apple",
	"04:0C:CE": "Apple",
	"04:15:52": "Apple",
	"10:9A:DD": "Apple",
	"14:10:9F": "Apple",
	"18:AF:61": "Apple",
	"20:C9:D0": "Apple",
	"28:CF:DA": "Apple",
	"34:15:9E": "Apple",
	"38:C9:86": "Apple",
	"40:6C:8F": "Apple",
	"58:55:CA": "Apple",
	"60:03:08": "Apple",
	"6C:40:08": "Apple",
	"70:CD:60": "Apple",
	"7C:D1:C3": "Apple",
	"84:38:35": "Apple",
	"88:63:DF": "Apple",
	"90:72:40": "Apple",
	"98:01:A7": "Apple",
	"A8:20:66": "Apple",
	"AC:87:A3": "Apple",
	"B8:E8:56": "Apple",
	"C0:CE:CD": "Apple",
	"C8:2A:14": "Apple",
	"D0:03:4B": "Apple",
	"DC:2B:2A": "Apple",
	"E0:AC:CB": "Apple",
	"F4:5C:89": "Apple",
	"00:1F:5B": "Apple",
	"20:A6:0C": "Xiaomi",
	"64:09:80": "Xiaomi",
	"78:11:DC": "Xiaomi",
	"00:12:47": "Samsung",
	"00:15:99": "Samsung",
	"00:16:32": "Samsung",
	"00:1A:8A": "Samsung",
	"00:1D:25": "Samsung",
	"00:21:19": "Samsung",
	"00:23:39": "Samsung",
	"00:24:54": "Samsung",
	"00:26:37": "Samsung",
	"50:01:BB": "Samsung",
	"84:25:DB": "Samsung",
	"94:35:0A": "Samsung",
	"AC:5F:3E": "Samsung",
	"CC:07:AB": "Samsung",
	"D0:22:BE": "Samsung",
	"F4:42:8F": "Samsung",
	"3C:5A:B4": "Google",
	"54:60:09": "Google",
	"F4:F5:D8": "Google",
	"F8:8F:CA": "Google",
	"18:B4:30": "Google Nest",
	"64:16:66": "Google Nest",
	"00:0C:E7": "MediaTek",
	"00:1C:C0": "Intel",
	"00:24:D6": "Intel",
	"00:16:EA": "Intel",
	"00:1D:E0": "Intel",
	"00:1F:3B": "Intel",
	"00:21:6A": "Intel",
	"00:22:FB": "Intel",
	"00:23:14": "Intel",
	"58:94:6B": "Intel",
	"60:67:20": "Intel",
	"74:E5:0B": "Intel",
	"84:3A:4B": "Intel",
	"A4:4E:31": "Intel",
	"AC:FD:CE": "Intel",
	"B4:B6:76": "Intel",
	"D0:7E:35": "Intel",
	"E4:B3:18": "Intel",
	"F8:16:54": "Intel",
	"3C:A9:F4": "Intel",
}

// LookupVendor returns a manufacturer label for a MAC address.
func LookupVendor(mac string) string {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(mac), "-", ":"))
	parts := strings.Split(norm, ":")
	if len(parts) < 3 {
		return "Unknown"
	}
	prefix := fmt.Sprintf("%s:%s:%s", pad2(parts[0]), pad2(parts[1]), pad2(parts[2]))
	if v, ok := ouiVendors[prefix]; ok {
		return v
	}
	// Locally administered MAC check (bit 1 of first byte set).
	var b byte
	if _, err := fmt.Sscanf(parts[0], "%02x", &b); err == nil && (b&0x02) != 0 {
		return "Private / Randomized MAC"
	}
	return "Unknown Vendor"
}

func pad2(s string) string {
	if len(s) == 1 {
		return "0" + s
	}
	return s
}

// Scan discovers active devices on a CIDR subnet.
func Scan(ctx context.Context, req model.ScanRequest, gatewayIP string) (model.ScanResult, error) {
	start := time.Now()
	cidr := strings.TrimSpace(req.CIDR)
	if cidr == "" {
		cidr = "192.168.1.0/24"
	}
	timeoutMs := req.TimeoutMs
	if timeoutMs <= 0 || timeoutMs > 5000 {
		timeoutMs = 350
	}

	ips, err := expandCIDR(cidr, 512)
	if err != nil {
		return model.ScanResult{}, err
	}

	localIPs := getLocalIPMap()
	localMACs := getLocalMACMap()

	res := model.ScanResult{
		ID:        fmt.Sprintf("scan-%d", start.UnixNano()),
		CIDR:      cidr,
		StartedAt: start.UTC().Format(time.RFC3339),
		TotalIPs:  len(ips),
		Devices:   []model.DiscoveredDevice{},
	}

	if len(ips) == 512 {
		res.Notes = append(res.Notes, "Subnet capped at first 512 addresses for safe interactive scanning.")
	}

	// Pre-populate ARP table cache to merge with probe results.
	arpBefore := readARPTable(ctx)

	type job struct{ ip string }
	jobs := make(chan job, len(ips))
	results := make(chan model.DiscoveredDevice, len(ips))

	workers := 48
	if len(ips) < workers {
		workers = len(ips)
	}
	if workers < 1 {
		workers = 1
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				ip := j.ip
				_, isLocal := localIPs[ip]
				_, inARP := arpBefore[ip]
				alive := isLocal
				method := ""
				rtt := 0.0
				var openPorts []int

				if isLocal {
					method = "local-host"
				} else {
					ok, m, d := probeHost(ctx, ip, time.Duration(timeoutMs)*time.Millisecond, req.QuickPorts, &openPorts)
					if ok {
						alive = true
						method = m
						rtt = d
					} else if inARP {
						alive = true
						method = "arp-cache"
					}
				}

				if alive {
					dev := model.DiscoveredDevice{
						IP:           ip,
						Alive:        true,
						Method:       method,
						RTTMs:        round2(rtt),
						OpenPorts:    openPorts,
						IsGateway:    gatewayIP != "" && ip == gatewayIP,
						IsLocalHost:  isLocal,
						DiscoveredAt: time.Now().UTC().Format(time.RFC3339),
					}
					if mac, ok := localMACs[ip]; ok {
						dev.MAC = mac
					}
					if req.ResolveDNS {
						rctx, rcancel := context.WithTimeout(ctx, 400*time.Millisecond)
						names, err := net.DefaultResolver.LookupAddr(rctx, ip)
						rcancel()
						if err == nil && len(names) > 0 {
							dev.Hostname = strings.TrimSuffix(names[0], ".")
						}
					}
					results <- dev
				}
			}
		}()
	}

	for _, ip := range ips {
		jobs <- job{ip: ip}
	}
	close(jobs)
	wg.Wait()
	close(results)

	// Re-read ARP table after probes so newly populated entries yield MAC addresses.
	arpAfter := readARPTable(ctx)
	for k, v := range arpBefore {
		if _, ok := arpAfter[k]; !ok {
			arpAfter[k] = v
		}
	}

	byIP := map[string]model.DiscoveredDevice{}
	for dev := range results {
		if dev.MAC == "" {
			if mac, ok := arpAfter[dev.IP]; ok {
				dev.MAC = mac
			}
		}
		if dev.MAC != "" {
			dev.Vendor = LookupVendor(dev.MAC)
		} else if dev.IsLocalHost {
			dev.Vendor = "Local Interface"
		} else {
			dev.Vendor = "Unknown (L3 / No ARP)"
		}
		byIP[dev.IP] = dev
	}

	// Include any ARP neighbors inside the requested CIDR not already added.
	_, targetNet, _ := net.ParseCIDR(cidr)
	for ip, mac := range arpAfter {
		if _, exists := byIP[ip]; exists {
			continue
		}
		parsed := net.ParseIP(ip)
		if targetNet != nil && parsed != nil && targetNet.Contains(parsed) {
			dev := model.DiscoveredDevice{
				IP:           ip,
				MAC:          mac,
				Vendor:       LookupVendor(mac),
				Alive:        true,
				Method:       "arp-neighbor",
				IsGateway:    gatewayIP != "" && ip == gatewayIP,
				DiscoveredAt: time.Now().UTC().Format(time.RFC3339),
			}
			byIP[ip] = dev
		}
	}

	for _, dev := range byIP {
		res.Devices = append(res.Devices, dev)
	}
	sort.Slice(res.Devices, func(i, j int) bool {
		return ipLess(res.Devices[i].IP, res.Devices[j].IP)
	})
	res.AliveCount = len(res.Devices)
	res.DurationMs = time.Since(start).Milliseconds()

	if res.AliveCount == 0 {
		res.Notes = append(res.Notes, "No hosts responded. Try checking your subnet CIDR, VLAN isolation, or firewall ICMP/TCP policies.")
	}
	return res, nil
}

func probeHost(ctx context.Context, ip string, timeout time.Duration, quickPorts bool, openPorts *[]int) (bool, string, float64) {
	// Fast TCP connect check on common responsive ports first.
	ports := []int{80, 443, 22, 445, 139, 3389, 53, 8080}
	if !quickPorts {
		ports = []int{80, 443, 22, 445, 53}
	}
	for _, p := range ports {
		if ctx.Err() != nil {
			return false, "", 0
		}
		addr := fmt.Sprintf("%s:%d", ip, p)
		t0 := time.Now()
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			rtt := float64(time.Since(t0).Microseconds()) / 1000.0
			conn.Close()
			if quickPorts {
				*openPorts = append(*openPorts, p)
			}
			return true, fmt.Sprintf("tcp/%d", p), rtt
		}
		// Connection refused proves the host is alive and actively rejecting TCP.
		errStr := strings.ToLower(err.Error())
		if strings.Contains(errStr, "refused") {
			rtt := float64(time.Since(t0).Microseconds()) / 1000.0
			return true, "tcp-rst", rtt
		}
	}

	// Fallback single ICMP ping via OS ping command.
	if ok, rtt := singlePing(ctx, ip, timeout); ok {
		return true, "icmp", rtt
	}
	return false, "", 0
}

func singlePing(ctx context.Context, ip string, timeout time.Duration) (bool, float64) {
	waitSec := int(timeout.Seconds())
	if waitSec < 1 {
		waitSec = 1
	}
	cctx, cancel := context.WithTimeout(ctx, timeout+700*time.Millisecond)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(cctx, "ping", "-n", "1", "-w", fmt.Sprintf("%d", timeout.Milliseconds()), ip)
	} else {
		cmd = exec.CommandContext(cctx, "ping", "-c", "1", "-W", fmt.Sprintf("%d", waitSec), ip)
	}
	t0 := time.Now()
	out, err := cmd.Output()
	if err != nil {
		return false, 0
	}
	rtt := float64(time.Since(t0).Microseconds()) / 1000.0
	re := regexp.MustCompile(`time[=<]\s*([0-9.]+)\s*ms`)
	if m := re.FindStringSubmatch(string(out)); len(m) == 2 {
		fmt.Sscanf(m[1], "%f", &rtt)
	}
	return true, rtt
}

func readARPTable(ctx context.Context) map[string]string {
	outMap := map[string]string{}
	macRe := regexp.MustCompile(`(?i)([0-9a-f]{2}[:-]){5}[0-9a-f]{2}`)
	ipRe := regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})`)

	if runtime.GOOS != "windows" {
		// Linux /proc/net/arp requires no subprocess.
		if b, err := os.ReadFile("/proc/net/arp"); err == nil {
			for i, line := range strings.Split(string(b), "\n") {
				if i == 0 {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) >= 4 && fields[3] != "00:00:00:00:00:00" {
					outMap[fields[0]] = strings.ToUpper(fields[3])
				}
			}
		}
		if len(outMap) > 0 {
			return outMap
		}
	}

	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	args := []string{"-a"}
	if runtime.GOOS != "windows" {
		args = []string{"-n"}
	}
	out, err := exec.CommandContext(cctx, "arp", args...).Output()
	if err != nil {
		return outMap
	}
	for _, line := range strings.Split(string(out), "\n") {
		ip := ipRe.FindString(line)
		mac := macRe.FindString(line)
		if ip != "" && mac != "" && !strings.EqualFold(mac, "ff:ff:ff:ff:ff:ff") && !strings.EqualFold(mac, "ff-ff-ff-ff-ff-ff") {
			outMap[ip] = strings.ToUpper(strings.ReplaceAll(mac, "-", ":"))
		}
	}
	return outMap
}

func expandCIDR(cidr string, maxHosts int) ([]string, error) {
	if !strings.Contains(cidr, "/") {
		if ip := net.ParseIP(cidr); ip != nil && ip.To4() != nil {
			return []string{ip.To4().String()}, nil
		}
		return nil, fmt.Errorf("invalid IP or CIDR: %s", cidr)
	}
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}
	ip4 := ipNet.IP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("only IPv4 CIDR ranges are supported for host sweeping")
	}
	mask := net.IP(ipNet.Mask).To4()
	start := binary.BigEndian.Uint32(ip4) & binary.BigEndian.Uint32(mask)
	broadcast := start | ^binary.BigEndian.Uint32(mask)
	if broadcast-start <= 1 {
		return []string{ip4.String()}, nil
	}
	var ips []string
	for cur := start + 1; cur < broadcast; cur++ {
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], cur)
		ips = append(ips, net.IPv4(buf[0], buf[1], buf[2], buf[3]).String())
		if len(ips) >= maxHosts {
			break
		}
	}
	return ips, nil
}

func getLocalIPMap() map[string]bool {
	m := map[string]bool{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return m
	}
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil {
				m[ipNet.IP.To4().String()] = true
			}
		}
	}
	return m
}

func getLocalMACMap() map[string]string {
	m := map[string]string{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return m
	}
	for _, iface := range ifaces {
		if len(iface.HardwareAddr) == 0 {
			continue
		}
		mac := strings.ToUpper(iface.HardwareAddr.String())
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil {
				m[ipNet.IP.To4().String()] = mac
			}
		}
	}
	return m
}

func ipLess(a, b string) bool {
	pa := net.ParseIP(a).To4()
	pb := net.ParseIP(b).To4()
	if pa == nil || pb == nil {
		return a < b
	}
	return binary.BigEndian.Uint32(pa) < binary.BigEndian.Uint32(pb)
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}
