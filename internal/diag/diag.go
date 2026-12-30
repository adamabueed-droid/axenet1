package diag

import (
	"context"
	"fmt"
	"math"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"axenet/internal/model"
)

var (
	rePingTime = regexp.MustCompile(`(?i)time[=<]\s*([0-9.]+)\s*ms`)
	rePingTTL  = regexp.MustCompile(`(?i)ttl[=:]\s*(\d+)`)
	reIPv4     = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})`)
	reMsVal    = regexp.MustCompile(`([0-9.]+)\s*ms`)
)

// ResolveHost resolves a hostname or returns the IP directly.
func ResolveHost(ctx context.Context, target string) (string, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", fmt.Errorf("target is required")
	}
	if ip := net.ParseIP(t); ip != nil {
		return ip.String(), nil
	}
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(rctx, t)
	if err != nil || len(addrs) == 0 {
		return "", fmt.Errorf("unable to resolve %q: %v", t, err)
	}
	return addrs[0], nil
}

// PingOnce performs a single ICMP ping (falling back to TCP connect RTT if ICMP is unavailable/blocked).
func PingOnce(ctx context.Context, target string, seq int, timeout time.Duration) model.PingSample {
	sample := model.PingSample{
		Seq:       seq,
		Target:    target,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	}
	resolved, err := ResolveHost(ctx, target)
	if err != nil {
		sample.Error = err.Error()
		sample.Method = "dns-error"
		return sample
	}
	sample.Resolved = resolved

	// Try OS ICMP ping first.
	if ok, rtt, ttl, errMsg := osPing(ctx, resolved, timeout); ok {
		sample.Success = true
		sample.RTTMs = round2(rtt)
		sample.TTL = ttl
		sample.Method = "icmp"
		return sample
	} else if strings.Contains(strings.ToLower(errMsg), "not permitted") || strings.Contains(strings.ToLower(errMsg), "not found") || strings.Contains(strings.ToLower(errMsg), "executable file") {
		// ICMP unavailable — fall back cleanly to TCP RTT measurement.
		if okTCP, rttTCP, port := tcpProbeRTT(ctx, resolved, timeout); okTCP {
			sample.Success = true
			sample.RTTMs = round2(rttTCP)
			sample.Method = fmt.Sprintf("tcp/%d", port)
			return sample
		}
		sample.Error = "Host unreachable (ICMP restricted; TCP probe timed out)"
		sample.Method = "tcp-fallback"
		return sample
	} else {
		// Also try TCP fallback if ICMP timed out silently (e.g. cloud/firewall blocks ICMP).
		if okTCP, rttTCP, port := tcpProbeRTT(ctx, resolved, timeout); okTCP {
			sample.Success = true
			sample.RTTMs = round2(rttTCP)
			sample.Method = fmt.Sprintf("tcp/%d (icmp blocked)", port)
			return sample
		}
		sample.Error = errMsg
		sample.Method = "icmp"
		return sample
	}
}

// PingBatch runs count sequential pings and returns full statistics.
func PingBatch(ctx context.Context, target string, count int, intervalMs int, timeoutMs int) model.PingSummary {
	if count <= 0 || count > 100 {
		count = 4
	}
	if intervalMs < 100 || intervalMs > 5000 {
		intervalMs = 300
	}
	if timeoutMs < 200 || timeoutMs > 10000 {
		timeoutMs = 1500
	}

	start := time.Now()
	summary := model.PingSummary{
		Target:    target,
		StartedAt: start.UTC().Format(time.RFC3339),
		Samples:   make([]model.PingSample, 0, count),
	}

	var rtts []float64
	for i := 1; i <= count; i++ {
		if ctx.Err() != nil {
			break
		}
		s := PingOnce(ctx, target, i, time.Duration(timeoutMs)*time.Millisecond)
		if summary.Resolved == "" && s.Resolved != "" {
			summary.Resolved = s.Resolved
		}
		if summary.Method == "" && s.Method != "" {
			summary.Method = s.Method
		}
		summary.Samples = append(summary.Samples, s)
		summary.Sent++
		if s.Success {
			summary.Received++
			rtts = append(rtts, s.RTTMs)
		}
		if i < count {
			select {
			case <-ctx.Done():
			case <-time.After(time.Duration(intervalMs) * time.Millisecond):
			}
		}
	}

	summary.DurationMs = time.Since(start).Milliseconds()
	ComputePingStats(&summary, rtts)
	return summary
}

// ComputePingStats fills loss, min, avg, max, and RFC-style jitter from RTT samples.
func ComputePingStats(s *model.PingSummary, rtts []float64) {
	if s.Sent > 0 {
		s.LossPct = round2(float64(s.Sent-s.Received) / float64(s.Sent) * 100.0)
	}
	if len(rtts) == 0 {
		return
	}
	minV, maxV, sum := rtts[0], rtts[0], 0.0
	for _, v := range rtts {
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
		sum += v
	}
	s.MinMs = round2(minV)
	s.MaxMs = round2(maxV)
	s.AvgMs = round2(sum / float64(len(rtts)))
	if len(rtts) > 1 {
		var diffSum float64
		for i := 1; i < len(rtts); i++ {
			diffSum += math.Abs(rtts[i] - rtts[i-1])
		}
		s.JitterMs = round2(diffSum / float64(len(rtts)-1))
	}
}

// Traceroute executes traceroute/tracert (or MTR-style multi-cycle path diagnostics).
func Traceroute(ctx context.Context, target string, maxHops int, mode string, cycles int) model.TraceResult {
	start := time.Now()
	if mode != "mtr" {
		mode = "traceroute"
	}
	if maxHops <= 0 || maxHops > 30 {
		maxHops = 20
	}
	if cycles <= 0 || cycles > 10 {
		cycles = 3
	}

	res := model.TraceResult{
		Mode:      mode,
		Target:    target,
		StartedAt: start.UTC().Format(time.RFC3339),
		Hops:      []model.TraceHop{},
	}

	resolved, err := ResolveHost(ctx, target)
	if err != nil {
		res.Notes = append(res.Notes, err.Error())
		res.Method = "dns-error"
		return res
	}
	res.Resolved = resolved

	// Prefer native `mtr` when installed and mode == "mtr".
	if mode == "mtr" && runtime.GOOS != "windows" {
		if _, err := exec.LookPath("mtr"); err == nil {
			hops, err := runNativeMTR(ctx, resolved, cycles, maxHops)
			if err == nil && len(hops) > 0 {
				res.Hops = hops
				res.Method = "mtr"
				res.DurationMs = time.Since(start).Milliseconds()
				return res
			}
		}
	}

	// Run OS traceroute/tracert and aggregate hops.
	if mode == "mtr" {
		res.Method = "mtr-via-traceroute"
		res.Hops = runAggregatedTrace(ctx, resolved, maxHops, cycles)
	} else {
		res.Method = "traceroute"
		res.Hops = runSingleTrace(ctx, resolved, maxHops)
	}

	// If OS traceroute binary is unavailable or blocked, fall back to a clear 1-hop reachability summary.
	if len(res.Hops) == 0 {
		res.Notes = append(res.Notes, "System traceroute/tracert unavailable or blocked by ICMP policy; reporting direct reachability probe instead.")
		p := PingOnce(ctx, resolved, 1, 1500*time.Millisecond)
		hop := model.TraceHop{
			Hop:      1,
			IP:       resolved,
			Sent:     1,
			Received: 0,
			LossPct:  100,
		}
		if p.Success {
			hop.Received = 1
			hop.LossPct = 0
			hop.LastMs = p.RTTMs
			hop.AvgMs = p.RTTMs
			hop.BestMs = p.RTTMs
			hop.WorstMs = p.RTTMs
		}
		res.Hops = []model.TraceHop{hop}
		res.Method = "direct-fallback"
	}

	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

func osPing(ctx context.Context, target string, timeout time.Duration) (bool, float64, int, string) {
	waitSec := int(math.Ceil(timeout.Seconds()))
	if waitSec < 1 {
		waitSec = 1
	}
	cctx, cancel := context.WithTimeout(ctx, timeout+1000*time.Millisecond)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(cctx, "ping", "-n", "1", "-w", strconv.Itoa(int(timeout.Milliseconds())), target)
	} else {
		cmd = exec.CommandContext(cctx, "ping", "-c", "1", "-W", strconv.Itoa(waitSec), target)
	}

	t0 := time.Now()
	out, err := cmd.CombinedOutput()
	txt := string(out)
	if err != nil {
		if strings.TrimSpace(txt) == "" {
			return false, 0, 0, err.Error()
		}
		lower := strings.ToLower(txt)
		if strings.Contains(lower, "timed out") || strings.Contains(lower, "100% packet loss") || strings.Contains(lower, "unreachable") {
			return false, 0, 0, "Request timed out"
		}
		return false, 0, 0, strings.TrimSpace(strings.Split(txt, "\n")[0])
	}

	rtt := float64(time.Since(t0).Microseconds()) / 1000.0
	if m := rePingTime.FindStringSubmatch(txt); len(m) == 2 {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			rtt = v
		}
	}
	ttl := 0
	if m := rePingTTL.FindStringSubmatch(txt); len(m) == 2 {
		ttl, _ = strconv.Atoi(m[1])
	}
	return true, rtt, ttl, ""
}

func tcpProbeRTT(ctx context.Context, target string, timeout time.Duration) (bool, float64, int) {
	ports := []int{443, 80, 22, 53}
	for _, p := range ports {
		if ctx.Err() != nil {
			return false, 0, 0
		}
		addr := net.JoinHostPort(target, strconv.Itoa(p))
		t0 := time.Now()
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			rtt := float64(time.Since(t0).Microseconds()) / 1000.0
			conn.Close()
			return true, rtt, p
		}
		if strings.Contains(strings.ToLower(err.Error()), "refused") {
			rtt := float64(time.Since(t0).Microseconds()) / 1000.0
			return true, rtt, p
		}
	}
	return false, 0, 0
}

func runNativeMTR(ctx context.Context, target string, cycles int, maxHops int) ([]model.TraceHop, error) {
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "mtr", "--report", "--report-cycles", strconv.Itoa(cycles), "-m", strconv.Itoa(maxHops), "-n", target)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var hops []model.TraceHop
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Start:") || strings.HasPrefix(line, "HOST:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		hopStr := strings.TrimSuffix(fields[0], ".|--")
		hopNum, err := strconv.Atoi(hopStr)
		if err != nil {
			continue
		}
		loss, _ := strconv.ParseFloat(strings.TrimSuffix(fields[2], "%"), 64)
		sent, _ := strconv.Atoi(fields[3])
		last, _ := strconv.ParseFloat(fields[4], 64)
		avg, _ := strconv.ParseFloat(fields[5], 64)
		best, _ := strconv.ParseFloat(fields[6], 64)
		worst, _ := strconv.ParseFloat(fields[7], 64)
		stdev := 0.0
		if len(fields) >= 9 {
			stdev, _ = strconv.ParseFloat(fields[8], 64)
		}
		received := int(math.Round(float64(sent) * (1.0 - loss/100.0)))
		hops = append(hops, model.TraceHop{
			Hop:      hopNum,
			IP:       fields[1],
			Sent:     sent,
			Received: received,
			LossPct:  round2(loss),
			LastMs:   round2(last),
			AvgMs:    round2(avg),
			BestMs:   round2(best),
			WorstMs:  round2(worst),
			StDevMs:  round2(stdev),
		})
	}
	return hops, nil
}

func runSingleTrace(ctx context.Context, target string, maxHops int) []model.TraceHop {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(cctx, "tracert", "-d", "-h", strconv.Itoa(maxHops), "-w", "1000", target)
	} else {
		if _, err := exec.LookPath("traceroute"); err == nil {
			cmd = exec.CommandContext(cctx, "traceroute", "-n", "-m", strconv.Itoa(maxHops), "-w", "1", "-q", "3", target)
		} else if _, err := exec.LookPath("tracepath"); err == nil {
			cmd = exec.CommandContext(cctx, "tracepath", "-n", "-m", strconv.Itoa(maxHops), target)
		} else {
			return nil
		}
	}

	out, _ := cmd.CombinedOutput()
	return parseTraceOutput(string(out))
}

func runAggregatedTrace(ctx context.Context, target string, maxHops int, cycles int) []model.TraceHop {
	type agg struct {
		ip   string
		sent int
		rtts []float64
	}
	byHop := map[int]*agg{}
	maxSeen := 0

	for c := 0; c < cycles; c++ {
		if ctx.Err() != nil {
			break
		}
		hops := runSingleTrace(ctx, target, maxHops)
		if len(hops) == 0 && c == 0 {
			return nil
		}
		for _, h := range hops {
			if h.Hop > maxSeen {
				maxSeen = h.Hop
			}
			a, ok := byHop[h.Hop]
			if !ok {
				a = &agg{ip: h.IP}
				byHop[h.Hop] = a
			}
			if a.ip == "*" && h.IP != "*" {
				a.ip = h.IP
			}
			a.sent += maxInt(h.Sent, 1)
			if h.Received > 0 && h.AvgMs > 0 {
				a.rtts = append(a.rtts, h.AvgMs)
			}
		}
	}

	var result []model.TraceHop
	for i := 1; i <= maxSeen; i++ {
		a, ok := byHop[i]
		if !ok {
			continue
		}
		hop := model.TraceHop{
			Hop:  i,
			IP:   a.ip,
			Sent: a.sent,
		}
		if len(a.rtts) > 0 {
			hop.Received = len(a.rtts)
			sum, minV, maxV := 0.0, a.rtts[0], a.rtts[0]
			for _, v := range a.rtts {
				sum += v
				if v < minV {
					minV = v
				}
				if v > maxV {
					maxV = v
				}
			}
			hop.AvgMs = round2(sum / float64(len(a.rtts)))
			hop.BestMs = round2(minV)
			hop.WorstMs = round2(maxV)
			hop.LastMs = round2(a.rtts[len(a.rtts)-1])
			hop.LossPct = round2(float64(maxInt(hop.Sent-hop.Received, 0)) / float64(hop.Sent) * 100.0)
			if len(a.rtts) > 1 {
				var sq float64
				for _, v := range a.rtts {
					d := v - hop.AvgMs
					sq += d * d
				}
				hop.StDevMs = round2(math.Sqrt(sq / float64(len(a.rtts))))
			}
		} else {
			hop.LossPct = 100
		}
		result = append(result, hop)
	}
	return result
}

func parseTraceOutput(out string) []model.TraceHop {
	var hops []model.TraceHop
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hopStr := strings.TrimSuffix(fields[0], ":")
		hopNum, err := strconv.Atoi(hopStr)
		if err != nil || hopNum <= 0 || hopNum > 64 {
			continue
		}
		ip := reIPv4.FindString(line)
		if ip == "" {
			ip = "*"
		}
		matches := reMsVal.FindAllStringSubmatch(line, -1)
		var rtts []float64
		for _, m := range matches {
			if v, err := strconv.ParseFloat(m[1], 64); err == nil {
				rtts = append(rtts, v)
			}
		}
		hop := model.TraceHop{
			Hop:     hopNum,
			IP:      ip,
			Sent:    3,
			RawLine: line,
		}
		if len(rtts) > 0 {
			hop.Received = len(rtts)
			sum, minV, maxV := 0.0, rtts[0], rtts[0]
			for _, v := range rtts {
				sum += v
				if v < minV {
					minV = v
				}
				if v > maxV {
					maxV = v
				}
			}
			hop.LastMs = round2(rtts[len(rtts)-1])
			hop.AvgMs = round2(sum / float64(len(rtts)))
			hop.BestMs = round2(minV)
			hop.WorstMs = round2(maxV)
			if hop.Received > hop.Sent {
				hop.Sent = hop.Received
			}
			hop.LossPct = round2(float64(hop.Sent-hop.Received) / float64(hop.Sent) * 100.0)
		} else {
			hop.LossPct = 100
		}
		hops = append(hops, hop)
	}
	return hops
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}
