package voip

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"axenet/internal/model"
)

// Diagnose sends SIP OPTIONS (and optional unauthenticated REGISTER probe) to check VoIP reachability, latency, jitter, and MOS.
func Diagnose(ctx context.Context, req model.VoIPRequest) model.VoIPResult {
	start := time.Now()
	server := strings.TrimSpace(req.Server)
	port := req.Port
	if port <= 0 || port > 65535 {
		port = 5060
	}
	transport := strings.ToLower(strings.TrimSpace(req.Transport))
	if transport != "tcp" {
		transport = "udp"
	}
	domain := strings.TrimSpace(req.Domain)
	if domain == "" {
		domain = server
	}
	probes := req.Probes
	if probes <= 0 || probes > 20 {
		probes = 5
	}
	timeoutMs := req.TimeoutMs
	if timeoutMs < 300 || timeoutMs > 8000 {
		timeoutMs = 1500
	}

	res := model.VoIPResult{
		Server:           server,
		Port:             port,
		Transport:        transport,
		StartedAt:        start.UTC().Format(time.RFC3339),
		RegistrationHint: "Not tested",
	}
	if server == "" {
		res.RegistrationHint = "SIP server hostname or IP is required."
		return res
	}

	addr := net.JoinHostPort(server, strconv.Itoa(port))
	var rtts []float64
	received := 0

	for i := 1; i <= probes; i++ {
		if ctx.Err() != nil {
			break
		}
		method := "OPTIONS"
		if i == probes && req.Username != "" {
			method = "REGISTER"
		}
		raw, rtt, err := sendSIP(ctx, transport, addr, method, domain, server, req.Username, i, time.Duration(timeoutMs)*time.Millisecond)
		if err != nil {
			continue
		}
		received++
		rtts = append(rtts, rtt)
		if res.RawResponse == "" {
			if len(raw) > 800 {
				res.RawResponse = raw[:800]
			} else {
				res.RawResponse = raw
			}
		}
		code, text, ua, authHdr := parseSIPResponse(raw)
		if code > 0 {
			res.Reachable = true
			res.SIPStatusCode = code
			res.SIPStatusText = text
		}
		if ua != "" && res.UserAgent == "" {
			res.UserAgent = ua
		}
		if authHdr != "" {
			res.AuthChallenge = authHdr
		}
	}

	if probes > 0 {
		res.PacketLossPct = round2(float64(probes-received) / float64(probes) * 100.0)
	}
	if len(rtts) > 0 {
		minV, maxV, sum := rtts[0], rtts[0], 0.0
		for _, v := range rtts {
			sum += v
			if v < minV {
				minV = v
			}
			if v > maxV {
				maxV = v
			}
		}
		res.MinRTTMs = round2(minV)
		res.MaxRTTMs = round2(maxV)
		res.AvgRTTMs = round2(sum / float64(len(rtts)))
		if len(rtts) > 1 {
			var diff float64
			for i := 1; i < len(rtts); i++ {
				diff += math.Abs(rtts[i] - rtts[i-1])
			}
			res.JitterMs = round2(diff / float64(len(rtts)-1))
		}
		res.MOS = estimateMOS(res.AvgRTTMs, res.JitterMs, res.PacketLossPct)
	}

	// Interpret SIP registration readiness.
	switch {
	case !res.Reachable:
		res.RegistrationHint = fmt.Sprintf("No SIP response on %s/%d (%s). Check firewall, SIP ALG, ISP blocking port 5060, or try TCP/TLS (5061).", server, port, strings.ToUpper(transport))
		res.NATWarnings = append(res.NATWarnings, "SIP signaling unreachable — verify UDP/TCP 5060 and RTP media range (typically UDP 10000–20000).")
	case res.SIPStatusCode == 401 || res.SIPStatusCode == 407:
		res.RegistrationHint = fmt.Sprintf("PBX reachable and challenging authentication (%d %s). SIP registration path is healthy.", res.SIPStatusCode, res.SIPStatusText)
	case res.SIPStatusCode == 200:
		res.RegistrationHint = "PBX responded 200 OK — SIP signaling path is open and responsive."
	case res.SIPStatusCode == 403 || res.SIPStatusCode == 404:
		res.RegistrationHint = fmt.Sprintf("PBX responded %d %s — verify extension/username, domain, or IP ACL allowlist.", res.SIPStatusCode, res.SIPStatusText)
	default:
		res.RegistrationHint = fmt.Sprintf("PBX responded %d %s.", res.SIPStatusCode, res.SIPStatusText)
	}

	if res.JitterMs > 30 {
		res.NATWarnings = append(res.NATWarnings, fmt.Sprintf("High jitter (%.1f ms) — expect choppy audio or packet discards in jitter buffer.", res.JitterMs))
	}
	if res.AvgRTTMs > 150 {
		res.NATWarnings = append(res.NATWarnings, fmt.Sprintf("High latency (%.1f ms) — calls may exhibit noticeable talk-over delay.", res.AvgRTTMs))
	}
	if res.PacketLossPct > 2 {
		res.NATWarnings = append(res.NATWarnings, fmt.Sprintf("Elevated packet loss (%.1f%%) — QoS/DSCP (EF 46) or ISP link inspection recommended.", res.PacketLossPct))
	}
	if transport == "udp" && port == 5060 && res.Reachable {
		res.NATWarnings = append(res.NATWarnings, "Tip: Disable SIP ALG on the router/firewall if one-way audio or dropped registrations occur.")
	}

	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

func sendSIP(ctx context.Context, transport, addr, method, domain, host, username string, cseq int, timeout time.Duration) (string, float64, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, transport, addr)
	if err != nil {
		return "", 0, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	localAddr := conn.LocalAddr().String()
	localHost, localPort, err := net.SplitHostPort(localAddr)
	if err != nil {
		localHost = "127.0.0.1"
		localPort = "5060"
	}
	branch := "z9hG4bK-" + randHex(6)
	callID := randHex(8) + "@axenet"
	tag := randHex(5)

	uri := "sip:" + domain
	user := username
	if user == "" {
		user = "axenet-probe"
	}
	if method == "OPTIONS" {
		uri = "sip:" + host
	}

	msg := fmt.Sprintf(
		"%s %s SIP/2.0\r\n"+
			"Via: SIP/2.0/%s %s:%s;branch=%s;rport\r\n"+
			"Max-Forwards: 70\r\n"+
			"To: <sip:%s@%s>\r\n"+
			"From: \"AXENET\" <sip:%s@%s>;tag=%s\r\n"+
			"Call-ID: %s\r\n"+
			"CSeq: %d %s\r\n"+
			"Contact: <sip:%s@%s:%s;transport=%s>\r\n"+
			"User-Agent: AXENET-Toolkit/1.0\r\n"+
			"Accept: application/sdp\r\n"+
			"Content-Length: 0\r\n\r\n",
		method, uri,
		strings.ToUpper(transport), localHost, localPort, branch,
		user, domain,
		user, domain, tag,
		callID,
		cseq, method,
		user, localHost, localPort, transport,
	)

	t0 := time.Now()
	if _, err := conn.Write([]byte(msg)); err != nil {
		return "", 0, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	rtt := float64(time.Since(t0).Microseconds()) / 1000.0
	if err != nil {
		return "", 0, err
	}
	return string(buf[:n]), rtt, nil
}

func parseSIPResponse(raw string) (int, string, string, string) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	code := 0
	text := ""
	ua := ""
	auth := ""
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if i == 0 && strings.HasPrefix(strings.ToUpper(line), "SIP/2.0") {
			parts := strings.SplitN(line, " ", 3)
			if len(parts) >= 2 {
				code, _ = strconv.Atoi(parts[1])
			}
			if len(parts) >= 3 {
				text = parts[2]
			}
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "user-agent:") || strings.HasPrefix(lower, "server:") {
			ua = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		}
		if strings.HasPrefix(lower, "www-authenticate:") || strings.HasPrefix(lower, "proxy-authenticate:") {
			auth = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		}
	}
	return code, text, ua, auth
}

// estimateMOS computes a simplified E-model MOS estimate (1.0 - 4.5).
func estimateMOS(rttMs, jitterMs, lossPct float64) float64 {
	effLat := rttMs/2.0 + jitterMs*2.0 + 10.0
	var r float64
	if effLat < 160 {
		r = 93.2 - effLat/40.0
	} else {
		r = 93.2 - (effLat-120.0)/10.0
	}
	r -= lossPct * 2.5
	if r < 0 {
		r = 0
	}
	if r > 100 {
		r = 100
	}
	mos := 1.0 + 0.035*r + r*(r-60.0)*(100.0-r)*7.0e-6
	if mos < 1.0 {
		mos = 1.0
	}
	if mos > 4.5 {
		mos = 4.5
	}
	return round2(mos)
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}
