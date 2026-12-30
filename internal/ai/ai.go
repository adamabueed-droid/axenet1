package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"axenet/internal/model"
	"axenet/internal/monitor"
)

// Analyze runs the deterministic AXENET Expert Diagnostic Engine and optionally enriches with an LLM provider.
func Analyze(ctx context.Context, req model.AIRequest, netInfo *model.NetworkInfo, mon *monitor.Snapshot, history []model.ReportItem) model.AIResponse {
	resp := runLocalExpert(req.Question, netInfo, mon, history)
	resp.GeneratedAt = time.Now().UTC().Format(time.RFC3339)

	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	if provider == "" || provider == "local" {
		return resp
	}

	apiKey := strings.TrimSpace(req.APIKey)
	switch provider {
	case "openai":
		if apiKey == "" {
			apiKey = os.Getenv("OPENAI_API_KEY")
		}
	case "gemini":
		if apiKey == "" {
			apiKey = os.Getenv("GEMINI_API_KEY")
		}
	case "anthropic":
		if apiKey == "" {
			apiKey = os.Getenv("ANTHROPIC_API_KEY")
		}
	}

	if apiKey == "" {
		resp.LLMError = fmt.Sprintf("No API key provided for %q — showing AXENET Local Expert analysis.", provider)
		return resp
	}

	summaryText, err := callLLM(ctx, provider, apiKey, req.Model, req.Endpoint, req.Question, resp, netInfo, mon)
	if err != nil {
		resp.LLMError = fmt.Sprintf("%s fallback to local expert: %v", provider, err)
		return resp
	}
	resp.Summary = summaryText
	resp.Engine = fmt.Sprintf("AXENET Expert + %s", strings.ToUpper(provider))
	resp.LLMUsed = true
	return resp
}

func runLocalExpert(question string, netInfo *model.NetworkInfo, mon *monitor.Snapshot, history []model.ReportItem) model.AIResponse {
	score := 100
	var findings []model.DiagnosticFinding
	var nextSteps []string

	// 1. Network configuration health
	if netInfo != nil {
		if netInfo.Gateway == "" {
			score -= 20
			findings = append(findings, model.DiagnosticFinding{
				Severity:       "critical",
				Category:       "Connectivity",
				Title:          "No Default Gateway Detected",
				Evidence:       "Local routing table returned no default IPv4 gateway.",
				Recommendation: "Verify DHCP lease, cable/Wi-Fi association, or static IP gateway configuration.",
			})
			nextSteps = append(nextSteps, "Renew DHCP lease and check physical/Wi-Fi link status.")
		}
		if len(netInfo.DNSServers) == 0 {
			score -= 12
			findings = append(findings, model.DiagnosticFinding{
				Severity:       "warning",
				Category:       "DNS",
				Title:          "No System DNS Resolvers Found",
				Evidence:       "System resolver configuration returned empty nameserver list.",
				Recommendation: "Configure reliable DNS servers (e.g., 1.1.1.1, 8.8.8.8, or internal AD DNS).",
			})
		}
		if strings.Contains(strings.ToLower(netInfo.PublicIP), "unavailable") {
			score -= 8
			findings = append(findings, model.DiagnosticFinding{
				Severity:       "warning",
				Category:       "WAN / Internet",
				Title:          "Public IP / External Lookup Unavailable",
				Evidence:       netInfo.PublicIP,
				Recommendation: "Check upstream router WAN link, captive portal, proxy, or outbound HTTPS firewall rules.",
			})
		}
	}

	// 2. Continuous Monitor: problem devices, rogue hosts, MAC conflicts, risky/down ports
	if mon != nil {
		if mon.CriticalAlerts > 0 {
			score -= minInt(mon.CriticalAlerts*10, 35)
		}
		if mon.WarningAlerts > 0 {
			score -= minInt(mon.WarningAlerts*4, 20)
		}

		// Surface top 5 most problematic devices directly
		count := 0
		for _, d := range mon.Devices {
			if d.ProblemScore <= 0 && d.Status == "healthy" {
				continue
			}
			sev := "warning"
			if d.ProblemScore >= 50 || d.Status == "critical" {
				sev = "critical"
			}
			name := d.IP
			if d.Hostname != "" {
				name = fmt.Sprintf("%s (%s)", d.IP, d.Hostname)
			}
			evidence := strings.Join(d.Reasons, "; ")
			if evidence == "" {
				evidence = fmt.Sprintf("Status: %s, RTT: %.1f ms, Loss: %.0f%%", d.Status, d.AvgRTTMs, d.LossPct)
			}
			rec := "Inspect this device directly, verify its switch port/VLAN assignment, and run a targeted port scan."
			if !d.IsKnown {
				rec = "Verify device ownership via MAC vendor (" + d.Vendor + "). Isolate or block at switch/DHCP if unauthorized."
			} else if len(d.RiskyOpen) > 0 {
				rec = fmt.Sprintf("Close or firewall unnecessary exposed ports (%v), or restrict access via management VLAN / VPN.", d.RiskyOpen)
			} else if !d.Online && d.IsGateway {
				rec = "Check upstream router/gateway power, uplink cable, and core switch immediately."
			} else if d.LossPct > 15 || d.AvgRTTMs > 100 {
				rec = "Check Wi-Fi signal strength, duplex mismatch, cabling, or saturating traffic on this host."
			}
			findings = append(findings, model.DiagnosticFinding{
				Severity:       sev,
				Category:       "Problem Device",
				Title:          fmt.Sprintf("Flagged Host %s — Problem Score %d/100", name, d.ProblemScore),
				Evidence:       evidence,
				Recommendation: rec,
			})
			count++
			if count >= 5 {
				break
			}
		}

		// Specific alert categories
		for _, a := range mon.Alerts {
			if a.Acked {
				continue
			}
			if a.Category == "mac_change" || a.Category == "ip_conflict" {
				nextSteps = append(nextSteps, fmt.Sprintf("Investigate possible IP conflict/ARP spoof on %s immediately (%s).", a.DeviceIP, a.Detail))
			} else if a.Category == "port_down" {
				nextSteps = append(nextSteps, fmt.Sprintf("Restore or inspect downed critical service TCP/%d on %s.", a.Port, a.DeviceIP))
			}
		}
	}

	// 3. Scan recent session history across modules
	for i := len(history) - 1; i >= 0 && i >= len(history)-15; i-- {
		item := history[i]
		if item.Status == "error" || item.Status == "warn" {
			sev := "warning"
			if item.Status == "error" {
				sev = "critical"
				score -= 8
			} else {
				score -= 3
			}
			findings = append(findings, model.DiagnosticFinding{
				Severity:       sev,
				Category:       strings.ToUpper(item.Module),
				Title:          item.Title,
				Evidence:       item.Summary,
				Recommendation: recommendationForModule(item.Module, item.Summary),
			})
		}
	}

	if score < 0 {
		score = 0
	}

	if len(findings) == 0 {
		findings = append(findings, model.DiagnosticFinding{
			Severity:       "ok",
			Category:       "Overall Health",
			Title:          "No Active Anomalies Detected",
			Evidence:       "Collected local network checks and monitor history show no active critical or warning conditions.",
			Recommendation: "Keep the Watchdog Monitor enabled to catch intermittent drops, rogue devices, or newly opened ports over time.",
		})
		nextSteps = append(nextSteps,
			"Start continuous Watchdog Monitoring to establish a device & port baseline.",
			"Run Connection Diagnostics (MTR) and DNS/Firewall checks for full customer sign-off.",
		)
	} else {
		nextSteps = append(nextSteps,
			"Prioritize critical problem devices first (IP conflicts, gateway drops, risky open ports).",
			"Re-run targeted ping/MTR and port scan after remediation to confirm recovery.",
			"Export a diagnostic report for customer or ticketing system documentation.",
		)
	}

	q := strings.TrimSpace(question)
	summary := fmt.Sprintf("AXENET health score is %d/100 with %d finding(s).", score, len(findings))
	if mon != nil {
		summary = fmt.Sprintf("AXENET health score is %d/100. Monitor tracks %d device(s) (%d online, %d flagged with problems, %d critical alert(s), %d warning(s)).",
			score, mon.TotalDevices, mon.OnlineDevices, mon.ProblemDevices, mon.CriticalAlerts, mon.WarningAlerts)
	}
	if q != "" {
		summary += " Focus query analyzed: \"" + q + "\"."
	}

	return model.AIResponse{
		Engine:      "AXENET Local Expert Engine",
		HealthScore: score,
		Summary:     summary,
		Findings:    findings,
		NextSteps:   dedupeStrings(nextSteps),
	}
}

func recommendationForModule(mod, summary string) string {
	low := strings.ToLower(summary)
	switch mod {
	case "ping", "traceroute", "mtr":
		if strings.Contains(low, "loss") {
			return "Packet loss indicates link saturation, faulty cabling, Wi-Fi interference, or an overloaded intermediate hop."
		}
		return "Check high-latency hops in MTR and compare LAN gateway RTT vs. ISP hop RTT."
	case "portscan":
		return "Review open administrative/database ports (23, 21, 445, 3389, 5900, 6379) and close unnecessary exposure."
	case "dns":
		return "Ensure single SPF record, valid DKIM selector keys, and enforced DMARC policy (p=quarantine or p=reject)."
	case "voip":
		return "Disable SIP ALG on routers, prioritize RTP/SIP via QoS (DSCP EF 46), and verify UDP 5060 & RTP ports."
	case "firewall":
		return "Inspect outbound egress blocks, default route priority, and VPN split-tunnel configuration."
	case "speedtest":
		return "Verify link speed negotiation (100/1000 Mbps), Wi-Fi band (5/6 GHz), and WAN congestion."
	default:
		return "Review diagnostic details and confirm against network baseline."
	}
}

func callLLM(ctx context.Context, provider, apiKey, modelName, endpoint, question string, local model.AIResponse, netInfo *model.NetworkInfo, mon *monitor.Snapshot) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()

	contextPayload, _ := json.MarshalIndent(map[string]any{
		"question":     question,
		"health_score": local.HealthScore,
		"findings":     local.Findings,
		"network":      netInfo,
		"monitor_stats": func() any {
			if mon == nil {
				return nil
			}
			return map[string]any{
				"total_devices":   mon.TotalDevices,
				"problem_devices": mon.ProblemDevices,
				"critical_alerts": mon.CriticalAlerts,
				"warning_alerts":  mon.WarningAlerts,
			}
		}(),
	}, "", "  ")

	sysPrompt := "You are AXENET, a senior network engineer assistant. Write a concise, actionable root-cause summary (4-6 sentences) citing the exact devices, IPs, ports, and metrics provided. Prioritize fixing problematic devices and security risks."
	userPrompt := string(contextPayload)

	client := &http.Client{Timeout: 16 * time.Second}

	switch provider {
	case "openai":
		if modelName == "" {
			modelName = "gpt-4o-mini"
		}
		if endpoint == "" {
			endpoint = "https://api.openai.com/v1/chat/completions"
		}
		body, _ := json.Marshal(map[string]any{
			"model": modelName,
			"messages": []map[string]string{
				{"role": "system", "content": sysPrompt},
				{"role": "user", "content": userPrompt},
			},
			"temperature": 0.2,
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+apiKey)
		req.Header.Set("Content-Type", "application/json")
		r, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer r.Body.Close()
		if r.StatusCode >= 400 {
			return "", fmt.Errorf("HTTP %d", r.StatusCode)
		}
		var out struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil || len(out.Choices) == 0 {
			return "", fmt.Errorf("invalid OpenAI response")
		}
		return strings.TrimSpace(out.Choices[0].Message.Content), nil

	case "gemini":
		if modelName == "" {
			modelName = "gemini-2.0-flash"
		}
		url := fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent?key=%s", modelName, apiKey)
		body, _ := json.Marshal(map[string]any{
			"contents": []map[string]any{
				{"parts": []map[string]string{{"text": sysPrompt + "\n\n" + userPrompt}}},
			},
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		r, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer r.Body.Close()
		if r.StatusCode >= 400 {
			return "", fmt.Errorf("HTTP %d", r.StatusCode)
		}
		var out struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
		}
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil || len(out.Candidates) == 0 || len(out.Candidates[0].Content.Parts) == 0 {
			return "", fmt.Errorf("invalid Gemini response")
		}
		return strings.TrimSpace(out.Candidates[0].Content.Parts[0].Text), nil

	case "anthropic":
		if modelName == "" {
			modelName = "claude-3-5-sonnet-latest"
		}
		body, _ := json.Marshal(map[string]any{
			"model":      modelName,
			"max_tokens": 500,
			"system":     sysPrompt,
			"messages": []map[string]string{
				{"role": "user", "content": userPrompt},
			},
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.anthropic.com/v1/messages", bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		req.Header.Set("x-api-key", apiKey)
		req.Header.Set("anthropic-version", "2023-06-01")
		req.Header.Set("Content-Type", "application/json")
		r, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer r.Body.Close()
		if r.StatusCode >= 400 {
			return "", fmt.Errorf("HTTP %d", r.StatusCode)
		}
		var out struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		}
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil || len(out.Content) == 0 {
			return "", fmt.Errorf("invalid Anthropic response")
		}
		return strings.TrimSpace(out.Content[0].Text), nil
	}
	return "", fmt.Errorf("unsupported provider %q", provider)
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
