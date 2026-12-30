package speedtest

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"axenet/internal/diag"
	"axenet/internal/model"
)

// Run executes latency/jitter probes plus download and upload throughput measurements.
func Run(ctx context.Context, req model.SpeedTestRequest, localListenAddr string) model.SpeedTestResult {
	start := time.Now()
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "auto"
	}
	payloadMB := req.PayloadMB
	if payloadMB <= 0 || payloadMB > 25 {
		payloadMB = 8
	}
	pingTarget := strings.TrimSpace(req.PingTarget)
	if pingTarget == "" {
		pingTarget = "1.1.1.1"
	}

	res := model.SpeedTestResult{
		Mode:      mode,
		StartedAt: start.UTC().Format(time.RFC3339),
	}

	client := &http.Client{Timeout: 18 * time.Second}
	usedMode := mode
	dlBytes, ulBytes := int64(0), int64(0)
	dlDur, ulDur := time.Duration(0), time.Duration(0)

	tryInternet := mode == "auto" || mode == "internet"
	if tryInternet {
		dlURL := req.ServerURL
		if dlURL == "" {
			dlURL = fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", payloadMB*1024*1024)
		}
		ulURL := "https://speed.cloudflare.com/__up"
		if req.ServerURL != "" {
			ulURL = req.ServerURL
		}

		// Measure latency & jitter to pingTarget.
		ps := diag.PingBatch(ctx, pingTarget, 6, 120, 1200)
		res.LatencyMs = ps.AvgMs
		res.MinLatencyMs = ps.MinMs
		res.MaxLatencyMs = ps.MaxMs
		res.JitterMs = ps.JitterMs

		n, d, err := measureDownload(ctx, client, dlURL)
		if err == nil && n > 0 && d > 0 {
			usedMode = "internet"
			res.Server = "Cloudflare Speed Test"
			if req.ServerURL != "" {
				res.Server = req.ServerURL
			}
			dlBytes = n
			dlDur = d

			un, ud, uerr := measureUpload(ctx, client, ulURL, maxInt(payloadMB/2, 2)*1024*1024)
			if uerr == nil && un > 0 && ud > 0 {
				ulBytes = un
				ulDur = ud
			} else if uerr != nil {
				res.Notes = append(res.Notes, fmt.Sprintf("Upload probe skipped/failed: %v", uerr))
			}
		} else if mode == "internet" {
			res.Notes = append(res.Notes, fmt.Sprintf("Internet speed test unreachable: %v", err))
		} else {
			res.Notes = append(res.Notes, "External speed test unreachable; fell back to local HTTP engine loopback benchmark.")
		}
	}

	if dlBytes == 0 && (mode == "loopback" || mode == "auto") && localListenAddr != "" {
		usedMode = "loopback"
		res.Server = "Local AXENET Loopback (" + localListenAddr + ")"
		baseURL := "http://" + localListenAddr
		dlSize := 16 * 1024 * 1024

		// Latency/jitter against loopback HTTP.
		var rtts []float64
		for i := 0; i < 8; i++ {
			t0 := time.Now()
			r, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/health", nil)
			if err != nil {
				break
			}
			resp, err := client.Do(r)
			if err != nil {
				break
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			rtts = append(rtts, float64(time.Since(t0).Microseconds())/1000.0)
		}
		fillLatency(&res, rtts)

		if n, d, err := measureDownload(ctx, client, fmt.Sprintf("%s/api/speedtest/sink?bytes=%d", baseURL, dlSize)); err == nil {
			dlBytes = n
			dlDur = d
		}
		if n, d, err := measureUpload(ctx, client, baseURL+"/api/speedtest/upload", 8*1024*1024); err == nil {
			ulBytes = n
			ulDur = d
		}
		res.Notes = append(res.Notes, "Loopback mode measures local stack & HTTP throughput, not ISP WAN bandwidth.")
	}

	res.Mode = usedMode
	res.DownloadedByte = dlBytes
	res.UploadedByte = ulBytes
	if dlDur > 0 {
		res.DownloadMbps = round2((float64(dlBytes) * 8.0) / dlDur.Seconds() / 1_000_000.0)
	}
	if ulDur > 0 {
		res.UploadMbps = round2((float64(ulBytes) * 8.0) / ulDur.Seconds() / 1_000_000.0)
	}
	res.QualityGrade = computeGrade(res)
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

func measureDownload(ctx context.Context, client *http.Client, url string) (int64, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("User-Agent", "AXENET-Toolkit/1.0")
	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	n, err := io.Copy(io.Discard, resp.Body)
	return n, time.Since(t0), err
}

func measureUpload(ctx context.Context, client *http.Client, url string, size int) (int64, time.Duration, error) {
	payload := bytes.Repeat([]byte("AXENET01"), size/8)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "AXENET-Toolkit/1.0")
	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return int64(len(payload)), time.Since(t0), nil
}

func fillLatency(res *model.SpeedTestResult, rtts []float64) {
	if len(rtts) == 0 {
		return
	}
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
	res.MinLatencyMs = round2(minV)
	res.MaxLatencyMs = round2(maxV)
	res.LatencyMs = round2(sum / float64(len(rtts)))
	if len(rtts) > 1 {
		diff := 0.0
		for i := 1; i < len(rtts); i++ {
			diff += math.Abs(rtts[i] - rtts[i-1])
		}
		res.JitterMs = round2(diff / float64(len(rtts)-1))
	}
}

func computeGrade(r model.SpeedTestResult) string {
	if r.DownloadMbps == 0 {
		return "N/A"
	}
	switch {
	case r.DownloadMbps >= 100 && r.LatencyMs < 30 && r.JitterMs < 10:
		return "A+ (Excellent)"
	case r.DownloadMbps >= 50 && r.LatencyMs < 60 && r.JitterMs < 20:
		return "A (Strong)"
	case r.DownloadMbps >= 25 && r.LatencyMs < 100:
		return "B (Good)"
	case r.DownloadMbps >= 10:
		return "C (Fair)"
	default:
		return "D (Degraded)"
	}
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
