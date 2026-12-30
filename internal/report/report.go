package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"sync"
	"time"

	"axenet/internal/model"
	"axenet/internal/monitor"
)

// Store keeps recent diagnostic runs in memory for reporting & AI triage.
type Store struct {
	mu    sync.RWMutex
	items []model.ReportItem
	seq   int64
}

func NewStore() *Store {
	return &Store{items: make([]model.ReportItem, 0, 64)}
}

func (s *Store) Add(module, title, target, status, summary string, data any) model.ReportItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	item := model.ReportItem{
		ID:        fmt.Sprintf("rep-%d", s.seq),
		Module:    module,
		Title:     title,
		Target:    target,
		Status:    status,
		Summary:   summary,
		Timestamp: time.Now().UTC(),
		Data:      data,
	}
	s.items = append(s.items, item)
	if len(s.items) > 100 {
		s.items = s.items[len(s.items)-100:]
	}
	return item
}

func (s *Store) List() []model.ReportItem {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.ReportItem, len(s.items))
	for i := range s.items {
		out[len(s.items)-1-i] = s.items[i]
	}
	return out
}

func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items = nil
}

// RenderCSV exports diagnostic history as CSV.
func RenderCSV(items []model.ReportItem) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.Write([]string{"ID", "Timestamp", "Module", "Status", "Target", "Title", "Summary"})
	for _, it := range items {
		w.Write([]string{
			it.ID,
			it.Timestamp.Format(time.RFC3339),
			it.Module,
			it.Status,
			it.Target,
			it.Title,
			it.Summary,
		})
	}
	w.Flush()
	return buf.String()
}

// RenderJSON exports the complete structured report bundle.
func RenderJSON(exp model.ReportExport, mon *monitor.Snapshot) []byte {
	payload := map[string]any{
		"report":  exp,
		"monitor": mon,
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	return b
}

// RenderHTML generates a clean, printable HTML report for customers and technicians.
func RenderHTML(exp model.ReportExport, mon *monitor.Snapshot) string {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>`)
	b.WriteString(html.EscapeString(exp.Title))
	b.WriteString(`</title><style>
body{font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:#111827;background:#f8fafc;margin:0;padding:32px;line-height:1.5}
.wrap{max-width:960px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:32px}
header{display:flex;justify-content:space-between;align-items:flex-start;border-bottom:2px solid #0f172a;padding-bottom:16px;margin-bottom:24px}
h1{margin:0;font-size:22px;letter-spacing:-0.02em}
.sub{color:#475569;font-size:13px;margin-top:4px}
h2{font-size:15px;text-transform:uppercase;letter-spacing:0.06em;color:#334155;margin:28px 0 12px;border-bottom:1px solid #e2e8f0;padding-bottom:6px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:20px}
.kpi{background:#f1f5f9;border-radius:8px;padding:12px 14px}
.kpi .label{font-size:11px;text-transform:uppercase;color:#64748b;letter-spacing:0.05em}
.kpi .val{font-size:18px;font-weight:600;margin-top:2px;font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #e2e8f0;vertical-align:top}
th{background:#f8fafc;font-weight:600;color:#475569;font-size:12px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;text-transform:uppercase}
.ok,.healthy{background:#dcfce7;color:#166534}
.warn,.warning{background:#fef3c7;color:#92400e}
.error,.critical,.offline{background:#fee2e2;color:#991b1b}
.info{background:#e0f2fe;color:#075985}
.finding{border:1px solid #e2e8f0;border-radius:8px;padding:12px 14px;margin-bottom:10px}
@media print{body{background:#fff;padding:0}.wrap{border:none;padding:0}}
</style></head><body><div class="wrap">`)

	fmt.Fprintf(&b, `<header><div><h1>AXENET — %s</h1><div class="sub">Network Diagnostics &amp; Intelligence &middot; Discover. Diagnose. Resolve.</div></div><div class="sub" style="text-align:right">Generated %s<br>%s / %s</div></header>`,
		html.EscapeString(exp.Title),
		html.EscapeString(exp.GeneratedAt),
		html.EscapeString(exp.Platform.OS),
		html.EscapeString(exp.Platform.Arch))

	b.WriteString(`<div class="meta">`)
	writeKPI(&b, "Customer", nonEmpty(exp.Customer, "—"))
	writeKPI(&b, "Technician", nonEmpty(exp.Technician, "—"))
	if exp.Network != nil {
		writeKPI(&b, "Gateway", nonEmpty(exp.Network.Gateway, "—"))
		writeKPI(&b, "Public IP", nonEmpty(exp.Network.PublicIP, "—"))
	}
	if exp.AIAnalysis != nil {
		writeKPI(&b, "AI Health Score", fmt.Sprintf("%d / 100", exp.AIAnalysis.HealthScore))
	}
	b.WriteString(`</div>`)

	if exp.Notes != "" {
		fmt.Fprintf(&b, `<p style="font-size:13px;color:#334155"><strong>Notes:</strong> %s</p>`, html.EscapeString(exp.Notes))
	}

	if exp.AIAnalysis != nil {
		b.WriteString(`<h2>AI Diagnostic Summary</h2>`)
		fmt.Fprintf(&b, `<p style="font-size:14px">%s</p>`, html.EscapeString(exp.AIAnalysis.Summary))
		for _, f := range exp.AIAnalysis.Findings {
			fmt.Fprintf(&b, `<div class="finding"><span class="badge %s">%s</span> <strong>%s</strong> <span style="color:#64748b;font-size:12px">(%s)</span><div style="font-size:13px;margin-top:6px">%s</div><div style="font-size:12px;color:#0f766e;margin-top:4px"><strong>Action:</strong> %s</div></div>`,
				html.EscapeString(f.Severity),
				html.EscapeString(f.Severity),
				html.EscapeString(f.Title),
				html.EscapeString(f.Category),
				html.EscapeString(f.Evidence),
				html.EscapeString(f.Recommendation))
		}
	}

	if mon != nil && len(mon.Devices) > 0 {
		b.WriteString(`<h2>Watchdog Monitor — Device Health &amp; Risk</h2>`)
		b.WriteString(`<table><thead><tr><th>IP</th><th>MAC / Vendor</th><th>Status</th><th>Problem Score</th><th>Open Ports</th><th>Findings</th></tr></thead><tbody>`)
		for _, d := range mon.Devices {
			fmt.Fprintf(&b, `<tr><td class="mono">%s</td><td><span class="mono">%s</span><br><small style="color:#64748b">%s</small></td><td><span class="badge %s">%s</span></td><td class="mono">%d/100</td><td class="mono">%v</td><td>%s</td></tr>`,
				html.EscapeString(d.IP),
				html.EscapeString(nonEmpty(d.MAC, "—")),
				html.EscapeString(d.Vendor),
				html.EscapeString(d.Status),
				html.EscapeString(d.Status),
				d.ProblemScore,
				d.OpenPorts,
				html.EscapeString(strings.Join(d.Reasons, "; ")))
		}
		b.WriteString(`</tbody></table>`)
	}

	b.WriteString(`<h2>Diagnostic History</h2>`)
	if len(exp.Items) == 0 {
		b.WriteString(`<p class="sub">No diagnostic runs recorded yet.</p>`)
	} else {
		b.WriteString(`<table><thead><tr><th>Time (UTC)</th><th>Module</th><th>Target</th><th>Status</th><th>Summary</th></tr></thead><tbody>`)
		for _, it := range exp.Items {
			fmt.Fprintf(&b, `<tr><td class="mono">%s</td><td>%s</td><td class="mono">%s</td><td><span class="badge %s">%s</span></td><td>%s</td></tr>`,
				html.EscapeString(it.Timestamp.Format("2006-01-02 15:04:05")),
				html.EscapeString(strings.ToUpper(it.Module)),
				html.EscapeString(nonEmpty(it.Target, "—")),
				html.EscapeString(it.Status),
				html.EscapeString(it.Status),
				html.EscapeString(it.Summary))
		}
		b.WriteString(`</tbody></table>`)
	}

	b.WriteString(`</div></body></html>`)
	return b.String()
}

func writeKPI(b *strings.Builder, label, val string) {
	fmt.Fprintf(b, `<div class="kpi"><div class="label">%s</div><div class="val">%s</div></div>`,
		html.EscapeString(label), html.EscapeString(val))
}

func nonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
