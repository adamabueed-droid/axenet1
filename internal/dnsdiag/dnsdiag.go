package dnsdiag

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"axenet/internal/model"
)

var defaultDKIMSelectors = []string{"default", "google", "selector1", "selector2", "k1", "s1", "s2", "mail", "dkim"}

// Diagnose runs DNS record lookups, reverse PTR, SPF, DKIM, and DMARC checks.
func Diagnose(ctx context.Context, query string, resolver string, selectors []string) model.DNSResult {
	start := time.Now()
	q := strings.TrimSpace(strings.TrimSuffix(query, "."))
	res := model.DNSResult{
		Query:     q,
		Resolver:  "System Default",
		Records:   []model.DNSRecord{},
		DKIM:      map[string]model.EmailAuthCheck{},
		StartedAt: start.UTC().Format(time.RFC3339),
	}
	if q == "" {
		res.Notes = append(res.Notes, "Empty DNS query.")
		return res
	}

	r := net.DefaultResolver
	resolver = strings.TrimSpace(resolver)
	if resolver != "" {
		addr := resolver
		if !strings.Contains(addr, ":") {
			addr += ":53"
		}
		res.Resolver = resolver
		r = &net.Resolver{
			PreferGo: true,
			Dial: func(dctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2500 * time.Millisecond}
				return d.DialContext(dctx, "udp", addr)
			},
		}
	}

	// If IP address, run reverse DNS PTR lookup.
	if ip := net.ParseIP(q); ip != nil {
		cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		ptrs, err := r.LookupAddr(cctx, q)
		cancel()
		res.LatencyMs = round2(float64(time.Since(start).Microseconds()) / 1000.0)
		if err != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("Reverse PTR lookup failed: %v", err))
		} else {
			for _, p := range ptrs {
				clean := strings.TrimSuffix(p, ".")
				res.ReversePTR = append(res.ReversePTR, clean)
				res.Records = append(res.Records, model.DNSRecord{Type: "PTR", Name: q, Value: clean})
			}
		}
		res.SPF = model.EmailAuthCheck{Status: "missing", Summary: "Not applicable to IP query"}
		res.DMARC = model.EmailAuthCheck{Status: "missing", Summary: "Not applicable to IP query"}
		return res
	}

	// A & AAAA
	tctx, tcancel := context.WithTimeout(ctx, 5*time.Second)
	ips, err := r.LookupIPAddr(tctx, q)
	tcancel()
	if err == nil {
		for _, ip := range ips {
			rt := "A"
			if ip.IP.To4() == nil {
				rt = "AAAA"
			}
			res.Records = append(res.Records, model.DNSRecord{Type: rt, Name: q, Value: ip.IP.String()})
			// Reverse PTR for first two IPs
			if len(res.ReversePTR) < 2 {
				pctx, pcancel := context.WithTimeout(ctx, 1800*time.Millisecond)
				ptrs, perr := r.LookupAddr(pctx, ip.IP.String())
				pcancel()
				if perr == nil {
					for _, p := range ptrs {
						res.ReversePTR = append(res.ReversePTR, fmt.Sprintf("%s -> %s", ip.IP.String(), strings.TrimSuffix(p, ".")))
					}
				}
			}
		}
	} else {
		res.Notes = append(res.Notes, fmt.Sprintf("Address lookup warning: %v", err))
	}

	// CNAME
	cctx, ccancel := context.WithTimeout(ctx, 3*time.Second)
	if cname, err := r.LookupCNAME(cctx, q); err == nil {
		clean := strings.TrimSuffix(cname, ".")
		if !strings.EqualFold(clean, q) {
			res.Records = append(res.Records, model.DNSRecord{Type: "CNAME", Name: q, Value: clean})
		}
	}
	ccancel()

	// NS
	nctx, ncancel := context.WithTimeout(ctx, 3*time.Second)
	if nss, err := r.LookupNS(nctx, q); err == nil {
		for _, ns := range nss {
			res.Records = append(res.Records, model.DNSRecord{Type: "NS", Name: q, Value: strings.TrimSuffix(ns.Host, ".")})
		}
	}
	ncancel()

	// MX
	mctx, mcancel := context.WithTimeout(ctx, 3*time.Second)
	if mxs, err := r.LookupMX(mctx, q); err == nil {
		for _, mx := range mxs {
			res.Records = append(res.Records, model.DNSRecord{
				Type:     "MX",
				Name:     q,
				Value:    strings.TrimSuffix(mx.Host, "."),
				Priority: int(mx.Pref),
				Detail:   fmt.Sprintf("priority %d", mx.Pref),
			})
		}
	}
	mcancel()

	// TXT + SPF evaluation
	txtctx, txtcancel := context.WithTimeout(ctx, 4*time.Second)
	txts, err := r.LookupTXT(txtctx, q)
	txtcancel()
	var spfRecords []string
	if err == nil {
		for _, t := range txts {
			res.Records = append(res.Records, model.DNSRecord{Type: "TXT", Name: q, Value: t})
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
				spfRecords = append(spfRecords, t)
			}
		}
	}
	res.SPF = evaluateSPF(spfRecords)

	// DMARC evaluation
	dctx, dcancel := context.WithTimeout(ctx, 4*time.Second)
	dmarcTxts, err := r.LookupTXT(dctx, "_dmarc."+q)
	dcancel()
	var dmarcRecords []string
	if err == nil {
		for _, t := range dmarcTxts {
			res.Records = append(res.Records, model.DNSRecord{Type: "DMARC", Name: "_dmarc." + q, Value: t})
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
				dmarcRecords = append(dmarcRecords, t)
			}
		}
	}
	res.DMARC = evaluateDMARC(dmarcRecords)

	// DKIM selector checks
	if len(selectors) == 0 {
		selectors = defaultDKIMSelectors
	}
	foundAnyDKIM := false
	for _, sel := range selectors {
		sel = strings.TrimSpace(sel)
		if sel == "" {
			continue
		}
		dkName := fmt.Sprintf("%s._domainkey.%s", sel, q)
		kctx, kcancel := context.WithTimeout(ctx, 2*time.Second)
		ktxts, kerr := r.LookupTXT(kctx, dkName)
		kcancel()
		if kerr == nil && len(ktxts) > 0 {
			for _, t := range ktxts {
				if strings.Contains(strings.ToLower(t), "v=dkim1") || strings.Contains(strings.ToLower(t), "p=") {
					foundAnyDKIM = true
					check := model.EmailAuthCheck{
						Status:  "pass",
						Record:  t,
						Summary: fmt.Sprintf("DKIM public key found for selector %q", sel),
					}
					if strings.Contains(t, "p=;") || strings.HasSuffix(strings.TrimSpace(t), "p=") {
						check.Status = "fail"
						check.Summary = fmt.Sprintf("DKIM selector %q appears revoked (empty p= key)", sel)
					}
					res.DKIM[sel] = check
					res.Records = append(res.Records, model.DNSRecord{Type: "DKIM", Name: dkName, Value: t})
				}
			}
		}
	}
	if !foundAnyDKIM {
		res.DKIM["common-selectors"] = model.EmailAuthCheck{
			Status:  "missing",
			Summary: "No DKIM records matched common selectors (default, google, selector1/2, k1, s1/2, mail, dkim). Provide a custom selector if your provider uses one.",
		}
	}

	res.LatencyMs = round2(float64(time.Since(start).Microseconds()) / 1000.0)
	return res
}

func evaluateSPF(records []string) model.EmailAuthCheck {
	if len(records) == 0 {
		return model.EmailAuthCheck{
			Status:  "missing",
			Summary: "No SPF TXT record found.",
			Issues:  []string{"Add a v=spf1 record to authorize mail senders and prevent spoofing."},
		}
	}
	if len(records) > 1 {
		return model.EmailAuthCheck{
			Status:  "fail",
			Record:  strings.Join(records, " | "),
			Summary: fmt.Sprintf("Multiple SPF records detected (%d). RFC 7208 allows only one.", len(records)),
			Issues:  []string{"Merge all SPF mechanisms into a single v=spf1 TXT record."},
		}
	}
	rec := records[0]
	lower := strings.ToLower(rec)
	check := model.EmailAuthCheck{Status: "pass", Record: rec, Summary: "Valid SPF record found."}
	if strings.Contains(lower, "+all") {
		check.Status = "fail"
		check.Summary = "SPF uses +all (allows any server to spoof this domain)."
		check.Issues = append(check.Issues, "Replace +all with ~all or -all immediately.")
	} else if strings.Contains(lower, "?all") {
		check.Status = "warn"
		check.Summary = "SPF uses neutral ?all policy."
		check.Issues = append(check.Issues, "Consider tightening to ~all (softfail) or -all (hardfail).")
	} else if !strings.Contains(lower, "-all") && !strings.Contains(lower, "~all") {
		check.Status = "warn"
		check.Summary = "SPF record lacks an explicit all qualifier (~all or -all)."
	}
	includes := strings.Count(lower, "include:")
	if includes > 10 {
		check.Status = "warn"
		check.Issues = append(check.Issues, fmt.Sprintf("SPF has %d include: directives; verify it stays within the 10-DNS-lookup limit.", includes))
	}
	return check
}

func evaluateDMARC(records []string) model.EmailAuthCheck {
	if len(records) == 0 {
		return model.EmailAuthCheck{
			Status:  "missing",
			Summary: "No DMARC record found at _dmarc subdomain.",
			Issues:  []string{"Publish a v=DMARC1 TXT record starting with p=none and rua= reporting."},
		}
	}
	if len(records) > 1 {
		return model.EmailAuthCheck{
			Status:  "fail",
			Record:  strings.Join(records, " | "),
			Summary: "Multiple DMARC records found; receivers may ignore DMARC.",
		}
	}
	rec := records[0]
	lower := strings.ToLower(rec)
	check := model.EmailAuthCheck{Record: rec}
	switch {
	case strings.Contains(lower, "p=reject"):
		check.Status = "pass"
		check.Summary = "Strict DMARC enforcement (p=reject)."
	case strings.Contains(lower, "p=quarantine"):
		check.Status = "pass"
		check.Summary = "DMARC enforcement enabled (p=quarantine)."
	case strings.Contains(lower, "p=none"):
		check.Status = "warn"
		check.Summary = "DMARC is in monitor-only mode (p=none)."
		check.Issues = append(check.Issues, "Once SPF/DKIM alignment is clean, advance policy to p=quarantine or p=reject.")
	default:
		check.Status = "warn"
		check.Summary = "DMARC record present but missing a clear p= policy."
	}
	if !strings.Contains(lower, "rua=") {
		check.Issues = append(check.Issues, "Consider adding rua=mailto:... to receive aggregate DMARC reports.")
	}
	return check
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}
