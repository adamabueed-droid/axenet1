/* AXENET Network Toolkit — Client Application */
(function () {
  "use strict";

  const state = {
    view: "overview",
    defaultCIDR: "192.168.1.0/24",
    gateway: "",
    netInfo: null,
    monitor: null,
    monitorSSE: null,
    pingSSE: null,
    pingSamples: [],
    lastAI: null,
  };

  const VIEW_TITLES = {
    overview: "Overview",
    monitor: "Watchdog Monitor",
    scanner: "Network Scanner",
    diag: "Ping & MTR Diagnostics",
    ports: "TCP Port Scanner",
    dns: "DNS Diagnostics",
    speed: "Speed Test",
    netinfo: "Network Information",
    voip: "VoIP / SIP Diagnostics",
    firewall: "Firewall & Routing",
    ai: "AI-Assisted Triage",
    reports: "Diagnostic Reports",
  };

  // Helpers
  const $ = (id) => document.getElementById(id);
  const esc = (v) =>
    String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function toast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.remove("show"), 3000);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      headers: { "Content-Type": "application/json" },
      ...opts,
    });
    const text = await res.text();
    let data;
    try { data = JSON.parse(text); } catch { data = { raw: text }; }
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function parsePortsCSV(str) {
    const out = [];
    const seen = new Set();
    String(str || "").split(",").forEach((s) => {
      const n = parseInt(s.trim(), 10);
      if (!isNaN(n) && n >= 1 && n <= 65535 && !seen.has(n)) {
        seen.add(n);
        out.push(n);
      }
    });
    return out;
  }

  function setLoading(btn, loading, busyText) {
    if (!btn) return;
    if (loading) {
      btn.dataset.orig = btn.textContent;
      btn.textContent = busyText || "Working…";
      btn.disabled = true;
    } else {
      if (btn.dataset.orig) btn.textContent = btn.dataset.orig;
      btn.disabled = false;
    }
  }

  // Navigation
  function showView(view) {
    if (!VIEW_TITLES[view]) return;
    state.view = view;
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${view}`));
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
    document.querySelectorAll(".bottom-nav button").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
    $("page-title").textContent = VIEW_TITLES[view];
    closeDrawer();

    if (view === "netinfo" && !state.netInfo) loadNetInfo();
    if (view === "reports") loadReports();
    if (view === "monitor") renderMonitor();
  }

  function closeDrawer() {
    $("sidebar").classList.remove("open");
    $("scrim").classList.remove("show");
  }

  function jumpToPortScan(ip) {
    $("port-target").value = ip;
    showView("ports");
    runPortScan();
  }
  function jumpToPing(ip) {
    $("ping-target").value = ip;
    $("trace-target").value = ip;
    showView("diag");
    runPingBatch();
  }

  // Theme
  function initTheme() {
    const saved = localStorage.getItem("axenet-theme") || "dark";
    document.documentElement.setAttribute("data-theme", saved);
    $("theme-toggle").textContent = saved === "dark" ? "Light" : "Dark";
    $("theme-toggle").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      const next = cur === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("axenet-theme", next);
      $("theme-toggle").textContent = next === "dark" ? "Light" : "Dark";
    });
  }

  // Bootstrap platform info & live Watchdog SSE
  async function bootstrap() {
    try {
      const p = await api("/api/platform");
      const pl = p.platform;
      $("node-label").textContent = `${pl.os}/${pl.arch} · ${pl.hostname}`;
      $("node-meta").textContent = `AXENET v${pl.version} · ${pl.listen_addr}`;
      $("node-dot").className = "dot";
      if (p.default_cidr) {
        state.defaultCIDR = p.default_cidr;
        $("scan-cidr").value = p.default_cidr;
        $("mon-cidr").value = p.default_cidr;
      }
      if (p.gateway) {
        state.gateway = p.gateway;
        $("ov-gateway").textContent = p.gateway;
      }
    } catch (err) {
      $("node-label").textContent = "Offline / unreachable";
      $("node-dot").className = "dot crit";
    }

    loadNetInfo(true);
    loadReports();
    connectMonitorSSE();
  }

  function connectMonitorSSE() {
    if (state.monitorSSE) state.monitorSSE.close();
    const es = new EventSource("/api/monitor/stream");
    state.monitorSSE = es;
    es.onmessage = (ev) => {
      try {
        state.monitor = JSON.parse(ev.data);
        renderMonitor();
        renderOverviewMonitor();
      } catch {}
    };
    es.onerror = () => {
      // Browser auto-reconnects SSE
    };
  }

  // Overview
  function renderOverviewMonitor() {
    const m = state.monitor;
    if (!m) return;

    const pill = $("top-watchdog-pill");
    const dot = $("top-watchdog-dot");
    const txt = $("top-watchdog-text");
    const badge = $("nav-alert-badge");
    const activeAlerts = (m.critical_alerts || 0) + (m.warning_alerts || 0);

    if (m.critical_alerts > 0) {
      pill.className = "status-pill alert";
      dot.className = "dot crit";
      txt.textContent = `${m.critical_alerts} Critical Alert${m.critical_alerts > 1 ? "s" : ""}`;
    } else if (m.running) {
      pill.className = "status-pill live";
      dot.className = "dot";
      txt.textContent = `Watchdog Live (${m.online_devices}/${m.total_devices})`;
    } else {
      pill.className = "status-pill";
      dot.className = "dot off";
      txt.textContent = m.total_devices ? `Watchdog Paused (${m.total_devices})` : "Watchdog Idle";
    }

    if (activeAlerts > 0) {
      badge.style.display = "inline-block";
      badge.textContent = activeAlerts;
      badge.className = m.critical_alerts > 0 ? "nav-count" : "nav-count warn";
    } else {
      badge.style.display = "none";
    }

    const probEl = $("ov-problems");
    probEl.textContent = m.problem_devices;
    probEl.className = "kpi-val " + (m.critical_alerts > 0 ? "crit" : m.problem_devices > 0 ? "warn" : "ok");
    $("ov-alerts-note").textContent = `${m.critical_alerts} critical · ${m.warning_alerts} warning`;

    const box = $("ov-problem-list");
    const flagged = (m.devices || []).filter((d) => d.problem_score > 0 || !d.online).slice(0, 5);
    if (!flagged.length) {
      box.className = m.cycle_count > 0 ? "" : "empty";
      box.innerHTML = m.cycle_count > 0
        ? `<div style="color:var(--ok);font-size:13px;padding:8px 0">All ${m.total_devices} monitored device(s) look healthy.</div>`
        : `No Watchdog sweep completed yet. Click "Start Watchdog Monitor" or run a one-time sweep.`;
      return;
    }
    box.className = "";
    box.innerHTML = flagged
      .map(
        (d) => `
      <div class="alert-item" style="margin-bottom:8px">
        <div style="min-width:0">
          <div><span class="badge ${esc(d.status)}">${esc(d.status)}</span> <strong class="mono">${esc(d.ip)}</strong> <span style="color:var(--text-muted);font-size:11.5px">${esc(d.hostname || d.vendor || "")}</span></div>
          <div class="alert-detail" style="margin-top:3px">${esc((d.reasons || []).join(" · ") || "Check host health")}</div>
        </div>
        <div style="display:flex;gap:6px;flex-shrink:0;align-items:center">
          <span class="mono" style="font-weight:700;font-size:12px;color:${d.problem_score >= 50 ? "var(--crit)" : "var(--warn)"}">${d.problem_score}</span>
          <button class="btn btn-sm" onclick="AX.portScan('${esc(d.ip)}')">Ports</button>
        </div>
      </div>`
      )
      .join("");
  }

  // Watchdog Monitor View
  function renderMonitor() {
    const m = state.monitor;
    if (!m) return;

    $("mon-total").textContent = m.total_devices;
    $("mon-online").textContent = `${m.online_devices} online`;
    $("mon-problems").textContent = m.problem_devices;
    $("mon-problems").className = "kpi-val " + (m.problem_devices > 0 ? "warn" : "ok");
    $("mon-crit").textContent = m.critical_alerts;
    $("mon-warn-note").textContent = `${m.warning_alerts} warning(s)`;
    $("mon-cycle").textContent = m.running ? `Live · #${m.cycle_count}` : `Stopped · #${m.cycle_count}`;
    $("mon-last").textContent = m.last_scan_at ? `Last ${m.last_scan_at.slice(11, 19)}Z (${m.last_duration_ms}ms)` : "No sweep yet";

    $("mon-start-btn").disabled = m.running;
    $("mon-stop-btn").disabled = !m.running;

    // Populate config fields only if user isn't actively typing in them
    const cfg = m.config || {};
    if (document.activeElement.id !== "mon-cidr" && cfg.cidr) $("mon-cidr").value = cfg.cidr;
    if (document.activeElement.id !== "mon-interval" && cfg.interval_sec) $("mon-interval").value = cfg.interval_sec;

    const filter = $("mon-filter").value;
    let devs = m.devices || [];
    if (filter === "problems") devs = devs.filter((d) => d.problem_score > 0 || d.status !== "healthy");
    if (filter === "offline") devs = devs.filter((d) => !d.online);

    const tbody = $("mon-devices-body");
    if (!devs.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty">${m.cycle_count ? "No devices match this filter." : 'No devices monitored yet. Click "Start Monitoring" or "Run Check Now".'}</td></tr>`;
    } else {
      tbody.innerHTML = devs
        .map((d) => {
          const fillColor = d.problem_score >= 50 ? "var(--crit)" : d.problem_score >= 20 ? "var(--warn)" : "var(--ok)";
          const riskySet = new Set(d.risky_open || []);
          const newSet = new Set(d.new_ports || []);
          const portTags = [
            ...(d.open_ports || []).map((p) => `<span class="port-tag ${riskySet.has(p) ? "risky" : newSet.has(p) ? "new" : ""}">${p}</span>`),
            ...(d.missing_ports || []).map((p) => `<span class="port-tag down" title="Missing from baseline">${p}</span>`),
          ].join("");
          return `<tr>
            <td>
              <div class="mono" style="font-weight:600">${esc(d.ip)}${d.is_gateway ? ' <span class="badge info">GW</span>' : ""}${!d.is_known ? ' <span class="badge warn">NEW</span>' : ""}</div>
              <div style="font-size:11.5px;color:var(--text-muted)">${esc(d.hostname || "—")}</div>
            </td>
            <td>
              <div class="mono" style="font-size:11.5px">${esc(d.mac || "—")}</div>
              <div style="font-size:11.5px;color:var(--text-muted)">${esc(d.vendor || "Unknown")}</div>
            </td>
            <td><span class="badge ${esc(d.status)}">${esc(d.status)}</span></td>
            <td>
              <div class="score-bar">
                <div class="bar-track"><div class="bar-fill" style="width:${d.problem_score}%;background:${fillColor}"></div></div>
                <span class="mono" style="font-weight:700;font-size:12px">${d.problem_score}</span>
              </div>
            </td>
            <td class="mono" style="font-size:12px">${d.online ? `${d.last_rtt_ms || d.avg_rtt_ms || 0} ms` : "—"}<br><span style="color:${d.loss_pct > 0 ? "var(--warn)" : "var(--text-muted)"}">${d.loss_pct}% loss</span></td>
            <td>${portTags || '<span style="color:var(--text-muted)">none</span>'}</td>
            <td style="font-size:12px;color:${d.reasons?.length ? "var(--text)" : "var(--text-muted)"}">${esc((d.reasons || []).join("; ") || "Healthy")}</td>
            <td style="white-space:nowrap">
              <button class="btn btn-sm" onclick="AX.portScan('${esc(d.ip)}')">Ports</button>
              <button class="btn btn-sm" onclick="AX.ping('${esc(d.ip)}')">Ping</button>
            </td>
          </tr>`;
        })
        .join("");
    }

    const alist = $("mon-alerts-list");
    const alerts = m.alerts || [];
    if (!alerts.length) {
      alist.innerHTML = `<div class="empty">No alerts raised.</div>`;
    } else {
      alist.innerHTML = alerts
        .map(
          (a) => `
        <div class="alert-item ${a.acked ? "acked" : ""}">
          <div style="min-width:0">
            <div><span class="badge ${esc(a.severity)}">${esc(a.severity)}</span> <span class="badge muted">${esc(a.category.replace("_", " "))}</span> ${a.occurrence > 1 ? `<span class="mono" style="font-size:11px;color:var(--text-muted)">×${a.occurrence}</span>` : ""}</div>
            <div class="alert-title">${esc(a.title)}</div>
            <div class="alert-detail">${esc(a.detail)}</div>
            <div class="alert-meta">Host ${esc(a.device_ip)}${a.device_mac ? ` · ${esc(a.device_mac)}` : ""} · ${esc(String(a.last_seen || "").slice(11, 19))}Z</div>
          </div>
          <div style="display:flex;gap:6px;flex-shrink:0">
            <button class="btn btn-sm" onclick="AX.portScan('${esc(a.device_ip)}')">Scan</button>
            ${a.acked ? "" : `<button class="btn btn-sm btn-ok" onclick="AX.ackAlert('${esc(a.id)}')">Ack</button>`}
          </div>
        </div>`
        )
        .join("");
    }
  }

  function readMonitorConfig() {
    return {
      cidr: $("mon-cidr").value.trim() || state.defaultCIDR,
      interval_sec: parseInt($("mon-interval").value, 10) || 20,
      watch_ports: parsePortsCSV($("mon-watch-ports").value),
      critical_ports: parsePortsCSV($("mon-crit-ports").value),
      latency_warn_ms: parseFloat($("mon-lat-warn").value) || 100,
      latency_crit_ms: parseFloat($("mon-lat-crit").value) || 250,
      loss_warn_pct: parseFloat($("mon-loss-warn").value) || 15,
      alert_new_devices: $("mon-alert-new").checked,
      custom_targets: $("mon-custom").value.split(",").map((s) => s.trim()).filter(Boolean),
    };
  }

  // 1. Network Info
  async function loadNetInfo(quiet = false) {
    try {
      const data = await api("/api/netinfo?public=true");
      state.netInfo = data.info;
      const i = data.info;
      $("ov-gateway").textContent = i.gateway || "None";
      $("ov-subnet").textContent = i.subnet || data.primary_cidr || "—";
      $("ov-public-ip").textContent = i.public_ip || "—";
      $("ov-isp").textContent = [i.public_isp, i.public_location].filter(Boolean).join(" · ") || "External lookup";
      const localIP = i.local_ip || (i.adapters || []).find((a) => a.is_up && !a.is_loopback && (a.ipv4 || []).length)?.ipv4?.[0] || "—";
      if ($("ov-local-ip")) $("ov-local-ip").textContent = localIP;
      const connParts = [];
      if (i.connection_type) connParts.push(i.connection_type);
      if (i.wifi_ssid) connParts.push(i.wifi_ssid);
      if (i.wifi_rssi) connParts.push(`${i.wifi_rssi} dBm`);
      if (i.wifi_link_mbps) connParts.push(`${i.wifi_link_mbps} Mbps`);
      if ($("ov-conn-type")) $("ov-conn-type").textContent = connParts.join(" · ") || i.hostname || "Local network";

      // Update default scan/monitor CIDR inputs if still showing placeholder default
      if (data.primary_cidr && ($("scan-cidr").value === "" || $("scan-cidr").value === "192.168.1.0/24")) {
        state.defaultCIDR = data.primary_cidr;
        $("scan-cidr").value = data.primary_cidr;
        if ($("mon-cidr").value === "" || $("mon-cidr").value === "192.168.1.0/24") {
          $("mon-cidr").value = data.primary_cidr;
        }
      }

      const niCards = [
        ["Connection", connParts.join(" · ") || "Active"],
        ["Local IP", localIP],
        ["Hostname", i.hostname || "—"],
        ["Gateway", i.gateway || "None"],
        ["Subnet", i.subnet || "—"],
        ["DHCP Server", i.dhcp_server || "—"],
        ["DNS Servers", (i.dns_servers || []).join(", ") || "None"],
        ["Public IP", i.public_ip || "—"],
      ];
      $("ni-kpis").innerHTML = niCards
        .map(([l, v]) => `<div class="kpi"><div class="kpi-label">${esc(l)}</div><div class="kpi-val" style="font-size:15px">${esc(v)}</div></div>`)
        .join("");

      const ab = $("ni-adapters-body");
      ab.innerHTML = (i.adapters || [])
        .map(
          (a) => `<tr>
            <td class="mono" style="font-weight:600">${esc(a.name)}${a.is_virtual ? ' <span class="badge muted">virt</span>' : ""}</td>
            <td><span class="badge ${a.is_up ? "ok" : "muted"}">${a.is_up ? "UP" : "DOWN"}</span></td>
            <td class="mono">${esc(a.mac || "—")}</td>
            <td class="mono">${a.mtu}</td>
            <td class="mono">${esc((a.ipv4 || []).join(", ") || "—")}</td>
            <td class="mono" style="font-size:11px;max-width:220px;word-break:break-all">${esc((a.ipv6 || []).join(", ") || "—")}</td>
          </tr>`
        )
        .join("");
      if (!quiet) toast("Network information refreshed.");
    } catch (err) {
      if (!quiet) toast("Failed: " + err.message);
    }
  }

  // 2. Network Scanner
  async function runNetworkScan() {
    const btn = $("scan-run-btn");
    setLoading(btn, true, "Scanning…");
    try {
      const res = await api("/api/scan", {
        method: "POST",
        body: JSON.stringify({
          cidr: $("scan-cidr").value.trim() || state.defaultCIDR,
          timeout_ms: parseInt($("scan-timeout").value, 10) || 350,
          quick_ports: $("scan-quick-ports").checked,
          resolve_dns: $("scan-dns").checked,
        }),
      });
      $("scan-meta").textContent = `${res.alive_count} host(s) / ${res.total_ips} IPs · ${res.duration_ms} ms`;
      const body = $("scan-body");
      if (!res.devices?.length) {
        body.innerHTML = `<tr><td colspan="7" class="empty">No active hosts found in ${esc(res.cidr)}.</td></tr>`;
      } else {
        body.innerHTML = res.devices
          .map(
            (d) => `<tr>
              <td class="mono" style="font-weight:600">${esc(d.ip)}${d.is_gateway ? ' <span class="badge info">GW</span>' : ""}${d.is_local_host ? ' <span class="badge ok">LOCAL</span>' : ""}</td>
              <td class="mono">${esc(d.hostname || "—")}</td>
              <td class="mono">${esc(d.mac || "—")}</td>
              <td>${esc(d.vendor || "Unknown")}</td>
              <td class="mono">${esc(d.method)}${d.rtt_ms ? ` · ${d.rtt_ms}ms` : ""}</td>
              <td>${(d.open_ports || []).map((p) => `<span class="port-tag">${p}</span>`).join("") || "—"}</td>
              <td style="white-space:nowrap">
                <button class="btn btn-sm" onclick="AX.portScan('${esc(d.ip)}')">Ports</button>
                <button class="btn btn-sm" onclick="AX.ping('${esc(d.ip)}')">Ping</button>
              </td>
            </tr>`
          )
          .join("");
      }
      toast(`Discovered ${res.alive_count} device(s).`);
      loadReports();
    } catch (err) {
      toast("Scan error: " + err.message);
    } finally {
      setLoading(btn, false);
    }
  }

  // 3. Ping, Continuous Ping SSE, Traceroute / MTR
  function renderPingChart() {
    const samples = state.pingSamples;
    const sent = samples.length;
    const okSamples = samples.filter((s) => s.success);
    const recv = okSamples.length;
    const loss = sent ? Math.round(((sent - recv) / sent) * 1000) / 10 : 0;

    $("ping-sr").textContent = `${sent} / ${recv}`;
    const lossEl = $("ping-loss");
    lossEl.textContent = `${loss}%`;
    lossEl.className = "kpi-val " + (loss === 0 ? "ok" : loss < 20 ? "warn" : "crit");

    if (okSamples.length) {
      const rtts = okSamples.map((s) => s.rtt_ms);
      const min = Math.min(...rtts);
      const max = Math.max(...rtts);
      const avg = rtts.reduce((a, b) => a + b, 0) / rtts.length;
      let jit = 0;
      for (let i = 1; i < rtts.length; i++) jit += Math.abs(rtts[i] - rtts[i - 1]);
      if (rtts.length > 1) jit /= rtts.length - 1;
      $("ping-avg").textContent = `${avg.toFixed(1)} ms`;
      $("ping-mmj").textContent = `${min.toFixed(1)} / ${max.toFixed(1)} / ${jit.toFixed(1)} ms`;
    } else {
      $("ping-avg").textContent = "—";
      $("ping-mmj").textContent = "—";
    }

    const box = $("ping-chart");
    if (!samples.length) {
      box.innerHTML = `<div class="empty">No ping samples yet.</div>`;
      return;
    }
    const view = samples.slice(-50);
    const W = 720, H = 140, pad = 16;
    const maxVal = Math.max(10, ...view.filter((s) => s.success).map((s) => s.rtt_ms)) * 1.15;
    const stepX = view.length > 1 ? (W - pad * 2) / (view.length - 1) : 0;
    let path = "";
    const dots = [];
    view.forEach((s, i) => {
      const x = pad + i * stepX;
      if (s.success) {
        const y = H - pad - (s.rtt_ms / maxVal) * (H - pad * 2);
        path += (path ? " L " : "M ") + `${x.toFixed(1)} ${y.toFixed(1)}`;
        dots.push(`<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.8" fill="var(--accent-text)"/>`);
      } else {
        dots.push(`<line x1="${x.toFixed(1)}" y1="${pad}" x2="${x.toFixed(1)}" y2="${H - pad}" stroke="var(--crit)" stroke-width="2" opacity="0.65"/>`);
      }
    });
    box.innerHTML = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
      <line x1="${pad}" y1="${H - pad}" x2="${W - pad}" y2="${H - pad}" stroke="var(--border)" />
      <text x="${pad}" y="${pad - 3}" fill="var(--text-muted)" font-size="10" font-family="var(--font-mono)">${maxVal.toFixed(0)} ms</text>
      <text x="${pad}" y="${H - 3}" fill="var(--text-muted)" font-size="10" font-family="var(--font-mono)">0 ms · last ${view.length} sample(s) (${esc(view[view.length - 1].method || "")})</text>
      ${path ? `<path d="${path}" fill="none" stroke="var(--accent)" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round"/>` : ""}
      ${dots.join("")}
    </svg>`;
  }

  async function runPingBatch() {
    stopContinuousPing();
    const btn = $("ping-batch-btn");
    setLoading(btn, true, "Pinging…");
    state.pingSamples = [];
    try {
      const res = await api("/api/diag/ping", {
        method: "POST",
        body: JSON.stringify({
          target: $("ping-target").value.trim(),
          count: parseInt($("ping-count").value, 10) || 6,
          interval_ms: 250,
          timeout_ms: 1500,
        }),
      });
      state.pingSamples = res.samples || [];
      renderPingChart();
      loadReports();
    } catch (err) {
      toast("Ping failed: " + err.message);
    } finally {
      setLoading(btn, false);
    }
  }

  function startContinuousPing() {
    stopContinuousPing();
    const target = $("ping-target").value.trim();
    if (!target) return toast("Enter a target host or IP.");
    const interval = parseInt($("ping-interval").value, 10) || 1000;
    state.pingSamples = [];
    $("ping-live-btn").disabled = true;
    $("ping-stop-btn").disabled = false;
    const es = new EventSource(`/api/diag/ping/stream?target=${encodeURIComponent(target)}&interval_ms=${interval}`);
    state.pingSSE = es;
    es.onmessage = (ev) => {
      try {
        state.pingSamples.push(JSON.parse(ev.data));
        renderPingChart();
      } catch {}
    };
    es.onerror = () => {
      stopContinuousPing();
    };
  }

  function stopContinuousPing() {
    if (state.pingSSE) {
      state.pingSSE.close();
      state.pingSSE = null;
    }
    $("ping-live-btn").disabled = false;
    $("ping-stop-btn").disabled = true;
  }

  async function runTrace(mode) {
    const btn = mode === "mtr" ? $("mtr-run-btn") : $("trace-run-btn");
    setLoading(btn, true, mode === "mtr" ? "Running MTR…" : "Tracing…");
    try {
      const res = await api("/api/diag/trace", {
        method: "POST",
        body: JSON.stringify({
          target: $("trace-target").value.trim(),
          mode,
          max_hops: parseInt($("trace-hops").value, 10) || 20,
          cycles: parseInt($("trace-cycles").value, 10) || 3,
        }),
      });
      $("trace-notes").textContent = `Mode: ${res.method} · ${res.duration_ms} ms` + (res.notes?.length ? " · " + res.notes.join(" ") : "");
      const body = $("trace-body");
      if (!res.hops?.length) {
        body.innerHTML = `<tr><td colspan="8" class="empty">No hops returned.</td></tr>`;
      } else {
        const maxMs = Math.max(10, ...res.hops.map((h) => h.worst_ms || h.avg_ms || 0));
        body.innerHTML = res.hops
          .map((h) => {
            const pct = Math.min(100, ((h.avg_ms || 0) / maxMs) * 100);
            const col = h.loss_pct >= 50 ? "var(--crit)" : h.loss_pct > 0 ? "var(--warn)" : "var(--accent)";
            return `<tr>
              <td class="mono">${h.hop}</td>
              <td class="mono">${esc(h.ip)}</td>
              <td class="mono">${h.sent}/${h.received}</td>
              <td class="mono" style="color:${h.loss_pct > 0 ? "var(--warn)" : "var(--ok)"}">${h.loss_pct}%</td>
              <td class="mono">${h.best_ms ? h.best_ms + " ms" : "—"}</td>
              <td class="mono">${h.avg_ms ? h.avg_ms + " ms" : "—"}</td>
              <td class="mono">${h.worst_ms ? h.worst_ms + " ms" : "—"}</td>
              <td><div class="bar-track" style="width:110px"><div class="bar-fill" style="width:${pct}%;background:${col}"></div></div></td>
            </tr>`;
          })
          .join("");
      }
      loadReports();
    } catch (err) {
      toast("Trace failed: " + err.message);
    } finally {
      setLoading(btn, false);
    }
  }

  // 4. Port Scanner
  async function runPortScan() {
    const btn = $("port-run-btn");
    setLoading(btn, true, "Scanning…");
    try {
      const res = await api("/api/ports/scan", {
        method: "POST",
        body: JSON.stringify({
          target: $("port-target").value.trim(),
          ports: $("port-spec").value.trim() || "common",
          timeout_ms: parseInt($("port-timeout").value, 10) || 450,
          grab_banners: $("port-banners").checked,
        }),
      });
      $("port-meta").textContent = `${res.open_count} open / ${res.scanned} scanned on ${res.resolved} · ${res.duration_ms} ms`;
      const body = $("port-body");
      body.innerHTML = (res.results || [])
        .map(
          (p) => `<tr>
            <td class="mono" style="font-weight:600">${p.port}/${p.protocol}</td>
            <td><span class="badge ${esc(p.state)}">${esc(p.state)}</span></td>
            <td>${esc(p.service)}</td>
            <td><span class="badge ${esc(p.risk || "info")}">${esc(p.risk || "info")}</span></td>
            <td class="mono">${p.state === "open" ? p.rtt_ms + " ms" : "—"}</td>
            <td class="mono" style="font-size:11.5px;color:var(--text-sec)">${esc(p.banner || "—")}</td>
          </tr>`
        )
        .join("");
      toast(`Port scan complete: ${res.open_count} open.`);
      loadReports();
    } catch (err) {
      toast("Port scan error: " + err.message);
    } finally {
      setLoading(btn, false);
    }
  }

  // 5. DNS Diagnostics
  async function runDNS() {
    const btn = $("dns-run-btn");
    setLoading(btn, true, "Querying…");
    try {
      const selectors = $("dns-selectors").value.split(",").map((s) => s.trim()).filter(Boolean);
      const res = await api("/api/dns", {
        method: "POST",
        body: JSON.stringify({
          query: $("dns-query").value.trim(),
          resolver: $("dns-resolver").value.trim(),
          selectors,
        }),
      });
      $("dns-meta").textContent = `${res.records.length} record(s) · Resolver: ${res.resolver} · ${res.latency_ms} ms`;
      const dkimFirst = Object.entries(res.dkim || {})[0]?.[1] || { status: "missing", summary: "Not checked" };
      $("dns-auth-cards").innerHTML = [
        ["SPF Policy", res.spf],
        ["DMARC Policy", res.dmarc],
        ["DKIM Keys", dkimFirst],
      ]
        .map(
          ([title, c]) => `<div class="panel" style="margin:0">
            <div style="display:flex;justify-content:space-between;align-items:center">
              <strong>${esc(title)}</strong><span class="badge ${esc(c.status)}">${esc(c.status)}</span>
            </div>
            <div style="font-size:12px;color:var(--text-sec);margin-top:6px">${esc(c.summary)}</div>
            ${c.record ? `<div class="mono" style="font-size:11px;color:var(--text-muted);margin-top:6px;word-break:break-all">${esc(c.record)}</div>` : ""}
          </div>`
        )
        .join("");

      const body = $("dns-body");
      body.innerHTML = res.records?.length
        ? res.records
            .map(
              (r) => `<tr>
                <td><span class="badge info">${esc(r.type)}</span></td>
                <td class="mono">${esc(r.name)}</td>
                <td class="mono" style="word-break:break-all">${esc(r.value)}</td>
                <td style="font-size:12px;color:var(--text-muted)">${esc(r.detail || (r.priority ? `prio ${r.priority}` : "—"))}</td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="4" class="empty">No DNS records returned.</td></tr>`;
      loadReports();
    } catch (err) {
      toast("DNS error: " + err.message);
    } finally {
      setLoading(btn, false);
    }
  }

  // 6. Speed Test
  function drawArcGauge(label, value, maxVal, unit) {
    const pct = Math.min(1, Math.max(0, value / maxVal));
    const r = 56, cx = 75, cy = 74;
    const startAngle = Math.PI;
    const endAngle = Math.PI + Math.PI * pct;
    const x1 = cx + r * Math.cos(startAngle), y1 = cy + r * Math.sin(startAngle);
    const x2 = cx + r * Math.cos(endAngle), y2 = cy + r * Math.sin(endAngle);
    const bgX2 = cx + r, bgY2 = cy;
    return `<svg width="150" height="92" viewBox="0 0 150 92">
      <path d="M ${x1} ${y1} A ${r} ${r} 0 0 1 ${bgX2} ${bgY2}" fill="none" stroke="var(--bg-soft)" stroke-width="11" stroke-linecap="round"/>
      ${pct > 0 ? `<path d="M ${x1} ${y1} A ${r} ${r} 0 0 1 ${x2.toFixed(1)} ${y2.toFixed(1)}" fill="none" stroke="var(--accent)" stroke-width="11" stroke-linecap="round"/>` : ""}
      <text x="${cx}" y="66" text-anchor="middle" fill="var(--text)" font-family="var(--font-mono)" font-size="22" font-weight="700">${value.toFixed(1)}</text>
      <text x="${cx}" y="82" text-anchor="middle" fill="var(--text-muted)" font-size="11">${esc(unit)} · ${esc(label)}</text>
    </svg>`;
  }

  async function runSpeedTest() {
    const btn = $("speed-run-btn");
    setLoading(btn, true, "Testing…");
    try {
      const res = await api("/api/speedtest", {
        method: "POST",
        body: JSON.stringify({
          mode: $("speed-mode").value,
          payload_mb: parseInt($("speed-mb").value, 10) || 8,
          ping_target: $("speed-ping").value.trim() || "1.1.1.1",
        }),
      });
      const scale = Math.max(100, res.download_mbps * 1.25, res.upload_mbps * 1.25);
      $("speed-dl-gauge").innerHTML = drawArcGauge("Download", res.download_mbps, scale, "Mbps");
      $("speed-ul-gauge").innerHTML = drawArcGauge("Upload", res.upload_mbps, scale, "Mbps");
      $("sp-lat").textContent = `${res.latency_ms} ms`;
      $("sp-jit").textContent = `${res.jitter_ms} ms`;
      $("sp-grade").textContent = res.quality_grade;
      $("sp-server").textContent = `${res.mode.toUpperCase()} · ${res.server}`;
      $("sp-notes").textContent = (res.notes || []).join(" · ");
      loadReports();
    } catch (err) {
      toast("Speed test error: " + err.message);
    } finally {
      setLoading(btn, false);
    }
  }

  // 7. VoIP
  async function runVoIP() {
    const btn = $("voip-run-btn");
    setLoading(btn, true, "Probing SIP…");
    try {
      const res = await api("/api/voip", {
        method: "POST",
        body: JSON.stringify({
          server: $("voip-server").value.trim(),
          port: parseInt($("voip-port").value, 10) || 5060,
          transport: $("voip-transport").value,
          username: $("voip-user").value.trim(),
          probes: parseInt($("voip-probes").value, 10) || 5,
        }),
      });
      $("voip-results").innerHTML = `
        <div class="kpi-grid">
          <div class="kpi"><div class="kpi-label">SIP Status</div><div class="kpi-val ${res.reachable ? "ok" : "crit"}" style="font-size:18px">${res.reachable ? `${res.sip_status_code} ${esc(res.sip_status_text)}` : "Unreachable"}</div></div>
          <div class="kpi"><div class="kpi-label">Avg RTT</div><div class="kpi-val accent">${res.avg_rtt_ms} ms</div></div>
          <div class="kpi"><div class="kpi-label">Jitter / Loss</div><div class="kpi-val ${res.jitter_ms > 30 || res.packet_loss_pct > 2 ? "warn" : "ok"}" style="font-size:17px">${res.jitter_ms} ms · ${res.packet_loss_pct}%</div></div>
          <div class="kpi"><div class="kpi-label">Est. MOS</div><div class="kpi-val">${res.estimated_mos || "—"} / 4.5</div></div>
        </div>
        <div class="panel">
          <p style="margin:0 0 10px"><strong>Registration Check:</strong> ${esc(res.registration_hint)}</p>
          ${(res.nat_warnings || []).map((w) => `<div class="alert-item" style="margin-bottom:6px"><span class="badge warn">Tip</span><div class="alert-detail" style="flex:1">${esc(w)}</div></div>`).join("")}
          ${res.raw_response ? `<pre class="raw" style="margin-top:10px">${esc(res.raw_response)}</pre>` : ""}
        </div>`;
      loadReports();
    } catch (err) {
      toast("VoIP probe failed: " + err.message);
    } finally {
      setLoading(btn, false);
    }
  }

  // 8. Firewall
  async function runFirewall() {
    const btn = $("fw-run-btn");
    setLoading(btn, true, "Inspecting…");
    try {
      const res = await api("/api/firewall");
      $("fw-summary").innerHTML = `
        <div class="kpi"><div class="kpi-label">Firewall State</div><div class="kpi-val" style="font-size:14px">${esc(res.firewall_state)}</div></div>
        <div class="kpi"><div class="kpi-label">VPN Detected</div><div class="kpi-val ${res.vpn?.detected ? "info" : "ok"}" style="font-size:18px">${res.vpn?.detected ? "YES" : "NO"}</div><div class="kpi-note mono">${esc((res.vpn?.interfaces || []).join(", ") || "Direct")}</div></div>
        <div class="kpi"><div class="kpi-label">Routes</div><div class="kpi-val">${(res.routes || []).length}</div></div>
        <div class="kpi"><div class="kpi-label">Egress Allowed</div><div class="kpi-val ok">${(res.egress_checks || []).filter((e) => e.allowed).length}/${(res.egress_checks || []).length}</div></div>`;

      $("fw-issues").innerHTML = (res.issues || []).map((s) => `<div class="alert-item" style="margin-bottom:8px"><span class="badge warn">Issue</span><div class="alert-detail" style="flex:1">${esc(s)}</div></div>`).join("");
      $("fw-egress-body").innerHTML = (res.egress_checks || [])
        .map((e) => `<tr><td>${esc(e.name)}</td><td class="mono">${esc(e.host)}:${e.port}</td><td><span class="badge ${e.allowed ? "ok" : "crit"}">${e.allowed ? "ALLOWED" : "BLOCKED"}</span></td><td class="mono">${e.allowed ? e.rtt_ms + " ms" : "—"}</td></tr>`)
        .join("");
      $("fw-routes-body").innerHTML = (res.routes || [])
        .map((r) => `<tr><td class="mono" style="font-weight:${r.is_default ? 700 : 400}">${esc(r.destination)}${r.is_default ? ' <span class="badge info">DEF</span>' : ""}</td><td class="mono">${esc(r.gateway || "—")}</td><td class="mono">${esc(r.interface || "—")}</td><td class="mono">${esc(r.metric || "—")}</td></tr>`)
        .join("");
      $("fw-rules").textContent = (res.rules_preview || []).join("\n") || "No rules returned.";
      loadReports();
    } catch (err) {
      toast("Firewall inspection error: " + err.message);
    } finally {
      setLoading(btn, false);
    }
  }

  // 9. AI Triage
  async function runAI() {
    const btn = $("ai-run-btn");
    setLoading(btn, true, "Analyzing…");
    try {
      const res = await api("/api/ai/analyze", {
        method: "POST",
        body: JSON.stringify({
          question: $("ai-question").value.trim(),
          provider: $("ai-provider").value,
          api_key: $("ai-key").value.trim(),
        }),
      });
      state.lastAI = res;
      $("ov-health").textContent = `${res.health_score}/100`;
      $("ov-health").className = "kpi-val " + (res.health_score >= 80 ? "ok" : res.health_score >= 50 ? "warn" : "crit");
      $("ov-health-note").textContent = res.engine;

      const scoreCol = res.health_score >= 80 ? "var(--ok)" : res.health_score >= 50 ? "var(--warn)" : "var(--crit)";
      $("ai-output").innerHTML = `
        <div class="panel">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:10px">
            <div>
              <h2 class="panel-title">${esc(res.engine)}</h2>
              <div class="panel-sub">${esc(res.llm_error || "Structured root-cause evaluation across Watchdog, ports & diagnostics")}</div>
            </div>
            <div class="mono" style="font-size:26px;font-weight:700;color:${scoreCol}">${res.health_score}<span style="font-size:13px;color:var(--text-muted)">/100</span></div>
          </div>
          <p style="margin:0 0 14px;font-size:13.5px">${esc(res.summary)}</p>
          ${(res.findings || [])
            .map(
              (f) => `<div class="alert-item" style="margin-bottom:8px">
                <div style="flex:1">
                  <div><span class="badge ${esc(f.severity)}">${esc(f.severity)}</span> <span class="badge muted">${esc(f.category)}</span></div>
                  <div class="alert-title">${esc(f.title)}</div>
                  <div class="alert-detail">${esc(f.evidence)}</div>
                  <div style="font-size:12px;color:var(--accent-text);margin-top:4px"><strong>Action:</strong> ${esc(f.recommendation)}</div>
                </div>
              </div>`
            )
            .join("")}
          <h3 class="panel-title" style="margin:14px 0 6px">Recommended Next Steps</h3>
          <ol style="margin:0;padding-left:18px;font-size:13px;color:var(--text-sec)">
            ${(res.next_steps || []).map((s) => `<li style="margin-bottom:4px">${esc(s)}</li>`).join("")}
          </ol>
        </div>`;
    } catch (err) {
      toast("AI analysis error: " + err.message);
    } finally {
      setLoading(btn, false);
    }
  }

  // 10. Reports
  async function loadReports() {
    try {
      const data = await api("/api/reports");
      const items = data.items || [];
      const body = $("rep-body");
      body.innerHTML = items.length
        ? items
            .map(
              (it) => `<tr>
                <td class="mono">${esc(String(it.timestamp).replace("T", " ").slice(0, 19))}</td>
                <td><span class="badge muted">${esc(it.module)}</span></td>
                <td class="mono">${esc(it.target || "—")}</td>
                <td><span class="badge ${esc(it.status)}">${esc(it.status)}</span></td>
                <td>${esc(it.summary)}</td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="5" class="empty">No diagnostic runs recorded yet.</td></tr>`;

      const rec = $("ov-recent");
      if (!items.length) {
        rec.className = "empty";
        rec.textContent = "No diagnostics executed yet.";
      } else {
        rec.className = "";
        rec.innerHTML = items
          .slice(0, 5)
          .map(
            (it) => `<div style="display:flex;justify-content:space-between;gap:8px;padding:7px 0;border-bottom:1px solid var(--border);font-size:12.5px">
              <div style="min-width:0"><span class="badge ${esc(it.status)}">${esc(it.module)}</span> <span style="margin-left:4px">${esc(it.summary)}</span></div>
              <span class="mono" style="color:var(--text-muted);font-size:11px;flex-shrink:0">${esc(String(it.timestamp).slice(11, 19))}</span>
            </div>`
          )
          .join("");
      }
    } catch {}
  }

  function exportReport(mode) {
    const q = new URLSearchParams({
      format: mode === "html-dl" ? "html" : mode,
      download: mode === "html-dl" ? "true" : "false",
      title: $("rep-title").value.trim() || "Diagnostic Report",
      customer: $("rep-customer").value.trim(),
      technician: $("rep-tech").value.trim(),
      notes: $("rep-notes").value.trim(),
    });
    const url = `/api/reports/export?${q.toString()}`;
    window.open(url, "_blank");
  }

  // Expose quick inline table actions safely
  window.AX = {
    portScan: jumpToPortScan,
    ping: jumpToPing,
    ackAlert: async (id) => {
      try {
        state.monitor = await api("/api/monitor/ack", { method: "POST", body: JSON.stringify({ id }) });
        renderMonitor();
        renderOverviewMonitor();
      } catch (err) { toast(err.message); }
    },
  };

  // Wire Event Listeners
  function bind() {
    document.querySelectorAll(".nav-btn, .bottom-nav button, [data-jump]").forEach((el) => {
      el.addEventListener("click", () => showView(el.dataset.view || el.dataset.jump));
    });
    $("menu-btn").addEventListener("click", () => {
      $("sidebar").classList.add("open");
      $("scrim").classList.add("show");
    });
    $("scrim").addEventListener("click", closeDrawer);
    $("top-watchdog-pill").addEventListener("click", () => showView("monitor"));
    $("ov-start-watch").addEventListener("click", async () => {
      showView("monitor");
      try {
        state.monitor = await api("/api/monitor/start", { method: "POST", body: JSON.stringify(readMonitorConfig()) });
        renderMonitor();
        renderOverviewMonitor();
        toast("Watchdog Monitor started.");
      } catch (err) { toast(err.message); }
    });

    // Monitor buttons
    $("mon-start-btn").addEventListener("click", async () => {
      try {
        state.monitor = await api("/api/monitor/start", { method: "POST", body: JSON.stringify(readMonitorConfig()) });
        renderMonitor();
        renderOverviewMonitor();
        toast("Continuous Watchdog monitoring started.");
      } catch (err) { toast(err.message); }
    });
    $("mon-stop-btn").addEventListener("click", async () => {
      try {
        state.monitor = await api("/api/monitor/stop", { method: "POST" });
        renderMonitor();
        renderOverviewMonitor();
        toast("Watchdog Monitor paused.");
      } catch (err) { toast(err.message); }
    });
    $("mon-scan-btn").addEventListener("click", async () => {
      const btn = $("mon-scan-btn");
      setLoading(btn, true, "Sweeping…");
      try {
        await api("/api/monitor/config", { method: "POST", body: JSON.stringify(readMonitorConfig()) });
        state.monitor = await api("/api/monitor/scan", { method: "POST" });
        renderMonitor();
        renderOverviewMonitor();
        loadReports();
        toast(`Sweep complete: ${state.monitor.problem_devices} problem device(s) flagged.`);
      } catch (err) { toast(err.message); }
      finally { setLoading(btn, false); }
    });
    $("mon-baseline-btn").addEventListener("click", async () => {
      try {
        state.monitor = await api("/api/monitor/baseline", { method: "POST" });
        renderMonitor();
        renderOverviewMonitor();
        toast("Current devices and ports saved as trusted baseline.");
      } catch (err) { toast(err.message); }
    });
    $("mon-save-cfg").addEventListener("click", async () => {
      try {
        state.monitor = await api("/api/monitor/config", { method: "POST", body: JSON.stringify(readMonitorConfig()) });
        toast("Watchdog settings updated.");
      } catch (err) { toast(err.message); }
    });
    $("mon-ack-all").addEventListener("click", () => window.AX.ackAlert("all"));
    $("mon-clear-acked").addEventListener("click", async () => {
      try {
        state.monitor = await api("/api/monitor/alerts/clear", { method: "POST" });
        renderMonitor();
        renderOverviewMonitor();
      } catch (err) { toast(err.message); }
    });
    $("mon-filter").addEventListener("change", renderMonitor);

    // Module actions
    $("scan-run-btn").addEventListener("click", runNetworkScan);
    $("ping-batch-btn").addEventListener("click", runPingBatch);
    $("ping-live-btn").addEventListener("click", startContinuousPing);
    $("ping-stop-btn").addEventListener("click", stopContinuousPing);
    $("trace-run-btn").addEventListener("click", () => runTrace("traceroute"));
    $("mtr-run-btn").addEventListener("click", () => runTrace("mtr"));
    $("port-run-btn").addEventListener("click", runPortScan);
    $("port-add-watch").addEventListener("click", async () => {
      const target = $("port-target").value.trim();
      if (!target) return toast("Enter a target IP/host first.");
      const cur = $("mon-custom").value.split(",").map((s) => s.trim()).filter(Boolean);
      if (!cur.includes(target)) cur.push(target);
      $("mon-custom").value = cur.join(", ");
      try {
        state.monitor = await api("/api/monitor/config", { method: "POST", body: JSON.stringify(readMonitorConfig()) });
        toast(`Added ${target} to Watchdog custom targets.`);
      } catch (err) { toast(err.message); }
    });
    document.querySelectorAll(".chip[data-ports]").forEach((c) =>
      c.addEventListener("click", () => { $("port-spec").value = c.dataset.ports; })
    );
    $("dns-run-btn").addEventListener("click", runDNS);
    $("speed-run-btn").addEventListener("click", runSpeedTest);
    $("ni-refresh-btn").addEventListener("click", () => loadNetInfo(false));
    $("voip-run-btn").addEventListener("click", runVoIP);
    $("fw-run-btn").addEventListener("click", runFirewall);
    $("ai-run-btn").addEventListener("click", runAI);
    $("rep-refresh-btn").addEventListener("click", loadReports);
    $("rep-clear-btn").addEventListener("click", async () => {
      await api("/api/reports/clear", { method: "POST" });
      loadReports();
      toast("Session history cleared.");
    });
    document.querySelectorAll("[data-export]").forEach((b) =>
      b.addEventListener("click", () => exportReport(b.dataset.export))
    );

    // Initialize empty speed gauges cleanly
    $("speed-dl-gauge").innerHTML = drawArcGauge("Download", 0, 100, "Mbps");
    $("speed-ul-gauge").innerHTML = drawArcGauge("Upload", 0, 100, "Mbps");
  }

  initTheme();
  bind();
  bootstrap();
})();
