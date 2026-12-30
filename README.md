# AXENET — Network Diagnostics & Intelligence

**Discover. Diagnose. Resolve.**

AXENET Network Toolkit is a standalone, portable network diagnostics, continuous port & device watchdog, and AI-assisted troubleshooting application built for IT technicians, network engineers, and system administrators.

## Deliverables

- **Windows Portable Executable**: `dist/axenet-windows-amd64.exe` (single zero-dependency `.exe`; auto-opens in a dedicated Edge/Chrome app window)
- **Android Companion App**: `dist/axenet-android-debug.apk` (embeds the native Go diagnostic engine `libaxenet.so` for `arm64-v8a` & `x86_64`, plus a remote node switcher to connect to a Windows/Linux AXENET server running `--lan`)
- **Linux Binary**: `dist/axenet-linux-amd64`

## Features

1. **Watchdog Monitor (Continuous Port & Problem-Device Detection)**
   - Continuously scans the target subnet and monitors configured TCP ports on active hosts + custom targets.
   - Detects **new/rogue devices**, **MAC address changes / IP conflicts / possible ARP spoofing**, **duplicate MACs**, **device flapping**, **offline devices / gateway outages**, **latency & packet loss spikes**, **risky exposed ports** (e.g., Telnet 23, FTP 21, VNC 5900, Redis 6379, SMB 445, RDP 3389), **unexpected newly opened ports**, and **downed critical baseline services**.
   - Ranks every host with a **Problem Score (0–100)** and streams real-time alerts over SSE (`/api/monitor/stream`).
   - One-click **Trust Current Baseline**, **Acknowledge**, **Scan Ports**, and **Ping** actions per device.
2. **Network Scanner** — Subnet CIDR discovery, ARP table MAC parsing, built-in OUI manufacturer lookup, reverse DNS hostnames, and quick open-port checks.
3. **Connection Diagnostics** — Batch ping, live continuous ping (SSE) with inline SVG RTT sparkline, packet loss & RFC-style jitter, Traceroute, and MTR path aggregation (ICMP with TCP RTT fallback).
4. **Port Scanner** — Concurrent TCP scanner with presets (`Common`, `Web`, `Admin/Remote`, `Databases`, `VoIP/VPN`, `1–1024`), banner grabbing, risk tagging, and one-click promotion to Watchdog monitoring.
5. **DNS Diagnostics** — A/AAAA/CNAME/NS/MX/TXT, reverse PTR, custom resolver support, and SPF / DKIM / DMARC policy auditing.
6. **Speed Test** — Download, upload, latency, jitter, and quality grade (Cloudflare WAN test with automatic local loopback benchmark fallback).
7. **Network Information** — Adapters, MACs, MTUs, IPv4/IPv6/CIDR, gateway, subnet, DHCP hints, DNS servers, and public IP/ISP lookup.
8. **VoIP Diagnostics** — SIP `OPTIONS` / `REGISTER` probe over UDP/TCP, status decoding, RTT, jitter, packet loss, E-model MOS estimate, and NAT/SIP ALG hints.
9. **Firewall & Routing Diagnostics** — Routing table parser (Windows & Linux), VPN interface/tunnel detection, parallel outbound egress probes, and local firewall state preview.
10. **AI-Assisted Troubleshooting** — Deterministic **AXENET Local Expert Engine** analyzing Watchdog problem devices, alerts, network config, and diagnostic history; optional LLM enrichment via Gemini, OpenAI, or Anthropic API keys (via request or `GEMINI_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` env vars — never hardcoded or stored).
11. **Diagnostic Reports** — Session history plus printable **HTML**, **JSON**, and **CSV** exports including Watchdog device health and AI findings.

## Running AXENET

### Windows (Portable `.exe`)
Double-click `axenet-windows-amd64.exe` — or run from PowerShell/CMD:
```powershell
.\axenet-windows-amd64.exe
# Start Watchdog immediately on a custom subnet and allow Android companion access over LAN:
.\axenet-windows-amd64.exe --lan --monitor --cidr 192.168.1.0/24 --interval 20
```

### Android
Install `dist/axenet-android-debug.apk` on your Android device (`arm64-v8a` phone or `x86_64` emulator).
- Runs standalone using the bundled local Go engine (`http://127.0.0.1:8741`).
- Use the options menu → **Switch Node URL** to monitor a Windows/Linux workstation running AXENET with `--lan`.

> Note: On Android 10+, non-root apps have limited access to `/proc/net/arp` and raw ICMP sockets; AXENET automatically falls back to TCP connect probing, RTT measurement, and pure-Go DNS (`1.1.1.1`/`8.8.8.8`).

### CLI Flags
```text
--host       Bind host (default 127.0.0.1)
--port       HTTP port (default 8741; 0 picks a free port)
--no-open    Do not auto-open browser/app window
--lan        Bind 0.0.0.0 and enable CORS for Android companion access
--monitor    Start Watchdog Monitor immediately on launch
--cidr       Default subnet CIDR for scanner & Watchdog
--interval   Watchdog sweep interval in seconds (default 20)
```

## Building from Source

```bash
chmod +x scripts/build.sh
./scripts/build.sh
```
Requires Go 1.24+. APK packaging additionally uses Android SDK (`build-tools`, `platforms/android-34+`) and Java 11+.
