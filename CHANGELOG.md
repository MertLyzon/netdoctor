# Changelog

All notable changes to **netdoctor** are documented here.

## [1.3.0] — 2026-12-26
- **Clock drift check (`--clock`):** Pure-Python SNTP (UDP/123) check with HTTPS `Date:` header fallback. Flags skew `>5s` and prioritizes a dedicated `clock_drift` diagnosis when TLS/HTTPS fails or warns.
- **Path MTU check (`--mtu`):** Cross-platform Don't Fragment ping (`1472` / `1372` payload) to catch PPPoE/VPN fragmentation and missing MSS clamping.
- **Opt-in public egress IP (`--public-ip`):** Disabled by default for privacy; queries `https://1.1.1.1/cdn-cgi/trace` only when requested.
- **Local VPN/tunnel detection:** Best-effort read-only detection of active `utun`/`wg`/`tun`/`tailscale`/`ppp`/VPN adapters included in terminal, Markdown, JSON, and UI environment banners.
- **Authentic documentation visuals:** Replaced marketing banner SVG and 9.7 MB `.mov` recording with a real `netdoctor` terminal capture (`assets/cli-demo.svg`) and a real screenshot of the live local Web UI (`assets/ui-preview.png`).
- **Dual-track QA verified:** 48 standalone CLI tests + 13 Web UI tests (`61/61` passing under `python3 -W error`).

## [1.2.0] — 2026-12-26
- **Optional Local Web UI (`netdoctor --ui` / `netdoctor-ui`):** Built as a zero-dependency companion package (`netdoctor_ui/`) while keeping `netdoctor.py` 100% standalone for single-file CLI users.
- **Human-centric 4-layer UX:**
  - Orb-style **0–100 Health Score Ring** and plain-language summary.
  - Tailscale-style connected **Layer Ladder** with progressive disclosure (click any layer to inspect TLS issuer, cert expiry, DNS resolvers, hops, and metadata).
  - **Actionable Fix Card** with one-click copy buttons for embedded CLI commands.
  - PingPlotter-style **Live Latency Timeline** with **Auto-Watch (5s)** and automatic **Diff vs Baseline** strip.
  - **Export Proof Drawer** with tabs for Ticket Markdown, `ticket-lens` JSONL, and Raw JSON.
- **Security & packaging:** Strictly bound to `127.0.0.1` with security headers (`nosniff`, `DENY`, `no-referrer`, `CSP`), strict payload validation, and lazy import fallback when `netdoctor.py` is run standalone.

## [1.1.0] — 2026-12-26
- **DNS comparison & split-DNS detection (`--dns-compare`):** Pure-Python RFC-1035 UDP DNS A-record query against `1.1.1.1` and `8.8.8.8` (no `dig`/`nslookup` required) to isolate broken local DNS servers or split-horizon internal DNS.
- **Jitter & packet loss burst probe (`--jitter [--burst N]`):** Measures min/avg/max RTT, consecutive jitter (ms), and packet loss (%) to catch unstable connections that pass a single check.
- **Lightweight path hop summary (`--trace`):** Runs OS-native `traceroute`/`tracert` (first 8 hops) and formats a compact hop chain.
- **Baseline snapshot diffing (`--save FILE` / `--diff FILE`):** Save a known-good JSON baseline and compare later runs to highlight status regressions, IP/gateway shifts, TLS issuer changes, and latency spikes.

## [1.0.0] — 2026-12-26
- **Per-layer latency measurements:** RTT in milliseconds for gateway ping, IP reachability, DNS resolution, HTTPS requests, IPv6, and TCP probes.
- **TLS certificate expiry & issuer check:** Warns when certificates are expired or expiring within 14 days while preserving system `curl` cross-checking.
- **Captive portal detection:** Probes plain HTTP connectivity check without following redirects when HTTPS fails or warns.
- **Proxy & SSL environment inspection:** Reports active `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, and `REQUESTS_CA_BUNDLE` variables with embedded credentials redacted (`***@host`).
- **Optional IPv6 dual-stack check (`--ipv6`):** Reports local IPv6 route, IPv6 TCP reachability, and `AAAA` lookup without falsely failing healthy IPv4 networks.
- **Concurrent multi-target TCP checks (`--targets FILE`):** Runs multiple `host:port` checks in parallel via `ThreadPoolExecutor` while preserving output order; validates IPv6 bracketed notation `[::1]:443` and port range `1..65535`.
- **Smart short-circuit:** Skips DNS/HTTPS when Internet by IP fails, while still running `--tcp` checks so LAN printers/POS terminals can be diagnosed offline; `--all` overrides skipping.
- **New output modes:** Ticket-ready `--markdown` report, `--jsonl --site SITE_ID` for direct ingestion into [`ticket-lens`](https://github.com/MertLyzon/ticket-lens), and enriched `--json` metadata (`version`, `timestamp`, `hostname`, `platform`, `proxy_env`).
- **Watch mode (`--watch SECONDS [--count N]`):** Continuous polling with state-change alerts and min/avg/max latency summaries.
- **Packaging & cleanup:** Added `pyproject.toml`, MIT `LICENSE`, `docs/ci.yml` cross-platform CI template, and removed outdated duplicate root `test_diagnose.py`.

## [0.1.0] — 2026-12-05
- Initial single-file layered network troubleshooting CLI (Local IP, Gateway, Internet by IP, DNS, HTTPS, optional `--tcp`).
- Pure `diagnose()` function, macOS/Linux/Windows commands, certificate cross-check via system `curl`, JSON output, and terminal-width wrapping.
