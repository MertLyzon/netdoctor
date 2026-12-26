# netdoctor

**Find the first broken network layer in seconds.**

`netdoctor` is a single-file, zero-dependency Python CLI that checks your network from the bottom up — the exact order an experienced technician follows — and stops blaming at the first broken layer:

```text
Local IP (DHCP) → Gateway → Internet by IP → DNS → HTTPS / TLS / Captive Portal → IPv6 (optional) → TCP Ports
```

- **Python 3.10+, standard library only** — no `pip install`, no API keys, works offline
- **Cross-platform:** macOS, Linux, and Windows
- **Built for real tickets:** plain-language diagnosis, next steps, latency per layer, `--markdown`, `--json`, and `--jsonl` output for [`ticket-lens`](https://github.com/MertLyzon/ticket-lens)

![netdoctor CLI output](assets/cli-demo.svg)

---

## Why `netdoctor`? (And how it fits alongside classic tools)

| Tool | Best at | Where `netdoctor` fits |
|---|---|---|
| `ping` / `gping` | Continuous ICMP latency & spikes | Checks reachability *without* assuming ICMP is allowed or DNS works |
| `mtr` / `trippy` | Hop-by-hop packet loss & ECMP routes | Use **after** `netdoctor` isolates the problem beyond your router |
| `dig` / `doggo` | Deep DNS records (DoH, DoT, split-DNS) | Use **after** `netdoctor` confirms DNS (not IP/DHCP) is the broken layer |
| **`netdoctor`** | **First 10-second triage ladder** | Answers *"which layer broke first?"* and prints a ticket-ready diagnosis |

---

## Quickstart — Two Ways to Use It

**"One engine, two front doors"** — pro/server users stay lightweight with a single Python file, while everyday IT support users get a visual local web app (still **zero `pip install`**, zero external CDNs).

### Option A: Single-File CLI (Pro / Servers / Scripts)

Download just `netdoctor.py` and run it anywhere:

```bash
python3 netdoctor.py
```

### Option B: Optional Visual Web UI (All IT Users)

Download **`netdoctor-ui-v1.3.0.zip`** from the [latest Release Assets](https://github.com/MertLyzon/netdoctor/releases/latest), unzip it, and run:
- **Windows:** double-click `Start-UI.bat`
- **macOS / Linux:** run `sh start-ui.sh`

Or clone the repository and launch directly:

```bash
python3 netdoctor.py --ui
# or after installing with pip / pipx:
pip install .
netdoctor-ui
```

![netdoctor optional local web UI](assets/ui-preview.png)

- Opens automatically at `http://127.0.0.1:8787` (use `--no-open` or `--ui-port` to customize).
- Features an **Orb-style Health Score (0–100)**, interactive **Layer Ladder**, one-click command copy in **Recommended Fixes**, **Auto-Watch (5s)** with live latency timeline, **Baseline Diff**, and **Export Proof** drawer (Markdown / `ticket-lens` JSONL / Raw JSON).
- If you copy only `netdoctor.py` without `netdoctor_ui/`, the CLI works identically and `--ui` prints a friendly reminder instead of crashing.

---

## What It Checks

| # | Layer | How | Typical failure it catches |
|---|---|---|---|
| 1 | **Local IP** | UDP route lookup (no packet sent) | No interface, or `169.254.x.x` (DHCP did not answer) |
| 2 | **Gateway** | Default route lookup + ping RTT | Missing gateway, unreachable router (ICMP-blocked routers warn only) |
| 3 | **Internet by IP** | TCP connect to `1.1.1.1:443` / `8.8.8.8:53` | WAN/ISP outage or outbound firewall block |
| 4 | **DNS** | Hard-timeout IPv4 lookup + latency | Dead/wrong DNS server or VPN split-DNS issue |
| 5 | **HTTPS & TLS** | `HEAD` request, cert expiry (`<14d`), `curl` cross-check | Proxy/VPN TLS inspection, wrong clock, expired cert, captive portal |
| 6 | **IPv6** *(`--ipv6`)* | Local IPv6 route, `2606:4700:4700::1111:443`, `AAAA` | Dual-stack diagnostics without falsely failing IPv4 |
| 7 | **TCP** *(`--tcp` / `--targets`)* | Concurrent `host:port` probes (IPv4 & `[::1]:443`) | Unreachable printer (`9100`), POS terminal (`8443`), DB, or API port |

---

## Practical Recipes

```bash
# Default bottom-up check with per-layer latency
netdoctor

# Check specific LAN devices (printers, POS, internal services) in parallel
netdoctor --tcp 192.168.1.50:9100 --tcp 10.10.20.15:8443

# Load targets from a file (one host:port per line, # comments supported)
netdoctor --targets site-endpoints.txt

# Copy a clean Markdown report straight into a support ticket
netdoctor --markdown --tcp 192.168.1.50:9100

# Watch a flaky connection every 5 seconds for 12 runs (shows state changes & min/avg/max RTT)
netdoctor --watch 5 --count 12

# Include optional IPv6 dual-stack check
netdoctor --ipv6

# Compare system DNS against public UDP resolvers (1.1.1.1 & 8.8.8.8)
netdoctor --dns-compare

# Measure jitter & packet loss across a 5-probe burst (catches choppy Wi-Fi/VoIP)
netdoctor --jitter --burst 8

# Include a lightweight first-8-hop path trace
netdoctor --trace

# Save a known-good baseline and diff against it later when something breaks
netdoctor --save baseline.json
netdoctor --diff baseline.json

# Force all checks without short-circuiting on failure
netdoctor --all --timeout 5

# Machine-readable JSON (includes version, hostname, platform, redacted proxy_env)
netdoctor --json
```

### Pipe Straight into `ticket-lens`

`netdoctor --jsonl --site <SITE_ID>` emits a single JSON line matching [`ticket-lens`](https://github.com/MertLyzon/ticket-lens)'s `net_checks` schema:

```bash
python3 netdoctor.py --jsonl --site STORE-004 >> netdoctor_logs.jsonl
python3 /path/to/ticket-lens/run.py import-netdoctor netdoctor_logs.jsonl
```

Exit code is `0` when no layer is diagnosed as broken and `1` otherwise, making it easy to wire into scripts, cron jobs, or monitoring checks.

---

## CLI Reference

| Flag | Description |
|---|---|
| `--tcp HOST:PORT` | Check TCP reachability (repeatable; supports `[ipv6]:port`, validates `1..65535`) |
| `--targets FILE` | Read `host:port` targets from a file (`#` comments and blank lines ignored) |
| `--url HTTPS_URL` | Custom HTTPS endpoint for DNS/HTTPS checks (default: `gstatic.com/generate_204`) |
| `--timeout SECONDS` | Probe timeout between `0.5` and `30.0` seconds (default: `3.0`) |
| `--ipv6` | Include optional IPv6 dual-stack check (`WARN` only on unavailability) |
| `--dns-compare` | Compare system DNS against public UDP resolvers (`1.1.1.1`, `8.8.8.8`) |
| `--jitter` | Run a burst probe to measure min/avg/max RTT, jitter (ms), and loss (%) |
| `--burst N` | Number of probes for `--jitter` (`2..20`, default `5`) |
| `--clock` | Check system clock drift via NTP (`UDP/123`) with HTTPS `Date` fallback |
| `--mtu` | Check Path MTU (`1500` / `1400` bytes) with Don't Fragment ping |
| `--public-ip` | Opt-in lookup of public egress IP and edge colo (off by default) |
| `--trace` | Include lightweight OS `traceroute` / `tracert` hop summary |
| `--save FILE` | Save the full JSON snapshot to `FILE` as a known-good baseline |
| `--diff FILE` | Compare the current run against a saved baseline JSON file |
| `--all` | Run all checks without skipping higher layers on failure |
| `--watch SECONDS` | Repeat checks continuously every N seconds (`>= 1.0`) |
| `--count N` | Stop `--watch` after N runs |
| `--json` | Full structured JSON report with metadata and redacted `proxy_env` |
| `--jsonl` | Single-line JSONL record compatible with `ticket-lens` |
| `--site SITE_ID` | Site tag used with `--jsonl` (default: `LOCAL`) |
| `--markdown` | Ticket-ready Markdown report table + diagnosis |
| `--no-color` | Disable ANSI colors |
| `--ui` | Launch the optional local visual Web UI (`netdoctor_ui`) |
| `--ui-port PORT` | Port for `--ui` on `127.0.0.1` (`1024..65535`, default `8787`) |
| `--no-open` | Do not auto-open the browser when starting `--ui` |
| `--version` | Show version and exit |

---

## Design Decisions

- **Bottom-up, first failure wins.** If Local IP is missing, DNS/HTTPS cannot work, so they are skipped instead of producing noise. When Internet by IP fails, DNS and HTTPS are skipped while `--tcp` checks still run so LAN devices can still be verified offline.
- **Internet is tested by IP, not by name.** Separates *"no internet"* from *"DNS broken"*, which are constantly confused in tickets.
- **Certificate issues are separated from network outages.** If TLS verification fails, `netdoctor` retries once without verification (diagnostic only, nothing is read) and cross-checks with system `curl` to pinpoint whether the issue is Python's CA store or system-wide.
- **Credentials in proxy variables are redacted.** `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` values like `http://user:pass@proxy:8080` are always masked to `http://***@proxy:8080` in terminal, Markdown, and JSON outputs.
- **Pure diagnosis function.** `diagnose(results)` is deterministic and has zero network side effects, making it fast and straightforward to unit-test.

---

## Tests

```bash
python3 -m unittest discover -s tests -v
```

A cross-platform GitHub Actions CI template (Ubuntu, macOS, Windows × Python 3.11–3.13) is included at [`docs/ci.yml`](docs/ci.yml).

## License

[MIT](LICENSE)
