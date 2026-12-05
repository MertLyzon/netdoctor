# netdoctor

A small command-line tool that answers one question: **"my computer has no internet, which layer is broken?"**

It checks the network from the bottom up and stops blaming at the first broken layer, the same order an experienced technician would work in: scope, physical/IP, gateway, internet, DNS, application.

- Python 3 (developed on 3.13), **standard library only** (no installs, no API keys)
- One file, runs on macOS, Linux and Windows
- Prints a plain-language diagnosis and the next steps to try

## Why it exists

Most "no internet" tickets are solved by the same short ladder of checks. I wrote the ladder down as code so it runs in seconds, gives the same answer every time, and produces a result I can paste into a ticket.

## What it checks

| # | Layer | How | Typical failure it catches |
|---|-------|-----|----------------------------|
| 1 | Local IP | which address the PC would use | no interface, or a **169.254.x.x** address (DHCP did not answer) |
| 2 | Gateway | default route lookup + ping | no default gateway, router unreachable |
| 3 | Internet by IP | TCP connect to 1.1.1.1:443 / 8.8.8.8:53 | modem/WAN/ISP problem, outbound firewall |
| 4 | DNS | resolve example.com with a timeout | wrong or dead DNS server |
| 5 | HTTPS | HEAD request with certificate checks | proxy, VPN, captive portal, wrong system clock, certificate store problems |
| 6 | TCP (optional) | `--tcp host:port` | "network is fine, but my printer/POS/server port is not reachable" |

## Usage

```bash
python3 netdoctor.py                       # run all checks
python3 netdoctor.py --tcp 192.168.1.50:9100   # also test a specific host and port
python3 netdoctor.py --url https://example.com   # use another HTTPS address for the DNS and HTTPS checks
python3 netdoctor.py --json                # machine-readable output
python3 netdoctor.py --no-color
```

Exit code is `0` when no layer is diagnosed as broken and `1` otherwise, so it can be used in scripts.

## Example output

> Note: the outputs below were captured with an earlier version that used `example.com` as the HTTPS target. The current default is `https://www.gstatic.com/generate_204`, so the HTTPS line differs. They will be refreshed.


All outputs below were run on a Mac (Apple Silicon, Python 3.13, home Wi-Fi).

**Everything works**

```text
netdoctor: checking the network from the bottom up

  [OK  ] Local IP address           192.168.1.106
  [OK  ] Gateway (router)           192.168.1.1 answers ping
  [OK  ] Internet by IP (no DNS)    reached 1.1.1.1:443
  [OK  ] DNS resolution             example.com -> 172.66.147.243
  [OK  ] HTTPS request              https://example.com -> HTTP 200

Result: All checked layers work.
  1. If one app still fails, the problem is in the app or its server, not the network.
  2. Use --tcp host:port to test the exact server and port the app needs.
```

**A port that is not reachable** (`python3 netdoctor.py --tcp 192.168.1.1:9`)

```text
  [OK  ] HTTPS request              https://example.com -> HTTP 200
  [FAIL] TCP 192.168.1.1:9          port is not reachable (closed, blocked or host down)

Diagnosis: The network is fine but TCP 192.168.1.1:9 is not reachable.
  1. The problem is specific to that service: is it running, listening on that port, and not blocked by a firewall?
  2. Check the target's IP address (did DHCP change it?) and the port number.
```

**A broken certificate store**, simulated with `SSL_CERT_FILE=/dev/null SSL_CERT_DIR=/dev/null python3 netdoctor.py`

```text
  [OK  ] DNS resolution             example.com -> 172.66.147.243
  [WARN] HTTPS request              connected, but certificate verification failed (unable to get local issuer certificate); system curl fails too

Diagnosis: Certificate verification fails here and in system curl too, so it is not specific to Python.
  1. Check the system date and time.
  2. A proxy, VPN or security software may re-sign HTTPS traffic: check that its root certificate is installed.
  3. Check environment variables that override the certificate store: env | grep -i -E 'ssl_cert|ca_bundle'
```

## Design decisions

- **Bottom-up, first failure wins.** If layer 1 is broken, the higher layers cannot work, so they are skipped instead of producing noise.
- **Internet is tested by IP, not by name.** That separates "no internet" from "DNS problem", which are often confused.
- **The default HTTPS target is a connectivity-check endpoint** (`https://www.gstatic.com/generate_204`), not a normal website. Websites behind bot protection may answer scripts with 403. Use `--url` if your network blocks the default.
- **Long lines are wrapped to the terminal width**, so the report stays readable in narrow windows and screen recordings.
- **An HTTP error code still proves the connection works.** Some sites answer 403 to scripts. The tool sends an honest User-Agent and, if the server still answers with a 4xx code, reports it as a working connection with the code spelled out. I found this while recording a demo: a green line that said HTTP 403 looked like an error.
- **A router that ignores ping is a warning, not a failure.** Many routers block ICMP. If the internet works, the router is fine.
- **If the gateway lookup fails but the internet works, it is a warning.** The tool should not blame the network for its own detection problem (there is a regression test for this).
- **A certificate error is not a network failure.** If only certificate verification fails, the tool retries once without verification (diagnostic only, nothing is read). If that connects, the network is fine and the result is a warning about certificates, not a verdict that the web is broken. This came from testing on a real Mac, where the first version reported a network problem although layers 1 to 4 were healthy.
- **The certificate cross-check uses the system curl.** If curl works, the problem is this Python install's certificate store. If curl fails too, it is not Python-specific, and the tool points at a re-signing proxy, the clock or SSL_CERT_* environment variables. I saw the second case while simulating a broken store with SSL_CERT_FILE=/dev/null: the variable affected curl as well.
- **The diagnosis is a pure function** (`diagnose(results)`), so it is unit-tested without needing a network.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Platform status

| Platform | Status |
|----------|--------|
| Linux | developed and tested |
| macOS | developed and tested on Apple Silicon (Python 3.13) |
| Windows | code path implemented (`route print`, `ping -n`), needs verification on hardware |

## Limitations

- IPv4 only
- Does not inspect Wi-Fi signal quality or DHCP server details
- Gives next steps, it does not change any settings

## Ideas for next versions

- IPv6 checks
- DHCP lease details and detection of duplicate IP addresses
- Export a short report as Markdown for tickets
