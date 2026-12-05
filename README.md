# netdoctor

A small command-line tool that answers one question: **"my computer has no internet, which layer is broken?"**

It checks the network from the bottom up and stops blaming at the first broken layer, the same order an experienced technician would work in: scope, physical/IP, gateway, internet, DNS, application.

- Python 3.8+, **standard library only** (no installs, no API keys)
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
python3 netdoctor.py --json                # machine-readable output
python3 netdoctor.py --no-color
```

Exit code is `0` when no layer is diagnosed as broken and `1` otherwise, so it can be used in scripts.

## Example output

Run in a sandbox where DNS is blocked on purpose, to show a layer-4 diagnosis:

```text
netdoctor: checking the network from the bottom up

  [OK  ] Local IP address           192.0.2.2
  [WARN] Gateway (router)           no default gateway configured (internet works, so this is probably a detection problem)
  [OK  ] Internet by IP (no DNS)    reached 1.1.1.1:443
  [FAIL] DNS resolution             cannot resolve example.com ([Errno -2] Name or service not known)
  [FAIL] HTTPS request              [Errno -2] Name or service not known

Diagnosis: The internet works by IP but names do not resolve (DNS).
  1. Flush the DNS cache: resolvectl flush-caches
  2. Try a public DNS (1.1.1.1 or 8.8.8.8) to see if the configured DNS server is the problem.
  3. On a company network, check the DNS servers handed out by DHCP and VPN split-DNS.
```

## Design decisions

- **Bottom-up, first failure wins.** If layer 1 is broken, the higher layers cannot work, so they are skipped instead of producing noise.
- **Internet is tested by IP, not by name.** That separates "no internet" from "DNS problem", which are often confused.
- **A router that ignores ping is a warning, not a failure.** Many routers block ICMP. If the internet works, the router is fine.
- **If the gateway lookup fails but the internet works, it is a warning.** The tool should not blame the network for its own detection problem (there is a regression test for this).
- **A certificate error is not a network failure.** If only certificate verification fails, the tool retries once without verification (diagnostic only, nothing is read). If that connects, the network is fine and the result is a warning about certificates, not a verdict that the web is broken. This came from testing on a real Mac, where the first version reported a network problem although layers 1 to 4 were healthy.
- **The diagnosis is a pure function** (`diagnose(results)`), so it is unit-tested without needing a network.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Platform status

| Platform | Status |
|----------|--------|
| Linux | developed and tested |
| macOS | code path implemented (`route`, `ping -W` in ms), needs verification on hardware |
| Windows | code path implemented (`route print`, `ping -n`), needs verification on hardware |

## Limitations

- IPv4 only
- Does not inspect Wi-Fi signal quality or DHCP server details
- Gives next steps, it does not change any settings

## Ideas for next versions

- IPv6 checks
- DHCP lease details and detection of duplicate IP addresses
- Export a short report as Markdown for tickets
