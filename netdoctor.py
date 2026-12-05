#!/usr/bin/env python3
"""netdoctor: layered network troubleshooting for "my computer has no internet".

Checks the network from the bottom up and reports the FIRST broken layer:
  1. Local IP   do we have an address? (169.254.x.x means DHCP failed)
  2. Gateway    can we reach the router?
  3. Internet   can we reach the internet by IP, with no DNS involved?
  4. DNS        can we turn names into addresses?
  5. HTTPS      does a real web request work? (proxy, VPN, firewall, portal)
  6. TCP        optional: your own host:port checks (--tcp host:port)

Standard library only. Works on macOS, Linux and Windows.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import textwrap
import threading
import urllib.error
import urllib.request
from urllib.parse import urlparse
from dataclasses import asdict, dataclass, field
from typing import Optional

OK, FAIL, WARN, SKIP = "ok", "fail", "warn", "skip"
USER_AGENT = "netdoctor/0.1 (+https://github.com/MertLyzon/netdoctor)"
DEFAULT_URL = "https://www.gstatic.com/generate_204"  # the standard connectivity-check endpoint


@dataclass
class CheckResult:
    key: str
    label: str
    status: str
    detail: str = ""


@dataclass
class Diagnosis:
    layer: str  # key of the first broken layer, or "none"
    summary: str
    steps: list = field(default_factory=list)


# --------------------------------------------------------------------- helpers
def run(cmd: list, timeout: int = 5) -> str:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout


def is_apipa(ip: str) -> bool:
    """169.254.0.0/16 is what a PC gives itself when DHCP does not answer."""
    return ip.startswith("169.254.")


def tcp_ok(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def resolve(name: str, timeout: float = 4.0):
    """Resolve a name with a hard timeout (getaddrinfo has none of its own)."""
    out: dict = {}

    def work():
        try:
            out["ip"] = socket.getaddrinfo(name, 443, socket.AF_INET)[0][4][0]
        except OSError as exc:
            out["err"] = str(exc)

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        return None, "timed out"
    return out.get("ip"), out.get("err", "")


def default_gateway() -> Optional[str]:
    system = platform.system()
    try:
        if system == "Darwin":
            m = re.search(r"gateway:\s*(\S+)", run(["route", "-n", "get", "default"]))
        elif system == "Linux":
            m = re.search(r"default via (\S+)", run(["ip", "route", "show", "default"]))
        elif system == "Windows":
            out = run(["route", "print", "-4", "0.0.0.0"])
            m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", out, re.M)
        else:
            return None
    except (OSError, subprocess.SubprocessError):
        return None
    return m.group(1) if m else None


def ping(host: str) -> bool:
    system = platform.system()
    if system == "Windows":
        cmd = ["ping", "-n", "1", "-w", "2000", host]
    elif system == "Darwin":
        cmd = ["ping", "-c", "1", "-W", "2000", host]  # macOS: milliseconds
    else:
        cmd = ["ping", "-c", "1", "-W", "2", host]  # Linux: seconds
    try:
        return subprocess.run(cmd, capture_output=True, timeout=6).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


# ---------------------------------------------------------------------- checks
def check_local_ip() -> CheckResult:
    label = "Local IP address"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # nothing is sent, it just picks the interface
            ip = s.getsockname()[0]
    except OSError as exc:
        return CheckResult("local_ip", label, FAIL, f"no active interface or route ({exc})")
    if is_apipa(ip):
        return CheckResult("local_ip", label, FAIL, f"{ip} is a 169.254.x.x self-assigned address (no DHCP answer)")
    return CheckResult("local_ip", label, OK, ip)


def check_gateway() -> CheckResult:
    label = "Gateway (router)"
    gw = default_gateway()
    if not gw:
        return CheckResult("gateway", label, FAIL, "no default gateway configured")
    if ping(gw):
        return CheckResult("gateway", label, OK, f"{gw} answers ping")
    return CheckResult("gateway", label, WARN, f"{gw} does not answer ping (some routers block ICMP)")


def check_internet() -> CheckResult:
    label = "Internet by IP (no DNS)"
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53)):
        if tcp_ok(host, port):
            return CheckResult("internet", label, OK, f"reached {host}:{port}")
    return CheckResult("internet", label, FAIL, "cannot reach 1.1.1.1:443 or 8.8.8.8:53")


def check_dns(name: Optional[str] = None) -> CheckResult:
    label = "DNS resolution"
    name = name or urlparse(DEFAULT_URL).hostname
    ip, err = resolve(name)
    if ip:
        return CheckResult("dns", label, OK, f"{name} -> {ip}")
    return CheckResult("dns", label, FAIL, f"cannot resolve {name} ({err})")


def curl_ok(url: str) -> Optional[bool]:
    """Cross-check with the system curl (it uses the OS certificate store). None if curl is missing."""
    if shutil.which("curl") is None:
        return None
    try:
        return subprocess.run(["curl", "-sI", "--max-time", "5", "-o", os.devnull, url],
                              capture_output=True, timeout=8).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return None


def check_https(url: str = DEFAULT_URL) -> CheckResult:
    label = "HTTPS request"
    host = urlparse(url).hostname

    def head(context):
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=5, context=context) as r:
            return r.status

    try:
        status = head(ssl.create_default_context())
        if status < 500:
            return CheckResult("https", label, OK, f"{host} answered HTTP {status}")
        return CheckResult("https", label, FAIL, f"{host} answered HTTP {status}")
    except urllib.error.HTTPError as exc:  # the server answered, so the path works
        return CheckResult("https", label, OK, f"{host} answered HTTP {exc.code}, so the connection works")
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, ssl.SSLCertVerificationError):
            why = getattr(exc.reason, "verify_message", None) or str(exc.reason)
            try:  # diagnostic only: can we connect at all if we skip verification? Nothing is read.
                head(ssl._create_unverified_context())
            except urllib.error.HTTPError:
                pass
            except (urllib.error.URLError, OSError):
                return CheckResult("https", label, FAIL, f"TLS handshake failed ({why})")
            cross = curl_ok(url)
            extra = {True: "; system curl succeeds, so this Python's certificate store is the likely cause",
                     False: "; system curl fails too", None: ""}[cross]
            return CheckResult("https", label, WARN, f"connected, but certificate verification failed ({why}){extra}")
        return CheckResult("https", label, FAIL, str(exc.reason))
    except (OSError, ValueError) as exc:
        return CheckResult("https", label, FAIL, str(exc))


def check_tcp(spec: str) -> CheckResult:
    host, _, port = spec.rpartition(":")
    label = f"TCP {spec}"
    if not host or not port.isdigit():
        return CheckResult(f"tcp:{spec}", label, FAIL, "use the format host:port")
    if tcp_ok(host, int(port)):
        return CheckResult(f"tcp:{spec}", label, OK, "port is reachable")
    return CheckResult(f"tcp:{spec}", label, FAIL, "port is not reachable (closed, blocked or host down)")


def run_checks(tcp_specs: list, url: str = DEFAULT_URL) -> list:
    results = [check_local_ip()]
    if results[0].status == FAIL:  # nothing above layer 3 can work
        rest = [("gateway", "Gateway (router)"), ("internet", "Internet by IP (no DNS)"),
                ("dns", "DNS resolution"), ("https", "HTTPS request")]
        rest += [(f"tcp:{s}", f"TCP {s}") for s in tcp_specs]
        return results + [CheckResult(k, label, SKIP, "skipped, fix the layer above first") for k, label in rest]
    results += [check_gateway(), check_internet(), check_dns(urlparse(url).hostname), check_https(url)]
    gw, net = results[1], results[2]
    if gw.status == FAIL and net.status == OK:  # internet works, so only the gateway lookup failed
        gw.status = WARN
        gw.detail += " (internet works, so this is probably a detection problem)"
    results += [check_tcp(s) for s in tcp_specs]
    return results


# ------------------------------------------------------------------- diagnosis
def renew_hint(system: str) -> str:
    return {
        "Windows": "ipconfig /release  then  ipconfig /renew",
        "Darwin": "System Settings > Network > your connection > Details > TCP/IP > Renew DHCP Lease",
    }.get(system, "sudo dhclient -r && sudo dhclient   (or reconnect with nmcli)")


def flush_dns_hint(system: str) -> str:
    return {
        "Windows": "ipconfig /flushdns",
        "Darwin": "sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder",
    }.get(system, "resolvectl flush-caches")


def diagnose(results: list, system: Optional[str] = None) -> Diagnosis:
    """Pure function: turns check results into the first broken layer plus next steps."""
    system = system or platform.system()
    by = {r.key: r for r in results}
    lip, gw = by["local_ip"], by.get("gateway")
    net, dns, https = by.get("internet"), by.get("dns"), by.get("https")

    if lip.status == FAIL:
        if "169.254" in lip.detail:
            return Diagnosis("local_ip", "The PC got no address from DHCP (169.254.x.x).", [
                "Check the cable or Wi-Fi connection and the status lights on the router/switch.",
                f"Renew the lease: {renew_hint(system)}",
                "Check that the router's DHCP server is on and has free addresses.",
                "Try another cable, port or device to see if the problem follows the PC."])
        return Diagnosis("local_ip", "The PC has no active network connection.", [
            "Check cable, Wi-Fi on/off, airplane mode and the adapter status.",
            "Check that the network adapter is enabled and has a driver."])
    if gw and gw.status == FAIL:
        return Diagnosis("gateway", "The PC has an address but no default gateway.", [
            f"Renew the lease: {renew_hint(system)}",
            "If the IP is set by hand, check the gateway field and the subnet mask."])
    if net and net.status == FAIL:
        if gw and gw.status == WARN:
            return Diagnosis("gateway", "The router does not answer and the internet is unreachable.", [
                "Check the cable or Wi-Fi to the router and its status lights.",
                "Restart the router. Check that you are on the right network/VLAN."])
        return Diagnosis("internet", "The local network is fine but the internet is unreachable.", [
            "The problem is beyond the router: modem/WAN cable, ISP or an outbound firewall rule.",
            "Check the modem's WAN light and the cable into it, restart the modem, then call the ISP."])
    if dns and dns.status == FAIL:
        return Diagnosis("dns", "The internet works by IP but names do not resolve (DNS).", [
            f"Flush the DNS cache: {flush_dns_hint(system)}",
            "Try a public DNS (1.1.1.1 or 8.8.8.8) to see if the configured DNS server is the problem.",
            "On a company network, check the DNS servers handed out by DHCP and VPN split-DNS."])
    if https and https.status == WARN and "system curl succeeds" in https.detail:
        return Diagnosis("https_cert", "The network is fine. Only this Python install cannot verify certificates (system curl can).", [
            "python.org on macOS: run 'Install Certificates.command' in /Applications/Python 3.x/.",
            "Alternative: pip install certifi, then run with SSL_CERT_FILE=$(python3 -m certifi).",
            "Other programs on this computer are not affected, this is not a network problem."])
    if https and https.status == WARN and "system curl fails too" in https.detail:
        return Diagnosis("https_cert", "Certificate verification fails here and in system curl too, so it is not specific to Python.", [
            "Check the system date and time.",
            "A proxy, VPN or security software may re-sign HTTPS traffic: check that its root certificate is installed.",
            "Check environment variables that override the certificate store: env | grep -i -E 'ssl_cert|ca_bundle'"])
    if https and https.status == WARN:
        return Diagnosis("https_cert", "The network works, but this computer cannot verify the website's certificate.", [
            "Check the system date and time.",
            "A proxy, VPN or security software may re-sign HTTPS traffic: check that its root certificate is installed.",
            "If your browser works but this tool does not, the CA store of this Python install may be the problem "
            "(python.org on macOS: run 'Install Certificates.command', or pip install certifi)."])
    if https and https.status == FAIL:
        return Diagnosis("https", "Names resolve but web requests fail.", [
            "Check proxy settings, VPN, firewall and security software.",
            "Open any http:// page to see if a captive portal (hotel/guest Wi-Fi) wants a login.",
            "For certificate errors, check the system date and time."])
    for r in results:
        if r.key.startswith("tcp:") and r.status == FAIL:
            return Diagnosis(r.key, f"The network is fine but {r.label} is not reachable.", [
                "The problem is specific to that service: is it running, listening on that port, and not blocked by a firewall?",
                "Check the target's IP address (did DHCP change it?) and the port number."])
    note = " (the router just does not answer ping, which is common)" if gw and gw.status == WARN else ""
    return Diagnosis("none", f"All checked layers work{note}.", [
        "If one app still fails, the problem is in the app or its server, not the network.",
        "Use --tcp host:port to test the exact server and port the app needs."])


# ---------------------------------------------------------------------- output
SYMBOL = {OK: "OK  ", FAIL: "FAIL", WARN: "WARN", SKIP: "SKIP"}
COLOR = {OK: "32", FAIL: "31", WARN: "33", SKIP: "90"}


def paint(text: str, code: str, on: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if on else text


def term_width() -> int:
    return min(shutil.get_terminal_size((100, 24)).columns, 100)


def print_report(results: list, diag: Diagnosis, color: bool) -> None:
    width = term_width()
    indent = 36  # width of "  [STAT] " plus the label column
    print("netdoctor: checking the network from the bottom up\n")
    for r in results:
        lines = textwrap.wrap(r.detail, width=max(20, width - indent), break_long_words=False) or [""]
        print(f"  [{paint(SYMBOL[r.status], COLOR[r.status], color)}] {r.label:<26} {lines[0]}")
        for extra in lines[1:]:
            print(" " * indent + extra)
    print()
    head = "Diagnosis" if diag.layer != "none" else "Result"
    print(paint(textwrap.fill(f"{head}: {diag.summary}", width=width, break_long_words=False), "1", color))
    for i, step in enumerate(diag.steps, 1):
        print(textwrap.fill(f"{i}. {step}", width=width, initial_indent="  ", subsequent_indent="     ",
                            break_long_words=False, break_on_hyphens=False))


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Layered network troubleshooting.")
    p.add_argument("--tcp", action="append", default=[], metavar="HOST:PORT",
                   help="also check that a TCP port is reachable (repeatable)")
    p.add_argument("--url", default=DEFAULT_URL, metavar="HTTPS_URL",
                   help="HTTPS address used for the DNS and HTTPS checks (default: %(default)s)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--no-color", action="store_true", help="disable colors")
    args = p.parse_args(argv)

    if not args.url.startswith("https://"):
        p.error("--url must start with https://")
    results = run_checks(args.tcp, args.url)
    diag = diagnose(results)
    if args.json:
        print(json.dumps({"results": [asdict(r) for r in results], "diagnosis": asdict(diag)}, indent=2))
    else:
        color = sys.stdout.isatty() and not args.no_color and "NO_COLOR" not in os.environ
        print_report(results, diag, color)
    return 0 if diag.layer == "none" else 1


if __name__ == "__main__":
    sys.exit(main())
