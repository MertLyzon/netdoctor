#!/usr/bin/env python3
"""netdoctor: layered network troubleshooting for "my computer has no internet".

Checks the network from the bottom up and reports the FIRST broken layer:
  1. Local IP   do we have an address? (169.254.x.x means DHCP failed)
  2. Gateway    can we reach the router?
  3. Internet   can we reach the internet by IP, with no DNS involved?
  4. DNS        can we turn names into addresses?
  5. HTTPS      does a real web request work? (proxy, VPN, TLS expiry, portal)
  6. IPv6       optional dual-stack check (--ipv6)
  7. TCP        optional host:port checks (--tcp / --targets FILE)

Standard library only. Works on macOS, Linux and Windows.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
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
import time
from typing import Optional
import urllib.error
from urllib.parse import urlparse, urlsplit, urlunsplit
import urllib.request

__version__ = "1.0.0"

OK, FAIL, WARN, SKIP = "ok", "fail", "warn", "skip"
USER_AGENT = "netdoctor/1.0 (+https://github.com/MertLyzon/netdoctor)"
DEFAULT_URL = "https://www.gstatic.com/generate_204"
CAPTIVE_URL = "http://connectivitycheck.gstatic.com/generate_204"
DEFAULT_TIMEOUT = 3.0
TLS_WARN_DAYS = 14
IPV6_PROBE_HOST = "2606:4700:4700::1111"

PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
)


@dataclass
class CheckResult:
    key: str
    label: str
    status: str
    detail: str = ""
    latency_ms: Optional[int] = None
    meta: dict = field(default_factory=dict)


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


def _elapsed_ms(start: float) -> int:
    return max(0, int(round((time.perf_counter() - start) * 1000)))


def _redact_url_credentials(value: str) -> str:
    """Mask embedded credentials in proxy URLs (user:pass@host -> ***@host)."""
    if "@" not in value:
        return value
    try:
        parts = urlsplit(value)
        if parts.username or parts.password:
            host = parts.hostname or ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            port = f":{parts.port}" if parts.port is not None else ""
            netloc = f"***@{host}{port}"
            return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    except ValueError:
        pass
    return re.sub(r"//[^/@\s]+@", "//***@", value)


def detect_proxy_env(env: Optional[dict] = None) -> dict[str, str]:
    """Return active proxy/TLS env vars with credentials redacted."""
    source = os.environ if env is None else env
    found: dict[str, str] = {}
    for key in PROXY_ENV_KEYS:
        val = source.get(key)
        if not val:
            val = source.get(key.lower())
        if val:
            found[key] = _redact_url_credentials(val) if "PROXY" in key and key != "NO_PROXY" else val
    return found


def parse_tcp_spec(spec: str) -> tuple[Optional[str], Optional[int], str]:
    """Parse 'host:port' or '[ipv6]:port' and validate port is in 1..65535."""
    spec = spec.strip()
    if not spec:
        return None, None, "use the format host:port"
    if spec.startswith("["):
        end = spec.find("]")
        if end == -1 or end + 1 >= len(spec) or spec[end + 1] != ":":
            return None, None, "use the format [ipv6]:port"
        host = spec[1:end].strip()
        port_str = spec[end + 2 :].strip()
    else:
        host, sep, port_str = spec.rpartition(":")
        if not sep:
            return None, None, "use the format host:port"
        host = host.strip()
        port_str = port_str.strip()
    if not host or not port_str.isdigit():
        return None, None, "use the format host:port"
    port = int(port_str)
    if port < 1 or port > 65535:
        return None, None, f"port must be between 1 and 65535 (got {port})"
    return host, port, ""


def load_targets_file(path: str) -> list[str]:
    """Read host:port targets from a text file, ignoring blanks and # comments."""
    specs: list[str] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            cleaned = line.split("#", 1)[0].strip()
            if cleaned:
                specs.append(cleaned)
    return specs


def tcp_probe(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> tuple[bool, int, str]:
    """Attempt a TCP connection and return (ok, latency_ms, error_text)."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, _elapsed_ms(start), ""
    except OSError as exc:
        return False, _elapsed_ms(start), str(exc)


def tcp_ok(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> bool:
    ok, _, _ = tcp_probe(host, port, timeout=timeout)
    return ok


def resolve(name: str, timeout: float = 4.0) -> tuple[Optional[str], str]:
    """Resolve a name with a hard timeout (getaddrinfo has none of its own)."""
    out: dict = {}

    def work():
        try:
            infos = socket.getaddrinfo(name, 443, socket.AF_INET)
            seen: list[str] = []
            for info in infos:
                addr = info[4][0]
                if addr not in seen:
                    seen.append(addr)
            out["ips"] = seen
            out["ip"] = seen[0]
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


def _parse_ping_rtt_ms(output: str) -> Optional[int]:
    if re.search(r"time\s*<\s*1\s*ms", output, re.I):
        return 1
    m = re.search(r"time[=<]\s*([\d.]+)\s*ms", output, re.I)
    if not m:
        return None
    try:
        return max(0, int(round(float(m.group(1)))))
    except ValueError:
        return None


def ping_rtt(host: str, timeout: float = 2.0) -> tuple[bool, Optional[int]]:
    """Ping a host once and return (reachable, rtt_ms)."""
    system = platform.system()
    wait_ms = max(500, int(timeout * 1000))
    wait_s = max(1, int(round(timeout)))
    if system == "Windows":
        cmd = ["ping", "-n", "1", "-w", str(wait_ms), host]
    elif system == "Darwin":
        cmd = ["ping", "-c", "1", "-W", str(wait_ms), host]  # macOS: milliseconds
    else:
        cmd = ["ping", "-c", "1", "-W", str(wait_s), host]  # Linux: seconds
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(4, timeout + 3))
        if proc.returncode != 0:
            return False, None
        return True, _parse_ping_rtt_ms(proc.stdout or "")
    except (OSError, subprocess.SubprocessError):
        return False, None


def ping(host: str) -> bool:
    ok, _ = ping_rtt(host)
    return ok


def _format_dn(dn_tuples) -> str:
    flat: dict[str, str] = {}
    for rdn in dn_tuples or ():
        for key, value in rdn:
            flat[key] = value
    return flat.get("organizationName") or flat.get("commonName") or ""


def inspect_tls_cert(host: str, port: int = 443, timeout: float = 4.0) -> dict:
    """Best-effort TLS certificate expiry and issuer inspection."""
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
    not_after = cert.get("notAfter")
    days_left: Optional[int] = None
    if not_after:
        expires_ts = ssl.cert_time_to_seconds(not_after)
        days_left = int((expires_ts - time.time()) // 86400)
    return {
        "days_left": days_left,
        "not_after": not_after or "",
        "issuer": _format_dn(cert.get("issuer")),
        "subject": _format_dn(cert.get("subject")),
    }


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def detect_captive_portal(timeout: float = DEFAULT_TIMEOUT) -> Optional[str]:
    """Probe plain HTTP connectivity check without following redirects."""
    opener = urllib.request.build_opener(_NoRedirectHandler())
    req = urllib.request.Request(CAPTIVE_URL, method="GET", headers={"User-Agent": USER_AGENT})
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = resp.status
            if status == 204:
                return None
            if status == 200:
                body = resp.read(256)
                if body:
                    return "HTTP 200 login page intercepted connectivity check"
            return None
    except urllib.error.HTTPError as exc:
        if exc.code in (301, 302, 303, 307, 308):
            location = exc.headers.get("Location", "") if exc.headers else ""
            return location or "redirect detected"
        return None
    except (urllib.error.URLError, OSError, ValueError):
        return None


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


def check_gateway(timeout: float = 2.0) -> CheckResult:
    label = "Gateway (router)"
    gw = default_gateway()
    if not gw:
        return CheckResult("gateway", label, FAIL, "no default gateway configured")
    ok, rtt = ping_rtt(gw, timeout=timeout)
    if ok:
        return CheckResult("gateway", label, OK, f"{gw} answers ping", latency_ms=rtt, meta={"gateway": gw})
    return CheckResult("gateway", label, WARN, f"{gw} does not answer ping (some routers block ICMP)", meta={"gateway": gw})


def check_internet(timeout: float = DEFAULT_TIMEOUT) -> CheckResult:
    label = "Internet by IP (no DNS)"
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53)):
        ok, ms, _ = tcp_probe(host, port, timeout=timeout)
        if ok:
            return CheckResult("internet", label, OK, f"reached {host}:{port}", latency_ms=ms, meta={"target": f"{host}:{port}"})
    return CheckResult("internet", label, FAIL, "cannot reach 1.1.1.1:443 or 8.8.8.8:53")


def check_dns(name: Optional[str] = None, timeout: float = 4.0) -> CheckResult:
    label = "DNS resolution"
    name = name or urlparse(DEFAULT_URL).hostname
    start = time.perf_counter()
    ip, err = resolve(name, timeout=timeout)
    ms = _elapsed_ms(start)
    if ip:
        return CheckResult("dns", label, OK, f"{name} -> {ip}", latency_ms=ms, meta={"hostname": name, "ip": ip})
    return CheckResult("dns", label, FAIL, f"cannot resolve {name} ({err})", latency_ms=ms, meta={"hostname": name})


def curl_ok(url: str) -> Optional[bool]:
    """Cross-check with the system curl (it uses the OS certificate store). None if curl is missing."""
    if shutil.which("curl") is None:
        return None
    try:
        return subprocess.run(["curl", "-sI", "--max-time", "5", "-o", os.devnull, url],
                              capture_output=True, timeout=8).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return None


def check_https(url: str = DEFAULT_URL, timeout: float = 5.0) -> CheckResult:
    label = "HTTPS request"
    parsed = urlparse(url)
    host = parsed.hostname or url
    port = parsed.port or 443

    def head(context):
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout, context=context) as r:
            return r.status

    start = time.perf_counter()
    try:
        status = head(ssl.create_default_context())
        ms = _elapsed_ms(start)
        if status >= 500:
            return CheckResult("https", label, FAIL, f"{host} answered HTTP {status}", latency_ms=ms)

        cert_meta: dict = {}
        try:
            cert_meta = inspect_tls_cert(host, port, timeout=min(4.0, timeout))
        except (OSError, ssl.SSLError, ValueError):
            cert_meta = {}

        days_left = cert_meta.get("days_left")
        issuer = cert_meta.get("issuer", "")
        meta = {"http_status": status}
        if days_left is not None:
            meta["days_left"] = days_left
        if issuer:
            meta["issuer"] = issuer

        if days_left is not None and days_left < TLS_WARN_DAYS:
            when = f"expired {-days_left} day(s) ago" if days_left < 0 else f"expires in {days_left} day(s)"
            return CheckResult(
                "https",
                label,
                WARN,
                f"{host} answered HTTP {status}, but TLS certificate {when}",
                latency_ms=ms,
                meta=meta,
            )

        suffix = f" (cert ok, {days_left}d left)" if days_left is not None else ""
        return CheckResult("https", label, OK, f"{host} answered HTTP {status}{suffix}", latency_ms=ms, meta=meta)
    except urllib.error.HTTPError as exc:  # the server answered, so the path works
        ms = _elapsed_ms(start)
        return CheckResult("https", label, OK, f"{host} answered HTTP {exc.code}, so the connection works",
                           latency_ms=ms, meta={"http_status": exc.code})
    except urllib.error.URLError as exc:
        ms = _elapsed_ms(start)
        if isinstance(exc.reason, ssl.SSLCertVerificationError):
            why = getattr(exc.reason, "verify_message", None) or str(exc.reason)
            try:  # diagnostic only: can we connect at all if we skip verification? Nothing is read.
                head(ssl._create_unverified_context())
            except urllib.error.HTTPError:
                pass
            except (urllib.error.URLError, OSError):
                return CheckResult("https", label, FAIL, f"TLS handshake failed ({why})", latency_ms=ms)
            cross = curl_ok(url)
            extra = {True: "; system curl succeeds, so this Python's certificate store is the likely cause",
                     False: "; system curl fails too", None: ""}[cross]
            return CheckResult("https", label, WARN, f"connected, but certificate verification failed ({why}){extra}", latency_ms=ms)
        return CheckResult("https", label, FAIL, str(exc.reason), latency_ms=ms)
    except (OSError, ValueError) as exc:
        return CheckResult("https", label, FAIL, str(exc), latency_ms=_elapsed_ms(start))


def check_ipv6(hostname: str, timeout: float = DEFAULT_TIMEOUT) -> CheckResult:
    """Optional dual-stack IPv6 check (always WARN on unavailability, never hard-fails IPv4)."""
    label = "IPv6 dual-stack"
    local_v6 = ""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.connect((IPV6_PROBE_HOST, 443))
            local_v6 = s.getsockname()[0]
    except OSError:
        return CheckResult("ipv6", label, WARN, "no local IPv6 route configured")

    ok, ms, err = tcp_probe(IPV6_PROBE_HOST, 443, timeout=timeout)
    if not ok:
        return CheckResult("ipv6", label, WARN, f"local IPv6 {local_v6}, but cannot reach [{IPV6_PROBE_HOST}]:443 ({err})",
                           latency_ms=ms, meta={"local_ipv6": local_v6})

    aaaa_ip = ""
    try:
        infos = socket.getaddrinfo(hostname, 443, socket.AF_INET6)
        if infos:
            aaaa_ip = infos[0][4][0]
    except OSError:
        pass
    extra = f", {hostname} -> {aaaa_ip}" if aaaa_ip else ""
    return CheckResult("ipv6", label, OK, f"reached [{IPV6_PROBE_HOST}]:443 from {local_v6}{extra}",
                       latency_ms=ms, meta={"local_ipv6": local_v6, "aaaa": aaaa_ip})


def check_tcp(spec: str, timeout: float = DEFAULT_TIMEOUT) -> CheckResult:
    host, port, err = parse_tcp_spec(spec)
    label = f"TCP {spec}"
    if err or host is None or port is None:
        return CheckResult(f"tcp:{spec}", label, FAIL, err or "use the format host:port")
    ok, ms, _ = tcp_probe(host, port, timeout=timeout)
    if ok:
        return CheckResult(f"tcp:{spec}", label, OK, "port is reachable", latency_ms=ms, meta={"host": host, "port": port})
    return CheckResult(f"tcp:{spec}", label, FAIL, "port is not reachable (closed, blocked or host down)",
                       latency_ms=ms, meta={"host": host, "port": port})


def _run_tcp_checks(tcp_specs: list, timeout: float) -> list[CheckResult]:
    if not tcp_specs:
        return []
    if len(tcp_specs) == 1:
        if timeout == DEFAULT_TIMEOUT:
            return [check_tcp(tcp_specs[0])]
        return [check_tcp(tcp_specs[0], timeout=timeout)]
    workers = min(16, len(tcp_specs))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        if timeout == DEFAULT_TIMEOUT:
            return list(pool.map(check_tcp, tcp_specs))
        return list(pool.map(lambda s: check_tcp(s, timeout=timeout), tcp_specs))


def run_checks(
    tcp_specs: list,
    url: str = DEFAULT_URL,
    timeout: float = DEFAULT_TIMEOUT,
    check_v6: bool = False,
    run_all: bool = False,
) -> list:
    results = [check_local_ip()]
    if results[0].status == FAIL and not run_all:  # nothing above layer 3 can work
        rest = [("gateway", "Gateway (router)"), ("internet", "Internet by IP (no DNS)"),
                ("dns", "DNS resolution"), ("https", "HTTPS request")]
        if check_v6:
            rest.append(("ipv6", "IPv6 dual-stack"))
        rest += [(f"tcp:{s}", f"TCP {s}") for s in tcp_specs]
        return results + [CheckResult(k, label, SKIP, "skipped, fix the layer above first") for k, label in rest]

    gw = check_gateway() if timeout == DEFAULT_TIMEOUT else check_gateway(timeout=min(timeout, 5.0))
    net = check_internet() if timeout == DEFAULT_TIMEOUT else check_internet(timeout=timeout)
    if gw.status == FAIL and net.status == OK:  # internet works, so only the gateway lookup failed
        gw.status = WARN
        gw.detail += " (internet works, so this is probably a detection problem)"
    results.extend([gw, net])

    host = urlparse(url).hostname or url
    if net.status == FAIL and not run_all:
        results.append(CheckResult("dns", "DNS resolution", SKIP, "skipped, fix the layer above first"))
        results.append(CheckResult("https", "HTTPS request", SKIP, "skipped, fix the layer above first"))
        if check_v6:
            results.append(CheckResult("ipv6", "IPv6 dual-stack", SKIP, "skipped, fix the layer above first"))
    else:
        dns_res = check_dns(host) if timeout == DEFAULT_TIMEOUT else check_dns(host, timeout=max(timeout, 1.0))
        https_res = check_https(url) if timeout == DEFAULT_TIMEOUT else check_https(url, timeout=max(timeout, 1.0))
        if https_res.status in (FAIL, WARN):
            portal = detect_captive_portal(timeout=min(timeout, DEFAULT_TIMEOUT))
            if portal:
                https_res.meta["captive_portal"] = portal
                https_res.detail += f"; captive portal detected ({portal})"
        results.extend([dns_res, https_res])
        if check_v6:
            results.append(check_ipv6(host, timeout=timeout))

    # Always run --tcp checks even if WAN is down so LAN printers/POS can still be verified
    results.extend(_run_tcp_checks(tcp_specs, timeout=timeout))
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
    if https and (https.meta.get("captive_portal") or (https.status in (FAIL, WARN) and "captive portal" in https.detail.lower())):
        portal = https.meta.get("captive_portal") or "login redirect"
        return Diagnosis("captive_portal", f"A captive portal is intercepting internet traffic ({portal}).", [
            "Open a plain http:// page (e.g. http://neverssl.com) in a browser to complete the Wi-Fi login.",
            "If this is a headless or kiosk device, ask the network admin to allowlist its MAC address.",
            "Re-run netdoctor after signing in."])
    if https and https.status == WARN and "TLS certificate" in https.detail and ("expires in" in https.detail or "expired" in https.detail):
        return Diagnosis("https_cert", f"The network works, but the HTTPS certificate is expired or expiring soon.", [
            "Notify the site or service owner to renew the TLS certificate immediately.",
            "Check the local system clock if the certificate appears valid on other devices."])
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

LAYER_MAP = {
    "none": "None",
    "local_ip": "Local IP",
    "gateway": "Gateway",
    "internet": "Internet",
    "dns": "DNS",
    "https": "HTTPS",
    "https_cert": "HTTPS",
    "captive_portal": "Captive Portal",
    "ipv6": "IPv6",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def paint(text: str, code: str, on: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if on else text


def term_width() -> int:
    return min(shutil.get_terminal_size((100, 24)).columns, 100)


def _format_env_line(proxy_env: Optional[dict]) -> str:
    if not proxy_env:
        return ""
    return "Environment: " + ", ".join(f"{k}={v}" for k, v in proxy_env.items())


def print_report(results: list, diag: Diagnosis, color: bool, proxy_env: Optional[dict] = None) -> None:
    width = term_width()
    has_latency = any(r.latency_ms is not None for r in results)
    if has_latency:
        label_w = 24
        indent = 41  # "  [STAT] " (9) + label (24) + " " (1) + " 123ms " (7)
    else:
        label_w = 26
        indent = 36  # "  [STAT] " (9) + label (26) + " " (1)

    print("netdoctor: checking the network from the bottom up\n")
    env_line = _format_env_line(proxy_env)
    if env_line:
        print(textwrap.fill(env_line, width=width, break_long_words=False))
        print()

    for r in results:
        lines = textwrap.wrap(r.detail, width=max(20, width - indent), break_long_words=False) or [""]
        if has_latency:
            lat = f"{r.latency_ms:>4}ms " if r.latency_ms is not None else "       "
            print(f"  [{paint(SYMBOL[r.status], COLOR[r.status], color)}] {r.label:<{label_w}} {lat}{lines[0]}")
        else:
            print(f"  [{paint(SYMBOL[r.status], COLOR[r.status], color)}] {r.label:<{label_w}} {lines[0]}")
        for extra in lines[1:]:
            print(" " * indent + extra)
    print()
    head = "Diagnosis" if diag.layer != "none" else "Result"
    print(paint(textwrap.fill(f"{head}: {diag.summary}", width=width, break_long_words=False), "1", color))
    for i, step in enumerate(diag.steps, 1):
        print(textwrap.fill(f"{i}. {step}", width=width, initial_indent="  ", subsequent_indent="     ",
                            break_long_words=False, break_on_hyphens=False))


def format_markdown(results: list, diag: Diagnosis, proxy_env: Optional[dict] = None) -> str:
    """Format a ticket-ready Markdown diagnostic report."""
    host = socket.gethostname()
    os_info = f"{platform.system()} {platform.release()}"
    lines = [
        "## netdoctor Diagnostic Report",
        "",
        f"- **Host:** `{host}`",
        f"- **OS:** {os_info}",
        f"- **Timestamp (UTC):** `{_now_iso()}`",
        f"- **Version:** `netdoctor {__version__}`",
    ]
    if proxy_env:
        env_summary = ", ".join(f"`{k}={v}`" for k, v in proxy_env.items())
        lines.append(f"- **Environment:** {env_summary}")
    lines.extend([
        "",
        "| Status | Layer | Latency | Detail |",
        "|---|---|---|---|",
    ])
    for r in results:
        lat = f"{r.latency_ms} ms" if r.latency_ms is not None else "—"
        detail = r.detail.replace("|", "\\|")
        lines.append(f"| **{SYMBOL[r.status].strip()}** | {r.label} | {lat} | {detail} |")
    head = "Diagnosis" if diag.layer != "none" else "Result"
    lines.extend(["", f"**{head}:** {diag.summary}", ""])
    if diag.steps:
        lines.append("**Next steps:**")
        for i, step in enumerate(diag.steps, 1):
            lines.append(f"{i}. {step}")
    return "\n".join(lines) + "\n"


def format_ticket_lens_jsonl(results: list, diag: Diagnosis, site_id: str = "LOCAL") -> str:
    """Emit a single-line JSON record matching ticket-lens's net_checks schema."""
    by = {r.key: r for r in results}
    if diag.layer == "none":
        status = "OK"
        broken_layer = "None"
    elif diag.layer == "https_cert":
        status = "WARN"
        broken_layer = "HTTPS"
    elif diag.layer.startswith("tcp:"):
        status = "FAIL"
        broken_layer = "TCP"
    else:
        status = "FAIL"
        broken_layer = LAYER_MAP.get(diag.layer, diag.layer)

    latency_ms = 0
    if diag.layer in by and by[diag.layer].latency_ms is not None:
        latency_ms = int(by[diag.layer].latency_ms)
    else:
        latencies = [int(r.latency_ms) for r in results if r.latency_ms is not None]
        if latencies:
            latency_ms = max(latencies)

    record = {
        "timestamp": _now_iso(),
        "site_id": site_id,
        "host": socket.gethostname(),
        "status": status,
        "broken_layer": broken_layer,
        "latency_ms": latency_ms,
        "detail": diag.summary,
    }
    return json.dumps(record, ensure_ascii=False)


def _representative_latency(results: list) -> Optional[int]:
    for key in ("https", "dns", "internet", "gateway"):
        for r in results:
            if r.key == key and r.latency_ms is not None:
                return int(r.latency_ms)
    return None


def watch_loop(
    tcp_specs: list,
    url: str,
    interval: float,
    count: int = 0,
    timeout: float = DEFAULT_TIMEOUT,
    check_v6: bool = False,
    run_all: bool = False,
    color: bool = False,
) -> int:
    """Run checks repeatedly, printing compact timestamped lines and summary stats."""
    runs = 0
    ok_runs = 0
    fail_runs = 0
    latencies: list[int] = []
    last_layer: Optional[str] = None
    last_exit = 0

    try:
        while count <= 0 or runs < count:
            runs += 1
            results = run_checks(tcp_specs, url, timeout=timeout, check_v6=check_v6, run_all=run_all)
            diag = diagnose(results)
            ts = datetime.now().strftime("%H:%M:%S")
            lat = _representative_latency(results)
            if lat is not None:
                latencies.append(lat)
            lat_str = f"{lat:>4}ms" if lat is not None else "   -- "
            if diag.layer == "none":
                ok_runs += 1
                badge = paint("OK  ", COLOR[OK], color)
                last_exit = 0
            elif diag.layer == "https_cert":
                ok_runs += 1
                badge = paint("WARN", COLOR[WARN], color)
                last_exit = 1
            else:
                fail_runs += 1
                badge = paint("FAIL", COLOR[FAIL], color)
                last_exit = 1

            change = ""
            if last_layer is not None and diag.layer != last_layer:
                change = f"  [changed: {last_layer} -> {diag.layer}]"
            last_layer = diag.layer
            print(f"[{ts}] [{badge}] {lat_str}  layer={diag.layer:<14} {diag.summary}{change}", flush=True)

            if count > 0 and runs >= count:
                break
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nStopped watch mode.")

    if runs:
        stats = f"Summary: {runs} run(s), {ok_runs} ok/warn, {fail_runs} fail"
        if latencies:
            avg_lat = round(sum(latencies) / len(latencies), 1)
            stats += f" | latency min/avg/max: {min(latencies)}/{avg_lat}/{max(latencies)} ms"
        print(stats)
    return last_exit


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Layered network troubleshooting (zero dependencies).")
    p.add_argument("--tcp", action="append", default=[], metavar="HOST:PORT",
                   help="also check that a TCP port is reachable (repeatable)")
    p.add_argument("--targets", metavar="FILE",
                   help="file containing host:port targets (one per line, # comments allowed)")
    p.add_argument("--url", default=DEFAULT_URL, metavar="HTTPS_URL",
                   help="HTTPS address used for the DNS and HTTPS checks (default: %(default)s)")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, metavar="SECONDS",
                   help="network probe timeout in seconds, 0.5..30 (default: %(default)s)")
    p.add_argument("--ipv6", action="store_true", help="include optional IPv6 dual-stack check")
    p.add_argument("--all", action="store_true", dest="run_all",
                   help="run all checks without skipping higher layers on failure")
    p.add_argument("--json", action="store_true", help="machine-readable JSON output")
    p.add_argument("--jsonl", action="store_true",
                   help="single-line JSONL output compatible with ticket-lens")
    p.add_argument("--site", default="LOCAL", metavar="SITE_ID",
                   help="site identifier used with --jsonl (default: %(default)s)")
    p.add_argument("--markdown", action="store_true", help="ticket-ready Markdown output")
    p.add_argument("--watch", type=float, metavar="SECONDS",
                   help="repeat checks every N seconds (minimum 1.0)")
    p.add_argument("--count", type=int, default=0, metavar="N",
                   help="stop --watch after N runs (default: run until Ctrl+C)")
    p.add_argument("--no-color", action="store_true", help="disable colors")
    p.add_argument("--version", action="version", version=f"netdoctor {__version__}")
    args = p.parse_args(argv)

    if not args.url.startswith("https://"):
        p.error("--url must start with https://")
    if args.timeout < 0.5 or args.timeout > 30.0:
        p.error("--timeout must be between 0.5 and 30.0 seconds")
    if args.watch is not None and args.watch < 1.0:
        p.error("--watch interval must be at least 1.0 second")

    tcp_specs = list(args.tcp)
    if args.targets:
        try:
            tcp_specs.extend(load_targets_file(args.targets))
        except OSError as exc:
            p.error(f"cannot read --targets file: {exc}")

    color = sys.stdout.isatty() and not args.no_color and "NO_COLOR" not in os.environ

    if args.watch is not None:
        return watch_loop(
            tcp_specs,
            args.url,
            interval=args.watch,
            count=args.count,
            timeout=args.timeout,
            check_v6=args.ipv6,
            run_all=args.run_all,
            color=color,
        )

    proxy_env = detect_proxy_env()
    results = run_checks(tcp_specs, args.url, timeout=args.timeout, check_v6=args.ipv6, run_all=args.run_all)
    diag = diagnose(results)

    if args.jsonl:
        print(format_ticket_lens_jsonl(results, diag, site_id=args.site))
    elif args.json:
        payload = {
            "version": __version__,
            "timestamp": _now_iso(),
            "hostname": socket.gethostname(),
            "platform": f"{platform.system()} {platform.release()}",
            "proxy_env": proxy_env,
            "results": [asdict(r) for r in results],
            "diagnosis": asdict(diag),
        }
        print(json.dumps(payload, indent=2))
    elif args.markdown:
        print(format_markdown(results, diag, proxy_env=proxy_env), end="")
    else:
        print_report(results, diag, color, proxy_env=proxy_env)
    return 0 if diag.layer == "none" else 1


if __name__ == "__main__":
    sys.exit(main())
