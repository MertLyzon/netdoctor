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
from email.utils import parsedate_to_datetime
import json
import os
import platform
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import textwrap
import threading
import time
from typing import Optional
import urllib.error
from urllib.parse import urlparse, urlsplit, urlunsplit
import urllib.request

__version__ = "1.3.0"

OK, FAIL, WARN, SKIP = "ok", "fail", "warn", "skip"
USER_AGENT = "netdoctor/1.3 (+https://github.com/MertLyzon/netdoctor)"
DEFAULT_URL = "https://www.gstatic.com/generate_204"
CAPTIVE_URL = "http://connectivitycheck.gstatic.com/generate_204"
DEFAULT_TIMEOUT = 3.0
TLS_WARN_DAYS = 14
IPV6_PROBE_HOST = "2606:4700:4700::1111"
PUBLIC_DNS_SERVERS = ("1.1.1.1", "8.8.8.8")
JITTER_WARN_MS = 30.0
LOSS_WARN_PCT = 10.0
NTP_SERVER = "time.cloudflare.com"
NTP_EPOCH_DELTA = 2208988800
CLOCK_WARN_SEC = 5.0
CF_TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"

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


# ------------------------------------------------------------ v1.1 diagnostics
def _build_dns_query(hostname: str, txid: int) -> bytes:
    """Build a minimal RFC-1035 DNS A-record query packet (pure stdlib)."""
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in hostname.strip(".").split(".")) + b"\x00"
    question = struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return header + qname + question


def _skip_dns_name(packet: bytes, offset: int) -> int:
    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    return offset


def _parse_dns_a_records(packet: bytes, expected_txid: int) -> list[str]:
    """Extract IPv4 A records from a DNS response packet."""
    if len(packet) < 12:
        return []
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid or (flags & 0x000F) != 0:
        return []
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset) + 4
    ips: list[str] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, rclass, _, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata = packet[offset : offset + rdlength]
        offset += rdlength
        if rtype == 1 and rclass == 1 and len(rdata) == 4:
            ips.append(socket.inet_ntoa(rdata))
    return ips


def query_dns_udp(hostname: str, server: str, timeout: float = 2.5) -> tuple[list[str], int, str]:
    """Send a single UDP DNS A query to `server:53` and return (ips, latency_ms, err)."""
    txid = random.randint(0, 65535)
    start = time.perf_counter()
    try:
        packet = _build_dns_query(hostname, txid)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, 53))
            resp, _ = sock.recvfrom(512)
        ms = _elapsed_ms(start)
        ips = _parse_dns_a_records(resp, txid)
        if not ips:
            return [], ms, "no A records returned"
        return ips, ms, ""
    except (OSError, ValueError) as exc:
        return [], _elapsed_ms(start), str(exc)


def check_dns_compare(hostname: str, system_ip: Optional[str] = None, timeout: float = 2.5) -> CheckResult:
    """Compare system DNS resolution against public resolvers (1.1.1.1 & 8.8.8.8)."""
    label = "DNS compare"
    answers: dict[str, dict] = {}
    latencies: list[int] = []
    for srv in PUBLIC_DNS_SERVERS:
        ips, ms, err = query_dns_udp(hostname, srv, timeout=timeout)
        answers[srv] = {"ips": ips, "latency_ms": ms, "err": err}
        if ips:
            latencies.append(ms)

    ok_servers = {s: info for s, info in answers.items() if info["ips"]}
    if not ok_servers:
        return CheckResult("dns_compare", label, WARN,
                           "public UDP DNS (1.1.1.1 / 8.8.8.8) blocked or unreachable (firewall may restrict UDP/53)",
                           meta={"resolvers": answers})

    summary_parts = [f"{s}={info['ips'][0]} ({info['latency_ms']}ms)" for s, info in ok_servers.items()]
    avg_ms = int(round(sum(latencies) / len(latencies)))
    public_ips = {ip for info in ok_servers.values() for ip in info["ips"]}

    if not system_ip:
        return CheckResult(
            "dns_compare",
            label,
            WARN,
            f"system DNS failed, but public DNS works: {', '.join(summary_parts)}",
            latency_ms=avg_ms,
            meta={"resolvers": answers, "system_failed": True},
        )

    is_private_sys = system_ip.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
                                           "172.2", "172.30.", "172.31.", "127."))
    if is_private_sys and system_ip not in public_ips:
        return CheckResult(
            "dns_compare",
            label,
            WARN,
            f"split-DNS detected: system={system_ip} (private), public: {', '.join(summary_parts)}",
            latency_ms=avg_ms,
            meta={"resolvers": answers, "split_dns": True},
        )
    return CheckResult(
        "dns_compare",
        label,
        OK,
        f"public resolvers agree: {', '.join(summary_parts)}",
        latency_ms=avg_ms,
        meta={"resolvers": answers},
    )


def _compute_jitter_stats(samples: list[Optional[int]]) -> dict:
    """Compute min/avg/max RTT, RFC-style consecutive jitter, and packet loss %."""
    total = len(samples)
    valid = [s for s in samples if s is not None]
    lost = total - len(valid)
    loss_pct = round((lost / total) * 100.0, 1) if total else 0.0
    if not valid:
        return {"total": total, "lost": lost, "loss_pct": loss_pct,
                "min_ms": None, "avg_ms": None, "max_ms": None, "jitter_ms": None}
    diffs = [abs(valid[i] - valid[i - 1]) for i in range(1, len(valid))]
    jitter = round(sum(diffs) / len(diffs), 1) if diffs else 0.0
    return {
        "total": total,
        "lost": lost,
        "loss_pct": loss_pct,
        "min_ms": min(valid),
        "avg_ms": round(sum(valid) / len(valid), 1),
        "max_ms": max(valid),
        "jitter_ms": jitter,
    }


def check_jitter(host: str = "1.1.1.1", port: int = 443, count: int = 5, timeout: float = DEFAULT_TIMEOUT) -> CheckResult:
    """Send a short burst of TCP probes to measure jitter and packet loss."""
    label = "Jitter & loss"
    count = max(2, min(count, 20))
    samples: list[Optional[int]] = []
    for i in range(count):
        ok, ms, _ = tcp_probe(host, port, timeout=timeout)
        samples.append(ms if ok else None)
        if i + 1 < count:
            time.sleep(0.12)
    stats = _compute_jitter_stats(samples)
    if stats["avg_ms"] is None:
        return CheckResult("jitter", label, FAIL, f"100% loss ({count}/{count} failed) to {host}:{port}", meta=stats)
    detail = (f"{host}:{port} — min/avg/max {stats['min_ms']}/{stats['avg_ms']}/{stats['max_ms']} ms, "
              f"jitter {stats['jitter_ms']} ms, loss {stats['loss_pct']}%")
    status = WARN if (stats["loss_pct"] >= LOSS_WARN_PCT or (stats["jitter_ms"] or 0) >= JITTER_WARN_MS) else OK
    return CheckResult("jitter", label, status, detail, latency_ms=int(round(stats["avg_ms"])), meta=stats)


def _parse_traceroute_output(output: str) -> list[dict]:
    """Parse macOS/Linux traceroute or Windows tracert output into compact hop dicts."""
    hops: list[dict] = []
    for line in output.splitlines():
        m = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if not m:
            continue
        hop_num = int(m.group(1))
        rest = m.group(2).strip()
        if not rest or rest.startswith("*"):
            hops.append({"hop": hop_num, "ip": "*", "rtt_ms": None})
            continue
        ip_m = re.search(r"(\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]+:[0-9a-fA-F:]+)", rest)
        rtt_m = re.search(r"([\d.]+)\s*ms", rest)
        rtt = int(round(float(rtt_m.group(1)))) if rtt_m else None
        hops.append({"hop": hop_num, "ip": ip_m.group(1) if ip_m else rest.split()[0], "rtt_ms": rtt})
    return hops


def check_trace(target: str = "1.1.1.1", max_hops: int = 8) -> CheckResult:
    """Run a lightweight OS traceroute and summarize the first hops."""
    label = f"Path trace ({target})"
    system = platform.system()
    if system == "Windows":
        exe = shutil.which("tracert")
        cmd = [exe, "-d", "-h", str(max_hops), "-w", "1500", target] if exe else []
    else:
        exe = shutil.which("traceroute")
        cmd = [exe, "-n", "-m", str(max_hops), "-q", "1", "-w", "2", target] if exe else []
    if not cmd:
        return CheckResult("trace", label, SKIP, "traceroute/tracert not installed on this system")
    start = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(12, max_hops * 2 + 4))
        hops = _parse_traceroute_output(proc.stdout or "")
    except (OSError, subprocess.SubprocessError) as exc:
        return CheckResult("trace", label, WARN, f"trace failed ({exc})", latency_ms=_elapsed_ms(start))

    if not hops:
        return CheckResult("trace", label, WARN, "no hops parsed from traceroute output", latency_ms=_elapsed_ms(start))

    responded = [h for h in hops if h["ip"] != "*"]
    chain = " -> ".join(f"{h['ip']}({h['rtt_ms']}ms)" if h["rtt_ms"] is not None else h["ip"] for h in hops[:6])
    if len(hops) > 6:
        chain += f" -> ... ({len(hops)} hops)"
    return CheckResult("trace", label, OK if responded else WARN, chain,
                       latency_ms=_elapsed_ms(start), meta={"hops": hops})


def diff_snapshots(baseline: dict, current: dict) -> list[dict]:
    """Compare a saved netdoctor --json baseline against a current report payload."""
    changes: list[dict] = []
    b_by = {r["key"]: r for r in baseline.get("results", [])}
    c_by = {r["key"]: r for r in current.get("results", [])}

    for key in list(b_by.keys()) + [k for k in c_by.keys() if k not in b_by]:
        b = b_by.get(key)
        c = c_by.get(key)
        if b and not c:
            changes.append({"key": key, "kind": "removed", "detail": f"{b['label']} not present in current run"})
            continue
        if c and not b:
            changes.append({"key": key, "kind": "added", "detail": f"{c['label']} added ({c['status'].upper()})"})
            continue
        if b["status"] != c["status"]:
            changes.append({
                "key": key,
                "kind": "status",
                "detail": f"{c['label']}: status {b['status'].upper()} -> {c['status'].upper()}",
            })
        if key in ("local_ip", "gateway") and b.get("detail") != c.get("detail"):
            changes.append({
                "key": key,
                "kind": "value",
                "detail": f"{c['label']}: '{b.get('detail', '')}' -> '{c.get('detail', '')}'",
            })
        b_lat, c_lat = b.get("latency_ms"), c.get("latency_ms")
        if b_lat is not None and c_lat is not None and c_lat - b_lat >= 50 and c_lat >= max(1, b_lat) * 2:
            changes.append({
                "key": key,
                "kind": "latency",
                "detail": f"{c['label']}: latency jumped {b_lat}ms -> {c_lat}ms (+{c_lat - b_lat}ms)",
            })
        b_iss = (b.get("meta") or {}).get("issuer")
        c_iss = (c.get("meta") or {}).get("issuer")
        if b_iss and c_iss and b_iss != c_iss:
            changes.append({
                "key": key,
                "kind": "tls_issuer",
                "detail": f"{c['label']}: TLS issuer changed '{b_iss}' -> '{c_iss}'",
            })
    return changes


# ------------------------------------------------------------ v1.3 diagnostics
def _parse_ntp_timestamp(packet: bytes) -> Optional[float]:
    """Parse transmit timestamp (bytes 40..48) from a 48-byte RFC-5905 SNTP reply."""
    if len(packet) < 48:
        return None
    sec, frac = struct.unpack("!II", packet[40:48])
    if sec == 0:
        return None
    return (sec - NTP_EPOCH_DELTA) + (frac / 2**32)


def query_ntp_offset(server: str = NTP_SERVER, timeout: float = 2.5) -> tuple[Optional[float], int, str]:
    """Query NTP server over UDP/123 and return (offset_seconds, latency_ms, err)."""
    start = time.perf_counter()
    packet = b"\x1b" + 47 * b"\x00"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            t1 = time.time()
            sock.sendto(packet, (server, 123))
            resp, _ = sock.recvfrom(512)
            t4 = time.time()
        ms = _elapsed_ms(start)
        server_ts = _parse_ntp_timestamp(resp)
        if server_ts is None:
            return None, ms, "invalid NTP response"
        local_mid = (t1 + t4) / 2.0
        return local_mid - server_ts, ms, ""
    except (OSError, ValueError) as exc:
        return None, _elapsed_ms(start), str(exc)


def _query_http_clock_offset(url: str = DEFAULT_URL, timeout: float = 2.5) -> tuple[Optional[float], int, str]:
    start = time.perf_counter()
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            date_hdr = resp.headers.get("Date", "") if resp.headers else ""
        ms = _elapsed_ms(start)
        if not date_hdr:
            return None, ms, "no Date header returned"
        remote_dt = parsedate_to_datetime(date_hdr)
        if remote_dt.tzinfo is None:
            remote_dt = remote_dt.replace(tzinfo=timezone.utc)
        offset = time.time() - remote_dt.timestamp()
        return offset, ms, ""
    except (urllib.error.URLError, OSError, ValueError, TypeError) as exc:
        return None, _elapsed_ms(start), str(exc)


def check_clock_drift(timeout: float = 2.5) -> CheckResult:
    """Check system clock skew via SNTP (UDP/123) with HTTPS Date header fallback."""
    label = "Clock drift (NTP)"
    offset, ms, err = query_ntp_offset(timeout=timeout)
    source = "ntp"
    if offset is None:
        offset, ms, http_err = _query_http_clock_offset(timeout=timeout)
        source = "http"
        if offset is None:
            return CheckResult("clock", label, WARN, f"could not verify clock (ntp: {err}; http: {http_err})",
                               latency_ms=ms, meta={"source": "none"})

    rounded = round(offset, 2)
    direction = "fast" if rounded > 0 else "slow"
    meta = {"offset_sec": rounded, "source": source}
    if abs(rounded) > CLOCK_WARN_SEC:
        return CheckResult(
            "clock",
            label,
            WARN,
            f"clock is {abs(rounded):.1f}s {direction} via {source} — can break TLS/Kerberos/MFA",
            latency_ms=ms,
            meta=meta,
        )
    return CheckResult("clock", label, OK, f"offset {rounded:+.1f}s via {source} (within {CLOCK_WARN_SEC:.0f}s)",
                       latency_ms=ms, meta=meta)


def _ping_df(host: str, payload_size: int, timeout: float = 2.0) -> bool:
    """Send a single ICMP echo with Don't Fragment flag set."""
    system = platform.system()
    wait_ms = max(500, int(timeout * 1000))
    wait_s = max(1, int(round(timeout)))
    if system == "Windows":
        cmd = ["ping", "-f", "-l", str(payload_size), "-n", "1", "-w", str(wait_ms), host]
    elif system == "Darwin":
        cmd = ["ping", "-D", "-s", str(payload_size), "-c", "1", "-W", str(wait_ms), host]
    else:
        cmd = ["ping", "-M", "do", "-s", str(payload_size), "-c", "1", "-W", str(wait_s), host]
    try:
        return subprocess.run(cmd, capture_output=True, timeout=max(4, timeout + 3)).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def check_mtu(target: str = "1.1.1.1", timeout: float = 2.0) -> CheckResult:
    """Verify Path MTU 1500 (1472 payload) and 1400 (1372 payload) with DF set."""
    label = f"Path MTU ({target})"
    start = time.perf_counter()
    if _ping_df(target, 1472, timeout=timeout):
        return CheckResult("mtu", label, OK, f"1500-byte MTU passes cleanly to {target}",
                           latency_ms=_elapsed_ms(start), meta={"mtu": 1500})
    if _ping_df(target, 1372, timeout=timeout):
        return CheckResult("mtu", label, WARN,
                           f"1500 MTU fragmented, 1400 passes — VPN/PPPoE overhead or MSS clamping needed",
                           latency_ms=_elapsed_ms(start), meta={"mtu": 1400, "fragmented": True})
    return CheckResult("mtu", label, WARN, f"DF ping blocked or MTU below 1400 (ICMP may be filtered)",
                       latency_ms=_elapsed_ms(start), meta={"mtu": None})


def _parse_cf_trace(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def check_public_ip(timeout: float = DEFAULT_TIMEOUT) -> CheckResult:
    """Opt-in public egress IP and Cloudflare edge colo lookup."""
    label = "Public IP (egress)"
    start = time.perf_counter()
    req = urllib.request.Request(CF_TRACE_URL, method="GET", headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read(2048).decode("utf-8", errors="replace")
        ms = _elapsed_ms(start)
        info = _parse_cf_trace(text)
        ip = info.get("ip", "")
        colo = info.get("colo", "")
        if not ip:
            return CheckResult("public_ip", label, WARN, "could not parse egress IP from trace response", latency_ms=ms)
        extra = f" (colo: {colo})" if colo else ""
        return CheckResult("public_ip", label, OK, f"{ip}{extra}", latency_ms=ms,
                           meta={"public_ip": ip, "colo": colo})
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return CheckResult("public_ip", label, WARN, f"egress IP lookup failed ({exc})", latency_ms=_elapsed_ms(start))


def _parse_vpn_interfaces_output(output: str, system: str) -> list[str]:
    """Detect active VPN/tunnel interface names from local OS command output."""
    found: list[str] = []
    if system == "Darwin":
        current = ""
        for line in output.splitlines():
            m = re.match(r"^([a-zA-Z0-9]+):\s", line)
            if m:
                current = m.group(1)
            elif current and re.match(r"^(utun\d+|ppp\d+)$", current) and re.search(r"^\s+inet\s+\d+\.\d+\.\d+\.\d+", line):
                if current not in found:
                    found.append(current)
    elif system == "Linux":
        for line in output.splitlines():
            m = re.search(r"^\d+:\s+(tun\d+|wg\d+|tailscale\d+|ppp\d+)\b", line)
            if m and m.group(1) not in found:
                found.append(m.group(1))
    elif system == "Windows":
        for line in output.splitlines():
            m = re.match(r"^\s*(?:Ethernet|PPP|Unknown)?\s*adapter\s+(.+):$", line, re.I)
            if m:
                name = m.group(1).strip()
                if re.search(r"WireGuard|Tailscale|OpenVPN|AnyConnect|Fortinet|GlobalProtect|PPP", name, re.I):
                    if name not in found:
                        found.append(name)
    return found


def detect_vpn_interfaces() -> list[str]:
    """Best-effort read-only local VPN/tunnel interface detection."""
    system = platform.system()
    try:
        if system == "Darwin":
            out = run(["ifconfig"], timeout=3)
        elif system == "Linux":
            out = run(["ip", "-o", "addr", "show"], timeout=3)
        elif system == "Windows":
            out = run(["ipconfig"], timeout=3)
        else:
            return []
    except (OSError, subprocess.SubprocessError):
        return []
    return _parse_vpn_interfaces_output(out, system)


def clock_sync_hint(system: str) -> str:
    return {
        "Windows": "w32tm /resync",
        "Darwin": "sudo sntp -sS time.apple.com",
    }.get(system, "timedatectl status   (or sudo chronyc makestep)")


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
    dns_compare: bool = False,
    jitter: bool = False,
    burst: int = 5,
    trace: bool = False,
    clock: bool = False,
    mtu: bool = False,
    public_ip: bool = False,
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
        if dns_compare:
            results.append(check_dns_compare(host, system_ip=dns_res.meta.get("ip"), timeout=min(timeout, 3.0)))
        if check_v6:
            results.append(check_ipv6(host, timeout=timeout))
        if jitter:
            results.append(check_jitter(count=burst, timeout=timeout))
        if mtu:
            results.append(check_mtu(timeout=min(timeout, 3.0)))
        if clock:
            results.append(check_clock_drift(timeout=min(timeout, 3.0)))
        if public_ip:
            results.append(check_public_ip(timeout=min(timeout, 4.0)))
        if trace:
            results.append(check_trace(target="1.1.1.1"))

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
    clk = by.get("clock")
    if clk and clk.status == WARN and abs((clk.meta or {}).get("offset_sec") or 0) > CLOCK_WARN_SEC and https and https.status in (WARN, FAIL):
        off = (clk.meta or {}).get("offset_sec", 0)
        return Diagnosis("clock_drift", f"The system clock is skewed ({off:+.1f}s), which breaks TLS certificates, MFA, and Kerberos.", [
            f"Resync the system clock: {clock_sync_hint(system)}",
            "Ensure outbound UDP port 123 (NTP) is not blocked by a firewall.",
            "Re-run netdoctor after the clock is synchronized."])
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
    jit = by.get("jitter")
    if jit and jit.status in (WARN, FAIL):
        return Diagnosis("jitter", f"The network connects, but stability is degraded ({jit.detail}).", [
            "Check for Wi-Fi interference, weak signal, or saturated uplink bandwidth.",
            "Test over Ethernet to separate Wi-Fi instability from router/ISP congestion.",
            "Run --trace to inspect which hop introduces latency spikes."])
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
    "clock_drift": "Clock Drift",
    "mtu": "MTU",
    "ipv6": "IPv6",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def paint(text: str, code: str, on: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if on else text


def term_width() -> int:
    return min(shutil.get_terminal_size((100, 24)).columns, 100)


def _format_env_line(proxy_env: Optional[dict], vpn_interfaces: Optional[list] = None) -> str:
    parts = []
    if proxy_env:
        parts.extend(f"{k}={v}" for k, v in proxy_env.items())
    if vpn_interfaces:
        parts.append("VPN=" + ", ".join(vpn_interfaces))
    return ("Environment: " + ", ".join(parts)) if parts else ""


def print_report(
    results: list,
    diag: Diagnosis,
    color: bool,
    proxy_env: Optional[dict] = None,
    vpn_interfaces: Optional[list] = None,
) -> None:
    width = term_width()
    has_latency = any(r.latency_ms is not None for r in results)
    if has_latency:
        label_w = 24
        indent = 41  # "  [STAT] " (9) + label (24) + " " (1) + " 123ms " (7)
    else:
        label_w = 26
        indent = 36  # "  [STAT] " (9) + label (26) + " " (1)

    print("netdoctor: checking the network from the bottom up\n")
    env_line = _format_env_line(proxy_env, vpn_interfaces)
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


def format_markdown(
    results: list,
    diag: Diagnosis,
    proxy_env: Optional[dict] = None,
    vpn_interfaces: Optional[list] = None,
) -> str:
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
    if vpn_interfaces:
        lines.append(f"- **VPN Interfaces:** {', '.join(f'`{v}`' for v in vpn_interfaces)}")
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


def build_report_payload(
    results: list,
    diag: Diagnosis,
    proxy_env: Optional[dict] = None,
    vpn_interfaces: Optional[list] = None,
) -> dict:
    return {
        "version": __version__,
        "timestamp": _now_iso(),
        "hostname": socket.gethostname(),
        "platform": f"{platform.system()} {platform.release()}",
        "proxy_env": proxy_env or {},
        "vpn_interfaces": vpn_interfaces if vpn_interfaces is not None else [],
        "results": [asdict(r) for r in results],
        "diagnosis": asdict(diag),
    }


def print_diff(changes: list[dict], baseline_path: str, color: bool) -> None:
    print(f"\nDiff vs baseline ({baseline_path}):")
    if not changes:
        print(f"  [{paint('OK  ', COLOR[OK], color)}] No significant changes detected.")
        return
    for ch in changes:
        badge = paint("DIFF", COLOR[WARN], color)
        print(f"  [{badge}] {ch['detail']}")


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
    p.add_argument("--dns-compare", action="store_true",
                   help="compare system DNS against public UDP resolvers (1.1.1.1, 8.8.8.8)")
    p.add_argument("--jitter", action="store_true",
                   help="run a short burst probe to measure RTT jitter and packet loss")
    p.add_argument("--burst", type=int, default=5, metavar="N",
                   help="probe count for --jitter, 2..20 (default: %(default)s)")
    p.add_argument("--clock", action="store_true",
                   help="check system clock drift via NTP (UDP/123) with HTTPS Date fallback")
    p.add_argument("--mtu", action="store_true",
                   help="check Path MTU (1500 / 1400 bytes) with Don't Fragment ping")
    p.add_argument("--public-ip", action="store_true",
                   help="opt-in lookup of public egress IP and edge colo")
    p.add_argument("--trace", action="store_true",
                   help="include a lightweight OS traceroute/tracert hop summary")
    p.add_argument("--all", action="store_true", dest="run_all",
                   help="run all checks without skipping higher layers on failure")
    p.add_argument("--save", metavar="FILE",
                   help="save the full JSON diagnostic snapshot to FILE as a baseline")
    p.add_argument("--diff", metavar="FILE",
                   help="compare current results against a saved baseline JSON file")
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
    p.add_argument("--ui", action="store_true",
                   help="launch the optional local web UI in your browser")
    p.add_argument("--ui-port", type=int, default=8787, metavar="PORT",
                   help="port for --ui, 1024..65535 (default: %(default)s)")
    p.add_argument("--no-open", action="store_true",
                   help="do not auto-open the browser when starting --ui")
    p.add_argument("--no-color", action="store_true", help="disable colors")
    p.add_argument("--version", action="version", version=f"netdoctor {__version__}")
    args = p.parse_args(argv)

    if args.ui:
        if args.ui_port < 1024 or args.ui_port > 65535:
            p.error("--ui-port must be between 1024 and 65535")
        try:
            from netdoctor_ui.server import serve
        except ImportError:
            print("netdoctor: optional UI package (netdoctor_ui) is not installed.", file=sys.stderr)
            print("Clone the full repository or install via 'pip install .' to use --ui.", file=sys.stderr)
            return 2
        serve(host="127.0.0.1", port=args.ui_port, open_browser=not args.no_open)
        return 0

    if not args.url.startswith("https://"):
        p.error("--url must start with https://")
    if args.timeout < 0.5 or args.timeout > 30.0:
        p.error("--timeout must be between 0.5 and 30.0 seconds")
    if args.watch is not None and args.watch < 1.0:
        p.error("--watch interval must be at least 1.0 second")
    if args.burst < 2 or args.burst > 20:
        p.error("--burst must be between 2 and 20")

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
    vpn_interfaces = detect_vpn_interfaces()
    results = run_checks(
        tcp_specs,
        args.url,
        timeout=args.timeout,
        check_v6=args.ipv6,
        run_all=args.run_all,
        dns_compare=args.dns_compare,
        jitter=args.jitter,
        burst=args.burst,
        trace=args.trace,
        clock=args.clock,
        mtu=args.mtu,
        public_ip=args.public_ip,
    )
    diag = diagnose(results)
    payload = build_report_payload(results, diag, proxy_env=proxy_env, vpn_interfaces=vpn_interfaces)

    diff_changes: Optional[list[dict]] = None
    if args.diff:
        try:
            with open(args.diff, "r", encoding="utf-8") as handle:
                baseline = json.load(handle)
            diff_changes = diff_snapshots(baseline, payload)
            payload["diff"] = diff_changes
        except (OSError, ValueError) as exc:
            p.error(f"cannot read --diff baseline: {exc}")

    if args.save:
        try:
            with open(args.save, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2)
                handle.write("\n")
        except OSError as exc:
            p.error(f"cannot write --save snapshot: {exc}")

    if args.jsonl:
        print(format_ticket_lens_jsonl(results, diag, site_id=args.site))
    elif args.json:
        print(json.dumps(payload, indent=2))
    elif args.markdown:
        print(format_markdown(results, diag, proxy_env=proxy_env, vpn_interfaces=vpn_interfaces), end="")
        if diff_changes is not None:
            print(f"\n**Diff vs `{args.diff}`:**")
            if not diff_changes:
                print("- No significant changes detected.")
            else:
                for ch in diff_changes:
                    print(f"- {ch['detail']}")
    else:
        print_report(results, diag, color, proxy_env=proxy_env, vpn_interfaces=vpn_interfaces)
        if diff_changes is not None:
            print_diff(diff_changes, args.diff, color)
    return 0 if diag.layer == "none" else 1


if __name__ == "__main__":
    sys.exit(main())
