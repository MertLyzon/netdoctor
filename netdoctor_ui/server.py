"""Zero-dependency local HTTP server for the optional netdoctor Web UI.

Uses netdoctor.py directly ("one engine, two front doors") and binds strictly
to 127.0.0.1 with security headers on every response.
"""
from __future__ import annotations

import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import webbrowser

import netdoctor

MAX_BODY_BYTES = 1 * 1024 * 1024  # 1 MB safety limit
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787

CSP_HEADER = (
    "default-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'"
)


def compute_health_score(results: list, diag: netdoctor.Diagnosis) -> dict:
    """Compute an Orb-style 0-100 health score and human status label."""
    score = 100
    by = {r.key: r for r in results}

    # Count TCP failures separately so multiple failing ports degrade fairly
    tcp_fails = sum(1 for r in results if r.key.startswith("tcp:") and r.status == netdoctor.FAIL)
    if tcp_fails:
        score = max(35, score - 25 * tcp_fails)

    for r in results:
        if r.status == netdoctor.WARN:
            if r.key == "gateway":
                score -= 5  # ICMP-blocked routers are very common
            elif r.key == "https":
                score -= 25
            elif r.key == "jitter":
                meta = r.meta or {}
                if (meta.get("loss_pct") or 0) > 0:
                    score -= 15
                if (meta.get("jitter_ms") or 0) >= netdoctor.JITTER_WARN_MS:
                    score -= 15
            else:
                score -= 10

    https_res = by.get("https")
    if https_res and https_res.status == netdoctor.OK and https_res.latency_ms is not None:
        if https_res.latency_ms > 800:
            score -= 20
        elif https_res.latency_ms > 300:
            score -= 10

    jit_res = by.get("jitter")
    if jit_res and jit_res.status == netdoctor.OK:
        meta = jit_res.meta or {}
        if (meta.get("loss_pct") or 0) > 0:
            score -= 15
        if (meta.get("jitter_ms") or 0) >= netdoctor.JITTER_WARN_MS:
            score -= 15

    # Hard caps by first broken layer
    if diag.layer == "local_ip":
        score = min(score, 10)
    elif diag.layer in ("gateway", "internet"):
        score = min(score, 20)
    elif diag.layer in ("dns", "https", "captive_portal"):
        score = min(score, 40)
    elif diag.layer == "https_cert":
        score = min(score, 75)
    elif diag.layer == "clock_drift":
        score = min(score, 60)

    score = max(0, min(100, int(round(score))))
    if score >= 85 and diag.layer == "none":
        label, tone = "Optimal", "ok"
        headline = "Your network looks healthy"
    elif score >= 50:
        label, tone = "Degraded", "warn"
        headline = f"Attention needed ({diag.layer.replace('_', ' ')})" if diag.layer != "none" else "Network is usable, with warnings"
    else:
        label, tone = "Action Needed", "fail"
        layer_name = netdoctor.LAYER_MAP.get(diag.layer, diag.layer)
        headline = f"Issue detected at {layer_name}" if not diag.layer.startswith("tcp:") else f"Service port unreachable ({diag.layer[4:]})"

    return {"score": score, "label": label, "tone": tone, "headline": headline}


def _validate_run_payload(data: object) -> tuple[dict | None, str]:
    if not isinstance(data, dict):
        return None, "Request body must be a JSON object"

    url = str(data.get("url") or netdoctor.DEFAULT_URL).strip()
    if not url.startswith("https://"):
        return None, "url must start with https://"

    try:
        timeout = float(data.get("timeout", netdoctor.DEFAULT_TIMEOUT))
    except (TypeError, ValueError):
        return None, "timeout must be a number"
    if timeout < 0.5 or timeout > 30.0:
        return None, "timeout must be between 0.5 and 30.0"

    try:
        burst = int(data.get("burst", 5))
    except (TypeError, ValueError):
        return None, "burst must be an integer"
    if burst < 2 or burst > 20:
        return None, "burst must be between 2 and 20"

    raw_tcp = data.get("tcp", [])
    if not isinstance(raw_tcp, list):
        return None, "tcp must be a list of host:port strings"
    tcp_specs: list[str] = []
    for item in raw_tcp:
        spec = str(item).strip()
        if spec:
            tcp_specs.append(spec)
    if len(tcp_specs) > 20:
        return None, "tcp list cannot exceed 20 targets"

    site_id = str(data.get("site_id") or "LOCAL").strip()[:64] or "LOCAL"

    return {
        "url": url,
        "timeout": timeout,
        "burst": burst,
        "tcp": tcp_specs,
        "ipv6": bool(data.get("ipv6", False)),
        "dns_compare": bool(data.get("dns_compare", False)),
        "jitter": bool(data.get("jitter", False)),
        "trace": bool(data.get("trace", False)),
        "clock": bool(data.get("clock", False)),
        "mtu": bool(data.get("mtu", False)),
        "public_ip": bool(data.get("public_ip", False)),
        "run_all": bool(data.get("run_all", False)),
        "site_id": site_id,
    }, ""


def _make_handler(ui_dir: Path | None = None):
    html_path = (ui_dir or Path(__file__).resolve().parent) / "index.html"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP_HEADER)

        def _send_json(self, payload: object, status: int = 200, close: bool = False) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if close:
                self.send_header("Connection", "close")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, html: str, status: int = 200) -> None:
            raw = html.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> tuple[object | None, bool]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except (TypeError, ValueError):
                self._send_json({"error": "Invalid Content-Length"}, status=400)
                return None, False
            if length > MAX_BODY_BYTES:
                self._send_json({"error": "Payload exceeds 1 MB limit"}, status=413, close=True)
                return None, False
            if length <= 0:
                return {}, True
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                return json.loads(raw), True
            except ValueError:
                self._send_json({"error": "Malformed JSON body"}, status=400)
                return None, False

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                if not html_path.exists():
                    self._send_json({"error": "UI template not found"}, status=HTTPStatus.NOT_FOUND)
                    return
                self._send_html(html_path.read_text(encoding="utf-8"))
                return
            if path == "/api/health":
                self._send_json({"status": "ok", "version": netdoctor.__version__})
                return
            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/api/run":
                raw_data, ok = self._read_json()
                if not ok:
                    return
                opts, err = _validate_run_payload(raw_data)
                if err or opts is None:
                    self._send_json({"error": err}, status=400)
                    return
                proxy_env = netdoctor.detect_proxy_env()
                vpn_interfaces = netdoctor.detect_vpn_interfaces()
                results = netdoctor.run_checks(
                    opts["tcp"],
                    opts["url"],
                    timeout=opts["timeout"],
                    check_v6=opts["ipv6"],
                    run_all=opts["run_all"],
                    dns_compare=opts["dns_compare"],
                    jitter=opts["jitter"],
                    burst=opts["burst"],
                    trace=opts["trace"],
                    clock=opts["clock"],
                    mtu=opts["mtu"],
                    public_ip=opts["public_ip"],
                )
                diag = netdoctor.diagnose(results)
                payload = netdoctor.build_report_payload(results, diag, proxy_env=proxy_env, vpn_interfaces=vpn_interfaces)
                health = compute_health_score(results, diag)
                markdown = netdoctor.format_markdown(results, diag, proxy_env=proxy_env, vpn_interfaces=vpn_interfaces)
                jsonl = netdoctor.format_ticket_lens_jsonl(results, diag, site_id=opts["site_id"])
                self._send_json({
                    "payload": payload,
                    "health": health,
                    "markdown": markdown,
                    "jsonl": jsonl,
                })
                return

            if path == "/api/diff":
                raw_data, ok = self._read_json()
                if not ok:
                    return
                if not isinstance(raw_data, dict):
                    self._send_json({"error": "Request body must be a JSON object"}, status=400)
                    return
                baseline = raw_data.get("baseline")
                current = raw_data.get("current")
                if not isinstance(baseline, dict) or not isinstance(current, dict):
                    self._send_json({"error": "baseline and current must be JSON objects"}, status=400)
                    return
                changes = netdoctor.diff_snapshots(baseline, current)
                self._send_json({"changes": changes})
                return

            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    return Handler


def _open_browser_safely(url: str) -> None:
    try:
        webbrowser.open(url)
    except Exception:
        pass


def serve(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT, open_browser: bool = True) -> None:
    server = ThreadingHTTPServer((host, port), _make_handler())
    url = f"http://{host}:{port}"
    print(f"netdoctor UI v{netdoctor.__version__} running at {url}")
    print("Press Ctrl+C to stop the server and return to terminal.")
    if open_browser:
        timer = threading.Timer(0.4, _open_browser_safely, args=(url,))
        timer.daemon = True
        timer.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped netdoctor UI.")
    finally:
        server.server_close()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Launch the optional local web UI for netdoctor.")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="port to bind on 127.0.0.1 (default: %(default)s)")
    parser.add_argument("--no-open", action="store_true", help="do not auto-open the browser")
    args = parser.parse_args(argv)
    if args.port < 1024 or args.port > 65535:
        parser.error("--port must be between 1024 and 65535")
    serve(host=DEFAULT_HOST, port=args.port, open_browser=not args.no_open)
    return 0


if __name__ == "__main__":
    sys.exit(main())
