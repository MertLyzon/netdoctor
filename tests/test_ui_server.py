import builtins
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netdoctor  # noqa: E402
from netdoctor import FAIL, OK, SKIP, WARN, CheckResult, diagnose  # noqa: E402
from netdoctor_ui import server as ui_server  # noqa: E402


def sample_results(local=OK, gateway=OK, internet=OK, dns=OK, https=OK, tcp=None, https_ms=42):
    out = [
        CheckResult("local_ip", "Local IP address", local, "192.168.1.20"),
        CheckResult("gateway", "Gateway (router)", gateway, "192.168.1.1 answers ping", latency_ms=4),
        CheckResult("internet", "Internet by IP (no DNS)", internet, "reached 1.1.1.1:443", latency_ms=11),
        CheckResult("dns", "DNS resolution", dns, "www.gstatic.com -> 142.251.152.120", latency_ms=9),
        CheckResult("https", "HTTPS request", https, "www.gstatic.com answered HTTP 204", latency_ms=https_ms),
    ]
    if tcp is not None:
        out.append(CheckResult("tcp:10.0.0.5:9100", "TCP 10.0.0.5:9100", tcp, "port check", latency_ms=5))
    return out


class HealthScoreTests(unittest.TestCase):
    def test_healthy_network_scores_100(self):
        rs = sample_results(https_ms=40)
        h = ui_server.compute_health_score(rs, diagnose(rs))
        self.assertEqual(h["score"], 100)
        self.assertEqual(h["tone"], "ok")
        self.assertEqual(h["label"], "Optimal")

    def test_high_latency_and_cert_warn_deduct_score(self):
        rs = sample_results(https=WARN, https_ms=900)
        rs[4].detail = "connected, but certificate verification failed (x); system curl fails too"
        h = ui_server.compute_health_score(rs, diagnose(rs))
        self.assertEqual(h["tone"], "warn")
        self.assertLessEqual(h["score"], 75)

    def test_tcp_failure_degrades_score(self):
        rs = sample_results(tcp=FAIL)
        h = ui_server.compute_health_score(rs, diagnose(rs))
        self.assertEqual(h["score"], 75)
        self.assertIn("10.0.0.5:9100", h["headline"])

    def test_dns_failure_caps_score_at_40(self):
        rs = sample_results(dns=FAIL)
        h = ui_server.compute_health_score(rs, diagnose(rs))
        self.assertLessEqual(h["score"], 40)
        self.assertEqual(h["tone"], "fail")

    def test_local_ip_failure_caps_score_at_10(self):
        rs = sample_results(local=FAIL, gateway=SKIP, internet=SKIP, dns=SKIP, https=SKIP)
        h = ui_server.compute_health_score(rs, diagnose(rs))
        self.assertLessEqual(h["score"], 10)
        self.assertEqual(h["label"], "Action Needed")

    def test_clock_drift_caps_score_at_60(self):
        rs = sample_results(https=WARN)
        rs.append(CheckResult("clock", "Clock drift (NTP)", WARN, "clock is 120.0s fast", meta={"offset_sec": 120.0}))
        h = ui_server.compute_health_score(rs, diagnose(rs))
        self.assertLessEqual(h["score"], 60)
        self.assertEqual(h["tone"], "warn")


class OptionalUiHookTests(unittest.TestCase):
    def test_ui_missing_prints_friendly_error_and_returns_2(self):
        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name == "netdoctor_ui.server":
                raise ImportError("no netdoctor_ui")
            return real_import(name, *args, **kwargs)

        err_buf = io.StringIO()
        with mock.patch.object(builtins, "__import__", side_effect=fake_import), \
                contextlib.redirect_stderr(err_buf):
            rc = netdoctor.main(["--ui"])
        self.assertEqual(rc, 2)
        self.assertIn("netdoctor_ui", err_buf.getvalue())
        self.assertIn("pip install .", err_buf.getvalue())

    def test_standalone_single_file_copy_still_works(self):
        src = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "netdoctor.py")
        with tempfile.TemporaryDirectory() as td:
            dst = os.path.join(td, "netdoctor.py")
            shutil.copy2(src, dst)
            proc_ver = subprocess.run([sys.executable, dst, "--version"], capture_output=True, text=True, timeout=5)
            self.assertEqual(proc_ver.returncode, 0)
            self.assertIn(netdoctor.__version__, proc_ver.stdout)

            proc_ui = subprocess.run([sys.executable, dst, "--ui"], capture_output=True, text=True, timeout=5)
            self.assertEqual(proc_ui.returncode, 2)
            self.assertIn("netdoctor_ui", proc_ui.stderr)

    def test_ui_port_validation(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            netdoctor.main(["--ui", "--ui-port", "80"])
        self.assertEqual(ctx.exception.code, 2)


class UiValidationAndHandlerTests(unittest.TestCase):
    def test_validate_run_payload(self):
        opts, err = ui_server._validate_run_payload({
            "url": "https://example.com",
            "timeout": 4,
            "burst": 6,
            "tcp": ["10.0.0.1:443"],
            "clock": True,
            "mtu": True,
            "public_ip": True,
        })
        self.assertEqual(err, "")
        self.assertEqual(opts["burst"], 6)
        self.assertEqual(opts["tcp"], ["10.0.0.1:443"])
        self.assertTrue(opts["clock"])
        self.assertTrue(opts["mtu"])
        self.assertTrue(opts["public_ip"])

        self.assertIn("https://", ui_server._validate_run_payload({"url": "http://example.com"})[1])
        self.assertIn("timeout", ui_server._validate_run_payload({"timeout": 0.1})[1])
        self.assertIn("burst", ui_server._validate_run_payload({"burst": 99})[1])
        self.assertIn("20", ui_server._validate_run_payload({"tcp": [f"10.0.0.{i}:80" for i in range(25)]})[1])

    def _invoke(self, method: str, path: str, body: bytes = b"") -> tuple[int, dict, bytes]:
        """Exercise the HTTP request handler directly without requiring loopback sockets."""
        handler_cls = ui_server._make_handler()
        h = handler_cls.__new__(handler_cls)
        h.path = path
        h.command = method
        h.request_version = "HTTP/1.1"
        h.headers = {"Content-Length": str(len(body))}
        h.rfile = io.BytesIO(body)
        out = io.BytesIO()
        h.wfile = out
        status_holder: dict = {"code": 0, "headers": {}}

        def send_response(code, message=None):
            status_holder["code"] = int(code)

        def send_header(k, v):
            status_holder["headers"][k] = v

        def end_headers():
            pass

        h.send_response = send_response
        h.send_header = send_header
        h.end_headers = end_headers
        if method == "GET":
            h.do_GET()
        else:
            h.do_POST()
        return status_holder["code"], status_holder["headers"], out.getvalue()

    def test_get_index_and_security_headers(self):
        code, hdrs, raw = self._invoke("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn(b"netdoctor", raw)
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer")
        self.assertIn("default-src 'self'", hdrs.get("Content-Security-Policy", ""))

    def test_get_health(self):
        code, _, raw = self._invoke("GET", "/api/health")
        self.assertEqual(code, 200)
        obj = json.loads(raw.decode("utf-8"))
        self.assertEqual(obj["status"], "ok")
        self.assertEqual(obj["version"], netdoctor.__version__)

    def test_post_run_and_diff_and_invalid_inputs(self):
        rs = sample_results()
        with mock.patch.object(netdoctor, "run_checks", return_value=rs), \
                mock.patch.object(netdoctor, "detect_proxy_env", return_value={}):
            code, _, raw = self._invoke("POST", "/api/run", json.dumps({"site_id": "STORE-004"}).encode("utf-8"))
        self.assertEqual(code, 200)
        resp = json.loads(raw.decode("utf-8"))
        self.assertEqual(resp["health"]["score"], 100)
        self.assertIn("payload", resp)
        self.assertIn("## netdoctor Diagnostic Report", resp["markdown"])
        self.assertEqual(json.loads(resp["jsonl"])["site_id"], "STORE-004")

        # Reject invalid URL
        bad_code, _, _ = self._invoke("POST", "/api/run", json.dumps({"url": "http://bad"}).encode("utf-8"))
        self.assertEqual(bad_code, 400)

        # Diff endpoint
        base_payload = resp["payload"]
        curr_payload = json.loads(json.dumps(base_payload))
        curr_payload["results"][3]["status"] = FAIL
        d_code, _, d_raw = self._invoke("POST", "/api/diff", json.dumps({"baseline": base_payload, "current": curr_payload}).encode("utf-8"))
        self.assertEqual(d_code, 200)
        changes = json.loads(d_raw.decode("utf-8"))["changes"]
        self.assertTrue(any(c["kind"] == "status" for c in changes))


if __name__ == "__main__":
    unittest.main()
