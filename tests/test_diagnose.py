import contextlib
import io
import json
import os
import ssl
import sys
import tempfile
import urllib.error
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netdoctor  # noqa: E402
from netdoctor import FAIL, OK, SKIP, WARN, CheckResult, diagnose  # noqa: E402


def results(local=OK, gateway=OK, internet=OK, dns=OK, https=OK, local_detail="192.168.1.20", tcp=None):
    out = [
        CheckResult("local_ip", "Local IP", local, local_detail),
        CheckResult("gateway", "Gateway", gateway),
        CheckResult("internet", "Internet", internet),
        CheckResult("dns", "DNS", dns),
        CheckResult("https", "HTTPS", https),
    ]
    if tcp is not None:
        out.append(CheckResult("tcp:10.0.0.5:9100", "TCP 10.0.0.5:9100", tcp))
    return out


class DiagnoseTests(unittest.TestCase):
    def test_apipa_points_to_dhcp(self):
        d = diagnose(results(local=FAIL, gateway=SKIP, internet=SKIP, dns=SKIP, https=SKIP,
                             local_detail="169.254.3.7 is a 169.254.x.x self-assigned address"), "Windows")
        self.assertEqual(d.layer, "local_ip")
        self.assertIn("DHCP", d.summary)
        self.assertTrue(any("ipconfig /renew" in s for s in d.steps))

    def test_no_interface(self):
        d = diagnose(results(local=FAIL, local_detail="no active interface or route"))
        self.assertEqual(d.layer, "local_ip")
        self.assertNotIn("DHCP", d.summary)

    def test_missing_gateway(self):
        self.assertEqual(diagnose(results(gateway=FAIL)).layer, "gateway")

    def test_router_silent_and_no_internet_is_a_gateway_problem(self):
        self.assertEqual(diagnose(results(gateway=WARN, internet=FAIL)).layer, "gateway")

    def test_router_ok_but_no_internet_is_beyond_the_router(self):
        self.assertEqual(diagnose(results(internet=FAIL)).layer, "internet")

    def test_dns(self):
        d = diagnose(results(dns=FAIL), "Darwin")
        self.assertEqual(d.layer, "dns")
        self.assertTrue(any("mDNSResponder" in s for s in d.steps))

    def test_https(self):
        self.assertEqual(diagnose(results(https=FAIL)).layer, "https")

    def test_custom_port(self):
        d = diagnose(results(tcp=FAIL))
        self.assertEqual(d.layer, "tcp:10.0.0.5:9100")

    def test_all_ok(self):
        self.assertEqual(diagnose(results()).layer, "none")

    def test_icmp_blocked_router_is_not_a_problem(self):
        d = diagnose(results(gateway=WARN))
        self.assertEqual(d.layer, "none")
        self.assertIn("ping", d.summary)

    def test_gateway_lookup_failure_is_downgraded_when_internet_works(self):
        fake = {
            "check_local_ip": CheckResult("local_ip", "Local IP", OK, "192.168.1.20"),
            "check_gateway": CheckResult("gateway", "Gateway", FAIL, "no default gateway configured"),
            "check_internet": CheckResult("internet", "Internet", OK),
            "check_dns": CheckResult("dns", "DNS", OK),
            "check_https": CheckResult("https", "HTTPS", OK),
        }
        with mock.patch.multiple(netdoctor, **{k: mock.Mock(return_value=v) for k, v in fake.items()}):
            res = netdoctor.run_checks([])
        self.assertEqual(res[1].status, WARN)
        self.assertEqual(diagnose(res).layer, "none")

    def test_certificate_warning_is_not_blamed_on_the_network(self):
        d = diagnose(results(https=WARN))
        self.assertEqual(d.layer, "https_cert")
        self.assertIn("certificate", d.summary)

    def test_check_https_reports_warn_when_only_verification_fails(self):
        cert_error = urllib.error.URLError(ssl.SSLCertVerificationError(1, "unable to get local issuer certificate"))
        ok_response = mock.MagicMock()
        ok_response.__enter__.return_value.status = 200
        with mock.patch("urllib.request.urlopen", side_effect=[cert_error, ok_response]):
            res = netdoctor.check_https()
        self.assertEqual(res.status, WARN)
        self.assertIn("certificate", res.detail)

    def test_check_https_reports_fail_when_handshake_fails_even_without_verification(self):
        cert_error = urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed"))
        refused = urllib.error.URLError(ConnectionResetError("reset"))
        with mock.patch("urllib.request.urlopen", side_effect=[cert_error, refused]):
            self.assertEqual(netdoctor.check_https().status, FAIL)

    def test_curl_cross_check_makes_the_diagnosis_specific(self):
        cert_error = urllib.error.URLError(ssl.SSLCertVerificationError(1, "unable to get local issuer certificate"))
        ok_response = mock.MagicMock()
        ok_response.__enter__.return_value.status = 200
        with mock.patch("urllib.request.urlopen", side_effect=[cert_error, ok_response]), \
                mock.patch.object(netdoctor, "curl_ok", return_value=True):
            res = netdoctor.check_https()
        self.assertIn("system curl succeeds", res.detail)
        rs = results(https=WARN)
        rs[4].detail = res.detail  # swap in the real detail text produced by check_https
        d = diagnose(rs)
        self.assertEqual(d.layer, "https_cert")
        self.assertIn("Only this Python install", d.summary)

    def test_curl_failing_too_means_not_python_specific(self):
        rs = results(https=WARN)
        rs[4].detail = "connected, but certificate verification failed (x); system curl fails too"
        d = diagnose(rs)
        self.assertEqual(d.layer, "https_cert")
        self.assertIn("not specific to Python", d.summary)
        self.assertTrue(any("ssl_cert" in step for step in d.steps))

    def test_http_error_code_still_means_the_connection_works(self):
        err = urllib.error.HTTPError("https://example.com", 403, "Forbidden", {}, None)
        with mock.patch("urllib.request.urlopen", side_effect=err):
            res = netdoctor.check_https()
        self.assertEqual(res.status, OK)
        self.assertIn("answered HTTP 403", res.detail)

    def test_request_sends_a_user_agent(self):
        seen = {}

        def fake_urlopen(req, timeout=None, context=None):
            seen["ua"] = req.get_header("User-agent")
            response = mock.MagicMock()
            response.__enter__.return_value.status = 200
            return response

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen), \
                mock.patch.object(netdoctor, "inspect_tls_cert", return_value={"days_left": 60, "issuer": "TestCA"}):
            netdoctor.check_https()
        self.assertTrue(seen["ua"].startswith("netdoctor/"))

    def test_report_lines_are_wrapped_to_the_terminal_width(self):
        long_detail = "connected, but certificate verification failed (unable to get local issuer certificate); system curl fails too"
        rs = results(https=WARN)
        rs[4].detail = long_detail
        buf = io.StringIO()
        with mock.patch.object(netdoctor.shutil, "get_terminal_size", return_value=os.terminal_size((80, 24))), \
                contextlib.redirect_stdout(buf):
            netdoctor.print_report(rs, diagnose(rs), color=False)
        self.assertTrue(all(len(line) <= 80 for line in buf.getvalue().splitlines()))
        self.assertIn("system curl fails too", " ".join(buf.getvalue().split()))

    def test_run_checks_passes_the_url_host_to_dns(self):
        fake = {name: mock.Mock(return_value=CheckResult(key, key, OK)) for name, key in
                [("check_local_ip", "local_ip"), ("check_gateway", "gateway"), ("check_internet", "internet"),
                 ("check_dns", "dns"), ("check_https", "https")]}
        with mock.patch.multiple(netdoctor, **fake):
            netdoctor.run_checks([], "https://example.org/x")
        fake["check_dns"].assert_called_once_with("example.org")
        fake["check_https"].assert_called_once_with("https://example.org/x")


class V1FeatureTests(unittest.TestCase):
    def test_parse_tcp_spec_variants(self):
        self.assertEqual(netdoctor.parse_tcp_spec("192.168.1.50:9100"), ("192.168.1.50", 9100, ""))
        self.assertEqual(netdoctor.parse_tcp_spec("[::1]:443"), ("::1", 443, ""))
        self.assertIsNone(netdoctor.parse_tcp_spec("example.com:0")[0])
        self.assertIsNone(netdoctor.parse_tcp_spec("example.com:65536")[0])
        self.assertIsNone(netdoctor.parse_tcp_spec("example.com:abc")[0])
        self.assertIsNone(netdoctor.parse_tcp_spec("example.com")[0])
        self.assertIsNone(netdoctor.parse_tcp_spec(":80")[0])
        self.assertIsNone(netdoctor.parse_tcp_spec("[::1]")[0])

    def test_load_targets_file_skips_comments_and_blanks(self):
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tf:
            tf.write("# site endpoints\n\n10.0.0.5:9100  # printer\n  \n[::1]:443\n")
            path = tf.name
        try:
            self.assertEqual(netdoctor.load_targets_file(path), ["10.0.0.5:9100", "[::1]:443"])
        finally:
            os.unlink(path)

    def test_detect_proxy_env_redacts_credentials(self):
        env = {
            "HTTP_PROXY": "http://alice:s3cr3t@proxy.corp:8080",
            "https_proxy": "https://bob:pass%40word@proxy2.corp:8443",
            "SSL_CERT_FILE": "/etc/ssl/corp.pem",
            "UNRELATED_VAR": "ignored",
        }
        found = netdoctor.detect_proxy_env(env)
        self.assertEqual(found["HTTP_PROXY"], "http://***@proxy.corp:8080")
        self.assertNotIn("s3cr3t", found["HTTP_PROXY"])
        self.assertNotIn("bob", found["HTTPS_PROXY"])
        self.assertEqual(found["SSL_CERT_FILE"], "/etc/ssl/corp.pem")
        self.assertNotIn("UNRELATED_VAR", found)

    def test_check_https_warns_on_expiring_tls_cert(self):
        ok_resp = mock.MagicMock()
        ok_resp.__enter__.return_value.status = 204
        with mock.patch("urllib.request.urlopen", return_value=ok_resp), \
                mock.patch.object(netdoctor, "inspect_tls_cert", return_value={"days_left": 5, "issuer": "Let's Encrypt"}):
            res = netdoctor.check_https("https://example.com")
        self.assertEqual(res.status, WARN)
        self.assertIn("expires in 5 day(s)", res.detail)
        self.assertEqual(res.meta["days_left"], 5)
        d = diagnose(results(https=WARN)[:-1] + [res])
        self.assertEqual(d.layer, "https_cert")
        self.assertIn("expired or expiring soon", d.summary)

    def test_check_https_ok_with_healthy_tls_cert(self):
        ok_resp = mock.MagicMock()
        ok_resp.__enter__.return_value.status = 200
        with mock.patch("urllib.request.urlopen", return_value=ok_resp), \
                mock.patch.object(netdoctor, "inspect_tls_cert", return_value={"days_left": 60, "issuer": "DigiCert"}):
            res = netdoctor.check_https("https://example.com")
        self.assertEqual(res.status, OK)
        self.assertIn("60d left", res.detail)
        self.assertEqual(res.meta["issuer"], "DigiCert")

    def test_captive_portal_diagnosis(self):
        rs = results(https=FAIL)
        rs[4].meta["captive_portal"] = "http://wifi-login.local/auth"
        rs[4].detail = "TLS error; captive portal detected (http://wifi-login.local/auth)"
        d = diagnose(rs)
        self.assertEqual(d.layer, "captive_portal")
        self.assertIn("wifi-login.local", d.summary)

    def test_run_checks_skips_dns_https_on_wan_fail_but_runs_tcp(self):
        fake = {
            "check_local_ip": CheckResult("local_ip", "Local IP", OK, "192.168.1.20"),
            "check_gateway": CheckResult("gateway", "Gateway", OK, "192.168.1.1 answers ping"),
            "check_internet": CheckResult("internet", "Internet", FAIL, "cannot reach 1.1.1.1:443 or 8.8.8.8:53"),
            "check_dns": CheckResult("dns", "DNS", OK),
            "check_https": CheckResult("https", "HTTPS", OK),
            "check_tcp": CheckResult("tcp:10.0.0.5:9100", "TCP 10.0.0.5:9100", OK, "port is reachable"),
        }
        with mock.patch.multiple(netdoctor, **{k: mock.Mock(return_value=v) for k, v in fake.items()}):
            res = netdoctor.run_checks(["10.0.0.5:9100"])
        by = {r.key: r for r in res}
        self.assertEqual(by["dns"].status, SKIP)
        self.assertEqual(by["https"].status, SKIP)
        self.assertEqual(by["tcp:10.0.0.5:9100"].status, OK)

    def test_run_checks_all_flag_does_not_skip(self):
        fake = {
            "check_local_ip": CheckResult("local_ip", "Local IP", OK, "192.168.1.20"),
            "check_gateway": CheckResult("gateway", "Gateway", OK),
            "check_internet": CheckResult("internet", "Internet", FAIL),
            "check_dns": CheckResult("dns", "DNS", FAIL),
            "check_https": CheckResult("https", "HTTPS", FAIL),
        }
        with mock.patch.multiple(netdoctor, **{k: mock.Mock(return_value=v) for k, v in fake.items()}), \
                mock.patch.object(netdoctor, "detect_captive_portal", return_value=None):
            res = netdoctor.run_checks([], run_all=True)
        by = {r.key: r for r in res}
        self.assertEqual(by["dns"].status, FAIL)
        self.assertEqual(by["https"].status, FAIL)

    def test_concurrent_multi_target_tcp_preserves_order(self):
        specs = [f"10.0.0.{i}:9100" for i in range(1, 6)]

        def fake_check_tcp(spec, timeout=netdoctor.DEFAULT_TIMEOUT):
            return CheckResult(f"tcp:{spec}", f"TCP {spec}", OK, "port is reachable", latency_ms=5)

        with mock.patch.object(netdoctor, "check_tcp", side_effect=fake_check_tcp):
            out = netdoctor._run_tcp_checks(specs, timeout=netdoctor.DEFAULT_TIMEOUT)
        self.assertEqual([r.key for r in out], [f"tcp:{s}" for s in specs])

    def test_check_ipv6_warn_when_no_route(self):
        with mock.patch("socket.socket", side_effect=OSError("no ipv6")):
            res = netdoctor.check_ipv6("example.com")
        self.assertEqual(res.status, WARN)
        self.assertIn("no local IPv6 route", res.detail)

    def test_check_ipv6_ok_when_reachable(self):
        fake_sock = mock.MagicMock()
        fake_sock.__enter__.return_value.getsockname.return_value = ("2001:db8::10", 0, 0, 0)
        with mock.patch("socket.socket", return_value=fake_sock), \
                mock.patch.object(netdoctor, "tcp_probe", return_value=(True, 18, "")), \
                mock.patch("socket.getaddrinfo", return_value=[(10, 1, 6, "", ("2001:db8::1", 443, 0, 0))]):
            res = netdoctor.check_ipv6("example.com")
        self.assertEqual(res.status, OK)
        self.assertEqual(res.latency_ms, 18)
        self.assertIn("2001:db8::1", res.detail)

    def test_format_markdown_output(self):
        rs = results()
        rs[2].latency_ms = 14
        md = netdoctor.format_markdown(rs, diagnose(rs), proxy_env={"HTTP_PROXY": "http://***@proxy:8080"})
        self.assertIn("## netdoctor Diagnostic Report", md)
        self.assertIn("| Status | Layer | Latency | Detail |", md)
        self.assertIn("14 ms", md)
        self.assertIn("**Result:**", md)
        self.assertIn("1. ", md)
        self.assertIn("http://***@proxy:8080", md)

    def test_format_ticket_lens_jsonl_schema(self):
        rs = results(tcp=FAIL)
        rs[-1].latency_ms = 22
        line = netdoctor.format_ticket_lens_jsonl(rs, diagnose(rs), site_id="STORE-004")
        self.assertEqual(len(line.splitlines()), 1)
        obj = json.loads(line)
        for key in ("timestamp", "site_id", "host", "status", "broken_layer", "latency_ms", "detail"):
            self.assertIn(key, obj)
        self.assertEqual(obj["site_id"], "STORE-004")
        self.assertEqual(obj["status"], "FAIL")
        self.assertEqual(obj["broken_layer"], "TCP")
        self.assertEqual(obj["latency_ms"], 22)

    def test_report_with_latency_wraps_within_width(self):
        rs = results(https=WARN)
        rs[2].latency_ms = 12
        rs[4].latency_ms = 145
        rs[4].detail = "connected, but certificate verification failed (unable to get local issuer certificate); system curl fails too"
        buf = io.StringIO()
        with mock.patch.object(netdoctor.shutil, "get_terminal_size", return_value=os.terminal_size((80, 24))), \
                contextlib.redirect_stdout(buf):
            netdoctor.print_report(rs, diagnose(rs), color=False)
        self.assertTrue(all(len(line) <= 80 for line in buf.getvalue().splitlines()))

    def test_cli_validation_and_version(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), self.assertRaises(SystemExit) as ctx:
            netdoctor.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(netdoctor.__version__, buf.getvalue())

        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            netdoctor.main(["--url", "http://example.com"])
        self.assertEqual(ctx.exception.code, 2)

        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            netdoctor.main(["--timeout", "0.1"])
        self.assertEqual(ctx.exception.code, 2)

        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            netdoctor.main(["--timeout", "99"])
        self.assertEqual(ctx.exception.code, 2)

        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            netdoctor.main(["--watch", "0.5"])
        self.assertEqual(ctx.exception.code, 2)

    def test_cli_watch_count_runs_and_summarizes(self):
        rs = results()
        rs[4].latency_ms = 35
        buf = io.StringIO()
        with mock.patch.object(netdoctor, "run_checks", return_value=rs), \
                mock.patch.object(netdoctor.time, "sleep") as fake_sleep, \
                contextlib.redirect_stdout(buf):
            rc = netdoctor.main(["--watch", "2", "--count", "2", "--no-color"])
        self.assertEqual(rc, 0)
        fake_sleep.assert_called_once_with(2.0)
        out = buf.getvalue()
        self.assertIn("Summary: 2 run(s), 2 ok/warn, 0 fail", out)
        self.assertIn("35/35.0/35 ms", out)

    def test_parse_ping_rtt_ms(self):
        self.assertEqual(netdoctor._parse_ping_rtt_ms("64 bytes from 192.168.1.1: icmp_seq=0 ttl=64 time=3.612 ms"), 4)
        self.assertEqual(netdoctor._parse_ping_rtt_ms("Reply from 192.168.1.1: bytes=32 time<1ms TTL=64"), 1)
        self.assertIsNone(netdoctor._parse_ping_rtt_ms("Request timeout for icmp_seq 0"))


if __name__ == "__main__":
    unittest.main()
