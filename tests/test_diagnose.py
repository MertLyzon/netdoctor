import contextlib
import io
import json
import os
import ssl
import struct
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


class V11FeatureTests(unittest.TestCase):
    def test_dns_udp_query_and_response_parser(self):
        query = netdoctor._build_dns_query("example.com", txid=0x1234)
        self.assertEqual(query[:2], b"\x12\x34")
        # Construct a valid DNS response for example.com -> 93.184.216.34
        header = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        question = query[12:]
        answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x5d\xb8\xd8\x22"
        ips = netdoctor._parse_dns_a_records(header + question + answer, expected_txid=0x1234)
        self.assertEqual(ips, ["93.184.216.34"])
        self.assertEqual(netdoctor._parse_dns_a_records(header + question + answer, expected_txid=0x9999), [])

    def test_dns_compare_detects_split_dns_and_system_failure(self):
        with mock.patch.object(netdoctor, "query_dns_udp", return_value=(["93.184.216.34"], 11, "")):
            res_split = netdoctor.check_dns_compare("intranet.corp", system_ip="10.0.5.12")
            self.assertEqual(res_split.status, WARN)
            self.assertIn("split-DNS", res_split.detail)

            res_sys_fail = netdoctor.check_dns_compare("example.com", system_ip=None)
            self.assertEqual(res_sys_fail.status, WARN)
            self.assertIn("system DNS failed", res_sys_fail.detail)

            res_ok = netdoctor.check_dns_compare("example.com", system_ip="93.184.216.34")
            self.assertEqual(res_ok.status, OK)

    def test_compute_jitter_stats_and_diagnosis(self):
        stats = netdoctor._compute_jitter_stats([10, 14, 12, None, 20])
        self.assertEqual(stats["lost"], 1)
        self.assertEqual(stats["loss_pct"], 20.0)
        self.assertEqual(stats["min_ms"], 10)
        self.assertEqual(stats["max_ms"], 20)
        self.assertEqual(stats["jitter_ms"], 4.7)

        rs = results() + [CheckResult("jitter", "Jitter & loss", WARN, "loss 20.0%", latency_ms=14)]
        d = diagnose(rs)
        self.assertEqual(d.layer, "jitter")
        self.assertIn("stability is degraded", d.summary)

    def test_parse_traceroute_output_macos_and_windows(self):
        mac_out = (
            "traceroute to 1.1.1.1 (1.1.1.1), 8 hops max, 40 byte packets\n"
            " 1  192.168.1.1  3.412 ms\n"
            " 2  *\n"
            " 3  1.1.1.1  11.9 ms\n"
        )
        hops = netdoctor._parse_traceroute_output(mac_out)
        self.assertEqual(hops, [
            {"hop": 1, "ip": "192.168.1.1", "rtt_ms": 3},
            {"hop": 2, "ip": "*", "rtt_ms": None},
            {"hop": 3, "ip": "1.1.1.1", "rtt_ms": 12},
        ])

        win_out = (
            "Tracing route to 1.1.1.1 over a maximum of 8 hops:\n"
            "  1     2 ms     2 ms     1 ms  10.0.0.1\n"
            "  2     *        *        *     Request timed out.\n"
        )
        whops = netdoctor._parse_traceroute_output(win_out)
        self.assertEqual(whops[0]["ip"], "10.0.0.1")
        self.assertEqual(whops[0]["rtt_ms"], 2)
        self.assertEqual(whops[1]["ip"], "*")

    def test_diff_snapshots_detects_status_ip_latency_and_issuer_changes(self):
        base = {
            "results": [
                {"key": "local_ip", "label": "Local IP", "status": OK, "detail": "192.168.1.10", "latency_ms": None, "meta": {}},
                {"key": "https", "label": "HTTPS", "status": OK, "detail": "HTTP 204", "latency_ms": 20, "meta": {"issuer": "DigiCert"}},
                {"key": "tcp:10.0.0.5:9100", "label": "TCP 10.0.0.5:9100", "status": OK, "detail": "ok", "latency_ms": 5, "meta": {}},
            ]
        }
        curr = {
            "results": [
                {"key": "local_ip", "label": "Local IP", "status": OK, "detail": "192.168.1.99", "latency_ms": None, "meta": {}},
                {"key": "https", "label": "HTTPS", "status": OK, "detail": "HTTP 204", "latency_ms": 140, "meta": {"issuer": "CorpProxyCA"}},
                {"key": "tcp:10.0.0.5:9100", "label": "TCP 10.0.0.5:9100", "status": FAIL, "detail": "closed", "latency_ms": 3000, "meta": {}},
            ]
        }
        changes = netdoctor.diff_snapshots(base, curr)
        kinds = {c["kind"] for c in changes}
        self.assertEqual(kinds, {"value", "latency", "tls_issuer", "status"})

    def test_cli_save_and_diff_roundtrip(self):
        rs = results()
        rs[2].latency_ms = 12
        with tempfile.TemporaryDirectory() as td:
            snap = os.path.join(td, "baseline.json")
            with mock.patch.object(netdoctor, "run_checks", return_value=rs), \
                    contextlib.redirect_stdout(io.StringIO()):
                rc1 = netdoctor.main(["--save", snap, "--no-color"])
            self.assertEqual(rc1, 0)
            self.assertTrue(os.path.exists(snap))

            buf = io.StringIO()
            with mock.patch.object(netdoctor, "run_checks", return_value=rs), \
                    contextlib.redirect_stdout(buf):
                rc2 = netdoctor.main(["--diff", snap, "--no-color"])
            self.assertEqual(rc2, 0)
            self.assertIn("No significant changes detected.", buf.getvalue())


class V13FeatureTests(unittest.TestCase):
    def test_parse_ntp_timestamp_and_clock_drift(self):
        # Build a 48-byte SNTP packet representing Unix time 1_700_000_000.5
        ntp_sec = 1_700_000_000 + netdoctor.NTP_EPOCH_DELTA
        pkt = b"\x00" * 40 + struct.pack("!II", ntp_sec, 0x80000000)
        parsed = netdoctor._parse_ntp_timestamp(pkt)
        self.assertAlmostEqual(parsed, 1_700_000_000.5, places=3)
        self.assertIsNone(netdoctor._parse_ntp_timestamp(b"\x00" * 10))

        with mock.patch.object(netdoctor, "query_ntp_offset", return_value=(0.2, 18, "")):
            res_ok = netdoctor.check_clock_drift()
        self.assertEqual(res_ok.status, OK)
        self.assertEqual(res_ok.meta["source"], "ntp")

        with mock.patch.object(netdoctor, "query_ntp_offset", return_value=(42.5, 22, "")):
            res_warn = netdoctor.check_clock_drift()
        self.assertEqual(res_warn.status, WARN)
        self.assertIn("42.5s fast", res_warn.detail)

        # Fallback to HTTP Date header when UDP/123 is blocked
        with mock.patch.object(netdoctor, "query_ntp_offset", return_value=(None, 2500, "timeout")), \
                mock.patch.object(netdoctor, "_query_http_clock_offset", return_value=(-0.4, 95, "")):
            res_http = netdoctor.check_clock_drift()
        self.assertEqual(res_http.status, OK)
        self.assertEqual(res_http.meta["source"], "http")

    def test_clock_drift_diagnosis_prioritized_on_https_failure(self):
        rs = results(https=WARN)
        rs.append(CheckResult("clock", "Clock drift (NTP)", WARN, "clock is 180.0s fast", meta={"offset_sec": 180.0}))
        d = diagnose(rs, system="Windows")
        self.assertEqual(d.layer, "clock_drift")
        self.assertTrue(any("w32tm /resync" in s for s in d.steps))

    def test_check_mtu_1500_1400_and_blocked(self):
        with mock.patch.object(netdoctor, "_ping_df", return_value=True):
            self.assertEqual(netdoctor.check_mtu().status, OK)
            self.assertEqual(netdoctor.check_mtu().meta["mtu"], 1500)

        with mock.patch.object(netdoctor, "_ping_df", side_effect=[False, True]):
            res = netdoctor.check_mtu()
            self.assertEqual(res.status, WARN)
            self.assertEqual(res.meta["mtu"], 1400)
            self.assertTrue(res.meta["fragmented"])

        with mock.patch.object(netdoctor, "_ping_df", return_value=False):
            res_b = netdoctor.check_mtu()
            self.assertEqual(res_b.status, WARN)
            self.assertIsNone(res_b.meta["mtu"])

    def test_parse_cf_trace_and_check_public_ip(self):
        sample = "fl=10f\nip=203.0.113.42\ncolo=IST\ntls=TLSv1.3\n"
        self.assertEqual(netdoctor._parse_cf_trace(sample)["ip"], "203.0.113.42")
        self.assertEqual(netdoctor._parse_cf_trace(sample)["colo"], "IST")

        fake_resp = mock.MagicMock()
        fake_resp.__enter__.return_value.read.return_value = sample.encode("utf-8")
        with mock.patch("urllib.request.urlopen", return_value=fake_resp):
            res = netdoctor.check_public_ip()
        self.assertEqual(res.status, OK)
        self.assertIn("203.0.113.42", res.detail)
        self.assertIn("IST", res.detail)

    def test_parse_vpn_interfaces_cross_platform(self):
        mac_out = (
            "en0: flags=8863<UP>\n\tinet 192.168.1.10\n"
            "utun0: flags=8051<UP>\n\tinet6 fe80::1\n"
            "utun4: flags=8051<UP>\n\tinet 10.8.0.2 --> 10.8.0.1\n"
        )
        self.assertEqual(netdoctor._parse_vpn_interfaces_output(mac_out, "Darwin"), ["utun4"])

        lin_out = (
            "2: eth0    inet 192.168.1.10/24\n"
            "5: wg0    inet 10.10.0.2/24\n"
            "6: tailscale0    inet 100.64.1.2/32\n"
        )
        self.assertEqual(netdoctor._parse_vpn_interfaces_output(lin_out, "Linux"), ["wg0", "tailscale0"])

        win_out = (
            "Ethernet adapter Ethernet:\n"
            "Unknown adapter Tailscale:\n"
            "PPP adapter Corporate OpenVPN:\n"
        )
        self.assertEqual(
            netdoctor._parse_vpn_interfaces_output(win_out, "Windows"),
            ["Tailscale", "Corporate OpenVPN"],
        )


if __name__ == "__main__":
    unittest.main()
