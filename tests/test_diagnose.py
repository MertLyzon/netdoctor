import contextlib
import io
import os
import ssl
import sys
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

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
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


if __name__ == "__main__":
    unittest.main()
