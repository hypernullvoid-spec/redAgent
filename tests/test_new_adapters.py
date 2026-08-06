"""Tests for the new non-destructive adapters: wafw00f + sslyze."""

import json

from safeguard.config.models import SafetyClass, ToolSpec
from safeguard.tools.adapter import ToolInvocation
from safeguard.tools.adapters.sslyze import SslyzeAdapter, _host_port
from safeguard.tools.adapters.wafw00f import Wafw00fAdapter
from safeguard.tools.runner import CommandResult
from safeguard.tools.schema import Severity, ToolStatus


def _spec(name):
    return ToolSpec(name=name, safety_class=SafetyClass.ACTIVE_RECON,
                    sandbox="scan-runner")


def _inv(name, target):
    return ToolInvocation(tool=name, target=target)


# -- wafw00f -----------------------------------------------------------------
def test_wafw00f_detects_named_waf():
    a = Wafw00fAdapter(_spec("wafw00f"))
    out = "[+] The site https://x is behind Cloudflare (Cloudflare Inc.) WAF.\n"
    res = a.parse(_inv("wafw00f", "https://x"), CommandResult(0, out, ""))
    assert res.status is ToolStatus.OK and len(res.findings) == 1
    assert res.findings[0].title == "WAF present: Cloudflare"
    assert res.findings[0].raw["waf"] == "Cloudflare"


def test_wafw00f_reports_no_waf():
    a = Wafw00fAdapter(_spec("wafw00f"))
    res = a.parse(_inv("wafw00f", "http://x"),
                  CommandResult(0, "[-] No WAF detected by the generic detection\n", ""))
    assert res.findings[0].title == "No WAF detected"
    assert res.findings[0].severity is Severity.INFO


def test_wafw00f_command_is_benign():
    a = Wafw00fAdapter(_spec("wafw00f"))
    cmd = a.build_command(_inv("wafw00f", "http://x"))
    assert cmd[0] == "wafw00f" and cmd[-1] == "http://x"


# -- sslyze ------------------------------------------------------------------
def test_host_port_extraction():
    assert _host_port("https://demo.testfire.net/login.jsp") == "demo.testfire.net:443"
    assert _host_port("10.0.0.5") == "10.0.0.5:443"
    assert _host_port("10.0.0.5:8443") == "10.0.0.5:8443"


_SSLYZE_JSON = json.dumps({"server_scan_results": [{
    "server_location": {"hostname": "demo.testfire.net", "port": 443},
    "scan_result": {
        "ssl_3_0_cipher_suites": {"result": {"accepted_cipher_suites": [{"x": 1}]}},
        "tls_1_0_cipher_suites": {"result": {"accepted_cipher_suites": [{"x": 1}, {"y": 2}]}},
        "tls_1_2_cipher_suites": {"result": {"accepted_cipher_suites": [{"x": 1}]}},
        "heartbleed": {"result": {"is_vulnerable_to_heartbleed": True}},
        "openssl_ccs_injection": {"result": {"is_vulnerable_to_ccs_injection": False}},
        "robot": {"result": {"robot_result": "NOT_VULNERABLE"}},
    }}]})


def test_sslyze_maps_deprecated_protocols_and_heartbleed():
    a = SslyzeAdapter(_spec("sslyze"))
    res = a.parse(_inv("sslyze", "https://demo.testfire.net"),
                  CommandResult(0, "scanning...\n" + _SSLYZE_JSON, ""))
    titles = {f.title for f in res.findings}
    assert "Deprecated protocol enabled: SSL 3.0" in titles
    assert "Deprecated protocol enabled: TLS 1.0" in titles
    assert "Heartbleed (CVE-2014-0160)" in titles
    # TLS 1.2 is fine -> no finding for it; CCS not vulnerable -> no finding
    assert not any("TLS 1.2" in t for t in titles)
    assert not any("CCS" in t for t in titles)
    sev = {f.title: f.severity for f in res.findings}
    assert sev["Deprecated protocol enabled: SSL 3.0"] is Severity.HIGH
    assert sev["Deprecated protocol enabled: TLS 1.0"] is Severity.MEDIUM
    hb = next(f for f in res.findings if "Heartbleed" in f.title)
    assert hb.cve_ids == ["CVE-2014-0160"] and hb.severity is Severity.HIGH


def test_sslyze_clean_config_no_findings():
    a = SslyzeAdapter(_spec("sslyze"))
    clean = json.dumps({"server_scan_results": [{
        "server_location": {"hostname": "h", "port": 443},
        "scan_result": {
            "tls_1_2_cipher_suites": {"result": {"accepted_cipher_suites": [{"x": 1}]}},
            "tls_1_3_cipher_suites": {"result": {"accepted_cipher_suites": [{"x": 1}]}},
            "heartbleed": {"result": {"is_vulnerable_to_heartbleed": False}},
        }}]})
    res = a.parse(_inv("sslyze", "h"), CommandResult(0, clean, ""))
    assert res.status is ToolStatus.NO_RESULTS and res.findings == []
