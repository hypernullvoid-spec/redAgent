"""web_probe adapter: command construction, firewall enforcement, parsing."""

import pytest

from safeguard.config.models import SafetyClass, ToolSpec
from safeguard.safety.exceptions import ForbiddenFlag, HttpPolicyViolation
from safeguard.tools.adapter import ToolInvocation
from safeguard.tools.adapters.web_probe import WebProbeAdapter
from safeguard.tools.runner import CommandResult


def _adapter():
    spec = ToolSpec(
        name="web_probe", safety_class=SafetyClass.ACTIVE_VALIDATE,
        sandbox="validate-runner",
        forbidden_flags=("-o", "-O", "--upload-file"),
        extra={"allowed_methods": ["GET", "HEAD", "OPTIONS", "POST"]})
    return WebProbeAdapter(spec)


def _inv(url, **params):
    return ToolInvocation(tool="web_probe", target=url, params=params)


def test_build_command_get_with_header():
    a = _adapter()
    cmd = a.build_command(_inv("http://t/x?id=1", method="GET",
                               headers={"Cookie": "session=abc"}))
    assert cmd[0] == "curl"
    assert "-X" in cmd and cmd[cmd.index("-X") + 1] == "GET"
    assert "-H" in cmd and "Cookie: session=abc" in cmd
    assert cmd[-1] == "http://t/x?id=1"
    a.validate(cmd)  # clean request passes


def test_build_command_post_body_uses_data_raw():
    a = _adapter()
    cmd = a.build_command(_inv("http://t/login", method="POST",
                               body="username=admin&password=x"))
    assert "--data-raw" in cmd
    # never -d/--data (which would interpret @file)
    assert "-d" not in cmd and "--data" not in cmd
    a.validate(cmd)


def test_validate_denies_mutating_method():
    a = _adapter()
    cmd = a.build_command(_inv("http://t/x", method="DELETE"))
    with pytest.raises(HttpPolicyViolation):
        a.validate(cmd)


def test_validate_denies_destructive_payload():
    a = _adapter()
    cmd = a.build_command(_inv("http://t/x?q=1;DROP TABLE users"))
    with pytest.raises(HttpPolicyViolation):
        a.validate(cmd)


def test_validate_denies_file_write_flag():
    a = _adapter()
    # Smuggle a denied curl flag directly into the argv.
    cmd = ["curl", "-sS", "-i", "-o", "/tmp/out", "http://t/"]
    with pytest.raises(ForbiddenFlag):
        a.validate(cmd)


def test_parse_splits_status_headers_body():
    a = _adapter()
    raw = ("HTTP/1.0 500 Internal Server Error\r\n"
           "Server: StayHaven/1.4.2\r\n"
           "Content-Type: text/html\r\n\r\n"
           "<pre>Traceback (most recent call last): sqlite3.OperationalError</pre>")
    res = a.parse(_inv("http://t/x?id=1'", method="GET"),
                  CommandResult(exit_code=0, stdout=raw, stderr=""))
    assert res.detail["status_code"] == 500
    assert res.detail["headers"]["Server"] == "StayHaven/1.4.2"
    assert "Traceback" in res.detail["body"]
