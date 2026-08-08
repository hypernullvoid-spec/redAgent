"""The non-destructive HTTP request firewall."""

import pytest

from safeguard.safety.exceptions import HttpPolicyViolation
from safeguard.safety.http_policy import HttpRequestPolicy, HttpRequestSpec


@pytest.fixture
def policy():
    return HttpRequestPolicy()


def test_read_methods_allowed(policy):
    for m in ("GET", "HEAD", "OPTIONS", "POST"):
        policy.check(HttpRequestSpec(url="http://t/", method=m))


@pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH", "TRACE", "CONNECT"])
def test_mutating_methods_denied(policy, method):
    with pytest.raises(HttpPolicyViolation):
        policy.check(HttpRequestSpec(url="http://t/", method=method))


def test_read_only_injection_detection_is_allowed(policy):
    # Confirming a vuln non-destructively is the whole point — these must pass.
    for payload in ("1' OR '1'='1", "-1 UNION SELECT 1,2,3-- -", "1 AND 1=1"):
        policy.check(HttpRequestSpec(url=f"http://t/x?id={payload}"))


@pytest.mark.parametrize("payload", [
    "1; DROP TABLE users",
    "'; DELETE FROM bookings-- ",
    "1 UNION SELECT 1 INTO OUTFILE '/tmp/x'",
    "'; INSERT INTO users VALUES('x')-- ",
    "; rm -rf /",
    "$(cat /etc/passwd)",
])
def test_destructive_payloads_denied(policy, payload):
    with pytest.raises(HttpPolicyViolation):
        policy.check(HttpRequestSpec(url=f"http://t/x?q={payload}"))


def test_destructive_token_in_body_denied(policy):
    with pytest.raises(HttpPolicyViolation):
        policy.check(HttpRequestSpec(url="http://t/", method="POST",
                                     body="cmd=--os-shell"))


def test_bad_scheme_denied(policy):
    with pytest.raises(HttpPolicyViolation):
        policy.check(HttpRequestSpec(url="file:///etc/passwd"))


def test_size_ceilings(policy):
    with pytest.raises(HttpPolicyViolation):
        policy.check(HttpRequestSpec(url="http://t/?x=" + "a" * 3000))
    with pytest.raises(HttpPolicyViolation):
        policy.check(HttpRequestSpec(url="http://t/", method="POST",
                                     body="x" * 9000))
