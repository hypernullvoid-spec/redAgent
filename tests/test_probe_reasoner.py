"""The reasoning-probe loop: brains propose, code adjudicates findings.

These tests use a simulated StayHaven-style app (no network) so the whole loop —
harvest, probe, signal analysis, finding derivation — runs deterministically.
"""

import base64
import json

from safeguard.probe.reasoner import (
    HeuristicProbeBrain,
    LLMProbeBrain,
    WebReasoner,
)
from safeguard.probe.signals import ProbeResponse

HOME = (
    '<html><body>'
    '<form action="/search" method="get"><input name="q"></form>'
    '<a href="/listing?id=4">Waterfront</a>'
    '<a href="/listing?id=1">Victorian</a>'
    '</body></html>'
)


class FakeApp:
    """Simulates the vulnerable target's responses to composed requests."""

    def __init__(self, *, weak_cookie=True):
        self.weak_cookie = weak_cookie
        self.calls = []

    def send(self, spec):
        self.calls.append(spec)
        url, method = spec.url, spec.method.upper()
        path = url.split("://", 1)[-1].split("/", 1)[-1]
        headers = {}
        body = ""
        code = 200

        if path in ("", "/") or url.rstrip("/").endswith(spec.url.split("/")[2]):
            body = HOME
        if "/search" in url and "q=" in url:
            q = url.split("q=", 1)[1]
            # reflects the query verbatim (unescaped) — the XSS bug
            from urllib.parse import unquote_plus
            body = f"<h2>Results for: {unquote_plus(q)}</h2>"
        elif "/listing" in url:
            if "id=1%27" in url or "id=1'" in url:
                code = 500
                body = ("<pre>Traceback (most recent call last):\n"
                        "  File \"server.py\", line 376, in page_listing\n"
                        "sqlite3.OperationalError: unrecognized token: \"'\"</pre>")
            else:
                body = "<h1>Sunlit Victorian</h1>"
        elif "/login" in url and method == "POST":
            if self.weak_cookie:
                token = base64.b64encode(b"1:admin").decode()
                headers["Set-Cookie"] = f"session={token}; Path=/"
            body = "<h2>Welcome</h2>"

        return ProbeResponse(url=url, method=method, status_code=code,
                             headers=headers, body=body,
                             hypothesis=spec.hypothesis)


def _kinds(findings):
    return {f.raw["signal"] for f in findings}


def test_heuristic_brain_finds_reflected_xss_and_sqli():
    app = FakeApp()
    reasoner = WebReasoner(HeuristicProbeBrain(), app.send, max_steps=20)
    result = reasoner.run("http://10.20.30.44:8080/")
    kinds = _kinds(result.findings)
    assert "reflected-xss" in kinds
    assert "sqli-error" in kinds
    # every finding is evidence-backed
    assert all(f.raw.get("evidence") for f in result.findings)


def test_heuristic_brain_finds_forgeable_cookie_with_creds():
    app = FakeApp(weak_cookie=True)
    brain = HeuristicProbeBrain()
    reasoner = WebReasoner(brain, app.send, max_steps=20)
    result = reasoner.run(
        "http://10.20.30.44:8080/",
        hints={"credentials": [{"path": "login", "username": "guest_john",
                                "password": "letmein123"}]})
    kinds = _kinds(result.findings)
    assert "weak-session" in kinds
    weak = next(f for f in result.findings if f.raw["signal"] == "weak-session")
    assert "1:admin" in weak.raw["evidence"]  # decoded the forgeable token


def test_findings_are_evidence_derived_not_model_asserted():
    """A brain that proposes probes eliciting NO vulnerable signal yields NO
    findings — the model cannot conjure a finding without evidence."""
    class BenignApp:
        def send(self, spec):
            return ProbeResponse(url=spec.url, method=spec.method,
                                 status_code=200, headers={}, body="<h1>ok</h1>",
                                 hypothesis=spec.hypothesis)
    reasoner = WebReasoner(HeuristicProbeBrain(), BenignApp().send, max_steps=10)
    assert reasoner.run("http://10.20.30.44:8080/").findings == []


def test_blocked_probe_does_not_crash_or_create_findings():
    def blocking_send(spec):
        return ProbeResponse(url=spec.url, method=spec.method, status_code=None,
                             blocked="denied by safety pipeline",
                             hypothesis=spec.hypothesis)
    reasoner = WebReasoner(HeuristicProbeBrain(), blocking_send, max_steps=5)
    result = reasoner.run("http://10.20.30.44:8080/")
    assert result.findings == []


class FakeLLM:
    """A scripted LLM client that drives an IDOR/auth probe then stops."""
    def __init__(self, script):
        self._script = list(script)
    @property
    def configured(self):
        return True
    def chat(self, messages, *, node="planner", response_json=False):
        return json.dumps(self._script.pop(0)) if self._script else json.dumps(
            {"action": "stop"})


def test_llm_brain_drives_access_control_probe():
    # Model reasons: forge a session cookie and hit /dashboard.
    forged = base64.b64encode(b"2:amelia").decode()
    script = [{"action": "request", "method": "GET", "path": "/dashboard",
               "query": {}, "headers": {"Cookie": f"session={forged}"},
               "body": None,
               "hypothesis": "forged session cookie should not grant access"}]

    class DashApp:
        def send(self, spec):
            # forged cookie is accepted -> 200 (broken access control)
            return ProbeResponse(url=spec.url, method=spec.method,
                                 status_code=200, headers={},
                                 body="<h2>Amelia's trips</h2>",
                                 hypothesis=spec.hypothesis)

    brain = LLMProbeBrain(FakeLLM(script))
    result = WebReasoner(brain, DashApp().send, max_steps=4).run(
        "http://10.20.30.44:8080/")
    assert "access-control" in _kinds(result.findings)


def test_llm_brain_falls_back_to_heuristic_on_error():
    class BrokenLLM:
        configured = True
        def chat(self, *a, **k):
            from safeguard.llm.client import LLMError
            raise LLMError("model down")
    app = FakeApp()
    brain = LLMProbeBrain(BrokenLLM(), fallback=HeuristicProbeBrain())
    result = WebReasoner(brain, app.send, max_steps=20).run(
        "http://10.20.30.44:8080/")
    # fallback heuristic still finds the bugs
    assert "sqli-error" in _kinds(result.findings)
