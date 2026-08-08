"""End-to-end: ProbeFlow drives web_probe through the FULL safety pipeline.

Proves the two properties that matter: (1) the reasoning prober is approval-gated
like any active-validate tool — no approval, no probes, no findings; (2) with
approval, every request passes the gate chain and evidence-backed findings come
out. A curl-simulating runner stands in for the network.
"""

from safeguard.probe.flow import ProbeFlow
from safeguard.safety.approvals import ApprovalDecision, ApprovalStore
from safeguard.tools.registry import ToolRegistry
from safeguard.tools.runner import CommandResult, LocalSubprocessRunner

TARGET = "http://10.20.30.44:8080/"


class CurlSimRunner(LocalSubprocessRunner):
    """Interprets the curl argv and returns a canned HTTP response, mimicking the
    StayHaven target — so the whole pipeline runs without a real network."""

    def run(self, command, *, image, timeout=300.0, env=None):
        url = next((t for t in reversed(command) if "://" in t), "")
        if "/search" in url and "q=" in url:
            from urllib.parse import unquote_plus
            q = unquote_plus(url.split("q=", 1)[1])
            body = f"<h2>Results for: {q}</h2>"
            status = "HTTP/1.0 200 OK"
        elif "/listing" in url and ("id=1%27" in url or "id=1'" in url):
            status = "HTTP/1.0 500 Internal Server Error"
            body = ("<pre>Traceback (most recent call last):\n"
                    "sqlite3.OperationalError: unrecognized token</pre>")
        elif "/listing" in url:
            status, body = "HTTP/1.0 200 OK", "<h1>Listing</h1>"
        else:
            status = "HTTP/1.0 200 OK"
            body = ('<a href="/search?q=x">s</a>'
                    '<a href="/listing?id=1">l</a>')
        stdout = f"{status}\r\nServer: StayHaven/1.4.2\r\n\r\n{body}"
        return CommandResult(exit_code=0, stdout=stdout, stderr="")


def _registry():
    return ToolRegistry.from_yaml("tools.yaml")


def test_probe_denied_without_approval(make_pipeline):
    approvals = ApprovalStore()
    pipe = make_pipeline(runner=CurlSimRunner(), approvals=approvals)
    flow = ProbeFlow(pipe, _registry())
    report = flow.run(target=TARGET, approval_id=None)  # no approval
    assert report.findings == []
    assert report.blocked == report.steps  # every probe blocked at the gate
    assert report.steps >= 1


def test_probe_finds_bugs_with_approval(make_pipeline):
    approvals = ApprovalStore()
    req = approvals.create(engagement_id="eng", tool="web_probe", target=TARGET,
                           technique="reasoning-probe", rationale="test")
    approvals.resolve(req.request_id, decision=ApprovalDecision.APPROVED,
                      approver="void")
    pipe = make_pipeline(runner=CurlSimRunner(), approvals=approvals)
    flow = ProbeFlow(pipe, _registry())
    report = flow.run(target=TARGET, approval_id=req.request_id)
    kinds = {f.raw["signal"] for f in report.findings}
    assert "reflected-xss" in kinds
    assert "sqli-error" in kinds
    assert report.blocked == 0
