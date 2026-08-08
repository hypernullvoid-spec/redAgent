"""sslyze adapter — deep TLS/crypto analysis (non-destructive, active-recon).

Analyses a host's TLS configuration and normalises the results into findings:
deprecated protocols still enabled (SSLv2/SSLv3/TLS1.0/1.1), and read-only
vulnerability *checks* sslyze performs safely (Heartbleed, OpenSSL CCS, ROBOT).
These are detection checks, not exploits — no data is read or altered.

Parsing is defensive: sslyze's JSON shape varies across versions, so every field
access is guarded and only confidently-read signals become findings.
"""

from __future__ import annotations

import json
from typing import Any

from safeguard.tools.adapter import ToolAdapter, ToolInvocation
from safeguard.tools.runner import CommandResult
from safeguard.tools.schema import Finding, Severity, ToolResult, ToolStatus

# protocol scan-command key -> (label, severity)
_DEPRECATED = {
    "ssl_2_0_cipher_suites": ("SSL 2.0", Severity.HIGH),
    "ssl_3_0_cipher_suites": ("SSL 3.0", Severity.HIGH),
    "tls_1_0_cipher_suites": ("TLS 1.0", Severity.MEDIUM),
    "tls_1_1_cipher_suites": ("TLS 1.1", Severity.MEDIUM),
}


def _host_port(target: str) -> str:
    t = target.strip()
    if "://" in t:
        t = t.split("://", 1)[1]
    t = t.split("/")[0]
    if ":" in t and t.count(":") == 1:
        return t  # host:port already
    return f"{t}:443"


class SslyzeAdapter(ToolAdapter):
    default_image = "scan-runner"

    def build_command(self, invocation: ToolInvocation) -> list[str]:
        cmd = ["sslyze", "--json_out=-", *self.spec.default_flags]
        for flag in invocation.extra_flags:
            cmd.append(flag)
        cmd.append(_host_port(invocation.target))
        return cmd

    def parse(self, invocation: ToolInvocation, result: CommandResult) -> ToolResult:
        if result.timed_out:
            return ToolResult(tool=self.name, status=ToolStatus.ERROR,
                              target=invocation.target, exit_code=result.exit_code,
                              error="sslyze timed out")
        out = result.stdout.strip()
        if not out:
            return ToolResult(tool=self.name, status=ToolStatus.NO_RESULTS,
                              target=invocation.target, exit_code=result.exit_code)
        # sslyze may print progress before the JSON; slice from the first brace.
        brace = out.find("{")
        try:
            data = json.loads(out[brace:]) if brace >= 0 else {}
        except json.JSONDecodeError:
            return ToolResult(tool=self.name, status=ToolStatus.ERROR,
                              target=invocation.target, exit_code=result.exit_code,
                              error="sslyze JSON parse error")
        findings: list[Finding] = []
        for server in data.get("server_scan_results", []) or []:
            scan = (server.get("scan_result") or server.get("scan_commands_results")
                    or {})
            ref = self._ref(server, invocation.target)
            findings.extend(self._protocol_findings(scan, ref))
            findings.extend(self._vuln_findings(scan, ref))
        status = ToolStatus.OK if findings else ToolStatus.NO_RESULTS
        return ToolResult(tool=self.name, status=status, target=invocation.target,
                          exit_code=result.exit_code, findings=findings)

    @staticmethod
    def _ref(server: dict, target: str) -> str:
        loc = server.get("server_location", {}) or {}
        host = loc.get("hostname")
        port = loc.get("port")
        return f"{host}:{port}" if host else target

    def _protocol_findings(self, scan: dict, ref: str) -> list[Finding]:
        out: list[Finding] = []
        for key, (label, sev) in _DEPRECATED.items():
            accepted = self._accepted_suites(scan.get(key))
            if accepted:
                out.append(Finding(
                    title=f"Deprecated protocol enabled: {label}", asset_ref=ref,
                    source_tool=self.name, severity=sev,
                    description=f"The server accepts {label} with "
                                f"{len(accepted)} cipher suite(s); it should be "
                                "disabled.",
                    raw={"protocol": label, "accepted_cipher_count": len(accepted)}))
        return out

    @staticmethod
    def _accepted_suites(node: Any) -> list:
        if not isinstance(node, dict):
            return []
        res = node.get("result", node)
        if isinstance(res, dict):
            return res.get("accepted_cipher_suites", []) or []
        return []

    def _vuln_findings(self, scan: dict, ref: str) -> list[Finding]:
        out: list[Finding] = []
        checks = [
            ("heartbleed", "is_vulnerable_to_heartbleed",
             "Heartbleed (CVE-2014-0160)", Severity.HIGH, "CVE-2014-0160"),
            ("openssl_ccs_injection", "is_vulnerable_to_ccs_injection",
             "OpenSSL CCS injection (CVE-2014-0224)", Severity.HIGH, "CVE-2014-0224"),
        ]
        for key, flag, title, sev, cve in checks:
            node = scan.get(key)
            res = node.get("result", node) if isinstance(node, dict) else {}
            if isinstance(res, dict) and res.get(flag) is True:
                out.append(Finding(title=title, asset_ref=ref, source_tool=self.name,
                                   severity=sev, cve_ids=[cve],
                                   description="Detected by a safe, read-only check."))
        # ROBOT
        robot = scan.get("robot")
        rres = robot.get("result", robot) if isinstance(robot, dict) else {}
        rv = str(rres.get("robot_result", "")) if isinstance(rres, dict) else ""
        if rv and "NOT_VULNERABLE" not in rv and "UNKNOWN" not in rv.upper():
            out.append(Finding(title="ROBOT attack (RSA padding oracle)",
                               asset_ref=ref, source_tool=self.name,
                               severity=Severity.MEDIUM,
                               description=f"sslyze ROBOT result: {rv}"))
        return out
