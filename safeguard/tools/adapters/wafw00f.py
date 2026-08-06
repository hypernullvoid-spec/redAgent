"""wafw00f adapter — WAF fingerprinting (non-destructive, active-recon).

Sends a small number of benign probes and observes the responses to identify a
Web Application Firewall in front of the target. Purely observational: no attack
payloads, no state change. The result is an informational finding recording
which WAF (if any) protects the app — useful context for interpreting other scan
results (e.g. a WAF may explain blocked/limited detections).
"""

from __future__ import annotations

import re

from safeguard.tools.adapter import ToolAdapter, ToolInvocation
from safeguard.tools.runner import CommandResult
from safeguard.tools.schema import Finding, Severity, ToolResult, ToolStatus

_BEHIND = re.compile(r"is behind\s+(.+?)\s+WAF", re.IGNORECASE)
_GENERIC = re.compile(r"seems to be behind a WAF", re.IGNORECASE)
_NONE = re.compile(r"No WAF detected", re.IGNORECASE)


class Wafw00fAdapter(ToolAdapter):
    default_image = "scan-runner"

    def build_command(self, invocation: ToolInvocation) -> list[str]:
        cmd = ["wafw00f", *self.spec.default_flags]
        for flag in invocation.extra_flags:
            cmd.append(flag)
        cmd.append(invocation.target)
        return cmd

    def parse(self, invocation: ToolInvocation, result: CommandResult) -> ToolResult:
        if result.timed_out:
            return ToolResult(tool=self.name, status=ToolStatus.ERROR,
                              target=invocation.target, exit_code=result.exit_code,
                              error="wafw00f timed out")
        out = result.stdout
        findings: list[Finding] = []
        m = _BEHIND.search(out)
        if m:
            # wafw00f formats as "<WAF> (<Vendor Inc.>)"; keep just the WAF name.
            waf = re.sub(r"\s*\([^)]*\)\s*$", "", m.group(1)).strip()
            findings.append(Finding(
                title=f"WAF present: {waf}", asset_ref=invocation.target,
                source_tool=self.name, severity=Severity.INFO,
                description=f"A web application firewall ({waf}) was fingerprinted "
                            "in front of the target.",
                raw={"waf": waf}))
        elif _GENERIC.search(out):
            findings.append(Finding(
                title="WAF present (generic)", asset_ref=invocation.target,
                source_tool=self.name, severity=Severity.INFO,
                description="A WAF was detected generically (vendor not fingerprinted)."))
        elif _NONE.search(out):
            findings.append(Finding(
                title="No WAF detected", asset_ref=invocation.target,
                source_tool=self.name, severity=Severity.INFO,
                description="No web application firewall was detected in front of "
                            "the target; requests appear to reach the app directly."))
        status = ToolStatus.OK if findings else ToolStatus.NO_RESULTS
        return ToolResult(tool=self.name, status=status, target=invocation.target,
                          exit_code=result.exit_code, findings=findings)
