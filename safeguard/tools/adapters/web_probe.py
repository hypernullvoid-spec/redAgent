"""web_probe — a governed, general HTTP request the reasoner composes itself.

This is the primitive that lets the LLM reason like an attacker: it can craft an
arbitrary request (method, path, query, headers, body) to test a hypothesis the
fixed scanners can't express — "is this session cookie forgeable?", "does object
5 leak to user 3?", "does this param reflect unescaped?". It is deliberately
``active-validate`` (approval-gated) and non-destructive: the request is realised
as a ``curl`` argv and every gate in the safety pipeline still applies —

    scope guard → window → approval → forbidden-flag validate → PROFILE guard →
    HTTP firewall → rate limit → sandbox run → parse → audit

Two independent barriers keep it safe:

* :class:`~safeguard.safety.http_policy.HttpRequestPolicy` — the request firewall
  (method allowlist, destructive-payload deny, scheme, size caps), re-derived
  from the actual argv here so validation is on exactly what will run.
* curl flag denylist — no ``-o``/``-O``/``-T``/``--config``/``@file`` forms, so
  the command cannot be turned into a file write/read or upload.

``parse`` returns the response as structured ``detail`` (status, headers, a
truncated body); it does **not** decide findings — the reasoner does, from the
observed evidence. Raw output is captured as evidence by the pipeline.
"""

from __future__ import annotations

from typing import Optional

from safeguard.safety.exceptions import ForbiddenFlag
from safeguard.safety.http_policy import (
    DEFAULT_ALLOWED_METHODS,
    HttpRequestPolicy,
    HttpRequestSpec,
)
from safeguard.tools.adapter import ToolAdapter, ToolInvocation
from safeguard.tools.runner import CommandResult
from safeguard.tools.schema import ToolResult, ToolStatus

# curl flags that would let a "request" read/write local files, upload, or load
# an attacker-controlled config — none are needed to probe and all are denied.
_DENY_CURL_FLAGS = {
    "-o", "-O", "--output", "--output-dir", "-T", "--upload-file",
    "-K", "--config", "-d", "--data", "--data-binary", "--data-urlencode",
    "-F", "--form", "--trace", "--trace-ascii", "-L", "--location",
}
# curl user-agent that identifies probe traffic in the target's logs (so a
# defender can always attribute it to the engagement).
_UA = "SafeguardProbe/1.0 (+authorised-red-team-validation)"


class WebProbeAdapter(ToolAdapter):
    """Realises one :class:`HttpRequestSpec` as a hardened ``curl`` invocation."""

    default_image = "validate-runner"

    def __init__(self, spec) -> None:  # ToolSpec
        super().__init__(spec)
        methods = spec.extra.get("allowed_methods") if spec.extra else None
        self.policy = HttpRequestPolicy(
            allowed_methods=tuple(methods) if methods else DEFAULT_ALLOWED_METHODS)

    # -- command construction -------------------------------------------
    def build_command(self, invocation: ToolInvocation) -> list[str]:
        req = self._spec_from_invocation(invocation)
        cmd = ["curl", "-sS", "-i", "--max-time", "15",
               "--max-filesize", "1000000", "-A", _UA,
               "-X", req.method.upper(), *self.spec.default_flags]
        for key, value in req.headers.items():
            cmd += ["-H", f"{key}: {value}"]
        if req.body is not None:
            # --data-raw does NOT interpret a leading '@' as a file, unlike -d.
            cmd += ["--data-raw", req.body]
        cmd.append(req.url)
        return cmd

    def validate(self, command: list[str]) -> None:
        super().validate(command)  # per-tool forbidden_flags from tools.yaml
        if not command or command[0] != "curl":
            raise ForbiddenFlag("web_probe: command must invoke curl")
        for token in command:
            head = token.split("=", 1)[0]
            if token in _DENY_CURL_FLAGS or head in _DENY_CURL_FLAGS:
                raise ForbiddenFlag(
                    f"web_probe: curl flag {token!r} is not permitted")
        # Re-derive the request from the argv and run the firewall on exactly
        # what will execute (defence in depth over invocation params).
        self.policy.check(self._spec_from_command(command))

    # -- response parsing ------------------------------------------------
    def parse(self, invocation: ToolInvocation, result: CommandResult) -> ToolResult:
        if result.timed_out:
            return ToolResult(tool=self.name, status=ToolStatus.ERROR,
                              target=invocation.target, exit_code=result.exit_code,
                              error="web_probe timed out")
        status_line, headers, body = _split_http(result.stdout)
        code = _status_code(status_line)
        detail = {
            "request": {
                "method": (invocation.params.get("method") or "GET").upper(),
                "url": invocation.target,
                "hypothesis": invocation.params.get("hypothesis", ""),
            },
            "status_line": status_line,
            "status_code": code,
            "headers": headers,
            "body": body[:8000],
            "body_len": len(body),
        }
        # A transport failure (curl non-zero, no HTTP status) is an error; any
        # HTTP response — including 4xx/5xx, which are the interesting ones — is OK.
        if code is None and result.exit_code not in (0, None):
            return ToolResult(tool=self.name, status=ToolStatus.ERROR,
                              target=invocation.target, exit_code=result.exit_code,
                              error=(result.stderr or "no HTTP response").strip(),
                              detail=detail)
        return ToolResult(tool=self.name, status=ToolStatus.OK,
                          target=invocation.target, exit_code=result.exit_code,
                          detail=detail)

    # -- helpers ---------------------------------------------------------
    def _spec_from_invocation(self, inv: ToolInvocation) -> HttpRequestSpec:
        p = inv.params or {}
        return HttpRequestSpec(
            url=inv.target,
            method=str(p.get("method", "GET")),
            headers=dict(p.get("headers") or {}),
            body=p.get("body"),
            hypothesis=str(p.get("hypothesis", "")),
        )

    @staticmethod
    def _spec_from_command(command: list[str]) -> HttpRequestSpec:
        method, body, url = "GET", None, ""
        headers: dict[str, str] = {}
        i = 0
        while i < len(command):
            tok = command[i]
            if tok == "-X" and i + 1 < len(command):
                method = command[i + 1]
                i += 2
                continue
            if tok == "-H" and i + 1 < len(command):
                raw = command[i + 1]
                if ": " in raw:
                    k, v = raw.split(": ", 1)
                    headers[k] = v
                i += 2
                continue
            if tok == "--data-raw" and i + 1 < len(command):
                body = command[i + 1]
                i += 2
                continue
            i += 1
        # The URL is the trailing non-flag token.
        for tok in reversed(command):
            if "://" in tok:
                url = tok
                break
        return HttpRequestSpec(url=url, method=method, headers=headers, body=body)


def _split_http(raw: str) -> tuple[str, dict[str, str], str]:
    """Split a ``curl -i`` response into (status line, headers, body)."""
    if not raw:
        return "", {}, ""
    text = raw.replace("\r\n", "\n")
    head, _, body = text.partition("\n\n")
    lines = head.split("\n")
    status_line = lines[0].strip() if lines else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return status_line, headers, body


def _status_code(status_line: str) -> Optional[int]:
    parts = status_line.split()
    if len(parts) >= 2 and parts[0].upper().startswith("HTTP"):
        try:
            return int(parts[1])
        except ValueError:
            return None
    return None
