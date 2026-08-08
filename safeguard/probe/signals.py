"""Response signal analysis — turn a raw HTTP response into vulnerability signals.

These detectors are the shared "attacker eye" both prober brains use. Each takes
an observed :class:`ProbeResponse` (and, where relevant, the payload that was
sent) and reports whether a specific, evidence-backed signal is present. They are
deliberately conservative: a signal means "there is concrete evidence here worth
recording", not "maybe". Everything a signal reports is grounded in the actual
bytes of the response, so a finding built from one is reproducible.

Signals implemented (the classes signature scanners routinely miss):

* reflected input (reflected-XSS precursor)
* SQL error disclosure and boolean-difference (SQLi)
* verbose stack trace / framework debug disclosure
* weak/forgeable session token (unsigned, decodable structure)
* server-side error triggered by a benign payload
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from typing import Optional

# --- observed response -------------------------------------------------

@dataclass(frozen=True)
class ProbeResponse:
    """The structured view of one web_probe response the reasoner sees."""

    url: str
    method: str
    status_code: Optional[int]
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    hypothesis: str = ""
    # Set when the safety firewall/scope guard denied the probe (no request made).
    blocked: Optional[str] = None

    def header(self, name: str) -> Optional[str]:
        low = name.lower()
        for k, v in self.headers.items():
            if k.lower() == low:
                return v
        return None


@dataclass(frozen=True)
class Signal:
    """A concrete, evidence-backed observation. ``kind`` groups it; ``evidence``
    is the exact substring/decoding that justifies it."""

    kind: str
    detail: str
    evidence: str


# --- detectors ---------------------------------------------------------

_SQL_ERROR_RE = re.compile(
    r"(?i)\b(?:sqlite3?\.OperationalError|SQLSTATE|"
    r"you have an error in your sql syntax|unclosed quotation mark|"
    r"unrecognized token|psycopg2\.|ORA-\d{5}|"
    r"SQLs? to the (?:left|right) of UNION|near \"[^\"]*\": syntax error)\b")

_STACK_TRACE_RE = re.compile(
    r"(?i)Traceback \(most recent call last\)|"
    r"File \"[^\"]+\", line \d+, in |"
    r"Werkzeug Debugger|"
    r"\bat [\w.$]+\([\w.]+\.java:\d+\)|"          # Java stack frame
    r"Exception in thread|\bpanic:|"
    r"stack trace:")


def reflected_input(resp: ProbeResponse, marker: str) -> Optional[Signal]:
    """The exact marker we injected came back verbatim (unescaped) in the body —
    a reflected-XSS precursor. We flag only when the *dangerous* form survives."""
    if not marker or marker not in resp.body:
        return None
    # Only interesting if angle brackets/quotes survived unescaped near the marker.
    idx = resp.body.find(marker)
    window = resp.body[max(0, idx - 40): idx + len(marker) + 40]
    if ("<" in window and ">" in window) or marker.startswith("<"):
        return Signal("reflected-xss",
                      "user input reflected unescaped in the response body",
                      window.strip())
    return None


def sql_error(resp: ProbeResponse) -> Optional[Signal]:
    m = _SQL_ERROR_RE.search(resp.body)
    if m:
        return Signal("sqli-error",
                      "database error surfaced from injected input (SQL injection)",
                      _context(resp.body, m.start()))
    return None


def stack_trace(resp: ProbeResponse) -> Optional[Signal]:
    m = _STACK_TRACE_RE.search(resp.body)
    if m:
        return Signal("debug-disclosure",
                      "server returned a stack trace / debug page (debug mode on)",
                      _context(resp.body, m.start()))
    return None


def server_error(resp: ProbeResponse) -> Optional[Signal]:
    if resp.status_code is not None and 500 <= resp.status_code < 600:
        return Signal("server-error",
                      f"benign payload triggered HTTP {resp.status_code}",
                      resp.header("Server") or str(resp.status_code))
    return None


def weak_session_cookie(resp: ProbeResponse) -> list[Signal]:
    """A Set-Cookie whose value is an unsigned, decodable structure (base64 of
    ``id:user`` / plain ``user=`` / a JWT with alg=none) is forgeable — the
    single highest-value logic bug a scanner never reports."""
    raw = resp.header("Set-Cookie")
    if not raw:
        return []
    out: list[Signal] = []
    for cookie in raw.split(","):
        name_val = cookie.split(";", 1)[0].strip()
        if "=" not in name_val:
            continue
        name, value = name_val.split("=", 1)
        decoded = _b64_decode(value)
        if decoded and _looks_structured(decoded):
            out.append(Signal(
                "weak-session",
                f"session cookie {name!r} is unsigned base64 and decodes to a "
                f"forgeable identity structure",
                f"{value} -> {decoded}"))
        elif _is_alg_none_jwt(value):
            out.append(Signal(
                "weak-session",
                f"session cookie {name!r} is a JWT with alg=none (unsigned, "
                f"forgeable)", value))
    # Cookie hygiene: no HttpOnly/Secure/SameSite compounds the above (XSS theft).
    low = raw.lower()
    if "httponly" not in low:
        out.append(Signal(
            "cookie-flags",
            "session cookie set without HttpOnly (readable by XSS)", raw[:120]))
    return out


# Only an *access-control-intent* hypothesis promotes a 200 to a finding — a bare
# 200 is not a bug. This keeps the heuristic brain (which never sets such a
# hypothesis) from flooding the report; the LLM brain earns the finding by stating
# the access-control intent it is testing.
_ACCESS_INTENT_RE = re.compile(
    r"(?i)\b(?:forg\w+|should not (?:grant|allow|be)|other user|another user|"
    r"unauth\w*|idor|without (?:login|auth|creds)|privilege|escalat\w+|"
    r"bypass|impersonat\w+)\b")


def missing_auth(resp: ProbeResponse) -> Optional[Signal]:
    """A request whose hypothesis explicitly tests access control (forged/other
    identity, unauth access) that nonetheless returned 200 — a broken-access-
    control signal. Requires the intent to be stated, so a plain 200 is never a
    finding."""
    if resp.status_code == 200 and _ACCESS_INTENT_RE.search(resp.hypothesis or ""):
        return Signal("access-control",
                      f"access-control test returned 200: {resp.hypothesis}",
                      resp.header("Set-Cookie") or f"HTTP {resp.status_code}")
    return None


# --- helpers -----------------------------------------------------------

def _context(text: str, at: int, span: int = 120) -> str:
    return text[max(0, at - 20): at + span].strip()


def _b64_decode(value: str) -> Optional[str]:
    v = value.strip()
    if len(v) < 4 or len(v) > 512:
        return None
    pad = v + "=" * (-len(v) % 4)
    try:
        raw = base64.b64decode(pad, validate=True)
    except (ValueError, base64.binascii.Error):  # type: ignore[attr-defined]
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    # Printable and non-trivial.
    if text and all(32 <= ord(c) < 127 or c in "\t" for c in text):
        return text
    return None


def _looks_structured(decoded: str) -> bool:
    """Decoded cookie value that carries an identity claim: ``id:user``,
    ``user=name``, ``{"user": ...}``, ``role|admin`` etc."""
    return bool(re.search(r"[:=|].", decoded)) and any(
        w in decoded.lower() for w in
        ("admin", "user", "role", "guest", "id", "name", "email", "@")
    ) or bool(re.match(r"^\d+[:|]\w+", decoded))


def _is_alg_none_jwt(value: str) -> bool:
    parts = value.split(".")
    if len(parts) not in (2, 3):
        return False
    head = _b64_decode(parts[0])
    return bool(head and '"alg"' in head.replace(" ", "") and
                '"none"' in head.replace(" ", "").lower())


# ProbeResponse convenience used by missing_auth without storing status line.
def _status_line_hint(self: ProbeResponse) -> str:  # pragma: no cover - trivial
    return f"HTTP {self.status_code}"


ProbeResponse.status_line_hint = _status_line_hint  # type: ignore[attr-defined]
