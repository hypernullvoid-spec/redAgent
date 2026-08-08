"""Non-destructive HTTP request firewall.

The reasoning prober (``safeguard.probe``) lets the LLM *compose its own* HTTP
requests — the capability a fixed-adapter menu cannot express, and the reason it
can find logic/auth/IDOR/chaining bugs a signature scanner misses. Freedom to
compose is exactly what makes it dangerous, so every composed request passes
through this firewall **before** it is turned into a command and run. Safety is
enforced here, per request, in code the model cannot reach — not by trusting the
model to stay benign.

The dividing line is the *effect class*, not who composed the request:

* **read / probe / confirm** — allowed. Sending a request and reasoning about the
  response is how a human tester (and a real attacker) finds logic flaws.
  Read-only injection *detection* (``' OR '1'='1``, ``UNION SELECT``, a boolean
  pair) is non-destructive and permitted.
* **write / delete / persist / exfiltrate** — denied. Mutating methods, and
  payloads whose intent is to drop/alter data, spawn a shell, or write files.

Guarantees (all fail-closed):

1. **Method allowlist** — default {GET, HEAD, OPTIONS, POST}; PUT/DELETE/PATCH/
   TRACE/CONNECT are always denied. (POST is needed for auth/session tests; it is
   not destructive by verb, only by effect — hence the payload guard below.)
2. **Destructive-payload guard** — the URL, body and headers are scanned for
   data-mutating SQL (``DROP``/``DELETE FROM``/``INSERT``/``UPDATE … SET``/
   ``TRUNCATE``), OS-command/shell tokens, and the global
   :data:`~safeguard.safety.profile.DESTRUCTIVE_TOKENS` denylist.
3. **Scheme** — only ``http``/``https``.
4. **Size ceilings** — URL, header count, and body length are bounded so a probe
   cannot be turned into a flood or a large upload.

Residual risk this firewall does NOT eliminate (documented on purpose):
a badly-designed app can mutate state on a permitted verb (``GET
/item/delete?id=5``) or a benign-looking POST. Method+payload filtering cannot
know an endpoint's side effects. Mitigations live above this layer: prefer a
staging/clone target, the ROE scope guard, per-target rate limits, and immutable
audit of every request. This is a strong bound, not a proof of no side effects.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from safeguard.safety.exceptions import HttpPolicyViolation
from safeguard.safety.profile import DESTRUCTIVE_TOKENS

# Always-safe (idempotent / read) verbs plus POST, which auth and session tests
# require. Everything else (PUT/DELETE/PATCH/TRACE/CONNECT) is denied.
DEFAULT_ALLOWED_METHODS = ("GET", "HEAD", "OPTIONS", "POST")

# Data-mutating / code-exec intent in a payload. These are matched
# case-insensitively against the decoded URL + body + header values. Read-only
# injection *detection* (UNION SELECT, boolean tautologies) is intentionally NOT
# here — confirming a vuln non-destructively is the whole point.
_DESTRUCTIVE_PAYLOAD_RE = re.compile(
    r"""(?ix)
    \b(?:drop|truncate|alter)\s+(?:table|database|schema)\b
    | \bdelete\s+from\b
    | \binsert\s+into\b
    | \bupdate\s+[^\s]+\s+set\b
    | \b(?:grant|revoke)\s+
    | \bxp_cmdshell\b
    | \binto\s+(?:out|dump)file\b            # SQL file write
    | \bload_file\s*\(
    | ;\s*(?:rm|del|shutdown|reboot|mkfs|dd)\b
    | \$\(|\bexec\s*\(|\bsystem\s*\(         # command substitution / exec
    | \b(?:wget|curl)\s+http                  # pull a second-stage payload
    """,
)

_MAX_URL = 2048
_MAX_BODY = 8192
_MAX_HEADERS = 30


@dataclass(frozen=True)
class HttpRequestSpec:
    """A single, not-yet-sent HTTP request the prober wants to make.

    ``hypothesis`` records *why* the reasoner is sending this — it is carried
    into the audit log and evidence so every probe is explainable."""

    url: str
    method: str = "GET"
    headers: dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None
    hypothesis: str = ""


class HttpRequestPolicy:
    """The request firewall. ``check`` raises :class:`HttpPolicyViolation` on any
    disallowed request; a clean return means every guarantee above holds."""

    def __init__(
        self,
        *,
        allowed_methods: tuple[str, ...] = DEFAULT_ALLOWED_METHODS,
        max_url: int = _MAX_URL,
        max_body: int = _MAX_BODY,
        max_headers: int = _MAX_HEADERS,
    ) -> None:
        self.allowed_methods = frozenset(m.upper() for m in allowed_methods)
        self.max_url = max_url
        self.max_body = max_body
        self.max_headers = max_headers

    def check(self, spec: HttpRequestSpec) -> None:
        method = (spec.method or "GET").upper()
        if method not in self.allowed_methods:
            raise HttpPolicyViolation(
                f"method {method!r} is not in the non-destructive allowlist "
                f"{sorted(self.allowed_methods)}")

        url = spec.url or ""
        scheme = url.split("://", 1)[0].lower() if "://" in url else ""
        if scheme not in ("http", "https"):
            raise HttpPolicyViolation(
                f"scheme {scheme or '(none)'!r} not permitted; use http/https")
        if len(url) > self.max_url:
            raise HttpPolicyViolation(
                f"URL length {len(url)} exceeds ceiling {self.max_url}")

        if len(spec.headers) > self.max_headers:
            raise HttpPolicyViolation(
                f"{len(spec.headers)} headers exceeds ceiling {self.max_headers}")
        if spec.body is not None and len(spec.body) > self.max_body:
            raise HttpPolicyViolation(
                f"body length {len(spec.body)} exceeds ceiling {self.max_body}")

        # Destructive-intent scan over everything the request carries.
        haystacks = [url, spec.body or ""]
        haystacks += [f"{k}: {v}" for k, v in spec.headers.items()]
        blob = "\n".join(haystacks)
        if _DESTRUCTIVE_PAYLOAD_RE.search(blob):
            raise HttpPolicyViolation(
                "request carries a data-mutating / code-exec payload; "
                "the non-destructive profile permits detection, not mutation")
        # Global destructive-token denylist (shared with the profile guard), so a
        # probe cannot smuggle in a token banned everywhere else.
        low = blob.lower()
        for tok in DESTRUCTIVE_TOKENS:
            if tok in low:
                raise HttpPolicyViolation(
                    f"request carries globally-forbidden token {tok!r}")
