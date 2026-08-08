"""HTTP transport + base for read-only telemetry backends.

The transport is a thin, injectable seam (``request`` → status, body) so a
concrete backend (Wazuh, Elastic, Splunk, …) is fully testable with a fake
transport and never depends on a live SIEM in unit tests. The default
:class:`UrllibTransport` uses only the standard library — no foreign SDK — and
supports optional TLS-verification control for self-signed lab indexers.

Every backend here is **read-only by construction**: it only issues search/read
requests and exposes no write path.
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Optional, Protocol

from safeguard.oracle.models import DetectionEvent
from safeguard.oracle.telemetry import TelemetryBackend


class TelemetryQueryError(RuntimeError):
    pass


class HttpTransport(Protocol):
    def request(self, method: str, url: str, *, headers: Optional[dict] = None,
                body: Optional[bytes] = None, timeout: float = 30.0
                ) -> tuple[int, bytes]: ...


class UrllibTransport:
    """Standard-library HTTP transport. No third-party dependency."""

    def __init__(self, verify_tls: bool = True) -> None:
        self._ctx: Optional[ssl.SSLContext] = None
        if not verify_tls:
            # Self-signed lab indexers only — never disable in production.
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self._ctx = ctx

    def request(self, method: str, url: str, *, headers: Optional[dict] = None,
                body: Optional[bytes] = None, timeout: float = 30.0
                ) -> tuple[int, bytes]:
        req = urllib.request.Request(url, data=body, method=method,
                                     headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self._ctx) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise TelemetryQueryError(f"telemetry request failed: {exc}") from exc


def basic_auth_header(user: str, password: str) -> str:
    raw = f"{user}:{password}".encode()
    return "Basic " + base64.b64encode(raw).decode()


class HttpTelemetryBackend(TelemetryBackend, ABC):
    """Base for HTTP/search-API telemetry backends.

    Subclasses build a search request for one source and map the response to
    :class:`DetectionEvent`s. Credentials come from the environment, never from
    a config file on disk.
    """

    #: the source key this backend answers for (e.g. "wazuh")
    source_key = "generic"
    read_only = True

    def __init__(self, base_url: str, *, transport: Optional[HttpTransport] = None,
                 user_env: Optional[str] = None, pass_env: Optional[str] = None,
                 token_env: Optional[str] = None, verify_tls: bool = True,
                 timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.transport = transport or UrllibTransport(verify_tls=verify_tls)
        self.user_env = user_env
        self.pass_env = pass_env
        self.token_env = token_env
        self.timeout = timeout

    def _auth_headers(self) -> dict:
        if self.token_env and os.environ.get(self.token_env):
            return {"Authorization": f"Bearer {os.environ[self.token_env]}"}
        if self.user_env and self.pass_env:
            user = os.environ.get(self.user_env, "")
            pw = os.environ.get(self.pass_env, "")
            if user:
                return {"Authorization": basic_auth_header(user, pw)}
        return {}

    def _post_json(self, path: str, payload: dict) -> dict:
        url = f"{self.base_url}/{path.lstrip('/')}"
        headers = {"Content-Type": "application/json", **self._auth_headers()}
        status, body = self.transport.request(
            "POST", url, headers=headers,
            body=json.dumps(payload).encode(), timeout=self.timeout)
        if status >= 400:
            raise TelemetryQueryError(
                f"{self.source_key} query HTTP {status}: {body[:200]!r}")
        try:
            return json.loads(body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise TelemetryQueryError(
                f"{self.source_key}: bad response body: {exc}") from exc

    # -- TelemetryBackend ------------------------------------------------
    def query(self, source: str, target: str, start: datetime, end: datetime,
              technique: Optional[str] = None) -> list[DetectionEvent]:
        # A single-source backend only answers for its own source key.
        if source != self.source_key:
            return []
        return self._query(target, start, end, technique)

    @abstractmethod
    def _query(self, target: str, start: datetime, end: datetime,
               technique: Optional[str]) -> list[DetectionEvent]:
        ...

    # -- helpers ---------------------------------------------------------
    @staticmethod
    def normalize_target(target: str) -> str:
        """Reduce a target to a bare host/IP: strip scheme, path, port, CIDR."""
        t = target.strip()
        if "://" in t:
            t = t.split("://", 1)[1]
        t = t.split("/")[0]          # drop path or CIDR mask
        t = t.split("?")[0]
        if t.count(":") == 1:        # host:port (leave IPv6 alone)
            t = t.split(":")[0]
        return t
