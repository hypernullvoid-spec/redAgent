"""Secret providers + Vault bootstrap.

* :class:`EnvSecretProvider` — reads from the process environment (the default;
  works with K8s Secrets / docker env).
* :class:`VaultSecretProvider` — reads a field from a HashiCorp Vault KV secret
  (``path#field``) over Vault's HTTP API using a token from the environment.
  Standard-library HTTP through an injectable transport, so it is testable with
  no live Vault and carries no foreign SDK.
* :func:`bootstrap_secrets` — when ``secrets.provider: vault`` is configured,
  fetches each mapped secret from Vault and injects it into ``os.environ`` before
  the rest of the app reads its ``*_env`` values. Fail-closed: a misconfigured
  Vault (missing address/token) raises rather than silently starting with no
  secrets.
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.request
from typing import Optional, Protocol

from safeguard.safety.exceptions import SafetyViolation


class SecretError(SafetyViolation):
    """A required secret could not be resolved."""


class SecretProvider(Protocol):
    def get(self, ref: str) -> Optional[str]: ...


class EnvSecretProvider:
    def __init__(self, env: Optional[dict[str, str]] = None) -> None:
        self._env = env if env is not None else os.environ

    def get(self, ref: str) -> Optional[str]:
        return self._env.get(ref)


class HttpTransport(Protocol):
    def request(self, method: str, url: str, *, headers: Optional[dict] = None,
                timeout: float = 15.0) -> tuple[int, bytes]: ...


class UrllibTransport:
    def __init__(self, verify_tls: bool = True) -> None:
        self._ctx: Optional[ssl.SSLContext] = None
        if not verify_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self._ctx = ctx

    def request(self, method: str, url: str, *, headers: Optional[dict] = None,
                timeout: float = 15.0) -> tuple[int, bytes]:
        req = urllib.request.Request(url, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=timeout,
                                        context=self._ctx) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise SecretError(f"vault request failed: {exc}") from exc


class VaultSecretProvider:
    """Reads ``path#field`` from Vault KV (v2 by default)."""

    def __init__(self, addr: str, token: str, *, kv_mount: str = "secret",
                 kv_version: int = 2, transport: Optional[HttpTransport] = None,
                 verify_tls: bool = True) -> None:
        if not addr:
            raise SecretError("vault address is empty")
        if not token:
            raise SecretError("vault token is empty")
        self.addr = addr.rstrip("/")
        self.token = token
        self.kv_mount = kv_mount
        self.kv_version = kv_version
        self.transport = transport or UrllibTransport(verify_tls=verify_tls)

    def _read(self, path: str) -> dict:
        if self.kv_version == 2:
            url = f"{self.addr}/v1/{self.kv_mount}/data/{path}"
        else:
            url = f"{self.addr}/v1/{self.kv_mount}/{path}"
        status, body = self.transport.request(
            "GET", url, headers={"X-Vault-Token": self.token})
        if status == 404:
            return {}
        if status >= 400:
            raise SecretError(f"vault read {path!r} failed ({status})")
        payload = json.loads(body).get("data", {}) or {}
        # KV v2 nests the fields under data.data; KV v1 is flat under data.
        if self.kv_version == 2 and isinstance(payload.get("data"), dict):
            return payload["data"]
        return payload

    def get(self, ref: str) -> Optional[str]:
        path, sep, field = ref.partition("#")
        if not sep:
            raise SecretError(
                f"vault ref {ref!r} must be 'path#field'")
        value = self._read(path).get(field)
        return None if value is None else str(value)


def bootstrap_secrets(settings, *, transport: Optional[HttpTransport] = None,
                      env: Optional[dict[str, str]] = None) -> int:
    """Inject configured Vault secrets into ``env`` (defaults to os.environ).

    Returns the number injected. No-op (returns 0) unless
    ``secrets.provider == 'vault'``. Fail-closed on a misconfigured Vault.
    """
    env = env if env is not None else os.environ
    cfg = (settings.raw.get("secrets", {}) or {})
    if str(cfg.get("provider", "env")).lower() != "vault":
        return 0
    vault_cfg = (cfg.get("vault", {}) or {})
    addr = env.get(str(vault_cfg.get("addr_env", "VAULT_ADDR")), "")
    token = env.get(str(vault_cfg.get("token_env", "VAULT_TOKEN")), "")
    provider = VaultSecretProvider(
        addr, token,
        kv_mount=str(vault_cfg.get("kv_mount", "secret")),
        kv_version=int(vault_cfg.get("kv_version", 2)),
        transport=transport,
        verify_tls=bool(vault_cfg.get("verify_tls", True)),
    )
    injected = 0
    for env_var, ref in (vault_cfg.get("inject", {}) or {}).items():
        value = provider.get(str(ref))
        if value is None:
            raise SecretError(
                f"vault has no secret for {env_var} (ref {ref!r})")
        env[str(env_var)] = value
        injected += 1
    return injected
