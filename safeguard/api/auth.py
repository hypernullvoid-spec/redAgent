"""Authentication for the control plane.

RBAC answers *"may this operator do X?"* — but only once we know **who** the
caller is. Without authentication, the ``operator`` string is unproven and RBAC
is theatre: anyone could claim to be an admin. This module verifies a bearer
token against a store and resolves it to a :class:`Principal` (identity + role),
which the transport then hands to RBAC.

Secrets never live in config files: the operators config names an env var per
operator; the real token is injected from the environment / sovereign secret
store. Only SHA-256 digests are held in memory, and comparison is constant-time,
so a timing side channel cannot recover a token.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import Optional

from safeguard.safety.exceptions import SafetyViolation
from safeguard.safety.rbac import RBAC, Role


class AuthError(SafetyViolation):
    """Authentication failed — missing, malformed, or unknown token."""


@dataclass(frozen=True)
class Principal:
    operator: str
    role: Role
    #: non-secret, stable id for audit (first 12 hex of the token digest)
    token_id: str


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class Authenticator:
    """Resolves a bearer token to a :class:`Principal`.

    ``entries`` maps a token's SHA-256 digest to (operator, role). Build it from
    config with :meth:`from_operators`, which reads each operator's token from
    its named env var — never from disk.
    """

    def __init__(self, entries: dict[str, tuple[str, Role]]) -> None:
        self._entries = entries

    @classmethod
    def from_operators(cls, operators: dict[str, dict],
                       env: Optional[dict[str, str]] = None) -> "Authenticator":
        """operators: {operator: {"role": str, "token_env": str}}."""
        env = env if env is not None else dict(os.environ)
        entries: dict[str, tuple[str, Role]] = {}
        for operator, cfg in (operators or {}).items():
            token_env = cfg.get("token_env")
            token = env.get(token_env, "") if token_env else ""
            if not token:
                # No token provisioned for this operator → cannot authenticate
                # as them. Skip rather than create an empty-token backdoor.
                continue
            role = Role(str(cfg.get("role", "viewer")))
            entries[_digest(token)] = (operator, role)
        return cls(entries)

    def authenticate(self, presented_token: Optional[str]) -> Principal:
        if not presented_token:
            raise AuthError("missing bearer token")
        presented = _digest(presented_token)
        for digest, (operator, role) in self._entries.items():
            # constant-time compare of digests to avoid a timing side channel
            if hmac.compare_digest(presented, digest):
                return Principal(operator=operator, role=role,
                                 token_id=digest[:12])
        raise AuthError("unknown or invalid token")

    @staticmethod
    def bearer(header_value: Optional[str]) -> Optional[str]:
        """Extract the token from an ``Authorization: Bearer <token>`` header."""
        if not header_value:
            return None
        parts = header_value.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
        return None


def build_access_control(
    operators: dict[str, dict], env: Optional[dict[str, str]] = None,
) -> tuple[Authenticator, RBAC]:
    """Build a consistent (Authenticator, RBAC) pair from one operators config.

    operators: ``{operator: {"role": str, "token_env": str}}`` — the single
    source of truth, so a token always resolves to the same role RBAC enforces.
    """
    authenticator = Authenticator.from_operators(operators, env)
    assignments = {op: Role(str(cfg.get("role", "viewer")))
                   for op, cfg in (operators or {}).items()}
    return authenticator, RBAC(assignments)
