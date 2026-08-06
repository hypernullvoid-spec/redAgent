"""Secret providers.

Secrets (operator tokens, DB DSN, LLM/SIEM credentials) are referenced by name
throughout the code and resolved from the environment. In production that
environment should be *populated from a secret manager*, not hand-set. This
package provides that seam: an env-backed default and a HashiCorp Vault (KV v2)
provider, plus :func:`bootstrap_secrets` which fetches configured secrets from
Vault into the process environment at startup — so every existing ``*_env``
lookup keeps working unchanged, now sourced from Vault.
"""

from safeguard.secrets.provider import (
    EnvSecretProvider,
    SecretError,
    SecretProvider,
    VaultSecretProvider,
    bootstrap_secrets,
)

__all__ = [
    "SecretProvider",
    "EnvSecretProvider",
    "VaultSecretProvider",
    "SecretError",
    "bootstrap_secrets",
]
