"""Secret providers + Vault bootstrap (no live Vault; fake transport)."""

import json

import pytest

from safeguard.config.models import Settings
from safeguard.secrets.provider import (
    EnvSecretProvider,
    SecretError,
    VaultSecretProvider,
    bootstrap_secrets,
)


class FakeVault:
    """Serves KV v2 responses for a set of {path: {field: value}}."""

    def __init__(self, data, *, version=2, status=200):
        self.data = data
        self.version = version
        self.status = status
        self.calls = []

    def request(self, method, url, *, headers=None, timeout=15.0):
        self.calls.append((url, (headers or {}).get("X-Vault-Token")))
        # extract path after /data/ (v2) or /secret/ (v1)
        marker = "/data/" if self.version == 2 else "/secret/"
        path = url.split(marker, 1)[1] if marker in url else url
        if path not in self.data:
            return 404, b"{}"
        fields = self.data[path]
        body = {"data": {"data": fields} if self.version == 2 else fields}
        return self.status, json.dumps(body).encode()


def _settings(raw):
    return Settings(llm_model="m", llm_base_url=None, llm_api_key_env="X", raw=raw)


# -- providers ---------------------------------------------------------------
def test_env_provider_reads_environment():
    assert EnvSecretProvider({"A": "1"}).get("A") == "1"
    assert EnvSecretProvider({}).get("missing") is None


def test_vault_provider_reads_path_and_field_kv2():
    v = VaultSecretProvider("https://vault:8200", "tok",
                            transport=FakeVault({"safeguard/db": {"dsn": "postgres://x"}}))
    assert v.get("safeguard/db#dsn") == "postgres://x"
    assert v.get("safeguard/db#missing") is None


def test_vault_provider_kv1():
    v = VaultSecretProvider("https://vault:8200", "tok", kv_version=1,
                            transport=FakeVault({"ops": {"alice": "tk"}}, version=1))
    assert v.get("ops#alice") == "tk"


def test_vault_ref_must_have_field():
    v = VaultSecretProvider("https://vault:8200", "tok", transport=FakeVault({}))
    with pytest.raises(SecretError, match="path#field"):
        v.get("no-field-here")


def test_vault_requires_addr_and_token():
    with pytest.raises(SecretError):
        VaultSecretProvider("", "tok")
    with pytest.raises(SecretError):
        VaultSecretProvider("https://vault:8200", "")


# -- bootstrap ---------------------------------------------------------------
def test_bootstrap_noop_for_env_provider():
    env = {}
    n = bootstrap_secrets(_settings({"secrets": {"provider": "env"}}), env=env)
    assert n == 0 and env == {}


def test_bootstrap_injects_from_vault():
    fake = FakeVault({
        "safeguard/db": {"dsn": "postgresql://u:p@db/safeguard"},
        "safeguard/operators": {"alice": "alice-token"},
    })
    settings = _settings({"secrets": {
        "provider": "vault",
        "vault": {"inject": {
            "SAFEGUARD_DB_DSN": "safeguard/db#dsn",
            "SAFEGUARD_TOKEN_ALICE": "safeguard/operators#alice"}}}})
    env = {"VAULT_ADDR": "https://vault:8200", "VAULT_TOKEN": "root"}
    n = bootstrap_secrets(settings, transport=fake, env=env)
    assert n == 2
    assert env["SAFEGUARD_DB_DSN"] == "postgresql://u:p@db/safeguard"
    assert env["SAFEGUARD_TOKEN_ALICE"] == "alice-token"
    # the scoped Vault token was presented on every read
    assert all(tok == "root" for _, tok in fake.calls)


def test_bootstrap_fail_closed_on_missing_secret():
    fake = FakeVault({})  # nothing stored -> 404
    settings = _settings({"secrets": {
        "provider": "vault",
        "vault": {"inject": {"SAFEGUARD_DB_DSN": "safeguard/db#dsn"}}}})
    env = {"VAULT_ADDR": "https://vault:8200", "VAULT_TOKEN": "root"}
    with pytest.raises(SecretError, match="no secret"):
        bootstrap_secrets(settings, transport=fake, env=env)


def test_bootstrap_fail_closed_on_missing_vault_token():
    settings = _settings({"secrets": {"provider": "vault", "vault": {}}})
    with pytest.raises(SecretError):
        bootstrap_secrets(settings, env={"VAULT_ADDR": "https://vault:8200"})
