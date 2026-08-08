"""Authenticator + access-control factory (no HTTP dependency)."""

import pytest

from safeguard.api.auth import AuthError, Authenticator, build_access_control
from safeguard.safety.rbac import Action, Role

_OPS = {
    "alice": {"role": "admin", "token_env": "T_ALICE"},
    "dave": {"role": "viewer", "token_env": "T_DAVE"},
    "ghost": {"role": "operator", "token_env": "T_GHOST"},  # no token provisioned
}
_ENV = {"T_ALICE": "alice-secret", "T_DAVE": "dave-secret"}  # ghost has none


def test_authenticate_resolves_operator_and_role():
    auth = Authenticator.from_operators(_OPS, _ENV)
    p = auth.authenticate("alice-secret")
    assert p.operator == "alice" and p.role is Role.ADMIN
    assert len(p.token_id) == 12  # non-secret audit id


def test_missing_and_invalid_tokens_rejected():
    auth = Authenticator.from_operators(_OPS, _ENV)
    with pytest.raises(AuthError, match="missing"):
        auth.authenticate(None)
    with pytest.raises(AuthError, match="unknown or invalid"):
        auth.authenticate("wrong")


def test_operator_without_provisioned_token_cannot_auth():
    # ghost has a role but no token env value -> no way to authenticate as ghost
    auth = Authenticator.from_operators(_OPS, _ENV)
    with pytest.raises(AuthError):
        auth.authenticate("")  # empty never matches


def test_bearer_header_parsing():
    assert Authenticator.bearer("Bearer abc123") == "abc123"
    assert Authenticator.bearer("bearer  xy ") == "xy"
    assert Authenticator.bearer("Basic abc") is None
    assert Authenticator.bearer(None) is None


def test_build_access_control_is_consistent():
    auth, rbac = build_access_control(_OPS, _ENV)
    # token -> operator (authn) and operator -> role (rbac) agree
    p = auth.authenticate("dave-secret")
    assert p.role is Role.VIEWER
    assert rbac.can("dave", Action.QUERY) is True
    assert rbac.can("dave", Action.START) is False
    assert rbac.can("alice", Action.START) is True
