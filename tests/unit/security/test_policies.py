from typing import Any

import pytest

from fastapi_fin.errors import DefinitionError
from fastapi_fin.security import (
    AuthenticatedPrincipal,
    AuthorizationError,
    InsufficientScopeError,
    PrincipalPolicy,
    require_roles,
    require_scopes,
)


def granted(scopes: tuple[str, ...] = (), roles: tuple[str, ...] = ()) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        subject="s", issuer="i", audience="api", scopes=scopes, roles=roles
    )


@pytest.mark.parametrize(
    ("policy", "identity", "allowed", "error"),
    [
        (require_scopes("a"), granted(scopes=("a", "b")), True, None),
        (require_scopes("a", "b"), granted(scopes=("a",)), False, InsufficientScopeError),
        (require_scopes("users"), granted(scopes=("users:read",)), False, InsufficientScopeError),
        (require_roles("x", "y"), granted(roles=("x",)), False, AuthorizationError),
        (require_roles("x", "y"), granted(roles=("y", "x")), True, None),
        (require_roles("x", "y", all_roles=False), granted(roles=("y",)), True, None),
        (require_roles("x", "y", all_roles=False), granted(), False, AuthorizationError),
        (PrincipalPolicy(), granted(), True, None),
        (
            PrincipalPolicy(scopes=("a",), roles=("x",)),
            granted(),
            False,
            InsufficientScopeError,
        ),
    ],
)
def test_policy_decisions(
    policy: PrincipalPolicy,
    identity: AuthenticatedPrincipal,
    allowed: bool,
    error: type[AuthorizationError] | None,
) -> None:
    assert policy.allows(identity) is allowed
    if error is None:
        policy.enforce(identity)
        return
    with pytest.raises(AuthorizationError) as raised:
        policy.enforce(identity)
    assert type(raised.value) is error


def test_insufficient_scope_error_lists_only_the_missing_scopes() -> None:
    policy = PrincipalPolicy(scopes=("a", "b", "c"))

    with pytest.raises(InsufficientScopeError) as raised:
        policy.enforce(granted(scopes=("b",)))

    assert raised.value.required_scopes == ("a", "c")
    assert str(raised.value) == "insufficient scope"


def test_policy_rejects_something_that_is_not_a_principal() -> None:
    bad: Any = object()
    policy = require_scopes("a")

    assert policy.allows(bad) is False
    with pytest.raises(AuthorizationError, match="authenticated principal is required") as raised:
        policy.enforce(bad)
    assert type(raised.value) is AuthorizationError


def test_policy_requirements_are_stripped_and_deduplicated() -> None:
    assert require_scopes(" a ", "a", "b").scopes == ("a", "b")
    assert require_roles("x", " x ").roles == ("x",)


def test_policy_rejects_non_bool_all_roles() -> None:
    options: dict[str, Any] = {"all_roles": "yes"}

    with pytest.raises(DefinitionError, match="all_roles must be bool"):
        PrincipalPolicy(**options)
