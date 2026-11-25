from types import MappingProxyType
from typing import Any

import pytest

from fastapi_fin.security import AuthenticatedPrincipal, InvalidTokenError


def principal(**overrides: object) -> AuthenticatedPrincipal:
    options: dict[str, Any] = {"subject": "s", "issuer": "i", "audience": "api"}
    options.update(overrides)
    return AuthenticatedPrincipal(**options)


@pytest.mark.parametrize(
    ("overrides", "field", "expected"),
    [
        ({"scopes": "a  b"}, "scopes", ("a", "b")),
        ({"scopes": " a\tb\n"}, "scopes", ("a", "b")),
        ({"scopes": ["a", " a ", "b"]}, "scopes", ("a", "b")),
        ({"scopes": None}, "scopes", ()),
        ({"scopes": "   "}, "scopes", ()),
        ({"scopes": []}, "scopes", ()),
        ({"roles": "admin editor"}, "roles", ("admin editor",)),
        ({"roles": ["admin", "admin"]}, "roles", ("admin",)),
        ({"audience": "api"}, "audience", ("api",)),
        ({"audience": ["api", "api", "web"]}, "audience", ("api", "web")),
    ],
)
def test_principal_normalizes_text_collections(
    overrides: dict[str, Any], field: str, expected: tuple[str, ...]
) -> None:
    assert getattr(principal(**overrides), field) == expected


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"subject": "  "}, "subject must be non-empty text"),
        ({"issuer": 1}, "issuer must be non-empty text"),
        ({"audience": ()}, "audience must contain non-empty strings"),
        ({"audience": 5}, "audience must be a string or iterable of strings"),
        ({"scopes": 5}, "scopes must be a string or iterable of strings"),
        ({"roles": ["admin", ""]}, "roles must contain non-empty strings"),
        ({"roles": ["admin", 1]}, "roles must contain non-empty strings"),
        ({"token_id": " "}, "token_id must be non-empty text"),
        ({"claims": ["x"]}, "claims must be a mapping"),
    ],
)
def test_principal_rejects_invalid_values(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(InvalidTokenError, match=message):
        principal(**overrides)


def test_principal_claims_are_a_deep_read_only_snapshot() -> None:
    source: dict[Any, Any] = {"a": {"b": [1, {"c": 2}]}, 3: "x"}
    claims: Any = principal(claims=source).claims

    assert claims["3"] == "x"
    assert isinstance(claims["a"], MappingProxyType)
    assert isinstance(claims["a"]["b"], tuple)
    assert claims["a"]["b"][1]["c"] == 2

    source["a"]["b"].append(99)
    assert len(claims["a"]["b"]) == 2

    with pytest.raises(TypeError):
        claims["new"] = 1
    with pytest.raises(TypeError):
        claims["a"]["new"] = 1


def test_principal_scope_and_role_checks_are_exact_matches() -> None:
    identity = principal(scopes="users:read", roles=["admin"])

    assert identity.has_scope("users:read")
    assert not identity.has_scope("users")
    assert identity.has_role("admin")
    assert not identity.has_role("Admin")
