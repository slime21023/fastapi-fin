from datetime import UTC, datetime, timedelta
import sys
from typing import Any

import jwt
import pytest

from fastapi_fin.errors import DefinitionError
from fastapi_fin.security import (
    AuthenticatedPrincipal,
    AuthorizationError,
    InsufficientScopeError,
    InvalidTokenError,
    JwtIssuer,
    JwtKeySet,
    JwtVerifier,
    SecurityDependencyError,
    require_roles,
    require_scopes,
)

KEY = "k" * 32
ISSUER_URL = "https://issuer.example"
AUDIENCE = "api"
ISSUER_DEFAULTS: dict[str, Any] = {
    "key": KEY,
    "algorithm": "HS256",
    "issuer": ISSUER_URL,
    "audience": AUDIENCE,
}
VERIFIER_DEFAULTS: dict[str, Any] = {
    "key": KEY,
    "algorithms": ("HS256",),
    "issuer": ISSUER_URL,
    "audience": AUDIENCE,
}


def issuer(**overrides: Any) -> JwtIssuer:
    return JwtIssuer(**ISSUER_DEFAULTS | overrides)


def verifier(**overrides: Any) -> JwtVerifier:
    return JwtVerifier(**VERIFIER_DEFAULTS | overrides)


def issuer_and_verify(
    subject: str,
    *,
    scopes: tuple[str, ...] = (),
    roles: tuple[str, ...] = (),
) -> AuthenticatedPrincipal:
    return verifier().authenticate(issuer().issue(subject, scopes=scopes, roles=roles))


def test_jwt_issue_and_verify_builds_immutable_principal() -> None:
    token = issuer().issue("user-1", scopes=("users:read",), roles=("admin",))

    principal = verifier().authenticate(token)

    assert principal == AuthenticatedPrincipal(
        subject="user-1",
        issuer=ISSUER_URL,
        audience=(AUDIENCE,),
        scopes=("users:read",),
        roles=("admin",),
        token_id=principal.token_id,
        token_type="at+jwt",
        claims=principal.claims,
    )
    assert principal.has_scope("users:read")
    assert principal.has_role("admin")
    with pytest.raises(AttributeError):
        setattr(principal, "subject", "other")  # noqa: B010


@pytest.mark.parametrize(
    "overrides",
    [
        {"algorithms": ("RS256",)},
        {"issuer": "https://other.example"},
        {"audience": "other-api"},
        {"expected_type": "custom+jwt"},
    ],
    ids=["algorithm", "issuer", "audience", "type"],
)
def test_verifier_rejects_token_outside_trusted_settings(overrides: dict[str, Any]) -> None:
    token = issuer().issue("user-1")

    with pytest.raises(InvalidTokenError):
        verifier(**overrides).authenticate(token)


def test_verifier_requires_jti() -> None:
    now = datetime.now(UTC)
    claims = {
        "iss": ISSUER_URL,
        "sub": "user-1",
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + timedelta(minutes=5),
    }
    token = jwt.encode(claims, KEY, algorithm="HS256", headers={"typ": "at+jwt"})

    with pytest.raises(InvalidTokenError):
        verifier().authenticate(token)


def test_verifier_resolves_rotating_keys_by_kid() -> None:
    rotating_verifier = verifier(key=None, key_resolver=JwtKeySet(keys={"current": KEY}))
    token = issuer(key_id="current").issue("user-1")

    assert rotating_verifier.authenticate(token).subject == "user-1"


def test_key_set_resolves_only_trusted_key_ids() -> None:
    key_set = JwtKeySet(keys={"current": KEY})

    assert key_set({"kid": "current"}) == KEY
    with pytest.raises(InvalidTokenError):
        key_set({"kid": "unknown"})


def test_policies_enforce_scopes_and_roles() -> None:
    principal = issuer_and_verify("user-1", scopes=("users:read",), roles=("admin",))

    require_scopes("users:read").enforce(principal)
    require_roles("admin").enforce(principal)
    with pytest.raises(InsufficientScopeError):
        require_scopes("users:write").enforce(principal)
    with pytest.raises(AuthorizationError, match="not allowed"):
        require_roles("operator").enforce(principal)


@pytest.mark.parametrize(
    "overrides",
    [
        {"algorithms": 123},
        {"audience": 123},
        {"issuer": 123},
        {"expected_type": 123},
    ],
    ids=["algorithms", "audience", "issuer", "expected_type"],
)
def test_verifier_rejects_malformed_definition_values(overrides: dict[str, Any]) -> None:
    with pytest.raises(DefinitionError):
        verifier(**overrides)


def test_policy_rejects_malformed_requirements_at_definition_time() -> None:
    malformed_roles: Any = (123,)

    with pytest.raises(DefinitionError):
        require_scopes("")
    with pytest.raises(DefinitionError):
        require_roles(*malformed_roles)


def test_policy_rejects_blank_name() -> None:
    with pytest.raises(DefinitionError, match="policy name must be non-empty text"):
        require_scopes("users:read", name="  ")


def test_issuer_normalizes_single_string_scopes_and_roles() -> None:
    token = issuer().issue("user-1", scopes="users:read", roles="admin", token_id="token-1")

    principal = verifier().authenticate(token)

    assert principal.scopes == ("users:read",)
    assert principal.roles == ("admin",)
    assert principal.token_id == "token-1"


def test_issuer_rejects_empty_token_id_and_shared_claim_names() -> None:
    with pytest.raises(DefinitionError):
        issuer().issue("user-1", token_id="")
    with pytest.raises(DefinitionError):
        issuer(scope_claim="roles", roles_claim="roles")


def test_issuer_rejects_a_non_datetime_now_with_a_definition_error() -> None:
    not_a_datetime: Any = "yesterday"

    with pytest.raises(DefinitionError, match="now must be a datetime"):
        issuer().issue("user-1", now=not_a_datetime)


def test_reserved_claim_error_names_the_offending_option() -> None:
    with pytest.raises(DefinitionError, match="scope_claim cannot override a registered"):
        issuer(scope_claim="sub")


def test_jwt_operations_report_a_missing_pyjwt_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    token = issuer().issue("u")
    monkeypatch.setitem(sys.modules, "jwt", None)

    with pytest.raises(SecurityDependencyError, match=r"fastapi-fin\[security\]"):
        issuer().issue("u")
    with pytest.raises(SecurityDependencyError, match=r"fastapi-fin\[security\]"):
        verifier().authenticate(token)


@pytest.mark.parametrize(
    ("build", "options"),
    [
        (verifier, {"algorithms": ("none",)}),
        (verifier, {"algorithms": ("HS256", "NoNe")}),
        (issuer, {"algorithm": "None"}),
    ],
    ids=["verifier-none", "verifier-mixed-case", "issuer-none"],
)
def test_unsecured_algorithm_is_rejected(build: Any, options: dict[str, Any]) -> None:
    with pytest.raises(DefinitionError, match="unsecured algorithm"):
        build(**options)


@pytest.mark.parametrize(
    ("keys", "message"),
    [
        ({}, "non-empty key IDs"),
        ({" ": "k"}, "non-empty key IDs"),
        ({1: "k"}, "non-empty key IDs"),
        ({"a": "k", " a ": "k2"}, "duplicate normalized key IDs"),
    ],
)
def test_key_set_rejects_invalid_definitions(keys: dict[Any, Any], message: str) -> None:
    options: dict[str, Any] = {"keys": keys}

    with pytest.raises(DefinitionError, match=message):
        JwtKeySet(**options)


@pytest.mark.parametrize(
    ("header", "message"),
    [
        ({}, "JWT key ID is required"),
        ({"kid": " "}, "JWT key ID is required"),
        ({"kid": 1}, "JWT key ID is required"),
        ({"kid": "zz"}, "JWT key is not trusted"),
    ],
)
def test_key_set_requires_a_usable_key_id(header: dict[str, object], message: str) -> None:
    with pytest.raises(InvalidTokenError, match=message):
        JwtKeySet(keys={"a": "k"})(header)


@pytest.mark.parametrize("value", [timedelta(0), timedelta(seconds=-1), 60])
def test_issuer_rejects_non_positive_lifetime(value: object) -> None:
    lifetime: Any = value

    with pytest.raises(DefinitionError, match="JWT lifetime must be positive"):
        issuer(lifetime=lifetime)


@pytest.mark.parametrize("value", [-1, True, "5"])
def test_verifier_rejects_invalid_leeway(value: object) -> None:
    with pytest.raises(DefinitionError, match="non-negative number"):
        verifier(leeway=value)


@pytest.mark.parametrize(
    "options",
    [{"key_resolver": lambda _header: KEY}, {"key": None}],
    ids=["both", "neither"],
)
def test_verifier_requires_exactly_one_key_source(options: dict[str, Any]) -> None:
    with pytest.raises(DefinitionError, match="exactly one key or key_resolver"):
        verifier(**options)


@pytest.mark.parametrize("value", ["", "   ", None, 5])
def test_verifier_rejects_a_blank_or_non_text_token(value: object) -> None:
    token: Any = value

    with pytest.raises(InvalidTokenError, match="JWT token is required"):
        verifier().authenticate(token)


def test_verifier_rejects_a_token_signed_with_another_key() -> None:
    token = issuer(key="z" * 32).issue("u")

    with pytest.raises(InvalidTokenError, match="JWT validation failed"):
        verifier().authenticate(token)


def test_leeway_accepts_a_recently_expired_token() -> None:
    expired_ten_seconds_ago = datetime.now(UTC) - timedelta(minutes=15, seconds=10)
    token = issuer().issue("u", now=expired_ten_seconds_ago)

    with pytest.raises(InvalidTokenError, match="JWT validation failed"):
        verifier().authenticate(token)
    assert verifier(leeway=30).authenticate(token).subject == "u"


def test_naive_issue_time_is_treated_as_utc() -> None:
    naive = issuer().issue("u", now=datetime(2020, 1, 1))
    aware = issuer().issue("u", now=datetime(2020, 1, 1, tzinfo=UTC))
    expected_iat = int(datetime(2020, 1, 1, tzinfo=UTC).timestamp())

    for token in (naive, aware):
        claims = jwt.decode(token, options={"verify_signature": False})
        assert claims["iat"] == expected_iat
        assert claims["exp"] - claims["iat"] == 900
    with pytest.raises(InvalidTokenError, match="JWT validation failed"):
        verifier().authenticate(naive)


def test_additional_claims_are_signed_and_exposed() -> None:
    token = issuer().issue("u", additional_claims={"tenant": "acme", "flags": ["a", "b"]})

    claims: Any = verifier().authenticate(token).claims

    assert claims["tenant"] == "acme"
    assert claims["flags"] == ("a", "b")


@pytest.mark.parametrize(
    "name", ["iss", "sub", "aud", "iat", "exp", "jti", "scope", "roles", "kid"]
)
def test_additional_claims_cannot_override_reserved_names(name: str) -> None:
    with pytest.raises(DefinitionError, match="cannot override reserved JWT claims"):
        issuer().issue("u", additional_claims={name: "x"})


def test_additional_claims_cannot_override_a_custom_scope_claim() -> None:
    with pytest.raises(DefinitionError, match="cannot override reserved JWT claims"):
        issuer(scope_claim="permissions").issue("u", additional_claims={"permissions": "x"})


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (["a"], "must be a mapping"),
        ({"": 1}, "keys must be non-empty strings"),
        ({1: "x"}, "keys must be non-empty strings"),
    ],
)
def test_additional_claims_must_be_a_mapping_with_text_keys(value: object, message: str) -> None:
    claims: Any = value

    with pytest.raises(DefinitionError, match=message):
        issuer().issue("u", additional_claims=claims)
