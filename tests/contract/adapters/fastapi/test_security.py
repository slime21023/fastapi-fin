from typing import Annotated, Any, cast

from dishka import Provider, Scope, provide
from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from fastapi_fin.adapters import FastAPIIntegration, FastAPISecurity
from fastapi_fin.errors import AdapterError, AssemblyError
from fastapi_fin.modules import FinComposition, Module
from fastapi_fin.security import (
    AuthenticatedPrincipal,
    JwtIssuer,
    JwtVerifier,
    TokenAuthenticator,
    require_roles,
)

KEY = "k" * 32


class AuthProvider(Provider):
    @provide(scope=Scope.APP)
    def verifier(self) -> TokenAuthenticator:
        return JwtVerifier(
            key=KEY,
            algorithms=("HS256",),
            issuer="https://issuer.example",
            audience="api",
        )


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def build_security() -> tuple[JwtIssuer, FastAPISecurity, FastAPI]:
    issuer = JwtIssuer(
        key=KEY,
        algorithm="HS256",
        issuer="https://issuer.example",
        audience="api",
    )
    composition = FinComposition(
        modules=(Module("auth", providers=(AuthProvider(),), exports=(TokenAuthenticator,)),),
    )
    security = FastAPISecurity(
        token_url="/token",  # noqa: S106 — endpoint path, not a credential.
        scopes={"users:read": "Read users"},
    )
    return issuer, security, FastAPI(lifespan=FastAPIIntegration(composition).lifespan)


def test_fastapi_security_authenticates_bearer_and_documents_scopes() -> None:
    issuer, security, app = build_security()

    @app.get("/me")
    def read_me(
        principal: Annotated[
            AuthenticatedPrincipal,
            security.principal("users:read"),
        ],
    ) -> dict[str, str]:
        return {"subject": principal.subject}

    token = issuer.issue("user-1", scopes=("users:read",))

    with TestClient(app) as client:
        missing = client.get("/me")
        invalid = client.get("/me", headers=bearer("invalid"))
        valid = client.get("/me", headers=bearer(token))

    assert missing.status_code == 401
    assert missing.headers["www-authenticate"] == "Bearer"
    assert invalid.status_code == 401
    assert valid.status_code == 200
    assert valid.json() == {"subject": "user-1"}
    operation = app.openapi()["paths"]["/me"]["get"]
    assert operation["security"] == [{"OAuth2PasswordBearer": ["users:read"]}]


def test_fastapi_security_rejects_insufficient_scope_with_403() -> None:
    issuer, security, app = build_security()

    @app.get("/users")
    def list_users(
        _principal: Annotated[
            AuthenticatedPrincipal,
            security.principal("users:read"),
        ],
    ) -> dict[str, str]:
        return {"status": "ok"}

    token = issuer.issue("user-1")
    with TestClient(app) as client:
        response = client.get("/users", headers=bearer(token))

    assert response.status_code == 403
    assert "insufficient_scope" in response.headers["www-authenticate"]


def test_fastapi_security_require_marker_enforces_roles() -> None:
    issuer, security, app = build_security()
    admin_policy = require_roles("admin")
    admin_marker = security.require(admin_policy)

    @app.get("/managed")
    def managed_area(
        principal: Annotated[AuthenticatedPrincipal, admin_marker],
    ) -> dict[str, str]:
        return {"subject": principal.subject}

    user_token = issuer.issue("user-1")
    admin_token = issuer.issue("user-1", roles=("admin",))

    with TestClient(app) as client:
        forbidden = client.get("/managed", headers=bearer(user_token))
        allowed = client.get("/managed", headers=bearer(admin_token))

    assert forbidden.status_code == 403
    assert allowed.status_code == 200
    assert allowed.json() == {"subject": "user-1"}


def test_fastapi_security_scope_descriptions_are_read_only() -> None:
    security = FastAPISecurity(scopes={"users:read": "Read users"})

    with pytest.raises(TypeError):
        security.scopes["users:write"] = "Write users"  # ty: ignore[invalid-assignment]


def test_fastapi_security_attributes_are_read_only() -> None:
    security = FastAPISecurity(scopes={"users:read": "Read users"})

    for name in ("scopes", "scheme", "current_principal", "extra"):
        with pytest.raises(AttributeError):
            setattr(security, name, object())


@pytest.mark.anyio
async def test_fastapi_security_requires_exported_token_authenticator_at_startup() -> None:
    integration = FastAPIIntegration(FinComposition())
    app = FastAPI(lifespan=integration.lifespan)
    security = FastAPISecurity()

    @app.get("/me")
    def read_me(
        principal: Annotated[AuthenticatedPrincipal, security.principal()],
    ) -> dict[str, str]:
        return {"subject": principal.subject}

    with pytest.raises(AssemblyError, match=r"/me.*TokenAuthenticator.*not an exported contract"):
        async with integration.lifespan(app):
            pass


class AsyncAuthenticator:
    async def authenticate(self, _token: str) -> AuthenticatedPrincipal:
        return AuthenticatedPrincipal(subject="s", issuer="i", audience="api")


class NonPrincipalAuthenticator:
    def authenticate(self, _token: str) -> dict[str, str]:
        return {"sub": "x"}


class FailingAuthenticator:
    def authenticate(self, _token: str) -> AuthenticatedPrincipal:
        raise RuntimeError("store down")


def app_with_authenticator(authenticator: object) -> FastAPI:
    class StubProvider(Provider):
        @provide(scope=Scope.APP)
        def authenticator_contract(self) -> TokenAuthenticator:
            return cast("TokenAuthenticator", authenticator)

    composition = FinComposition(
        (Module("auth", providers=(StubProvider(),), exports=(TokenAuthenticator,)),)
    )
    app = FastAPI(lifespan=FastAPIIntegration(composition).lifespan)
    security = FastAPISecurity()

    @app.get("/me")
    def read_me(
        principal: Annotated[AuthenticatedPrincipal, security.principal()],
    ) -> dict[str, str]:
        return {"subject": principal.subject}

    return app


def test_async_authenticators_are_awaited() -> None:
    with TestClient(app_with_authenticator(AsyncAuthenticator())) as client:
        response = client.get("/me", headers=bearer("t"))

    assert response.status_code == 200
    assert response.json() == {"subject": "s"}


def test_authenticator_result_that_is_not_a_principal_is_unauthenticated() -> None:
    with TestClient(app_with_authenticator(NonPrincipalAuthenticator())) as client:
        response = client.get("/me", headers=bearer("t"))

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize(
    "headers",
    [{"Authorization": "Basic abc"}, {"Authorization": "Bearer "}, {}],
    ids=["basic-scheme", "empty-bearer", "no-header"],
)
def test_non_bearer_or_empty_credentials_are_unauthenticated(headers: dict[str, str]) -> None:
    with TestClient(app_with_authenticator(AsyncAuthenticator())) as client:
        response = client.get("/me", headers=headers)

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_authenticator_service_failures_are_not_turned_into_unauthenticated() -> None:
    def request_with_failing_authenticator() -> None:
        with TestClient(app_with_authenticator(FailingAuthenticator())) as client:
            client.get("/me", headers=bearer("t"))

    with pytest.raises(RuntimeError, match="store down"):
        request_with_failing_authenticator()


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"token_url": " "}, "token_url must be non-empty text"),
        ({"scopes": ["a"]}, "scopes must be a mapping"),
        ({"scopes": {"a": " "}}, "non-empty names to descriptions"),
        ({"scopes": {" ": "x"}}, "non-empty names to descriptions"),
    ],
)
def test_security_rejects_invalid_configuration(options: dict[str, Any], message: str) -> None:
    with pytest.raises(AdapterError, match=message):
        FastAPISecurity(**options)


def test_security_validates_requested_scopes_and_policies() -> None:
    security = FastAPISecurity(scopes={"a": "A"})
    not_a_policy: Any = "x"

    with pytest.raises(AdapterError, match="must contain non-empty strings"):
        security.principal("")
    with pytest.raises(AdapterError, match=r"not declared: \['b'\]"):
        security.principal("b")
    with pytest.raises(AdapterError, match="must be a PrincipalPolicy"):
        security.require(not_a_policy)
    FastAPISecurity().principal("anything")
