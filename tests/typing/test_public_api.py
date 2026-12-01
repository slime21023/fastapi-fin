from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Protocol, assert_type

from dishka import AsyncContainer, Provider, Scope, provide
from fastapi import FastAPI, Request, WebSocket

from fastapi_fin import (
    AssemblyError,
    AuthenticatedPrincipal,
    FastAPIIntegration,
    FastAPISecurity,
    FinComposition,
    Inject,
    JwtIssuer,
    JwtVerifier,
    Module,
    TokenAuthenticator,
    build_container,
    compose_lifespan,
    open_container,
    require_roles,
    require_scopes,
)


class Greeter(Protocol):
    def greet(self, name: str) -> str: ...


class DefaultGreeter:
    def greet(self, name: str) -> str:
        return f"hi {name}"


class GreeterProvider(Provider):
    greeter = provide(DefaultGreeter, provides=Greeter, scope=Scope.REQUEST)


class AuthProvider(Provider):
    @provide(scope=Scope.APP)
    def authenticator(self) -> TokenAuthenticator:
        return JwtVerifier(
            key="secret-key-for-type-smoke-test-only",
            algorithms=("HS256",),
            issuer="https://issuer.example",
            audience="api",
        )


def test_public_api_typing_smoke() -> None:
    greeters = Module("greeters", providers=(GreeterProvider(),), exports=(Greeter,))
    auth = Module("auth", providers=(AuthProvider(),), exports=(TokenAuthenticator,))
    composition = FinComposition(modules=(greeters, auth))
    replaced = composition.with_overrides({Greeter: DefaultGreeter()})
    replaced_with_provider = composition.with_override_providers(GreeterProvider())

    assert_type(replaced, FinComposition)
    assert_type(replaced_with_provider, FinComposition)
    assert_type(build_container(composition), AsyncContainer)

    @asynccontextmanager
    async def user_lifespan(_app: FastAPI) -> AsyncIterator[dict[str, object]]:
        yield {"ok": True}

    integration = FastAPIIntegration(composition)
    app = FastAPI(lifespan=compose_lifespan(integration.lifespan, user_lifespan))
    oauth_url = "/oauth/issue"
    security = FastAPISecurity(token_url=oauth_url, scopes={"read": "Read access"})

    @app.get("/greet")
    async def greet_http(
        request: Request,
        greeter: Inject[Greeter],
        principal: Annotated[AuthenticatedPrincipal, security.principal("read")],
    ) -> dict[str, str]:
        assert_type(greeter, Greeter)
        assert_type(principal, AuthenticatedPrincipal)
        return {"path": request.url.path, "message": greeter.greet(principal.subject)}

    @app.get("/admin", dependencies=[security.require(require_roles("admin"))])
    async def admin_http(
        principal: Annotated[AuthenticatedPrincipal, security.require(require_scopes("read"))],
    ) -> str:
        assert_type(principal, AuthenticatedPrincipal)
        return principal.subject

    @app.websocket("/ws")
    async def greet_ws(websocket: WebSocket, greeter: Inject[Greeter]) -> None:
        assert_type(greeter, Greeter)
        await websocket.accept()
        await websocket.send_text(greeter.greet("ws"))
        await websocket.close()

    issuer = JwtIssuer(
        key="secret-key-for-type-smoke-test-only",
        algorithm="HS256",
        issuer="https://issuer.example",
        audience="api",
    )
    assert_type(issuer.issue("sub-1", scopes=("read",)), str)

    error = AssemblyError.from_errors(("first", "second"))
    assert_type(error.errors, tuple[str, ...])


async def _check_open_container_type(composition: FinComposition) -> None:
    async with open_container(composition, context={Request: Scope.REQUEST}) as container:
        assert_type(container, AsyncContainer)
