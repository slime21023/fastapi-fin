from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Annotated, Any, Protocol, cast
from uuid import uuid4

from dishka import AsyncContainer, Provider, Scope, provide
from fastapi import APIRouter, Depends, FastAPI, Request, Security, WebSocket
from fastapi.requests import HTTPConnection
from fastapi.responses import JSONResponse
from fastapi.security import SecurityScopes
from fastapi.testclient import TestClient
from pydantic import BaseModel
import pytest

from fastapi_fin.adapters import (
    CONTAINER_STATE_KEY,
    FastAPIIntegration,
    Inject,
    compose_lifespan,
)
from fastapi_fin.errors import AdapterError, AssemblyError
from fastapi_fin.modules import FinComposition, Module


def test_injection_shares_request_scope_and_retains_app_scope() -> None:
    @dataclass
    class AppToken:
        value: str

    @dataclass
    class RequestToken:
        value: str

    class Tokens(Provider):
        @provide(scope=Scope.APP)
        def app_token(self) -> AppToken:
            return AppToken(uuid4().hex)

        @provide(scope=Scope.REQUEST)
        def request_token(self) -> RequestToken:
            return RequestToken(uuid4().hex)

    integration = FastAPIIntegration(
        FinComposition((Module("tokens", providers=(Tokens(),), exports=(AppToken, RequestToken)),))
    )
    app = FastAPI(lifespan=integration.lifespan)

    async def nested(token: Inject[RequestToken], scopes: SecurityScopes) -> RequestToken:
        assert scopes.scopes == ["example:read"]
        return token

    @app.get("/tokens")
    async def tokens(
        token: Inject[RequestToken],
        nested_token: Annotated[RequestToken, Security(nested, scopes=["example:read"])],
        app_token: Inject[AppToken],
    ) -> dict[str, str]:
        assert token is nested_token
        return {"request": token.value, "app": app_token.value}

    with TestClient(app) as client:
        first = client.get("/tokens")
        second = client.get("/tokens")

    assert first.status_code == second.status_code == 200
    assert first.json()["request"] != second.json()["request"]
    assert first.json()["app"] == second.json()["app"]
    operation = app.openapi()["paths"]["/tokens"]["get"]
    assert "parameters" not in operation
    assert "requestBody" not in operation


def test_request_finalizer_receives_endpoint_exception() -> None:
    class Session:
        pass

    seen: list[BaseException | None] = []
    failure = RuntimeError("endpoint failed")

    class Sessions(Provider):
        @provide(scope=Scope.REQUEST)
        async def session(self) -> AsyncIterator[Session]:
            error = yield Session()
            seen.append(error)

    integration = FastAPIIntegration(
        FinComposition((Module("sessions", providers=(Sessions(),), exports=(Session,)),))
    )
    app = FastAPI(lifespan=integration.lifespan)

    @app.get("/fail")
    async def fail(_session: Inject[Session]) -> None:
        raise failure

    with TestClient(app, raise_server_exceptions=False) as client:
        assert client.get("/fail").status_code == 500
        assert seen == [failure]


def test_provider_exception_reaches_native_exception_handler() -> None:
    class Service:
        pass

    class ServiceUnavailableError(Exception):
        pass

    class Services(Provider):
        @provide(scope=Scope.REQUEST)
        def service(self) -> Service:
            raise ServiceUnavailableError("service is offline")

    integration = FastAPIIntegration(
        FinComposition((Module("services", providers=(Services(),), exports=(Service,)),))
    )
    app = FastAPI(lifespan=integration.lifespan)

    @app.exception_handler(ServiceUnavailableError)
    async def handle_unavailable(_request: Request, error: ServiceUnavailableError) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, status_code=503)

    @app.get("/service")
    async def service(_value: Inject[Service]) -> None:
        raise AssertionError("endpoint should not run if dependency resolution fails")

    with TestClient(app) as client:
        response = client.get("/service")

    assert response.status_code == 503
    assert response.json() == {"detail": "service is offline"}


@pytest.mark.anyio
@pytest.mark.parametrize("location", ["endpoint", "nested", "router"])
async def test_startup_rejects_http_injection_of_unexported_contract(location: str) -> None:
    class Missing:
        pass

    integration = FastAPIIntegration(FinComposition())
    app = FastAPI(lifespan=integration.lifespan)

    async def needs_missing(value: Inject[Missing]) -> None:
        pass

    if location == "endpoint":
        app.get("/missing")(needs_missing)
    elif location == "nested":

        @app.get("/missing")
        async def nested(value: Annotated[None, Depends(needs_missing)]) -> None:
            pass
    else:
        router = APIRouter(dependencies=[Depends(needs_missing)])

        @router.get("/missing")
        async def endpoint() -> None:
            pass

        app.include_router(router)

    with pytest.raises(AssemblyError, match=r"route '/missing' injects .*Missing.*not an exported"):
        async with integration.lifespan(app):
            pass


def test_websocket_injection_supports_request_scope_context_and_cleanup() -> None:
    events: list[str] = []

    @dataclass
    class SocketSession:
        session_id: str
        path: str
        client_header: str

    class SocketProvider(Provider):
        @provide(scope=Scope.REQUEST)
        async def session(
            self, websocket: WebSocket, connection: HTTPConnection
        ) -> AsyncIterator[SocketSession]:
            session = SocketSession(
                session_id=uuid4().hex,
                path=websocket.url.path,
                client_header=connection.headers.get("x-client", "none"),
            )
            events.append("open")
            try:
                yield session
            finally:
                events.append("close")

    integration = FastAPIIntegration(
        FinComposition(
            (
                Module(
                    "sockets",
                    providers=(SocketProvider(),),
                    exports=(SocketSession,),
                    requires=(WebSocket, HTTPConnection),
                ),
            )
        )
    )
    app = FastAPI(lifespan=integration.lifespan)

    @app.websocket("/socket")
    async def socket(
        websocket: WebSocket,
        first: Inject[SocketSession],
        second: Inject[SocketSession],
    ) -> None:
        await websocket.accept()
        await websocket.send_json(
            {
                "same": first is second,
                "path": first.path,
                "client": first.client_header,
            }
        )
        await websocket.close()

    with TestClient(app) as client:
        with client.websocket_connect("/socket", headers={"x-client": "demo"}) as ws:
            assert ws.receive_json() == {"same": True, "path": "/socket", "client": "demo"}
        assert events == ["open", "close"]


@pytest.mark.anyio
async def test_startup_rejects_unexported_contract_on_websocket_route() -> None:
    class Missing:
        pass

    integration = FastAPIIntegration(FinComposition())
    app = FastAPI(lifespan=integration.lifespan)

    @app.websocket("/socket")
    async def socket(websocket: WebSocket, _missing: Inject[Missing]) -> None:
        await websocket.close()

    with pytest.raises(AssemblyError, match=r"route '/socket' injects .*Missing.*not an exported"):
        async with integration.lifespan(app):
            pass


def test_request_injection_requires_integration_lifespan() -> None:
    class Service:
        pass

    app = FastAPI()

    @app.get("/service")
    async def service(value: Inject[Service]) -> None:
        pass

    with (
        TestClient(app) as client,
        pytest.raises(AdapterError, match=r"FastAPIIntegration\.lifespan"),
    ):
        client.get("/service")


def test_user_lifespan_composes_state_with_injection_and_supplies_request_context() -> None:
    @dataclass
    class RequestHeader:
        value: str

    class Headers(Provider):
        @provide(scope=Scope.REQUEST)
        def request_header(self, request: Request) -> RequestHeader:
            return RequestHeader(request.headers["x-contract-test"])

    integration = FastAPIIntegration(
        FinComposition(
            (
                Module(
                    "headers", providers=(Headers(),), exports=(RequestHeader,), requires=(Request,)
                ),
            )
        )
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[dict[str, object]]:
        async with integration.lifespan(app) as state:
            yield {**state, "custom": "custom state"}

    app = FastAPI(lifespan=lifespan)

    @app.get("/header")
    async def header(request: Request, injected: Inject[RequestHeader]) -> dict[str, str]:
        return {"header": injected.value, "state": request.state.custom}

    with TestClient(app) as client:
        response = client.get("/header", headers={"x-contract-test": "current request"})

    assert response.status_code == 200
    assert response.json() == {"header": "current request", "state": "custom state"}


def test_contract_override_preserves_native_validation_and_dependency_overrides() -> None:
    @dataclass
    class Repo:
        name: str = "original"

    class Item(BaseModel):
        quantity: int

    class Repos(Provider):
        @provide(scope=Scope.APP)
        def repo(self) -> Repo:
            return Repo()

    replacement = Repo("replacement")
    composition = FinComposition((Module("repos", providers=(Repos(),), exports=(Repo,)),))
    integration = FastAPIIntegration(composition.with_overrides({Repo: replacement}))
    app = FastAPI(lifespan=integration.lifespan)

    async def label() -> str:
        return "original label"

    async def override_label() -> str:
        return "overridden label"

    app.dependency_overrides[label] = override_label

    @app.post("/items/{item_id}")
    async def create_item(
        item_id: int, item: Item, repo: Inject[Repo], display_label: Annotated[str, Depends(label)]
    ) -> dict[str, str | int]:
        assert repo is replacement
        return {
            "id": item_id,
            "quantity": item.quantity,
            "repo": repo.name,
            "label": display_label,
        }

    with TestClient(app) as client:
        invalid_path = client.post("/items/not-an-int", json={"quantity": 2})
        invalid_body = client.post("/items/1", json={"quantity": "not-an-int"})
        valid = client.post("/items/1", json={"quantity": 2})

    assert invalid_path.status_code == invalid_body.status_code == 422
    assert invalid_path.json()["detail"][0]["loc"] == ["path", "item_id"]
    assert invalid_body.json()["detail"][0]["loc"] == ["body", "quantity"]
    assert valid.status_code == 200
    assert valid.json() == {
        "id": 1,
        "quantity": 2,
        "repo": "replacement",
        "label": "overridden label",
    }


class Hidden(Protocol):
    def value(self) -> int: ...


class Visible(Protocol):
    def value(self) -> int: ...


class Impl:
    def value(self) -> int:
        return 1


class ScanServices(Provider):
    visible = provide(Impl, provides=Visible, scope=Scope.APP)
    hidden = provide(Impl, provides=Hidden, scope=Scope.APP)


class NeedsHidden:
    def __init__(self, dep: Inject[Hidden]) -> None:
        self.dep = dep


class NeedsVisible:
    def __init__(self, dep: Inject[Visible]) -> None:
        self.dep = dep


def scan_app() -> FastAPI:
    composition = FinComposition((Module("m", providers=(ScanServices(),), exports=(Visible,)),))
    return FastAPI(lifespan=FastAPIIntegration(composition).lifespan)


def start_and_stop(app: FastAPI) -> None:
    with TestClient(app):
        pass


@pytest.mark.parametrize("contract", ["Service", None, [int]], ids=["string", "none", "list"])
def test_inject_rejects_contracts_that_cannot_identify_a_service(contract: object) -> None:
    inject: Any = Inject

    with pytest.raises(AdapterError, match="hashable type hint, not a string"):
        inject[contract]


def test_integration_rejects_a_non_composition() -> None:
    bad: Any = object()

    with pytest.raises(AdapterError, match="requires a FinComposition"):
        FastAPIIntegration(bad)


@pytest.mark.anyio
async def test_lifespan_rejects_something_that_is_not_a_fastapi_app() -> None:
    integration = FastAPIIntegration(FinComposition())
    bad: Any = object()

    with pytest.raises(AdapterError, match="requires a FastAPI application"):
        async with integration.lifespan(bad):
            pass


@pytest.mark.anyio
async def test_each_lifespan_builds_a_fresh_container() -> None:
    calls: list[int] = []

    class Counter(Provider):
        @provide(scope=Scope.APP)
        def counter(self) -> int:
            calls.append(1)
            return len(calls)

    integration = FastAPIIntegration(
        FinComposition((Module("m", providers=(Counter(),), exports=(int,)),))
    )
    app = FastAPI()
    containers: list[AsyncContainer] = []
    values: list[int] = []
    for _ in range(2):
        async with integration.lifespan(app) as state:
            container = cast("AsyncContainer", state[CONTAINER_STATE_KEY])
            containers.append(container)
            values.append(await container.get(int))

    assert containers[0] is not containers[1]
    assert values == [1, 2]


def test_startup_scan_follows_class_dependencies_declared_with_a_default_depends() -> None:
    app = scan_app()

    @app.get("/")
    def read(holder: NeedsHidden = Depends()) -> dict[str, int]:  # noqa: B008 - FastAPI idiom under test.
        return {"value": holder.dep.value()}

    with pytest.raises(AssemblyError, match="not an exported contract"):
        start_and_stop(app)


def test_startup_scan_follows_class_dependencies_declared_with_annotated_depends() -> None:
    app = scan_app()

    @app.get("/")
    def read(holder: Annotated[NeedsHidden, Depends()]) -> dict[str, int]:
        return {"value": holder.dep.value()}

    with pytest.raises(AssemblyError, match="not an exported contract"):
        start_and_stop(app)


def test_startup_scan_accepts_shared_and_class_dependencies_on_exported_contracts() -> None:
    app = scan_app()

    def shared(dep: Inject[Visible]) -> int:
        return dep.value()

    @app.get("/")
    def read(
        first: Annotated[int, Depends(shared)],
        second: Annotated[int, Depends(shared)],
        holder: Annotated[NeedsVisible, Depends()],
    ) -> dict[str, int]:
        return {"first": first, "second": second, "holder": holder.dep.value()}

    with TestClient(app) as client:
        response = client.get("/")

    assert response.status_code == 200
    assert response.json() == {"first": 1, "second": 1, "holder": 1}


def test_startup_scan_reports_an_unexported_dependency_reached_through_a_shared_dependency() -> (
    None
):
    app = scan_app()

    def shared_bad(dep: Inject[Hidden]) -> int:
        return dep.value()

    @app.get("/", dependencies=[Depends(shared_bad)])
    def read(again: Annotated[int, Depends(shared_bad)]) -> dict[str, int]:
        return {"value": again}

    with pytest.raises(AssemblyError, match="not an exported contract") as raised:
        start_and_stop(app)

    assert str(raised.value).count("not an exported contract") == 1


def test_startup_scan_follows_nested_prefixed_routers() -> None:
    app = scan_app()
    outer = APIRouter(prefix="/v1")
    inner = APIRouter(prefix="/items")

    @inner.get("/secret")
    def secret(_dep: Inject[Hidden]) -> dict[str, str]:
        return {"status": "ok"}

    outer.include_router(inner)
    app.include_router(outer)

    with pytest.raises(AssemblyError, match=r"route '/v1/items/secret'.*not an exported contract"):
        start_and_stop(app)


def test_startup_scan_ignores_mounted_sub_applications() -> None:
    app = scan_app()
    app.mount("/sub", FastAPI())

    @app.get("/ok")
    def ok(dep: Inject[Visible]) -> dict[str, int]:
        return {"value": dep.value()}

    with TestClient(app) as client:
        response = client.get("/ok")

    assert response.status_code == 200
    assert response.json() == {"value": 1}


@pytest.mark.anyio
async def test_startup_rejects_module_exporting_request_context_contract() -> None:
    class FakeRequests(Provider):
        @provide(scope=Scope.REQUEST)
        def fake_request(self) -> Request:
            raise AssertionError("should not be resolved")

    integration = FastAPIIntegration(
        FinComposition((Module("requests", providers=(FakeRequests(),), exports=(Request,)),))
    )
    app = FastAPI(lifespan=integration.lifespan)

    with pytest.raises(AssemblyError, match=r"context type .*Request.*exported by module"):
        async with integration.lifespan(app):
            pass


def test_startup_scan_collects_multiple_unexported_route_injections() -> None:
    app = scan_app()

    @app.get("/first")
    def first(_dep: Inject[Hidden]) -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/second")
    def second(_dep: Inject[str]) -> dict[str, str]:
        return {"status": "ok"}

    with pytest.raises(AssemblyError, match="found 2 assembly errors") as raised:
        start_and_stop(app)

    assert len(raised.value.errors) == 2
    assert any("route '/first'" in item for item in raised.value.errors)
    assert any("route '/second'" in item for item in raised.value.errors)


def test_compose_lifespan_runs_fifo_startup_lifo_shutdown_and_merges_state() -> None:
    events: list[str] = []

    class Resources(Provider):
        @provide(scope=Scope.APP)
        async def value(self) -> AsyncIterator[int]:
            events.append("resource:open")
            try:
                yield 42
            finally:
                events.append("resource:close")

    @asynccontextmanager
    async def outer_lifespan(_app: FastAPI) -> AsyncIterator[dict[str, object]]:
        events.append("outer:start")
        try:
            yield {"outer": True}
        finally:
            events.append("outer:stop")

    @asynccontextmanager
    async def inner_lifespan(_app: FastAPI) -> AsyncIterator[dict[str, object]]:
        events.append("inner:start")
        try:
            yield {"custom": "ready"}
        finally:
            events.append("inner:stop")

    integration = FastAPIIntegration(
        FinComposition((Module("res", providers=(Resources(),), exports=(int,)),))
    )
    app = FastAPI(lifespan=compose_lifespan(outer_lifespan, integration.lifespan, inner_lifespan))

    @app.get("/check")
    def check(request: Request, value: Inject[int]) -> dict[str, object]:
        return {"value": value, "outer": request.state.outer, "custom": request.state.custom}

    with TestClient(app) as client:
        response = client.get("/check")
        assert response.status_code == 200
        assert response.json() == {"value": 42, "outer": True, "custom": "ready"}

    assert events == [
        "outer:start",
        "inner:start",
        "resource:open",
        "inner:stop",
        "resource:close",
        "outer:stop",
    ]


def test_compose_lifespan_rejects_duplicate_state_keys_and_cleans_up_on_failure() -> None:
    events: list[str] = []

    @asynccontextmanager
    async def outer_lifespan(_app: FastAPI) -> AsyncIterator[dict[str, object]]:
        events.append("outer:start")
        try:
            yield {"shared": 1}
        finally:
            events.append("outer:stop")

    @asynccontextmanager
    async def colliding(_app: FastAPI) -> AsyncIterator[dict[str, object]]:
        yield {"shared": 2}

    @asynccontextmanager
    async def failing(_app: FastAPI) -> AsyncIterator[None]:
        raise RuntimeError("boom")
        yield  # pragma: no cover

    not_callable: Any = "bad"
    with pytest.raises(AdapterError, match="callable"):
        compose_lifespan(not_callable)

    app_collide = FastAPI(lifespan=compose_lifespan(outer_lifespan, colliding))
    with pytest.raises(AdapterError, match="duplicate lifespan state key"):
        start_and_stop(app_collide)

    app_fail = FastAPI(lifespan=compose_lifespan(outer_lifespan, failing))
    with pytest.raises(RuntimeError, match="boom"):
        start_and_stop(app_fail)

    assert events == ["outer:start", "outer:stop", "outer:start", "outer:stop"]
