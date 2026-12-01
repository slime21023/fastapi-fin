"""Native FastAPI dependencies backed by the active Dishka request scope."""

from collections.abc import AsyncIterator, Callable, Iterable, Iterator, Mapping
from contextlib import AbstractAsyncContextManager, AsyncExitStack, asynccontextmanager
from inspect import Parameter, signature, unwrap
from itertools import chain
from types import MappingProxyType
from typing import TYPE_CHECKING, Annotated, Final, get_args, get_origin

from attrs import frozen
from dishka import AsyncContainer, BaseScope, Scope
from fastapi import Depends, FastAPI, Request, WebSocket, routing
from fastapi.params import Depends as DependsMarker
from fastapi.requests import HTTPConnection
from fastapi.routing import APIRoute, APIWebSocketRoute

from .._validation import Contract, ModuleName, normalize_contract
from ..container import open_container
from ..errors import AdapterError, AssemblyError, DefinitionError
from ..modules import FinComposition

CONTAINER_STATE_KEY: Final = "fastapi_fin_container"
_REQUEST_CONTAINER_STATE_KEY: Final = "_fastapi_fin_request_container"
_FASTAPI_CONTEXT: Final[Mapping[Contract, BaseScope]] = MappingProxyType(
    {
        HTTPConnection: Scope.REQUEST,
        Request: Scope.REQUEST,
        WebSocket: Scope.REQUEST,
    }
)

# An endpoint, a FastAPI dependency, or a class used as one.
type DependencyCall = Callable[..., object]
type LifespanFactory = Callable[[FastAPI], AbstractAsyncContextManager[Mapping[str, object] | None]]


def _connection_context(connection: HTTPConnection) -> dict[object, object]:
    context: dict[object, object] = {HTTPConnection: connection}
    if isinstance(connection, Request):
        context[Request] = connection
    elif isinstance(connection, WebSocket):
        context[WebSocket] = connection
    return context


async def _connection_container(connection: HTTPConnection) -> AsyncIterator[AsyncContainer]:
    # FastAPI may use distinct cache keys for dependencies under OAuth2 scopes.
    existing = getattr(connection.state, _REQUEST_CONTAINER_STATE_KEY, None)
    if isinstance(existing, AsyncContainer):
        yield existing
        return
    root = getattr(connection.state, CONTAINER_STATE_KEY, None)
    if not isinstance(root, AsyncContainer):
        raise AdapterError(
            "FastAPI-Fin container is not active; pass FastAPIIntegration.lifespan "
            "to FastAPI(lifespan=...)"
        )
    async with root(context=_connection_context(connection), scope=Scope.REQUEST) as container:
        setattr(connection.state, _REQUEST_CONTAINER_STATE_KEY, container)
        try:
            yield container
        finally:
            delattr(connection.state, _REQUEST_CONTAINER_STATE_KEY)


@frozen
class _InjectDependency:
    contract: Contract

    async def __call__(
        self, container: Annotated[AsyncContainer, Depends(_connection_container)]
    ) -> object:
        return await container.get(self.contract)


if TYPE_CHECKING:
    type Inject[T] = T
else:

    class Inject:
        """Declare an exported contract as a native FastAPI dependency."""

        def __class_getitem__(cls, contract: Contract) -> object:
            try:
                normalize_contract(contract)
            except DefinitionError as error:
                raise AdapterError(
                    "Inject contract must be a hashable type hint, not a string"
                ) from error
            return Annotated[contract, Depends(_InjectDependency(contract))]


@frozen
class FastAPIIntegration:
    """Own the container built from a ``FinComposition`` through a FastAPI lifespan.

    Attributes:
        composition: The immutable ``FinComposition`` assembled at app startup.

    Raises:
        AdapterError: If ``composition`` is not a ``FinComposition``.
    """

    composition: FinComposition

    def __attrs_post_init__(self) -> None:
        if not isinstance(self.composition, FinComposition):
            raise AdapterError("FastAPIIntegration requires a FinComposition")

    @asynccontextmanager
    async def lifespan(self, app: FastAPI) -> AsyncIterator[dict[str, object]]:
        """Build a fresh container, validate route injections, and yield lifespan state.

        Args:
            app: The ``FastAPI`` application whose routes are validated at startup.

        Yields:
            Lifespan state dictionary mapping ``CONTAINER_STATE_KEY`` to the container.

        Raises:
            AdapterError: If ``app`` is not a ``FastAPI`` instance.
            AssemblyError: If container assembly fails or any HTTP/WebSocket route
                injects an unexported contract.
        """
        if not isinstance(app, FastAPI):
            raise AdapterError("lifespan requires a FastAPI application")
        async with open_container(self.composition, context=_FASTAPI_CONTEXT) as container:
            _validate_injections(app, self.composition.exports)
            yield {CONTAINER_STATE_KEY: container}


def _merge_lifespan_state(
    merged_state: dict[str, object], state: Mapping[str, object] | None
) -> None:
    if state is None:
        return
    if not isinstance(state, Mapping):
        raise AdapterError("lifespan must yield None or a mapping of state values")
    for key, value in state.items():
        if not isinstance(key, str):
            raise AdapterError("lifespan state keys must be strings")
        if key in merged_state:
            raise AdapterError(f"duplicate lifespan state key: {key!r}")
        merged_state[key] = value


def compose_lifespan(
    *lifespans: LifespanFactory,
) -> Callable[[FastAPI], AbstractAsyncContextManager[dict[str, object]]]:
    """Compose multiple FastAPI lifespans in FIFO startup / LIFO shutdown order.

    Args:
        *lifespans: FastAPI lifespan callables to enter sequentially.

    Returns:
        A FastAPI lifespan callable that yields the merged state dictionary.

    Raises:
        AdapterError: If any argument is not callable, if ``app`` is not a
            ``FastAPI`` instance, or if yielded states are non-mappings, use
            non-string keys, or contain duplicate keys.
    """
    if not all(callable(lifespan) for lifespan in lifespans):
        raise AdapterError("compose_lifespan requires callable lifespan functions")

    @asynccontextmanager
    async def composed(app: FastAPI) -> AsyncIterator[dict[str, object]]:
        if not isinstance(app, FastAPI):
            raise AdapterError("lifespan requires a FastAPI application")
        merged_state: dict[str, object] = {}
        async with AsyncExitStack() as stack:
            for lifespan in lifespans:
                state = await stack.enter_async_context(lifespan(app))
                _merge_lifespan_state(merged_state, state)
            yield merged_state

    return composed


@frozen
class _RouteView:
    """The parts of a FastAPI route that can declare injected dependencies."""

    path: str
    calls: tuple[DependencyCall, ...]


def _validate_injections(app: FastAPI, exports: Mapping[Contract, ModuleName]) -> None:
    """Fail at startup when a route injects a contract that no module exports."""
    errors = [
        f"route {route.path!r} injects {contract!r}, which is not an exported contract"
        for route, contract in _iter_route_injections(app)
        if contract not in exports
    ]
    if errors:
        raise AssemblyError.from_errors(errors)


def _iter_route_injections(app: FastAPI) -> Iterator[tuple[_RouteView, Contract]]:
    """Yield one ``(route, contract)`` pair per ``Inject`` found on the FastAPI app's routes."""
    return chain.from_iterable(_route_injections(route) for route in _iter_route_views(app))


def _route_injections(route: _RouteView) -> Iterator[tuple[_RouteView, Contract]]:
    visited_ids: set[int] = set()
    contracts = chain.from_iterable(_collect_contracts(call, visited_ids) for call in route.calls)
    return ((route, contract) for contract in contracts)


def _iter_route_views(app: FastAPI) -> Iterator[_RouteView]:
    # Newer FastAPI versions expose included routes through route contexts.
    iter_contexts = getattr(routing, "iter_route_contexts", None)
    candidates = iter_contexts(app.routes) if iter_contexts is not None else app.routes
    for candidate in candidates:
        if (view := _to_route_view(candidate)) is not None:
            yield view


def _to_route_view(candidate: object) -> _RouteView | None:
    route = getattr(candidate, "original_route", candidate)
    if not isinstance(route, APIRoute | APIWebSocketRoute):
        return None
    return _RouteView(
        path=getattr(candidate, "path", route.path),
        calls=_route_calls(
            getattr(candidate, "endpoint", route.endpoint),
            getattr(candidate, "dependencies", route.dependencies),
        ),
    )


def _route_calls(
    endpoint: DependencyCall, dependencies: Iterable[DependsMarker]
) -> tuple[DependencyCall, ...]:
    """The endpoint plus every route-level dependency callable."""
    return (
        endpoint,
        *(marker.dependency for marker in dependencies if marker.dependency is not None),
    )


def _collect_contracts(call: DependencyCall, visited_ids: set[int]) -> Iterator[Contract]:
    """Yield every contract injected by ``call`` or by its nested FastAPI dependencies."""
    if isinstance(call, _InjectDependency):
        yield call.contract
        return
    if id(call) in visited_ids:
        return
    visited_ids.add(id(call))
    nested = chain.from_iterable(map(_parameter_dependencies, _dependency_parameters(call)))
    for dependency in nested:
        yield from _collect_contracts(dependency, visited_ids)


def _parameter_dependencies(parameter: Parameter) -> Iterator[DependencyCall]:
    """Yield the callables behind ``Annotated[..., Depends(...)]`` or ``= Depends(...)``."""
    annotation = parameter.annotation
    markers: list[DependsMarker] = []
    if get_origin(annotation) is Annotated:
        annotation, *metadata = get_args(annotation)
        markers.extend(item for item in metadata if isinstance(item, DependsMarker))
    if isinstance(parameter.default, DependsMarker):
        markers.append(parameter.default)
    for marker in markers:
        # ``Depends()`` without a callable means "call the annotated class".
        dependency = marker.dependency
        if dependency is None and isinstance(annotation, type):
            dependency = annotation
        if dependency is not None:
            yield dependency


def _dependency_parameters(call: DependencyCall) -> Iterable[Parameter]:
    try:
        return signature(call, eval_str=True, globals=_annotation_globals(call)).parameters.values()
    except (NameError, TypeError, ValueError, SyntaxError):
        # FastAPI may accept annotations that inspect cannot resolve.
        pass
    try:
        return signature(call).parameters.values()
    except (TypeError, ValueError):
        return ()


def _annotation_globals(call: DependencyCall) -> dict[str, object] | None:
    """Locate the namespace where ``call``'s string annotations were written."""
    target = unwrap(call)
    if isinstance(target, type):
        target = target.__init__
    elif not hasattr(target, "__globals__"):
        target = type(target).__call__
    return getattr(target, "__globals__", None)


__all__ = ["CONTAINER_STATE_KEY", "FastAPIIntegration", "Inject", "compose_lifespan"]
