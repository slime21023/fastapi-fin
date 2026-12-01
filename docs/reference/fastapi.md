# FastAPI integration

`FastAPIIntegration`, `Inject`, `compose_lifespan`, `CONTAINER_STATE_KEY`, and `FastAPISecurity` can be imported from `fastapi_fin` or `fastapi_fin.adapters`. For the authentication and authorization APIs, see also the [security reference](security.md).

## `FastAPIIntegration(composition)`

`composition` must be a `FinComposition`; otherwise `AdapterError` is raised. The integration object cannot be reassigned; the actual container is created when the lifespan starts.

### `lifespan(app)`

```python
integration = FastAPIIntegration(composition)
app = FastAPI(lifespan=integration.lifespan)
```

This async context manager takes a `FastAPI` instance, creates a new Dishka container at startup, checks route injections, and yields a `dict[str, object]`. The integration object owns the root container and closes it when the lifespan exits. Passing any other type raises `AdapterError`.

`CONTAINER_STATE_KEY` has the value `"fastapi_fin_container"` and is the key of the root container in the lifespan state dictionary; it is not an `app.state` field. When you compose your own lifespan, keep this key and value so that ASGI passes it to `request.state`. For full usage, see the [FastAPI integration guide](../guide/fastapi.md).

### `compose_lifespan(*lifespans)`

```python
app = FastAPI(lifespan=compose_lifespan(integration.lifespan, user_lifespan))
```

Composes multiple FastAPI lifespans in FIFO startup / LIFO shutdown order and merges their yielded state dictionaries. Non-callable inputs, non-mapping yields, or duplicate state keys (including `CONTAINER_STATE_KEY`) raise `AdapterError`.

### Startup validation scope

- Checks every `Inject` that FastAPI HTTP and WebSocket routes can recognize, including parameters, nested `Depends` or `Security`, and dependencies set on routes and routers. Detecting unexported contracts raises `AssemblyError` with all violations collected in `AssemblyError.errors`.
- Routes of mounted sub-apps are not traversed. Mounted HTTP routes can obtain the container from the host ASGI lifespan state, but the host does not validate their injections at startup.

## `Inject[T]`

Use `Inject[T]` in a parameter annotation, where `T` is an exported service contract. To a type checker the parameter type is `T`; at runtime it creates `Annotated[T, Depends(...)]`, FastAPI runs the dependency, and the object is obtained from the Dishka REQUEST scope. Injections within the same HTTP request or WebSocket connection share the same REQUEST scope. A string, `None`, or unhashable contract key raises `AdapterError`; so does failing to find an active root container at request time.

`HTTPConnection`, `Request`, and `WebSocket` are contexts declared by the integration as `Scope.REQUEST`, and the active connection is supplied when the request scope is opened. A module that needs one in a provider can declare `requires=(Request,)` (or `WebSocket` / `HTTPConnection`); an endpoint can use FastAPI's native `request: Request` or `websocket: WebSocket` directly instead of `Inject[...]`.

The integration adds no middleware, does not rewrite the route class, and does not wrap endpoints. `Inject[T]` itself does not become an OpenAPI request parameter or request body; routing, validation, OpenAPI, and exception handling remain managed by FastAPI.
