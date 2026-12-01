# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added

- `AssemblyError.errors` and `AssemblyError.from_errors()` collect and report all module, export, override, `requires`, context, and route injection validation failures in a single error.
- `build_container()` adds a `Module.requires` hint to `AssemblyError` when a module provider depends on a contract exported by another module or supplied as context without declaring it in `requires`.
- `FinComposition.with_override_providers(*providers)` supports overriding exported contracts with native Dishka `Provider` instances (including `Scope.REQUEST`, generator cleanup, and dependencies on other exported contracts).
- `compose_lifespan(*lifespans)` composes multiple FastAPI lifespans in FIFO startup / LIFO shutdown order while merging yielded state and rejecting duplicate keys.
- WebSocket routes now support `Inject[T]` using `Scope.REQUEST` per connection, with `HTTPConnection`, `Request`, and `WebSocket` declared as FastAPI contexts.

### Changed

- **Breaking (pre-1.0)**: renamed `FastAPISecurity.principal_marker(scopes=(...))` to `FastAPISecurity.principal(*scopes)`.

## [0.9.2] - 2026-11-25

First public release. Version 0.9.1 was tagged in git but never published, so it has no entry.

### Added

- `Module` declares a module's public contracts and cross-module dependencies with `exports` and `requires`. `FinComposition` combines modules and validates duplicate module names and exports.
- `build_container()` and `open_container()` assemble a Dishka container. Each module is its own component and can only reach other modules through exported contracts. The dependency graph is validated with Dishka's strict validation; graph errors are raised as `AssemblyError` with the original exception kept as `__cause__`. Providers, `Scope`, and cleanup use Dishka's API directly.
- `FinComposition.with_overrides()` replaces an implementation per contract (an externally owned APP-scope instance). The override applies consistently to HTTP injection, other modules, and the exporting module itself.
- `FastAPIIntegration.lifespan` and `Inject[T]` inject services through native FastAPI `Depends`: no middleware, no route class changes, no endpoint wrapping. Routes are scanned at startup; injecting an unexported contract raises `AssemblyError`, and using `Inject` on a WebSocket route raises `AdapterError`.
- Security: the `TokenAuthenticator` contract, `JwtIssuer` / `JwtVerifier` / `JwtKeySet`, the immutable `AuthenticatedPrincipal` and `PrincipalPolicy` (`require_scopes` / `require_roles`), and `FastAPISecurity`, which integrates OAuth2 scopes and HTTP 401/403 semantics. JWT support is an optional install through `fastapi-fin[security]`.
- Uvicorn support: command-line single process and `--workers N`, resource cleanup after graceful shutdown, and refusing to start when a route injects an unexported contract. See the deployment guide.
- Guides, API reference, and runnable examples, including a complete Task API.

### Compatibility

- Python 3.12 and 3.13.
- Tested with FastAPI 0.115.11 (Starlette 0.46.2), 0.141.1 (Starlette 1.3.1), and 0.165.0; Dishka 1.10.1 (declared range `>=1.10.1,<2`); attrs 25.4.0 and the currently locked version; PyJWT 2.10.0 and the currently locked version.
- CI runs on Linux; Windows is verified locally.
