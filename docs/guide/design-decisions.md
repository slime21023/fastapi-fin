# Design decisions and non-goals

FastAPI-Fin is intentionally opinionated. It trades a small amount of explicit assembly boilerplate for strict module boundaries and startup-time failure detection. This page explains the key design choices and the things the library deliberately does **not** do.

## Explicit module boundaries (`exports` and `requires`)

Each `Module` runs its Dishka providers in an isolated component named after `module.name`. Modules cannot resolve each other's internal implementations directly; cross-module dependencies must be published via `exports` and imported via `requires`.

- **Why**: Refactoring internal services or repositories inside a module cannot silently break other modules or HTTP routes as long as exported contracts stay compatible.
- **Non-goal**: FastAPI-Fin is not a runtime security sandbox. It prevents accidental coupling through Dishka's default component bridges, rather than blocking code that deliberately reaches into a named Dishka component.

## No `from_context` inside module providers

Module and override providers are forbidden from calling Dishka's `provider.from_context(...)`. External context types and scopes must be declared in one place: `build_container(composition, context=...)` (or provided automatically by `FastAPIIntegration`).

- **Why**: Centralizing context declarations lets `build_container()` verify that no module exports a contract that collides with a runtime context (such as `Request` or `WebSocket`), and lets any reader see every external runtime input in one place.

## Overrides are restricted to exported contracts

Both `FinComposition.with_overrides()` (APP-scoped instances) and `FinComposition.with_override_providers()` (native Dishka `Provider` overrides) reject targets that are not listed in `composition.exports`.

- **Why**: Restricting overrides to public contracts prevents *mock drift*—tests cannot silently patch private helpers that were renamed or removed during refactoring.
- **Conflict rule**: Overriding the same contract in both `overrides` and `override_providers` raises `AssemblyError` instead of guessing precedence.

## Startup route scanning and mounted sub-applications

`FastAPIIntegration.lifespan` scans all HTTP and WebSocket routes registered on the FastAPI app (including nested routers and nested `Depends` / `Security` chains) and reports all unexported `Inject[T]` contracts in a single `AssemblyError`.

- **Why**: Missing or renamed contracts fail immediately at startup rather than on a rarely called production endpoint.
- **Non-goal**: Mounted sub-applications (`app.mount(...)`) are intentionally not traversed. Sub-apps may manage their own lifecycle or framework conventions independently of the host composition.

## WebSocket `Inject[T]` uses connection-scoped `Scope.REQUEST`

`FastAPIIntegration` declares `HTTPConnection`, `Request`, and `WebSocket` as `Scope.REQUEST` contexts and binds one request scope per HTTP request or WebSocket connection.

- **Why**: Services written with `Scope.REQUEST` (including generator/async-generator cleanup) work consistently across both HTTP and WebSocket routes without maintaining two separate DI patterns.
- **Note**: If a WebSocket endpoint needs per-message isolation, enter a child scope manually inside the message loop.

## Aggregated, layered errors

Framework errors are split into `DefinitionError` (invalid declaration input), `AssemblyError` (invalid dependency graph or composition), and `AdapterError` (invalid FastAPI boundary configuration).

- **Why**: `AssemblyError` collects all module, export, override, `requires`, context, and route injection violations before failing (`AssemblyError.errors`), shortening the fix-and-restart loop during large refactors.
- **Non-goal**: FastAPI-Fin never wraps runtime exceptions raised by your service factories or endpoints into custom HTTP error payloads; runtime errors follow standard FastAPI exception handling.
