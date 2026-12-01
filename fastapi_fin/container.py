"""Compose and own Dishka containers without a web framework.

Each module's providers live in their own Dishka component, so a provider cannot reach
another module's internals. Components are connected only by alias "bridges": exported
contracts are aliased into the default component, and required contracts are aliased from
the default component into the requiring module.
"""

from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from itertools import chain
from types import MappingProxyType
from typing import cast

from dishka import (
    DEFAULT_COMPONENT,
    STRICT_VALIDATION,
    AsyncContainer,
    BaseScope,
    Provider,
    Scope,
    make_async_container,
)
from dishka.exceptions import AliasedFactoryNotFoundError, InvalidGraphError
from dishka.provider import BaseProvider

from ._dishka import missing_requires_hint, override_provider_contracts
from ._validation import Contract, ModuleName, normalize_contract
from .errors import AssemblyError, DefinitionError
from .modules import FinComposition, Module

_EMPTY_CONTEXT: Mapping[Contract, BaseScope] = MappingProxyType({})


def build_container(
    composition: FinComposition, *, context: Mapping[Contract, BaseScope] = _EMPTY_CONTEXT
) -> AsyncContainer:
    """Validate and build a Dishka ``AsyncContainer``; the caller owns its shutdown.

    The default component exposes exports and context. Supply declared context values
    when entering their scopes. Instance overrides are externally owned APP-scoped
    values, while override providers use their declared Dishka scopes.

    Args:
        composition: Validated ``FinComposition`` to assemble.
        context: Optional mapping of externally supplied context contracts to scopes.

    Returns:
        A validated Dishka ``AsyncContainer`` ready for scope entry and resolution.

    Raises:
        DefinitionError: If ``context`` is not a mapping or has invalid contracts/scopes.
        AssemblyError: If ``composition`` is invalid, any ``requires`` contract is
            unsatisfied, a context conflicts with an export, or Dishka graph
            validation fails.
    """
    if not isinstance(composition, FinComposition):
        raise AssemblyError("build_container requires a FinComposition")
    if not isinstance(context, Mapping):
        raise DefinitionError("context must be a mapping of contracts to dishka scopes")

    errors: list[str] = []
    context_provider = _context_provider(context, composition.exports, errors)
    import_bridges = _import_bridges(composition, context, errors)
    if errors:
        raise AssemblyError.from_errors(errors)

    provider_overridden = override_provider_contracts(composition.override_providers)
    providers = [
        *_module_providers(composition),
        _export_bridge(composition.exports, skip=provider_overridden),
        *import_bridges,
        context_provider,
        *_override_providers(composition, provider_overridden),
    ]
    try:
        return make_async_container(*providers, validation_settings=STRICT_VALIDATION)
    except (InvalidGraphError, AliasedFactoryNotFoundError) as error:
        raise AssemblyError(_format_graph_error(error, composition, context)) from error


@asynccontextmanager
async def open_container(
    composition: FinComposition, *, context: Mapping[Contract, BaseScope] = _EMPTY_CONTEXT
) -> AsyncIterator[AsyncContainer]:
    """Build a container and close it automatically when exiting the context.

    Args:
        composition: Validated ``FinComposition`` to assemble.
        context: Optional mapping of externally supplied context contracts to scopes.

    Yields:
        The assembled Dishka ``AsyncContainer``.

    Raises:
        DefinitionError: If ``context`` is invalid.
        AssemblyError: If container assembly or graph validation fails.
    """
    container = build_container(composition, context=context)
    try:
        yield container
    finally:
        await container.close()


def _module_providers(composition: FinComposition) -> list[BaseProvider]:
    return list(chain.from_iterable(map(_component_providers, composition.modules)))


def _component_providers(module: Module) -> list[BaseProvider]:
    return [provider.to_component(module.name) for provider in module.providers]


def _export_bridge(
    exports: Mapping[Contract, ModuleName], *, skip: frozenset[Contract] = frozenset()
) -> Provider:
    """Expose each exported contract in the default component."""
    bridge = Provider()
    for contract, owner in exports.items():
        if contract not in skip:
            bridge.alias(_as_type(contract), component=owner)
    return bridge


def _import_bridges(
    composition: FinComposition,
    context: Mapping[Contract, BaseScope],
    errors: list[str],
) -> list[Provider]:
    """Let each module see the contracts it requires from the default component."""
    return [
        _import_bridge(module, composition.exports, context, errors)
        for module in composition.modules
        if module.requires
    ]


def _import_bridge(
    module: Module,
    exports: Mapping[Contract, ModuleName],
    context: Mapping[Contract, BaseScope],
    errors: list[str],
) -> Provider:
    bridge = Provider(component=module.name)
    for contract in module.requires:
        if contract not in exports and contract not in context:
            errors.append(
                f"module {module.name!r} requires {contract!r}, "
                "which is neither exported by a module nor provided as context"
            )
            continue
        bridge.alias(_as_type(contract), component=DEFAULT_COMPONENT)
    return bridge


def _context_provider(
    context: Mapping[Contract, BaseScope],
    exports: Mapping[Contract, ModuleName],
    errors: list[str],
) -> Provider:
    provider = Provider()
    for contract, scope in context.items():
        normalize_contract(contract)
        if not isinstance(scope, BaseScope):
            raise DefinitionError("context scopes must be dishka scopes")
        if contract in exports:
            errors.append(
                f"context type {contract!r} is also exported by module {exports[contract]!r}"
            )
            continue
        provider.from_context(provides=contract, scope=scope)
    return provider


def _format_graph_error(
    error: InvalidGraphError | AliasedFactoryNotFoundError,
    composition: FinComposition,
    context: Mapping[Contract, BaseScope],
) -> str:
    module_names = frozenset(module.name for module in composition.modules)
    if hint := missing_requires_hint(
        error,
        module_names=module_names,
        exports=composition.exports,
        context=context,
    ):
        return f"dependency graph is invalid: {hint}\n{error}"
    return f"dependency graph is invalid: {error}"


def _override_providers(
    composition: FinComposition, provider_overridden: frozenset[Contract]
) -> list[Provider]:
    """Replace overridden contracts for both external callers and their owning module."""
    result: list[Provider] = []
    if composition.overrides:
        replacements = Provider(scope=Scope.APP)
        for contract, instance in composition.overrides.items():
            replacements.provide(_constant(instance), provides=contract, override=True)
        result.append(replacements)
    if composition.override_providers:
        result.extend(composition.override_providers)
    for contract in (*composition.overrides, *provider_overridden):
        owner_bridge = Provider(component=composition.exports[contract])
        owner_bridge.alias(_as_type(contract), component=DEFAULT_COMPONENT, override=True)
        result.append(owner_bridge)
    return result


def _constant(value: object) -> Callable[[], object]:
    def factory() -> object:
        return value

    return factory


def _as_type(contract: Contract) -> type:
    """Dishka's stubs demand ``type``; contracts may be any hashable type hint."""
    return cast("type", contract)


__all__ = ["build_container", "open_container"]
