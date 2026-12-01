"""Internal isolation helpers for inspecting Dishka providers and graph errors."""

from collections.abc import Iterable, Mapping
from itertools import chain

from dishka import BaseScope, Provider
from dishka.exceptions import (
    AliasedFactoryNotFoundError,
    GraphMissingFactoryError,
    InvalidGraphError,
)

from ._validation import Contract, ModuleName


def provider_contracts(provider: Provider) -> tuple[Contract, ...]:
    """Return every contract key provided or aliased by ``provider``."""
    return (
        *(factory.provides.type_hint for factory in provider.factories),
        *(alias.provides.type_hint for alias in provider.aliases),
    )


def override_provider_contracts(providers: Iterable[Provider]) -> frozenset[Contract]:
    """Collect the unique set of contracts provided by all override providers."""
    return frozenset(chain.from_iterable(map(provider_contracts, providers)))


def missing_requires_hint(
    error: InvalidGraphError | AliasedFactoryNotFoundError,
    *,
    module_names: frozenset[ModuleName],
    exports: Mapping[Contract, ModuleName],
    context: Mapping[Contract, BaseScope],
) -> str | None:
    """Return an actionable ``Module.requires`` hint when Dishka reports a missing factory."""
    if not isinstance(error, GraphMissingFactoryError):
        return None
    contract = error.requested.type_hint
    component = error.requested.component
    if component not in module_names:
        return None
    owner = exports.get(contract)
    if owner is not None and owner != component:
        return (
            f"contract {contract!r} is exported by module {owner!r}; "
            f"add it to module {component!r}.requires"
        )
    if contract in context:
        return (
            f"contract {contract!r} is provided as context; add it to module {component!r}.requires"
        )
    return None


__all__ = [
    "missing_requires_hint",
    "override_provider_contracts",
    "provider_contracts",
]
