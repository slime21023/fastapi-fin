"""Immutable module declarations for contract-first composition."""

from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from itertools import chain
from types import MappingProxyType
from typing import Self

from attrs import Factory, evolve, field, frozen
from dishka import DEFAULT_COMPONENT, Provider

from ._dishka import provider_contracts
from ._validation import (
    Contract,
    ModuleName,
    normalize_contract,
    normalize_iterable,
    text_converter,
    tuple_converter,
)
from .errors import AssemblyError, DefinitionError


def _normalize_contracts(values: Iterable[Contract]) -> tuple[Contract, ...]:
    contracts = normalize_iterable(values, "contracts")
    seen: set[Contract] = set()
    for contract in contracts:
        normalize_contract(contract)
        if contract in seen:
            raise DefinitionError(f"contract {contract!r} is listed more than once")
        seen.add(contract)
    return contracts


def _normalize_overrides(values: Mapping[Contract, object]) -> Mapping[Contract, object]:
    if not isinstance(values, Mapping):
        raise DefinitionError("overrides must be a mapping")
    for contract in values:
        normalize_contract(contract)
    return MappingProxyType(dict(values))


def _validate_provider(module_name: ModuleName, provider: object) -> None:
    if not isinstance(provider, Provider):
        raise DefinitionError("module providers must contain dishka Provider instances")
    if provider.component != DEFAULT_COMPONENT:
        raise DefinitionError(
            f"module {module_name!r} provider {provider!r} must not set a component; "
            "Module assigns it"
        )
    if provider.context_vars:
        raise DefinitionError(
            f"module {module_name!r} provider {provider!r} must not use from_context; "
            "declare context through build_container(context=...)"
        )


@frozen
class Module:
    """A named Dishka component with explicit public exports and imports.

    Attributes:
        name: Non-empty unique module identifier used as the Dishka component name.
        providers: Dishka ``Provider`` instances owned by this module.
        exports: Public contract keys exposed to other modules and callers.
        requires: External contract keys imported from other modules or context.

    Raises:
        DefinitionError: If ``name`` is blank, any provider sets a component or
            uses ``from_context``, or contract declarations contain invalid,
            duplicate, or conflicting keys.
    """

    name: ModuleName = field(converter=text_converter("module name"))
    providers: tuple[Provider, ...] = field(
        default=(), converter=tuple_converter("module providers")
    )
    exports: tuple[Contract, ...] = field(default=(), converter=_normalize_contracts)
    requires: tuple[Contract, ...] = field(default=(), converter=_normalize_contracts)

    def __attrs_post_init__(self) -> None:
        for provider in self.providers:
            _validate_provider(self.name, provider)
        exported = frozenset(self.exports)
        if conflict := next((item for item in self.requires if item in exported), None):
            raise DefinitionError(f"module {self.name!r} both exports and requires {conflict!r}")


def _index_exports(modules: tuple[Module, ...]) -> dict[Contract, ModuleName]:
    """Map every exported contract to its module, rejecting duplicate names and owners."""
    if not all(isinstance(module, Module) for module in modules):
        raise DefinitionError("FinComposition modules must contain Module values")
    errors: list[str] = []
    name_counts = Counter(module.name for module in modules)
    errors.extend(
        f"duplicate module name: {name!r}" for name, count in name_counts.items() if count > 1
    )
    owners: dict[Contract, ModuleName] = {}
    for contract, module_name in chain.from_iterable(map(_exports_of, modules)):
        if contract in owners:
            errors.append(
                f"contract {contract!r} is exported by modules "
                f"{owners[contract]!r} and {module_name!r}"
            )
            continue
        owners[contract] = module_name
    if errors:
        raise AssemblyError.from_errors(errors)
    return owners


def _exports_of(module: Module) -> Iterator[tuple[Contract, ModuleName]]:
    return ((contract, module.name) for contract in module.exports)


def _validate_override_provider(provider: object) -> tuple[Contract, ...]:
    if not isinstance(provider, Provider):
        raise DefinitionError("override_providers must contain dishka Provider instances")
    if provider.component != DEFAULT_COMPONENT:
        raise DefinitionError(f"override provider {provider!r} must not set a component")
    if provider.context_vars:
        raise DefinitionError(
            f"override provider {provider!r} must not use from_context; "
            "declare context through build_container(context=...)"
        )
    if provider.decorators:
        raise DefinitionError(f"override provider {provider!r} must not use decorators")
    return provider_contracts(provider)


@frozen
class FinComposition:
    """Immutable composition of modules and optional contract overrides.

    Attributes:
        modules: Modules participating in the composition.
        overrides: Read-only mapping of exported contracts to APP-scoped instances.
        override_providers: Dishka ``Provider`` overrides for exported contracts.

    Raises:
        DefinitionError: If ``modules``, ``overrides``, or ``override_providers``
            contain invalid types or disallowed provider declarations.
        AssemblyError: If module names or exported contracts collide, if any
            override targets an unexported contract, or if a contract is
            overridden by both ``overrides`` and ``override_providers``.
    """

    modules: tuple[Module, ...] = field(
        default=(), converter=tuple_converter("FinComposition modules")
    )
    overrides: Mapping[Contract, object] = field(factory=dict, converter=_normalize_overrides)
    override_providers: tuple[Provider, ...] = field(
        default=(), converter=tuple_converter("FinComposition override_providers")
    )
    _exports: Mapping[Contract, ModuleName] = field(
        init=False,
        repr=False,
        eq=False,
        default=Factory(
            lambda composition: MappingProxyType(_index_exports(composition.modules)),
            takes_self=True,
        ),
    )

    def __attrs_post_init__(self) -> None:
        provider_contracts = dict.fromkeys(
            chain.from_iterable(map(_validate_override_provider, self.override_providers))
        )
        errors = [
            f"override target {item!r} is not an exported contract"
            for item in self.overrides
            if item not in self._exports
        ]
        for contract in provider_contracts:
            if contract not in self._exports:
                errors.append(f"override provider target {contract!r} is not an exported contract")
            elif contract in self.overrides:
                errors.append(
                    f"contract {contract!r} cannot be overridden by both "
                    "overrides and override_providers"
                )
        if errors:
            raise AssemblyError.from_errors(errors)

    @property
    def exports(self) -> Mapping[Contract, ModuleName]:
        """Map each exported contract to its owning module."""
        return self._exports

    def with_overrides(self, overrides: Mapping[Contract, object]) -> Self:
        """Return a new ``FinComposition`` with instance overrides, latest value winning.

        Args:
            overrides: Mapping from exported contract keys to replacement instances.

        Returns:
            A new ``FinComposition`` with merged ``overrides``.

        Raises:
            DefinitionError: If ``overrides`` is not a mapping or has invalid keys.
            AssemblyError: If any key is not an exported contract or conflicts with
                ``override_providers``.
        """
        return evolve(self, overrides={**self.overrides, **_normalize_overrides(overrides)})

    def with_override_providers(self, *providers: Provider) -> Self:
        """Return a new ``FinComposition`` with additional Dishka ``Provider`` overrides.

        Args:
            *providers: Dishka ``Provider`` instances overriding exported contracts.

        Returns:
            A new ``FinComposition`` with ``providers`` appended.

        Raises:
            DefinitionError: If any item is not a ``Provider``, sets a component,
                or uses ``from_context`` or decorators.
            AssemblyError: If any provided contract is not exported or conflicts
                with ``overrides``.
        """
        return evolve(self, override_providers=(*self.override_providers, *providers))


__all__ = ["FinComposition", "Module"]
