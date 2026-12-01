from typing import Any

from dishka import Provider, Scope
import pytest

from fastapi_fin.errors import AssemblyError, DefinitionError
from fastapi_fin.modules import FinComposition, Module


def context_provider() -> Provider:
    provider = Provider()
    provider.from_context(int, scope=Scope.REQUEST)
    return provider


@pytest.mark.parametrize(
    ("name", "options", "message"),
    [
        ("  ", {}, "non-empty text"),
        (1, {}, "non-empty text"),
        ("a", {"providers": (object(),)}, "Provider instances"),
        ("a", {"providers": (Provider(component="other"),)}, "must not set a component"),
        ("a", {"providers": (context_provider(),)}, "must not use from_context"),
        ("a", {"exports": ("int",)}, "not strings or None"),
        ("a", {"exports": ([],)}, "hashable"),
        ("a", {"requires": (int, int)}, "more than once"),
        ("a", {"exports": (int,), "requires": (int,)}, "both exports and requires"),
    ],
)
def test_rejects_invalid_module(name: Any, options: dict[str, Any], message: str) -> None:
    with pytest.raises(DefinitionError, match=message):
        Module(name, **options)


@pytest.mark.parametrize(
    ("options", "error", "message"),
    [
        ({"modules": (object(),)}, DefinitionError, "Module values"),
        ({"modules": (Module("a"), Module(" a "))}, AssemblyError, "duplicate module name"),
        (
            {"modules": (Module("a", exports=(int,)), Module("b", exports=(int,)))},
            AssemblyError,
            "exported by modules 'a' and 'b'",
        ),
        ({"overrides": {int: 0}}, AssemblyError, "not an exported contract"),
        ({"modules": 5}, DefinitionError, "must be iterable"),
        ({"overrides": [int]}, DefinitionError, "overrides must be a mapping"),
        ({"overrides": {"int": 1}}, DefinitionError, "type hints"),
    ],
)
def test_rejects_invalid_composition(
    options: dict[str, Any], error: type[Exception], message: str
) -> None:
    with pytest.raises(error, match=message):
        FinComposition(**options)


def test_overrides_are_immutable_snapshots() -> None:
    source: dict[object, object] = {int: 1}
    composition = FinComposition((Module("numbers", exports=(int,)),), source)
    source[int] = 2
    replaced = composition.with_overrides({int: 3})
    assert composition.overrides[int] == 1
    assert replaced.overrides[int] == 3


def test_exports_and_overrides_are_read_only() -> None:
    composition = FinComposition((Module("a", exports=(int,)),), {int: 1})
    exports: Any = composition.exports
    overrides: Any = composition.overrides

    with pytest.raises(TypeError):
        exports[str] = "a"
    with pytest.raises(TypeError):
        overrides[int] = 2
    assert composition.exports == {int: "a"}


def test_with_overrides_validates_like_the_constructor() -> None:
    composition = FinComposition((Module("a", exports=(int,)),))
    not_a_mapping: Any = [int]

    with pytest.raises(AssemblyError, match="not an exported contract"):
        composition.with_overrides({str: "x"})
    with pytest.raises(DefinitionError, match="overrides must be a mapping"):
        composition.with_overrides(not_a_mapping)
    assert composition.overrides == {}


def test_assembly_error_collects_multiple_module_and_export_conflicts() -> None:
    modules = (
        Module("a", exports=(int, str)),
        Module("a", exports=(int,)),
        Module("b", exports=(str,)),
    )

    with pytest.raises(AssemblyError, match="found 3 assembly errors") as raised:
        FinComposition(modules)

    assert len(raised.value.errors) == 3
    assert any("duplicate module name: 'a'" in item for item in raised.value.errors)
    assert any("exported by modules 'a' and 'a'" in item for item in raised.value.errors)
    assert any("exported by modules 'a' and 'b'" in item for item in raised.value.errors)


def test_assembly_error_collects_multiple_unknown_overrides() -> None:
    composition = FinComposition((Module("a", exports=(int,)),))

    with pytest.raises(AssemblyError, match="found 2 assembly errors") as raised:
        composition.with_overrides({str: "x", bytes: b"y"})

    assert len(raised.value.errors) == 2
    assert all("not an exported contract" in item for item in raised.value.errors)


def test_with_override_providers_validates_provider_rules_and_exports() -> None:
    composition = FinComposition((Module("a", exports=(int,)),))

    class UnexportedProvider(Provider):
        def __init__(self) -> None:
            super().__init__()
            self.provide(lambda: "x", provides=str, scope=Scope.APP)

    class ExportedProvider(Provider):
        def __init__(self) -> None:
            super().__init__()
            self.provide(lambda: 2, provides=int, scope=Scope.REQUEST)

    bad_provider: Any = object()
    with pytest.raises(DefinitionError, match="Provider instances"):
        composition.with_override_providers(bad_provider)
    with pytest.raises(DefinitionError, match="must not set a component"):
        composition.with_override_providers(Provider(component="other"))
    with pytest.raises(DefinitionError, match="must not use from_context"):
        composition.with_override_providers(context_provider())
    with pytest.raises(AssemblyError, match="not an exported contract"):
        composition.with_override_providers(UnexportedProvider())
    with pytest.raises(AssemblyError, match="both overrides and override_providers"):
        composition.with_overrides({int: 1}).with_override_providers(ExportedProvider())
