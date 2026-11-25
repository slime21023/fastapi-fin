from collections.abc import Iterator
from typing import Any, Protocol

from dishka import Provider, Scope, provide
from dishka.exceptions import InvalidGraphError, NoFactoryError
import pytest

from fastapi_fin.container import build_container, open_container
from fastapi_fin.errors import AssemblyError, DefinitionError
from fastapi_fin.modules import FinComposition, Module


class UserDirectory(Protocol):
    def name(self) -> str: ...


class UserTable:
    def name(self) -> str:
        return "production"


class FakeDirectory:
    def name(self) -> str:
        return "test"


class OrderService:
    def __init__(self, directory: UserDirectory) -> None:
        self.directory = directory


class UserService(OrderService):
    pass


class Users(Provider):
    table = provide(UserTable, scope=Scope.APP, provides=UserDirectory)
    service = provide(UserService, scope=Scope.APP)


class Orders(Provider):
    service = provide(OrderService, scope=Scope.APP)


@pytest.mark.anyio
@pytest.mark.parametrize("override", [False, True])
async def test_contract_resolution_across_components(override: bool) -> None:
    composition = FinComposition(
        (
            Module("users", (Users(),), exports=(UserDirectory, UserService)),
            Module("orders", (Orders(),), exports=(OrderService,), requires=(UserDirectory,)),
        )
    )
    fake = FakeDirectory()
    composed = composition.with_overrides({UserDirectory: fake}) if override else composition

    async with open_container(composed) as root:
        selected = await root.get(UserDirectory)
        assert selected.name() == ("test" if override else "production")
        assert (await root.get(OrderService)).directory is selected
        assert (await root.get(UserService)).directory is selected
        if override:
            assert selected is fake
        with pytest.raises(NoFactoryError):
            await root.get(UserTable)


def test_internal_factory_cannot_be_used_implicitly_by_another_module() -> None:
    class Other(Provider):
        @provide(scope=Scope.APP)
        def get_table_name(self, table: UserTable) -> str:
            return table.name()

    user_provider = Provider(scope=Scope.APP)
    user_provider.provide(UserTable)
    with pytest.raises(AssemblyError, match="dependency graph is invalid") as error:
        build_container(
            FinComposition((Module("users", (user_provider,)), Module("other", (Other(),))))
        )
    assert isinstance(error.value.__cause__, InvalidGraphError)


def test_export_needs_a_provider() -> None:
    with pytest.raises(AssemblyError, match="dependency graph is invalid"):
        build_container(FinComposition((Module("users", exports=(UserDirectory,)),)))


@pytest.mark.anyio
async def test_requires_can_be_supplied_as_scope_context() -> None:
    class Clock:
        pass

    class Current(Provider):
        @provide(scope=Scope.REQUEST)
        def clock_id(self, clock: Clock) -> int:
            return id(clock)

    composition = FinComposition(
        (Module("current", (Current(),), exports=(int,), requires=(Clock,)),)
    )
    with pytest.raises(AssemblyError, match=r"'current' requires .*Clock"):
        build_container(composition)

    async with open_container(composition, context={Clock: Scope.REQUEST}) as root:
        clock = Clock()
        async with root(context={Clock: clock}) as request:
            assert await request.get(int) == id(clock)


@pytest.mark.anyio
async def test_finalizes_each_scope_in_order() -> None:
    events: list[str] = []

    class Resources(Provider):
        @provide(scope=Scope.APP)
        def pool(self) -> Iterator[int]:
            try:
                yield 42
            finally:
                events.append("app")

        @provide(scope=Scope.REQUEST)
        def session(self, pool: int) -> Iterator[str]:
            try:
                yield str(pool)
            finally:
                events.append("request")

    composition = FinComposition((Module("resources", (Resources(),), exports=(str,)),))
    async with open_container(composition) as root:
        async with root() as request:
            assert await request.get(str) == "42"
        assert events == ["request"]
    assert events == ["request", "app"]


class CycleA:
    def __init__(self, other: "CycleB") -> None:
        self.other = other


class CycleB:
    def __init__(self, other: CycleA) -> None:
        self.other = other


class Cycles(Provider):
    first = provide(CycleA, scope=Scope.APP)
    second = provide(CycleB, scope=Scope.APP)


def users_composition() -> FinComposition:
    return FinComposition((Module("users", (Users(),), exports=(UserDirectory,)),))


def test_build_container_rejects_something_that_is_not_a_composition() -> None:
    bad: Any = object()

    with pytest.raises(AssemblyError, match="requires a FinComposition"):
        build_container(bad)


@pytest.mark.parametrize(
    ("context", "message"),
    [
        ([int], "must be a mapping"),
        ({int: "request"}, "must be dishka scopes"),
        ({"int": Scope.REQUEST}, "type hints"),
    ],
)
def test_context_declarations_are_validated(context: object, message: str) -> None:
    declared: Any = context

    with pytest.raises(DefinitionError, match=message):
        build_container(users_composition(), context=declared)


def test_context_cannot_shadow_an_export() -> None:
    with pytest.raises(AssemblyError, match="also exported by module 'users'"):
        build_container(users_composition(), context={UserDirectory: Scope.REQUEST})


def test_circular_dependency_is_an_assembly_error_with_the_original_cause() -> None:
    composition = FinComposition((Module("loop", (Cycles(),), exports=(CycleA,)),))

    with pytest.raises(AssemblyError, match="dependency graph is invalid") as raised:
        build_container(composition)

    assert isinstance(raised.value.__cause__, InvalidGraphError)


@pytest.mark.anyio
async def test_open_container_finalizes_resources_when_the_body_raises() -> None:
    events: list[str] = []

    class Resources(Provider):
        @provide(scope=Scope.APP)
        def pool(self) -> Iterator[int]:
            try:
                yield 1
            finally:
                events.append("closed")

    composition = FinComposition((Module("resources", (Resources(),), exports=(int,)),))

    async def fail_inside_the_container() -> None:
        async with open_container(composition) as root:
            assert await root.get(int) == 1
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        await fail_inside_the_container()

    assert events == ["closed"]
