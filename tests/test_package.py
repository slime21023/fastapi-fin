import ast
from pathlib import Path

import fastapi_fin
import fastapi_fin.adapters


def test_package_exposes_contract_composition() -> None:
    assert fastapi_fin.__version__ == "0.9.2"
    assert fastapi_fin.Module.__name__ == "Module"
    assert fastapi_fin.FinComposition.__name__ == "FinComposition"
    assert fastapi_fin.FastAPIIntegration.__name__ == "FastAPIIntegration"


def test_all_exports_resolve_and_match_adapter_surface() -> None:
    for name in fastapi_fin.__all__:
        assert getattr(fastapi_fin, name) is not None

    assert frozenset(fastapi_fin.adapters.__all__) == fastapi_fin._ADAPTER_EXPORTS

    init_path = Path(fastapi_fin.__file__)
    tree = ast.parse(init_path.read_text(encoding="utf-8"))
    type_checking_imports: set[str] = set()
    for node in tree.body:
        if (
            isinstance(node, ast.If)
            and isinstance(node.test, ast.Name)
            and node.test.id == "TYPE_CHECKING"
        ):
            for statement in node.body:
                if isinstance(statement, ast.ImportFrom):
                    type_checking_imports.update(alias.name for alias in statement.names)

    assert frozenset(type_checking_imports) == fastapi_fin._ADAPTER_EXPORTS
