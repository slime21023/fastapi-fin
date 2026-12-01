import ast
from pathlib import Path
import re

import fastapi_fin

ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = ROOT / "docs"
PYTHON_BLOCK_RE = re.compile(r"```python\n(.*?)```", re.DOTALL)
REMOVED_SYMBOLS = ("principal_marker",)


def _markdown_files() -> list[Path]:
    return [ROOT / "README.md", *sorted(DOCS_DIR.rglob("*.md"))]


def test_docs_do_not_reference_removed_symbols() -> None:
    offenders: list[str] = []
    for path in _markdown_files():
        text = path.read_text(encoding="utf-8")
        offenders.extend(
            f"{path.relative_to(ROOT)}:{symbol}" for symbol in REMOVED_SYMBOLS if symbol in text
        )
    assert offenders == []


def test_docs_reference_covers_public_exports() -> None:
    reference_text = "\n".join(
        path.read_text(encoding="utf-8") for path in sorted((DOCS_DIR / "reference").glob("*.md"))
    )
    missing = [
        name for name in fastapi_fin.__all__ if name != "__version__" and name not in reference_text
    ]
    assert missing == []


def _is_valid_python_or_signature(snippet: str) -> SyntaxError | None:
    try:
        ast.parse(snippet)
    except SyntaxError as original_error:
        stripped = snippet.strip()
        lines = [line.split("#", 1)[0].strip() for line in snippet.splitlines()]
        non_empty = [line for line in lines if line]
        # Reference docs may show standalone constructor or function signatures
        # without a leading ``def`` keyword (for example ``Module(name: str)``).
        candidates = (
            [f"def {stripped}:\n    ..."],
            [f"def {line}:\n    ..." for line in non_empty],
        )
        for group in candidates:
            try:
                for candidate in group:
                    ast.parse(candidate)
            except SyntaxError:
                continue
            else:
                return None
        return original_error
    return None


def test_docs_python_code_blocks_have_valid_syntax() -> None:
    syntax_errors: list[str] = []
    for path in _markdown_files():
        text = path.read_text(encoding="utf-8")
        for index, match in enumerate(PYTHON_BLOCK_RE.finditer(text), start=1):
            if error := _is_valid_python_or_signature(match.group(1)):
                syntax_errors.append(
                    f"{path.relative_to(ROOT)} (block #{index}): {error.msg} at line {error.lineno}"
                )
    assert syntax_errors == []
