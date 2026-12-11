"""Each upper-case int constant of speakeasy has one definition, so two copies cannot get different values."""

import ast
from collections import defaultdict
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parent.parent / "speakeasy"


def is_int_expression(node: ast.expr) -> bool:
    if isinstance(node, ast.Constant):
        return type(node.value) is int
    if isinstance(node, ast.UnaryOp):
        return is_int_expression(node.operand)
    if isinstance(node, ast.BinOp):
        return is_int_expression(node.left) and is_int_expression(node.right)
    return isinstance(node, ast.Name) and node.id.isupper()


def get_duplicate_constants(package: Path) -> dict[str, list[str]]:
    locations = defaultdict(list)
    for path in sorted(package.rglob("*.py")):
        for statement in ast.parse(path.read_text(encoding="utf-8")).body:
            if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
                continue
            target = statement.targets[0]
            if isinstance(target, ast.Name) and target.id.isupper() and is_int_expression(statement.value):
                locations[target.id].append(f"{path.relative_to(package.parent)}:{statement.lineno}")
    return {name: places for name, places in locations.items() if len(places) > 1}


@pytest.mark.slow
def test_constants_have_one_definition() -> None:
    assert get_duplicate_constants(PACKAGE) == {}
