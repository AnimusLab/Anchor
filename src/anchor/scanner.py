import ast
import os
from pathlib import Path

from anchor.finding import Finding
from anchor.python_rules import RULES

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", "build", "dist"}


def python_files(root: Path):
    if root.is_file():
        yield root
        return
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if name.endswith(".py"):
                yield Path(folder, name)


def scan(root: Path) -> tuple[list[Finding], list[str], int]:
    """Return findings, files that could not be checked, and files checked."""
    findings: list[Finding] = []
    errors: list[str] = []
    checked = 0
    for path in python_files(root):
        try:
            tree = ast.parse(path.read_bytes(), filename=str(path))
        except (OSError, SyntaxError, ValueError, RecursionError) as exc:
            errors.append(f"{path}: {type(exc).__name__}")
            continue
        checked += 1
        for rule in RULES:
            findings.extend(rule(tree, str(path)))
    return sorted(findings), errors, checked