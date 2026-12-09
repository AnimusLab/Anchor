#!/usr/bin/env python3
"""Fail when the release version is not consistent across the repository.

This is the same gate the PyPI publish job runs. Keeping it in one script means a
local pre-commit check and the CI check cannot drift apart.

Checks:
    pyproject.toml            [project].version
    Cargo.toml                [package].version
    Cargo.lock                anchor_core_rs version
    anchor/__init__.py        __version__
    README.md                 **Current release: X**
    canon.yaml                package.version (when present)
    git tag                   optional, via --tag vX.Y.Z

Usage:
    python scripts/check_release_versions.py
    python scripts/check_release_versions.py --tag v6.1.2
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

ROOT = Path(__file__).resolve().parent.parent


def _read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8-sig")


def _fail(message: str) -> None:
    print(f"FAIL: {message}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag", default=None, help="expected git tag, e.g. v6.1.2")
    args = parser.parse_args()

    pyproject = tomllib.loads(_read("pyproject.toml"))
    cargo = tomllib.loads(_read("Cargo.toml"))
    lock = tomllib.loads(_read("Cargo.lock"))

    py_version = pyproject["project"]["version"]
    checks: dict[str, bool] = {
        "Cargo.toml": cargo["package"]["version"] == py_version,
        "Cargo.lock": [
            p["version"] for p in lock["package"] if p["name"] == "anchor_core_rs"
        ]
        == [py_version],
    }

    init = re.search(r'^__version__\s*=\s*["\']([^"\']+)', _read("anchor/__init__.py"), re.MULTILINE)
    checks["anchor/__init__.py"] = bool(init and init.group(1) == py_version)

    readme = re.search(
        r"^\*\*Current release:\s*([^\s*]+)\*\*", _read("README.md"), re.MULTILINE
    )
    checks["README.md"] = bool(readme and readme.group(1) == py_version)

    if (ROOT / "canon.yaml").exists():
        canon = re.search(r'^\s*version:\s*["\']?([^"\'\s]+)', _read("canon.yaml"), re.MULTILINE)
        checks["canon.yaml"] = bool(canon and canon.group(1) == py_version)

    if args.tag is not None:
        checks["release tag"] = args.tag == f"v{py_version}"

    for name, ok in checks.items():
        print(f"{'OK' if ok else 'FAIL'}: {name}")
    if not all(checks.values()):
        _fail(
            f"release metadata is not synchronized with {py_version}; "
            "update every listed file before tagging or publishing"
        )
        return 1

    print(f"All package metadata matches v{py_version}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
