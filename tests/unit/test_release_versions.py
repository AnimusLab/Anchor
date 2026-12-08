"""Tests for scripts/check_release_versions.py, the release metadata gate."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_release_versions.py"


def _load(tmp_root: Path | None = None):
    spec = importlib.util.spec_from_file_location("check_release_versions", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    if tmp_root is not None:
        module.ROOT = tmp_root
    return module


def _write_tree(root: Path, version: str, readme_version: str | None = None) -> None:
    readme_version = readme_version or version
    (root / "anchor").mkdir(parents=True, exist_ok=True)
    (root / "pyproject.toml").write_text(
        f'[project]\nname = "anchor-audit"\nversion = "{version}"\n', encoding="utf-8"
    )
    (root / "Cargo.toml").write_text(
        f'[package]\nname = "anchor_core_rs"\nversion = "{version}"\n', encoding="utf-8"
    )
    (root / "Cargo.lock").write_text(
        "[[package]]\n"
        'name = "anchor_core_rs"\n'
        f'version = "{version}"\n',
        encoding="utf-8",
    )
    (root / "anchor" / "__init__.py").write_text(
        f'__version__ = "{version}"\n', encoding="utf-8"
    )
    (root / "README.md").write_text(
        f"**Current release: {readme_version}**\n", encoding="utf-8"
    )
    (root / "canon.yaml").write_text(f"package:\n  version: {version}\n", encoding="utf-8")


def test_repository_versions_are_synchronized():
    sys.argv = ["check_release_versions.py"]
    assert _load().main() == 0


def test_mismatched_readme_fails(tmp_path, capsys):
    _write_tree(tmp_path, "1.2.3", readme_version="1.2.2")
    module = _load(tmp_path)
    sys.argv = ["check_release_versions.py"]
    assert module.main() == 1
    assert "FAIL: README.md" in capsys.readouterr().out


def test_tag_mismatch_fails(tmp_path):
    _write_tree(tmp_path, "1.2.3")
    module = _load(tmp_path)
    sys.argv = ["check_release_versions.py", "--tag", "v1.2.4"]
    assert module.main() == 1


def test_matching_tag_passes(tmp_path):
    _write_tree(tmp_path, "1.2.3")
    module = _load(tmp_path)
    sys.argv = ["check_release_versions.py", "--tag", "v1.2.3"]
    assert module.main() == 0
