"""Write .anchor/reports/result.anchor, No source code is copied into it."""
import os
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import yaml

from anchor.scanner import SKIP_DIRS


def other_files(root: Path) -> int:
    """Files Anchor cannot read yet. They are counted, never opened."""
    if root.is_file():
        return 0
    total = 0
    for _, dirs, files in os.walk(root):
        dirs[:] = {d for d in dirs if d not in SKIP_DIRS and d != ".anchor"}
        total += sum(not name.endswith(".py") for name in files)
    return total


def write_report(root: Path, data: dict) -> Path:
    folder = root / ".anchor" / "reports"
    folder.mkdir(exist_ok=True)
    (folder / ".gitignore").write_text("*\n", encoding="utf-8")
    try:
        installed = version("anchor-audit")
    except PackageNotFoundError:
        installed = "unknown"
    header = {
        "anchor_version": installed,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    path = folder / "result.anchor"
    path.write_text(yaml.safe_dump({**header, **data}, sort_keys=False), encoding="utf-8")
    return path
