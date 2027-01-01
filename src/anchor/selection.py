"""Which domains and frameworks a project chose, stored in .anchor/config.anchor."""
from pathlib import Path

import yaml

from anchor.rulebook import GOVERNANCE, read

FOLDERS = {"domains": ["domains"], "frameworks": ["frameworks"], "regulators": ["government"]}


def available(kind: str) -> dict[str, Path]:
    return {
        p.stem.split("_")[0].lower() if kind != "domains" else p.stem: p
        for folder in FOLDERS[kind]
        for p in sorted((GOVERNANCE / folder).glob("*.anchor"))
    }


def choose(kind: str, text: str | None) -> list[str]:
    """No text means everything. An unknown name is an error, never ignored."""
    names = sorted(available(kind))
    if text is None:
        return names
    picked = sorted({t.strip().lower() for t in text.split(",") if t.strip()})
    unknown = [t for t in picked if t not in names]
    if unknown or not picked:
        raise ValueError(f"unknown {kind}: {unknown or text!r}. Choose from: {', '.join(names)}")
    return picked


def load_config(root: Path) -> dict[str, list[str]]:
    path = root / ".anchor" / "config.anchor"
    saved = read(path) if path.exists() else {}
    return {k: choose(k, ",".join(saved[k]) if k in saved else None) for k in FOLDERS}


def save_config(root: Path, config: dict[str, list[str]]) -> Path:
    path = root / ".anchor" / "config.anchor"
    path.parent.mkdir(exist_ok=True)
    path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    return path


def references(config: dict[str, list[str]]) -> dict[str, list[str]]:
    """Rule ID -> IDs in the chosen frameworks and regulators that point to it."""
    result: dict[str, list[str]] = {}
    for kind in ("frameworks", "regulators"):
        files = available(kind)
        for name in config[kind]:
            for entry in read(files[name]).get("rules", []):
                targets = entry.get("maps_to", [])
                for target in [targets] if isinstance(targets, str) else targets:
                    result.setdefault(target, []).append(entry["id"])
    return result