"""Build honest, per-detector scan coverage for CLI reports."""

from __future__ import annotations

import os
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable


def _all_file_extensions(root: str) -> Dict[str, int]:
    counts: Counter[str] = Counter()
    root_path = Path(root)
    if root_path.is_file():
        paths = [root_path]
        for path in paths:
            counts[path.suffix.lower() or "(no extension)"] += 1
        return dict(sorted(counts.items()))
    for _directory, _subdirectories, filenames in os.walk(root, followlinks=False):
        for filename in filenames:
            suffix = Path(filename).suffix.lower() or "(no extension)"
            counts[suffix] += 1
    return dict(sorted(counts.items()))


def _detectors(engine: Any) -> list[dict[str, Any]]:
    if not hasattr(engine, "code_rules"):
        return []
    try:
        rules = engine.code_rules()
    except Exception:
        return []
    unique: Dict[str, dict[str, Any]] = {}
    legacy_counts = Counter(
        str(rule.get("legacy_rule_id") or rule.get("id") or "UNKNOWN") for rule in rules
    )
    for rule in rules:
        legacy_id = str(rule.get("legacy_rule_id") or rule.get("id") or "UNKNOWN")
        detector_id = str(rule.get("detector_id") or rule.get("id") or "UNKNOWN")
        unique[detector_id] = {
            # `id` keeps its legacy value (the pre-split rule identifier).
            "id": str(rule.get("id") or detector_id),
            "detector_id": detector_id,
            "canonical_rule_id": rule.get("rule_id"),
            "legacy_id_deprecated": legacy_counts[legacy_id] > 1,
            "name": str(rule.get("name", "Unknown detector")),
            "layer": "native_code",
        }
    return [unique[key] for key in sorted(unique)]


def _relative_path_sample(paths: Iterable[str], root: str, limit: int = 200) -> dict:
    normalized = []
    root_path = Path(root).resolve()
    for path in sorted(set(paths)):
        try:
            normalized.append(Path(path).resolve().relative_to(root_path).as_posix())
        except (OSError, ValueError):
            normalized.append(Path(path).name)
    return {"paths": normalized[:limit], "truncated": len(normalized) > limit}


def build_scan_coverage(
    target_dir: str,
    native_result: dict,
    supplemental: dict,
    engine: Any,
    declared_rule_ids: Iterable[str],
    detector_metadata_suppressed: int = 0,
    semantic: dict | None = None,
) -> dict:
    """Summarize exactly what each scan layer read; do not imply broader assurance."""
    native_paths = set(native_result.get("scanned_file_paths", []))
    supplemental_paths = set(supplemental.get("scanned_file_paths", []))
    native_detectors = _detectors(engine) if native_paths else []
    semantic = semantic or {}
    semantic_files = int(semantic.get("files_analyzed", 0) or 0)

    from anchor.scanner.supplemental import RULES as SUPPLEMENTAL_RULES
    from anchor.scanner.semantic import detectors as semantic_detectors

    semantic_detectors = semantic_detectors() if semantic_files else []

    supplemental_detectors = [
        {
            "id": rule.rule_id,
            "detector_id": rule.detector_id,
            "canonical_rule_id": None,
            "name": rule.name,
            "layer": "supplemental_text",
            "extensions": sorted(rule.extensions) if rule.extensions else ["all readable text"],
        }
        for rule in SUPPLEMENTAL_RULES
        if rule.rule_id in {detector["id"] for detector in supplemental.get("detectors", [])}
    ]
    # Count a declared rule as covered only by a verified canonical mapping (or a
    # supplemental detector that declares the same canonical ID).
    active_rule_ids = {
        detector["canonical_rule_id"]
        for detector in native_detectors
        if detector.get("canonical_rule_id")
    }
    active_rule_ids.update(rule.rule_id for rule in SUPPLEMENTAL_RULES)
    active_rule_ids.update(
        detector["canonical_rule_id"]
        for detector in semantic_detectors
        if detector.get("canonical_rule_id")
    )
    undeclared = sorted(set(declared_rule_ids) - active_rule_ids)
    native_unsupported_by_extension = dict(native_result.get("unsupported_files_by_extension", {}))
    native_unsupported = sum(native_unsupported_by_extension.values())
    native_skipped_paths = list(native_result.get("skipped_file_paths", []))
    native_skipped_total = int(native_result.get("total_files_skipped", 0))
    native_unreadable = len(native_skipped_paths)
    files_discovered = int(native_result.get("total_files_discovered", 0))
    files_unique_scanned = len(native_paths | supplemental_paths)

    return {
        "files_discovered": {
            "total": files_discovered,
            "by_extension": _all_file_extensions(target_dir),
            "definition": "Regular files encountered by the native directory walk, including files in excluded directories.",
        },
        "files_scanned": {
            "unique": files_unique_scanned,
            "native_code": len(native_paths),
            "supplemental_text": len(supplemental_paths),
            "python_semantic": semantic_files,
            "native_code_path_sample": _relative_path_sample(native_paths, target_dir),
            "supplemental_text_path_sample": _relative_path_sample(supplemental_paths, target_dir),
            "python_semantic_path_sample": semantic.get("files_analyzed_sample", [])[:200],
        },
        "files_skipped": {
            "native_code": {
                "total": native_skipped_total,
                "excluded": max(0, native_skipped_total - native_unreadable),
                "unreadable": native_unreadable,
                "meaning": "Files excluded by native path rules plus supported candidates that could not be opened, mapped, or decoded as UTF-8.",
                "unreadable_path_sample": _relative_path_sample(
                    native_result.get("skipped_file_paths", []), target_dir
                ),
                "filesystem_walk_errors": int(native_result.get("filesystem_walk_errors", 0)),
            },
            "supplemental_text": {
                "considered": int(supplemental.get("files_considered", 0)),
                "scanned": len(supplemental_paths),
                "skipped_after_consideration": max(0, int(supplemental.get("files_considered", 0)) - len(supplemental_paths)),
                "by_reason": supplemental.get("files_skipped_by_reason", {}),
                "not_yielded_by_text_iterator": max(0, files_discovered - int(supplemental.get("files_considered", 0))),
            },
        },
        "files_unsupported": {
            "native_code": {
                "total": native_unsupported,
                "by_extension": native_unsupported_by_extension,
                "meaning": "File extensions not accepted by the native code/configuration scanner. Some may still receive generic supplemental text-pattern checks.",
            },
        },
        "file_types": {
            "native_code_supported_extensions": sorted(native_result.get("native_supported_extensions", [])),
            "supplemental_text_scanned_extensions": supplemental.get("scanned_extensions", {}),
            "supplemental_text_rule_scope": "Generic text patterns run on readable text; Python- and JavaScript-family rules have narrower extension lists.",
        },
        "detectors_executed": {
            "native_code": native_detectors,
            "supplemental_text": supplemental_detectors,
            "python_semantic": semantic_detectors,
        },
        "legacy_identifiers": {
            "deprecated": sorted(
                {d["id"] for d in native_detectors if d.get("legacy_id_deprecated")}
            ),
            "meaning": (
                "Legacy identifiers emitted for report and pragma compatibility that are shared "
                "by more than one detector. They remain valid during migration but do not identify "
                "a single check; use detector_ids or canonical_rule_ids."
            ),
        },
        "declared_rules": {
            "total": len(set(declared_rule_ids)),
            "without_static_detector_count": len(undeclared),
            "without_static_detector_ids": undeclared,
        },
        "findings_suppressed": {
            "detector_metadata_patterns": detector_metadata_suppressed,
            "reason": "Regex declarations in .anchor files are policy data, not executable source; signed governance integrity is verified separately.",
        },
        "checks_not_run_by_this_command": [
            "Runtime @guard/@enforce checks on live application calls.",
            "Model-weight checks unless --model is supplied.",
            "Threat-model-driven enforcement; --context parsing is informational only.",
            "Whole-program dataflow across modules; taint is tracked within a function.",
            "Semantic analysis of languages other than Python; pattern detectors still run.",
        ],
        "assurance": "NO_FINDINGS_IN_EXECUTED_CHECKS is not proof that the repository has no vulnerabilities, and is not a compliance certification.",
    }
