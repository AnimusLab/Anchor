# Anchor 6.2.2 Release Notes

**Release Date**: December 18, 2026

## Summary

This is a precision patch release that resolves duplicate reporting and false positives introduced in 6.2.1, with no new findings added to the test corpus.

---

## 🔧 Fixes

### Duplicate Reports Eliminated
- **Cross-layer deduplication**: The pattern layer (e.g., `TEXT-SEC-023`) and syntax-tree layer (`AST-SEC-023-DESER`) previously reported the same defect on the same line under different rule IDs. Now a same-defect mapping (`SEC-023 ↔ SEC-008`) ensures one finding per line.
- **Impact**: In a 1,238-file test corpus, 43 of 236 flagged lines that appeared twice now appear once.

### Deserialization Rule ID Consolidated
- Syntax-tree deserialization findings for `pickle`, `marshal`, `dill`, `joblib`, and `yaml.load` now use the pattern rule **`SEC-023`** (detector `AST-SEC-023-DESER`).
- 6.2.1 reported these as `SEC-008` / `AST-SEC-008-DESER`.
- `# anchor: ignore SEC-023` now works for aliased calls (e.g., `import pickle as p; p.loads(...)`).
- `SEC-008` remains the rule for untrusted-input (taint) findings.

---

## 🎯 False Positives Removed (No Test Corpus Findings Lost)

| Pattern | Before 6.2.2 | After 6.2.2 |
|---------|-------------|-------------|
| `pickle.loads(pickle.dumps(x))` and `marshal`/`dill`/`cloudpickle` equivalents | Reported | **Not reported** — bytes produced by the same call are not received data |
| `yaml.load(data, SafeLoader)` with safe loader given positionally, via alias, or defined in same file with safe bases | Reported | **Not reported** — recognized as safe |
| `subprocess.Popen([program, *args], **options)` with argument list + `**options` | Reported on the `**options` splat | **Not reported** on the splat alone |

**Net effect**: 44 of 236 lines no longer reported, **zero** new findings introduced.

---

## 📋 Other Changes

- **Structural prototype removed**: `anchor/scanner/structural.py` (unused prototype) removed.
- **Detector IDs now consistent**: `AST-SEC-007-SHELL`, `AST-SEC-023-DESER`, `AST-SEC-010-PYEXEC`.
- **Documentation correction**: 6.2.0 notes described `shell=False` rewrite; reverted in 6.2.1 — `shell=True` is never rewritten.

---

## 🧪 Verification

- All 587 existing tests pass (3 skipped, 1 Windows hook test).
- 43 new precision tests added in `tests/unit/test_622_precision.py` covering:
  - Round-trip deserialization (`pickle.loads(pickle.dumps(x))`)
  - Aliased imports (`import pickle as p; p.loads(...)`)
  - Safe YAML loaders (positional, aliased, same-file class hierarchy)
  - `subprocess.Popen` with argument lists and `**options`
  - Cross-layer deduplication (SEC-023 ↔ SEC-008)

---

## 📦 Installation

```bash
pip install anchor-audit==6.2.2
```

Or upgrade:

```bash
pip install --upgrade anchor-audit
```

---

## 🔗 Links

- **PyPI**: https://pypi.org/project/anchor-audit/6.2.2/
- **GitHub Release**: https://github.com/AnimusLab/Anchor/releases/tag/v6.2.2
- **Changelog**: https://github.com/AnimusLab/Anchor/blob/main/CHANGELOG.md
- **Documentation**: https://github.com/AnimusLab/Anchor/tree/main/docs