# Anchor 6.1.3 — Release Notes

| | |
|---|---|
| **Version** | 6.1.3 |
| **Tag** | `v6.1.3` |
| **Release date** | 9 December 2026 |
| **Previous release** | 6.1.2 (8 December 2026) |
| **PyPI package** | `anchor-audit==6.1.3` |
| **Status** | Published to PyPI; tagged `v6.1.3` at `cb8c88f`. |

## Summary

Anchor 6.1.3 adds DAC Hub-ingest payload support and explicit audit modes, hardens repository initialization and optional Git hook management, and makes static-scan coverage visible in reports. A clean static scan is explicitly described as no findings from executed checks, not proof that a repository is secure or compliant.

## Highlights

- Decision Audit Chain entries can produce Hub ingest payloads, and DAC audit modes are explicit.
- `anchor init` no longer echoes the cache or hook consent prompt twice.
- `anchor init --all` explicitly selects all bundled governance packs. This matches the current all-packs default; selective `--domains`, `--frameworks`, and `--regulators` loading remains unimplemented and now warns instead of silently implying it worked.
- Git hook installation is idempotent, preserves an existing custom hook once in `pre-commit.bak`, refuses to overwrite an existing backup, and provides `anchor hook uninstall` to restore the saved hook or remove Anchor's hook.
- Scan reports list discovered, native-scanned, supplemental-text-scanned, skipped, and native-unsupported files; detector IDs and file types are included. `.github` is no longer treated as `.git`.
- Regex declarations in `.anchor` files are treated as policy metadata rather than executable source, with suppressed matches disclosed in report coverage.
- Human and Markdown scan output uses `NO FINDINGS IN EXECUTED CHECKS` and says that the scan does not establish security assurance or compliance.

## Coverage and limitations

The native scanner supports a defined set of source and configuration extensions. Separate supplemental text rules may inspect readable Markdown and configuration files, but those files are not counted as native-code scans. Reports identify declared rules without static detectors and checks not run by the static command. Runtime checks, model-weight checks, threat-model-driven enforcement, and broader architectural review remain separate or unimplemented.

## Verification

- Python unit suite on Windows: 348 passed, 3 skipped (two POSIX-only PTY tests and one test that needs the `openai` SDK).
- Rust unit tests: 1 passed.
- CI runs the same Python suite on Ubuntu, Windows, and macOS, including the interactive PTY consent tests on Linux and macOS.
- Modified Rust walker passes `rustfmt --check`.
- ANNS validation: 67 files discovered; 8 native-scanned; 45 native-skipped; 14 unsupported by native extension; 18 supplemental-text-scanned; no findings in executed checks.
- GitHub Actions already exercises supported Python versions on Ubuntu, Windows, and macOS; CI must pass on the release commit before publication.
