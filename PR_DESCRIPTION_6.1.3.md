## Summary

Prepare Anchor 6.1.3 with DAC Hub-ingest support, safer initialization and Git hook lifecycle behavior, and transparent scan-coverage reporting.

## Changes

- Add DAC ingest payload and audit-mode support.
- Remove duplicate initialization consent prompt echoes; clarify `--all` and warn that selective governance-pack loading is not implemented.
- Make Git hook installation idempotent, preserve custom hooks safely, refuse to overwrite an existing backup, and add uninstall/restoration behavior.
- Report native and supplemental scan coverage separately, including discovered/scanned/skipped/unsupported file counts, relevant extensions, executed detector IDs, and declared rules without static detectors.
- Treat regex declarations in `.anchor` policy data as metadata instead of executable code and report the narrowly suppressed matches.
- Keep the destructive-code smoke payload under the existing ignored test-fixture tree so the full-repository governance check does not mistake workflow test data for production code.
- Correct the hook interpreter-path assertion for symlinked Unix Python executables.
- Replace clean-scan claims with `NO FINDINGS IN EXECUTED CHECKS` and an explicit security-assurance disclaimer.
- Add regression tests and update release metadata, changelog, and 6.1.3 release notes.

## Validation

- `python -m pytest tests/unit -q`: 335 passed, 2 skipped.
- `cargo test`: 1 passed.
- `rustfmt --check --edition 2021 src/scanner/walker.rs`: passed.
- Whole-repository `anchor check . --severity error`: 0 findings in executed checks; detector metadata suppression is reported in coverage.
- `python scripts/check_release_versions.py --tag v6.1.3`: passed.

## Release note

See [DOCS/RELEASE_NOTES_6.1.3.md](DOCS/RELEASE_NOTES_6.1.3.md). The GitHub Release should only be published after this PR is merged and CI passes; publishing it triggers the PyPI workflow.
