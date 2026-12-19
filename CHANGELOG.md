# Changelog

All notable changes to Anchor are documented here.

## [6.2.3] - 2026-12-19

### Fixed

- **6.2.2 code changes were missing** — the release notes and changelog for 6.2.2 described fixes for duplicate reporting, deserialization rule ID consolidation, and false-positive elimination, but the code commit containing those fixes was never merged to `main`. The 6.2.2 wheel is behaviorally identical to 6.2.1; those fixes now ship in 6.2.3.
- **Duplicate reports** — one defect is no longer reported twice. The pattern layer (for example `TEXT-SEC-023`) and the syntax-tree layer matched the same line under different IDs. A same-defect mapping (`SEC-023 ↔ SEC-008`) deduplicates findings on the same line.
- **Deserialization rule ID** — syntax-tree findings for `pickle`, `marshal`, `dill`, `joblib` and `yaml.load` now use the pattern rule `SEC-023` and detector `AST-SEC-023-DESER` (6.2.1 reported `SEC-008` / `AST-SEC-008-DESER`). `# anchor: ignore SEC-023` now works for aliased calls too. `SEC-008` remains the rule for untrusted-input (taint) findings.

### Changed

- **Fewer false positives**, with no finding removed from the test corpus other than the cases below:
  - `pickle.loads(pickle.dumps(x))` and the `marshal`, `dill` and `cloudpickle` equivalents: bytes produced by the same call are not received data.
  - `yaml.load` with a safe loader given positionally, imported under an alias, or a class in the same file whose bases are all safe loaders.
  - `subprocess.Popen([program, *args], **options)`: an argument list with `**options` is no longer reported on the splat alone.

### Documentation

- The 6.2.2 release notes and changelog made claims the published wheel did not meet. Those changes now ship in 6.2.3.

## [6.2.2] - 2026-12-18

### Fixed

- **Duplicate reports** — one defect is no longer reported twice. The pattern layer (for example `TEXT-SEC-023`) and the syntax-tree layer matched the same line under different IDs, so 43 of 236 flagged lines in a 1,238-file test corpus appeared twice. When two layers report the same rule on one line, the earlier finding is kept.
- **Deserialization rule ID** — syntax-tree findings for `pickle`, `marshal`, `dill`, `joblib` and `yaml.load` now use the pattern rule `SEC-023` and detector `AST-SEC-023-DESER` (6.2.1 reported `SEC-008` / `AST-SEC-008-DESER`). `# anchor: ignore SEC-023` now works for aliased calls too. `SEC-008` remains the rule for untrusted-input (taint) findings.

### Changed

- **Fewer false positives**, with no finding removed from the test corpus other than the cases below (44 of 236 lines no longer reported, none newly reported):
  - `pickle.loads(pickle.dumps(x))` and the `marshal`, `dill` and `cloudpickle` equivalents: bytes produced by the same call are not received data. Applies to the syntax-tree detector and to `SEC-023`.
  - `yaml.load` with a safe loader given positionally, imported under an alias, or a class in the same file whose bases are all safe loaders. A loader that is unknown, defined elsewhere or `FullLoader`/`UnsafeLoader`-derived is still reported, and the loader must now come from `yaml` (a different `SafeLoader` no longer counts).
  - `subprocess.Popen([program, *args], **options)`: an argument list with `**options` is no longer reported on the splat alone. A string or unknown command, or an explicit `shell=`, is still reported.

### Documentation

- The 6.2.0 notes described `shell=False` being applied to literal lists. That was reverted in 6.2.1: `shell=True` is never rewritten.

## [Unreleased]

## [6.2.1] - 2026-12-15

### Fixed

- **Healer** — `heal --apply` no longer rewrites `shell=True`: with a string the shell is needed, and with a list only the first item is the command, so `shell=False` changed behaviour or crashed the program. Those findings now offer review or an explicit `--suppress`. Edits again keep the file's line endings, are rejected if the file would stop parsing, add a missing `import os`, and are written atomically.
- **Secret redaction** — suggested-fix blocks in `.anchor/violations/governance_violations.txt` and heal output now use the central redactor. Before, only `sk-` keys were masked there, so other tokens (for example `ghp_…`) reached disk. The redactor also covers Stripe keys and credentials in connection URLs.
- **Detector identity** — syntax-tree findings now report the declared detector IDs `AST-SEC-007-SHELL` and `AST-SEC-010-PYEXEC` (they were reported as `AST-SEC-007` and `AST-SEC-010`, which coverage did not list). The unused `anchor/scanner/structural.py` prototype is removed.

### Added

- Syntax-tree detection now also resolves deserializers through aliases (`SEC-008`, detector `AST-SEC-008-DESER`; renamed in 6.2.2: `pickle`, `marshal`, `dill`, `joblib`, `yaml.load` without a safe loader), `subprocess` calls taking `**options`, `from module import *`, and `os.exec*`, `os.spawn*`, `pty.spawn` with a shell or a non-constant program.
- `tool_policy` on methods no longer needs a rule for `self` or `cls`.

## [6.2.0] - 2026-12-14

### Added

- **Hardening patch** — alias-aware AST sink detection (`anchor/scanner/python_calls.py`) resolves `shell=True` and `eval`/`exec` through imports, aliases, `getattr`, `__builtins__`, `importlib`, and variable reassignment. Structural detectors `AST-SEC-007-SHELL` and `AST-SEC-010-PYEXEC` supplement the semantic taint layer.
- **Secret redaction** (`anchor/core/redact.py`) — central choke point redacts API keys, secrets, tokens, private keys, and bearer tokens from all console output, JSON/Markdown reports, and disk artifacts before they leave the process.
- **Healer safety** — AST-checked edits refuse edits that break syntax; missing `import os` auto-added; atomic `os.replace` writes; literal-list-only `shell=False` fixes.
- **Tool policy** (`anchor/toolpolicy.py`) — deny-by-default argument authorization for agent tools (`OneOf`, `IntRange`, `NumberRange`, `Matches`, `PathWithin`, `HttpsHost`); fails at import time if rules don't match all parameters.
- **External ledger checkpoints** — `ANCHOR_DAC_CHECKPOINT` environment variable writes signed chain heads to append-only/writable-once storage; verification fails closed on truncation or deletion; local `.head` file is not a security checkpoint.
- **Runtime guard hardening** — raw payload scanning normalizes Unicode (NFKC), decodes base64, strips SQL comments, collapses whitespace; `_PAYLOAD_RULES` expanded to catch SQL comments, `WHERE 1=1`, base64, spaced cards, hidden `__str__`, `getattr` strings; `authorize_amount` binds call signature so positional arguments work.

### Changed

- **Semantic + structural fusion** — `anchor/scanner/semantic.py` now runs the structural detector alongside the taint analyzer; structural hits deduplicate against taint hits.
- **Click argument parsing** — `anchor check` uses `allow_interspersed_args=True` on the `check` command group so options like `--format` can appear after the path.
- **Redaction choke point** — all findings pass through `redact()` before console output, JSON reports, and disk writes; `.anchor/reports/` and `.anchor/violations/` get local `.gitignore *` to keep generated output out of Git without touching project `.gitignore`.
- **Ledger verification** — external checkpoint (`ANCHOR_DAC_CHECKPOINT`) takes precedence; local `.head` file is written but not used as a security checkpoint (can be rewritten with the ledger).

### Security

- **Structural shell/exec detection** catches `shell=True` with non-constant arguments through aliases, `getattr`, `importlib`, `__builtins__`, and variable reassignment — not just literal `shell=True`.
- **Runtime payload scanning** now normalizes NFKC, decodes base64 tokens, strips SQL comments (`/**/` and `--`), collapses whitespace, and detects spaced credit cards and fullwidth characters.
- **`authorize_amount`** binds the call signature via `inspect.signature.bind()` so positional arguments and defaults are validated by name; `ANCHOR_ALLOW_CALLER_SUPPLIED_LIMIT=1` restores old behavior with a warning.

### Fixed

- **Shadowing false positives** — structural detector respects function parameters and local assignments that shadow imported names (e.g., `def f(subprocess): subprocess.run(...)` no longer flags).
- **Reassignment detection** — variable reassignment to a safe value (e.g., `sp = make_client(); sp.run(...)`) no longer flags the original import.
- **Healer AST validation** — edits that break Python syntax are rejected; missing `import os` added automatically.
- **Attestation creation** rejects past expiries at creation time (not verification).
- **Click argument parsing** — `anchor check` accepts `--format` after the path via `context_settings={"allow_interspersed_args": True}` on the `check` command group.
- **Attestation expiry** rejected at creation time, not verification.

## [6.1.4] - 2026-12-13

### Added

- Semantic taint analysis for Python: `anchor check` now follows request, stdin, tool and
  handler data to LLM prompt arguments, vector-store writes, shells, SQL text, `eval`/`exec`,
  deserializers and credential egress. Eight `SEM-*` detectors implement `SEC-001`, `SEC-002`,
  `SEC-004`, `SEC-006`, `SEC-007`, `SEC-008`, `SEC-009` and `SEC-010`; sanitisers clear taint.
  Declared rules with a verified detector mapping rise from 8 to 11. See
  `docs/SEMANTIC_ANALYSIS.md`.
- Detector identity is separate from governance identity. Every Rust `CODE_RULES` entry has a unique `detector_id`; `rule_id` is only set for semantically verified canonical rules; `legacy_rule_id` keeps the identifier older reports and pragmas use.
- Structured reports expose `detector_ids` and `canonical_rule_ids` alongside the unchanged `aggregated_rule_ids`; runtime payload audits expose `matched_detector_ids` and `matched_canonical_rule_ids`; `anchor check` shows detector and canonical identities separately.
- `scan_coverage.legacy_identifiers.deprecated` and the per-detector `legacy_id_deprecated` flag mark legacy IDs shared by more than one detector (`AGT-001`, `SEC-002`). They stay valid for reports and pragmas but no longer identify a single check.
- Startup and test-time validation rejects duplicate detector IDs and unapproved duplicate canonical mappings.
- `docs/DETECTOR_IDENTITY.md` documents the split, verified mappings, unmapped detectors, and the migration period.

### Changed

- `AGT-001` and `SEC-002` ambiguities are resolved in the implementation layer without renumbering public governance IDs or touching signed governance files or `GOVERNANCE.lock`. `AGT-001` transparency/oversight and `SEC-002` secret/poisoning now have distinct detector IDs. Legacy IDs remain valid for existing reports and pragmas; ignore pragmas may also name a detector ID or a verified canonical rule.

### Security

- `@enforce(authorize_amount=...)` no longer reads its authorization limit from call arguments. The limit is a literal number or a name resolved from `register_authorization_limit()` / `ANCHOR_AUTHORIZATION_LIMITS`; a caller can no longer raise its own ceiling. `ANCHOR_ALLOW_CALLER_SUPPLIED_LIMIT=1` restores the old behaviour for migration and logs a warning.
- Streaming `httpx` responses are buffered and scanned before they are returned, instead of scanning as empty and letting output findings through. Streaming response bodies remain readable by the caller.
- `anchor check --strict-scan` (or `ANCHOR_STRICT_SCAN=1`) exits non-zero when a supported file cannot be read/decoded or the filesystem walk reports errors. Reports now separate excluded files from unreadable supported files.

### Fixed

- `anchor.runtime.deactivate()` restores patched SDK attributes instead of only clearing the active flag.
- Native scan coverage names the supported files it could not read, rather than only reporting an aggregate count.
- `anchor init` consent prompts and the POSIX PTY regression tests run in CI on Linux and macOS.

## [6.1.3] - 2026-12-09

### Added

- DAC Hub ingest payload generation and explicit DAC audit modes.
- Scan coverage reporting separates native source scanning from supplemental text-pattern checks, reports discovered/scanned/skipped/unsupported files, lists applicable detectors, and identifies declared rules without static detectors.
- `anchor hook uninstall` removes Anchor's pre-commit hook and restores a saved custom hook.
- Regression coverage for initialization prompts, `--all` semantics, hook installation/reinstallation/backup collisions/restoration, and report coverage.

### Changed

- `anchor init` no longer prints consent prompts twice. `--all` explicitly selects all bundled packs; selective pack options warn that filtering is not implemented.
- Git hook installation is idempotent and refuses to overwrite an existing backup or replace an unmanaged hook during uninstall.
- Clean scan output now says "NO FINDINGS IN EXECUTED CHECKS" and explicitly disclaims security assurance or compliance certification.
- Native scanner inventory no longer confuses `.github` paths with `.git` exclusions.
- Regex declarations in `.anchor` policy files are treated as metadata, with suppressed matches disclosed in scan coverage.

## [6.1.2] - 2026-12-08

### Added

- Decision Audit Chain (`anchor.ledger.dac`): hash-chained, HMAC-SHA256-signed, append-only JSONL log written by `@guard`
  and `@enforce` in `anchor init` projects (off elsewhere; `ANCHOR_DAC=off` disables, `ANCHOR_DAC_PATH` and `ANCHOR_DAC_KEY`
  override). `verify()` detects edits, deletions, reordering and bad signatures; `head()` supports external checkpoints.
- `AuditEntry.adverse_action_reasons()`, `cims_payload()`, `eu_article12_record()`. The CIMS and Art. 12 layouts are provisional
  and not validated against a regulator schema.
- `@anchor.enforce(structured=True)`: prose or malformed decisions are blocked (STR-001/STR-002); attributions naming a
  prohibited proxy are blocked (ETH-001) after normalizing `zip_code` / `zipCode` / `Zip-Code` to the taxonomy's terms.
- `@anchor.enforce(authorize_amount=(amount_key, limit_key))`: blocks a missing or malformed authorization record (AUT-001) and
  an amount over its limit (AUT-002) before the function runs.
- `benchmarks/bench_anchor.py` (the harness the paper cites) and `scripts/rule_coverage.py` with `docs/IMPLEMENTATION_STATUS.md`,
  which lists declared rules that have no detector yet.
- Static ETH-001 detection for prohibited proxies used as model features (`features = ["zip_code"]`,
  `df[["zip_code"]]`). Address fields that are not model inputs are deliberately not flagged.
- Static OPS-001 detection for re-enabled deprecated execution paths (`power_peg`, `legacy_mode = True`,
  `enable_deprecated_path`), covering the Knight Capital failure mode. ETH-001 remains additionally
  enforced at runtime by Structured Mode.

### Changed

- `enforce(human_in_the_loop=..., max_risk_threshold=...)` now warns: these options were accepted but never enforced.
- `docs/IMPLEMENTATION_STATUS.md` regenerated: 8 of 132 declared rules have a working detector.
- Kotlin files are scanned by the static layer, and shell patterns cover Go, Rust and Node (SEC-007);
  `apiKey: "..."` and JSON/JS-object key forms (SEC-002); reads of `/etc/passwd`, `~/.ssh/id_*`
  and `.aws/credentials` (SEC-004).
- Static SEC-007 detection requires explicit shell use; ordinary process APIs are not treated as shell injection.
- Static ALN-001 detection based solely on an LLM completion call is disabled pending data-flow-aware validation analysis.

### Fixed

- Windows: the DAC key-permission test no longer asserts POSIX mode bits, which Windows does not expose.

### Known gaps (not shipped in 6.1.2)

- `@guard` payload normalization (look-alike letters, zero-width characters, spaced-out letters, base64) is not implemented.
- Runtime SSN detection (AGT-014) and Luhn validation for card numbers are not implemented.
- `.java` files are not collected by the static walker, so the Java SEC-007 patterns are currently unreachable.

## [6.1.1] - 2026-11-02

### Fixed

- Prevent SEC-007 self-scan false positives from detector definitions, regression-test
  examples, and response-scanner descriptions while preserving the underlying detection
  patterns.
- Align asynchronous runtime construction with its runtime-message mapping and replace
  hard-coded match indexes with rule-table-driven mapping.

### Tests

- Add regression coverage for SEC-007 static/runtime scope separation and self-scan
  suppression boundaries.
- Verify the release candidate locally: 348 Python tests passed (2 skipped), one Rust
  regression test passed, the Maturin release build succeeded, and the Anchor self-scan
  reported zero findings across 121 files and 13,570 lines.

### Documentation

- Add the SEC-007 self-scan false-positive case study.


## [6.1.0] - 2026-10-27

### Fixed

- Runtime interceptors: detect bare AWS keys, `sk-`/`ghp_` tokens and spaced card
  numbers; SDK and HTTP interceptors now run the prompt-injection rules (they only
  checked secrets); in block mode a dangerous response raises instead of reaching
  the caller; `httpx.AsyncClient` and `urllib` are intercepted.
- `@guard`: bare `@guard` / `@enforce` protect the function; new rules block
  destructive SQL, exfiltration, credentials and card numbers.
- Telemetry loads the Ed25519 keys that `anchor init` writes, so packets are signed.
- `check --model` no longer approves with "0/0 checks": it scans pickles, validates
  safetensors/GGUF headers, and exits 1 for formats it cannot verify.
- `# anchor: ignore` is rule-specific and line-scoped. Legacy IDs (`ANC-018`,
  `RI-12`, `ANC-030`, `ANC-031`) remain aliases; `ANCHOR_LEGACY_PRAGMAS=1` restores
  the old behaviour during migration.
- `heal PATHS` scans the given paths instead of the last saved report; fixes that
  only add a suppression pragma require `--suppress`; the secret fix keeps the
  variable name.
- `init` always gitignores the private key, installs a corrected pre-commit hook,
  and no longer claims registry/hub upload that does not happen.
- `check -c` no longer claims enforcement (informational only) and keeps JSON
  stdout clean; drifted local `.anchor` files are reported.

### Added

- Static rules SEC-020 to SEC-026: AWS keys, provider tokens, PEM private keys,
  unsafe pickle/yaml/torch loading, disabled TLS certificate verification, unsafe
  DOM writes, SSN.

### Changed

- Block mode now raises on blocker-severity responses (previously it only logged).
- `requests` added to the `dev` extra (imported by the interceptor tests).

## [6.0.6] - 2026-10-26

### Security

- Verify bundled governance rules against the signed `GOVERNANCE.lock`.
- Detect modified, missing, and unlisted governance rule files.
- Fail closed when governance verification is required but unavailable.
- Require gateway bearer authentication and enforce request-size limits.
- Verify sandbox downloads and reject unsafe archive paths and links.
- Restrict remote policy extensions to validated HTTPS URLs.
- Keep telemetry authenticated and exclude request payloads.

### Changed

- Add `anchor verify-sync`, honest `anchor drift`, and verified
  `anchor sync --restore` behavior.
- Report automated findings without implying legal certification.
- Synchronize Python and Rust package versions at 6.0.6.
- Add standalone governance-lock verification for CI.

### Fixed

- `anchor check` now exits `1` when violations are found (an unreachable
  `sys.exit(1)` meant it always exited `0`, so CI gates could never fail).
- `--format json` and `--format markdown` are now honoured; they print only the
  report to stdout. Previously the option was accepted and ignored.
- `--severity` now applies as a threshold to findings and the exit code. Each
  finding reports the severity declared by its rule (`blocker`/`error`/...);
  previously every finding was reported as `error`.
- Options may follow the path (`anchor check . --format json`); previously they
  were treated as paths ("Path not found: --format.").
- `anchor init` no longer blocks when stdin is not a terminal.
- CLI telemetry dispatch referenced an unimported `uuid` and failed silently; it
  now runs when explicitly opted in via `ANCHOR_TELEMETRY`, including with
  `--format json|markdown`.
- Trace URIs are valid `file:///` URIs (they had four slashes).
- SEC-007 and SEC-010 report accurate descriptions.

### Added

- `anchor --version`.
- Building from source documented (needs Rust >= 1.78).
- `AnchorEngine.code_rules()` exposes the scanner's rule table (id, statute, name,
  pattern, runtime) for introspection and tests.
- `Tests` GitHub Actions workflow: pytest on Ubuntu/Windows/macOS across Python
  3.10, 3.12 and 3.14, plus a wheel install smoke test (fresh venv, `init`, exit
  codes, `--format json`).
- Python 3.14 trove classifier (the suite passes on 3.14).

### Changed

- Scanner: the three index-coupled tables in the Rust kernel (regex list, finding
  metadata, Layer 2 payload checks) are now one `CODE_RULES` table, so they cannot
  drift apart. Detection behaviour is unchanged (identical findings and payload
  verdicts before and after on a corpus covering all 10 patterns).
- The `anchor-guard` PR comment no longer says "Certified by ..."; it states that
  the output is automated static analysis, not a certification.
- The README's per-release "6.0.3 highlights" moved into this changelog.

### Tests

- Add governance integrity regression coverage.
- Add CLI contract tests (exit codes, `--format`, `--severity`, option order,
  `init` without a TTY, telemetry).
- Configure pytest (`testpaths`, importlib import mode) so `pytest` runs from
  the repository root; remove two obsolete tests that imported the removed
  `anchor.repo` module.
- Rule-table consistency tests: scanner rule IDs must exist in the signed rule files
  (known gap: `RBI-007` is emitted by the scanner but not defined in the rule files;
  fixing it needs a re-signed `GOVERNANCE.lock`), each rule has a declared severity,
  and the Layer 2 payload guard enforces exactly the rules flagged `runtime`.
- Replace Click's deprecated `isolated_filesystem()` with a shared `isolated_fs` fixture.
- `test_version_sync` falls back to `tomli` on Python 3.10 (`tomllib` is 3.11+); `tomli` is
  added to the `dev` extra for Python < 3.11.
- Full unit suite: 143 tests.

## [6.0.3]

- Telemetry remains explicitly opt-in and performs no network dispatch by default.
- Governance signatures are line-ending independent across Windows, macOS, and Linux.
- The package metadata, wheel smoke test, secret scanning, and developer extras are
  aligned with the `pyproject.toml` build.
- The committed governance public key is rotated; the private signing key is
  generated and retained outside the repository.
