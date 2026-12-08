# Release Security & Provenance Standard

This document defines how Anchor releases are built, attested and published. It is the standard for
every release from 6.1.2 onward.

The goal is not "reproducible builds" as a slogan. It is that a customer, auditor or regulator can
answer three questions without trusting the maintainer:

1. **Which source commit produced this artifact?**
2. **Which workflow built it, and can anyone else rebuild it?**
3. **Has the artifact been modified since it left the build?**

---

## 1. Trusted Publishing (no long-lived PyPI token)

PyPI publication uses **OIDC Trusted Publishing**. The workflow exchanges a short-lived GitHub OIDC
token for a scoped PyPI upload token; no `PYPI_API_TOKEN` secret is stored in the repository or the
`pypi` environment.

### One-time PyPI configuration

On PyPI → `anchor-audit` → **Publishing** → **Trusted publishers**, add:

| Field | Value |
|---|---|
| Owner | `AnimusLab` |
| Repository | `Anchor` |
| Workflow | `release-wheels.yml` |
| Environment | `pypi` |

After that is configured, **delete the `PYPI_API_TOKEN` secret** from the `pypi` environment. Leaving
it in place widens the blast radius without adding capability.

### Why this matters

An API token is a bearer credential: if it leaks, anyone can upload to the project until it is
revoked. A trusted publisher is bound to a specific repository, workflow file and environment, and the
credential expires in minutes.

---

## 2. PEP 740 attestations

The publish step sets `attestations: true`, which generates and uploads **PEP 740 provenance** for
every artifact:

- the attestation binds the artifact digest to the GitHub repository, workflow, commit and run
- PyPI serves it on each file's **Provenance** panel
- it can be verified offline with the `pypi-attestations` tooling

An artifact without an attestation is not necessarily malicious. It is, however, **unattested**: the
consumer has only the uploader's word for its origin.

> Releases published before 6.1.2 used the token workflow and therefore carry no PyPI attestations.
> Attestations cannot be added retroactively.

---

## 3. Build reproducibility

| Control | Implementation |
|---|---|
| Source identity | Release is built from the `vX.Y.Z` tag; `check_release_versions.py` requires tag = package version |
| Rust toolchain | `maturin-version: v1.14.1` in `maturin-action` |
| Cargo resolution | `--locked`, so `Cargo.lock` is authoritative; the lock file is in the tag |
| Action supply chain | Third-party actions pinned to immutable commit SHAs |
| Timestamps | `SOURCE_DATE_EPOCH` set to the tagged commit's `%ct` |
| Artifact digests | `sha256sum dist/*` recorded in the log and uploaded as `release-sha256` |

### Honest limits

Bit-for-bit reproducibility is **not guaranteed** for compiled wheels. Compiler version, linker
behaviour and CPU-specific code generation can differ across runners. The attestation proves
**provenance** (who built it, from what), not that a rebuild will hash identically.

For the sdist, reproducibility is closer but still depends on the build backend. Treat the published
digests as the reference, not as a promise of universal rebuild equality.

---

## 4. Version consistency gate

A release is blocked unless all of these agree:

| File | Field |
|---|---|
| `pyproject.toml` | `[project].version` |
| `Cargo.toml` | `[package].version` |
| `Cargo.lock` | `anchor_core_rs` version |
| `anchor/__init__.py` | `__version__` |
| `README.md` | `**Current release: X**` |
| `canon.yaml` | `package.version` |
| Git tag | `vX.Y.Z` |

Run locally:

```bash
python scripts/check_release_versions.py --tag v6.1.2
```

The pre-commit hook runs the same script (without `--tag`) whenever a versioned file is staged. The
6.1.2 publish failure happened because `README.md` was missed; this gate now makes that impossible to
merge without noticing.

---

## 5. Release checklist

1. Bump every version location listed above in one commit.
2. Update `CHANGELOG.md` and `docs/RELEASE_NOTES_X.Y.Z.md`.
3. Move unshipped claims to **Known gaps**; do not describe roadmap work as shipped.
4. Run:
   ```bash
   python scripts/check_release_versions.py --tag vX.Y.Z
   python -m pytest -q
   cargo test --release
   python -m anchor check --severity error .
   ```
5. Commit, tag `vX.Y.Z`, push branch and tag.
6. Publish the GitHub Release (this is the only PyPI trigger).
7. Confirm all build jobs and the publish job are green.
8. Verify on PyPI:
   - the file's **Provenance** panel shows the GitHub attestation
   - the version and `SHA256SUMS` artifact match the release
9. If publication fails, do **not** re-run a workflow bound to a moved tag. Delete the GitHub
   Release (keep the tag) and re-publish it so a fresh `release: published` event is created.

---

## 6. Incident note: the 6.1.2 publish failure

The first 6.1.2 publish run failed at the version gate because `README.md` still said `6.1.1`.
Re-running the workflow failed in `actions/checkout` because the tag had been moved to the fix
commit, while the re-run was bound to the original event SHA.

Lessons encoded above:

- the version gate is now one script, run by pre-commit and CI
- release notes are part of the tag
- a moved tag requires a fresh release event, not a re-run
