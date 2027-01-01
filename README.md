# Anchor

Static checks for risky code patterns. Runs locally and makes no network calls.

**Alpha.** 2 of 34 rules have a detector. A clean result means those two
found nothing. It does not mean your code is secure or compliant.

## Install

    pip install --pre anchor-audit

## Use

    anchor init --all
    anchor init --domains security --frameworks owasp --regulators rbi
    anchor check .

`init` creates `.anchor/`, copies the selected rules for reading, and asks
before installing a Git hook. `check` uses the rules inside the package, so
editing the copies changes nothing. Put severity changes in
`.anchor/policy.anchor`.

## What is checked

| Rule | Finds |
|---|---|
| SEC-007 | Calls that run through a system shell |
| SEC-008 | Unsafe `pickle` and `yaml` loading |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No failing findings in the checks that ran |
| 1 | An error or blocker finding |
| 2 | Scan incomplete, or a configuration problem |

## Known limits

- Only `.py` files are read. Other files are counted, not checked.
- `build`, `dist`, `venv`, `node_modules` and similar folders are skipped.
- `f = os.system; f(cmd)` and `getattr` tricks are missed.
- `shell=some_variable` is missed.
- Redefining an imported name can cause a false finding.
- Framework references have not been verified against their source documents.