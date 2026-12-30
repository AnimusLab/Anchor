import argparse
import sys
from pathlib import Path

import yaml

from anchor.rulebook import apply_policy, load_rules
from anchor.scanner import scan

FAILING = {"error", "blocker"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="anchor")
    parser.add_argument("command", choices=["check"])
    parser.add_argument("path", type=Path)
    parser.add_argument("--policy", type=Path, help="default: <path>/.anchor/policy.anchor")
    args = parser.parse_args(argv)

    root = args.path if args.path.is_dir() else args.path.parent
    policy = args.policy or root / ".anchor" / "policy.anchor"
    try:
        rules = load_rules()
        if args.policy or policy.exists():
            rules = apply_policy(rules, policy)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"CONFIG ERROR {exc}", file=sys.stderr)
        return 2

    findings, errors, checked = scan(args.path)
    for f in findings:
        print(f"{f.path}:{f.line} {rules[f.rule_id]['severity'].upper()} {f.rule_id} {f.message}")
    for e in errors:
        print(f"NOT CHECKED {e}", file=sys.stderr)

    active = sum("detector" in rule for rule in rules.values())
    print(f"{checked} files checked, {len(findings)} findings, {len(errors)} not checked")
    print(f"{active} of {len(rules)} rules have a detector; the rest were not checked")

    if errors or checked == 0:
        return 2  # incomplete scan is never reported as clean
    return 1 if any(rules[f.rule_id]["severity"] in FAILING for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())