import argparse
import sys
from pathlib import Path

import yaml

from anchor.init import init, install
from anchor.report import other_files, write_report
from anchor.rulebook import apply_policy, load_rules
from anchor.scanner import scan
from anchor.selection import FOLDERS, available, choose, load_config, references, save_config

FAILING = {"error", "blocker"}


def fail(message: str) -> int:
    print(f"ERROR {message}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="anchor")
    parser.add_argument("command", choices=["check", "init"])
    parser.add_argument("path", type=Path, nargs="?", default=Path("."))
    parser.add_argument("--policy", type=Path, help="default: <path>/.anchor/policy.anchor")
    parser.add_argument("--hook", action="store_true", help="init: install the pre-commit hook")
    parser.add_argument("--all", action="store_true", help="init: select everything")
    for kind in FOLDERS:
        parser.add_argument(f"--{kind}", help=f"init: comma-separated {kind}")
    args = parser.parse_args(argv)

    if not args.path.exists():
        return fail(f"path does not exist: {args.path}")
    root = args.path if args.path.is_dir() else args.path.parent
    wanted = {kind: getattr(args, kind) for kind in FOLDERS}

    try:
        if args.command == "init":
            if not args.path.is_dir():
                return fail(f"not a folder: {args.path}")
            if args.all and any(wanted.values()):
                return fail("use --all or name your choices, not both")
            config = {kind: choose(kind, text) for kind, text in wanted.items()}
            existing = (root / ".anchor" / "config.anchor").exists()
            if args.all or any(wanted.values()) or not existing:
                print(f"saved {save_config(root, config)}")
            else:
                config = load_config(root)
            install(root, config)
            return init(root, args.hook)

        if args.all or any(wanted.values()):
            return fail("choose domains with 'anchor init', not 'check'")
        config = load_config(root)
        rules = load_rules()
        policy = args.policy or root / ".anchor" / "policy.anchor"
        if args.policy or policy.exists():
            rules = apply_policy(rules, policy)
        refs = references(config)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        return fail(f"config: {exc}")

    all_findings, errors, checked = scan(args.path)
    selected = {i: r for i, r in rules.items() if r["domain"] in config["domains"]}
    findings = [f for f in all_findings if f.rule_id in selected]
    active = sorted(i for i, r in selected.items() if "detector" in r)
    excluded = sorted(set(available("domains")) - set(config["domains"]))

    for f in findings:
        print(f"{f.path}:{f.line} {selected[f.rule_id]['severity'].upper()} {f.rule_id} {f.message}")
    for e in errors:
        print(f"NOT CHECKED {e}", file=sys.stderr)
    unread = other_files(args.path)
    print(f"{checked} files checked, {len(findings)} findings, {len(errors)} not checked")
    print(f"{unread} non-Python files were not read")
    print(f"{len(active)} of {len(selected)} selected rules have a detector")
    if excluded:
        print(f"Domains left out: {', '.join(excluded)}")

    incomplete = bool(errors) or checked == 0 or not active
    failed = any(selected[f.rule_id]["severity"] in FAILING for f in findings)
    code = 2 if incomplete else 1 if failed else 0

    if (root / ".anchor").is_dir():
        def shown(path: str) -> str:
            return Path(path).relative_to(root).as_posix()

        report = write_report(root, {
            "exit_code": code,
            "selection": {**config, "domains_left_out": excluded},
            "coverage": {
                "python_files_checked": checked,
                "files_not_checked": errors,
                "non_python_files_not_read": unread,
                "rules_checked": active,
                "rules_without_detector": sorted(set(selected) - set(active)),
            },
            "findings": [
                {"file": shown(f.path), "line": f.line, "rule": f.rule_id,
                 "severity": selected[f.rule_id]["severity"], "message": f.message,
                 "references": refs.get(f.rule_id, [])}
                for f in findings
            ],
        })
        print(f"report: {report}")
    return code


if __name__ == "__main__":
    sys.exit(main())