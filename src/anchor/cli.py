import argparse
import sys
from pathlib import Path
from anchor.scanner import scan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="anchor")
    parser.add_argument("command", choices=["check"])
    parser.add_argument("path", type=Path)
    args = parser.parse_args(argv)

    findings, errors, checked = scan(args.path)
    for f in findings:
        print(f"{f.path}:{f.line} {f.rule_id} {f.message}")
    for e in errors:
        print(f"NOT CHECKED {e}", file=sys.stderr)
    print(f"{checked} files checked, {len(findings)} findings, {len(errors)} not checked")

    if errors or checked == 0:
        return 2  # incomplete scan is never reported as clean
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())