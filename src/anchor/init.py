"""`anchor init`: create the project policy, and change nothing else without consent."""
import sys
from pathlib import Path
from anchor.rulebook import GOVERNANCE, read
from anchor.selection import available

POLICY = """# Your project's rules. Uncomment a line to change a severity.
rules:
  # SEC-007: error
"""
HOOK = "#!/bin/sh\nexec anchor check .\n"


def agreed(question: str) -> bool:
    """Only a typed yes counts. With no terminal (CI, pipes) the answer is no."""
    if not sys.stdin.isatty():
        return False
    return input(f"{question} [y/N] ").strip().lower() in {"y", "yes"}


def selected_files(config: dict[str, list[str]]) -> list[Path]:
    return [available(kind)[name] for kind, names in config.items() for name in names]


def install(root: Path, config: dict[str, list[str]]) -> None:
    """Write the selected files, remove deselected ones, and say what happened."""
    wanted = selected_files(config)
    for source in sorted(GOVERNANCE.glob("*/*.anchor")):
        relative = source.relative_to(GOVERNANCE)
        target = root / ".anchor" / relative
        if source in wanted:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
            print(f"  loaded {relative.as_posix()}: {len(read(source).get('rules', []))} rules")
        elif target.exists():
            target.unlink()
            print(f"  removed {relative.as_posix()} (not selected)")
    print(f"{len(wanted)} rule files initialised in {root / '.anchor'}")


def init(root: Path, hook: bool = False) -> int:
    policy = root / ".anchor" / "policy.anchor"
    if policy.exists():
        print(f"kept existing {policy}")
    else:
        policy.parent.mkdir(exist_ok=True)
        policy.write_text(POLICY, encoding="utf-8")
        print(f"created {policy}")

    hooks = root / ".git" / "hooks"
    target = hooks / "pre-commit"
    if not hooks.is_dir():
        if hook:
            print("no .git/hooks folder, hook not installed", file=sys.stderr)
            return 2
    elif target.exists():
        print(f"kept existing {target}")
    elif hook or agreed("Install a git pre-commit hook that runs 'anchor check .'?"):
        target.write_text(HOOK, encoding="utf-8", newline="\n")
        target.chmod(0o755)
        print(f"installed {target}")
    return 0

