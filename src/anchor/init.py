"""`anchor init`: create the project policy, and change nothing else without consent."""
import sys
from pathlib import Path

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