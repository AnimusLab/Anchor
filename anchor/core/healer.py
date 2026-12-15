"""
anchor/core/healer.py

Hybrid Healer â€” Anchor's fix suggestion engine.

For each detected violation, the Healer reads the flagged source line and
proposes a concrete, diff-style fix that the developer can apply.

Suggestions are written into governance_violations.txt under each violation.
They can be applied via:

    anchor heal <path>            # show diffs interactively
    anchor heal <path> --apply    # apply all fixes

Design principles:
  - SUGGEST, never silently mutate. Developers are always in control.
  - Rule-specific fixers for common violations.
  - Graceful fallback to mitigation text when no auto-fix is available.
"""

from __future__ import annotations

import ast
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from typing import Optional

from anchor.core.redact import redact


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class HealSuggestion:
    """A suggested fix for a single violation."""
    rule_id:     str
    file:        str
    line:        int
    original:    str          # the flagged line (stripped)
    suggested:   str          # the proposed replacement (stripped), or "" if manual only
    explanation: str          # human-readable explanation of the change
    auto_fixable: bool = False  # True if suggested can be applied programmatically
    suppression: bool = False   # True if the change only silences the finding (adds an ignore pragma)


# ---------------------------------------------------------------------------
# Rule-specific fixers
# ---------------------------------------------------------------------------

def _fix_anc_001(line: str):
    """ANC-001: Public LLM API call â†’ route through PII-scrubbing proxy."""
    # Suggest wrapping with a proxy or using an internal client
    return (
        "# Route through your PII-scrubbing proxy instead of calling the public API directly.",
        "Direct calls to public LLM APIs (OpenAI, Anthropic, Cohere) may leak sensitive data. "
        "Route all LLM traffic through a proxy that strips PII before forwarding.",
        False
    )


def _fix_anc_002(line: str):
    """ANC-002: Vector store upsert without encryption."""
    return (
        "",
        "Encrypt embeddings before upserting to vector stores. Unencrypted embeddings can be "
        "inverted to recover sensitive source text. Use client-side encryption or an encrypted index.",
        False
    )


def _fix_anc_010(line: str):
    """ANC-010: Missing system prompt guardrail."""
    if "messages" in line:
        suggested = line.rstrip() + '\n    {"role": "system", "content": "You are a helpful assistant. Do not discuss [PROHIBITED_TOPICS]."}'
        return (
            suggested,
            "Add a system prompt as the first message to define alignment and behavioral constraints.",
            False
        )
    return None


def _fix_anc_011(line: str):
    """ANC-011: Sensitive attribute as model feature."""
    return (
        "",
        "Remove or proxy sensitive demographic attributes (gender, race, etc.) from model features. "
        "Use fairness-aware feature engineering or add bias detection tests to your ML pipeline.",
        False
    )


def _fix_anc_015(line: str):
    """ANC-015: LLM output displayed without moderation."""
    m = re.search(r'(print|render|display|return)\s*\(\s*(\w+)', line)
    if m:
        var = m.group(2)
        suggested = re.sub(
            r'(print|render|display|return)\s*\(\s*(\w+)',
            f'{m.group(1)}(moderation_filter({var})',
            line, count=1
        )
        return (
            suggested.rstrip(),
            "Wrap LLM output in a content moderation filter before displaying to users. "
            "This prevents reputational damage from harmful model outputs.",
            False
        )
    return None


def _fix_anc_022(line: str):
    """ANC-022: Unverified cross-agent message consumption."""
    return (
        "",
        "Verify the integrity and origin of messages between agents. "
        "Use signed messages or a trust broker to prevent a compromised agent from poisoning the swarm.",
        False
    )


def _fix_anc_023(line: str):
    """ANC-023: Bulk env access  os.environ â†’ targeted os.environ.get()"""
    m = re.search(r'(\w+)\s*=\s*os\.environ(?!\s*\.get)', line)
    if m:
        var = m.group(1)
        suggested = re.sub(
            r'os\.environ(?!\s*\.get)',
            f'os.environ.get("YOUR_KEY_NAME", "")',
            line,
            count=1
        )
        return (
            suggested.rstrip(),
            "Replace broad os.environ access with targeted os.environ.get('KEY', default). "
            "This prevents agents from bulk-harvesting all environment variables.",
            True
        )
    suggested = re.sub(r'\bos\.environ\b(?!\s*\.get)', 'os.environ.get("YOUR_KEY_NAME", "")', line, count=1)
    return (
        suggested.rstrip(),
        "Use os.environ.get('SPECIFIC_KEY', '') to fetch only the variable your code needs.",
        True
    )


def _fix_subprocess_shell(line: str):
    """SEC-007 / ANC-018: subprocess without Diamond Cage sandboxing."""
    # shell=True is never rewritten automatically. With a string it runs through the shell, and with
    # a list only the first item is the command, so shell=False changes what runs or stops it running.
    # Review the call, pass an argument list without shell=True, or suppress after review.
    if "# anchor: ignore" not in line:
        suggested = line.rstrip() + "  # anchor: ignore SEC-007"
        return (
            suggested,
            "Designate reviewed host subprocess invocation with '# anchor: ignore SEC-007' or route through DiamondCage.run_safe().",
            True,
            True,  # suppression: silences the finding, does not fix it
        )
    return (
        "",
        "Native subprocess calls bypass the Diamond Cage sandbox. "
        "Use anchor.core.sandbox.DiamondCage.run_safe() for agent-initiated subprocess execution.",
        False
    )


def _fix_eval(line: str):
    """Eval/exec of user input â†’ raise NotImplementedError or use ast.literal_eval"""
    m = re.search(r'\beval\s*\(', line)
    if m:
        suggested = line[:m.start()] + "# UNSAFE: " + line[m.start():].rstrip() + "  # Use ast.literal_eval() for safe literal parsing"
        return (
            suggested.rstrip(),
            "Calling eval on user input allows arbitrary code execution. "
            "Use ast.literal_eval() for safe parsing of literals, or redesign to avoid eval entirely.",
            False
        )
    return None


def _fix_open_file(line: str):
    """RI-08: Raw file open â†’ add suppression comment if intentional"""
    if "# anchor: ignore" not in line:
        suggested = line.rstrip() + "  # anchor: ignore RI-08"
        return (
            suggested,
            "If this file access is intentional and safe, add '# anchor: ignore RI-08' "
            "to suppress this finding and create an audit trail.",
            True,
            True,  # suppression
        )
    return None


def _fix_hardcoded_secret(line: str):
    """Hardcoded credential â†’ replace with env var lookup"""
    m = re.search(
        r'([A-Za-z_][\w.]*)\s*=\s*["\']([^"\']{6,})["\']', line
    ) if re.search(r'api[_\-]?key|password|secret|token', line, re.IGNORECASE) else None
    if m:
        # Keep the original identifier (e.g. OPENAI_API_KEY) and replace only the literal.
        var_name = re.sub(r'\W', '_', m.group(1).split(".")[-1]).upper()
        suggested = line[:m.start()] + f'{m.group(1)} = os.environ.get("{var_name}", "")' + line[m.end():]
        return (
            suggested.rstrip(),
            f"Never hardcode credentials. Load from environment: "
            f'os.environ.get("{var_name}", "") (add `import os` if missing). '
            f"Add {var_name} to your .env file and ensure it's in .gitignore, "
            f"and rotate the exposed value.",
            True
        )
    return None


def _fix_tls_verify(line: str):
    """SEC-024: TLS verification disabled -> restore the secure default."""
    if re.search(r'\bverify\s*=\s*False\b', line):
        return (
            re.sub(r'\bverify\s*=\s*False\b', "verify=True", line, count=1).rstrip(),
            "Certificate verification protects against man-in-the-middle attacks. Restore verify=True "
            "(or point verify= at your CA bundle if you use a private CA).",
            True
        )
    return None


def _fix_pickle(line: str):
    """Pickle/marshal of untrusted data â†’ use json"""
    if "pickle" in line.lower():
        suggested = line.rstrip() + "  # RISK: Use json.loads() for untrusted data; pickle can execute code"
        return (
            suggested,
            "pickle.loads() on untrusted data allows arbitrary code execution. "  # anchor: ignore SEC-023 -- explanatory text
            "Use json.loads() for safe deserialization, or validate the source before unpickling.",
            False
        )
    return None


# ---------------------------------------------------------------------------
# Fixer registry: maps rule_id prefix â†’ fixer function
# ---------------------------------------------------------------------------
_FIXERS: list[tuple[str, callable]] = [
    ("SEC-007",  _fix_subprocess_shell),
    ("SEC-002",  _fix_hardcoded_secret),
    ("SEC-001",  _fix_anc_010),
    ("ALN-001",  _fix_anc_015),
    ("AGT-001",  _fix_anc_010),
    ("ANC-001",  _fix_anc_001),
    ("ANC-002",  _fix_anc_002),
    ("ANC-010",  _fix_anc_010),
    ("ANC-011",  _fix_anc_011),
    ("ANC-015",  _fix_anc_015),
    ("ANC-018",  _fix_subprocess_shell),
    ("ANC-022",  _fix_anc_022),
    ("ANC-023",  _fix_anc_023),
    ("RI-12",    _fix_subprocess_shell),
    ("ANC-030",  _fix_eval),
    ("ANC-031",  _fix_eval),
    ("RI-08",    _fix_open_file),
    ("ANC-PKL",  _fix_pickle),
    ("SEC-023",  _fix_pickle),
    ("SEC-024",  _fix_tls_verify),
]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def suggest_fix(violation: dict) -> Optional[HealSuggestion]:
    """
    Generate a fix suggestion for a violation dict.

    Args:
        violation: A violation dict from the engine, with keys:
                   id, name, file, line, message, mitigation, severity.

    Returns:
        HealSuggestion if a suggestion could be generated, else None.
    """
    rule_id   = violation.get("id", "")
    file_path = violation.get("file", "")
    line_no   = violation.get("line", 0)
    mitigation = violation.get("mitigation", "")

    # Read the flagged line from the source file
    original_line = _read_line(file_path, line_no)
    if original_line is None:
        return HealSuggestion(
            rule_id     = rule_id,
            file        = file_path,
            line        = line_no,
            original    = "",
            suggested   = "",
            explanation = mitigation or "See Anchor documentation for remediation guidance.",
            auto_fixable = False,
        )

    # Try rule-specific fixers
    for prefix, fixer in _FIXERS:
        if rule_id.startswith(prefix):
            result = fixer(original_line)
            if result:
                suggested, explanation, auto_fixable, *extra = result
                return HealSuggestion(
                    rule_id      = rule_id,
                    file         = file_path,
                    line         = line_no,
                    original     = original_line.strip(),
                    suggested    = suggested.strip(),
                    explanation  = explanation,
                    auto_fixable = auto_fixable,
                    suppression  = bool(extra and extra[0]),
                )

    # Generic fallback
    if original_line.strip():
        return HealSuggestion(
            rule_id      = rule_id,
            file         = file_path,
            line         = line_no,
            original     = original_line.strip(),
            suggested    = "",
            explanation  = mitigation or "Manual review required. See mitigation guidance in the Anchor catalog.",
            auto_fixable = False,
        )

    return None


def format_suggestion_for_report(suggestion: HealSuggestion) -> str:
    """
    Format a HealSuggestion as a diff-style block for the .txt report.
    """
    lines = []
    lines.append("    --- Suggested Fix " + "-" * 41)
    lines.append(f"    {suggestion.explanation}")
    if suggestion.original:
        lines.append(f"    [âœ—] {redact(suggestion.original)}")
    if suggestion.suggested and suggestion.suggested != suggestion.original:
        lines.append(f"    [âœ”] {redact(suggestion.suggested)}")
    if not suggestion.auto_fixable:
        lines.append("    Manual review required â€” apply with care.")
    elif suggestion.suppression:
        lines.append("    Suppression only (the finding is silenced, not fixed). After review: "
                     "anchor heal --apply --suppress " + suggestion.file)
    else:
        lines.append("    Auto-fixable via: anchor heal --apply " + suggestion.file)
    lines.append("    " + "-" * 59)
    return "\n".join(lines)


def apply_fix(suggestion: HealSuggestion) -> bool:
    """
    Apply an auto-fixable suggestion to the source file in-place.

    Returns True if the fix was applied, False otherwise.
    Only runs when auto_fixable=True and suggested is non-empty.
    """
    if not suggestion.auto_fixable or not suggestion.suggested:
        return False

    file_path = suggestion.file
    line_no   = suggestion.line

    try:
        with open(file_path, "r", encoding="utf-8", newline="") as f:  # anchor: ignore RI-08
            before = f.read()
        source_lines = before.splitlines(keepends=True)
        if line_no < 1 or line_no > len(source_lines):
            return False

        orig = source_lines[line_no - 1]
        body = orig.rstrip("\r\n")
        leading = body[: len(body) - len(body.lstrip())]
        # Keep the file's own indentation and line ending; change nothing else.
        source_lines[line_no - 1] = leading + suggestion.suggested.lstrip() + orig[len(body):]
        after = "".join(source_lines)
        if file_path.endswith(".py"):
            after = _checked_python(before, after)
        if after is None:
            return False
        _atomic_write(file_path, after)
        return True
    except Exception:
        return False


def _checked_python(before: str, after: str) -> Optional[str]:
    """Refuse an edit that stops a valid file parsing; add ``import os`` when the edit needs it."""
    try:
        ast.parse(before)
        tree = ast.parse(after)
    except (SyntaxError, ValueError):
        return None
    imported = any(isinstance(n, ast.Import) and any(a.name == "os" and not a.asname for a in n.names)
                   for n in tree.body)
    if imported or not any(isinstance(n, ast.Name) and n.id == "os" for n in ast.walk(tree)):
        return after
    at = 0
    for node in tree.body:
        docstring = isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
        future = isinstance(node, ast.ImportFrom) and node.module == "__future__"
        if not (docstring or future):
            break
        at = node.end_lineno
    lines = after.splitlines(keepends=True)
    lines.insert(at, "import os\r\n" if "\r\n" in after else "import os\n")
    result = "".join(lines)
    ast.parse(result)
    return result


def _atomic_write(path: str, text: str) -> None:
    """Write beside the target, then replace it, so a crash never leaves a half-written source file."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), suffix=".anchor-tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        shutil.copymode(path, tmp)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _read_line(file_path: str, line_no: int) -> Optional[str]:
    """Read a specific 1-indexed line from a file."""
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:  # anchor: ignore RI-08
            for i, line in enumerate(f, start=1):
                if i == line_no:
                    return line.rstrip()
    except Exception:
        pass
    return None
