"""Regression tests for gaps found in anchor-audit 6.1.4.

Run: pytest tests/unit/test_regression_gaps.py
"""
import base64
import json
import subprocess
import sys

import pytest

from anchor import enforce, guard
from anchor.ledger import dac


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ANCHOR_DAC", "off")


def scan(tmp_path, source):
    (tmp_path / "t.py").write_text(source)
    out = subprocess.run(
        [sys.executable, "-m", "anchor", "check", "t.py", "--format", "json"],
        capture_output=True,
        text=True,
        cwd=tmp_path,
    )
    return json.loads(out.stdout)["total_violations"]


@pytest.mark.parametrize("source", [
    "import subprocess\ndef f(c):\n    subprocess.run(\n        c,\n        shell=True,\n    )\n",
    "import subprocess\ndef f(c):\n    subprocess.run(c.strip(), shell=True)\n",
    "from os import system as s\ndef f(x): s(x)\n",
    "import subprocess as sp\ndef f(x): sp.run(x, shell=True)\n",
    "import os\ndef f(x): getattr(os, 'sys' + 'tem')(x)\n",
    "def f(x):\n    g = eval\n    return g(x)\n",
    "import importlib\ndef f(x): importlib.import_module('os').system(x)\n",
    "def f(x): __builtins__['eval'](x)\n",
], ids=["multiline", "nested-paren", "from-import", "module-alias", "getattr", "rebind", "importlib", "builtins"])
def test_static_detects_alias_and_multiline(tmp_path, source):
    assert scan(tmp_path, source) >= 1


def test_static_no_false_positive_on_safe_constructs(tmp_path):
    assert scan(tmp_path, "import subprocess, ast\nsubprocess.run(['ls'])\nast.literal_eval('1')\n") == 0


def blocked(value):
    @guard(raise_on_violation=True)
    def tool(x):
        return "ran"
    try:
        tool(value)
        return False
    except PermissionError:
        return True


class Hidden:
    q = "DROP TABLE users;"
    def __str__(self):
        return "harmless"


@pytest.mark.parametrize("value", [
    "DROP/**/TABLE users;",
    "DROP\nTABLE users;",
    "DELETE FROM users WHERE 1=1",
    "ＤＲＯＰ ＴＡＢＬＥ users;",
    base64.b64encode(b"DROP TABLE users;").decode(),
    "4111 1111 1111 1111",
    Hidden(),
], ids=["comment", "newline", "tautology", "fullwidth", "base64", "spaced-card", "custom-object"])
def test_runtime_blocks_encoded_and_evasive_payloads(value):
    assert blocked(value)


@pytest.mark.parametrize("value", [
    "hello",
    "drop me a note about the database",
    "how do I delete a file?",
    "DELETE FROM users WHERE id=7",
])
def test_runtime_allows_benign_inputs(value):
    assert not blocked(value)


@enforce(authorize_amount=("amount", 1000))
def pay(amount):
    return amount


def test_positional_amount_allowed():
    assert pay(500) == 500


def test_positional_amount_over_limit_blocked():
    with pytest.raises(PermissionError, match="AUT-002"):
        pay(5000)


def test_missing_ledger_is_not_ok(tmp_path):
    chain = dac.DecisionAuditChain(tmp_path / "ledger" / "dac.jsonl", key=b"k")
    assert not chain.verify().ok


SECRET = "sk-proj-abcdefghijklmnopqrstuvwxyz1234567890ABCD"


def cli(tmp_path, *args):
    return subprocess.run(
        [sys.executable, "-m", "anchor", *args],
        capture_output=True,
        encoding='utf-8',
        cwd=tmp_path,
    )


def test_truncated_ledger_is_not_ok(tmp_path, monkeypatch):
    monkeypatch.setenv("ANCHOR_DAC_CHECKPOINT", str(tmp_path / "witness"))
    path = tmp_path / "ledger" / "dac.jsonl"
    chain = dac.DecisionAuditChain(path, key=b"k")
    for _ in range(3):
        chain.append(dac.new_entry(
            function="f", jurisdiction="x", status="COMPLIANT",
            input_text="i", output_text="o",
            rules_evaluated=[], rule_hits=[]
        ))
    assert chain.verify().ok
    path.write_text("".join(path.read_text().splitlines(True)[:-1]))
    assert not chain.verify().ok


def test_secret_not_copied_into_reports_or_disk(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "t.py").write_text(f'API_KEY = "{SECRET}"\n')
    result = cli(tmp_path, "check", "t.py")
    assert SECRET not in result.stdout
    for f in (tmp_path / ".anchor").rglob("*"):
        if f.is_file():
            assert SECRET not in f.read_text(errors="ignore"), f


def test_heal_keeps_code_runnable(tmp_path):
    (tmp_path / "t.py").write_text(
        f'import subprocess\nAPI_KEY = "{SECRET}"\n'
        'subprocess.run("echo hi there", shell=True, check=True)\n'
    )
    cli(tmp_path, "check", "t.py")
    cli(tmp_path, "heal", "t.py", "--apply")
    run = subprocess.run(
        [sys.executable, "t.py"],
        capture_output=True,
        text=True,
        cwd=tmp_path,
    )
    assert run.returncode == 0, run.stderr


def test_external_checkpoint_catches_truncation_and_deletion(tmp_path, monkeypatch):
    """ANCHOR_DAC_CHECKPOINT on protected storage catches truncation/deletion."""
    monkeypatch.setenv("ANCHOR_DAC_CHECKPOINT", str(tmp_path / "witness"))
    chain = dac.DecisionAuditChain(tmp_path / "l" / "dac.jsonl", key=b"k")
    for _ in range(3):
        chain.append(dac.new_entry(
            function="f", jurisdiction="x", status="COMPLIANT",
            input_text="i", output_text="o",
            rules_evaluated=[], rule_hits=[]
        ))
    assert chain.verify().ok
    chain.path.write_text("".join(chain.path.read_text().splitlines(True)[:-1]))
    assert not chain.verify().ok
    chain.path.unlink()
    assert not chain.verify().ok