
import json
import subprocess
import sys

import pytest
from click.testing import CliRunner

from anchor.cli import cli
from anchor.core.redact import redact
from anchor.guard import enforce
from anchor.ledger import dac
from anchor.toolpolicy import HttpsHost, IntRange, Matches, OneOf, PathWithin, PolicyViolation, tool_policy

KEY = "sk-" + "proj-abcdefghijklmnopqrstuvwxyz0123456789ABCD"


@pytest.fixture(autouse=True)
def _in_tmp(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def rules(tmp_path, code):
    (tmp_path / "a.py").write_text(code)
    out = CliRunner().invoke(cli, ["check", "a.py", "--format", "json"]).output
    return {v["aggregated_rule_ids"] for v in json.loads(out[out.index("{"):])["violations"]}


@pytest.mark.parametrize("code,rule", [
    ("import subprocess\nsubprocess.run(\n    c,\n    shell=True,\n)\n", "SEC-007"),
    ("import subprocess\nsubprocess.run(c.strip(), shell=True)\n", "SEC-007"),
    ("import subprocess\nsubprocess.run(c, shell=flag)\n", "SEC-007"),
    ("from os import system as s\ns(c)\n", "SEC-007"),
    ("import subprocess as sp\nsp.run(args=c, shell=True)\n", "SEC-007"),
    ("import os\ngetattr(os, 'sys' + 'tem')(c)\n", "SEC-007"),
    ("import importlib\nimportlib.import_module('os').system(c)\n", "SEC-007"),
    ("def f(x):\n    g = eval\n    return g(x)\n", "SEC-010"),
    ("__builtins__['eval'](x)\n", "SEC-010"),
])
def test_alias_aware_sinks(tmp_path, code, rule):
    assert rule in rules(tmp_path, code)


@pytest.mark.parametrize("code", [
    "import subprocess\nsubprocess.run([c, '-l'], shell=False)\n",
    "from os import system\ndef f(system, x):\n    return system(x)\n",
    "import subprocess as sp\nsp = make_client()\nsp.run(x, shell=True)\n",
    "def f(model):\n    model.eval()\n",
])
def test_shadowed_and_safe_names_are_not_flagged(tmp_path, code):
    assert rules(tmp_path, code) == set()


@pytest.mark.parametrize("line", [
    f'API_KEY = "{KEY}"', 'password = "hunter2hunter2"', f"x = '{KEY}'", "h = 'Bearer abcdefgh12345678'",
])
def test_redaction(line):
    assert "REDACTED" in redact(line) and KEY not in redact(line) and "hunter2" not in redact(line)


def test_secret_never_reaches_output_or_disk(tmp_path):
    (tmp_path / "a.py").write_text(f'API_KEY = "{KEY}"\n')
    result = CliRunner().invoke(cli, ["check", "a.py"])
    assert KEY not in result.output
    for path in (tmp_path / ".anchor").rglob("*"):
        if path.is_file():
            assert KEY not in path.read_text(errors="ignore"), path
    assert (tmp_path / ".anchor" / "reports" / ".gitignore").read_text() == "*\n"


def test_heal_keeps_the_program_runnable(tmp_path):
    (tmp_path / "a.py").write_text(f'"""doc"""\nimport subprocess\nAPI_KEY = "{KEY}"\n'
                                   'subprocess.run("echo hi there", shell=True, check=True)\n')
    CliRunner().invoke(cli, ["heal", "--apply", "a.py"])
    text = (tmp_path / "a.py").read_text()
    assert "import os" in text and KEY not in text and "shell=True" in text
    assert subprocess.run([sys.executable, "a.py"], capture_output=True).returncode == 0


@enforce(authorize_amount=("amount", 1000))
def pay(amount=1):
    return amount


def test_amount_is_checked_however_it_is_passed():
    assert pay(500) == pay(amount=500) == 500 and pay() == 1
    for call in (lambda: pay(5000), lambda: pay(amount=5000)):
        with pytest.raises(PermissionError, match="AUT-002"):
            call()


@tool_policy(table=OneOf("orders"), limit=IntRange(1, 100), name=Matches(r"[a-z]+"),
             path=PathWithin("."), url=HttpsHost("api.example.com"))
def tool(table, limit, name="ok", path="f", url="https://api.example.com/x"):
    return "ran"


def test_policy_allows_declared_values():
    assert tool("orders", 5) == "ran"


@pytest.mark.parametrize("kwargs", [
    {"table": "users"}, {"limit": True}, {"limit": 101}, {"name": "a;drop"}, {"path": "../etc/passwd"},
    {"path": "/etc/passwd"}, {"url": "http://api.example.com"}, {"url": "https://api.example.com.evil.io"},
    {"url": "https://api.example.com@evil.io"}, {"url": "https://evil.io\\@api.example.com"},
])
def test_policy_denies_everything_else(kwargs):
    with pytest.raises(PolicyViolation):
        tool(**{"table": "orders", "limit": 5, **kwargs})


def test_policy_must_cover_every_parameter():
    with pytest.raises(TypeError):
        tool_policy(a=OneOf(1))(lambda a, b: None)


def test_external_checkpoint_catches_truncation_and_deletion(tmp_path, monkeypatch):
    monkeypatch.setenv("ANCHOR_DAC_CHECKPOINT", str(tmp_path / "witness"))
    chain = dac.DecisionAuditChain(tmp_path / "l" / "dac.jsonl", key=b"k")
    for _ in range(3):
        chain.append(dac.new_entry(function="f", jurisdiction="x", status="COMPLIANT", input_text="i",
                                   output_text="o", rules_evaluated=[], rule_hits=[]))
    assert chain.verify().ok
    chain.path.write_text("".join(chain.path.read_text().splitlines(True)[:-1]))
    assert not chain.verify().ok
    chain.path.unlink()
    assert not chain.verify().ok


@pytest.mark.parametrize("value", [
    "DROP\nTABLE users;", "DROP\tTABLE users;", "ＤＲＯＰ ＴＡＢＬＥ users;", {"q": ["DROP\nTABLE users;"]},
])
def test_guard_matches_the_text_the_tool_receives(value):
    from anchor.guard import guard

    with pytest.raises(PermissionError):
        guard(raise_on_violation=True)(lambda x: "ran")(value)
