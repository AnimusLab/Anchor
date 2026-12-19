"""Regressions found testing 6.2.0 from a client's side."""
import json
import subprocess
import sys

import pytest
from click.testing import CliRunner

from anchor.cli import cli
from anchor.core.redact import redact
from anchor.toolpolicy import IntRange, tool_policy

KEY = "sk-" + "proj-abcdefghijklmnopqrstuvwxyz1234567890ABCD"
GH = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"


@pytest.fixture(autouse=True)
def _in_tmp(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def check(tmp_path, code):
    (tmp_path / "a.py").write_text(code)
    out = CliRunner().invoke(cli, ["check", "a.py", "--format", "json"]).output
    return json.loads(out[out.index("{"):])


def found(tmp_path, code):
    return {(v["aggregated_rule_ids"], v["detector_ids"]) for v in check(tmp_path, code)["violations"]}


@pytest.mark.parametrize("code,rule", [
    ("import pickle as p\ndef f(b): return p.loads(b)\n", "SEC-023"),
    ("from pickle import loads\ndef f(b): return loads(b)\n", "SEC-023"),
    ("import yaml\ndef f(b): return yaml.load(b)\n", "SEC-023"),
    ("import yaml as y\ndef f(b): return y.load(b, Loader=y.Loader)\n", "SEC-023"),
    ("import subprocess\ndef f(c, **opts): subprocess.run(c, **opts)\n", "SEC-007"),
    ("from subprocess import *\ndef f(c): run(c, shell=True)\n", "SEC-007"),
    ("from os import *\ndef f(c): system(c)\n", "SEC-007"),
    ("import os\ndef f(c): os.execvp('sh', ['sh', '-c', c])\n", "SEC-007"),
    ("import os\ndef f(prog, a): os.execv(prog, [prog, a])\n", "SEC-007"),
    ("import os\ndef f(c): os.spawnlp(os.P_WAIT, 'bash', 'bash', '-c', c)\n", "SEC-007"),
])
def test_remaining_sink_shapes(tmp_path, code, rule):
    assert rule in {r for r, _ in found(tmp_path, code)}


@pytest.mark.parametrize("code", [
    "import yaml\ndef f(b): return yaml.safe_load(b)\n",
    "import yaml\ndef f(b): return yaml.load(b, Loader=yaml.SafeLoader)\n",
    "import subprocess\ndef f(c): subprocess.run(['ls', c], **{'check': True})\n",
    "import os, sys\nos.execv(sys.executable, [sys.executable, 'x.py'])\n",
    "import os\nos.execvp('ls', ['ls', '-l'])\n",
    "from subprocess import *\ndef f(run): run('x', shell=True)\n",
])
def test_remaining_shapes_do_not_flag_safe_code(tmp_path, code):
    assert found(tmp_path, code) == set()


def test_constant_payload_is_not_added_by_the_syntax_tree_layer(tmp_path):
    hits = found(tmp_path, "import pickle as p\nobj = p.loads(b'x')\n")
    assert not [d for _, d in hits if d.startswith("AST-")]


def test_emitted_detector_ids_are_the_declared_ones(tmp_path):
    report = check(tmp_path, "from os import system as s\nimport pickle as p\ndef f(c): s(c); p.loads(c)\n")
    declared = {r["detector_id"] for r in report["scan_coverage"]["detectors_executed"]["python_semantic"]}
    emitted = {i.strip() for v in report["violations"] for i in v["detector_ids"].split(",")}
    assert {"AST-SEC-007-SHELL", "AST-SEC-023-DESER"} <= emitted
    assert emitted <= declared | {i for i in emitted if not i.startswith("AST")}


@pytest.mark.parametrize("line", [
    f'GH = "{GH}"', 'URL = "postgresql://admin:S3cretPassw0rd@db.internal/prod"',
    'STRIPE = "sk_live_' + "51Habcdefghijklmnop" + '"', f'h = {{"Authorization": "Bearer {GH}"}}',
])
def test_redaction_formats(line):
    out = redact(line)
    for secret in (GH, "S3cretPassw0rd", "51Habcdefghijklmnop"):
        assert secret not in out
    assert "REDACTED" in out


def test_no_report_file_keeps_any_secret(tmp_path):
    (tmp_path / "a.py").write_text(f'KEY = "{KEY}"\nGH = "{GH}"\nDB = "postgresql://u:S3cretPassw0rd@h/d"\n')
    result = CliRunner().invoke(cli, ["check", "a.py"])
    CliRunner().invoke(cli, ["heal", "a.py"])
    assert not any(s in result.output for s in (KEY, GH, "S3cretPassw0rd"))
    for path in (tmp_path / ".anchor").rglob("*"):
        if path.is_file():
            text = path.read_text(errors="ignore")
            assert not any(s in text for s in (KEY, GH, "S3cretPassw0rd")), path


@pytest.mark.parametrize("call", [
    'subprocess.run(["echo hello world"], shell=True, check=True)',
    'subprocess.run("echo hello world", shell=True, check=True)',
    'subprocess.run(["echo", "hi"], shell=True, check=True)',
])
def test_heal_never_rewrites_shell_true(tmp_path, call):
    source = f"import subprocess\n{call}\n"
    (tmp_path / "a.py").write_text(source)
    CliRunner().invoke(cli, ["heal", "--apply", "a.py"])
    assert (tmp_path / "a.py").read_text() == source


def test_heal_preserves_line_endings_and_adds_the_import(tmp_path):
    (tmp_path / "a.py").write_text(f'"""doc"""\r\nimport sys\r\nOPENAI_API_KEY = "{KEY}"\r\nprint(len(OPENAI_API_KEY))\r\n',
                                   newline="")
    CliRunner().invoke(cli, ["heal", "--apply", "a.py"])
    raw = (tmp_path / "a.py").read_bytes()
    assert raw.count(b"\r\n") == raw.count(b"\n") and KEY.encode() not in raw
    assert b"import os" in raw
    assert subprocess.run([sys.executable, "a.py"], capture_output=True).returncode == 0


def test_heal_refuses_an_edit_that_breaks_the_file(tmp_path, monkeypatch):
    from anchor.core import healer

    path = tmp_path / "a.py"
    path.write_text("x = (1,\n     2)\n")
    suggestion = healer.HealSuggestion("SEC-010", str(path), 1, "x = (1,", "x = (1,,", "broken", True)
    assert healer.apply_fix(suggestion) is False
    assert path.read_text() == "x = (1,\n     2)\n"
    assert not list(tmp_path.glob("*.anchor-tmp"))


def test_tool_policy_on_methods_needs_no_rule_for_self():
    class Tools:
        @tool_policy(n=IntRange(0, 5))
        def get(self, n):
            return n

        @classmethod
        def make(cls):
            return cls

    assert Tools().get(3) == 3
    with pytest.raises(PermissionError):
        Tools().get(9)
    with pytest.raises(TypeError):
        tool_policy(n=IntRange(0, 5))(lambda self, n, extra: None)
