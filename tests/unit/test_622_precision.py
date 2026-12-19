"""Precision rules for the syntax-tree sink detector, and the true positives they must not hide."""
import ast
import json

import pytest
from click.testing import CliRunner

from anchor.cli import cli
from anchor.scanner.python_calls import find_sinks


def sinks(source):
    return [(line, rule) for line, rule, _ in find_sinks(ast.parse(source))]


FLAGGED = [
    # A round trip is safe only when the bytes come straight from the serialiser.
    "import pickle\ndef f(x, data): return pickle.loads(pickle.dumps(x) + data)\n",
    "import pickle\ndef f(x, data, c): return pickle.loads(pickle.dumps(x) if c else data)\n",
    "import pickle\ndef f(data): return pickle.loads(data)\n",
    "import pickle\nfrom mylib import dumps\ndef f(x): return pickle.loads(dumps(x))\n",
    # YAML: only loaders that build plain data count as safe.
    "import yaml\ndef f(b): return yaml.load(b, Loader=yaml.Loader)\n",
    "import yaml\ndef f(b): return yaml.load(b, Loader=yaml.UnsafeLoader)\n",
    "import yaml\ndef f(b): return yaml.load(b, yaml.FullLoader)\n",
    "import yaml\ndef f(b): return yaml.full_load(b)\n",
    "import yaml\ndef f(b): return yaml.unsafe_load(b)\n",
    "import yaml\ndef f(b): return yaml.full_load(b, Loader=yaml.SafeLoader)\n",
    "import yaml\nfrom mylib import SafeLoader\ndef f(b): return yaml.load(b, Loader=SafeLoader)\n",
    "import yaml\ndef f(b, Loader): return yaml.load(b, Loader=Loader)\n",
    "import yaml\nclass L(yaml.FullLoader): pass\ndef f(b): return yaml.load(b, Loader=L)\n",
    "import yaml\nclass A(yaml.SafeLoader): pass\nclass B(A, yaml.UnsafeLoader): pass\ndef f(b): return yaml.load(b, Loader=B)\n",
    "import yaml\nfrom mylib import Base\nclass L(Base): pass\ndef f(b): return yaml.load(b, Loader=L)\n",
    "import yaml\nclass L(yaml.SafeLoader): pass\ndef f(b, L): return yaml.load(b, Loader=L)\n",
    # shell=True, or an unknown command, still counts when options are splatted.
    "import subprocess\ndef f(cmd, **o): subprocess.run(cmd, **o)\n",
    "import subprocess\ndef f(cmd, **o): subprocess.run(cmd.split(), **o)\n",
    "import subprocess\ndef f(argv, **o): subprocess.run(argv, **o)\n",
    "import subprocess\ndef f(a, **o): subprocess.run([a], shell=True, **o)\n",
    "import subprocess\ndef f(a, s, **o): subprocess.run([a], shell=s, **o)\n",
    "import subprocess\ndef f(x, **o): subprocess.run('ls ' + x, **o)\n",
]

CLEAN = [
    "import pickle\ndef f(x): return pickle.loads(pickle.dumps(x))\n",
    "import pickle as p\ndef f(x, proto): return p.loads(p.dumps(x, proto))\n",
    "from pickle import dumps, loads\ndef f(x): return loads(dumps(x))\n",
    "import marshal\ndef f(x): return marshal.loads(marshal.dumps(x))\n",
    "import yaml\ndef f(b): return yaml.load(b, Loader=yaml.SafeLoader)\n",
    "import yaml\ndef f(b): return yaml.load(b, yaml.CSafeLoader)\n",
    "import yaml\ndef f(b): return yaml.load(b, Loader=yaml.BaseLoader)\n",
    "import yaml as y\ndef f(b): return y.load(b, Loader=y.SafeLoader)\n",
    "from yaml import load, SafeLoader as SL\ndef f(b): return load(b, SL)\n",
    "import yaml\nclass L(yaml.SafeLoader): pass\ndef f(b): return yaml.load(b, Loader=L)\n",
    "import yaml\nclass A(yaml.SafeLoader): pass\nclass B(A): pass\ndef f(b): return yaml.load(b, Loader=B)\n",
    "import subprocess\ndef f(a, **o): subprocess.run([a, '-l'], **o)\n",
    "import subprocess\ndef f(a, rest, **o): subprocess.run([a] + rest, **o)\n",
    "import subprocess\ndef f(a, rest, **o): subprocess.run([a] + [str(r) for r in rest], **o)\n",
    "import subprocess\ndef f(a, **o): subprocess.Popen((a, 'x'), **o)\n",
    "import subprocess\ndef f(a, **o): subprocess.run(['ls', a], **{'check': True})\n",
]


@pytest.mark.parametrize("source", FLAGGED)
def test_true_positives_are_kept(source):
    assert sinks(source), source


@pytest.mark.parametrize("source", CLEAN)
def test_known_safe_forms_are_not_reported(source):
    assert sinks(source) == [], source


def report_for(tmp_path, monkeypatch, source):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.py").write_text(source)
    out = CliRunner().invoke(cli, ["check", "a.py", "--format", "json"]).output
    return json.loads(out[out.index("{"):])["violations"]


def test_round_trips_and_safe_loaders_are_not_reported(tmp_path, monkeypatch):
    violations = report_for(tmp_path, monkeypatch,
                            "import pickle, yaml\n"
                            "def clone(x): return pickle.loads(pickle.dumps(x))\n"
                            "def read(b): return yaml.load(b, Loader=yaml.SafeLoader)\n")
    assert violations == []


def test_one_defect_is_reported_once(tmp_path, monkeypatch):
    violations = report_for(tmp_path, monkeypatch,
                            "import pickle, yaml\n"
                            "import pickle as p\n"
                            "def a(data): return pickle.loads(data)\n"
                            "def b(data): return p.loads(data)\n"
                            "def c(data): return yaml.full_load(data)\n"
                            "def d(x, data): return pickle.loads(pickle.dumps(x) + data)\n")
    lines = sorted(v["line"] for v in violations)
    assert lines == [3, 4, 5, 6]  # one violation per defect, none duplicated


def test_text_rule_still_reports_other_deserializers(tmp_path, monkeypatch):
    violations = report_for(tmp_path, monkeypatch,
                            "import torch, shelve\n"
                            "def a(path): return torch.load(path)\n"
                            "def b(path): return shelve.open(path)\n")
    assert {v["aggregated_rule_ids"] for v in violations} >= {"SEC-023"}


def test_same_rule_from_two_layers_is_reported_once(tmp_path, monkeypatch):
    violations = report_for(tmp_path, monkeypatch,
                            "import pickle\ndef a(x): return pickle.loads(x)\n"
                            "def b(fh): return pickle.load(fh)\n")
    assert [(v["line"], v["aggregated_rule_ids"]) for v in violations] == [(2, "SEC-023"), (3, "SEC-023")]


def test_taint_finding_still_replaces_the_pattern_finding(tmp_path, monkeypatch):
    # An untrusted parameter name is a stronger signal, so SEC-008 wins, as before.
    violations = report_for(tmp_path, monkeypatch, "import pickle\ndef a(data): return pickle.loads(data)\n")
    assert [(v["line"], v["aggregated_rule_ids"]) for v in violations] == [(2, "SEC-008")]
