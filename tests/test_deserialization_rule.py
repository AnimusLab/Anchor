import pytest

from anchor.scanner import scan

CATCH = [
    "import pickle\npickle.loads(data)",
    "from pickle import load as ld\nld(f)",
    "import pickle\npickle.Unpickler(f).load()",
    "import yaml\nyaml.load(f)",
    "import yaml\nyaml.load(f, Loader=yaml.Loader)",
    "import yaml\nyaml.load(f, Loader=chosen)",
    "import yaml\nyaml.load_all(f, yaml.FullLoader)",
    "import yaml\nyaml.unsafe_load(f)",
]
IGNORE = [
    "import json\njson.loads(data)",
    "import yaml\nyaml.load(f, Loader=yaml.SafeLoader)",
    "from yaml import load, CSafeLoader\nload(f, CSafeLoader)",
    "import yaml\nyaml.safe_load(f)",
    "import pickle\npickle.dumps(obj)",
    "import pickle\npickle.loads(pickle.dumps(obj))",
    "from pickle import load",
]


def ids(tmp_path, code):
    (tmp_path / "a.py").write_text(code)
    return [f.rule_id for f in scan(tmp_path)[0]]


@pytest.mark.parametrize("code", CATCH)
def test_catches(tmp_path, code):
    assert ids(tmp_path, code) == ["SEC-008"]


@pytest.mark.parametrize("code", IGNORE)
def test_ignores(tmp_path, code):
    assert ids(tmp_path, code) == []