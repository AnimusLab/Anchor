import pytest

from anchor.cli import main
from anchor.scanner import scan

CATCH = [
    "import subprocess\nsubprocess.run(c, shell=True)",
    "import subprocess as sp\nsp.Popen(c, shell=True)",
    "from subprocess import run as r\nr(c, shell=True)",
    "import os\nos.system(c)",
]
IGNORE = [
    "import subprocess\nsubprocess.run(['ls'])",
    "import subprocess\nsubprocess.run(c, shell=False)",
    "# os.system(c)\nx = 'os.system(c)'",
    "def run(c, shell): pass\nrun(1, shell=True)",
]


@pytest.mark.parametrize("code", CATCH)
def test_catches(tmp_path, code):
    (tmp_path / "a.py").write_text(code)
    assert [f.rule_id for f in scan(tmp_path)[0]] == ["SEC-007"]


@pytest.mark.parametrize("code", IGNORE)
def test_ignores(tmp_path, code):
    (tmp_path / "a.py").write_text(code)
    assert scan(tmp_path)[0] == []


def test_broken_file_is_not_clean(tmp_path):
    (tmp_path / "a.py").write_text("def (:")
    assert main(["check", str(tmp_path)]) == 2


def test_empty_folder_is_not_clean(tmp_path):
    assert main(["check", str(tmp_path)]) == 2

@pytest.mark.xfail(strict=True, reason="known limit: redefined imports are not tracked")
def test_redefined_import_is_ignored(tmp_path):
    code = "from subprocess import run\ndef run(c, shell): pass\nrun(1, shell=True)"
    (tmp_path / "a.py").write_text(code)
    assert scan(tmp_path)[0] == []