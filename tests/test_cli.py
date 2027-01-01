from anchor.cli import main

SHELL = "import os\nos.system('ls')\n"


def test_finding_shows_severity_and_coverage(tmp_path, capsys):
    (tmp_path / "a.py").write_text(SHELL)
    assert main(["check", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "BLOCKER SEC-007" in out
    assert "rules have a detector" in out


def test_project_policy_is_used(tmp_path, capsys):
    (tmp_path / "a.py").write_text(SHELL)
    (tmp_path / ".anchor").mkdir()
    (tmp_path / ".anchor" / "policy.anchor").write_text("rules:\n  SEC-007: error\n")
    assert main(["check", str(tmp_path)]) == 1
    assert "ERROR SEC-007" in capsys.readouterr().out


def test_missing_named_policy_is_an_error(tmp_path):
    (tmp_path / "a.py").write_text(SHELL)
    assert main(["check", str(tmp_path), "--policy", str(tmp_path / "no.anchor")]) == 2

def test_missing_path_says_so(tmp_path, capsys):
    assert main(["check", str(tmp_path / "nowhere")]) == 2
    captured = capsys.readouterr()
    assert "does not exist" in captured.err
    assert "0 findings" not in captured.out