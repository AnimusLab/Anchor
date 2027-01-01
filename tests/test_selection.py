import yaml

from anchor.cli import main


def result(root):
    return yaml.safe_load((root / ".anchor" / "reports" / "result.anchor").read_text())


def test_selection_is_saved_and_reported(tmp_path):
    (tmp_path / "a.py").write_text("import os\nos.system('x')")
    (tmp_path / ".env").write_text("TOKEN=not-read")
    assert main(["init", str(tmp_path), "--domains", "security", "--frameworks", "owasp"]) == 0
    assert main(["check", str(tmp_path)]) == 1
    data = result(tmp_path)
    assert data["findings"][0]["file"] == "a.py"
    refs = data["findings"][0]["references"]
    assert "OWASP-002" in refs and not any(r.startswith("FINOS") for r in refs)
    assert "privacy" in data["selection"]["domains_left_out"]
    assert "not-read" not in yaml.safe_dump(data)


def test_leaving_out_every_working_rule_is_not_clean(tmp_path):
    (tmp_path / "a.py").write_text("x = 1")
    assert main(["init", str(tmp_path), "--domains", "privacy"]) == 0
    assert main(["check", str(tmp_path)]) == 2


def test_unknown_domain_is_rejected(tmp_path):
    assert main(["init", str(tmp_path), "--domains", "secrity"]) == 2
    assert not (tmp_path / ".anchor").exists()


def test_check_without_init_writes_nothing(tmp_path):
    (tmp_path / "a.py").write_text("x = 1")
    assert main(["check", str(tmp_path)]) == 0
    assert not (tmp_path / ".anchor").exists()