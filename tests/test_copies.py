from anchor.cli import main


def test_init_copies_selected_files_and_says_so(tmp_path, capsys):
    assert main(["init", str(tmp_path), "--domains", "security"]) == 0
    assert "loaded domains/security.anchor" in capsys.readouterr().out
    assert (tmp_path / ".anchor" / "domains" / "security.anchor").exists()
    assert not (tmp_path / ".anchor" / "domains" / "privacy.anchor").exists()


def test_check_ignores_the_copies_and_init_restores_them(tmp_path):
    (tmp_path / "a.py").write_text("import os\nos.system('x')")
    main(["init", str(tmp_path), "--all"])
    copy = tmp_path / ".anchor" / "domains" / "security.anchor"
    copy.write_text("rules: []")
    assert main(["check", str(tmp_path)]) == 1
    assert main(["init", str(tmp_path)]) == 0
    assert "SEC-007" in copy.read_text()