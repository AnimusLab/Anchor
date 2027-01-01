from anchor.cli import main


def test_init_creates_a_usable_policy_and_no_hook(tmp_path):
    (tmp_path / ".git" / "hooks").mkdir(parents=True)
    (tmp_path / "a.py").write_text("x = 1")
    assert main(["init", str(tmp_path)]) == 0
    assert not (tmp_path / ".git" / "hooks" / "pre-commit").exists()
    assert main(["check", str(tmp_path)]) == 0


def test_init_never_overwrites(tmp_path):
    hooks = tmp_path / ".git" / "hooks"
    hooks.mkdir(parents=True)
    (hooks / "pre-commit").write_text("mine")
    (tmp_path / ".anchor").mkdir()
    (tmp_path / ".anchor" / "policy.anchor").write_text("mine")
    assert main(["init", str(tmp_path), "--hook"]) == 0
    assert (hooks / "pre-commit").read_text() == "mine"
    assert (tmp_path / ".anchor" / "policy.anchor").read_text() == "mine"


def test_hook_flag_installs_it(tmp_path):
    (tmp_path / ".git" / "hooks").mkdir(parents=True)
    assert main(["init", str(tmp_path), "--hook"]) == 0
    assert "anchor check ." in (tmp_path / ".git" / "hooks" / "pre-commit").read_text()