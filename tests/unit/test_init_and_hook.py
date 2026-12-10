import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

import anchor
import anchor.cli as cli_mod
from anchor.cli import cli

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
PKG_ROOT = str(Path(anchor.__file__).resolve().parent.parent)


def _git(repo, *args, env_extra=None):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
    env["PYTHONPATH"] = PKG_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    env.update(env_extra or {})
    # git/anchor emit UTF-8; decoding with the locale codec (cp1252 on Windows) loses the output.
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    _git(tmp_path, "init", "-q")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _init(*args):
    result = CliRunner().invoke(cli, ["init", "--no-prompt", *args])
    assert result.exit_code == 0, result.output
    return result.output


# --- private key protection ------------------------------------------------------

def test_private_key_is_gitignored_by_default(repo):
    out = _init()
    assert ".anchor/keys/ed25519_private.pem" in (repo / ".gitignore").read_text().splitlines()
    assert ".anchor/cache/" not in (repo / ".gitignore").read_text()  # cache entry is still opt-in
    assert "private key to .gitignore" in out
    _git(repo, "add", "-A")
    staged = _git(repo, "diff", "--cached", "--name-only").stdout
    assert "ed25519_private.pem" not in staged


def test_gitignore_flag_adds_cache_too_and_is_idempotent(repo):
    _init("--gitignore")
    _init("--gitignore")
    lines = (repo / ".gitignore").read_text().splitlines()
    assert lines.count(".anchor/cache/") == 1
    assert lines.count(".anchor/keys/ed25519_private.pem") == 1


def test_init_prompts_for_gitignore_and_hook_only_once(repo, monkeypatch):
    monkeypatch.setattr("anchor.cli._stdin_is_interactive", lambda: True)
    result = CliRunner().invoke(cli, ["init"], input="n\nn\nn\n")
    assert result.exit_code == 0, result.output
    assert result.output.count("Add `.anchor/cache/` to `.gitignore`?") == 1
    assert result.output.count("Install Git pre-commit hook?") == 1
    assert result.output.count("Register public identity with AnimusLab Registry?") == 1


CONSENT_QUESTIONS = (
    "Add `.anchor/cache/` to `.gitignore`?",
    "Install Git pre-commit hook?",
    "Register public identity with AnimusLab Registry?",
)


def _init_interactively(monkeypatch, answers):
    monkeypatch.setattr("anchor.cli._stdin_is_interactive", lambda: True)
    result = CliRunner().invoke(cli, ["init"], input="\n".join(answers) + "\n")
    assert result.exit_code == 0, result.output
    return result.output


def test_init_accepting_each_consent_performs_each_action_once(repo, monkeypatch):
    out = _init_interactively(monkeypatch, ["y", "y", "y"])

    assert out.count("   [OK] Added `.anchor/cache/` & private key to .gitignore") == 1
    assert out.count("   [OK] Installed Git pre-commit hook") == 1
    assert out.count("   [NOT SENT]") == 1

    gitignore = (repo / ".gitignore").read_text().splitlines()
    assert gitignore.count(".anchor/cache/") == 1
    assert gitignore.count(".anchor/keys/ed25519_private.pem") == 1

    hook = (repo / ".git/hooks/pre-commit").read_text()
    assert hook.count("# anchor-managed-pre-commit:v1") == 1
    # A managed hook must not be backed up as though it were a foreign hook.
    assert not (repo / ".git/hooks/pre-commit.bak").exists()


def test_declining_registration_keeps_the_public_key_local(repo, monkeypatch):
    def _no_network(*_args, **_kwargs):
        raise AssertionError("anchor init must not make network calls")

    monkeypatch.setattr("socket.socket.connect", _no_network)
    out = _init_interactively(monkeypatch, ["n", "n", "n"])

    pub_path = repo / ".anchor/keys/ed25519_public.pem"
    priv_path = repo / ".anchor/keys/ed25519_private.pem"
    assert pub_path.is_file() and priv_path.is_file()
    public_key = pub_path.read_text().strip()
    assert len(public_key) == 64
    assert all(char in "0123456789abcdef" for char in public_key.lower())
    assert public_key != priv_path.read_text().strip()
    assert out.count("   [LOCAL ONLY]") == 1
    assert "[NOT SENT]" not in out
    assert "queued" not in out


def test_repeated_init_is_idempotent_for_completed_setup(repo, monkeypatch):
    first = _init_interactively(monkeypatch, ["y", "y", "y"])
    private_key = (repo / ".anchor/keys/ed25519_private.pem").read_text()
    public_key = (repo / ".anchor/keys/ed25519_public.pem").read_text()
    hook = (repo / ".git/hooks/pre-commit").read_text()
    governance_files = {
        p.relative_to(repo / ".anchor") for p in (repo / ".anchor").rglob("*.anchor")
    }

    second = _init_interactively(monkeypatch, ["y", "y", "y"])

    assert (repo / ".anchor/keys/ed25519_private.pem").read_text() == private_key
    assert (repo / ".anchor/keys/ed25519_public.pem").read_text() == public_key
    assert (repo / ".git/hooks/pre-commit").read_text() == hook
    assert not (repo / ".git/hooks/pre-commit.bak").exists()
    assert "[BACKUP]" not in second

    gitignore = (repo / ".gitignore").read_text().splitlines()
    assert gitignore.count(".anchor/cache/") == 1
    assert gitignore.count(".anchor/keys/ed25519_private.pem") == 1

    assert {
        p.relative_to(repo / ".anchor") for p in (repo / ".anchor").rglob("*.anchor")
    } == governance_files
    assert not (repo / ".anchor" / "governance").exists()
    assert first.count("   [OK] Installed Git pre-commit hook") == 1
    assert second.count("   [OK] Installed Git pre-commit hook") == 1


def test_no_prompt_mode_never_asks_for_consent(repo):
    result = CliRunner().invoke(cli, ["init", "--no-prompt"], input="")
    assert result.exit_code == 0, result.output
    for question in CONSENT_QUESTIONS:
        assert question not in result.output
    assert ".anchor/keys/ed25519_private.pem" in (repo / ".gitignore").read_text()
    assert not (repo / ".git/hooks/pre-commit").exists()


def test_non_tty_without_no_prompt_does_not_block(repo):
    # CliRunner supplies a non-tty stdin, matching CI / Docker / piped input.
    result = CliRunner().invoke(cli, ["init"], input="")
    assert result.exit_code == 0, result.output
    for question in CONSENT_QUESTIONS:
        assert question not in result.output


def test_explicit_flags_skip_their_prompts_but_still_act(repo, monkeypatch):
    monkeypatch.setattr("anchor.cli._stdin_is_interactive", lambda: True)
    result = CliRunner().invoke(cli, ["init", "--gitignore", "--hook"], input="n\n")
    assert result.exit_code == 0, result.output
    assert "Add `.anchor/cache/` to `.gitignore`?" not in result.output
    assert "Install Git pre-commit hook?" not in result.output
    assert ".anchor/cache/" in (repo / ".gitignore").read_text()
    assert (repo / ".git/hooks/pre-commit").is_file()


def test_all_flag_explicitly_uses_every_bundled_pack(repo):
    out = _init("--all")
    package_governance = Path(anchor.__file__).resolve().parent / "governance"
    expected = {p.relative_to(package_governance) for p in package_governance.rglob("*.anchor")}
    copied = {p.relative_to(repo / ".anchor") for p in (repo / ".anchor").rglob("*.anchor")}
    assert expected <= copied
    assert "All bundled governance packs selected" in out
    assert "Selective governance-pack loading is not implemented" not in out


def test_selective_pack_options_warn_but_preserve_all_pack_behavior(repo):
    out = _init("--domains", "security")
    package_governance = Path(anchor.__file__).resolve().parent / "governance"
    assert "Selective governance-pack loading is not implemented" in out
    assert (repo / ".anchor" / "government" / "EU_AI_Act.anchor").exists()
    assert (repo / ".anchor" / "domains" / "security.anchor").exists()


def test_existing_gitignore_without_trailing_newline_is_preserved(repo):
    (repo / ".gitignore").write_text("node_modules")
    _init()
    assert (repo / ".gitignore").read_text().splitlines()[0] == "node_modules"


def test_outside_a_git_repo_gitignore_is_not_created(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _init()
    assert not (tmp_path / ".gitignore").exists()


# --- hook --------------------------------------------------------------------------

def test_hook_uses_the_installing_interpreter(repo):
    _init("--hook")
    hook = (repo / ".git/hooks/pre-commit").read_text()
    assert cli_mod._quote_hook_executable(sys.executable) in hook
    assert os.access(repo / ".git/hooks/pre-commit", os.X_OK)


def test_hook_install_without_existing_hook_creates_managed_hook(repo):
    hooks = repo / ".git/hooks"
    (hooks / "pre-commit").unlink(missing_ok=True)
    _init("--hook")
    installed = (hooks / "pre-commit").read_text()
    assert "# anchor-managed-pre-commit:v1" in installed
    assert not (hooks / "pre-commit.bak").exists()


def test_repeated_hook_install_preserves_original_backup(repo):
    hooks = repo / ".git/hooks"
    hooks.mkdir(exist_ok=True)
    custom = "#!/bin/sh\necho original\n"
    (hooks / "pre-commit").write_text(custom)
    _init("--hook")
    installed = (hooks / "pre-commit").read_text()
    _init("--hook")
    assert (hooks / "pre-commit.bak").read_text() == custom
    assert (hooks / "pre-commit").read_text() == installed


def test_existing_backup_blocks_custom_hook_replacement(repo):
    hooks = repo / ".git/hooks"
    hooks.mkdir(exist_ok=True)
    (hooks / "pre-commit").write_text("#!/bin/sh\necho custom\n")
    (hooks / "pre-commit.bak").write_text("#!/bin/sh\necho saved-backup\n")
    result = CliRunner().invoke(cli, ["init", "--no-prompt", "--hook"])
    assert result.exit_code != 0
    assert "Refusing to overwrite existing backup" in result.output
    assert "echo custom" in (hooks / "pre-commit").read_text()
    assert "echo saved-backup" in (hooks / "pre-commit.bak").read_text()


def test_hook_uninstall_restores_custom_hook(repo):
    hooks = repo / ".git/hooks"
    hooks.mkdir(exist_ok=True)
    custom = "#!/bin/sh\necho custom\n"
    (hooks / "pre-commit").write_text(custom)
    _init("--hook")
    result = CliRunner().invoke(cli, ["hook", "uninstall"])
    assert result.exit_code == 0, result.output
    assert (hooks / "pre-commit").read_text() == custom
    assert not (hooks / "pre-commit.bak").exists()


def test_hook_uninstall_removes_anchor_hook_without_backup(repo):
    hooks = repo / ".git/hooks"
    _init("--hook")
    result = CliRunner().invoke(cli, ["hook", "uninstall"])
    assert result.exit_code == 0, result.output
    assert not (hooks / "pre-commit").exists()


def test_hook_uninstall_refuses_to_remove_unmanaged_hook(repo):
    hooks = repo / ".git/hooks"
    hooks.mkdir(exist_ok=True)
    custom = "#!/bin/sh\necho custom\n"
    (hooks / "pre-commit").write_text(custom)
    result = CliRunner().invoke(cli, ["hook", "uninstall"])
    assert result.exit_code != 0
    assert (hooks / "pre-commit").read_text() == custom


def test_hook_install_skips_outside_git_repository(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(cli, ["init", "--no-prompt", "--hook"])
    assert result.exit_code == 0, result.output
    assert "not inside a Git repository" in result.output


def test_hook_shell_path_quoting_is_portable():
    assert cli_mod._quote_hook_executable(r"C:\Program Files\Python\python.exe", windows=True) == "'C:/Program Files/Python/python.exe'"
    assert cli_mod._quote_hook_executable("/opt/Python 3/bin/python", windows=False) == "'/opt/Python 3/bin/python'"


def test_hook_blocks_bad_staged_file_of_any_language(repo):
    _init("--hook")
    (repo / "bad.js").write_text("function f(x){ eval(x); }\n")
    _git(repo, "add", "bad.js")
    result = _git(repo, "commit", "-m", "x")
    assert result.returncode != 0
    assert "SEC-010" in result.stdout + result.stderr


def test_hook_only_checks_staged_files(repo):
    _init("--hook")
    (repo / "bad.py").write_text("eval(x)\n")          # never staged
    (repo / "good.py").write_text("x = 1\n")
    _git(repo, "add", "good.py")
    result = _git(repo, "commit", "-m", "x")
    assert result.returncode == 0, result.stdout + result.stderr


def test_hook_skips_when_nothing_is_staged(repo):
    _init("--hook")
    result = _git(repo, "commit", "--allow-empty", "-m", "empty")
    assert result.returncode == 0


def test_hook_backs_up_an_existing_hook(repo):
    hooks = repo / ".git/hooks"
    hooks.mkdir(exist_ok=True)
    (hooks / "pre-commit").write_text("#!/bin/sh\necho mine\n")
    _init("--hook")
    assert "echo mine" in (hooks / "pre-commit.bak").read_text()


# --- honest registry / hub messages -----------------------------------------------

def test_registry_message_does_not_claim_the_key_was_queued(repo):
    # CliRunner stdin is not a tty, so this exercises the non-interactive path.
    # The interactive "y" answer is covered by test_all_consent_prompts_appear_once_in_a_real_pty.
    result = CliRunner().invoke(cli, ["init"], input="n\nn\ny\n")
    assert "queued" not in result.output and "REGISTERED" not in result.output
    assert "NOT SENT" in result.output or "LOCAL ONLY" in result.output


def test_hub_key_is_not_echoed_or_claimed_as_provisioned(repo):
    out = _init("--hub-key", "hub_live_ABCDEFGHIJKLMNOP", "--project-key", "proj_xyz")
    assert "hub_live" not in out
    assert "Provisioned" not in out
    assert "not validated" in out


_PTY_PROMPTS = (
    b"Add `.anchor/cache/` to `.gitignore`?",
    b"Install Git pre-commit hook?",
    b"Register public identity with AnimusLab Registry?",
)


def _run_init_pty(repo, answer: bytes) -> str:
    import pty
    import select
    import time

    pid, fd = pty.fork()
    if pid == 0:  # child
        os.environ["PYTHONPATH"] = PKG_ROOT
        os.chdir(str(repo))
        os.execv(sys.executable, [sys.executable, "-m", "anchor", "init"])

    out = b""
    answered = 0
    status = None
    deadline = time.time() + 60
    while time.time() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                chunk = b""
            if not chunk:
                break
            out += chunk
            while answered < len(_PTY_PROMPTS) and _PTY_PROMPTS[answered] in out:
                os.write(fd, answer)
                answered += 1
        done, wait_status = os.waitpid(pid, os.WNOHANG)
        if done:
            status = wait_status
            while True:
                ready, _, _ = select.select([fd], [], [], 0.2)
                if not ready:
                    break
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                out += chunk
            break
    else:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
        raise AssertionError("anchor init did not finish in a pty")

    if status is None:
        _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0, out.decode(errors="replace")
    return out.decode(errors="replace")


@pytest.mark.skipif(sys.platform == "win32", reason="needs a POSIX pty")
def test_all_consent_prompts_appear_once_in_a_real_pty(repo):
    text = _run_init_pty(repo, b"y\n")

    for prompt in _PTY_PROMPTS:
        assert text.count(prompt.decode()) == 1, text
    assert text.count("   [OK] Installed Git pre-commit hook") == 1
    assert text.count("   [NOT SENT]") == 1
    assert "queued" not in text and "[REGISTERED]" not in text


@pytest.mark.skipif(sys.platform == "win32", reason="needs a POSIX pty")
def test_pty_declining_each_consent_has_no_side_effects(repo):
    text = _run_init_pty(repo, b"n\n")

    assert ".anchor/cache/" not in (repo / ".gitignore").read_text()
    assert not (repo / ".git/hooks/pre-commit").exists()
    assert "   [LOCAL ONLY]" in text
    assert "[NOT SENT]" not in text


