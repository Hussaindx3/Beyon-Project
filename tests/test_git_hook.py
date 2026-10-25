"""The local Git hook that refuses a commit on main (.githooks/pre-commit; worklog, 21 and 25 Oct)."""
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parent.parent / ".githooks" / "pre-commit"


@pytest.mark.skipif(shutil.which("git") is None or shutil.which("sh") is None, reason="needs git and sh")
def test_a_commit_on_main_is_refused_and_a_commit_on_a_branch_is_not(tmp_path):
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    shutil.copy(HOOK, hooks / "pre-commit")
    (hooks / "pre-commit").chmod(stat.S_IRWXU)
    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*args):
        return subprocess.run(["git", "-c", f"core.hooksPath={hooks}", "-c", "user.name=Test",
                               "-c", "user.email=test@example.com", *args], cwd=repo, capture_output=True, text=True)

    git("init", "-q", "-b", "main")
    (repo / "a.txt").write_text("a", encoding="utf-8")
    git("add", "a.txt")
    refused = git("commit", "-q", "-m", "straight to main")
    assert refused.returncode != 0 and "Refused" in refused.stdout + refused.stderr
    assert git("log").returncode != 0                                   # nothing was committed
    git("checkout", "-q", "-b", "work")                                  # the staged change comes along
    assert git("commit", "-q", "-m", "on a branch").returncode == 0


def test_the_hook_is_stored_with_unix_line_endings():
    assert b"\r\n" not in HOOK.read_bytes()                              # sh cannot run a script with CR
