"""Tests for the git hooks in .githooks, run on temporary repos that point core.hooksPath at them.

The hooks need gitleaks on PATH, as in CI; strings shaped like personal data or a
key are joined from parts at run time.
"""

import os
import subprocess
from pathlib import Path

import pytest

HOOKS = Path(__file__).resolve().parents[1] / ".githooks"


def git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=False
    )


@pytest.fixture
def repo(store_repo: Path) -> Path:
    remote = store_repo.parent / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
    git(store_repo, "config", "core.hooksPath", str(HOOKS))
    git(store_repo, "remote", "add", "origin", str(remote))
    return store_repo


def add(repo: Path, name: str, text: str) -> None:
    (repo / name).write_text(text, encoding="utf-8")
    git(repo, "add", name)


def test_clean_commit_and_push_pass(repo: Path) -> None:
    add(repo, "index.html", "<p>055-262-7771</p>\n")
    assert git(repo, "commit", "-q", "-m", "Add the page").returncode == 0
    assert git(repo, "push", "-q", "origin", "main").returncode == 0


def test_commit_with_personal_data_is_blocked(repo: Path) -> None:
    add(repo, "notes.txt", "call " + "010-1234" + "-5678\n")
    result = git(repo, "commit", "-q", "-m", "Add notes")
    assert result.returncode != 0
    # git sends a hook's output to stderr.
    assert "notes.txt:1: phone" in result.stderr
    assert git(repo, "rev-parse", "--verify", "-q", "HEAD").returncode != 0


def test_commit_with_secret_is_blocked(repo: Path) -> None:
    add(
        repo,
        "config.txt",
        "value = " + "ghp_" + "Fq7Lm2Zx9Rt4Wv6Bn8Kc3Hd5Jp1Gs0Ya7Ue2\n",
    )
    assert git(repo, "commit", "-q", "-m", "Add config").returncode != 0


def test_gitleaksignore_is_refused(repo: Path) -> None:
    (repo / ".gitleaksignore").write_text("x\n", encoding="utf-8")
    add(repo, "index.html", "<p>hello</p>\n")
    result = git(repo, "commit", "-q", "-m", "Add the page")
    assert result.returncode != 0
    assert "remove .gitleaksignore" in result.stderr


def test_push_of_history_with_personal_data_is_blocked(repo: Path) -> None:
    add(repo, "index.html", "<p>hello</p>\n")
    git(repo, "commit", "-q", "-m", "Add the page")
    git(
        repo,
        "commit",
        "-q",
        "--no-verify",
        "--allow-empty",
        "-m",
        "Call " + "010-1234" + "-5678",
    )
    result = git(repo, "push", "-q", "origin", "main")
    assert result.returncode != 0
    assert "message:1: phone" in result.stdout + result.stderr


def test_gitleaks_config_file_is_refused(repo: Path) -> None:
    add(repo, "index.html", "<p>hello</p>\n")
    (repo / ".gitleaks.toml").write_text("[allowlist]\n", encoding="utf-8")
    result = git(repo, "commit", "-q", "-m", "Add the page")
    assert result.returncode != 0
    assert ".gitleaks.toml" in result.stderr


def test_push_of_a_commit_on_no_branch_is_blocked(repo: Path) -> None:
    add(repo, "index.html", "<p>hello</p>\n")
    assert git(repo, "commit", "-q", "-m", "Add the page").returncode == 0
    tree = git(repo, "rev-parse", "HEAD^{tree}").stdout.strip()
    loose = git(repo, "commit-tree", tree, "-p", "HEAD", "-m", "Loose").stdout.strip()
    result = git(repo, "push", "-q", "origin", f"{loose}:refs/heads/main")
    assert result.returncode != 0
    assert "on no branch or tag" in result.stderr


def test_session_start_turns_the_hooks_on(store_repo: Path) -> None:
    script = HOOKS.parent / ".claude" / "hooks" / "session-start.sh"
    result = subprocess.run(
        ["sh", str(script)],
        env={**os.environ, "CLAUDE_PROJECT_DIR": str(store_repo)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert git(store_repo, "config", "core.hooksPath").stdout.strip() == ".githooks"
    assert git(store_repo, "config", "user.name").stdout.strip() == "딤타오 창원점"


@pytest.mark.parametrize(
    "line", ["config.txt -diff", "*.txt binary", "*.txt diff=none"]
)
def test_attributes_that_hide_files_from_the_secret_scan_are_refused(
    repo: Path, line: str
) -> None:
    add(repo, "index.html", "<p>hello</p>\n")
    add(repo, ".gitattributes", line + "\n")
    result = git(repo, "commit", "-q", "-m", "Add the page")
    assert result.returncode != 0
    assert "git attributes" in result.stderr


def test_secret_is_blocked_when_git_forces_colour(repo: Path) -> None:
    git(repo, "config", "color.ui", "always")
    add(
        repo,
        "config.txt",
        "value = " + "ghp_" + "Fq7Lm2Zx9Rt4Wv6Bn8Kc3Hd5Jp1Gs0Ya7Ue2\n",
    )
    assert git(repo, "commit", "-q", "-m", "Add config").returncode != 0
