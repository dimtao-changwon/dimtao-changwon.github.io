"""Tests for the pii_check command line, run as ``python -m pii_check`` in a subprocess."""

import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pii_check", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture
def repo(store_repo: Path) -> Path:
    (store_repo / "index.html").write_text("<p>hello</p>\n", encoding="utf-8")
    git(store_repo, "add", "index.html")
    git(store_repo, "commit", "-q", "-m", "Add the page")
    return store_repo


def test_clean_history_exits_0(repo: Path) -> None:
    result = cli("--no-private-terms", "--repo", str(repo), "history")
    assert (result.returncode, result.stdout) == (0, "")


def test_finding_exits_1_and_prints_location(repo: Path) -> None:
    (repo / "notes.txt").write_text("call " + "010-1234" + "-5678\n", encoding="utf-8")
    git(repo, "add", "notes.txt")
    result = cli("--no-private-terms", "--repo", str(repo), "staged")
    assert (result.returncode, result.stdout) == (1, "notes.txt:1: phone\n")
    assert "1 finding(s)" in result.stderr


def test_private_term_found(
    repo: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    listing = tmp_path_factory.mktemp("config") / "terms.txt"
    listing.write_text("# comment\nhello\n", encoding="utf-8")
    result = cli("--private-terms", str(listing), "--repo", str(repo), "history")
    assert result.returncode == 1
    assert result.stdout.endswith(":1: private-term term #2\n")
    assert "hello" not in result.stdout


@pytest.mark.parametrize(
    "args",
    [
        ("--repo", ".", "history"),
        ("--no-private-terms", "--private-terms", "x.txt", "history"),
        ("--no-private-terms", "everything"),
    ],
)
def test_bad_arguments_exit_2(args: tuple[str, ...]) -> None:
    assert cli(*args).returncode == 2


def test_missing_private_list_is_an_error(repo: Path) -> None:
    result = cli(
        "--private-terms", str(repo / "missing.txt"), "--repo", str(repo), "history"
    )
    assert result.returncode == 1
    assert "FileNotFoundError" in result.stderr


def test_empty_private_list_is_an_error(
    repo: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    listing = tmp_path_factory.mktemp("config") / "terms.txt"
    listing.write_text("# only comments\n", encoding="utf-8")
    result = cli("--private-terms", str(listing), "--repo", str(repo), "history")
    assert result.returncode == 1
    assert "ValueError" in result.stderr
