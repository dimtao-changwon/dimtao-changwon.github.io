"""Shared fixture: a git repo that commits as the store, as the real repo does."""

import subprocess
from pathlib import Path

import pytest


@pytest.fixture
def store_repo(tmp_path: Path) -> Path:
    """An empty repo on branch main, committing as the store, with signing off."""
    work = tmp_path / "work"
    subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True)
    for key, value in (
        ("user.name", "딤타오 창원점"),
        ("user.email", "dimtao-changwon@users.noreply.github.com"),
        ("commit.gpgsign", "false"),
        ("tag.gpgsign", "false"),
    ):
        subprocess.run(["git", "-C", str(work), "config", key, value], check=True)
    return work
