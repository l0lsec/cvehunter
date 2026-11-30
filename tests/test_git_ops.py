"""Tests for the git_clone_and_diff fallback tool."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from cvehunter.tools import git_ops

pytestmark = pytest.mark.asyncio


def _run(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.fixture
def repo_with_offbranch_fix(tmp_path: Path) -> tuple[Path, str]:
    """A repo whose fix commit lives on a branch that is not the default one.

    Cloning the default branch shallowly never contains it, which is what broke
    the old implementation (``<sha>~1`` -> "ambiguous argument").
    """
    repo = tmp_path / "src"
    repo.mkdir()
    _run(repo, "init", "-q", "-b", "main")
    _run(repo, "config", "user.email", "test@example.com")
    _run(repo, "config", "user.name", "test")
    (repo / "file.txt").write_text("one\n")
    _run(repo, "add", ".")
    _run(repo, "commit", "-qm", "base")
    (repo / "file.txt").write_text("one\ntwo\n")
    _run(repo, "commit", "-qam", "mainline change")
    _run(repo, "checkout", "-qb", "fix")
    (repo / "file.txt").write_text("one\ntwo\nfixed\n")
    _run(repo, "commit", "-qam", "the fix")
    sha = _run(repo, "rev-parse", "HEAD")
    _run(repo, "checkout", "-q", "main")
    return repo, sha


async def test_diff_for_commit_off_default_branch(monkeypatch, repo_with_offbranch_fix):
    repo, sha = repo_with_offbranch_fix
    monkeypatch.setattr(git_ops, "validate_url", lambda _url: True)

    result = await git_ops.git_clone_and_diff.ainvoke(
        {"repo_url": str(repo), "commit_sha": sha}
    )

    assert result["success"] is True, result
    assert "fixed" in result["diff"]
    assert result["commit_message"] == "the fix"


async def test_root_commit_diffs_against_empty_tree(monkeypatch, tmp_path):
    repo = tmp_path / "root"
    repo.mkdir()
    _run(repo, "init", "-q", "-b", "main")
    _run(repo, "config", "user.email", "test@example.com")
    _run(repo, "config", "user.name", "test")
    (repo / "a.txt").write_text("hello\n")
    _run(repo, "add", ".")
    _run(repo, "commit", "-qm", "root commit")
    sha = _run(repo, "rev-parse", "HEAD")

    monkeypatch.setattr(git_ops, "validate_url", lambda _url: True)
    result = await git_ops.git_clone_and_diff.ainvoke(
        {"repo_url": str(repo), "commit_sha": sha}
    )

    assert result["success"] is True, result
    assert "a.txt" in result["diff"]
    assert "hello" in result["diff"]


async def test_rejects_disallowed_domain(monkeypatch):
    monkeypatch.setattr(git_ops, "validate_url", lambda _url: False)
    result = await git_ops.git_clone_and_diff.ainvoke(
        {"repo_url": "https://evil.test/x/y", "commit_sha": "deadbeef"}
    )
    assert result["success"] is False
    assert "allowed domains" in result["error"]
