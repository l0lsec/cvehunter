"""Git operations tool — clone repos and extract diffs when the API route fails."""

from __future__ import annotations

import asyncio
import shutil
import tempfile

from langchain_core.tools import tool

from cvehunter.tools import tool_failure, tool_success
from cvehunter.tools.url_validation import validate_url

_CLONE_TIMEOUT = 60
_MAX_DIFF_LENGTH = 10000


async def _git(*args: str, timeout: float = _CLONE_TIMEOUT) -> tuple[int, bytes, bytes]:
    """Run one git command; returns (returncode, stdout, stderr)."""
    proc = await asyncio.create_subprocess_exec(
        "git",
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    return proc.returncode or 0, stdout, stderr


async def _diff_for_commit(tmpdir: str, commit_sha: str) -> tuple[int, bytes, bytes]:
    """Diff ``commit_sha`` against its parent (or against the empty tree if root)."""
    code, out, err = await _git("-C", tmpdir, "diff", f"{commit_sha}~1", commit_sha, timeout=30)
    if code == 0:
        return code, out, err
    # Root commit (no parent): diff against the empty tree instead.
    return await _git("-C", tmpdir, "diff-tree", "--root", "-p", commit_sha, timeout=30)


@tool
async def git_clone_and_diff(repo_url: str, commit_sha: str) -> dict:
    """Clone a git repository and extract the diff for a specific commit.

    Use this as a fallback when get_commit_diff fails (e.g., non-GitHub repos,
    GitLab repos, or when the GitHub API diff endpoint is unavailable).

    Args:
        repo_url: The git clone URL (https://...).
        commit_sha: The commit hash to extract the diff for.
    """
    if not validate_url(repo_url):
        return tool_failure(f"URL not in allowed domains: {repo_url}")

    tmpdir = tempfile.mkdtemp(prefix="cvehunter-git-")
    clone_dir: str | None = None
    try:
        # Fetch just the target commit and its parent. A shallow clone of the
        # default branch is not enough: fix commits are usually NOT on the
        # default branch tip, so ``<sha>~1`` resolved to nothing ("ambiguous
        # argument") and the tool reported a bogus failure.
        await _git("init", "--quiet", tmpdir)
        await _git("-C", tmpdir, "remote", "add", "origin", repo_url)
        code, _, fetch_err = await _git(
            "-C", tmpdir, "fetch", "--depth", "2", "--no-tags", "origin", commit_sha
        )
        if code != 0:
            # Hosts that refuse ``fetch <sha>`` (or servers with
            # uploadpack.allowReachableSHA1InWant off) fall back to a deeper
            # single-branch clone of the default branch. This needs its own
            # empty directory: ``git clone`` refuses a populated target.
            clone_dir = tempfile.mkdtemp(prefix="cvehunter-git-clone-")
            shutil.rmtree(clone_dir, ignore_errors=True)
            code, _, clone_err = await _git(
                "clone", "--depth", "50", "--single-branch", repo_url, clone_dir
            )
            if code != 0:
                return tool_failure(
                    f"git clone failed: {clone_err.decode()[:2000]} "
                    f"(fetch by sha also failed: {fetch_err.decode()[:500]})"
                )
            tmpdir, clone_dir = clone_dir, tmpdir

        code, diff_stdout, diff_stderr = await _diff_for_commit(tmpdir, commit_sha)
        if code != 0:
            return tool_failure(f"git diff failed: {diff_stderr.decode()[:2000]}")

        _, log_stdout, _ = await _git(
            "-C", tmpdir, "log", "-1", "--format=%s", commit_sha, timeout=10
        )

        diff_text = diff_stdout.decode(errors="replace")
        if len(diff_text) > _MAX_DIFF_LENGTH:
            diff_text = diff_text[:_MAX_DIFF_LENGTH] + "\n... [truncated]"

        return tool_success({
            "diff": diff_text,
            "commit_message": log_stdout.decode(errors="replace").strip(),
            "repo_url": repo_url,
            "commit_sha": commit_sha,
        })

    except TimeoutError:
        return tool_failure("git operation timed out")
    except Exception as e:
        return tool_failure(f"git operation failed: {e}")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
        if clone_dir is not None:
            shutil.rmtree(clone_dir, ignore_errors=True)
