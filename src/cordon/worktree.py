"""Bare mirror and ephemeral detached Git worktree manager."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SAFE_GIT_CONFIG: tuple[str, ...] = (
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "submodule.recurse=false",
    "-c",
    "gc.auto=0",
)


class WorktreeError(Exception):
    """Raised when creating or validating an ephemeral Git worktree fails."""


@dataclass(frozen=True)
class WorktreeHandle:
    """Paths and resolved commit metadata for an active ephemeral worktree."""

    run_dir: Path
    mirror_dir: Path
    worktree_dir: Path
    source_repo: Path
    ref: str
    commit_sha: str


def _git_env() -> dict[str, str]:
    """Return a minimal, non-interactive environment for host Git calls."""
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "LC_ALL": "C.UTF-8",
    }


def _find_git() -> str:
    git_bin = shutil.which("git")
    if git_bin is None:
        raise WorktreeError("Required binary 'git' not found on PATH.")
    return git_bin


def _run_git(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    """Execute Git with an explicit argv list and untrusted-repo safety overrides."""
    argv = [_find_git(), *_SAFE_GIT_CONFIG, *args]
    return subprocess.run(
        argv,
        cwd=cwd,
        env=_git_env(),
        capture_output=True,
        text=True,
        check=False,
    )


def _validate_ref(ref: str) -> str:
    if not isinstance(ref, str) or not ref:
        raise WorktreeError("Git ref must be a non-empty string.")
    if ref.startswith("-"):
        raise WorktreeError(f"Git ref must not start with '-': {ref!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in ref):
        raise WorktreeError(f"Git ref contains control characters: {ref!r}")
    return ref


def _validate_source_repo(repo_path: Path | str) -> Path:
    if not isinstance(repo_path, (Path, str)) or not str(repo_path):
        raise WorktreeError("Repository path must be a non-empty path.")
    candidate = Path(repo_path)
    if not candidate.exists():
        raise WorktreeError(f"Repository path does not exist: {candidate}")
    if not candidate.is_dir():
        raise WorktreeError(f"Repository path is not a directory: {candidate}")
    resolved = candidate.resolve()

    probe = _run_git(["-C", str(resolved), "rev-parse", "--git-dir"])
    if probe.returncode != 0:
        detail = probe.stderr.strip() or probe.stdout.strip() or "not a git repository"
        raise WorktreeError(f"Invalid Git repository {resolved}: {detail}")
    return resolved


def _force_rmtree(path: Path) -> None:
    """Remove a directory tree even if workers left read-only files or directories."""

    def _onexc(func: Any, target: str, exc: BaseException) -> None:
        if not isinstance(exc, PermissionError):
            raise exc
        target_path = Path(target)
        parent = target_path.parent
        try:
            if os.path.lexists(parent) and not parent.is_symlink():
                os.chmod(parent, 0o700)
        except OSError:
            pass
        try:
            st = os.lstat(target_path)
            if not stat.S_ISLNK(st.st_mode):
                if stat.S_ISDIR(st.st_mode):
                    os.chmod(target_path, 0o700)
                else:
                    os.chmod(target_path, 0o600)
        except OSError:
            pass
        func(target)

    shutil.rmtree(path, onexc=_onexc)


@contextmanager
def ephemeral_worktree(
    repo_path: Path | str,
    ref: str = "HEAD",
    base_dir: Path | None = None,
) -> Iterator[WorktreeHandle]:
    """Create a bare mirror and detached worktree for a run, guaranteeing cleanup."""
    source_repo = _validate_source_repo(repo_path)
    validated_ref = _validate_ref(ref)

    run_dir = Path(tempfile.mkdtemp(prefix="cordon-run-", dir=base_dir))
    os.chmod(run_dir, 0o700)
    mirror_dir = run_dir / "mirror.git"
    worktree_dir = run_dir / "worktree"

    try:
        clone_proc = _run_git(
            [
                "clone",
                "--bare",
                "--no-hardlinks",
                "--quiet",
                "--",
                str(source_repo),
                str(mirror_dir),
            ]
        )
        if clone_proc.returncode != 0:
            detail = clone_proc.stderr.strip() or clone_proc.stdout.strip()
            raise WorktreeError(f"Failed to bare-clone repository {source_repo}: {detail}")

        rev_proc = _run_git(
            [
                "-C",
                str(mirror_dir),
                "rev-parse",
                "--verify",
                "--end-of-options",
                f"{validated_ref}^{{commit}}",
            ]
        )
        if rev_proc.returncode != 0:
            detail = rev_proc.stderr.strip() or rev_proc.stdout.strip()
            raise WorktreeError(f"Failed to resolve ref {validated_ref!r} in {source_repo}: {detail}")
        commit_sha = rev_proc.stdout.strip()
        if not commit_sha:
            raise WorktreeError(f"Resolved empty commit SHA for ref {validated_ref!r}.")

        wt_proc = _run_git(
            [
                "-C",
                str(mirror_dir),
                "worktree",
                "add",
                "--detach",
                "--quiet",
                str(worktree_dir),
                commit_sha,
            ]
        )
        if wt_proc.returncode != 0:
            detail = wt_proc.stderr.strip() or wt_proc.stdout.strip()
            raise WorktreeError(f"Failed to create detached worktree for {commit_sha}: {detail}")

        yield WorktreeHandle(
            run_dir=run_dir,
            mirror_dir=mirror_dir,
            worktree_dir=worktree_dir,
            source_repo=source_repo,
            ref=validated_ref,
            commit_sha=commit_sha,
        )
    finally:
        if mirror_dir.exists() and worktree_dir.exists():
            try:
                _run_git(
                    [
                        "-C",
                        str(mirror_dir),
                        "worktree",
                        "remove",
                        "--force",
                        str(worktree_dir),
                    ]
                )
            except (WorktreeError, OSError):
                pass
        if run_dir.exists():
            _force_rmtree(run_dir)
