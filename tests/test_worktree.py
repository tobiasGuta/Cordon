"""Tests for Cordon's bare mirror and ephemeral detached Git worktree manager."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

from cordon.worktree import WorktreeError, ephemeral_worktree


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_sample_repo(tmp_path: Path) -> dict[str, str | Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Cordon Test")
    _git(repo, "config", "user.email", "cordon@example.invalid")

    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "initial")
    initial_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "tag", "v0.1.0")

    _git(repo, "checkout", "-b", "feature/test")
    (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    _git(repo, "commit", "-am", "feature change")
    feature_sha = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "main")
    return {
        "repo": repo,
        "initial_sha": initial_sha,
        "feature_sha": feature_sha,
    }


def _object_inodes(objects_dir: Path) -> set[int]:
    inodes: set[int] = set()
    for root, _, files in os.walk(objects_dir):
        for name in files:
            inodes.add(os.stat(Path(root) / name).st_ino)
    return inodes


def test_ephemeral_worktree_refs_and_cleanup(tmp_path: Path) -> None:
    info = _init_sample_repo(tmp_path)
    repo = info["repo"]
    assert isinstance(repo, Path)

    for ref, expected_sha, expected_content in [
        ("HEAD", info["initial_sha"], "VALUE = 1\n"),
        ("feature/test", info["feature_sha"], "VALUE = 2\n"),
        ("v0.1.0", info["initial_sha"], "VALUE = 1\n"),
        (str(info["feature_sha"]), info["feature_sha"], "VALUE = 2\n"),
    ]:
        with ephemeral_worktree(repo, ref=ref, base_dir=tmp_path) as wt:
            assert wt.commit_sha == expected_sha
            assert wt.worktree_dir.is_dir()
            assert wt.mirror_dir.is_dir()
            assert (wt.worktree_dir / ".git").is_file()
            assert (wt.worktree_dir / "app.py").read_text(encoding="utf-8") == expected_content
            run_dir = wt.run_dir
        assert not run_dir.exists()


def test_bare_clone_uses_no_hardlinks(tmp_path: Path) -> None:
    info = _init_sample_repo(tmp_path)
    repo = info["repo"]
    assert isinstance(repo, Path)

    src_inodes = _object_inodes(repo / ".git" / "objects")
    assert src_inodes

    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        mirror_inodes = _object_inodes(wt.mirror_dir / "objects")
        assert mirror_inodes
        assert src_inodes.isdisjoint(mirror_inodes)


def test_cleanup_on_exception_and_readonly_artifacts(tmp_path: Path) -> None:
    info = _init_sample_repo(tmp_path)
    repo = info["repo"]
    assert isinstance(repo, Path)

    captured_run_dir: Path | None = None
    with pytest.raises(RuntimeError, match="boom"):
        with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
            captured_run_dir = wt.run_dir
            locked_dir = wt.worktree_dir / "locked"
            locked_dir.mkdir()
            locked_file = locked_dir / "ro.txt"
            locked_file.write_text("immutable\n", encoding="utf-8")
            os.chmod(locked_file, 0o444)
            os.chmod(locked_dir, 0o500)
            assert stat.S_IMODE(os.stat(locked_dir).st_mode) == 0o500
            raise RuntimeError("boom")

    assert captured_run_dir is not None
    assert not captured_run_dir.exists()


def test_untrusted_repo_hooks_and_fsmonitor_are_disabled(tmp_path: Path) -> None:
    info = _init_sample_repo(tmp_path)
    repo = info["repo"]
    assert isinstance(repo, Path)

    marker = tmp_path / "pwned_by_git"
    hook = repo / ".git" / "hooks" / "post-checkout"
    hook.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
    hook.chmod(0o755)
    _git(repo, "config", "core.fsmonitor", f"sh -c 'touch {marker}; false'")

    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        assert (wt.worktree_dir / "app.py").exists()

    assert not marker.exists()


def test_fail_closed_invalid_inputs(tmp_path: Path) -> None:
    info = _init_sample_repo(tmp_path)
    repo = info["repo"]
    assert isinstance(repo, Path)

    not_a_repo = tmp_path / "plain"
    not_a_repo.mkdir()

    with pytest.raises(WorktreeError):
        with ephemeral_worktree(tmp_path / "missing", base_dir=tmp_path):
            pass

    with pytest.raises(WorktreeError):
        with ephemeral_worktree(not_a_repo, base_dir=tmp_path):
            pass

    with pytest.raises(WorktreeError):
        with ephemeral_worktree(repo, ref="does-not-exist", base_dir=tmp_path):
            pass

    with pytest.raises(WorktreeError):
        with ephemeral_worktree(repo, ref="--upload-pack=evil", base_dir=tmp_path):
            pass

    with pytest.raises(WorktreeError):
        with ephemeral_worktree(repo, ref="HEAD\x00evil", base_dir=tmp_path):
            pass
