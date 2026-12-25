"""Unit and integration tests for Cordon's sandbox runner and CLI."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from cordon.cli import main
from cordon.sandbox import (
    DEFAULT_TASKS_MAX,
    ResourceLimits,
    SandboxConfig,
    SandboxConfigError,
    SandboxMode,
    SandboxPolicyError,
    build_sandbox_argv,
    run_in_sandbox,
)
from cordon.worktree import ephemeral_worktree

SANDBOX_PYTHON = "/usr/bin/python3"


def _make_repo(tmp_path: Path, *, with_github: bool = False) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.invalid"], check=True)
    (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")
    if with_github:
        wf = repo / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text("name: ci\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
    return repo


def test_build_sandbox_argv_flags_and_mounts(tmp_path: Path) -> None:
    workdir = tmp_path / "work"
    workdir.mkdir()
    (workdir / ".git").write_text("gitdir: /host/secret/mirror.git\n", encoding="utf-8")
    guard = tmp_path / "guard"
    guard.mkdir()

    config = SandboxConfig(workdir=workdir, mode=SandboxMode.RW)
    argv, unit = build_sandbox_argv(
        config,
        [SANDBOX_PYTHON, "-c", "pass"],
        empty_ro_guard_dir=guard,
    )

    assert unit.startswith("cordon-") and unit.endswith(".scope")
    assert "--user" in argv
    assert "--scope" in argv
    assert "--collect" in argv
    assert f"--unit={unit}" in argv
    assert "OOMPolicy=kill" in argv
    assert "MemoryMax=512M" in argv
    assert "MemorySwapMax=0" in argv
    assert "CPUQuota=100%" in argv
    assert f"TasksMax={DEFAULT_TASKS_MAX}" in argv
    assert "--unshare-all" in argv
    assert "--die-with-parent" in argv
    assert "--new-session" in argv
    assert "--clearenv" in argv
    assert "--bind" in argv
    assert "/work/.git" in argv
    assert "/dev/null" in argv
    assert "/work/.github" in argv


def test_build_sandbox_argv_ro_mode_mounts(tmp_path: Path) -> None:
    workdir = tmp_path / "work"
    workdir.mkdir()
    (workdir / ".git").write_text("gitdir: /host/secret/mirror.git\n", encoding="utf-8")

    config = SandboxConfig(workdir=workdir, mode=SandboxMode.RO)
    argv, _ = build_sandbox_argv(config, [SANDBOX_PYTHON, "-c", "pass"])

    assert "--ro-bind" in argv
    idx = argv.index(str(workdir))
    assert argv[idx - 1] == "--ro-bind"
    assert argv[idx + 1] == "/work"
    assert "/work/.git" in argv
    assert "/dev/null" in argv


@pytest.mark.parametrize(
    "kwargs",
    [
        {"memory_max": "100M\nExecStart=/bin/sh"},
        {"memory_max": "0M"},
        {"memory_swap_max": "-1"},
        {"cpu_quota": "100"},
        {"tasks_max": 0},
        {"tasks_max": True},
        {"timeout_seconds": 0},
        {"timeout_seconds": float("nan")},
        {"max_output_bytes": 0},
    ],
)
def test_invalid_resource_limits_fail_closed(kwargs: dict[str, object]) -> None:
    with pytest.raises(SandboxConfigError):
        ResourceLimits(**kwargs)  # type: ignore[arg-type]


def test_invalid_command_and_env_fail_closed(tmp_path: Path) -> None:
    workdir = tmp_path / "work"
    workdir.mkdir()
    config = SandboxConfig(workdir=workdir, mode=SandboxMode.RO)

    with pytest.raises(SandboxConfigError):
        build_sandbox_argv(config, [])
    with pytest.raises(SandboxConfigError):
        build_sandbox_argv(config, "echo hi")  # type: ignore[arg-type]
    with pytest.raises(SandboxConfigError):
        SandboxConfig(workdir=workdir, extra_env={"BAD-KEY": "1"})
    with pytest.raises(SandboxConfigError):
        SandboxConfig(workdir=workdir, extra_ro_binds=((tmp_path / "missing", "/cordon/x"),))


def test_policy_rejects_symlinks_and_non_dir_github(tmp_path: Path) -> None:
    # Missing workdir
    with pytest.raises(SandboxConfigError):
        build_sandbox_argv(SandboxConfig(workdir=tmp_path / "absent"), [SANDBOX_PYTHON])

    # Symlinked workdir
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir)
    with pytest.raises(SandboxPolicyError):
        build_sandbox_argv(SandboxConfig(workdir=link_dir), [SANDBOX_PYTHON])

    # Symlinked .git (both ro and rw)
    sym_git = tmp_path / "sym_git"
    sym_git.mkdir()
    (sym_git / ".git").symlink_to(tmp_path / "outside")
    for mode in (SandboxMode.RO, SandboxMode.RW):
        with pytest.raises(SandboxPolicyError):
            build_sandbox_argv(SandboxConfig(workdir=sym_git, mode=mode), [SANDBOX_PYTHON])

    # Symlinked .github (both ro and rw)
    sym_gh = tmp_path / "sym_gh"
    sym_gh.mkdir()
    (sym_gh / ".github").symlink_to(tmp_path / "outside")
    for mode in (SandboxMode.RO, SandboxMode.RW):
        with pytest.raises(SandboxPolicyError):
            build_sandbox_argv(SandboxConfig(workdir=sym_gh, mode=mode), [SANDBOX_PYTHON])

    # Regular file .github (both ro and rw)
    file_gh = tmp_path / "file_gh"
    file_gh.mkdir()
    (file_gh / ".github").write_text("not a dir\n", encoding="utf-8")
    for mode in (SandboxMode.RO, SandboxMode.RW):
        with pytest.raises(SandboxPolicyError):
            build_sandbox_argv(SandboxConfig(workdir=file_gh, mode=mode), [SANDBOX_PYTHON])


@pytest.mark.parametrize("mode", [SandboxMode.RO, SandboxMode.RW])
def test_dot_git_file_is_masked_in_both_modes(tmp_path: Path, mode: SandboxMode) -> None:
    repo = _make_repo(tmp_path)
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        original_git_file = (wt.worktree_dir / ".git").read_text(encoding="utf-8")
        assert "gitdir:" in original_git_file
        res = run_in_sandbox(
            SandboxConfig(workdir=wt.worktree_dir, mode=mode),
            [
                SANDBOX_PYTHON,
                "-c",
                "import pathlib, errno\np = pathlib.Path('/work/.git')\n"
                "assert p.stat().st_size == 0\n"
                "try:\n assert p.read_bytes() == b''\n"
                "except PermissionError:\n pass\n"
                "try:\n p.write_bytes(b'x')\n raise SystemExit(99)\n"
                "except OSError as e:\n assert e.errno in (errno.EROFS, errno.EACCES), e\n"
                "print('masked-ok')",
            ],
        )
        assert res.exit_code == 0, res.stderr
        assert res.stdout.strip() == "masked-ok"
        assert (wt.worktree_dir / ".git").read_text(encoding="utf-8") == original_git_file


@pytest.mark.parametrize("mode", [SandboxMode.RO, SandboxMode.RW])
def test_dot_git_directory_is_masked_in_both_modes(tmp_path: Path, mode: SandboxMode) -> None:
    repo = _make_repo(tmp_path)
    assert (repo / ".git").is_dir()
    res = run_in_sandbox(
        SandboxConfig(workdir=repo, mode=mode),
        [
            SANDBOX_PYTHON,
            "-c",
            "import os, errno\n"
            "assert os.listdir('/work/.git') == []\n"
            "try:\n open('/work/.git/config', 'w')\n raise SystemExit(99)\n"
            "except OSError as e:\n assert e.errno in (errno.EROFS, errno.EACCES), e\n"
            "print('dir-masked-ok')",
        ],
    )
    assert res.exit_code == 0, res.stderr
    assert res.stdout.strip() == "dir-masked-ok"
    assert (repo / ".git" / "config").is_file()


def test_output_truncation_cap_prevents_unbounded_buffering(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    cap = 4096
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        res = run_in_sandbox(
            SandboxConfig(
                workdir=wt.worktree_dir,
                mode=SandboxMode.RO,
                limits=ResourceLimits(max_output_bytes=cap),
            ),
            [
                SANDBOX_PYTHON,
                "-c",
                "import sys; chunk = 'A' * 65536; err = 'E' * 65536\n"
                "for _ in range(32):\n sys.stdout.write(chunk); sys.stderr.write(err)",
            ],
        )
    assert res.exit_code == 0, res.stderr
    assert res.stdout_truncated is True
    assert res.stderr_truncated is True
    assert len(res.stdout.encode("utf-8")) <= cap
    assert len(res.stderr.encode("utf-8")) <= cap


def test_wall_clock_timeout(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        res = run_in_sandbox(
            SandboxConfig(
                workdir=wt.worktree_dir,
                mode=SandboxMode.RO,
                limits=ResourceLimits(timeout_seconds=1.0),
            ),
            [SANDBOX_PYTHON, "-c", "import time; time.sleep(30)"],
        )
    assert res.timed_out is True
    assert res.exit_code == 124
    assert res.duration_ms >= 900
    assert res.duration_ms < 10_000


def test_cli_doctor_and_exec(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["doctor"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "[PASS] python" in captured.out
    assert "[PASS] git" in captured.out
    assert "[PASS] bwrap" in captured.out
    assert "[PASS] systemd-run" in captured.out

    repo = _make_repo(tmp_path)
    rc_exec = main(
        [
            "exec",
            "--repo",
            str(repo),
            "--ref",
            "HEAD",
            "--mode",
            "ro",
            "--",
            SANDBOX_PYTHON,
            "-c",
            "import os; print(os.getcwd(), sorted(os.listdir('/work')))",
        ]
    )
    exec_out = capsys.readouterr()
    assert rc_exec == 0, exec_out.err
    assert "/work" in exec_out.out
    assert "app.py" in exec_out.out

    rc_empty = main(["exec", "--repo", str(repo), "--mode", "ro", "--"])
    empty_out = capsys.readouterr()
    assert rc_empty == 2
    assert "missing command" in empty_out.err

    # Ensure host repo stayed clean.
    assert (repo / "app.py").read_text(encoding="utf-8") == "print('hi')\n"
    assert not list(Path(os.environ.get("TMPDIR", "/tmp")).glob("cordon-run-*"))
