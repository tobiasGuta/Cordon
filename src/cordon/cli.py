"""Minimal argparse CLI for Cordon."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from cordon.sandbox import (
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_TASKS_MAX,
    ResourceLimits,
    SandboxConfig,
    SandboxError,
    SandboxMode,
    _system_mount_args,
    _systemd_host_env,
    run_in_sandbox,
)
from cordon.worktree import WorktreeError, ephemeral_worktree


@dataclass(frozen=True)
class DoctorCheck:
    """Single host readiness check result."""

    name: str
    passed: bool
    detail: str


def _check_python() -> DoctorCheck:
    version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    passed = sys.version_info >= (3, 12)
    return DoctorCheck(
        name="python",
        passed=passed,
        detail=f"{version} ({sys.executable})" if passed else f"{version} (requires >= 3.12)",
    )


def _check_git() -> DoctorCheck:
    git_bin = shutil.which("git")
    if git_bin is None:
        return DoctorCheck(name="git", passed=False, detail="git not found on PATH")
    proc = subprocess.run(
        [git_bin, "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return DoctorCheck(name="git", passed=False, detail=proc.stderr.strip() or "git --version failed")
    return DoctorCheck(name="git", passed=True, detail=proc.stdout.strip())


def _check_bwrap() -> DoctorCheck:
    bwrap_bin = shutil.which("bwrap")
    if bwrap_bin is None:
        return DoctorCheck(name="bwrap", passed=False, detail="bwrap not found on PATH")
    try:
        mount_args = _system_mount_args()
    except SandboxError as exc:
        return DoctorCheck(name="bwrap", passed=False, detail=str(exc))
    probe = subprocess.run(
        [
            bwrap_bin,
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            *mount_args,
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--",
            "/usr/bin/python3",
            "-c",
            'print("ok")',
        ],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    if probe.returncode != 0 or probe.stdout.strip() != "ok":
        detail = probe.stderr.strip() or probe.stdout.strip() or f"exit {probe.returncode}"
        return DoctorCheck(name="bwrap", passed=False, detail=f"isolation probe failed: {detail}")
    ver = subprocess.run([bwrap_bin, "--version"], capture_output=True, text=True, check=False)
    ver_str = ver.stdout.strip() if ver.returncode == 0 else bwrap_bin
    return DoctorCheck(name="bwrap", passed=True, detail=f"{ver_str} (unprivileged probe ok)")


def _check_systemd_run() -> DoctorCheck:
    systemd_run_bin = shutil.which("systemd-run")
    if systemd_run_bin is None:
        return DoctorCheck(name="systemd-run", passed=False, detail="systemd-run not found on PATH")
    uid = os.getuid()
    controllers_path = Path(f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/cgroup.controllers")
    required = {"cpu", "memory", "pids"}
    controllers: set[str] = set()
    if controllers_path.is_file():
        try:
            controllers = set(controllers_path.read_text(encoding="utf-8").split())
        except OSError:
            pass
    missing = sorted(required - controllers)
    if missing:
        return DoctorCheck(
            name="systemd-run",
            passed=False,
            detail=f"missing delegated cgroup v2 controllers: {', '.join(missing)}",
        )
    unit = f"cordon-doctor-{uuid.uuid4().hex[:8]}.scope"
    probe = subprocess.run(
        [
            systemd_run_bin,
            "--user",
            "--scope",
            "--quiet",
            "--collect",
            f"--unit={unit}",
            "-p",
            "MemoryMax=64M",
            "-p",
            "MemorySwapMax=0",
            "-p",
            "CPUQuota=100%",
            "-p",
            "TasksMax=32",
            "--",
            "/usr/bin/true",
        ],
        env=_systemd_host_env(),
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    if probe.returncode != 0:
        detail = probe.stderr.strip() or probe.stdout.strip() or f"exit {probe.returncode}"
        return DoctorCheck(name="systemd-run", passed=False, detail=f"scope probe failed: {detail}")
    return DoctorCheck(
        name="systemd-run",
        passed=True,
        detail=f"--user --scope ok (controllers: {' '.join(sorted(controllers))})",
    )


def run_doctor() -> tuple[bool, list[DoctorCheck]]:
    """Run all host containment readiness checks."""
    checks = [
        _check_python(),
        _check_git(),
        _check_bwrap(),
        _check_systemd_run(),
    ]
    return all(check.passed for check in checks), checks


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cordon",
        description="Model-agnostic, kernel-isolated execution harness for Linux.",
    )
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    subparsers.add_parser("doctor", help="Check host containment primitives.")

    exec_parser = subparsers.add_parser(
        "exec",
        help="Run a command inside an ephemeral Git worktree and kernel sandbox.",
    )
    exec_parser.add_argument("--repo", required=True, help="Path to local Git repository.")
    exec_parser.add_argument("--ref", default="HEAD", help="Git ref or commit SHA (default: HEAD).")
    exec_parser.add_argument(
        "--mode",
        required=True,
        choices=("ro", "rw"),
        help="Workspace mount mode (ro or rw).",
    )
    exec_parser.add_argument("--memory-max", default="512M", help="cgroup MemoryMax (default: 512M).")
    exec_parser.add_argument("--cpu-quota", default="100%", help="cgroup CPUQuota (default: 100%%).")
    exec_parser.add_argument(
        "--tasks-max",
        type=int,
        default=DEFAULT_TASKS_MAX,
        help=f"cgroup TasksMax (default: {DEFAULT_TASKS_MAX}).",
    )
    exec_parser.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Hard wall-clock timeout in seconds (default: 60.0).",
    )
    exec_parser.add_argument(
        "--max-output-bytes",
        type=int,
        default=DEFAULT_MAX_OUTPUT_BYTES,
        help=f"Max captured bytes per stdout/stderr stream (default: {DEFAULT_MAX_OUTPUT_BYTES}).",
    )
    exec_parser.add_argument(
        "cmd",
        nargs=argparse.REMAINDER,
        help="Command to run inside the sandbox (precede with '--').",
    )
    return parser


def _cmd_doctor() -> int:
    ok, checks = run_doctor()
    for check in checks:
        status = "PASS" if check.passed else "FAIL"
        print(f"[{status}] {check.name:<12} {check.detail}")
    return 0 if ok else 1


def _cmd_exec(args: argparse.Namespace) -> int:
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("cordon exec: missing command after '--'", file=sys.stderr)
        return 2

    try:
        limits = ResourceLimits(
            memory_max=args.memory_max,
            memory_swap_max="0",
            cpu_quota=args.cpu_quota,
            tasks_max=args.tasks_max,
            timeout_seconds=args.timeout,
            max_output_bytes=args.max_output_bytes,
        )
        with ephemeral_worktree(args.repo, ref=args.ref) as wt:
            config = SandboxConfig(
                workdir=wt.worktree_dir,
                mode=SandboxMode(args.mode),
                limits=limits,
            )
            result = run_in_sandbox(config, cmd)
    except (WorktreeError, SandboxError) as exc:
        print(f"cordon exec: {exc}", file=sys.stderr)
        return 2

    if result.stdout:
        sys.stdout.write(result.stdout)
        sys.stdout.flush()
    if result.stderr:
        sys.stderr.write(result.stderr)
        sys.stderr.flush()
    if result.stdout_truncated:
        print("cordon exec: warning: stdout truncated at max_output_bytes", file=sys.stderr)
    if result.stderr_truncated:
        print("cordon exec: warning: stderr truncated at max_output_bytes", file=sys.stderr)
    if result.timed_out:
        print(f"cordon exec: timed out after {args.timeout}s", file=sys.stderr)
        return 124
    return result.exit_code


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the `cordon` CLI."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.subcommand == "doctor":
        return _cmd_doctor()
    if args.subcommand == "exec":
        return _cmd_exec(args)
    parser.error(f"Unknown subcommand: {args.subcommand}")
    return 2
