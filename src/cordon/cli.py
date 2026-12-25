"""Minimal argparse CLI for Cordon."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import shutil
import subprocess
import sys
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from cordon.ledger import (
    LedgerError,
    RunLedger,
    RunStatus,
    default_ledger_path,
    generate_run_id,
    write_private_file,
)
from cordon.pipeline import (
    PIPELINE_CONFIG_EXIT_CODE,
    PipelineConfig,
    PipelineConfigError,
    PipelineError,
    PipelineResult,
    run_pipeline,
)
from cordon.policy import (
    POLICY_REJECTED_EXIT_CODE,
    PolicyConfig,
    PolicyError,
    extract_and_evaluate_patch,
)
from cordon.proxy import (
    HostLLMProxy,
    ProxyAuditEvent,
    ProxyConfig,
    ProxyConfigError,
    ProxyError,
)
from cordon.sandbox import (
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_TASKS_MAX,
    ResourceLimits,
    SandboxConfig,
    SandboxConfigError,
    SandboxError,
    SandboxMode,
    SandboxResult,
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
        "--extract-patch",
        action="store_true",
        help="Extract canonical patch and run host policy gate before teardown (rw mode only).",
    )
    exec_parser.add_argument(
        "--policy",
        help="Path to TOML policy configuration file (requires --extract-patch).",
    )
    exec_parser.add_argument(
        "--allow-path",
        action="append",
        default=[],
        help="Allowed relative path or glob override (repeatable; requires --extract-patch).",
    )
    exec_parser.add_argument(
        "--ledger",
        help="Path to SQLite WAL run ledger database.",
    )
    exec_parser.add_argument(
        "--artifact-dir",
        help="Directory for per-run artifacts (defaults to <ledger_dir>/artifacts when --ledger is set).",
    )
    exec_parser.add_argument(
        "--proxy-config",
        help="Path to TOML host LLM proxy configuration file.",
    )
    exec_parser.add_argument(
        "--no-proxy-bridge",
        action="store_true",
        help="Disable the in-sandbox loopback TCP-to-UDS bridge (requires --proxy-config).",
    )
    exec_parser.add_argument(
        "cmd",
        nargs=argparse.REMAINDER,
        help="Command to run inside the sandbox (precede with '--').",
    )

    run_parser = subparsers.add_parser(
        "run",
        help="Run the reference stdlib worker inside an ephemeral worktree and kernel sandbox.",
    )
    run_parser.add_argument("--repo", required=True, help="Path to local Git repository.")
    run_parser.add_argument("--ref", default="HEAD", help="Git ref or commit SHA (default: HEAD).")
    run_parser.add_argument(
        "--mode",
        required=True,
        choices=("ro", "rw"),
        help="Workspace mount mode (ro or rw).",
    )
    run_parser.add_argument("--task", required=True, help="Task objective for the worker.")
    run_parser.add_argument(
        "--proxy-config",
        required=True,
        help="Path to TOML host LLM proxy configuration file.",
    )
    run_parser.add_argument(
        "--route",
        required=True,
        help="Allowlisted proxy route prefix (e.g., /gemini).",
    )
    run_parser.add_argument(
        "--model",
        required=True,
        help="Model identifier sent to the OpenAI-compatible /chat/completions endpoint.",
    )
    run_parser.add_argument(
        "--max-turns",
        type=int,
        default=12,
        help="Maximum LLM tool-calling turns (default: 12).",
    )
    run_parser.add_argument(
        "--verify-cmd-json",
        default=None,
        help="JSON array of argv strings for optional rw verification command.",
    )
    run_parser.add_argument(
        "--verify-arg",
        action="append",
        default=[],
        help="Single argv entry for optional rw verification command (repeatable).",
    )
    run_parser.add_argument(
        "--system-prompt",
        default=None,
        help="Optional override for the worker system prompt.",
    )
    run_parser.add_argument(
        "--policy",
        default=None,
        help="Path to TOML policy configuration file (rw mode only).",
    )
    run_parser.add_argument(
        "--allow-path",
        action="append",
        default=[],
        help="Allowed relative path or glob override (repeatable; rw mode only).",
    )
    run_parser.add_argument(
        "--ledger",
        default=None,
        help="Path to SQLite WAL run ledger database.",
    )
    run_parser.add_argument(
        "--artifact-dir",
        default=None,
        help="Directory for per-run artifacts (defaults to <ledger_dir>/artifacts when --ledger is set).",
    )
    run_parser.add_argument("--memory-max", default="512M", help="cgroup MemoryMax (default: 512M).")
    run_parser.add_argument("--cpu-quota", default="100%", help="cgroup CPUQuota (default: 100%%).")
    run_parser.add_argument(
        "--tasks-max",
        type=int,
        default=DEFAULT_TASKS_MAX,
        help=f"cgroup TasksMax (default: {DEFAULT_TASKS_MAX}).",
    )
    run_parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Hard wall-clock timeout in seconds (default: 120.0).",
    )
    run_parser.add_argument(
        "--max-output-bytes",
        type=int,
        default=DEFAULT_MAX_OUTPUT_BYTES,
        help=f"Max captured bytes per stdout/stderr stream (default: {DEFAULT_MAX_OUTPUT_BYTES}).",
    )
    run_parser.add_argument(
        "--json",
        action="store_true",
        help="Output structured run summary as JSON.",
    )

    runs_parser = subparsers.add_parser(
        "runs",
        help="List recorded runs from the SQLite WAL ledger.",
    )
    runs_parser.add_argument(
        "--ledger",
        default=None,
        help="Path to SQLite WAL run ledger database.",
    )
    runs_parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Maximum number of runs to display (default: 20).",
    )
    runs_parser.add_argument(
        "--json",
        action="store_true",
        help="Output runs as JSON.",
    )

    inspect_parser = subparsers.add_parser(
        "inspect",
        help="Inspect a single run, its events, and its artifacts.",
    )
    inspect_parser.add_argument("run_id", help="Run ID to inspect.")
    inspect_parser.add_argument(
        "--ledger",
        default=None,
        help="Path to SQLite WAL run ledger database.",
    )
    inspect_parser.add_argument(
        "--json",
        action="store_true",
        help="Output run inspection as JSON.",
    )

    pipe_parser = subparsers.add_parser(
        "pipeline",
        help="Run a deterministic Recon (ro) -> Patcher (rw) -> Host Verify (no-proxy) -> Cold Judge (ro) pipeline.",
    )
    pipe_parser.add_argument("--repo", required=True, help="Path to local Git repository.")
    pipe_parser.add_argument("--ref", default="HEAD", help="Git ref or commit SHA (default: HEAD).")
    pipe_parser.add_argument("--task", required=True, help="Task objective for the pipeline.")
    pipe_parser.add_argument(
        "--proxy-config",
        required=True,
        help="Path to TOML host LLM proxy configuration file.",
    )
    pipe_parser.add_argument(
        "--pipeline-config",
        default=None,
        help="Optional TOML pipeline configuration file (`[pipeline]` + optional `[policy]`).",
    )
    pipe_parser.add_argument("--route", default=None, help="Default proxy route prefix (e.g., /gemini).")
    pipe_parser.add_argument("--model", default=None, help="Default model identifier.")
    pipe_parser.add_argument("--recon-route", default=None, help="Override route prefix for Recon stage.")
    pipe_parser.add_argument("--recon-model", default=None, help="Override model for Recon stage.")
    pipe_parser.add_argument("--patch-route", default=None, help="Override route prefix for Patcher stage.")
    pipe_parser.add_argument("--patch-model", default=None, help="Override model for Patcher stage.")
    pipe_parser.add_argument("--judge-route", default=None, help="Override route prefix for Cold Judge stage.")
    pipe_parser.add_argument("--judge-model", default=None, help="Override model for Cold Judge stage.")
    pipe_parser.add_argument("--recon-max-turns", type=int, default=None, help="Max LLM turns for Recon (default: 8).")
    pipe_parser.add_argument("--patch-max-turns", type=int, default=None, help="Max LLM turns for Patcher (default: 12).")
    pipe_parser.add_argument("--judge-max-turns", type=int, default=None, help="Max LLM turns for Cold Judge (default: 6).")
    pipe_parser.add_argument(
        "--max-patch-attempts",
        type=int,
        default=None,
        help="Maximum Patcher attempts (default: 1, max: 3).",
    )
    pipe_parser.add_argument(
        "--skip-judge",
        action="store_true",
        default=None,
        help="Skip Stage 4 Cold Judge review.",
    )
    pipe_parser.add_argument(
        "--verify-cmd-json",
        default=None,
        help="JSON array of argv strings for Patcher run_verify and Stage 3 Host Verify.",
    )
    pipe_parser.add_argument(
        "--verify-arg",
        action="append",
        default=[],
        help="Single argv entry for verification command (repeatable).",
    )
    pipe_parser.add_argument(
        "--policy",
        default=None,
        help="Path to TOML policy configuration file (overrides [policy] in --pipeline-config).",
    )
    pipe_parser.add_argument(
        "--allow-path",
        action="append",
        default=[],
        help="Strict allowed relative path or glob ceiling for Patcher (repeatable).",
    )
    pipe_parser.add_argument(
        "--ledger",
        default=None,
        help="Path to SQLite WAL run ledger database.",
    )
    pipe_parser.add_argument(
        "--artifact-dir",
        default=None,
        help="Directory for per-run and per-pipeline artifacts.",
    )
    pipe_parser.add_argument("--memory-max", default="512M", help="cgroup MemoryMax (default: 512M).")
    pipe_parser.add_argument("--cpu-quota", default="100%", help="cgroup CPUQuota (default: 100%%).")
    pipe_parser.add_argument(
        "--tasks-max",
        type=int,
        default=DEFAULT_TASKS_MAX,
        help=f"cgroup TasksMax (default: {DEFAULT_TASKS_MAX}).",
    )
    pipe_parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Hard wall-clock timeout in seconds per LLM stage (default: 120.0).",
    )
    pipe_parser.add_argument(
        "--verify-timeout",
        type=float,
        default=None,
        help="Hard wall-clock timeout in seconds for Stage 3 Host Verify (default: 120.0).",
    )
    pipe_parser.add_argument(
        "--max-output-bytes",
        type=int,
        default=DEFAULT_MAX_OUTPUT_BYTES,
        help=f"Max captured bytes per stdout/stderr stream (default: {DEFAULT_MAX_OUTPUT_BYTES}).",
    )
    pipe_parser.add_argument(
        "--json",
        action="store_true",
        help="Output structured pipeline summary as JSON.",
    )

    pipes_parser = subparsers.add_parser(
        "pipelines",
        help="List recorded pipelines from the SQLite WAL ledger.",
    )
    pipes_parser.add_argument("--ledger", default=None, help="Path to SQLite WAL run ledger database.")
    pipes_parser.add_argument("--limit", type=int, default=20, help="Maximum pipelines to display (default: 20).")
    pipes_parser.add_argument("--json", action="store_true", help="Output pipelines as JSON.")

    inspect_pipe_parser = subparsers.add_parser(
        "inspect-pipeline",
        help="Inspect a single pipeline and its ordered stage records.",
    )
    inspect_pipe_parser.add_argument("pipeline_id", help="Pipeline ID to inspect.")
    inspect_pipe_parser.add_argument("--ledger", default=None, help="Path to SQLite WAL run ledger database.")
    inspect_pipe_parser.add_argument("--json", action="store_true", help="Output pipeline inspection as JSON.")
    return parser


def _cmd_doctor() -> int:
    ok, checks = run_doctor()
    for check in checks:
        status = "PASS" if check.passed else "FAIL"
        print(f"[{status}] {check.name:<12} {check.detail}")
    return 0 if ok else 1


def _load_policy_config(args: argparse.Namespace) -> PolicyConfig | None:
    if not args.extract_patch:
        if args.policy is not None:
            raise PolicyError("--policy requires --extract-patch.")
        if args.allow_path:
            raise PolicyError("--allow-path requires --extract-patch.")
        return None
    if args.mode != "rw":
        raise PolicyError("--extract-patch requires --mode rw.")

    base = PolicyConfig.from_toml(args.policy) if args.policy is not None else PolicyConfig()
    if args.allow_path:
        base = dataclasses.replace(base, allowed_target_files=tuple(args.allow_path))
    return base


def _load_proxy_config(args: argparse.Namespace) -> ProxyConfig | None:
    if args.proxy_config is None:
        if args.no_proxy_bridge:
            raise ProxyConfigError("--no-proxy-bridge requires --proxy-config.")
        return None
    config = ProxyConfig.from_toml(args.proxy_config)
    config.resolve_secrets(os.environ)
    return config


def _store_artifact_if_configured(
    *,
    ledger: RunLedger | None,
    standalone_artifact_dir: Path | None,
    run_id: str,
    kind: str,
    filename: str,
    content: bytes | str,
) -> None:
    if ledger is not None:
        ledger.store_artifact(run_id, kind, filename, content)
    elif standalone_artifact_dir is not None:
        write_private_file(standalone_artifact_dir / run_id, filename, content)


def _flush_sandbox_output(args: argparse.Namespace, result: object) -> None:
    from cordon.sandbox import SandboxResult

    assert isinstance(result, SandboxResult)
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
        policy_config = _load_policy_config(args)
        proxy_config = _load_proxy_config(args)
    except (SandboxError, PolicyError, ProxyError) as exc:
        print(f"cordon exec: {exc}", file=sys.stderr)
        return 2

    run_id = generate_run_id()
    ledger: RunLedger | None = None
    standalone_artifact_dir: Path | None = None
    ledger_active_status: RunStatus | None = None

    try:
        if args.ledger is not None:
            ledger_path = Path(args.ledger)
            art_dir = Path(args.artifact_dir) if args.artifact_dir is not None else None
            ledger = RunLedger(ledger_path, artifact_dir=art_dir, create=True)
        elif args.artifact_dir is not None:
            standalone_artifact_dir = Path(args.artifact_dir).expanduser().resolve()

        with ephemeral_worktree(args.repo, ref=args.ref) as wt:
            if ledger is not None:
                ledger.create_run(
                    run_id=run_id,
                    repo_path=wt.source_repo,
                    ref=wt.ref,
                    resolved_sha=wt.commit_sha,
                    mode=args.mode,
                    command=cmd,
                )
                ledger_active_status = RunStatus.CREATED
                ledger.transition_status(
                    run_id,
                    RunStatus.RUNNING,
                    stage="sandbox",
                    event_type="sandbox_started",
                )
                ledger_active_status = RunStatus.RUNNING

            proxy: HostLLMProxy | None = None
            try:
                proxy_sock_path: Path | None = None
                proxy_token: str | None = None
                if proxy_config is not None:
                    active_ledger = ledger

                    def _audit_sink(evt: ProxyAuditEvent) -> None:
                        if active_ledger is None:
                            return
                        try:
                            active_ledger.append_event(
                                run_id,
                                stage="proxy",
                                event_type=evt.event_type,
                                payload=evt.to_dict(),
                            )
                        except LedgerError:
                            pass

                    proxy = HostLLMProxy(
                        proxy_config,
                        audit_callback=_audit_sink,
                        host_env=os.environ,
                    )
                    handle = proxy.start()
                    proxy_sock_path = handle.socket_path
                    proxy_token = handle.token

                config = SandboxConfig(
                    workdir=wt.worktree_dir,
                    mode=SandboxMode(args.mode),
                    limits=limits,
                    proxy_socket_path=proxy_sock_path,
                    proxy_token=proxy_token,
                    enable_loopback_bridge=not args.no_proxy_bridge,
                )
                result = run_in_sandbox(config, cmd)
            finally:
                if proxy is not None:
                    proxy.close()
            _flush_sandbox_output(args, result)

            _store_artifact_if_configured(
                ledger=ledger,
                standalone_artifact_dir=standalone_artifact_dir,
                run_id=run_id,
                kind="stdout",
                filename="stdout.txt",
                content=result.stdout,
            )
            _store_artifact_if_configured(
                ledger=ledger,
                standalone_artifact_dir=standalone_artifact_dir,
                run_id=run_id,
                kind="stderr",
                filename="stderr.txt",
                content=result.stderr,
            )

            if result.timed_out:
                if ledger is not None:
                    ledger.transition_status(
                        run_id,
                        RunStatus.TIMED_OUT,
                        exit_code=124,
                        timed_out=True,
                        duration_ms=result.duration_ms,
                        stage="sandbox",
                        event_type="sandbox_timed_out",
                    )
                    ledger_active_status = RunStatus.TIMED_OUT
                return 124

            if ledger is not None:
                ledger.transition_status(
                    run_id,
                    RunStatus.SANDBOX_DONE,
                    exit_code=result.exit_code,
                    timed_out=False,
                    duration_ms=result.duration_ms,
                    stage="sandbox",
                    event_type="sandbox_completed",
                    payload={
                        "exit_code": result.exit_code,
                        "stdout_truncated": result.stdout_truncated,
                        "stderr_truncated": result.stderr_truncated,
                    },
                )
                ledger_active_status = RunStatus.SANDBOX_DONE

            if result.exit_code != 0:
                if ledger is not None:
                    ledger.transition_status(
                        run_id,
                        RunStatus.FAILED,
                        stage="sandbox",
                        event_type="sandbox_failed",
                        payload={"exit_code": result.exit_code},
                    )
                    ledger_active_status = RunStatus.FAILED
                return result.exit_code

            if policy_config is None:
                return 0

            policy_result = extract_and_evaluate_patch(wt.worktree_dir, policy_config)
            report_json = json.dumps(policy_result.to_report_dict(), indent=2, sort_keys=True) + "\n"
            _store_artifact_if_configured(
                ledger=ledger,
                standalone_artifact_dir=standalone_artifact_dir,
                run_id=run_id,
                kind="policy_report",
                filename="policy_report.json",
                content=report_json,
            )

            if policy_result.approved:
                if ledger is not None:
                    ledger.transition_status(
                        run_id,
                        RunStatus.POLICY_PASSED,
                        policy_approved=True,
                        patch_sha256=policy_result.patch_sha256,
                        stage="policy",
                        event_type="policy_passed",
                        payload={
                            "files_changed": policy_result.stats.files_changed,
                            "total_diff_lines": policy_result.stats.total_diff_lines,
                            "patch_bytes": policy_result.stats.patch_bytes,
                            "patch_sha256": policy_result.patch_sha256,
                        },
                    )
                    ledger_active_status = RunStatus.POLICY_PASSED
                if policy_result.patch:
                    _store_artifact_if_configured(
                        ledger=ledger,
                        standalone_artifact_dir=standalone_artifact_dir,
                        run_id=run_id,
                        kind="fix_patch",
                        filename="fix.patch",
                        content=policy_result.patch,
                    )
                return 0

            redacted_violations = [v.to_dict() for v in policy_result.violations]
            if ledger is not None:
                ledger.transition_status(
                    run_id,
                    RunStatus.POLICY_REJECTED,
                    policy_approved=False,
                    patch_sha256=None,
                    stage="policy",
                    event_type="policy_rejected",
                    payload={"violations": redacted_violations},
                )
                ledger_active_status = RunStatus.POLICY_REJECTED

            print(
                f"cordon exec: policy rejected patch ({len(policy_result.violations)} violation(s)):",
                file=sys.stderr,
            )
            for violation in policy_result.violations:
                print(f"  - [{violation.code}] {violation.message}", file=sys.stderr)
            return POLICY_REJECTED_EXIT_CODE
    except (WorktreeError, SandboxError, PolicyError, LedgerError, ProxyError) as exc:
        if ledger is not None and ledger_active_status in (
            RunStatus.CREATED,
            RunStatus.RUNNING,
            RunStatus.SANDBOX_DONE,
        ):
            try:
                ledger.transition_status(
                    run_id,
                    RunStatus.FAILED,
                    stage="host",
                    event_type="host_error",
                    payload={"error_type": type(exc).__name__},
                )
            except LedgerError:
                pass
        print(f"cordon exec: {exc}", file=sys.stderr)
        return 2
    finally:
        if ledger is not None:
            ledger.close()


def _parse_run_verify_cmd(args: argparse.Namespace) -> list[str] | None:
    if args.verify_cmd_json is not None and args.verify_arg:
        raise SandboxConfigError("Specify either --verify-cmd-json or --verify-arg, not both.")
    cmd: list[str] | None = None
    if args.verify_cmd_json is not None:
        try:
            parsed = json.loads(args.verify_cmd_json)
        except json.JSONDecodeError as exc:
            raise SandboxConfigError(f"Invalid --verify-cmd-json: {exc}") from exc
        if not isinstance(parsed, list) or not parsed:
            raise SandboxConfigError("--verify-cmd-json must be a non-empty JSON array of strings.")
        cmd = []
        for item in parsed:
            if not isinstance(item, str) or not item or "\x00" in item:
                raise SandboxConfigError(f"Invalid entry in --verify-cmd-json: {item!r}")
            cmd.append(item)
    elif args.verify_arg:
        cmd = []
        for item in args.verify_arg:
            if not isinstance(item, str) or not item or "\x00" in item:
                raise SandboxConfigError(f"Invalid entry in --verify-arg: {item!r}")
            cmd.append(item)
    if cmd is not None and args.mode != "rw":
        raise SandboxConfigError("Verification command is only supported in --mode rw.")
    return cmd


def _load_run_policy_config(args: argparse.Namespace) -> PolicyConfig | None:
    if args.mode == "ro":
        if args.policy is not None:
            raise PolicyError("--policy requires --mode rw.")
        if args.allow_path:
            raise PolicyError("--allow-path requires --mode rw.")
        return None
    base = PolicyConfig.from_toml(args.policy) if args.policy is not None else PolicyConfig()
    if args.allow_path:
        base = dataclasses.replace(base, allowed_target_files=tuple(args.allow_path))
    return base


def _print_run_summary(
    *,
    as_json: bool,
    run_id: str,
    mode: str,
    exit_code: int,
    result: SandboxResult,
    policy_report: dict[str, object] | None,
) -> None:
    if as_json:
        payload = {
            "run_id": run_id,
            "mode": mode,
            "exit_code": exit_code,
            "timed_out": result.timed_out,
            "duration_ms": result.duration_ms,
            "worker_result": result.worker_result,
            "worker_result_error": result.worker_result_error,
            "policy_report": policy_report,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return

    print(f"Run:      {run_id}")
    print(f"Mode:     {mode}")
    print(f"Exit:     {exit_code} (timed_out={result.timed_out}, duration_ms={result.duration_ms})")
    wr = result.worker_result
    if wr is not None:
        print(f"Worker:   status={wr.get('status')} turns_used={wr.get('turns_used')}")
        verify = wr.get("verify")
        if isinstance(verify, dict):
            print(
                f"Verify:   passed={verify.get('passed')} "
                f"exit_code={verify.get('exit_code')} timed_out={verify.get('timed_out')}"
            )
        summary = wr.get("summary")
        if summary:
            print(f"Summary:  {summary}")
        findings = wr.get("findings")
        if isinstance(findings, list) and findings:
            print(f"Findings: ({len(findings)})")
            for item in findings:
                if isinstance(item, dict):
                    print(f"  - {json.dumps(item, sort_keys=True)}")
                else:
                    print(f"  - {item}")
    elif result.worker_result_error is not None:
        print(f"Worker:   INVALID result.json ({result.worker_result_error})")
    else:
        print("Worker:   missing result.json")

    if policy_report is not None:
        approved = policy_report.get("approved")
        sha = policy_report.get("patch_sha256")
        print(f"Policy:   approved={approved} patch_sha256={sha}")
        violations = policy_report.get("violations")
        if isinstance(violations, list) and violations:
            print(f"Violations ({len(violations)}):")
            for v in violations:
                if isinstance(v, dict):
                    print(f"  - [{v.get('code')}] {v.get('message')}")


def _cmd_run(args: argparse.Namespace) -> int:
    try:
        if not isinstance(args.task, str) or not args.task.strip() or "\x00" in args.task:
            raise SandboxConfigError("--task must be a non-empty string without NUL bytes.")
        if not isinstance(args.model, str) or not args.model.strip() or "\x00" in args.model:
            raise SandboxConfigError("--model must be a non-empty string without NUL bytes.")
        if isinstance(args.max_turns, bool) or args.max_turns < 1:
            raise SandboxConfigError(f"--max-turns must be >= 1, got {args.max_turns!r}")
        limits = ResourceLimits(
            memory_max=args.memory_max,
            memory_swap_max="0",
            cpu_quota=args.cpu_quota,
            tasks_max=args.tasks_max,
            timeout_seconds=args.timeout,
            max_output_bytes=args.max_output_bytes,
        )
        verify_cmd = _parse_run_verify_cmd(args)
        policy_config = _load_run_policy_config(args)
        proxy_config = ProxyConfig.from_toml(args.proxy_config)
        proxy_config.resolve_secrets(os.environ)

        if not isinstance(args.route, str) or not args.route.startswith("/"):
            raise ProxyConfigError(f"--route must start with '/': {args.route!r}")
        norm_route = args.route.rstrip("/")
        if not norm_route:
            raise ProxyConfigError(f"--route must be a non-root prefix: {args.route!r}")
        valid_prefixes = {r.path_prefix for r in proxy_config.routes}
        if norm_route not in valid_prefixes:
            raise ProxyConfigError(
                f"Route {norm_route!r} not found in proxy config (available: {sorted(valid_prefixes)})."
            )
    except (SandboxError, PolicyError, ProxyError) as exc:
        print(f"cordon run: {exc}", file=sys.stderr)
        return 2

    run_id = generate_run_id()
    worker_cmd = ["/usr/bin/python3", "/cordon/worker.py"]
    ledger: RunLedger | None = None
    standalone_artifact_dir: Path | None = None
    ledger_active_status: RunStatus | None = None

    try:
        if args.ledger is not None:
            ledger_path = Path(args.ledger)
            art_dir = Path(args.artifact_dir) if args.artifact_dir is not None else None
            ledger = RunLedger(ledger_path, artifact_dir=art_dir, create=True)
        elif args.artifact_dir is not None:
            standalone_artifact_dir = Path(args.artifact_dir).expanduser().resolve()

        with ephemeral_worktree(args.repo, ref=args.ref) as wt:
            if ledger is not None:
                ledger.create_run(
                    run_id=run_id,
                    repo_path=wt.source_repo,
                    ref=wt.ref,
                    resolved_sha=wt.commit_sha,
                    mode=args.mode,
                    command=worker_cmd,
                )
                ledger_active_status = RunStatus.CREATED
                ledger.transition_status(
                    run_id,
                    RunStatus.RUNNING,
                    stage="sandbox",
                    event_type="sandbox_started",
                )
                ledger_active_status = RunStatus.RUNNING

            task_spec = {
                "schema_version": "1.0",
                "run_id": run_id,
                "mode": args.mode,
                "repo": {
                    "ref": wt.ref,
                    "commit_sha": wt.commit_sha,
                },
                "workdir": "/work",
                "limits": {
                    "memory_max": limits.memory_max,
                    "memory_swap_max": limits.memory_swap_max,
                    "cpu_quota": limits.cpu_quota,
                    "tasks_max": limits.tasks_max,
                    "timeout_seconds": limits.timeout_seconds,
                    "max_output_bytes": limits.max_output_bytes,
                },
                "task": {
                    "objective": args.task,
                    "route_prefix": norm_route,
                    "model": args.model.strip(),
                    "max_turns": args.max_turns,
                    "verify_cmd": verify_cmd,
                    "allowed_target_files": (
                        list(policy_config.allowed_target_files)
                        if policy_config is not None
                        else []
                    ),
                    "system_prompt": args.system_prompt,
                },
            }

            proxy: HostLLMProxy | None = None
            try:
                active_ledger = ledger

                def _audit_sink(evt: ProxyAuditEvent) -> None:
                    if active_ledger is None:
                        return
                    try:
                        active_ledger.append_event(
                            run_id,
                            stage="proxy",
                            event_type=evt.event_type,
                            payload=evt.to_dict(),
                        )
                    except LedgerError:
                        pass

                proxy = HostLLMProxy(
                    proxy_config,
                    audit_callback=_audit_sink,
                    host_env=os.environ,
                )
                handle = proxy.start()
                config = SandboxConfig(
                    workdir=wt.worktree_dir,
                    mode=SandboxMode(args.mode),
                    limits=limits,
                    proxy_socket_path=handle.socket_path,
                    proxy_token=handle.token,
                    enable_loopback_bridge=True,
                    task_spec=task_spec,
                    mount_worker=True,
                )
                result = run_in_sandbox(config, worker_cmd)
            finally:
                if proxy is not None:
                    proxy.close()

            _store_artifact_if_configured(
                ledger=ledger,
                standalone_artifact_dir=standalone_artifact_dir,
                run_id=run_id,
                kind="stdout",
                filename="stdout.txt",
                content=result.stdout,
            )
            _store_artifact_if_configured(
                ledger=ledger,
                standalone_artifact_dir=standalone_artifact_dir,
                run_id=run_id,
                kind="stderr",
                filename="stderr.txt",
                content=result.stderr,
            )

            if result.worker_result is not None:
                if ledger is not None:
                    ledger.store_worker_result(run_id, result.worker_result)
                    ledger.append_event(
                        run_id,
                        stage="worker",
                        event_type="worker_result",
                        payload={
                            "status": result.worker_result.get("status"),
                            "turns_used": result.worker_result.get("turns_used"),
                            "findings_count": len(result.worker_result.get("findings", [])),
                            "verify": result.worker_result.get("verify"),
                        },
                    )
                elif standalone_artifact_dir is not None:
                    wr_json = (
                        json.dumps(result.worker_result, indent=2, sort_keys=True, allow_nan=False)
                        + "\n"
                    )
                    write_private_file(
                        standalone_artifact_dir / run_id, "worker_result.json", wr_json
                    )
            elif result.worker_result_error is not None and ledger is not None:
                ledger.append_event(
                    run_id,
                    stage="worker",
                    event_type="worker_result_invalid",
                    payload={"error": result.worker_result_error},
                )

            if result.timed_out:
                if ledger is not None:
                    ledger.transition_status(
                        run_id,
                        RunStatus.TIMED_OUT,
                        exit_code=124,
                        timed_out=True,
                        duration_ms=result.duration_ms,
                        stage="sandbox",
                        event_type="sandbox_timed_out",
                    )
                    ledger_active_status = RunStatus.TIMED_OUT
                _print_run_summary(
                    as_json=args.json,
                    run_id=run_id,
                    mode=args.mode,
                    exit_code=124,
                    result=result,
                    policy_report=None,
                )
                return 124

            if ledger is not None:
                ledger.transition_status(
                    run_id,
                    RunStatus.SANDBOX_DONE,
                    exit_code=result.exit_code,
                    timed_out=False,
                    duration_ms=result.duration_ms,
                    stage="sandbox",
                    event_type="sandbox_completed",
                    payload={
                        "exit_code": result.exit_code,
                        "stdout_truncated": result.stdout_truncated,
                        "stderr_truncated": result.stderr_truncated,
                    },
                )
                ledger_active_status = RunStatus.SANDBOX_DONE

            worker_ok = (
                result.exit_code == 0
                and result.worker_result_error is None
                and result.worker_result is not None
                and result.worker_result.get("status") == "ok"
            )
            if not worker_ok:
                fail_code = result.exit_code if result.exit_code != 0 else 1
                if ledger is not None:
                    ledger.transition_status(
                        run_id,
                        RunStatus.FAILED,
                        stage="worker",
                        event_type="worker_failed",
                        payload={
                            "exit_code": result.exit_code,
                            "worker_status": (
                                result.worker_result.get("status")
                                if result.worker_result is not None
                                else None
                            ),
                            "worker_result_error": result.worker_result_error,
                        },
                    )
                    ledger_active_status = RunStatus.FAILED
                _print_run_summary(
                    as_json=args.json,
                    run_id=run_id,
                    mode=args.mode,
                    exit_code=fail_code,
                    result=result,
                    policy_report=None,
                )
                return fail_code

            if args.mode == "ro":
                _print_run_summary(
                    as_json=args.json,
                    run_id=run_id,
                    mode=args.mode,
                    exit_code=0,
                    result=result,
                    policy_report=None,
                )
                return 0

            assert policy_config is not None
            policy_result = extract_and_evaluate_patch(wt.worktree_dir, policy_config)
            report_dict = policy_result.to_report_dict()
            report_json = json.dumps(report_dict, indent=2, sort_keys=True) + "\n"
            _store_artifact_if_configured(
                ledger=ledger,
                standalone_artifact_dir=standalone_artifact_dir,
                run_id=run_id,
                kind="policy_report",
                filename="policy_report.json",
                content=report_json,
            )

            if policy_result.approved:
                if ledger is not None:
                    ledger.transition_status(
                        run_id,
                        RunStatus.POLICY_PASSED,
                        policy_approved=True,
                        patch_sha256=policy_result.patch_sha256,
                        stage="policy",
                        event_type="policy_passed",
                        payload={
                            "files_changed": policy_result.stats.files_changed,
                            "total_diff_lines": policy_result.stats.total_diff_lines,
                            "patch_bytes": policy_result.stats.patch_bytes,
                            "patch_sha256": policy_result.patch_sha256,
                        },
                    )
                    ledger_active_status = RunStatus.POLICY_PASSED
                if policy_result.patch:
                    _store_artifact_if_configured(
                        ledger=ledger,
                        standalone_artifact_dir=standalone_artifact_dir,
                        run_id=run_id,
                        kind="fix_patch",
                        filename="fix.patch",
                        content=policy_result.patch,
                    )
                _print_run_summary(
                    as_json=args.json,
                    run_id=run_id,
                    mode=args.mode,
                    exit_code=0,
                    result=result,
                    policy_report=report_dict,
                )
                return 0

            redacted_violations = [v.to_dict() for v in policy_result.violations]
            if ledger is not None:
                ledger.transition_status(
                    run_id,
                    RunStatus.POLICY_REJECTED,
                    policy_approved=False,
                    patch_sha256=None,
                    stage="policy",
                    event_type="policy_rejected",
                    payload={"violations": redacted_violations},
                )
                ledger_active_status = RunStatus.POLICY_REJECTED

            _print_run_summary(
                as_json=args.json,
                run_id=run_id,
                mode=args.mode,
                exit_code=POLICY_REJECTED_EXIT_CODE,
                result=result,
                policy_report=report_dict,
            )
            return POLICY_REJECTED_EXIT_CODE
    except (WorktreeError, SandboxError, PolicyError, LedgerError, ProxyError) as exc:
        if ledger is not None and ledger_active_status in (
            RunStatus.CREATED,
            RunStatus.RUNNING,
            RunStatus.SANDBOX_DONE,
        ):
            try:
                ledger.transition_status(
                    run_id,
                    RunStatus.FAILED,
                    stage="host",
                    event_type="host_error",
                    payload={"error_type": type(exc).__name__},
                )
            except LedgerError:
                pass
        print(f"cordon run: {exc}", file=sys.stderr)
        return 2
    finally:
        if ledger is not None:
            ledger.close()


def _cmd_runs(args: argparse.Namespace) -> int:
    ledger_path = Path(args.ledger) if args.ledger is not None else default_ledger_path()
    try:
        with RunLedger(ledger_path, create=False) as ledger:
            runs = ledger.list_runs(limit=args.limit)
    except LedgerError as exc:
        print(f"cordon runs: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps([r.to_dict() for r in runs], indent=2, sort_keys=True))
        return 0

    if not runs:
        print("No runs recorded.")
        return 0

    print(f"{'RUN_ID':<32} {'STATUS':<16} {'MODE':<4} {'EXIT':<5} {'CREATED_AT'}")
    for run in runs:
        exit_str = "-" if run.exit_code is None else str(run.exit_code)
        print(f"{run.run_id:<32} {run.status.value:<16} {run.mode:<4} {exit_str:<5} {run.created_at}")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    ledger_path = Path(args.ledger) if args.ledger is not None else default_ledger_path()
    try:
        with RunLedger(ledger_path, create=False) as ledger:
            inspection = ledger.inspect_run(args.run_id)
    except LedgerError as exc:
        print(f"cordon inspect: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(inspection.to_dict(), indent=2, sort_keys=True))
        return 0

    run = inspection.run
    print(f"Run:       {run.run_id}")
    print(f"Status:    {run.status.value}")
    print(f"Repo:      {run.repo_path} ({run.ref} -> {run.resolved_sha})")
    print(f"Mode:      {run.mode}")
    print(f"Exit Code: {run.exit_code} (timed_out={run.timed_out}, duration_ms={run.duration_ms})")
    print(f"Policy:    approved={run.policy_approved} patch_sha256={run.patch_sha256}")
    print(f"Created:   {run.created_at}")
    print(f"Updated:   {run.updated_at}")
    print("Events:")
    for evt in inspection.events:
        print(f"  [{evt.seq}] {evt.created_at} {evt.stage}/{evt.event_type} {json.dumps(evt.payload, sort_keys=True)}")
    print("Artifacts:")
    if not inspection.artifacts:
        print("  (none)")
    for art in inspection.artifacts:
        print(f"  - {art.kind}: {art.path} ({art.size_bytes} bytes, sha256={art.sha256})")
    return 0


def _print_pipeline_summary(*, as_json: bool, result: PipelineResult) -> None:
    if as_json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
        return
    print(f"Pipeline: {result.pipeline_id}")
    print(f"Status:   {result.status.value} (exit_code={result.exit_code})")
    if result.resolved_sha:
        print(f"SHA:      {result.resolved_sha}")
    if result.summary:
        print(f"Summary:  {result.summary}")
    if result.scope is not None:
        print(f"Scope:    {', '.join(result.scope.effective_allowed_files) or '(empty)'}")
    if result.stages:
        print("Stages:")
        for stg in result.stages:
            verdict_str = f" verdict={stg.verdict}" if stg.verdict else ""
            route_str = f" [{stg.route_prefix} {stg.model}]" if stg.route_prefix and stg.model else ""
            print(f"  - {stg.stage_name} (attempt {stg.attempt}) run={stg.run_id} status={stg.status}{verdict_str}{route_str}")
    if result.final_patch_path:
        print(f"Patch:    {result.final_patch_path} (sha256={result.final_patch_sha256})")


def _parse_pipeline_verify_cmd(args: argparse.Namespace) -> tuple[str, ...] | None:
    if args.verify_cmd_json is not None and args.verify_arg:
        raise SandboxConfigError("Specify either --verify-cmd-json or --verify-arg, not both.")
    if args.verify_cmd_json is not None:
        try:
            parsed = json.loads(args.verify_cmd_json)
        except json.JSONDecodeError as exc:
            raise SandboxConfigError(f"Invalid --verify-cmd-json: {exc}") from exc
        if not isinstance(parsed, list) or not parsed:
            raise SandboxConfigError("--verify-cmd-json must be a non-empty JSON array of strings.")
        cmd: list[str] = []
        for item in parsed:
            if not isinstance(item, str) or not item or "\x00" in item:
                raise SandboxConfigError(f"Invalid entry in --verify-cmd-json: {item!r}")
            cmd.append(item)
        return tuple(cmd)
    if args.verify_arg:
        cmd = []
        for item in args.verify_arg:
            if not isinstance(item, str) or not item or "\x00" in item:
                raise SandboxConfigError(f"Invalid entry in --verify-arg: {item!r}")
            cmd.append(item)
        return tuple(cmd)
    return None


def _cmd_pipeline(args: argparse.Namespace) -> int:
    try:
        base_cfg = (
            PipelineConfig.from_toml(args.pipeline_config)
            if args.pipeline_config is not None
            else PipelineConfig()
        )
        policy_cfg = (
            PolicyConfig.from_toml(args.policy)
            if args.policy is not None
            else base_cfg.policy_config
        )
        verify_cmd = _parse_pipeline_verify_cmd(args)
        overrides: dict[str, object] = {"policy_config": policy_cfg}
        if args.route is not None:
            overrides["default_route"] = args.route
        if args.model is not None:
            overrides["default_model"] = args.model
        if args.recon_route is not None:
            overrides["recon_route"] = args.recon_route
        if args.recon_model is not None:
            overrides["recon_model"] = args.recon_model
        if args.patch_route is not None:
            overrides["patch_route"] = args.patch_route
        if args.patch_model is not None:
            overrides["patch_model"] = args.patch_model
        if args.judge_route is not None:
            overrides["judge_route"] = args.judge_route
        if args.judge_model is not None:
            overrides["judge_model"] = args.judge_model
        if args.recon_max_turns is not None:
            overrides["recon_max_turns"] = args.recon_max_turns
        if args.patch_max_turns is not None:
            overrides["patch_max_turns"] = args.patch_max_turns
        if args.judge_max_turns is not None:
            overrides["judge_max_turns"] = args.judge_max_turns
        if args.max_patch_attempts is not None:
            overrides["max_patch_attempts"] = args.max_patch_attempts
        if args.skip_judge is not None:
            overrides["skip_judge"] = bool(args.skip_judge)
        if args.verify_timeout is not None:
            overrides["verify_timeout_seconds"] = args.verify_timeout
        if verify_cmd is not None:
            overrides["verify_cmd"] = verify_cmd
        if args.allow_path:
            overrides["allowed_target_files"] = tuple(args.allow_path)

        pipeline_cfg = dataclasses.replace(base_cfg, **overrides)  # type: ignore[arg-type]
        limits = ResourceLimits(
            memory_max=args.memory_max,
            memory_swap_max="0",
            cpu_quota=args.cpu_quota,
            tasks_max=args.tasks_max,
            timeout_seconds=args.timeout,
            max_output_bytes=args.max_output_bytes,
        )
        proxy_cfg = ProxyConfig.from_toml(args.proxy_config)
        proxy_cfg.resolve_secrets(os.environ)

        # Fail fast on route/model validation before creating ledger or worktrees.
        for stage in ("recon", "patch") if pipeline_cfg.skip_judge else ("recon", "patch", "judge"):
            route_prefix, _model = pipeline_cfg.resolve_stage_endpoint(stage)  # type: ignore[arg-type]
            valid_prefixes = {r.path_prefix for r in proxy_cfg.routes}
            if route_prefix not in valid_prefixes:
                raise ProxyConfigError(
                    f"Route {route_prefix!r} for stage {stage!r} not found in proxy config "
                    f"(available: {sorted(valid_prefixes)})."
                )
    except (SandboxError, PolicyError, ProxyError, PipelineConfigError) as exc:
        print(f"cordon pipeline: {exc}", file=sys.stderr)
        return PIPELINE_CONFIG_EXIT_CODE

    ledger: RunLedger | None = None
    standalone_artifact_dir: Path | None = None
    try:
        if args.ledger is not None:
            art_dir = Path(args.artifact_dir) if args.artifact_dir is not None else None
            ledger = RunLedger(Path(args.ledger), artifact_dir=art_dir, create=True)
        elif args.artifact_dir is not None:
            standalone_artifact_dir = Path(args.artifact_dir).expanduser().resolve()

        result = run_pipeline(
            repo_path=args.repo,
            objective=args.task,
            config=pipeline_cfg,
            proxy_config=proxy_cfg,
            ref=args.ref,
            limits=limits,
            ledger=ledger,
            standalone_artifact_dir=standalone_artifact_dir,
        )
    except (WorktreeError, SandboxError, PolicyError, LedgerError, ProxyError, PipelineError) as exc:
        print(f"cordon pipeline: {exc}", file=sys.stderr)
        return PIPELINE_CONFIG_EXIT_CODE
    finally:
        if ledger is not None:
            ledger.close()

    _print_pipeline_summary(as_json=args.json, result=result)
    return result.exit_code


def _cmd_pipelines(args: argparse.Namespace) -> int:
    ledger_path = Path(args.ledger) if args.ledger is not None else default_ledger_path()
    try:
        with RunLedger(ledger_path, create=False) as ledger:
            pipelines = ledger.list_pipelines(limit=args.limit)
    except LedgerError as exc:
        print(f"cordon pipelines: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps([p.to_dict() for p in pipelines], indent=2, sort_keys=True))
        return 0

    if not pipelines:
        print("No pipelines recorded.")
        return 0

    print(f"{'PIPELINE_ID':<36} {'STATUS':<16} {'SHA':<12} {'CREATED_AT'}")
    for pipe in pipelines:
        print(f"{pipe.pipeline_id:<36} {pipe.status.value:<16} {pipe.resolved_sha[:12]:<12} {pipe.created_at}")
    return 0


def _cmd_inspect_pipeline(args: argparse.Namespace) -> int:
    ledger_path = Path(args.ledger) if args.ledger is not None else default_ledger_path()
    try:
        with RunLedger(ledger_path, create=False) as ledger:
            inspection = ledger.inspect_pipeline(args.pipeline_id)
    except LedgerError as exc:
        print(f"cordon inspect-pipeline: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(inspection.to_dict(), indent=2, sort_keys=True))
        return 0

    pipe = inspection.pipeline
    print(f"Pipeline:  {pipe.pipeline_id}")
    print(f"Status:    {pipe.status.value}")
    print(f"Repo:      {pipe.repo_path} ({pipe.ref} -> {pipe.resolved_sha})")
    print(f"Objective: {pipe.objective}")
    print(f"Patch Run: {pipe.final_patch_run_id or '-'}")
    print(f"Patch SHA: {pipe.final_patch_sha256 or '-'}")
    print(f"Patch:     {inspection.final_patch_path or '-'}")
    print(f"Created:   {pipe.created_at}")
    print(f"Updated:   {pipe.updated_at}")
    print("Stages:")
    if not inspection.stages:
        print("  (none)")
    for stg in inspection.stages:
        verdict_str = f" verdict={stg.verdict}" if stg.verdict else ""
        sum_str = f" | {stg.summary}" if stg.summary else ""
        print(
            f"  [{stg.stage_seq}] {stg.stage_name:<6} attempt={stg.attempt} "
            f"run={stg.run_id} status={stg.status}{verdict_str}{sum_str}"
        )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the `cordon` CLI."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.subcommand == "doctor":
        return _cmd_doctor()
    if args.subcommand == "exec":
        return _cmd_exec(args)
    if args.subcommand == "run":
        return _cmd_run(args)
    if args.subcommand == "runs":
        return _cmd_runs(args)
    if args.subcommand == "inspect":
        return _cmd_inspect(args)
    if args.subcommand == "pipeline":
        return _cmd_pipeline(args)
    if args.subcommand == "pipelines":
        return _cmd_pipelines(args)
    if args.subcommand == "inspect-pipeline":
        return _cmd_inspect_pipeline(args)
    parser.error(f"Unknown subcommand: {args.subcommand}")
    return 2
