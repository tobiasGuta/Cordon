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


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the `cordon` CLI."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.subcommand == "doctor":
        return _cmd_doctor()
    if args.subcommand == "exec":
        return _cmd_exec(args)
    if args.subcommand == "runs":
        return _cmd_runs(args)
    if args.subcommand == "inspect":
        return _cmd_inspect(args)
    parser.error(f"Unknown subcommand: {args.subcommand}")
    return 2
