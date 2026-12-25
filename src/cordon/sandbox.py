"""Linux containment runner wrapping bubblewrap and systemd-run --user --scope."""

from __future__ import annotations

import math
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import IO, Literal

DEFAULT_MAX_OUTPUT_BYTES = 1_048_576
DEFAULT_TASKS_MAX = 64

_MEMORY_MAX_RE = re.compile(r"^[1-9][0-9]*[KMGT]?$")
_MEMORY_SWAP_MAX_RE = re.compile(r"^(0|[1-9][0-9]*[KMGT]?)$")
_CPU_QUOTA_RE = re.compile(r"^[1-9][0-9]*(\.[0-9]+)?%$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_READ_CHUNK_BYTES = 65_536
_SYSTEMD_HOST_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
)
_SYSTEM_OPTIONAL_PATHS: tuple[str, ...] = ("/lib", "/lib64", "/bin")
_RESERVED_PROXY_ENV_KEYS: frozenset[str] = frozenset(
    {"CORDON_PROXY_SOCK", "CORDON_PROXY_TOKEN", "CORDON_PROXY_URL"}
)
_SANDBOX_PROXY_SOCK_PATH = "/cordon/proxy.sock"
_SANDBOX_BRIDGE_PATH = "/cordon/bridge.py"
_SANDBOX_PYTHON_PATH = "/usr/bin/python3"


class SandboxError(Exception):
    """Base exception for sandbox failures."""


class SandboxConfigError(SandboxError):
    """Raised when sandbox configuration or host primitives are invalid or missing."""


class SandboxPolicyError(SandboxError):
    """Raised when a workspace violates containment policy (fail closed)."""


class SandboxMode(StrEnum):
    """Workspace mount access mode."""

    RO = "ro"
    RW = "rw"


@dataclass(frozen=True)
class ResourceLimits:
    """Resource and output caps enforced for a single sandbox execution."""

    memory_max: str = "512M"
    memory_swap_max: str = "0"
    cpu_quota: str = "100%"
    tasks_max: int = DEFAULT_TASKS_MAX
    timeout_seconds: float = 60.0
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES

    def __post_init__(self) -> None:
        if not isinstance(self.memory_max, str) or not _MEMORY_MAX_RE.fullmatch(self.memory_max):
            raise SandboxConfigError(f"Invalid memory_max value: {self.memory_max!r}")
        if not isinstance(self.memory_swap_max, str) or not _MEMORY_SWAP_MAX_RE.fullmatch(
            self.memory_swap_max
        ):
            raise SandboxConfigError(f"Invalid memory_swap_max value: {self.memory_swap_max!r}")
        if not isinstance(self.cpu_quota, str) or not _CPU_QUOTA_RE.fullmatch(self.cpu_quota):
            raise SandboxConfigError(f"Invalid cpu_quota value: {self.cpu_quota!r}")
        if isinstance(self.tasks_max, bool) or not isinstance(self.tasks_max, int) or self.tasks_max < 1:
            raise SandboxConfigError(f"tasks_max must be an integer >= 1, got {self.tasks_max!r}")
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, (int, float))
            or not math.isfinite(self.timeout_seconds)
            or self.timeout_seconds <= 0
        ):
            raise SandboxConfigError(
                f"timeout_seconds must be a finite number > 0, got {self.timeout_seconds!r}"
            )
        if (
            isinstance(self.max_output_bytes, bool)
            or not isinstance(self.max_output_bytes, int)
            or self.max_output_bytes < 1
        ):
            raise SandboxConfigError(
                f"max_output_bytes must be an integer >= 1, got {self.max_output_bytes!r}"
            )


@dataclass(frozen=True)
class SandboxConfig:
    """Configuration for a sandboxed command execution."""

    workdir: Path
    mode: SandboxMode = SandboxMode.RO
    limits: ResourceLimits = field(default_factory=ResourceLimits)
    extra_env: Mapping[str, str] = field(default_factory=dict)
    extra_ro_binds: tuple[tuple[Path, str], ...] = ()
    proxy_socket_path: Path | None = None
    proxy_token: str | None = None
    enable_loopback_bridge: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.mode, SandboxMode):
            try:
                object.__setattr__(self, "mode", SandboxMode(self.mode))
            except ValueError as exc:
                raise SandboxConfigError(f"Invalid sandbox mode: {self.mode!r}") from exc
        object.__setattr__(self, "workdir", Path(self.workdir))
        if not isinstance(self.limits, ResourceLimits):
            raise SandboxConfigError("limits must be a ResourceLimits instance.")
        if not isinstance(self.enable_loopback_bridge, bool):
            raise SandboxConfigError(
                f"enable_loopback_bridge must be a boolean, got {self.enable_loopback_bridge!r}"
            )
        validated_env: dict[str, str] = {}
        for key, value in self.extra_env.items():
            if not isinstance(key, str) or not _ENV_KEY_RE.fullmatch(key):
                raise SandboxConfigError(f"Invalid environment variable name: {key!r}")
            if key in _RESERVED_PROXY_ENV_KEYS:
                raise SandboxConfigError(
                    f"Environment variable {key!r} is reserved for host proxy configuration."
                )
            if not isinstance(value, str) or "\x00" in value:
                raise SandboxConfigError(f"Invalid environment variable value for {key!r}")
            validated_env[key] = value
        object.__setattr__(self, "extra_env", validated_env)
        validated_binds: list[tuple[Path, str]] = []
        for src, dst in self.extra_ro_binds:
            src_path = Path(src)
            if not src_path.exists():
                raise SandboxConfigError(f"extra_ro_binds source does not exist: {src_path}")
            if not isinstance(dst, str) or not dst.startswith("/") or "\x00" in dst:
                raise SandboxConfigError(f"Invalid extra_ro_binds destination: {dst!r}")
            validated_binds.append((src_path, dst))
        object.__setattr__(self, "extra_ro_binds", tuple(validated_binds))

        if self.proxy_socket_path is not None:
            sock_path = Path(self.proxy_socket_path)
            if not os.path.lexists(sock_path):
                raise SandboxConfigError(f"proxy_socket_path does not exist: {sock_path}")
            if sock_path.is_symlink():
                raise SandboxPolicyError(f"Refusing to mount symlinked proxy socket: {sock_path}")
            st = sock_path.lstat()
            if not stat.S_ISSOCK(st.st_mode):
                raise SandboxConfigError(
                    f"proxy_socket_path must be a Unix domain socket: {sock_path}"
                )
            if (
                not isinstance(self.proxy_token, str)
                or not self.proxy_token
                or "\x00" in self.proxy_token
                or "\r" in self.proxy_token
                or "\n" in self.proxy_token
            ):
                raise SandboxConfigError(
                    "proxy_token must be a non-empty string without control characters when "
                    "proxy_socket_path is set."
                )
            object.__setattr__(self, "proxy_socket_path", sock_path)
        elif self.proxy_token is not None:
            raise SandboxConfigError("proxy_token requires proxy_socket_path.")


@dataclass(frozen=True)
class SandboxResult:
    """Structured result returned by a sandbox execution."""

    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_ms: int
    stdout_truncated: bool = False
    stderr_truncated: bool = False


@dataclass(frozen=True)
class _WorktreeGuards:
    git_guard: Literal["none", "file", "dir"]
    github_guard: Literal["none", "existing_dir", "create_stub"]

    @property
    def needs_empty_guard_dir(self) -> bool:
        return self.git_guard == "dir" or self.github_guard == "create_stub"


def _inspect_worktree_guards(workdir: Path, mode: SandboxMode) -> _WorktreeGuards:
    """Validate worktree control entries and compute read-only guard actions."""
    if not os.path.lexists(workdir):
        raise SandboxConfigError(f"Sandbox workdir does not exist: {workdir}")
    if workdir.is_symlink():
        raise SandboxPolicyError(f"Refusing to mount symlinked workdir: {workdir}")
    if not workdir.is_dir():
        raise SandboxConfigError(f"Sandbox workdir is not a directory: {workdir}")

    git_path = workdir / ".git"
    git_guard: Literal["none", "file", "dir"] = "none"
    if os.path.lexists(git_path):
        if git_path.is_symlink():
            raise SandboxPolicyError("Refusing to mount worktree with symlinked .git")
        if git_path.is_file():
            git_guard = "file"
        elif git_path.is_dir():
            git_guard = "dir"
        else:
            raise SandboxPolicyError("Refusing to mount worktree with special file at .git")

    github_path = workdir / ".github"
    github_guard: Literal["none", "existing_dir", "create_stub"] = "none"
    if os.path.lexists(github_path):
        if github_path.is_symlink():
            raise SandboxPolicyError("Refusing to mount worktree with symlinked .github")
        if not github_path.is_dir():
            raise SandboxPolicyError("Refusing to mount worktree where .github is not a directory")
        if mode is SandboxMode.RW:
            github_guard = "existing_dir"
    elif mode is SandboxMode.RW:
        github_guard = "create_stub"

    return _WorktreeGuards(git_guard=git_guard, github_guard=github_guard)


def _validate_command(command: Sequence[str]) -> list[str]:
    if isinstance(command, (str, bytes)):
        raise SandboxConfigError("command must be a sequence of argv strings, not a single string.")
    argv = list(command)
    if not argv:
        raise SandboxConfigError("command must not be empty.")
    for item in argv:
        if not isinstance(item, str) or not item or "\x00" in item:
            raise SandboxConfigError(f"Invalid command argument: {item!r}")
    return argv


def _require_binary(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        raise SandboxConfigError(f"Required binary {name!r} not found on PATH.")
    return path


def _system_mount_args() -> list[str]:
    """Build minimal read-only system mounts compatible with merged-/usr layouts."""
    if not os.path.isdir("/usr"):
        raise SandboxConfigError("Required host path missing: /usr")
    args = ["--ro-bind", "/usr", "/usr"]
    for path in _SYSTEM_OPTIONAL_PATHS:
        if os.path.islink(path):
            args.extend(["--symlink", os.readlink(path), path])
        elif os.path.isdir(path):
            args.extend(["--ro-bind", path, path])
        elif path != "/lib64":
            raise SandboxConfigError(f"Required host path missing: {path}")
    return args


def _systemd_host_env() -> dict[str, str]:
    """Filter the host environment passed to systemd-run itself (defense-in-depth)."""
    env: dict[str, str] = {}
    for key in _SYSTEMD_HOST_ENV_KEYS:
        if key in os.environ:
            env[key] = os.environ[key]
    env.setdefault("PATH", "/usr/bin:/bin")
    return env


def _build_bwrap_args(
    config: SandboxConfig,
    command: Sequence[str],
    guards: _WorktreeGuards,
    *,
    bwrap_bin: str,
    empty_ro_guard_dir: Path | None,
) -> list[str]:
    if guards.needs_empty_guard_dir and empty_ro_guard_dir is None:
        raise SandboxConfigError("empty_ro_guard_dir is required for active .git/.github guards.")

    args: list[str] = [
        bwrap_bin,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        *_system_mount_args(),
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/home/sandbox",
        "--chdir",
        "/work",
    ]

    if config.mode is SandboxMode.RO:
        args.extend(["--ro-bind", str(config.workdir), "/work"])
    else:
        args.extend(["--bind", str(config.workdir), "/work"])

    if guards.git_guard == "file":
        args.extend(["--ro-bind", "/dev/null", "/work/.git"])
    elif guards.git_guard == "dir":
        assert empty_ro_guard_dir is not None
        args.extend(["--ro-bind", str(empty_ro_guard_dir), "/work/.git"])

    if config.mode is SandboxMode.RW:
        if guards.github_guard == "existing_dir":
            args.extend(["--ro-bind", str(config.workdir / ".github"), "/work/.github"])
        elif guards.github_guard == "create_stub":
            assert empty_ro_guard_dir is not None
            args.extend(["--ro-bind", str(empty_ro_guard_dir), "/work/.github"])

    for src, dst in config.extra_ro_binds:
        args.extend(["--ro-bind", str(src), dst])

    sandbox_env: dict[str, str] = {
        "HOME": "/home/sandbox",
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "CORDON_MODE": config.mode.value,
    }
    sandbox_env.update(config.extra_env)

    effective_command = list(command)
    if config.proxy_socket_path is not None:
        assert config.proxy_token is not None
        args.extend(["--dir", "/cordon"])
        args.extend(["--bind", str(config.proxy_socket_path), _SANDBOX_PROXY_SOCK_PATH])
        sandbox_env["CORDON_PROXY_SOCK"] = _SANDBOX_PROXY_SOCK_PATH
        sandbox_env["CORDON_PROXY_TOKEN"] = config.proxy_token
        if config.enable_loopback_bridge:
            bridge_path = Path(__file__).resolve().parent / "bridge.py"
            if not os.path.lexists(bridge_path) or bridge_path.is_symlink() or not bridge_path.is_file():
                raise SandboxConfigError(f"Loopback bridge script missing or invalid: {bridge_path}")
            args.extend(["--ro-bind", str(bridge_path), _SANDBOX_BRIDGE_PATH])
            effective_command = [_SANDBOX_PYTHON_PATH, _SANDBOX_BRIDGE_PATH, "--", *command]

    for key, value in sandbox_env.items():
        args.extend(["--setenv", key, value])

    args.append("--")
    args.extend(effective_command)
    return args


def build_sandbox_argv(
    config: SandboxConfig,
    command: Sequence[str],
    *,
    empty_ro_guard_dir: Path | None = None,
    unit_name: str | None = None,
) -> tuple[list[str], str]:
    """Build the full systemd-run + bwrap argv list and transient unit name."""
    cmd_argv = _validate_command(command)
    guards = _inspect_worktree_guards(config.workdir, config.mode)
    bwrap_bin = _require_binary("bwrap")
    systemd_run_bin = _require_binary("systemd-run")

    resolved_unit = unit_name or f"cordon-{uuid.uuid4().hex[:12]}.scope"
    bwrap_args = _build_bwrap_args(
        config,
        cmd_argv,
        guards,
        bwrap_bin=bwrap_bin,
        empty_ro_guard_dir=empty_ro_guard_dir,
    )

    argv = [
        systemd_run_bin,
        "--user",
        "--scope",
        "--quiet",
        "--collect",
        f"--unit={resolved_unit}",
        "-p",
        "OOMPolicy=kill",
        "-p",
        f"MemoryMax={config.limits.memory_max}",
        "-p",
        f"MemorySwapMax={config.limits.memory_swap_max}",
        "-p",
        f"CPUQuota={config.limits.cpu_quota}",
        "-p",
        f"TasksMax={config.limits.tasks_max}",
        "--",
        *bwrap_args,
    ]
    return argv, resolved_unit


def _decode_bounded_utf8(data: bytes, truncated: bool) -> str:
    """Decode bytes to UTF-8, dropping a trailing split codepoint if truncated."""
    if truncated:
        for trim in range(min(3, len(data))):
            candidate = data[: len(data) - trim] if trim else data
            try:
                return candidate.decode("utf-8")
            except UnicodeDecodeError:
                continue
    return data.decode("utf-8", errors="replace")


def _drain_stream(
    stream: IO[bytes],
    max_bytes: int,
    result_slot: list[tuple[str, bool]],
) -> None:
    """Read stream to EOF, retaining at most max_bytes in memory."""
    buf = bytearray()
    truncated = False
    try:
        while True:
            chunk = stream.read(_READ_CHUNK_BYTES)
            if not chunk:
                break
            remaining = max_bytes - len(buf)
            if remaining > 0:
                buf.extend(chunk[:remaining])
            if len(chunk) > remaining:
                truncated = True
    finally:
        try:
            stream.close()
        except OSError:
            pass
    result_slot.append((_decode_bounded_utf8(bytes(buf), truncated), truncated))


def _stop_systemd_unit(unit_name: str) -> None:
    """Best-effort stop for a transient systemd user scope unit."""
    systemctl_bin = shutil.which("systemctl")
    if systemctl_bin is None:
        return
    try:
        subprocess.run(
            [systemctl_bin, "--user", "stop", unit_name],
            env=_systemd_host_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def run_in_sandbox(config: SandboxConfig, command: Sequence[str]) -> SandboxResult:
    """Execute a command inside a bwrap + systemd-run --user --scope sandbox."""
    cmd_argv = _validate_command(command)
    guards = _inspect_worktree_guards(config.workdir, config.mode)

    guard_tmpdir: tempfile.TemporaryDirectory[str] | None = None
    empty_ro_guard_dir: Path | None = None
    created_github_stub = False
    github_path = config.workdir / ".github"
    proc: subprocess.Popen[bytes] | None = None
    unit_name = f"cordon-{uuid.uuid4().hex[:12]}.scope"
    timed_out = False
    stdout_slot: list[tuple[str, bool]] = []
    stderr_slot: list[tuple[str, bool]] = []
    stdout_thread: threading.Thread | None = None
    stderr_thread: threading.Thread | None = None
    abnormal_exit = True

    start = time.monotonic()
    try:
        if guards.needs_empty_guard_dir:
            guard_tmpdir = tempfile.TemporaryDirectory(prefix="cordon-guard-")
            empty_ro_guard_dir = Path(guard_tmpdir.name)
            os.chmod(empty_ro_guard_dir, 0o555)

        if guards.github_guard == "create_stub":
            github_path.mkdir(mode=0o555)
            created_github_stub = True

        argv, unit_name = build_sandbox_argv(
            config,
            cmd_argv,
            empty_ro_guard_dir=empty_ro_guard_dir,
            unit_name=unit_name,
        )

        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_systemd_host_env(),
        )
        assert proc.stdout is not None
        assert proc.stderr is not None

        stdout_thread = threading.Thread(
            target=_drain_stream,
            args=(proc.stdout, config.limits.max_output_bytes, stdout_slot),
            daemon=True,
        )
        stderr_thread = threading.Thread(
            target=_drain_stream,
            args=(proc.stderr, config.limits.max_output_bytes, stderr_slot),
            daemon=True,
        )
        stdout_thread.start()
        stderr_thread.start()

        try:
            proc.wait(timeout=config.limits.timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            _stop_systemd_unit(unit_name)
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                pass

        if not timed_out and proc.returncode == 0:
            abnormal_exit = False
    finally:
        if proc is not None and (timed_out or abnormal_exit or proc.returncode != 0):
            _stop_systemd_unit(unit_name)
        if stdout_thread is not None:
            stdout_thread.join(timeout=2.0)
        if stderr_thread is not None:
            stderr_thread.join(timeout=2.0)
        if created_github_stub:
            try:
                if os.path.lexists(github_path) and not github_path.is_symlink() and github_path.is_dir():
                    os.chmod(github_path, 0o700)
                    github_path.rmdir()
            except OSError:
                pass
        if guard_tmpdir is not None and empty_ro_guard_dir is not None:
            try:
                os.chmod(empty_ro_guard_dir, 0o700)
            except OSError:
                pass
            guard_tmpdir.cleanup()

    duration_ms = int((time.monotonic() - start) * 1000)
    stdout_text, stdout_truncated = stdout_slot[0] if stdout_slot else ("", False)
    stderr_text, stderr_truncated = stderr_slot[0] if stderr_slot else ("", False)
    raw_rc = proc.returncode if proc is not None and proc.returncode is not None else -1
    if timed_out:
        exit_code = 124
    elif raw_rc < 0:
        exit_code = 128 + abs(raw_rc)
    else:
        exit_code = raw_rc

    return SandboxResult(
        exit_code=exit_code,
        stdout=stdout_text,
        stderr=stderr_text,
        timed_out=timed_out,
        duration_ms=duration_ms,
        stdout_truncated=stdout_truncated,
        stderr_truncated=stderr_truncated,
    )
