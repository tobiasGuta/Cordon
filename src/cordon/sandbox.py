"""Linux containment runner wrapping bubblewrap and systemd-run --user --scope."""

from __future__ import annotations

import json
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
from typing import IO, Any, Literal

DEFAULT_MAX_OUTPUT_BYTES = 1_048_576
DEFAULT_TASKS_MAX = 64
MAX_WORKER_RESULT_BYTES = 524_288
MAX_TASK_SPEC_BYTES = 524_288
MAX_INPUT_FILES_TOTAL_BYTES = 262_144
MAX_INPUT_FILES_COUNT = 32
MAX_WORKER_SUMMARY_CHARS = 32_768
VALID_WORKER_RESULT_STATUSES: frozenset[str] = frozenset({"ok", "error", "blocked", "refused"})

_MEMORY_MAX_RE = re.compile(r"^[1-9][0-9]*[KMGT]?$")
_MEMORY_SWAP_MAX_RE = re.compile(r"^(0|[1-9][0-9]*[KMGT]?)$")
_CPU_QUOTA_RE = re.compile(r"^[1-9][0-9]*(\.[0-9]+)?%$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_INPUT_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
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
_RESERVED_TASK_ENV_KEYS: frozenset[str] = frozenset(
    {"CORDON_WORKDIR", "CORDON_TASK_SPEC", "CORDON_RESULT_PATH", "CORDON_INPUT_DIR"}
)
_RESERVED_CORDON_DESTS: frozenset[str] = frozenset(
    {
        "/cordon/task.json",
        "/cordon/input",
        "/cordon/out",
        "/cordon/out/result.json",
        "/cordon/worker.py",
        "/cordon/proxy.sock",
        "/cordon/bridge.py",
    }
)
_SANDBOX_PROXY_SOCK_PATH = "/cordon/proxy.sock"
_SANDBOX_BRIDGE_PATH = "/cordon/bridge.py"
_SANDBOX_TASK_SPEC_PATH = "/cordon/task.json"
_SANDBOX_INPUT_DIR = "/cordon/input"
_SANDBOX_OUT_DIR = "/cordon/out"
_SANDBOX_RESULT_PATH = "/cordon/out/result.json"
_SANDBOX_WORKER_PATH = "/cordon/worker.py"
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
    task_spec: Mapping[str, Any] | None = None
    input_files: Mapping[str, str | bytes] | None = None
    mount_worker: bool = False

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
        if not isinstance(self.mount_worker, bool):
            raise SandboxConfigError(
                f"mount_worker must be a boolean, got {self.mount_worker!r}"
            )
        validated_env: dict[str, str] = {}
        for key, value in self.extra_env.items():
            if not isinstance(key, str) or not _ENV_KEY_RE.fullmatch(key):
                raise SandboxConfigError(f"Invalid environment variable name: {key!r}")
            if key in _RESERVED_PROXY_ENV_KEYS:
                raise SandboxConfigError(
                    f"Environment variable {key!r} is reserved for host proxy configuration."
                )
            if key in _RESERVED_TASK_ENV_KEYS:
                raise SandboxConfigError(
                    f"Environment variable {key!r} is reserved for Cordon contract sockets."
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
            norm_dst = os.path.normpath(dst)
            if (
                norm_dst in _RESERVED_CORDON_DESTS
                or norm_dst.startswith("/cordon/out/")
                or norm_dst.startswith("/cordon/input/")
            ):
                raise SandboxConfigError(
                    f"extra_ro_binds destination collides with reserved Cordon path: {dst!r}"
                )
            validated_binds.append((src_path, dst))
        object.__setattr__(self, "extra_ro_binds", tuple(validated_binds))

        if self.task_spec is not None:
            if not isinstance(self.task_spec, Mapping):
                raise SandboxConfigError(
                    f"task_spec must be a mapping, got {type(self.task_spec).__name__}"
                )
            try:
                serialized = json.dumps(dict(self.task_spec), allow_nan=False, sort_keys=True)
            except (TypeError, ValueError) as exc:
                raise SandboxConfigError(f"task_spec must be strictly JSON-serializable: {exc}") from exc
            if len(serialized.encode("utf-8")) > MAX_TASK_SPEC_BYTES:
                raise SandboxConfigError(
                    f"task_spec exceeds maximum size of {MAX_TASK_SPEC_BYTES} bytes."
                )
            cloned: dict[str, Any] = json.loads(serialized)
            if "mode" in cloned and cloned["mode"] != self.mode.value:
                raise SandboxConfigError(
                    f"task_spec mode {cloned['mode']!r} conflicts with sandbox mode {self.mode.value!r}."
                )
            nested_task = cloned.get("task")
            if isinstance(nested_task, dict) and "mode" in nested_task:
                if nested_task["mode"] != self.mode.value:
                    raise SandboxConfigError(
                        f"task_spec.task.mode {nested_task['mode']!r} conflicts with "
                        f"sandbox mode {self.mode.value!r}."
                    )
            object.__setattr__(self, "task_spec", cloned)

        if self.input_files is not None:
            if not isinstance(self.input_files, Mapping):
                raise SandboxConfigError(
                    f"input_files must be a mapping, got {type(self.input_files).__name__}"
                )
            if len(self.input_files) > MAX_INPUT_FILES_COUNT:
                raise SandboxConfigError(
                    f"input_files exceeds maximum count of {MAX_INPUT_FILES_COUNT}."
                )
            validated_inputs: dict[str, bytes] = {}
            total_bytes = 0
            for name, content in self.input_files.items():
                if (
                    not isinstance(name, str)
                    or not _INPUT_FILENAME_RE.fullmatch(name)
                    or name in (".", "..")
                ):
                    raise SandboxConfigError(f"Invalid input_files filename: {name!r}")
                if isinstance(content, str):
                    data = content.encode("utf-8")
                elif isinstance(content, bytes):
                    data = content
                else:
                    raise SandboxConfigError(
                        f"input_files[{name!r}] must be str or bytes, got {type(content).__name__}"
                    )
                total_bytes += len(data)
                if total_bytes > MAX_INPUT_FILES_TOTAL_BYTES:
                    raise SandboxConfigError(
                        f"input_files exceeds maximum total size of {MAX_INPUT_FILES_TOTAL_BYTES} bytes."
                    )
                validated_inputs[name] = data
            object.__setattr__(self, "input_files", validated_inputs)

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
    worker_result: dict[str, Any] | None = None
    worker_result_error: str | None = None


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant disallowed: {token!r}")


def validate_worker_result(data: Any) -> dict[str, Any]:
    """Validate parsed `/cordon/out/result.json` payload against Contract v1.0."""
    if not isinstance(data, dict):
        raise ValueError("result.json root must be a JSON object.")
    schema_version = data.get("schema_version")
    if not isinstance(schema_version, str) or schema_version != "1.0":
        raise ValueError(f"schema_version must be '1.0', got {schema_version!r}.")
    status = data.get("status")
    if not isinstance(status, str) or status not in VALID_WORKER_RESULT_STATUSES:
        raise ValueError(
            f"status must be one of {sorted(VALID_WORKER_RESULT_STATUSES)}, got {status!r}."
        )
    summary = data.get("summary")
    if not isinstance(summary, str):
        raise ValueError("summary must be a string.")
    if "\x00" in summary:
        raise ValueError("summary must not contain NUL bytes.")
    if len(summary) > MAX_WORKER_SUMMARY_CHARS:
        raise ValueError(f"summary exceeds {MAX_WORKER_SUMMARY_CHARS} characters.")
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise ValueError("findings must be a list.")
    for idx, item in enumerate(findings):
        if not isinstance(item, (dict, str)):
            raise ValueError(f"findings[{idx}] must be an object or string.")
    turns_used = data.get("turns_used")
    if isinstance(turns_used, bool) or not isinstance(turns_used, int) or turns_used < 0:
        raise ValueError(f"turns_used must be an integer >= 0, got {turns_used!r}.")

    if "verify" in data and data["verify"] is not None and not isinstance(data["verify"], dict):
        raise ValueError("verify must be an object or null.")
    if "artifacts" in data and data["artifacts"] is not None and not isinstance(data["artifacts"], list):
        raise ValueError("artifacts must be a list.")
    if (
        "diagnostics" in data
        and data["diagnostics"] is not None
        and not isinstance(data["diagnostics"], list)
    ):
        raise ValueError("diagnostics must be a list.")
    if (
        "stage_output" in data
        and data["stage_output"] is not None
        and not isinstance(data["stage_output"], dict)
    ):
        raise ValueError("stage_output must be an object or null.")
    return dict(data)


def _extract_worker_result(out_dir: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Safely inspect, read, and validate host-side `<out_dir>/result.json`."""
    try:
        dir_st = os.lstat(out_dir)
    except OSError as exc:
        return None, f"failed to stat worker output directory: {exc}"
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        return None, "worker output directory is invalid or symlinked"

    result_path = out_dir / "result.json"
    try:
        st = os.lstat(result_path)
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, f"failed to stat result.json: {exc}"

    if stat.S_ISLNK(st.st_mode):
        return None, "refusing symlinked result.json"
    if not stat.S_ISREG(st.st_mode):
        return None, "refusing non-regular result.json"
    if st.st_size > MAX_WORKER_RESULT_BYTES:
        return None, f"result.json exceeds {MAX_WORKER_RESULT_BYTES} byte limit ({st.st_size} bytes)"

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(result_path), flags)
    except OSError as exc:
        return None, f"failed to open result.json: {exc}"

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, "refusing non-regular result.json"
        if fst.st_size > MAX_WORKER_RESULT_BYTES:
            return None, f"result.json exceeds {MAX_WORKER_RESULT_BYTES} byte limit"
        buf = bytearray()
        while True:
            remaining = (MAX_WORKER_RESULT_BYTES + 1) - len(buf)
            if remaining <= 0:
                break
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining))
            if not chunk:
                break
            buf.extend(chunk)
        if len(buf) > MAX_WORKER_RESULT_BYTES:
            return None, f"result.json exceeds {MAX_WORKER_RESULT_BYTES} byte limit"
    except OSError as exc:
        return None, f"failed to read result.json: {exc}"
    finally:
        os.close(fd)

    try:
        text = bytes(buf).decode("utf-8")
    except UnicodeDecodeError:
        return None, "result.json is not valid UTF-8"

    try:
        parsed = json.loads(text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        return None, f"invalid JSON in result.json: {exc}"

    try:
        validated = validate_worker_result(parsed)
    except ValueError as exc:
        return None, f"invalid result.json schema: {exc}"

    return validated, None


def _force_rmtree(path: Path) -> None:
    """Remove a directory tree even if sandboxed workers left read-only files/dirs."""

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
    task_file: Path | None = None,
    input_dir: Path | None = None,
    out_dir: Path | None = None,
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

    needs_cordon_dir = (
        (config.task_spec is not None)
        or (config.input_files is not None)
        or config.mount_worker
        or (config.proxy_socket_path is not None)
    )
    if needs_cordon_dir:
        args.extend(["--dir", "/cordon"])

    if config.task_spec is not None:
        if task_file is None or out_dir is None:
            raise SandboxConfigError(
                "task_file and out_dir are required when task_spec is configured."
            )
        args.extend(["--ro-bind", str(task_file), _SANDBOX_TASK_SPEC_PATH])
        args.extend(["--bind", str(out_dir), _SANDBOX_OUT_DIR])
        sandbox_env["CORDON_WORKDIR"] = "/work"
        sandbox_env["CORDON_TASK_SPEC"] = _SANDBOX_TASK_SPEC_PATH
        sandbox_env["CORDON_RESULT_PATH"] = _SANDBOX_RESULT_PATH

    if config.input_files is not None:
        if input_dir is None:
            raise SandboxConfigError("input_dir is required when input_files is configured.")
        args.extend(["--ro-bind", str(input_dir), _SANDBOX_INPUT_DIR])
        sandbox_env["CORDON_INPUT_DIR"] = _SANDBOX_INPUT_DIR

    if config.mount_worker:
        worker_path = Path(__file__).resolve().parent / "worker.py"
        if not os.path.lexists(worker_path) or worker_path.is_symlink() or not worker_path.is_file():
            raise SandboxConfigError(f"Worker script missing or invalid: {worker_path}")
        args.extend(["--ro-bind", str(worker_path), _SANDBOX_WORKER_PATH])

    effective_command = list(command)
    if config.proxy_socket_path is not None:
        assert config.proxy_token is not None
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
    task_file: Path | None = None,
    input_dir: Path | None = None,
    out_dir: Path | None = None,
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
        task_file=task_file,
        input_dir=input_dir,
        out_dir=out_dir,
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
    ctrl_dir: Path | None = None
    ctrl_task_file: Path | None = None
    ctrl_input_dir: Path | None = None
    ctrl_out_dir: Path | None = None
    worker_result: dict[str, Any] | None = None
    worker_result_error: str | None = None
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

        if config.task_spec is not None or config.input_files is not None:
            ctrl_dir = Path(tempfile.mkdtemp(prefix="cordon-ctrl-"))
            os.chmod(ctrl_dir, 0o700)

        if config.task_spec is not None:
            assert ctrl_dir is not None
            ctrl_task_file = ctrl_dir / "task.json"
            task_payload = json.dumps(config.task_spec, indent=2, sort_keys=True, allow_nan=False) + "\n"
            ctrl_task_file.write_text(task_payload, encoding="utf-8")
            os.chmod(ctrl_task_file, 0o444)
            ctrl_out_dir = ctrl_dir / "out"
            ctrl_out_dir.mkdir(mode=0o700)
            os.chmod(ctrl_out_dir, 0o700)

        if config.input_files is not None:
            assert ctrl_dir is not None
            ctrl_input_dir = ctrl_dir / "input"
            ctrl_input_dir.mkdir(mode=0o700)
            for name, data in config.input_files.items():
                assert isinstance(data, bytes)
                target = ctrl_input_dir / name
                fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
                try:
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(data)
                        fh.flush()
                finally:
                    try:
                        os.chmod(target, 0o444)
                    except OSError:
                        pass
            os.chmod(ctrl_input_dir, 0o555)

        if guards.github_guard == "create_stub":
            github_path.mkdir(mode=0o555)
            created_github_stub = True

        argv, unit_name = build_sandbox_argv(
            config,
            cmd_argv,
            empty_ro_guard_dir=empty_ro_guard_dir,
            unit_name=unit_name,
            task_file=ctrl_task_file,
            input_dir=ctrl_input_dir,
            out_dir=ctrl_out_dir,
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
        if ctrl_out_dir is not None:
            worker_result, worker_result_error = _extract_worker_result(ctrl_out_dir)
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
        if ctrl_dir is not None and ctrl_dir.exists():
            try:
                _force_rmtree(ctrl_dir)
            except OSError:
                pass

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
        worker_result=worker_result,
        worker_result_error=worker_result_error,
    )
