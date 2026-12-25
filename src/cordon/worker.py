"""Self-contained reference coding/diagnostic worker for Cordon sandboxes.

Executed inside the bubblewrap sandbox as `/usr/bin/python3 /cordon/worker.py`.
MUST import only Python 3.12+ standard library modules (never `import cordon`).
Never invokes a shell (`shell=True`) and never reads real provider API keys.
"""

from __future__ import annotations

import argparse
import email.utils
import json
import math
import os
import random
import re
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

SCHEMA_VERSION = "1.0"
VALID_STATUSES: frozenset[str] = frozenset({"ok", "error", "blocked", "refused"})
VALID_MODES: frozenset[str] = frozenset({"ro", "rw"})
VALID_ROLES: frozenset[str] = frozenset({"default", "recon", "patch", "judge"})
VALID_VERDICTS: frozenset[str] = frozenset({"approve", "reject"})

MAX_FILE_BYTES = 1_048_576
MAX_READ_LINES = 400
MAX_READ_OUTPUT_BYTES = 24_576
MAX_SEARCH_MATCHES = 100
MAX_SEARCH_OUTPUT_BYTES = 24_576
MAX_VERIFY_STREAM_BYTES = 16_384
MAX_TOOL_RESULT_BYTES = 32_768
MAX_HTTP_RESPONSE_BYTES = 4_194_304
MAX_HTTP_ERROR_BYTES = 65_536
MAX_LIST_ENTRIES = 200
MAX_PATTERN_LEN = 500
MAX_SUMMARY_CHARS = 32_768
MAX_CANDIDATE_FILES = 100
MAX_CANDIDATE_FILE_CHARS = 1024
MAX_BLOCKING_ISSUES = 50
MAX_BLOCKING_ISSUE_CHARS = 2048
MAX_TURNS_LIMIT = 100
_READ_CHUNK_BYTES = 32_768
_INPUT_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _log_progress(message: str) -> None:
    """Write a single flushed progress line to stderr (never stdout, never secrets)."""
    try:
        sys.stderr.write(f"[cordon-worker] {message}\n")
        sys.stderr.flush()
    except OSError:
        pass

PROXY_BUDGET_ERROR_CODES: frozenset[str] = frozenset(
    {
        "max_requests_exceeded",
        "max_total_request_bytes_exceeded",
        "max_total_response_bytes_exceeded",
        "max_request_bytes_exceeded",
        "max_response_bytes_exceeded",
    }
)
SCRUB_VERIFY_ENV_KEYS: frozenset[str] = frozenset(
    {"CORDON_PROXY_TOKEN", "CORDON_PROXY_URL", "CORDON_PROXY_SOCK"}
)
_BLOCKED_COMPONENTS: frozenset[str] = frozenset({".git", ".github"})


class WorkerError(Exception):
    """Base error for worker execution."""


class WorkerConfigError(WorkerError):
    """Raised when task spec or runtime environment is invalid."""


class ToolError(WorkerError):
    """Raised when a typed tool invocation fails validation or safety checks."""


class ChatClientError(WorkerError):
    """Raised when an LLM HTTP call fails permanently or exhausts retries."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str | None = None,
        retryable: bool = False,
        blocked: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.retryable = retryable
        self.blocked = blocked


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant disallowed: {token!r}")


def _decode_bounded_utf8(data: bytes, truncated: bool) -> str:
    if truncated:
        for trim in range(min(3, len(data))):
            candidate = data[: len(data) - trim] if trim else data
            try:
                return candidate.decode("utf-8")
            except UnicodeDecodeError:
                continue
    return data.decode("utf-8", errors="replace")


def _truncate_utf8_bytes(text: str, max_bytes: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text, False
    return _decode_bounded_utf8(encoded[:max_bytes], truncated=True), True


def _compile_glob(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX path glob supporting **/, /**, **, *, ?, and [...]."""
    out: list[str] = [r"\A"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern.startswith("**/", i):
            out.append(r"(?:.+/)?")
            i += 3
        elif i > 0 and pattern[i:] == "/**":
            out.append(r"(?:/.*)?")
            i = n
        elif pattern.startswith("**", i):
            out.append(r".*")
            i += 2
        else:
            ch = pattern[i]
            if ch == "*":
                out.append(r"[^/]*")
                i += 1
            elif ch == "?":
                out.append(r"[^/]")
                i += 1
            elif ch == "[":
                j = i + 1
                if j < n and pattern[j] in ("!", "^"):
                    j += 1
                if j < n and pattern[j] == "]":
                    j += 1
                while j < n and pattern[j] != "]":
                    j += 1
                if j >= n:
                    out.append(r"\[")
                    i += 1
                else:
                    body = pattern[i + 1 : j].replace("\\", "\\\\")
                    if body and body[0] == "!":
                        body = "^" + body[1:]
                    out.append(f"(?!/)([{body}])")
                    i = j + 1
            else:
                out.append(re.escape(ch))
                i += 1
    out.append(r"\Z")
    return re.compile("".join(out))


@dataclass(frozen=True)
class WorkerTask:
    """Validated task configuration loaded from `/cordon/task.json`."""

    objective: str
    mode: str
    route_prefix: str
    model: str
    role: str = "default"
    max_turns: int = 12
    verify_cmd: tuple[str, ...] | None = None
    allowed_target_files: tuple[str, ...] = ()
    system_prompt: str | None = None
    request_timeout_seconds: float = 60.0
    verify_timeout_seconds: float = 30.0
    max_retries: int = 3
    retry_base_seconds: float = 0.5
    retry_max_seconds: float = 8.0


def _validate_positive_float(name: str, value: Any) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise WorkerConfigError(f"{name} must be a finite number > 0, got {value!r}")
    return float(value)


def _validate_route_prefix(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise WorkerConfigError(f"route_prefix must be a non-empty string, got {value!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value):
        raise WorkerConfigError(f"route_prefix contains invalid characters: {value!r}")
    if not value.startswith("/"):
        raise WorkerConfigError(f"route_prefix must start with '/': {value!r}")
    if "\\" in value or "?" in value or "#" in value or "@" in value:
        raise WorkerConfigError(f"route_prefix contains forbidden characters: {value!r}")
    stripped = value.rstrip("/")
    if not stripped:
        raise WorkerConfigError(f"route_prefix must not be root '/': {value!r}")
    if any(seg in (".", "..") for seg in stripped.split("/") if seg):
        raise WorkerConfigError(f"route_prefix must not contain '.' or '..': {value!r}")
    return stripped


def _validate_globs(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise WorkerConfigError("allowed_target_files must be a list of relative glob strings.")
    globs: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise WorkerConfigError(f"Invalid glob entry in allowed_target_files: {item!r}")
        if "\x00" in item or "\\" in item or item.startswith("/"):
            raise WorkerConfigError(f"Glob entry must be relative POSIX path: {item!r}")
        if ".." in item.split("/"):
            raise WorkerConfigError(f"Glob entry must not contain '..': {item!r}")
        globs.append(item)
    return tuple(globs)


def _validate_verify_cmd(value: Any) -> tuple[str, ...] | None:
    if value is None:
        return None
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise WorkerConfigError("verify_cmd must be a non-empty list of argv strings.")
    argv = list(value)
    if not argv:
        raise WorkerConfigError("verify_cmd must not be empty.")
    for item in argv:
        if not isinstance(item, str) or not item or "\x00" in item:
            raise WorkerConfigError(f"Invalid verify_cmd argument: {item!r}")
    return tuple(argv)


def load_task_spec(path: Path, *, env_mode: str | None = None) -> WorkerTask:
    """Load and validate `/cordon/task.json` (v1.0 envelope or flat dict)."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise WorkerConfigError(f"Failed to read task spec {path}: {exc}") from exc
    try:
        spec = json.loads(raw_text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        raise WorkerConfigError(f"Invalid JSON in task spec {path}: {exc}") from exc
    if not isinstance(spec, dict):
        raise WorkerConfigError("Task spec root must be a JSON object.")

    nested = spec.get("task")
    task_map: dict[str, Any] = nested if isinstance(nested, dict) else spec

    def _get(key: str, default: Any = None) -> Any:
        if key in task_map:
            return task_map[key]
        return spec.get(key, default)

    mode = spec.get("mode") if "mode" in spec else task_map.get("mode", env_mode or "ro")
    if not isinstance(mode, str) or mode not in VALID_MODES:
        raise WorkerConfigError(f"mode must be 'ro' or 'rw', got {mode!r}")
    if env_mode is not None:
        if env_mode not in VALID_MODES:
            raise WorkerConfigError(f"Invalid CORDON_MODE value: {env_mode!r}")
        if env_mode == "ro" and mode == "rw":
            raise WorkerConfigError("Refusing to escalate CORDON_MODE=ro to rw.")
        if "mode" in spec and spec["mode"] != env_mode:
            raise WorkerConfigError(
                f"Task spec mode {spec['mode']!r} conflicts with CORDON_MODE={env_mode!r}."
            )
        if isinstance(nested, dict) and "mode" in nested and nested["mode"] != env_mode:
            raise WorkerConfigError(
                f"Task mode {nested['mode']!r} conflicts with CORDON_MODE={env_mode!r}."
            )

    objective = _get("objective")
    if not isinstance(objective, str) or not objective.strip() or "\x00" in objective:
        raise WorkerConfigError("objective must be a non-empty string without NUL bytes.")

    route_prefix = _validate_route_prefix(_get("route_prefix"))

    model = _get("model")
    if not isinstance(model, str) or not model.strip() or "\x00" in model:
        raise WorkerConfigError("model must be a non-empty string without NUL bytes.")

    max_turns = _get("max_turns", 12)
    if (
        isinstance(max_turns, bool)
        or not isinstance(max_turns, int)
        or max_turns < 1
        or max_turns > MAX_TURNS_LIMIT
    ):
        raise WorkerConfigError(
            f"max_turns must be an integer between 1 and {MAX_TURNS_LIMIT}, got {max_turns!r}"
        )

    verify_cmd = _validate_verify_cmd(_get("verify_cmd"))
    allowed_target_files = _validate_globs(_get("allowed_target_files"))

    system_prompt = _get("system_prompt")
    if system_prompt is not None and (not isinstance(system_prompt, str) or "\x00" in system_prompt):
        raise WorkerConfigError("system_prompt must be a string without NUL bytes.")

    request_timeout_seconds = _validate_positive_float(
        "request_timeout_seconds", _get("request_timeout_seconds", 60.0)
    )
    verify_timeout_seconds = _validate_positive_float(
        "verify_timeout_seconds", _get("verify_timeout_seconds", 30.0)
    )
    max_retries = _get("max_retries", 3)
    if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0 or max_retries > 10:
        raise WorkerConfigError(f"max_retries must be an integer in [0, 10], got {max_retries!r}")
    retry_base_seconds = _validate_positive_float(
        "retry_base_seconds", _get("retry_base_seconds", 0.5)
    )
    retry_max_seconds = _validate_positive_float(
        "retry_max_seconds", _get("retry_max_seconds", 8.0)
    )

    role = _get("role", "default")
    if role is None:
        role = "default"
    if not isinstance(role, str) or role not in VALID_ROLES:
        raise WorkerConfigError(
            f"role must be one of {sorted(VALID_ROLES)}, got {role!r}"
        )
    if role in ("recon", "judge") and mode != "ro":
        raise WorkerConfigError(f"role {role!r} requires mode 'ro', got {mode!r}.")
    if role == "patch" and mode != "rw":
        raise WorkerConfigError(f"role 'patch' requires mode 'rw', got {mode!r}.")

    return WorkerTask(
        objective=objective,
        mode=mode,
        route_prefix=route_prefix,
        model=model.strip(),
        role=role,
        max_turns=max_turns,
        verify_cmd=verify_cmd,
        allowed_target_files=allowed_target_files,
        system_prompt=system_prompt,
        request_timeout_seconds=request_timeout_seconds,
        verify_timeout_seconds=verify_timeout_seconds,
        max_retries=max_retries,
        retry_base_seconds=retry_base_seconds,
        retry_max_seconds=retry_max_seconds,
    )


def _resolve_work_path(
    workdir: Path,
    rel_path: str,
    *,
    allow_missing: bool = False,
    allowed_globs: Sequence[str] = (),
    allow_root: bool = False,
) -> tuple[Path, str]:
    """Validate and resolve a relative path strictly inside `workdir` without following symlinks."""
    if not isinstance(rel_path, str):
        raise ToolError("Path must be a string.")
    if "\x00" in rel_path:
        raise ToolError("Path contains NUL byte.")
    if "\\" in rel_path:
        raise ToolError("Backslashes are not allowed in paths.")
    if not rel_path:
        raise ToolError("Path must not be empty.")
    if rel_path.startswith("/"):
        raise ToolError(f"Absolute paths are forbidden: {rel_path!r}")

    raw_parts = rel_path.split("/")
    norm_parts: list[str] = []
    for part in raw_parts:
        if part == "":
            continue
        if part == ".":
            continue
        if part == "..":
            raise ToolError(f"Path traversal ('..') is forbidden: {rel_path!r}")
        if part in _BLOCKED_COMPONENTS:
            raise ToolError(f"Access to {part!r} is forbidden: {rel_path!r}")
        norm_parts.append(part)

    workdir_real = Path(os.path.realpath(workdir))
    if not norm_parts:
        if not allow_root:
            raise ToolError("Root directory '.' is not valid for this operation.")
        if allowed_globs:
            raise ToolError("Cannot write to workspace root '.'.")
        return workdir_real, "."

    cur = workdir_real
    for idx, part in enumerate(norm_parts):
        cur = cur / part
        is_last = idx == len(norm_parts) - 1
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise ToolError(f"Symlinks are forbidden: {rel_path!r}")
            if not is_last and not stat.S_ISDIR(st.st_mode):
                raise ToolError(f"Parent path is not a directory: {rel_path!r}")
        elif not allow_missing:
            raise ToolError(f"Path does not exist: {rel_path!r}")

    resolved_real = Path(os.path.realpath(cur))
    try:
        resolved_real.relative_to(workdir_real)
    except ValueError as exc:
        raise ToolError(f"Path escapes workspace root: {rel_path!r}") from exc

    rel_posix = "/".join(norm_parts)
    if allowed_globs:
        if not any(_compile_glob(glob).match(rel_posix) for glob in allowed_globs):
            raise ToolError(
                f"Path {rel_posix!r} is outside allowed_target_files ({list(allowed_globs)})."
            )
    return cur, rel_posix


def _serialize_tool_result(payload: dict[str, Any]) -> str:
    """Serialize a tool result dict enforcing MAX_TOOL_RESULT_BYTES."""
    encoded = json.dumps(payload, ensure_ascii=False)
    if len(encoded.encode("utf-8")) <= MAX_TOOL_RESULT_BYTES:
        return encoded

    trimmed = dict(payload)
    trimmed["truncated"] = True

    for key in ("content", "stdout", "stderr", "error"):
        val = trimmed.get(key)
        if isinstance(val, str) and len(val) > 512:
            cur_text = val
            while cur_text and len(json.dumps(trimmed, ensure_ascii=False).encode("utf-8")) > MAX_TOOL_RESULT_BYTES:
                next_len = max(0, int(len(cur_text) * 0.6))
                cur_text = cur_text[:next_len]
                trimmed[key] = cur_text
                if next_len == 0:
                    break

    matches = trimmed.get("matches")
    if isinstance(matches, list):
        kept = list(matches)
        while kept and len(json.dumps(trimmed, ensure_ascii=False).encode("utf-8")) > MAX_TOOL_RESULT_BYTES:
            kept = kept[: len(kept) // 2]
            trimmed["matches"] = kept
            trimmed["count"] = len(kept)

    final_encoded = json.dumps(trimmed, ensure_ascii=False)
    if len(final_encoded.encode("utf-8")) <= MAX_TOOL_RESULT_BYTES:
        return final_encoded

    fallback = {
        "ok": bool(payload.get("ok", False)),
        "truncated": True,
        "error": "Tool output exceeded maximum allowed size.",
    }
    return json.dumps(fallback, ensure_ascii=False)


def _drain_stream_bounded(
    stream: IO[bytes],
    max_bytes: int,
    slot: list[tuple[str, bool]],
) -> None:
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
    slot.append((_decode_bounded_utf8(bytes(buf), truncated), truncated))


class WorkspaceTools:
    """Typed, shell-free tool registry enforcing mode and workspace boundaries."""

    def __init__(
        self,
        workdir: Path,
        mode: str,
        *,
        role: str = "default",
        input_dir: Path | None = None,
        verify_cmd: tuple[str, ...] | None = None,
        allowed_target_files: tuple[str, ...] = (),
        verify_timeout_seconds: float = 30.0,
    ) -> None:
        if mode not in VALID_MODES:
            raise WorkerConfigError(f"Invalid mode: {mode!r}")
        if role not in VALID_ROLES:
            raise WorkerConfigError(f"Invalid role: {role!r}")
        self.workdir = Path(os.path.realpath(workdir))
        self.mode = mode
        self.role = role
        self.verify_cmd = verify_cmd
        self.allowed_target_files = allowed_target_files
        self.verify_timeout_seconds = verify_timeout_seconds
        self.verify_state: dict[str, Any] | None = None
        self.input_dir: Path | None = None

        active = {"list_dir", "read_file", "search_text", "finish"}
        if input_dir is not None and os.path.lexists(input_dir):
            try:
                ist = os.lstat(input_dir)
                if not stat.S_ISLNK(ist.st_mode) and stat.S_ISDIR(ist.st_mode):
                    self.input_dir = Path(os.path.realpath(input_dir))
                    active.add("read_input")
            except OSError:
                pass
        if mode == "rw":
            active.add("replace_in_file")
            active.add("write_file")
            if verify_cmd is not None:
                active.add("run_verify")
        self._active_tools: frozenset[str] = frozenset(active)

    @property
    def active_tools(self) -> frozenset[str]:
        return self._active_tools

    def tool_schemas(self) -> list[dict[str, Any]]:
        schemas: list[dict[str, Any]] = [
            {
                "type": "function",
                "function": {
                    "name": "list_dir",
                    "description": "List entries in a directory inside /work (skips .git, .github, and symlinks).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Relative directory path inside /work (default '.').",
                            }
                        },
                        "additionalProperties": False,
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "read_file",
                    "description": "Read a bounded slice of lines from a UTF-8 text file inside /work.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string", "description": "Relative file path inside /work."},
                            "start_line": {
                                "type": "integer",
                                "description": "1-based starting line number (default 1).",
                            },
                            "max_lines": {
                                "type": "integer",
                                "description": f"Maximum lines to return (1-{MAX_READ_LINES}, default 200).",
                            },
                        },
                        "required": ["path"],
                        "additionalProperties": False,
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "search_text",
                    "description": "Search text files under a directory in /work using a Python regex.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "pattern": {"type": "string", "description": "Regular expression to search for."},
                            "path": {
                                "type": "string",
                                "description": "Relative file or directory path inside /work (default '.').",
                            },
                            "max_matches": {
                                "type": "integer",
                                "description": f"Maximum matches to return (1-{MAX_SEARCH_MATCHES}, default 50).",
                            },
                        },
                        "required": ["pattern"],
                        "additionalProperties": False,
                    },
                },
            },
        ]

        if self.input_dir is not None:
            schemas.append(
                {
                    "type": "function",
                    "function": {
                        "name": "read_input",
                        "description": "Read a bounded slice of lines from a read-only host-provided input file under /cordon/input/.",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "name": {
                                    "type": "string",
                                    "description": "Single filename inside /cordon/input/ (e.g. 'fix.patch' or 'verify_summary.json').",
                                },
                                "start_line": {
                                    "type": "integer",
                                    "description": "1-based starting line number (default 1).",
                                },
                                "max_lines": {
                                    "type": "integer",
                                    "description": f"Maximum lines to return (1-{MAX_READ_LINES}, default 200).",
                                },
                            },
                            "required": ["name"],
                            "additionalProperties": False,
                        },
                    },
                }
            )

        if self.mode == "rw":
            schemas.append(
                {
                    "type": "function",
                    "function": {
                        "name": "replace_in_file",
                        "description": "Replace an exact unique occurrence of old_text with new_text in a file inside /work.",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "path": {"type": "string", "description": "Relative file path inside /work."},
                                "old_text": {"type": "string", "description": "Exact existing text to replace (must match uniquely)."},
                                "new_text": {"type": "string", "description": "Replacement text."},
                            },
                            "required": ["path", "old_text", "new_text"],
                            "additionalProperties": False,
                        },
                    },
                }
            )
            schemas.append(
                {
                    "type": "function",
                    "function": {
                        "name": "write_file",
                        "description": "Create or replace a UTF-8 text file inside /work.",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "path": {"type": "string", "description": "Relative file path inside /work."},
                                "content": {"type": "string", "description": "Full UTF-8 text content to write."},
                            },
                            "required": ["path", "content"],
                            "additionalProperties": False,
                        },
                    },
                }
            )
            if self.verify_cmd is not None:
                schemas.append(
                    {
                        "type": "function",
                        "function": {
                            "name": "run_verify",
                            "description": "Run the pre-declared host verification command in /work (no arguments).",
                            "parameters": {
                                "type": "object",
                                "properties": {},
                                "additionalProperties": False,
                            },
                        },
                    }
                )

        finish_props: dict[str, Any] = {
            "status": {
                "type": "string",
                "enum": sorted(VALID_STATUSES),
                "description": "Final task status.",
            },
            "summary": {
                "type": "string",
                "description": "Concise summary of findings or changes made.",
            },
            "findings": {
                "type": "array",
                "description": "List of structured findings or strings.",
                "items": {},
            },
        }
        finish_required: list[str] = ["status", "summary"]
        if self.role == "recon":
            finish_props["candidate_files"] = {
                "type": "array",
                "description": "Relative POSIX file paths recommended for patching.",
                "items": {"type": "string"},
            }
            finish_props["root_cause"] = {
                "type": "string",
                "description": "Concise root-cause diagnosis.",
            }
        elif self.role == "judge":
            finish_props["verdict"] = {
                "type": "string",
                "enum": sorted(VALID_VERDICTS),
                "description": "Independent review verdict: 'approve' or 'reject'.",
            }
            finish_props["blocking_issues"] = {
                "type": "array",
                "description": "Concrete blocking issues requiring fixes when verdict is 'reject'.",
                "items": {"type": "string"},
            }
            finish_required = ["status", "summary", "verdict", "blocking_issues"]

        schemas.append(
            {
                "type": "function",
                "function": {
                    "name": "finish",
                    "description": "Complete the task and emit the final structured result.",
                    "parameters": {
                        "type": "object",
                        "properties": finish_props,
                        "required": finish_required,
                        "additionalProperties": False,
                    },
                },
            }
        )
        return schemas

    def execute(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a non-terminal tool call safely, returning a structured dict."""
        if name not in self._active_tools or name == "finish":
            return {
                "ok": False,
                "error": f"Tool {name!r} is not available in mode {self.mode!r}.",
            }
        try:
            if name == "list_dir":
                return self._list_dir(path=args.get("path", "."))
            if name == "read_file":
                return self._read_file(
                    path=args.get("path"),
                    start_line=args.get("start_line", 1),
                    max_lines=args.get("max_lines", 200),
                )
            if name == "read_input":
                return self._read_input(
                    name=args.get("name"),
                    start_line=args.get("start_line", 1),
                    max_lines=args.get("max_lines", 200),
                )
            if name == "search_text":
                return self._search_text(
                    pattern=args.get("pattern"),
                    path=args.get("path", "."),
                    max_matches=args.get("max_matches", 50),
                )
            if name == "replace_in_file":
                return self._replace_in_file(
                    path=args.get("path"),
                    old_text=args.get("old_text"),
                    new_text=args.get("new_text"),
                )
            if name == "write_file":
                return self._write_file(
                    path=args.get("path"),
                    content=args.get("content"),
                )
            if name == "run_verify":
                if args:
                    raise ToolError("run_verify does not accept any arguments.")
                return self._run_verify()
        except ToolError as exc:
            return {"ok": False, "error": str(exc)}
        except OSError as exc:
            return {"ok": False, "error": f"OS error: {exc}"}
        return {"ok": False, "error": f"Unknown tool: {name!r}"}

    def _list_dir(self, *, path: Any = ".") -> dict[str, Any]:
        target, rel = _resolve_work_path(self.workdir, path, allow_root=True)
        st = os.lstat(target)
        if not stat.S_ISDIR(st.st_mode):
            raise ToolError(f"Path is not a directory: {rel!r}")

        entries: list[dict[str, Any]] = []
        truncated = False
        with os.scandir(target) as it:
            items = sorted(it, key=lambda e: e.name)
        for entry in items:
            if entry.name in _BLOCKED_COMPONENTS:
                continue
            try:
                est = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISLNK(est.st_mode):
                continue
            if len(entries) >= MAX_LIST_ENTRIES:
                truncated = True
                break
            if stat.S_ISDIR(est.st_mode):
                entries.append({"name": entry.name, "type": "dir"})
            elif stat.S_ISREG(est.st_mode):
                entries.append({"name": entry.name, "type": "file", "size": est.st_size})
        return {"ok": True, "path": rel, "entries": entries, "truncated": truncated}

    def _read_regular_utf8(self, target: Path, rel: str) -> tuple[str, int]:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(str(target), flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise ToolError(f"Not a regular file: {rel!r}")
            if fst.st_size > MAX_FILE_BYTES:
                raise ToolError(f"File exceeds {MAX_FILE_BYTES} byte limit: {rel!r}")
            buf = bytearray()
            while True:
                remaining = (MAX_FILE_BYTES + 1) - len(buf)
                if remaining <= 0:
                    break
                chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining))
                if not chunk:
                    break
                buf.extend(chunk)
            if len(buf) > MAX_FILE_BYTES:
                raise ToolError(f"File exceeds {MAX_FILE_BYTES} byte limit: {rel!r}")
            mode = stat.S_IMODE(fst.st_mode)
        finally:
            os.close(fd)

        raw = bytes(buf)
        if b"\x00" in raw:
            raise ToolError(f"Refusing binary file: {rel!r}")
        try:
            return raw.decode("utf-8"), mode
        except UnicodeDecodeError as exc:
            raise ToolError(f"File is not valid UTF-8: {rel!r}") from exc

    def _read_file(self, *, path: Any, start_line: Any = 1, max_lines: Any = 200) -> dict[str, Any]:
        if isinstance(start_line, bool) or not isinstance(start_line, int) or start_line < 1:
            raise ToolError("start_line must be an integer >= 1.")
        if isinstance(max_lines, bool) or not isinstance(max_lines, int) or max_lines < 1:
            raise ToolError("max_lines must be an integer >= 1.")
        max_lines = min(max_lines, MAX_READ_LINES)

        target, rel = _resolve_work_path(self.workdir, path)
        text, _ = self._read_regular_utf8(target, rel)
        lines = text.splitlines(keepends=True)
        total_lines = len(lines)

        if total_lines == 0 or start_line > total_lines:
            return {
                "ok": True,
                "path": rel,
                "start_line": start_line,
                "end_line": start_line - 1,
                "total_lines": total_lines,
                "truncated": False,
                "content": "",
            }

        start_idx = start_line - 1
        end_idx_limit = min(total_lines, start_idx + max_lines)
        out_parts: list[str] = []
        used_bytes = 0
        truncated = end_idx_limit < total_lines
        end_line = start_line - 1

        for idx in range(start_idx, end_idx_limit):
            line = lines[idx]
            line_bytes = line.encode("utf-8")
            if used_bytes + len(line_bytes) > MAX_READ_OUTPUT_BYTES:
                if not out_parts:
                    trimmed, _ = _truncate_utf8_bytes(line, MAX_READ_OUTPUT_BYTES)
                    out_parts.append(trimmed)
                    end_line = idx + 1
                truncated = True
                break
            out_parts.append(line)
            used_bytes += len(line_bytes)
            end_line = idx + 1

        return {
            "ok": True,
            "path": rel,
            "start_line": start_line,
            "end_line": end_line,
            "total_lines": total_lines,
            "truncated": truncated,
            "content": "".join(out_parts),
        }

    def _read_input(self, *, name: Any, start_line: Any = 1, max_lines: Any = 200) -> dict[str, Any]:
        if self.input_dir is None:
            raise ToolError("No host input directory is mounted.")
        if (
            not isinstance(name, str)
            or not _INPUT_FILENAME_RE.fullmatch(name)
            or name in (".", "..")
        ):
            raise ToolError(f"Invalid input filename: {name!r}")
        if isinstance(start_line, bool) or not isinstance(start_line, int) or start_line < 1:
            raise ToolError("start_line must be an integer >= 1.")
        if isinstance(max_lines, bool) or not isinstance(max_lines, int) or max_lines < 1:
            raise ToolError("max_lines must be an integer >= 1.")
        max_lines = min(max_lines, MAX_READ_LINES)

        target = self.input_dir / name
        if not os.path.lexists(target):
            raise ToolError(f"Input file does not exist: {name!r}")
        st = os.lstat(target)
        if stat.S_ISLNK(st.st_mode):
            raise ToolError(f"Symlinks are forbidden in input directory: {name!r}")
        if not stat.S_ISREG(st.st_mode):
            raise ToolError(f"Input entry is not a regular file: {name!r}")
        resolved = Path(os.path.realpath(target))
        if resolved.parent != self.input_dir:
            raise ToolError(f"Input path escapes input directory: {name!r}")

        text, _ = self._read_regular_utf8(target, name)
        lines = text.splitlines(keepends=True)
        total_lines = len(lines)

        if total_lines == 0 or start_line > total_lines:
            return {
                "ok": True,
                "name": name,
                "start_line": start_line,
                "end_line": start_line - 1,
                "total_lines": total_lines,
                "truncated": False,
                "content": "",
            }

        start_idx = start_line - 1
        end_idx_limit = min(total_lines, start_idx + max_lines)
        out_parts: list[str] = []
        used_bytes = 0
        truncated = end_idx_limit < total_lines
        end_line = start_line - 1

        for idx in range(start_idx, end_idx_limit):
            line = lines[idx]
            line_bytes = line.encode("utf-8")
            if used_bytes + len(line_bytes) > MAX_READ_OUTPUT_BYTES:
                if not out_parts:
                    trimmed, _ = _truncate_utf8_bytes(line, MAX_READ_OUTPUT_BYTES)
                    out_parts.append(trimmed)
                    end_line = idx + 1
                truncated = True
                break
            out_parts.append(line)
            used_bytes += len(line_bytes)
            end_line = idx + 1

        return {
            "ok": True,
            "name": name,
            "start_line": start_line,
            "end_line": end_line,
            "total_lines": total_lines,
            "truncated": truncated,
            "content": "".join(out_parts),
        }

    def _search_text(
        self,
        *,
        pattern: Any,
        path: Any = ".",
        max_matches: Any = 50,
    ) -> dict[str, Any]:
        if not isinstance(pattern, str) or not pattern or "\x00" in pattern:
            raise ToolError("pattern must be a non-empty string.")
        if len(pattern) > MAX_PATTERN_LEN:
            raise ToolError(f"pattern exceeds {MAX_PATTERN_LEN} characters.")
        if isinstance(max_matches, bool) or not isinstance(max_matches, int) or max_matches < 1:
            raise ToolError("max_matches must be an integer >= 1.")
        max_matches = min(max_matches, MAX_SEARCH_MATCHES)

        try:
            regex = re.compile(pattern)
        except re.error as exc:
            raise ToolError(f"Invalid regex pattern: {exc}") from exc

        target, rel = _resolve_work_path(self.workdir, path, allow_root=True)
        st = os.lstat(target)

        matches: list[dict[str, Any]] = []
        used_bytes = 0
        truncated = False

        def _scan_file(file_path: Path, rel_file: str) -> None:
            nonlocal used_bytes, truncated
            if truncated:
                return
            try:
                text, _ = self._read_regular_utf8(file_path, rel_file)
            except (ToolError, OSError):
                return
            for line_no, line in enumerate(text.splitlines(), start=1):
                if regex.search(line) is None:
                    continue
                if len(matches) >= max_matches:
                    truncated = True
                    return
                snippet, line_trunc = _truncate_utf8_bytes(line, 512)
                entry = {"path": rel_file, "line": line_no, "text": snippet}
                if line_trunc:
                    entry["line_truncated"] = True
                entry_bytes = len(json.dumps(entry, ensure_ascii=False).encode("utf-8"))
                if used_bytes + entry_bytes > MAX_SEARCH_OUTPUT_BYTES:
                    truncated = True
                    return
                matches.append(entry)
                used_bytes += entry_bytes

        if stat.S_ISREG(st.st_mode):
            _scan_file(target, rel)
        elif stat.S_ISDIR(st.st_mode):
            for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
                if truncated:
                    break
                safe_dirs: list[str] = []
                for dname in sorted(dirnames):
                    if dname in _BLOCKED_COMPONENTS:
                        continue
                    dp = Path(dirpath) / dname
                    try:
                        dst = os.lstat(dp)
                    except OSError:
                        continue
                    if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
                        continue
                    safe_dirs.append(dname)
                dirnames[:] = safe_dirs

                for fname in sorted(filenames):
                    if truncated:
                        break
                    if fname in _BLOCKED_COMPONENTS:
                        continue
                    fp = Path(dirpath) / fname
                    try:
                        fst = os.lstat(fp)
                    except OSError:
                        continue
                    if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
                        continue
                    rel_file = fp.relative_to(self.workdir).as_posix()
                    _scan_file(fp, rel_file)
        else:
            raise ToolError(f"Unsupported path type: {rel!r}")

        return {
            "ok": True,
            "path": rel,
            "pattern": pattern,
            "count": len(matches),
            "truncated": truncated,
            "matches": matches,
        }

    def _atomic_write_text(self, target: Path, text: str, mode: int = 0o644) -> None:
        encoded = text.encode("utf-8")
        if len(encoded) > MAX_FILE_BYTES:
            raise ToolError(f"File content exceeds {MAX_FILE_BYTES} byte limit.")
        parent = target.parent
        tmp_path = parent / f".cordon-tmp-{uuid.uuid4().hex}"
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(encoded)
                fh.flush()
            try:
                os.chmod(tmp_path, mode)
            except OSError:
                pass
            os.replace(tmp_path, target)
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def _replace_in_file(self, *, path: Any, old_text: Any, new_text: Any) -> dict[str, Any]:
        if not isinstance(old_text, str) or not old_text:
            raise ToolError("old_text must be a non-empty string.")
        if not isinstance(new_text, str) or "\x00" in new_text:
            raise ToolError("new_text must be a string without NUL bytes.")

        target, rel = _resolve_work_path(
            self.workdir,
            path,
            allowed_globs=self.allowed_target_files,
        )
        content, file_mode = self._read_regular_utf8(target, rel)
        occurrences = content.count(old_text)
        if occurrences == 0:
            raise ToolError(f"old_text not found in {rel!r}.")
        if occurrences > 1:
            raise ToolError(
                f"old_text matched {occurrences} times in {rel!r}; provide more context for a unique match."
            )
        updated = content.replace(old_text, new_text, 1)
        self._atomic_write_text(target, updated, mode=file_mode)
        return {"ok": True, "path": rel, "replaced": 1, "bytes_written": len(updated.encode("utf-8"))}

    def _write_file(self, *, path: Any, content: Any) -> dict[str, Any]:
        if not isinstance(content, str) or "\x00" in content:
            raise ToolError("content must be a string without NUL bytes.")
        if len(content.encode("utf-8")) > MAX_FILE_BYTES:
            raise ToolError(f"content exceeds {MAX_FILE_BYTES} byte limit.")

        target, rel = _resolve_work_path(
            self.workdir,
            path,
            allow_missing=True,
            allowed_globs=self.allowed_target_files,
        )
        # Safely ensure missing parent directories exist without symlinks.
        cur = self.workdir
        for part in rel.split("/")[:-1]:
            cur = cur / part
            if os.path.lexists(cur):
                st = os.lstat(cur)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                    raise ToolError(f"Invalid parent directory for {rel!r}.")
            else:
                cur.mkdir(mode=0o755)

        file_mode = 0o644
        if os.path.lexists(target):
            st = os.lstat(target)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ToolError(f"Target path is not a regular file: {rel!r}")
            file_mode = stat.S_IMODE(st.st_mode)

        self._atomic_write_text(target, content, mode=file_mode)
        return {"ok": True, "path": rel, "bytes_written": len(content.encode("utf-8"))}

    def _run_verify(self) -> dict[str, Any]:
        if self.verify_cmd is None:
            raise ToolError("No verify_cmd configured.")

        clean_env = {k: v for k, v in os.environ.items() if k not in SCRUB_VERIFY_ENV_KEYS}
        clean_env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
        proc = subprocess.Popen(
            list(self.verify_cmd),
            cwd=str(self.workdir),
            env=clean_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
        )
        assert proc.stdout is not None
        assert proc.stderr is not None

        stdout_slot: list[tuple[str, bool]] = []
        stderr_slot: list[tuple[str, bool]] = []
        t_out = threading.Thread(
            target=_drain_stream_bounded,
            args=(proc.stdout, MAX_VERIFY_STREAM_BYTES, stdout_slot),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_drain_stream_bounded,
            args=(proc.stderr, MAX_VERIFY_STREAM_BYTES, stderr_slot),
            daemon=True,
        )
        t_out.start()
        t_err.start()

        timed_out = False
        try:
            proc.wait(timeout=self.verify_timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                pass
        finally:
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)

        stdout_text, stdout_trunc = stdout_slot[0] if stdout_slot else ("", False)
        stderr_text, stderr_trunc = stderr_slot[0] if stderr_slot else ("", False)
        raw_rc = proc.returncode if proc.returncode is not None else -1
        exit_code = 124 if timed_out else (128 + abs(raw_rc) if raw_rc < 0 else raw_rc)
        passed = (not timed_out) and exit_code == 0

        self.verify_state = {
            "ran": True,
            "exit_code": exit_code,
            "passed": passed,
            "timed_out": timed_out,
        }
        return {
            "ok": True,
            "exit_code": exit_code,
            "passed": passed,
            "timed_out": timed_out,
            "stdout": stdout_text,
            "stderr": stderr_text,
            "stdout_truncated": stdout_trunc,
            "stderr_truncated": stderr_trunc,
            "truncated": stdout_trunc or stderr_trunc,
        }


class ChatClient(ABC):
    """Minimal provider-agnostic chat completion interface."""

    @abstractmethod
    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Return the raw assistant message dict from the LLM endpoint."""


def _parse_retry_after(header_value: str | None, max_seconds: float) -> float | None:
    if not header_value:
        return None
    raw = header_value.strip()
    if not raw:
        return None
    try:
        delay = float(raw)
        if math.isfinite(delay) and delay >= 0:
            return min(delay, max_seconds)
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    delay = (dt - datetime.now(UTC)).total_seconds()
    return min(max(0.0, delay), max_seconds)


class OpenAICompatChatClient(ChatClient):
    """Non-streaming OpenAI-compatible `/chat/completions` client over HostLLMProxy."""

    def __init__(
        self,
        *,
        proxy_url: str,
        proxy_token: str,
        route_prefix: str,
        model: str,
        timeout_seconds: float = 60.0,
        max_retries: int = 3,
        retry_base_seconds: float = 0.5,
        retry_max_seconds: float = 8.0,
        sleep_fn: Callable[[float], None] = time.sleep,
        rng_fn: Callable[[float, float], float] = random.uniform,
    ) -> None:
        if not proxy_url or "\x00" in proxy_url:
            raise WorkerConfigError("CORDON_PROXY_URL must be a non-empty URL.")
        if not proxy_token or "\x00" in proxy_token or "\r" in proxy_token or "\n" in proxy_token:
            raise WorkerConfigError("CORDON_PROXY_TOKEN must be a valid non-empty token.")
        self.endpoint = f"{proxy_url.rstrip('/')}{route_prefix.rstrip('/')}/chat/completions"
        self.proxy_token = proxy_token
        self.model = model
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.retry_base_seconds = retry_base_seconds
        self.retry_max_seconds = retry_max_seconds
        self._sleep = sleep_fn
        self._rng = rng_fn
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _backoff_delay(self, attempt: int, retry_after: str | None) -> float:
        parsed = _parse_retry_after(retry_after, self.retry_max_seconds)
        if parsed is not None:
            return parsed
        base = self.retry_base_seconds * (2**attempt)
        jitter = self._rng(0.0, self.retry_base_seconds * 0.25)
        return min(self.retry_max_seconds, base + max(0.0, jitter))

    def _read_error_details(self, exc: urllib.error.HTTPError) -> tuple[str | None, str]:
        try:
            raw = exc.read(MAX_HTTP_ERROR_BYTES)
        except OSError:
            return None, exc.reason or f"HTTP {exc.code}"
        text = raw.decode("utf-8", errors="replace").strip()
        try:
            parsed = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            return None, text[:512] or str(exc.reason or f"HTTP {exc.code}")
        if isinstance(parsed, dict):
            code = parsed.get("code")
            err = parsed.get("error")
            if isinstance(err, dict):
                msg = str(err.get("message") or text[:512])
                err_code = code if isinstance(code, str) else (err.get("code") if isinstance(err.get("code"), str) else None)
                return err_code, msg[:512]
            if isinstance(err, str):
                return (code if isinstance(code, str) else None), err[:512]
            return (code if isinstance(code, str) else None), text[:512]
        return None, text[:512] or str(exc.reason or f"HTTP {exc.code}")

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        body_bytes = json.dumps(payload, allow_nan=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Cordon-Proxy-Token": self.proxy_token,
        }

        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(
                self.endpoint,
                data=body_bytes,
                headers=headers,
                method="POST",
            )
            try:
                with self._opener.open(req, timeout=self.timeout_seconds) as resp:
                    raw = resp.read(MAX_HTTP_RESPONSE_BYTES + 1)
                if len(raw) > MAX_HTTP_RESPONSE_BYTES:
                    raise ChatClientError(
                        f"LLM response exceeded {MAX_HTTP_RESPONSE_BYTES} byte limit.",
                        retryable=False,
                    )
                try:
                    parsed = json.loads(
                        raw.decode("utf-8"),
                        parse_constant=_reject_json_constant,
                    )
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                    raise ChatClientError(f"Malformed LLM JSON response: {exc}") from exc
                if not isinstance(parsed, dict):
                    raise ChatClientError("LLM response root must be a JSON object.")
                choices = parsed.get("choices")
                if not isinstance(choices, list) or not choices:
                    raise ChatClientError("LLM response missing non-empty 'choices' array.")
                first = choices[0]
                if not isinstance(first, dict) or not isinstance(first.get("message"), dict):
                    raise ChatClientError("LLM response choices[0].message must be a JSON object.")
                # Return verbatim so provider-specific metadata (e.g. thought_signature) survives replay.
                return first["message"]
            except urllib.error.HTTPError as exc:
                err_code, err_msg = self._read_error_details(exc)
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                try:
                    exc.close()
                except OSError:
                    pass

                if exc.code == 429 and err_code in PROXY_BUDGET_ERROR_CODES:
                    raise ChatClientError(
                        f"Proxy budget exceeded ({err_code}): {err_msg}",
                        status_code=429,
                        code=err_code,
                        retryable=False,
                        blocked=True,
                    ) from exc
                if exc.code in (403, 413):
                    raise ChatClientError(
                        f"Request rejected with HTTP {exc.code}"
                        + (f" ({err_code})" if err_code else "")
                        + f": {err_msg}",
                        status_code=exc.code,
                        code=err_code,
                        retryable=False,
                        blocked=(exc.code == 403 or err_code in PROXY_BUDGET_ERROR_CODES),
                    ) from exc
                if exc.code in (429, 503) and attempt < self.max_retries:
                    delay = self._backoff_delay(attempt, retry_after)
                    _log_progress(f"retry={attempt + 1} status={exc.code} sleep={delay:.1f}s")
                    self._sleep(delay)
                    continue
                raise ChatClientError(
                    f"LLM endpoint returned HTTP {exc.code}"
                    + (f" ({err_code})" if err_code else "")
                    + f": {err_msg}",
                    status_code=exc.code,
                    code=err_code,
                    retryable=False,
                ) from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                if attempt < self.max_retries:
                    delay = self._backoff_delay(attempt, None)
                    _log_progress(f"retry={attempt + 1} status=transport_error sleep={delay:.1f}s")
                    self._sleep(delay)
                    continue
                raise ChatClientError(
                    f"Transport error contacting proxy: {exc}",
                    retryable=False,
                ) from exc

        raise ChatClientError("LLM request failed after exhausting retries.")


def build_system_prompt(task: WorkerTask) -> str:
    """Build the default concise system prompt for the reference worker."""
    if task.system_prompt:
        return task.system_prompt

    if task.role == "recon":
        return "\n".join(
            [
                "You are a read-only reconnaissance worker running inside a sandbox at /work.",
                "Mode: ro.",
                "Use only the provided tools. Never attempt to access .git, .github, symlinks, or paths outside /work.",
                "Inspect the repository to determine the root cause and the minimal set of concrete relative POSIX file paths that need edits.",
                "Do not propose glob patterns or files under .git or .github.",
                "When done, call finish(status, summary, findings, candidate_files, root_cause).",
            ]
        )

    if task.role == "judge":
        return "\n".join(
            [
                "You are an independent cold-review judge running inside a read-only sandbox.",
                "Mode: ro.",
                "IMPORTANT: /work contains the UNPATCHED BASE COMMIT for inspecting surrounding code context.",
                "The proposed unified diff is in /cordon/input/fix.patch and host-computed verification metrics are in /cordon/input/verify_summary.json.",
                "Read both files using read_input(name='fix.patch') and read_input(name='verify_summary.json') (paginating with start_line/max_lines if truncated).",
                "Evaluate the diff strictly against the original objective, surrounding code context, and host verification results.",
                "When done, call finish(status, summary, findings, verdict, blocking_issues) where verdict is 'approve' or 'reject'.",
            ]
        )

    lines = [
        "You are a scoped software diagnostic and coding worker running inside a sandbox at /work.",
        f"Mode: {task.mode}.",
        "Use only the provided tools. Never attempt to access .git, .github, symlinks, or paths outside /work.",
    ]
    if task.mode == "ro":
        lines.append("This session is read-only. Inspect the codebase and report findings using finish().")
    else:
        lines.append("Apply minimal, exact edits using replace_in_file or write_file.")
        if task.allowed_target_files:
            lines.append(f"Allowed target files: {', '.join(task.allowed_target_files)}.")
        if task.verify_cmd is not None:
            lines.append("Run run_verify() after editing to verify your changes before calling finish().")
    lines.append("When done, call the finish(status, summary, findings) tool.")
    return "\n".join(lines)


def _validate_recon_stage_output(args: dict[str, Any]) -> dict[str, Any]:
    raw_candidates = args.get("candidate_files", [])
    if raw_candidates is None:
        raw_candidates = []
    if not isinstance(raw_candidates, list):
        raise ToolError("candidate_files must be a list of strings.")
    clean_candidates: list[str] = []
    for idx, item in enumerate(raw_candidates):
        if not isinstance(item, str) or not item.strip() or "\x00" in item:
            raise ToolError(f"candidate_files[{idx}] must be a non-empty string without NUL bytes.")
        if len(item) > MAX_CANDIDATE_FILE_CHARS:
            raise ToolError(f"candidate_files[{idx}] exceeds {MAX_CANDIDATE_FILE_CHARS} characters.")
        if len(clean_candidates) >= MAX_CANDIDATE_FILES:
            break
        clean_candidates.append(item.strip())

    raw_root_cause = args.get("root_cause", "")
    if raw_root_cause is None:
        raw_root_cause = ""
    if not isinstance(raw_root_cause, str) or "\x00" in raw_root_cause:
        raise ToolError("root_cause must be a string without NUL bytes.")
    if len(raw_root_cause) > MAX_SUMMARY_CHARS:
        raw_root_cause = raw_root_cause[:MAX_SUMMARY_CHARS]
    return {"candidate_files": clean_candidates, "root_cause": raw_root_cause}


def _validate_judge_stage_output(args: dict[str, Any]) -> dict[str, Any]:
    verdict = args.get("verdict")
    if not isinstance(verdict, str) or verdict not in VALID_VERDICTS:
        raise ToolError(f"verdict must be one of {sorted(VALID_VERDICTS)}.")
    raw_issues = args.get("blocking_issues", [])
    if not isinstance(raw_issues, list):
        raise ToolError("blocking_issues must be a list of strings.")
    clean_issues: list[str] = []
    for idx, item in enumerate(raw_issues):
        if not isinstance(item, str) or "\x00" in item:
            raise ToolError(f"blocking_issues[{idx}] must be a string without NUL bytes.")
        if len(clean_issues) >= MAX_BLOCKING_ISSUES:
            break
        clean_issues.append(item[:MAX_BLOCKING_ISSUE_CHARS])
    return {"verdict": verdict, "blocking_issues": clean_issues}


def _validate_finish_args(
    args: dict[str, Any],
    *,
    role: str = "default",
) -> tuple[str, str, list[Any], dict[str, Any] | None]:
    status = args.get("status")
    if not isinstance(status, str) or status not in VALID_STATUSES:
        raise ToolError(f"status must be one of {sorted(VALID_STATUSES)}.")
    summary = args.get("summary")
    if not isinstance(summary, str) or "\x00" in summary:
        raise ToolError("summary must be a string without NUL bytes.")
    if len(summary) > MAX_SUMMARY_CHARS:
        summary = summary[:MAX_SUMMARY_CHARS]
    findings = args.get("findings", [])
    if not isinstance(findings, list):
        raise ToolError("findings must be a list.")
    clean_findings: list[Any] = []
    for idx, item in enumerate(findings):
        if not isinstance(item, (dict, str)):
            raise ToolError(f"findings[{idx}] must be an object or string.")
        clean_findings.append(item)

    stage_output: dict[str, Any] | None = None
    if role == "recon":
        stage_output = _validate_recon_stage_output(args)
    elif role == "judge":
        stage_output = _validate_judge_stage_output(args)
    return status, summary, clean_findings, stage_output


def _build_result(
    *,
    status: str,
    summary: str,
    findings: list[Any],
    turns_used: int,
    verify: dict[str, Any] | None = None,
    artifacts: list[Any] | None = None,
    diagnostics: list[Any] | None = None,
    stage_output: dict[str, Any] | None = None,
) -> dict[str, Any]:
    safe_summary = summary.replace("\x00", "")
    if len(safe_summary) > MAX_SUMMARY_CHARS:
        safe_summary = safe_summary[:MAX_SUMMARY_CHARS]
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "status": status if status in VALID_STATUSES else "error",
        "summary": safe_summary,
        "findings": findings,
        "turns_used": max(0, turns_used),
        "verify": verify,
        "artifacts": [] if artifacts is None else artifacts,
        "diagnostics": [] if diagnostics is None else diagnostics,
    }
    if stage_output is not None:
        result["stage_output"] = stage_output
    return result


def _parse_tool_call_args(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        return raw_args
    if raw_args is None or raw_args == "":
        return {}
    if isinstance(raw_args, str):
        parsed = json.loads(raw_args)
        if not isinstance(parsed, dict):
            raise ValueError("Tool arguments JSON must decode to an object.")
        return parsed
    raise ValueError(f"Unsupported tool arguments type: {type(raw_args).__name__}")


def run_worker(
    task: WorkerTask,
    workdir: Path,
    client: ChatClient,
    *,
    input_dir: Path | None = None,
) -> tuple[dict[str, Any], int]:
    """Execute the bounded tool-calling loop and return (result_dict, exit_code)."""
    tools = WorkspaceTools(
        workdir=workdir,
        mode=task.mode,
        role=task.role,
        input_dir=input_dir,
        verify_cmd=task.verify_cmd,
        allowed_target_files=task.allowed_target_files,
        verify_timeout_seconds=task.verify_timeout_seconds,
    )
    tool_schemas = tools.tool_schemas()
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": build_system_prompt(task)},
        {"role": "user", "content": task.objective},
    ]
    diagnostics: list[dict[str, Any]] = []

    for turn in range(1, task.max_turns + 1):
        _log_progress(f"turn={turn}/{task.max_turns} calling {task.route_prefix}/chat/completions")
        try:
            assistant_msg = client.complete(messages, tool_schemas)
        except ChatClientError as exc:
            diag: dict[str, Any] = {"code": exc.code or "proxy_error", "message": str(exc)}
            if exc.status_code is not None:
                diag["status_code"] = exc.status_code
            diagnostics.append(diag)
            status = "blocked" if exc.blocked else "error"
            return (
                _build_result(
                    status=status,
                    summary=str(exc),
                    findings=[],
                    turns_used=turn,
                    verify=tools.verify_state,
                    diagnostics=diagnostics,
                ),
                1,
            )

        # Preserve full assistant message dict verbatim (including extra_content/thought_signature).
        messages.append(assistant_msg)

        tool_calls = assistant_msg.get("tool_calls")
        if isinstance(tool_calls, list) and tool_calls:
            finish_result: tuple[str, str, list[Any], dict[str, Any] | None] | None = None
            for idx, tc in enumerate(tool_calls):
                if not isinstance(tc, dict):
                    call_id = f"call_{turn}_{idx}"
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call_id,
                            "content": _serialize_tool_result(
                                {"ok": False, "error": "Malformed tool_call entry."}
                            ),
                        }
                    )
                    continue
                call_id = str(tc.get("id") or f"call_{turn}_{idx}")
                fn = tc.get("function")
                if not isinstance(fn, dict) or not isinstance(fn.get("name"), str):
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call_id,
                            "content": _serialize_tool_result(
                                {"ok": False, "error": "Malformed tool_call.function object."}
                            ),
                        }
                    )
                    continue
                fn_name = fn["name"]
                try:
                    parsed_args = _parse_tool_call_args(fn.get("arguments"))
                except (json.JSONDecodeError, ValueError) as exc:
                    _log_progress(f"turn={turn} tool={fn_name} error")
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call_id,
                            "content": _serialize_tool_result(
                                {
                                    "ok": False,
                                    "error": f"Invalid JSON arguments for tool {fn_name!r}: {exc}",
                                }
                            ),
                        }
                    )
                    continue

                if fn_name == "finish":
                    try:
                        finish_result = _validate_finish_args(parsed_args, role=task.role)
                    except ToolError as exc:
                        _log_progress(f"turn={turn} tool=finish error")
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": call_id,
                                "content": _serialize_tool_result({"ok": False, "error": str(exc)}),
                            }
                        )
                        continue
                    _log_progress(f"turn={turn} tool=finish ok")
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call_id,
                            "content": json.dumps({"ok": True}),
                        }
                    )
                else:
                    tool_out = tools.execute(fn_name, parsed_args)
                    outcome = "ok" if tool_out.get("ok") else "error"
                    _log_progress(f"turn={turn} tool={fn_name} {outcome}")
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call_id,
                            "content": _serialize_tool_result(tool_out),
                        }
                    )

            if finish_result is not None:
                status, summary, findings, stage_output = finish_result
                return (
                    _build_result(
                        status=status,
                        summary=summary,
                        findings=findings,
                        turns_used=turn,
                        verify=tools.verify_state,
                        diagnostics=diagnostics,
                        stage_output=stage_output,
                    ),
                    0 if status == "ok" else 1,
                )
            continue

        content = assistant_msg.get("content")
        if isinstance(content, str) and content.strip():
            text = content.strip()
            parsed_final: Any = None
            if text.startswith("{"):
                try:
                    parsed_final = json.loads(text)
                except (json.JSONDecodeError, ValueError):
                    parsed_final = None
            if task.role == "judge":
                if isinstance(parsed_final, dict):
                    try:
                        status, summary, safe_findings, stage_output = _validate_finish_args(
                            parsed_final, role="judge"
                        )
                    except ToolError as exc:
                        diagnostics.append({"code": "missing_judge_verdict", "message": str(exc)})
                    else:
                        return (
                            _build_result(
                                status=status,
                                summary=summary,
                                findings=safe_findings,
                                turns_used=turn,
                                verify=tools.verify_state,
                                diagnostics=diagnostics,
                                stage_output=stage_output,
                            ),
                            0 if status == "ok" else 1,
                        )
                else:
                    diagnostics.append(
                        {
                            "code": "missing_judge_verdict",
                            "message": "Judge exited without calling finish(verdict=...).",
                        }
                    )
                return (
                    _build_result(
                        status="error",
                        summary="Judge failed to provide a valid structured verdict.",
                        findings=[],
                        turns_used=turn,
                        verify=tools.verify_state,
                        diagnostics=diagnostics,
                    ),
                    1,
                )
            if (
                isinstance(parsed_final, dict)
                and parsed_final.get("status") in VALID_STATUSES
                and isinstance(parsed_final.get("summary"), str)
            ):
                raw_findings = parsed_final.get("findings", [])
                findings = raw_findings if isinstance(raw_findings, list) else []
                safe_findings = [f for f in findings if isinstance(f, (dict, str))]
                status = str(parsed_final["status"])
                stage_output: dict[str, Any] | None = None
                if task.role == "recon":
                    try:
                        stage_output = _validate_recon_stage_output(parsed_final)
                    except ToolError:
                        stage_output = {"candidate_files": [], "root_cause": ""}
                return (
                    _build_result(
                        status=status,
                        summary=parsed_final["summary"],
                        findings=safe_findings,
                        turns_used=turn,
                        verify=tools.verify_state,
                        diagnostics=diagnostics,
                        stage_output=stage_output,
                    ),
                    0 if status == "ok" else 1,
                )
            return (
                _build_result(
                    status="ok",
                    summary=text[:16_384],
                    findings=[],
                    turns_used=turn,
                    verify=tools.verify_state,
                    diagnostics=diagnostics,
                ),
                0,
            )

        diagnostics.append({"code": "empty_response", "message": "Model returned empty response."})
        return (
            _build_result(
                status="error",
                summary="Model returned empty response without tool calls.",
                findings=[],
                turns_used=turn,
                verify=tools.verify_state,
                diagnostics=diagnostics,
            ),
            1,
        )

    diagnostics.append({"code": "max_turns_exceeded", "max_turns": task.max_turns})
    return (
        _build_result(
            status="error",
            summary=f"Exceeded max_turns ({task.max_turns}) without finishing.",
            findings=[],
            turns_used=task.max_turns,
            verify=tools.verify_state,
            diagnostics=diagnostics,
        ),
        1,
    )


def write_result_atomic(result_path: Path, payload: dict[str, Any]) -> None:
    """Atomically write result.json (tmp + os.replace) rejecting symlinks."""
    parent = result_path.parent
    pst = os.lstat(parent)
    if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
        raise WorkerError(f"Result parent directory is invalid or symlinked: {parent}")
    if os.path.lexists(result_path):
        rst = os.lstat(result_path)
        if stat.S_ISLNK(rst.st_mode) or not stat.S_ISREG(rst.st_mode):
            raise WorkerError(f"Refusing to overwrite non-regular result path: {result_path}")

    encoded = (json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    tmp_path = parent / f".result-{uuid.uuid4().hex}.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(encoded)
            fh.flush()
        os.replace(tmp_path, result_path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _parse_cli_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Cordon stdlib reference coding/diagnostic worker.")
    parser.add_argument(
        "--task-spec",
        default=os.environ.get("CORDON_TASK_SPEC", "/cordon/task.json"),
        help="Path to read-only task.json contract file.",
    )
    parser.add_argument(
        "--result-path",
        default=os.environ.get("CORDON_RESULT_PATH", "/cordon/out/result.json"),
        help="Path to write result.json atomically.",
    )
    parser.add_argument(
        "--workdir",
        default=os.environ.get("CORDON_WORKDIR", "/work"),
        help="Workspace root directory.",
    )
    parser.add_argument(
        "--input-dir",
        default=os.environ.get("CORDON_INPUT_DIR"),
        help="Optional read-only host-provided input directory (/cordon/input).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_cli_args(argv)
    result_path = Path(args.result_path)
    workdir = Path(args.workdir)
    task_spec_path = Path(args.task_spec)
    input_dir: Path | None = None
    if args.input_dir:
        input_dir = Path(args.input_dir)
    else:
        default_input = Path("/cordon/input")
        try:
            if os.path.lexists(default_input):
                ist = os.lstat(default_input)
                if not stat.S_ISLNK(ist.st_mode) and stat.S_ISDIR(ist.st_mode):
                    input_dir = default_input
        except OSError:
            pass

    try:
        task = load_task_spec(task_spec_path, env_mode=os.environ.get("CORDON_MODE"))
        proxy_url = os.environ.get("CORDON_PROXY_URL", "")
        proxy_token = os.environ.get("CORDON_PROXY_TOKEN", "")
        client = OpenAICompatChatClient(
            proxy_url=proxy_url,
            proxy_token=proxy_token,
            route_prefix=task.route_prefix,
            model=task.model,
            timeout_seconds=task.request_timeout_seconds,
            max_retries=task.max_retries,
            retry_base_seconds=task.retry_base_seconds,
            retry_max_seconds=task.retry_max_seconds,
        )
    except WorkerConfigError as exc:
        failure = _build_result(
            status="error",
            summary=f"Worker configuration error: {exc}",
            findings=[],
            turns_used=0,
            diagnostics=[{"code": "config_error", "message": str(exc)}],
        )
        try:
            write_result_atomic(result_path, failure)
        except OSError:
            pass
        sys.stderr.write(f"cordon worker: {exc}\n")
        return 1

    result, exit_code = run_worker(task, workdir, client, input_dir=input_dir)
    try:
        write_result_atomic(result_path, result)
    except (WorkerError, OSError) as exc:
        sys.stderr.write(f"cordon worker: failed to write result.json: {exc}\n")
        return 1
    if exit_code != 0:
        sys.stderr.write(f"cordon worker: {result['status']}: {result['summary']}\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
