"""Host-side canonical patch extraction, policy evaluation, and secret scanning."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

DEFAULT_MAX_FILES_CHANGED = 10
DEFAULT_MAX_DIFF_LINES = 400
DEFAULT_MAX_PATCH_BYTES = 262_144
POLICY_REJECTED_EXIT_CODE = 3

DEFAULT_BLOCKED_PATH_GLOBS: tuple[str, ...] = (
    ".github/**",
    ".git/**",
    "**/CODEOWNERS",
    "**/*.pem",
    "**/*.key",
    "**/.env",
    "**/.env.*",
    "**/id_rsa*",
    "**/id_ed25519*",
)

_SAFE_GIT_CONFIG: tuple[str, ...] = (
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "diff.external=",
    "-c",
    "core.pager=cat",
    "-c",
    "submodule.recurse=false",
    "-c",
    "core.quotePath=false",
    "-c",
    "gc.auto=0",
)

_SAFE_DIFF_FLAGS: tuple[str, ...] = (
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
)

_READ_CHUNK_BYTES = 65_536
_POLICY_CONFIG_FIELDS: frozenset[str] = frozenset(
    {
        "max_files_changed",
        "max_diff_lines",
        "max_patch_bytes",
        "allow_symlinks",
        "allow_binary",
        "allow_untracked",
        "blocked_path_globs",
        "allowed_target_files",
        "scan_secrets",
    }
)

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_C_SIMPLE_ESCAPES: dict[str, int] = {
    "a": 0x07,
    "b": 0x08,
    "f": 0x0C,
    "n": 0x0A,
    "r": 0x0D,
    "t": 0x09,
    "v": 0x0B,
    "\\": ord("\\"),
    '"': ord('"'),
}


class PolicyError(Exception):
    """Raised when host-side patch extraction or policy enforcement fails."""


class PolicyConfigError(PolicyError):
    """Raised when policy configuration is missing, malformed, or unsafe."""


def _validate_non_negative_int(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PolicyConfigError(f"{name} must be an integer >= 0, got {value!r}")
    return value


def _validate_bool(name: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise PolicyConfigError(f"{name} must be a boolean, got {value!r}")
    return value


def _validate_glob_tuple(name: str, value: Any) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise PolicyConfigError(f"{name} must be a sequence of glob strings, got {value!r}")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise PolicyConfigError(f"{name} entries must be non-empty strings, got {item!r}")
        if "\x00" in item:
            raise PolicyConfigError(f"{name} entry contains NUL byte: {item!r}")
        if item.startswith("/"):
            raise PolicyConfigError(f"{name} entry must be relative, not absolute: {item!r}")
        if ".." in item.split("/"):
            raise PolicyConfigError(f"{name} entry must not contain '..': {item!r}")
        result.append(item)
    return tuple(result)


def _compile_glob(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX path glob (supporting **/, /**, **, *, ?, [...]) to regex."""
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


def _matches_glob(rel_path: str, pattern: str) -> bool:
    return _compile_glob(pattern).match(rel_path) is not None


@dataclass(frozen=True)
class PolicyConfig:
    """Host-side policy limits and path rules applied to extracted patches."""

    max_files_changed: int = DEFAULT_MAX_FILES_CHANGED
    max_diff_lines: int = DEFAULT_MAX_DIFF_LINES
    max_patch_bytes: int = DEFAULT_MAX_PATCH_BYTES
    allow_symlinks: bool = False
    allow_binary: bool = False
    allow_untracked: bool = True
    blocked_path_globs: tuple[str, ...] = DEFAULT_BLOCKED_PATH_GLOBS
    allowed_target_files: tuple[str, ...] = ()
    scan_secrets: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "max_files_changed",
            _validate_non_negative_int("max_files_changed", self.max_files_changed),
        )
        object.__setattr__(
            self,
            "max_diff_lines",
            _validate_non_negative_int("max_diff_lines", self.max_diff_lines),
        )
        object.__setattr__(
            self,
            "max_patch_bytes",
            _validate_non_negative_int("max_patch_bytes", self.max_patch_bytes),
        )
        object.__setattr__(self, "allow_symlinks", _validate_bool("allow_symlinks", self.allow_symlinks))
        object.__setattr__(self, "allow_binary", _validate_bool("allow_binary", self.allow_binary))
        object.__setattr__(
            self,
            "allow_untracked",
            _validate_bool("allow_untracked", self.allow_untracked),
        )
        object.__setattr__(
            self,
            "blocked_path_globs",
            _validate_glob_tuple("blocked_path_globs", self.blocked_path_globs),
        )
        object.__setattr__(
            self,
            "allowed_target_files",
            _validate_glob_tuple("allowed_target_files", self.allowed_target_files),
        )
        object.__setattr__(self, "scan_secrets", _validate_bool("scan_secrets", self.scan_secrets))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PolicyConfig:
        """Build a PolicyConfig from a mapping, failing closed on unknown keys."""
        if not isinstance(data, Mapping):
            raise PolicyConfigError(f"Policy configuration must be a mapping, got {type(data).__name__}")
        unknown = sorted(set(data.keys()) - _POLICY_CONFIG_FIELDS)
        if unknown:
            raise PolicyConfigError(f"Unknown policy configuration keys: {', '.join(unknown)}")
        return cls(**dict(data))

    @classmethod
    def from_toml(cls, path: Path | str) -> PolicyConfig:
        """Load a PolicyConfig from a TOML file (`[policy]` table or top-level keys)."""
        toml_path = Path(path)
        try:
            with toml_path.open("rb") as fh:
                raw = tomllib.load(fh)
        except OSError as exc:
            raise PolicyConfigError(f"Failed to read policy file {toml_path}: {exc}") from exc
        except tomllib.TOMLDecodeError as exc:
            raise PolicyConfigError(f"Invalid TOML in policy file {toml_path}: {exc}") from exc

        if "policy" in raw:
            extra_top = sorted(k for k in raw.keys() if k != "policy")
            if extra_top:
                raise PolicyConfigError(
                    f"Unexpected top-level keys alongside [policy] in {toml_path}: {', '.join(extra_top)}"
                )
            section = raw["policy"]
            if not isinstance(section, dict):
                raise PolicyConfigError(f"[policy] in {toml_path} must be a table.")
            return cls.from_dict(section)
        return cls.from_dict(raw)


@dataclass(frozen=True)
class PolicyViolation:
    """Single redacted policy violation record."""

    code: str
    message: str
    path: str | None = None
    line: int | None = None
    rule: str | None = None
    redacted_preview: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "path": self.path,
            "line": self.line,
            "rule": self.rule,
            "redacted_preview": self.redacted_preview,
        }


@dataclass(frozen=True)
class DiffStats:
    """Summary metrics computed on the host for a candidate patch."""

    files_changed: int = 0
    files_added: int = 0
    files_modified: int = 0
    files_deleted: int = 0
    lines_added: int = 0
    lines_deleted: int = 0
    total_diff_lines: int = 0
    patch_bytes: int = 0
    changed_paths: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_changed": self.files_changed,
            "files_added": self.files_added,
            "files_modified": self.files_modified,
            "files_deleted": self.files_deleted,
            "lines_added": self.lines_added,
            "lines_deleted": self.lines_deleted,
            "total_diff_lines": self.total_diff_lines,
            "patch_bytes": self.patch_bytes,
            "changed_paths": list(self.changed_paths),
        }


@dataclass(frozen=True)
class PolicyResult:
    """Fail-closed outcome of host-side patch extraction and policy checks."""

    approved: bool
    violations: tuple[PolicyViolation, ...]
    stats: DiffStats
    patch_sha256: str | None
    patch: str | None

    def __post_init__(self) -> None:
        if not self.approved:
            if self.patch is not None or self.patch_sha256 is not None:
                raise PolicyError("Fail-closed invariant violated: rejected PolicyResult must have patch=None and patch_sha256=None.")
        else:
            if self.violations:
                raise PolicyError("Approved PolicyResult must not contain violations.")
            if self.patch is None:
                raise PolicyError("Approved PolicyResult must contain patch text (empty string allowed).")

    def to_report_dict(self) -> dict[str, Any]:
        """Return a redacted JSON-serializable policy report (never contains raw patch)."""
        return {
            "approved": self.approved,
            "patch_sha256": self.patch_sha256,
            "stats": self.stats.to_dict(),
            "violations": [v.to_dict() for v in self.violations],
        }


@dataclass(frozen=True)
class _SecretRule:
    name: str
    pattern: re.Pattern[str]
    preview_fn: Callable[[re.Match[str]], str]


# Every preview function emits a static prefix-only marker so zero secret characters can leak.
_SECRET_RULES: tuple[_SecretRule, ...] = (
    _SecretRule(
        name="pem_private_key",
        pattern=re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"),
        preview_fn=lambda _m: "-----BEGIN ... PRIVATE KEY-----",
    ),
    _SecretRule(
        name="github_pat",
        pattern=re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,255}(?![A-Za-z0-9_])"),
        preview_fn=lambda _m: "github_pat_***",
    ),
    _SecretRule(
        name="github_token",
        pattern=re.compile(r"(?<![A-Za-z0-9_])(gh[pour]_)[A-Za-z0-9]{20,255}(?![A-Za-z0-9_])"),
        preview_fn=lambda m: f"{m.group(1)}***",
    ),
    _SecretRule(
        name="github_app_token",
        pattern=re.compile(r"(?<![A-Za-z0-9_])ghs_[A-Za-z0-9_.-]{19,1023}[A-Za-z0-9_-](?![A-Za-z0-9_-])"),
        preview_fn=lambda _m: "ghs_***",
    ),
    _SecretRule(
        name="aws_access_key",
        pattern=re.compile(r"(?<![A-Za-z0-9])(AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"),
        preview_fn=lambda m: f"{m.group(1)}***",
    ),
    _SecretRule(
        name="anthropic_api_key",
        pattern=re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,255}(?![A-Za-z0-9_-])"),
        preview_fn=lambda _m: "sk-ant-***",
    ),
    _SecretRule(
        name="openai_api_key",
        pattern=re.compile(r"(?<![A-Za-z0-9_-])sk-proj-[A-Za-z0-9_-]{20,255}(?![A-Za-z0-9_-])"),
        preview_fn=lambda _m: "sk-proj-***",
    ),
    _SecretRule(
        name="google_api_key",
        pattern=re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
        preview_fn=lambda _m: "AIza***",
    ),
)


@dataclass(frozen=True)
class _GitExecResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    stdout_truncated: bool = False


def _git_env(*, index_file: Path | None = None) -> dict[str, str]:
    """Build a minimal scrubbed non-interactive environment for host Git calls."""
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "LC_ALL": "C.UTF-8",
    }
    if index_file is not None:
        env["GIT_INDEX_FILE"] = str(index_file)
    return env


def _find_git() -> str:
    git_bin = shutil.which("git")
    if git_bin is None:
        raise PolicyError("Required binary 'git' not found on PATH.")
    return git_bin


def _drain_bytes_bounded(
    stream: IO[bytes],
    max_bytes: int | None,
    slot: list[tuple[bytes, bool]],
) -> None:
    buf = bytearray()
    truncated = False
    try:
        while True:
            chunk = stream.read(_READ_CHUNK_BYTES)
            if not chunk:
                break
            if max_bytes is None:
                buf.extend(chunk)
            else:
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
    slot.append((bytes(buf), truncated))


def _run_git_bytes(
    args: Sequence[str],
    *,
    input_bytes: bytes | None = None,
    index_file: Path | None = None,
    max_stdout_bytes: int | None = None,
) -> _GitExecResult:
    """Execute Git with explicit argv, scrubbed env, and untrusted-repo safety overrides."""
    argv = [_find_git(), *_SAFE_GIT_CONFIG, *args]
    env = _git_env(index_file=index_file)
    if max_stdout_bytes is None:
        proc = subprocess.run(
            argv,
            input=input_bytes,
            env=env,
            capture_output=True,
            check=False,
        )
        return _GitExecResult(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )

    pop = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert pop.stdout is not None
    assert pop.stderr is not None
    stdout_slot: list[tuple[bytes, bool]] = []
    stderr_slot: list[tuple[bytes, bool]] = []
    t_out = threading.Thread(
        target=_drain_bytes_bounded,
        args=(pop.stdout, max_stdout_bytes, stdout_slot),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_drain_bytes_bounded,
        args=(pop.stderr, _READ_CHUNK_BYTES * 4, stderr_slot),
        daemon=True,
    )
    t_out.start()
    t_err.start()
    if input_bytes is not None and pop.stdin is not None:
        try:
            pop.stdin.write(input_bytes)
        except BrokenPipeError:
            pass
        finally:
            pop.stdin.close()
    rc = pop.wait()
    t_out.join(timeout=5.0)
    t_err.join(timeout=5.0)
    out_data, out_trunc = stdout_slot[0] if stdout_slot else (b"", False)
    err_data, _ = stderr_slot[0] if stderr_slot else (b"", False)
    return _GitExecResult(
        returncode=rc,
        stdout=out_data,
        stderr=err_data,
        stdout_truncated=out_trunc,
    )


def _decode_path(raw: bytes) -> str:
    return os.fsdecode(raw)


def _unescape_git_c_quoted(quoted: str) -> str:
    """Decode a Git C-quoted path (excluding the outer double quotes) to str."""
    out = bytearray()
    i = 0
    n = len(quoted)
    while i < n:
        ch = quoted[i]
        if ch != "\\":
            out.extend(ch.encode("utf-8", errors="surrogateescape"))
            i += 1
            continue
        i += 1
        if i >= n:
            out.append(ord("\\"))
            break
        esc = quoted[i]
        if esc in _C_SIMPLE_ESCAPES:
            out.append(_C_SIMPLE_ESCAPES[esc])
            i += 1
        elif esc in "01234567":
            oct_digits = esc
            i += 1
            for _ in range(2):
                if i < n and quoted[i] in "01234567":
                    oct_digits += quoted[i]
                    i += 1
                else:
                    break
            out.append(int(oct_digits, 8) & 0xFF)
        else:
            out.extend(esc.encode("utf-8", errors="surrogateescape"))
            i += 1
    return os.fsdecode(bytes(out))


def _parse_plus_header(line: str) -> str | None:
    """Parse a unified diff `+++ ...` header, handling C-quoted and space-containing paths."""
    rest = line[4:]
    if rest == "/dev/null":
        return None
    if rest.startswith('"'):
        # Find the matching closing quote, respecting backslash escapes.
        i = 1
        n = len(rest)
        while i < n:
            ch = rest[i]
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                inner = rest[1:i]
                unescaped = _unescape_git_c_quoted(inner)
                return unescaped[2:] if unescaped.startswith("b/") else unescaped
            i += 1
        return None
    # For unquoted paths containing spaces, Git appends a trailing tab.
    if rest.endswith("\t"):
        rest = rest[:-1]
    if rest.startswith("b/"):
        return rest[2:]
    return rest


def scan_patch_secrets(patch_text: str) -> list[PolicyViolation]:
    """Scan added lines in a unified diff for high-signal secrets (zero raw secret leakage)."""
    violations: list[PolicyViolation] = []
    current_path: str | None = None
    new_line = 0
    old_remaining = 0
    new_remaining = 0
    in_hunk = False

    for raw_line in patch_text.splitlines():
        if in_hunk:
            if raw_line.startswith("+"):
                content = raw_line[1:]
                for rule in _SECRET_RULES:
                    match = rule.pattern.search(content)
                    if match is not None:
                        preview = rule.preview_fn(match)
                        loc = f"{current_path}:{new_line}" if current_path is not None else f"<unknown>:{new_line}"
                        violations.append(
                            PolicyViolation(
                                code="SECRET_DETECTED",
                                message=f"Detected potential secret ({rule.name}) at {loc} ({preview})",
                                path=current_path,
                                line=new_line,
                                rule=rule.name,
                                redacted_preview=preview,
                            )
                        )
                new_line += 1
                new_remaining -= 1
            elif raw_line.startswith("-"):
                old_remaining -= 1
            elif raw_line.startswith(" "):
                new_line += 1
                old_remaining -= 1
                new_remaining -= 1
            elif raw_line.startswith("\\"):
                pass
            else:
                in_hunk = False
            if in_hunk and old_remaining <= 0 and new_remaining <= 0:
                in_hunk = False
            if in_hunk:
                continue

        if raw_line.startswith("+++ "):
            current_path = _parse_plus_header(raw_line)
        elif raw_line.startswith("@@ "):
            hunk_match = _HUNK_HEADER_RE.match(raw_line)
            if hunk_match is not None:
                old_remaining = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
                new_line = int(hunk_match.group(3))
                new_remaining = int(hunk_match.group(4)) if hunk_match.group(4) is not None else 1
                in_hunk = old_remaining > 0 or new_remaining > 0

    return violations


@dataclass(frozen=True)
class _RawDiffEntry:
    old_mode: str
    new_mode: str
    status: str
    path: str


def _parse_raw_diff_z(data: bytes) -> list[_RawDiffEntry]:
    """Parse `git diff --raw --no-renames -z` output."""
    if not data:
        return []
    tokens = data.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens.pop()
    entries: list[_RawDiffEntry] = []
    idx = 0
    while idx < len(tokens):
        header_b = tokens[idx]
        idx += 1
        if not header_b:
            continue
        header = header_b.decode("ascii", errors="strict")
        if not header.startswith(":"):
            raise PolicyError(f"Unexpected git diff --raw header: {header!r}")
        parts = header[1:].split(" ")
        if len(parts) < 5:
            raise PolicyError(f"Malformed git diff --raw header: {header!r}")
        old_mode, new_mode, _old_sha, _new_sha, status = parts[:5]
        if idx >= len(tokens):
            raise PolicyError("Truncated git diff --raw -z output: missing path token.")
        path = _decode_path(tokens[idx])
        idx += 1
        entries.append(
            _RawDiffEntry(
                old_mode=old_mode,
                new_mode=new_mode,
                status=status,
                path=path,
            )
        )
    return entries


def _parse_nul_paths(data: bytes) -> list[str]:
    if not data:
        return []
    tokens = data.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens.pop()
    return [_decode_path(tok) for tok in tokens if tok]


def _parse_numstat_z(data: bytes) -> tuple[int, int, list[str]]:
    """Parse `git diff --numstat --no-renames -z` -> (added, deleted, binary_paths)."""
    if not data:
        return 0, 0, []
    tokens = data.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens.pop()
    lines_added = 0
    lines_deleted = 0
    binary_paths: list[str] = []
    for tok in tokens:
        if not tok:
            continue
        text = _decode_path(tok)
        parts = text.split("\t", 2)
        if len(parts) != 3:
            raise PolicyError(f"Malformed git diff --numstat -z record: {text!r}")
        add_s, del_s, path = parts
        if add_s == "-" or del_s == "-":
            binary_paths.append(path)
        else:
            lines_added += int(add_s)
            lines_deleted += int(del_s)
    return lines_added, lines_deleted, binary_paths


def _validate_worktree_root(worktree_dir: Path | str) -> Path:
    wt = Path(worktree_dir)
    if not os.path.lexists(wt):
        raise PolicyError(f"Worktree directory does not exist: {wt}")
    if wt.is_symlink():
        raise PolicyError(f"Refusing to extract patch from symlinked worktree: {wt}")
    if not wt.is_dir():
        raise PolicyError(f"Worktree path is not a directory: {wt}")
    git_entry = wt / ".git"
    if not os.path.lexists(git_entry):
        raise PolicyError(f"Worktree is missing .git entry: {wt}")
    if git_entry.is_symlink():
        raise PolicyError(f"Refusing to extract patch from worktree with symlinked .git: {wt}")
    resolved = wt.resolve(strict=True)
    head = _run_git_bytes(["-C", str(resolved), "rev-parse", "--verify", "HEAD"])
    if head.returncode != 0:
        detail = head.stderr.decode("utf-8", errors="replace").strip() or "unable to resolve HEAD"
        raise PolicyError(f"Failed to verify HEAD in worktree {resolved}: {detail}")
    return resolved


def _is_path_within_root(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def _audit_worktree_path(
    worktree_root: Path,
    rel_path: str,
    *,
    is_untracked: bool,
    tracked_entry: _RawDiffEntry | None,
    config: PolicyConfig,
    violations: list[PolicyViolation],
) -> bool:
    """Audit a single discovered path with os.lstat before staging.

    Returns True if the path is safe to stage into the temporary index.
    """
    safe_to_stage = True

    if not rel_path or rel_path.startswith("/") or "\x00" in rel_path:
        violations.append(
            PolicyViolation(
                code="INVALID_PATH",
                message=f"Rejected invalid path: {rel_path!r}",
                path=rel_path,
            )
        )
        return False

    if rel_path.endswith("/"):
        violations.append(
            PolicyViolation(
                code="GITLINK_DISALLOWED",
                message=f"Embedded repository / directory entry is disallowed: {rel_path!r}",
                path=rel_path.rstrip("/"),
            )
        )
        return False

    parts = rel_path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        violations.append(
            PolicyViolation(
                code="INVALID_PATH",
                message=f"Rejected non-canonical path: {rel_path!r}",
                path=rel_path,
            )
        )
        return False

    if any(part == ".git" for part in parts):
        violations.append(
            PolicyViolation(
                code="BLOCKED_PATH",
                message=f"Path touches protected .git entry: {rel_path!r}",
                path=rel_path,
                rule=".git/**",
            )
        )
        return False

    if tracked_entry is not None and (
        tracked_entry.old_mode == "160000" or tracked_entry.new_mode == "160000"
    ):
        violations.append(
            PolicyViolation(
                code="GITLINK_DISALLOWED",
                message=f"Gitlink/submodule entry is disallowed: {rel_path!r}",
                path=rel_path,
            )
        )
        safe_to_stage = False

    # Policy glob checks apply to all discovered paths (including deletions).
    for pattern in config.blocked_path_globs:
        if _matches_glob(rel_path, pattern):
            violations.append(
                PolicyViolation(
                    code="BLOCKED_PATH",
                    message=f"Path matches blocked glob {pattern!r}: {rel_path!r}",
                    path=rel_path,
                    rule=pattern,
                )
            )
            break

    if config.allowed_target_files:
        if not any(_matches_glob(rel_path, pattern) for pattern in config.allowed_target_files):
            violations.append(
                PolicyViolation(
                    code="OUTSIDE_ALLOWED_SCOPE",
                    message=f"Path is outside allowed_target_files: {rel_path!r}",
                    path=rel_path,
                )
            )

    if is_untracked and not config.allow_untracked:
        violations.append(
            PolicyViolation(
                code="UNTRACKED_DISALLOWED",
                message=f"Untracked file is disallowed by policy: {rel_path!r}",
                path=rel_path,
            )
        )
        safe_to_stage = False

    # Walk ancestor directories with os.lstat so symlinked parents are caught before staging.
    current = worktree_root
    for segment in parts[:-1]:
        current = current / segment
        try:
            anc_st = os.lstat(current)
        except FileNotFoundError:
            if tracked_entry is not None and tracked_entry.status == "D":
                return safe_to_stage
            violations.append(
                PolicyViolation(
                    code="INVALID_PATH",
                    message=f"Missing parent directory for path: {rel_path!r}",
                    path=rel_path,
                )
            )
            return False
        except OSError as exc:
            violations.append(
                PolicyViolation(
                    code="INVALID_PATH",
                    message=f"Cannot lstat parent directory for {rel_path!r}: {exc}",
                    path=rel_path,
                )
            )
            return False

        if stat.S_ISLNK(anc_st.st_mode):
            violations.append(
                PolicyViolation(
                    code="PATH_ESCAPE",
                    message=f"Symlinked ancestor directory is disallowed: {rel_path!r}",
                    path=rel_path,
                )
            )
            return False
        if not stat.S_ISDIR(anc_st.st_mode):
            violations.append(
                PolicyViolation(
                    code="INVALID_PATH",
                    message=f"Non-directory ancestor encountered for path: {rel_path!r}",
                    path=rel_path,
                )
            )
            return False

    leaf = current / parts[-1]
    try:
        leaf_st = os.lstat(leaf)
    except FileNotFoundError:
        if tracked_entry is not None and tracked_entry.status == "D":
            return safe_to_stage
        violations.append(
            PolicyViolation(
                code="INVALID_PATH",
                message=f"Discovered file vanished before audit: {rel_path!r}",
                path=rel_path,
            )
        )
        return False
    except OSError as exc:
        violations.append(
            PolicyViolation(
                code="INVALID_PATH",
                message=f"Cannot lstat path {rel_path!r}: {exc}",
                path=rel_path,
            )
        )
        return False

    mode = leaf_st.st_mode
    if stat.S_ISLNK(mode):
        if not config.allow_symlinks:
            violations.append(
                PolicyViolation(
                    code="SYMLINK_DISALLOWED",
                    message=f"Symlink is disallowed by policy: {rel_path!r}",
                    path=rel_path,
                )
            )
            return False
        try:
            target = os.readlink(leaf)
            target_path = Path(target)
            resolved_target = (
                target_path.resolve(strict=False)
                if target_path.is_absolute()
                else (leaf.parent / target_path).resolve(strict=False)
            )
        except OSError as exc:
            violations.append(
                PolicyViolation(
                    code="PATH_ESCAPE",
                    message=f"Cannot inspect symlink target for {rel_path!r}: {exc}",
                    path=rel_path,
                )
            )
            return False
        if not _is_path_within_root(resolved_target, worktree_root):
            violations.append(
                PolicyViolation(
                    code="PATH_ESCAPE",
                    message=f"Symlink target escapes worktree root: {rel_path!r}",
                    path=rel_path,
                )
            )
            return False
        return safe_to_stage

    if stat.S_ISDIR(mode):
        violations.append(
            PolicyViolation(
                code="GITLINK_DISALLOWED",
                message=f"Directory entry at file path is disallowed: {rel_path!r}",
                path=rel_path,
            )
        )
        return False

    if not stat.S_ISREG(mode):
        violations.append(
            PolicyViolation(
                code="SPECIAL_FILE",
                message=f"Special file (FIFO/socket/device) is disallowed: {rel_path!r}",
                path=rel_path,
            )
        )
        return False

    try:
        resolved_leaf = leaf.resolve(strict=True)
    except OSError as exc:
        violations.append(
            PolicyViolation(
                code="PATH_ESCAPE",
                message=f"Cannot resolve regular file {rel_path!r}: {exc}",
                path=rel_path,
            )
        )
        return False
    if not _is_path_within_root(resolved_leaf, worktree_root):
        violations.append(
            PolicyViolation(
                code="PATH_ESCAPE",
                message=f"Resolved file escapes worktree root: {rel_path!r}",
                path=rel_path,
            )
        )
        return False

    if is_untracked and leaf_st.st_size > config.max_patch_bytes:
        violations.append(
            PolicyViolation(
                code="MAX_PATCH_BYTES_EXCEEDED",
                message=(
                    f"Untracked file exceeds max_patch_bytes ({leaf_st.st_size} > "
                    f"{config.max_patch_bytes}): {rel_path!r}"
                ),
                path=rel_path,
            )
        )
        return False

    return safe_to_stage


def _resolve_worktree_index_path(worktree_root: Path) -> Path:
    proc = _run_git_bytes(["-C", str(worktree_root), "rev-parse", "--git-path", "index"])
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip() or "unable to locate index"
        raise PolicyError(f"Failed to resolve Git index path: {detail}")
    raw = proc.stdout.decode("utf-8", errors="surrogateescape").rstrip("\n")
    idx_path = Path(raw)
    if not idx_path.is_absolute():
        idx_path = worktree_root / idx_path
    return idx_path


def _scan_special_files(
    worktree_root: Path,
    violations: list[PolicyViolation],
) -> None:
    """Walk the worktree without following symlinks to catch FIFOs/sockets/devices that Git skips."""
    stack: list[Path] = [worktree_root]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    rel = entry.path[len(str(worktree_root)) + 1 :]
                    # Skip the worktree's own .git control entry only at the root.
                    if current == worktree_root and entry.name == ".git":
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError as exc:
                        violations.append(
                            PolicyViolation(
                                code="INVALID_PATH",
                                message=f"Cannot lstat worktree entry {rel!r}: {exc}",
                                path=rel,
                            )
                        )
                        continue
                    mode = st.st_mode
                    if stat.S_ISDIR(mode):
                        stack.append(Path(entry.path))
                    elif not stat.S_ISREG(mode) and not stat.S_ISLNK(mode):
                        violations.append(
                            PolicyViolation(
                                code="SPECIAL_FILE",
                                message=f"Special file (FIFO/socket/device) is disallowed: {rel!r}",
                                path=rel,
                            )
                        )
        except OSError as exc:
            rel_dir = (
                "."
                if current == worktree_root
                else current.relative_to(worktree_root).as_posix()
            )
            violations.append(
                PolicyViolation(
                    code="INVALID_PATH",
                    message=f"Cannot scan worktree directory {rel_dir!r}: {exc}",
                    path=rel_dir,
                )
            )


def extract_and_evaluate_patch(
    worktree_dir: Path | str,
    config: PolicyConfig | None = None,
) -> PolicyResult:
    """Audit a worktree on the host, extract a canonical patch safely, and enforce policy.

    Never mutates the worktree's real Git index. Fails closed with `patch=None`
    whenever any violation occurs.
    """
    cfg = config if config is not None else PolicyConfig()
    worktree_root = _validate_worktree_root(worktree_dir)

    raw_tracked = _run_git_bytes(
        [
            "-C",
            str(worktree_root),
            "diff",
            "--raw",
            "--no-renames",
            "-z",
            "--no-ext-diff",
            "--no-textconv",
            "HEAD",
        ]
    )
    if raw_tracked.returncode != 0:
        detail = raw_tracked.stderr.decode("utf-8", errors="replace").strip()
        raise PolicyError(f"Failed to discover tracked changes: {detail}")
    tracked_entries = _parse_raw_diff_z(raw_tracked.stdout)

    raw_untracked = _run_git_bytes(
        [
            "-C",
            str(worktree_root),
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
        ]
    )
    if raw_untracked.returncode != 0:
        detail = raw_untracked.stderr.decode("utf-8", errors="replace").strip()
        raise PolicyError(f"Failed to discover untracked files: {detail}")
    untracked_paths = _parse_nul_paths(raw_untracked.stdout)

    # Deduplicate while preserving deterministic sorted order.
    discovered: dict[str, tuple[bool, _RawDiffEntry | None]] = {}
    for entry in tracked_entries:
        discovered[entry.path] = (False, entry)
    for rel_path in untracked_paths:
        if rel_path not in discovered:
            discovered[rel_path] = (True, None)

    all_changed_paths = tuple(sorted(discovered.keys()))
    violations: list[PolicyViolation] = []
    safe_to_stage: list[str] = []

    # Catch special files (FIFOs/sockets/devices) even when Git ignores them during ls-files.
    _scan_special_files(worktree_root, violations)

    for rel_path in all_changed_paths:
        is_untracked, tracked_entry = discovered[rel_path]
        if _audit_worktree_path(
            worktree_root,
            rel_path,
            is_untracked=is_untracked,
            tracked_entry=tracked_entry,
            config=cfg,
            violations=violations,
        ):
            safe_to_stage.append(rel_path)

    # Compute preliminary counts so even rejected results carry accurate stats.
    files_added = sum(
        1
        for p in all_changed_paths
        if discovered[p][0] or (discovered[p][1] is not None and discovered[p][1].status == "A")
    )
    files_deleted = sum(
        1
        for p in all_changed_paths
        if discovered[p][1] is not None and discovered[p][1].status == "D"
    )
    files_modified = len(all_changed_paths) - files_added - files_deleted

    if len(all_changed_paths) > cfg.max_files_changed:
        violations.append(
            PolicyViolation(
                code="MAX_FILES_EXCEEDED",
                message=(
                    f"Changed file count ({len(all_changed_paths)}) exceeds "
                    f"max_files_changed ({cfg.max_files_changed})."
                ),
            )
        )

    lines_added = 0
    lines_deleted = 0
    patch_bytes_len = 0
    patch_text: str | None = "" if not all_changed_paths else None

    if safe_to_stage:
        with tempfile.TemporaryDirectory(prefix="cordon-index-") as tmp_dir:
            tmp_dir_path = Path(tmp_dir)
            os.chmod(tmp_dir_path, 0o700)
            temp_index = tmp_dir_path / "index"

            real_index = _resolve_worktree_index_path(worktree_root)
            if real_index.exists() and not real_index.is_symlink() and real_index.is_file():
                shutil.copy2(real_index, temp_index)
            else:
                rt = _run_git_bytes(
                    ["-C", str(worktree_root), "read-tree", "HEAD"],
                    index_file=temp_index,
                )
                if rt.returncode != 0:
                    detail = rt.stderr.decode("utf-8", errors="replace").strip()
                    raise PolicyError(f"Failed to initialize temporary index: {detail}")

            stdin_payload = b"".join(os.fsencode(p) + b"\x00" for p in safe_to_stage)
            stage_proc = _run_git_bytes(
                [
                    "-C",
                    str(worktree_root),
                    "update-index",
                    "--add",
                    "--remove",
                    "-z",
                    "--stdin",
                ],
                input_bytes=stdin_payload,
                index_file=temp_index,
            )
            if stage_proc.returncode != 0:
                detail = stage_proc.stderr.decode("utf-8", errors="replace").strip()
                raise PolicyError(f"Failed to stage validated paths into temporary index: {detail}")

            # Re-verify modes in the staged index (defense-in-depth against races/gitlinks).
            staged_raw = _run_git_bytes(
                [
                    "-C",
                    str(worktree_root),
                    "diff",
                    "--cached",
                    "--raw",
                    "--no-renames",
                    "-z",
                    "--no-ext-diff",
                    "--no-textconv",
                    "HEAD",
                ],
                index_file=temp_index,
            )
            if staged_raw.returncode != 0:
                detail = staged_raw.stderr.decode("utf-8", errors="replace").strip()
                raise PolicyError(f"Failed to inspect staged diff entries: {detail}")
            staged_entries = _parse_raw_diff_z(staged_raw.stdout)
            for sentry in staged_entries:
                if sentry.old_mode == "160000" or sentry.new_mode == "160000":
                    violations.append(
                        PolicyViolation(
                            code="GITLINK_DISALLOWED",
                            message=f"Gitlink/submodule entry detected in staged index: {sentry.path!r}",
                            path=sentry.path,
                        )
                    )
                if not cfg.allow_symlinks and sentry.new_mode == "120000":
                    violations.append(
                        PolicyViolation(
                            code="SYMLINK_DISALLOWED",
                            message=f"Symlink detected in staged index: {sentry.path!r}",
                            path=sentry.path,
                        )
                    )

            numstat_proc = _run_git_bytes(
                [
                    "-C",
                    str(worktree_root),
                    "diff",
                    "--cached",
                    "--numstat",
                    "--no-renames",
                    "-z",
                    "--no-ext-diff",
                    "--no-textconv",
                    "HEAD",
                ],
                index_file=temp_index,
            )
            if numstat_proc.returncode != 0:
                detail = numstat_proc.stderr.decode("utf-8", errors="replace").strip()
                raise PolicyError(f"Failed to compute diff numstat: {detail}")
            lines_added, lines_deleted, binary_paths = _parse_numstat_z(numstat_proc.stdout)

            if not cfg.allow_binary:
                for bpath in binary_paths:
                    violations.append(
                        PolicyViolation(
                            code="BINARY_DISALLOWED",
                            message=f"Binary change is disallowed by policy: {bpath!r}",
                            path=bpath,
                        )
                    )

            total_diff_lines = lines_added + lines_deleted
            if total_diff_lines > cfg.max_diff_lines:
                violations.append(
                    PolicyViolation(
                        code="MAX_DIFF_LINES_EXCEEDED",
                        message=(
                            f"Total diff lines ({total_diff_lines}) exceeds "
                            f"max_diff_lines ({cfg.max_diff_lines})."
                        ),
                    )
                )

            diff_args = [
                "-C",
                str(worktree_root),
                "diff",
                "--cached",
                "--no-renames",
                *_SAFE_DIFF_FLAGS,
            ]
            if cfg.allow_binary:
                diff_args.append("--binary")
            diff_args.append("HEAD")

            read_cap = max(cfg.max_patch_bytes * 4, 4_194_304)
            diff_proc = _run_git_bytes(
                diff_args,
                index_file=temp_index,
                max_stdout_bytes=read_cap,
            )
            if diff_proc.returncode != 0:
                detail = diff_proc.stderr.decode("utf-8", errors="replace").strip()
                raise PolicyError(f"Failed to extract unified diff: {detail}")

            raw_patch = diff_proc.stdout
            patch_bytes_len = len(raw_patch)
            if diff_proc.stdout_truncated or patch_bytes_len > cfg.max_patch_bytes:
                violations.append(
                    PolicyViolation(
                        code="MAX_PATCH_BYTES_EXCEEDED",
                        message=(
                            f"Patch size ({patch_bytes_len}{'+' if diff_proc.stdout_truncated else ''} bytes) "
                            f"exceeds max_patch_bytes ({cfg.max_patch_bytes})."
                        ),
                    )
                )

            decoded_patch: str | None = None
            if not cfg.allow_binary and b"\x00" in raw_patch:
                if not any(v.code == "BINARY_DISALLOWED" for v in violations):
                    violations.append(
                        PolicyViolation(
                            code="BINARY_DISALLOWED",
                            message="Extracted patch contains NUL bytes (binary content disallowed).",
                        )
                    )
            else:
                try:
                    decoded_patch = raw_patch.decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    if not cfg.allow_binary:
                        if not any(v.code == "BINARY_DISALLOWED" for v in violations):
                            violations.append(
                                PolicyViolation(
                                    code="BINARY_DISALLOWED",
                                    message="Extracted patch contains non-UTF-8 bytes (binary content disallowed).",
                                )
                            )
                    else:
                        decoded_patch = raw_patch.decode("utf-8", errors="replace")

            if decoded_patch is not None:
                if cfg.scan_secrets:
                    violations.extend(scan_patch_secrets(decoded_patch))
                patch_text = decoded_patch

    total_diff_lines = lines_added + lines_deleted
    stats = DiffStats(
        files_changed=len(all_changed_paths),
        files_added=files_added,
        files_modified=files_modified,
        files_deleted=files_deleted,
        lines_added=lines_added,
        lines_deleted=lines_deleted,
        total_diff_lines=total_diff_lines,
        patch_bytes=patch_bytes_len,
        changed_paths=all_changed_paths,
    )

    if violations:
        return PolicyResult(
            approved=False,
            violations=tuple(violations),
            stats=stats,
            patch_sha256=None,
            patch=None,
        )

    final_patch = patch_text if patch_text is not None else ""
    patch_sha256 = (
        hashlib.sha256(final_patch.encode("utf-8")).hexdigest() if final_patch else None
    )
    return PolicyResult(
        approved=True,
        violations=(),
        stats=stats,
        patch_sha256=patch_sha256,
        patch=final_patch,
    )
