"""SQLite WAL run ledger and isolated per-run artifact store."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_ARTIFACT_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_BUSY_TIMEOUT_MS = 5000
_VALID_WORKER_STATUSES: frozenset[str] = frozenset({"ok", "error", "blocked", "refused"})


def _reject_json_constant(token: str) -> Any:
    raise LedgerError(f"Non-standard JSON constant disallowed in worker_result: {token!r}")


def _validate_worker_result_payload(content: bytes | str) -> None:
    text = content.decode("utf-8") if isinstance(content, bytes) else content
    try:
        parsed = json.loads(text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        raise LedgerError(f"Invalid JSON for worker_result artifact: {exc}") from exc
    if not isinstance(parsed, dict):
        raise LedgerError("worker_result artifact must be a JSON object.")
    if parsed.get("schema_version") != "1.0":
        raise LedgerError(
            f"worker_result schema_version must be '1.0', got {parsed.get('schema_version')!r}."
        )
    status = parsed.get("status")
    if not isinstance(status, str) or status not in _VALID_WORKER_STATUSES:
        raise LedgerError(
            f"worker_result status must be one of {sorted(_VALID_WORKER_STATUSES)}, got {status!r}."
        )
    summary = parsed.get("summary")
    if not isinstance(summary, str) or "\x00" in summary:
        raise LedgerError("worker_result summary must be a valid string without NUL bytes.")
    findings = parsed.get("findings")
    if not isinstance(findings, list):
        raise LedgerError("worker_result findings must be a list.")
    turns_used = parsed.get("turns_used")
    if isinstance(turns_used, bool) or not isinstance(turns_used, int) or turns_used < 0:
        raise LedgerError(
            f"worker_result turns_used must be an integer >= 0, got {turns_used!r}."
        )
    if (
        "stage_output" in parsed
        and parsed["stage_output"] is not None
        and not isinstance(parsed["stage_output"], dict)
    ):
        raise LedgerError("worker_result stage_output must be a JSON object or null.")


class LedgerError(Exception):
    """Base exception for run ledger and artifact store errors."""


class LedgerNotFoundError(LedgerError):
    """Raised when a ledger database or requested run ID does not exist."""


class LedgerTransitionError(LedgerError):
    """Raised when an invalid run status transition is attempted."""


class RunStatus(StrEnum):
    """Lifecycle states for a single Cordon run."""

    CREATED = "CREATED"
    RUNNING = "RUNNING"
    SANDBOX_DONE = "SANDBOX_DONE"
    POLICY_PASSED = "POLICY_PASSED"
    POLICY_REJECTED = "POLICY_REJECTED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"


VALID_TRANSITIONS: dict[RunStatus, frozenset[RunStatus]] = {
    RunStatus.CREATED: frozenset({RunStatus.RUNNING, RunStatus.FAILED}),
    RunStatus.RUNNING: frozenset({RunStatus.SANDBOX_DONE, RunStatus.TIMED_OUT, RunStatus.FAILED}),
    RunStatus.SANDBOX_DONE: frozenset(
        {RunStatus.POLICY_PASSED, RunStatus.POLICY_REJECTED, RunStatus.FAILED}
    ),
    RunStatus.POLICY_PASSED: frozenset(),
    RunStatus.POLICY_REJECTED: frozenset(),
    RunStatus.FAILED: frozenset(),
    RunStatus.TIMED_OUT: frozenset(),
}


class PipelineStatus(StrEnum):
    """Lifecycle states for a multi-stage Cordon pipeline execution."""

    CREATED = "CREATED"
    RUNNING = "RUNNING"
    APPROVED = "APPROVED"
    REJECTED_POLICY = "REJECTED_POLICY"
    REJECTED_VERIFY = "REJECTED_VERIFY"
    REJECTED_JUDGE = "REJECTED_JUDGE"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"


VALID_PIPELINE_TRANSITIONS: dict[PipelineStatus, frozenset[PipelineStatus]] = {
    PipelineStatus.CREATED: frozenset({PipelineStatus.RUNNING, PipelineStatus.FAILED}),
    PipelineStatus.RUNNING: frozenset(
        {
            PipelineStatus.APPROVED,
            PipelineStatus.REJECTED_POLICY,
            PipelineStatus.REJECTED_VERIFY,
            PipelineStatus.REJECTED_JUDGE,
            PipelineStatus.FAILED,
            PipelineStatus.TIMED_OUT,
        }
    ),
    PipelineStatus.APPROVED: frozenset(),
    PipelineStatus.REJECTED_POLICY: frozenset(),
    PipelineStatus.REJECTED_VERIFY: frozenset(),
    PipelineStatus.REJECTED_JUDGE: frozenset(),
    PipelineStatus.FAILED: frozenset(),
    PipelineStatus.TIMED_OUT: frozenset(),
}

VALID_PIPELINE_STAGES: frozenset[str] = frozenset({"recon", "patch", "verify", "judge"})

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    repo_path TEXT NOT NULL,
    ref TEXT NOT NULL,
    resolved_sha TEXT NOT NULL,
    mode TEXT NOT NULL,
    command_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN (
            'CREATED',
            'RUNNING',
            'SANDBOX_DONE',
            'POLICY_PASSED',
            'POLICY_REJECTED',
            'FAILED',
            'TIMED_OUT'
        )
    ),
    exit_code INTEGER,
    timed_out INTEGER NOT NULL DEFAULT 0 CHECK (timed_out IN (0, 1)),
    duration_ms INTEGER,
    policy_approved INTEGER CHECK (policy_approved IS NULL OR policy_approved IN (0, 1)),
    patch_sha256 TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    run_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    stage TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (run_id, seq),
    FOREIGN KEY (run_id) REFERENCES runs (run_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS artifacts (
    run_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    created_at TEXT NOT NULL,
    PRIMARY KEY (run_id, kind),
    FOREIGN KEY (run_id) REFERENCES runs (run_id) ON DELETE RESTRICT
);

CREATE TRIGGER IF NOT EXISTS events_no_update
BEFORE UPDATE ON events
BEGIN
    SELECT RAISE(ABORT, 'events table is append-only');
END;

CREATE TRIGGER IF NOT EXISTS events_no_delete
BEFORE DELETE ON events
BEGIN
    SELECT RAISE(ABORT, 'events table is append-only');
END;

CREATE TABLE IF NOT EXISTS pipelines (
    pipeline_id TEXT PRIMARY KEY,
    repo_path TEXT NOT NULL,
    ref TEXT NOT NULL,
    resolved_sha TEXT NOT NULL,
    objective TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN (
            'CREATED',
            'RUNNING',
            'APPROVED',
            'REJECTED_POLICY',
            'REJECTED_VERIFY',
            'REJECTED_JUDGE',
            'FAILED',
            'TIMED_OUT'
        )
    ),
    final_patch_run_id TEXT,
    final_patch_sha256 TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (final_patch_run_id) REFERENCES runs (run_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS pipeline_stages (
    pipeline_id TEXT NOT NULL,
    stage_seq INTEGER NOT NULL,
    stage_name TEXT NOT NULL CHECK (stage_name IN ('recon', 'patch', 'verify', 'judge')),
    attempt INTEGER NOT NULL CHECK (attempt >= 1),
    run_id TEXT NOT NULL,
    status TEXT NOT NULL,
    verdict TEXT,
    summary TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (pipeline_id, stage_seq),
    FOREIGN KEY (pipeline_id) REFERENCES pipelines (pipeline_id) ON DELETE RESTRICT,
    FOREIGN KEY (run_id) REFERENCES runs (run_id) ON DELETE RESTRICT
);
"""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def generate_run_id() -> str:
    """Generate a sortable, filesystem-safe unique run identifier."""
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"cordon-{ts}-{uuid.uuid4().hex[:8]}"


def generate_pipeline_id() -> str:
    """Generate a sortable, filesystem-safe unique pipeline identifier."""
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"cordon-pipe-{ts}-{uuid.uuid4().hex[:8]}"


def default_ledger_path() -> Path:
    """Return the default SQLite ledger path under XDG_STATE_HOME."""
    xdg_state = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg_state) if xdg_state else Path.home() / ".local" / "state"
    return base / "cordon" / "ledger.sqlite3"


def _validate_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id) or run_id in (".", ".."):
        raise LedgerError(f"Invalid run_id: {run_id!r}")
    return run_id


def _validate_artifact_filename(filename: str) -> str:
    if (
        not isinstance(filename, str)
        or not _ARTIFACT_FILENAME_RE.fullmatch(filename)
        or filename in (".", "..")
    ):
        raise LedgerError(f"Invalid artifact filename: {filename!r}")
    return filename


def _ensure_private_dir(path: Path) -> None:
    """Create missing directories along `path` with mode 0o700 without chmodding pre-existing parents."""
    missing: list[Path] = []
    cur = path
    while not cur.exists():
        missing.append(cur)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    for d in reversed(missing):
        d.mkdir(mode=0o700, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass


def _chmod_if_exists(path: Path, mode: int) -> None:
    try:
        if os.path.lexists(path) and not path.is_symlink():
            os.chmod(path, mode)
    except OSError:
        pass


def write_private_file(directory: Path, filename: str, content: bytes | str) -> tuple[Path, str, int]:
    """Atomically write a 0o600 file inside a 0o700 directory, returning (path, sha256, size_bytes)."""
    safe_name = _validate_artifact_filename(filename)
    _ensure_private_dir(directory)
    _chmod_if_exists(directory, 0o700)
    data = content.encode("utf-8") if isinstance(content, str) else content
    digest = hashlib.sha256(data).hexdigest()
    target = directory / safe_name
    tmp_path = directory / f".{safe_name}.{uuid.uuid4().hex}.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    _chmod_if_exists(target, 0o600)
    return target, digest, len(data)


@dataclass(frozen=True)
class RunRecord:
    """Snapshot of a row in the `runs` table."""

    run_id: str
    repo_path: str
    ref: str
    resolved_sha: str
    mode: str
    command: tuple[str, ...]
    status: RunStatus
    exit_code: int | None
    timed_out: bool
    duration_ms: int | None
    policy_approved: bool | None
    patch_sha256: str | None
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "repo_path": self.repo_path,
            "ref": self.ref,
            "resolved_sha": self.resolved_sha,
            "mode": self.mode,
            "command": list(self.command),
            "status": self.status.value,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "duration_ms": self.duration_ms,
            "policy_approved": self.policy_approved,
            "patch_sha256": self.patch_sha256,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class EventRecord:
    """Snapshot of a row in the append-only `events` table."""

    run_id: str
    seq: int
    stage: str
    event_type: str
    payload: dict[str, Any]
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "seq": self.seq,
            "stage": self.stage,
            "event_type": self.event_type,
            "payload": self.payload,
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class ArtifactRecord:
    """Snapshot of a row in the `artifacts` table."""

    run_id: str
    kind: str
    path: str
    sha256: str
    size_bytes: int
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "kind": self.kind,
            "path": self.path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class RunInspection:
    """Full ledger view of a run including audit events and artifacts."""

    run: RunRecord
    events: tuple[EventRecord, ...]
    artifacts: tuple[ArtifactRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "run": self.run.to_dict(),
            "events": [e.to_dict() for e in self.events],
            "artifacts": [a.to_dict() for a in self.artifacts],
        }


@dataclass(frozen=True)
class PipelineRecord:
    """Snapshot of a row in the `pipelines` table."""

    pipeline_id: str
    repo_path: str
    ref: str
    resolved_sha: str
    objective: str
    status: PipelineStatus
    final_patch_run_id: str | None
    final_patch_sha256: str | None
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "pipeline_id": self.pipeline_id,
            "repo_path": self.repo_path,
            "ref": self.ref,
            "resolved_sha": self.resolved_sha,
            "objective": self.objective,
            "status": self.status.value,
            "final_patch_run_id": self.final_patch_run_id,
            "final_patch_sha256": self.final_patch_sha256,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class PipelineStageRecord:
    """Snapshot of a row in the `pipeline_stages` table."""

    pipeline_id: str
    stage_seq: int
    stage_name: str
    attempt: int
    run_id: str
    status: str
    verdict: str | None
    summary: str | None
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "pipeline_id": self.pipeline_id,
            "stage_seq": self.stage_seq,
            "stage_name": self.stage_name,
            "attempt": self.attempt,
            "run_id": self.run_id,
            "status": self.status,
            "verdict": self.verdict,
            "summary": self.summary,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class PipelineInspection:
    """Full ledger view of a pipeline including its ordered stage records."""

    pipeline: PipelineRecord
    stages: tuple[PipelineStageRecord, ...]
    final_patch_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "pipeline": self.pipeline.to_dict(),
            "stages": [s.to_dict() for s in self.stages],
            "final_patch_path": self.final_patch_path,
        }


def _row_to_pipeline(row: sqlite3.Row) -> PipelineRecord:
    return PipelineRecord(
        pipeline_id=row["pipeline_id"],
        repo_path=row["repo_path"],
        ref=row["ref"],
        resolved_sha=row["resolved_sha"],
        objective=row["objective"],
        status=PipelineStatus(row["status"]),
        final_patch_run_id=row["final_patch_run_id"],
        final_patch_sha256=row["final_patch_sha256"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_pipeline_stage(row: sqlite3.Row) -> PipelineStageRecord:
    return PipelineStageRecord(
        pipeline_id=row["pipeline_id"],
        stage_seq=row["stage_seq"],
        stage_name=row["stage_name"],
        attempt=row["attempt"],
        run_id=row["run_id"],
        status=row["status"],
        verdict=row["verdict"],
        summary=row["summary"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_run(row: sqlite3.Row) -> RunRecord:
    cmd_data = json.loads(row["command_json"])
    if not isinstance(cmd_data, list):
        cmd_tuple: tuple[str, ...] = ()
    else:
        cmd_tuple = tuple(str(x) for x in cmd_data)
    pa = row["policy_approved"]
    return RunRecord(
        run_id=row["run_id"],
        repo_path=row["repo_path"],
        ref=row["ref"],
        resolved_sha=row["resolved_sha"],
        mode=row["mode"],
        command=cmd_tuple,
        status=RunStatus(row["status"]),
        exit_code=row["exit_code"],
        timed_out=bool(row["timed_out"]),
        duration_ms=row["duration_ms"],
        policy_approved=None if pa is None else bool(pa),
        patch_sha256=row["patch_sha256"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_event(row: sqlite3.Row) -> EventRecord:
    payload = json.loads(row["payload_json"])
    if not isinstance(payload, dict):
        payload = {"value": payload}
    return EventRecord(
        run_id=row["run_id"],
        seq=row["seq"],
        stage=row["stage"],
        event_type=row["event_type"],
        payload=payload,
        created_at=row["created_at"],
    )


def _row_to_artifact(row: sqlite3.Row) -> ArtifactRecord:
    return ArtifactRecord(
        run_id=row["run_id"],
        kind=row["kind"],
        path=row["path"],
        sha256=row["sha256"],
        size_bytes=row["size_bytes"],
        created_at=row["created_at"],
    )


class RunLedger:
    """SQLite WAL run ledger enforcing state transitions, append-only events, and 0o600 artifacts."""

    def __init__(
        self,
        db_path: Path | str,
        artifact_dir: Path | str | None = None,
        *,
        create: bool = True,
    ) -> None:
        self.db_path = Path(db_path).expanduser().resolve()
        self.artifact_dir = (
            Path(artifact_dir).expanduser().resolve()
            if artifact_dir is not None
            else self.db_path.parent / "artifacts"
        )
        if not create and not self.db_path.is_file():
            raise LedgerNotFoundError(f"Ledger database does not exist: {self.db_path}")

        if create:
            _ensure_private_dir(self.db_path.parent)
            _ensure_private_dir(self.artifact_dir)

        self._lock = threading.RLock()
        try:
            self._conn = sqlite3.connect(
                str(self.db_path),
                timeout=_BUSY_TIMEOUT_MS / 1000.0,
                isolation_level=None,
                check_same_thread=False,
            )
        except sqlite3.Error as exc:
            raise LedgerError(f"Failed to open ledger database {self.db_path}: {exc}") from exc

        self._conn.row_factory = sqlite3.Row
        try:
            self._configure_pragmas()
            if create:
                self._init_schema()
                self._secure_db_files()
        except BaseException:
            self._conn.close()
            raise

    def _configure_pragmas(self) -> None:
        cur = self._conn.cursor()
        try:
            cur.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA synchronous=NORMAL")
        finally:
            cur.close()

    def _init_schema(self) -> None:
        self._conn.executescript(_SCHEMA_SQL)

    def _secure_db_files(self) -> None:
        _chmod_if_exists(self.db_path, 0o600)
        _chmod_if_exists(Path(f"{self.db_path}-wal"), 0o600)
        _chmod_if_exists(Path(f"{self.db_path}-shm"), 0o600)

    def journal_mode(self) -> str:
        """Return the active SQLite journal_mode (lowercase)."""
        with self._lock:
            row = self._conn.execute("PRAGMA journal_mode").fetchone()
            return str(row[0]).lower() if row is not None else ""

    def close(self) -> None:
        with self._lock:
            self._secure_db_files()
            self._conn.close()

    def __enter__(self) -> RunLedger:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _next_seq(self, run_id: str) -> int:
        row = self._conn.execute(
            "SELECT COALESCE(MAX(seq), 0) + 1 AS next_seq FROM events WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        return int(row["next_seq"]) if row is not None else 1

    def _insert_event_in_tx(
        self,
        run_id: str,
        stage: str,
        event_type: str,
        payload: Mapping[str, Any] | None,
        created_at: str,
    ) -> EventRecord:
        seq = self._next_seq(run_id)
        payload_dict = dict(payload) if payload is not None else {}
        payload_json = json.dumps(payload_dict, sort_keys=True)
        self._conn.execute(
            """
            INSERT INTO events (run_id, seq, stage, event_type, payload_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (run_id, seq, stage, event_type, payload_json, created_at),
        )
        return EventRecord(
            run_id=run_id,
            seq=seq,
            stage=stage,
            event_type=event_type,
            payload=payload_dict,
            created_at=created_at,
        )

    def create_run(
        self,
        *,
        run_id: str,
        repo_path: str | Path,
        ref: str,
        resolved_sha: str,
        mode: str,
        command: Sequence[str],
    ) -> RunRecord:
        """Create a new run in status CREATED with an initial audit event."""
        safe_run_id = _validate_run_id(run_id)
        now = _utc_now_iso()
        cmd_list = [str(x) for x in command]
        cmd_json = json.dumps(cmd_list)
        repo_str = str(repo_path)

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO runs (
                        run_id, repo_path, ref, resolved_sha, mode, command_json,
                        status, exit_code, timed_out, duration_ms, policy_approved,
                        patch_sha256, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 0, NULL, NULL, NULL, ?, ?)
                    """,
                    (
                        safe_run_id,
                        repo_str,
                        ref,
                        resolved_sha,
                        mode,
                        cmd_json,
                        RunStatus.CREATED.value,
                        now,
                        now,
                    ),
                )
                self._insert_event_in_tx(
                    safe_run_id,
                    stage="lifecycle",
                    event_type="run_created",
                    payload={"status": RunStatus.CREATED.value, "mode": mode, "ref": ref},
                    created_at=now,
                )
                self._conn.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                self._conn.execute("ROLLBACK")
                raise LedgerError(f"Failed to create run {safe_run_id!r}: {exc}") from exc
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

            self._secure_db_files()
            return self.get_run(safe_run_id)

    def transition_status(
        self,
        run_id: str,
        new_status: RunStatus | str,
        *,
        exit_code: int | None = None,
        timed_out: bool | None = None,
        duration_ms: int | None = None,
        policy_approved: bool | None = None,
        patch_sha256: str | None = None,
        stage: str = "lifecycle",
        event_type: str | None = None,
        payload: Mapping[str, Any] | None = None,
    ) -> RunRecord:
        """Atomically transition a run's status if allowed by VALID_TRANSITIONS."""
        safe_run_id = _validate_run_id(run_id)
        try:
            target_status = new_status if isinstance(new_status, RunStatus) else RunStatus(new_status)
        except ValueError as exc:
            raise LedgerTransitionError(f"Unknown run status: {new_status!r}") from exc

        now = _utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM runs WHERE run_id = ?",
                    (safe_run_id,),
                ).fetchone()
                if row is None:
                    raise LedgerNotFoundError(f"Run not found: {safe_run_id!r}")
                current_status = RunStatus(row["status"])
                allowed = VALID_TRANSITIONS[current_status]
                if target_status not in allowed:
                    raise LedgerTransitionError(
                        f"Invalid transition for {safe_run_id!r}: {current_status.value} -> {target_status.value}"
                    )

                next_exit_code = row["exit_code"] if exit_code is None else exit_code
                next_timed_out = row["timed_out"] if timed_out is None else int(bool(timed_out))
                next_duration_ms = row["duration_ms"] if duration_ms is None else duration_ms
                next_policy_approved = (
                    row["policy_approved"] if policy_approved is None else int(bool(policy_approved))
                )
                next_patch_sha256 = row["patch_sha256"] if patch_sha256 is None else patch_sha256

                if target_status is RunStatus.POLICY_REJECTED and next_patch_sha256 is not None:
                    raise LedgerError("POLICY_REJECTED run must not record patch_sha256.")

                self._conn.execute(
                    """
                    UPDATE runs
                    SET status = ?,
                        exit_code = ?,
                        timed_out = ?,
                        duration_ms = ?,
                        policy_approved = ?,
                        patch_sha256 = ?,
                        updated_at = ?
                    WHERE run_id = ?
                    """,
                    (
                        target_status.value,
                        next_exit_code,
                        next_timed_out,
                        next_duration_ms,
                        next_policy_approved,
                        next_patch_sha256,
                        now,
                        safe_run_id,
                    ),
                )
                evt_payload: dict[str, Any] = {
                    "from_status": current_status.value,
                    "to_status": target_status.value,
                }
                if payload:
                    evt_payload.update(payload)
                self._insert_event_in_tx(
                    safe_run_id,
                    stage=stage,
                    event_type=event_type or f"status_{target_status.value.lower()}",
                    payload=evt_payload,
                    created_at=now,
                )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

            self._secure_db_files()
            return self.get_run(safe_run_id)

    def append_event(
        self,
        run_id: str,
        stage: str,
        event_type: str,
        payload: Mapping[str, Any] | None = None,
    ) -> EventRecord:
        """Append an immutable audit event for an existing run."""
        safe_run_id = _validate_run_id(run_id)
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                exists = self._conn.execute(
                    "SELECT 1 FROM runs WHERE run_id = ?",
                    (safe_run_id,),
                ).fetchone()
                if exists is None:
                    raise LedgerNotFoundError(f"Run not found: {safe_run_id!r}")
                record = self._insert_event_in_tx(safe_run_id, stage, event_type, payload, now)
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._secure_db_files()
            return record

    def store_artifact(
        self,
        run_id: str,
        kind: str,
        filename: str,
        content: bytes | str,
    ) -> ArtifactRecord:
        """Persist a 0o600 artifact inside <artifact_dir>/<run_id> and record its SHA-256."""
        safe_run_id = _validate_run_id(run_id)
        safe_filename = _validate_artifact_filename(filename)

        with self._lock:
            row = self._conn.execute(
                "SELECT policy_approved FROM runs WHERE run_id = ?",
                (safe_run_id,),
            ).fetchone()
            if row is None:
                raise LedgerNotFoundError(f"Run not found: {safe_run_id!r}")
            if kind == "fix_patch" and row["policy_approved"] != 1:
                raise LedgerError(
                    f"Refusing to store fix_patch artifact for unapproved run {safe_run_id!r}."
                )
            if kind == "worker_result":
                try:
                    _validate_worker_result_payload(content)
                except UnicodeDecodeError as exc:
                    raise LedgerError(
                        f"worker_result artifact for run {safe_run_id!r} is not valid UTF-8."
                    ) from exc

            run_art_dir = self.artifact_dir / safe_run_id
            _ensure_private_dir(self.artifact_dir)
            target, digest, size_bytes = write_private_file(run_art_dir, safe_filename, content)
            now = _utc_now_iso()

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO artifacts (run_id, kind, path, sha256, size_bytes, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (safe_run_id, kind, str(target), digest, size_bytes, now),
                )
                self._insert_event_in_tx(
                    safe_run_id,
                    stage="artifacts",
                    event_type="artifact_stored",
                    payload={"kind": kind, "sha256": digest, "size_bytes": size_bytes},
                    created_at=now,
                )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

            self._secure_db_files()
            return ArtifactRecord(
                run_id=safe_run_id,
                kind=kind,
                path=str(target),
                sha256=digest,
                size_bytes=size_bytes,
                created_at=now,
            )

    def store_worker_result(
        self,
        run_id: str,
        worker_result: Mapping[str, Any],
        filename: str = "worker_result.json",
    ) -> ArtifactRecord:
        """Validate and canonically store a worker_result.json artifact."""
        if not isinstance(worker_result, Mapping):
            raise LedgerError("worker_result must be a mapping.")
        try:
            payload = (
                json.dumps(dict(worker_result), indent=2, sort_keys=True, allow_nan=False) + "\n"
            )
        except (TypeError, ValueError) as exc:
            raise LedgerError(f"worker_result is not strictly JSON-serializable: {exc}") from exc
        return self.store_artifact(run_id, "worker_result", filename, payload)

    def get_run(self, run_id: str) -> RunRecord:
        safe_run_id = _validate_run_id(run_id)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM runs WHERE run_id = ?",
                (safe_run_id,),
            ).fetchone()
            if row is None:
                raise LedgerNotFoundError(f"Run not found: {safe_run_id!r}")
            return _row_to_run(row)

    def list_runs(self, limit: int = 20) -> list[RunRecord]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise LedgerError(f"limit must be an integer >= 1, got {limit!r}")
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM runs ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [_row_to_run(row) for row in rows]

    def get_events(self, run_id: str) -> list[EventRecord]:
        safe_run_id = _validate_run_id(run_id)
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE run_id = ? ORDER BY seq ASC",
                (safe_run_id,),
            ).fetchall()
            return [_row_to_event(row) for row in rows]

    def get_artifacts(self, run_id: str) -> list[ArtifactRecord]:
        safe_run_id = _validate_run_id(run_id)
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM artifacts WHERE run_id = ? ORDER BY created_at ASC, kind ASC",
                (safe_run_id,),
            ).fetchall()
            return [_row_to_artifact(row) for row in rows]

    def inspect_run(self, run_id: str) -> RunInspection:
        with self._lock:
            run = self.get_run(run_id)
            events = tuple(self.get_events(run.run_id))
            artifacts = tuple(self.get_artifacts(run.run_id))
            return RunInspection(run=run, events=events, artifacts=artifacts)

    def _next_stage_seq(self, pipeline_id: str) -> int:
        row = self._conn.execute(
            "SELECT COALESCE(MAX(stage_seq), 0) + 1 AS next_seq FROM pipeline_stages WHERE pipeline_id = ?",
            (pipeline_id,),
        ).fetchone()
        return int(row["next_seq"]) if row is not None else 1

    def create_pipeline(
        self,
        *,
        pipeline_id: str,
        repo_path: str | Path,
        ref: str,
        resolved_sha: str,
        objective: str,
    ) -> PipelineRecord:
        """Create a new pipeline record in status CREATED."""
        safe_id = _validate_run_id(pipeline_id)
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO pipelines (
                        pipeline_id, repo_path, ref, resolved_sha, objective,
                        status, final_patch_run_id, final_patch_sha256, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
                    """,
                    (
                        safe_id,
                        str(repo_path),
                        ref,
                        resolved_sha,
                        objective,
                        PipelineStatus.CREATED.value,
                        now,
                        now,
                    ),
                )
                self._conn.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                self._conn.execute("ROLLBACK")
                raise LedgerError(f"Failed to create pipeline {safe_id!r}: {exc}") from exc
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._secure_db_files()
            return self.get_pipeline(safe_id)

    def transition_pipeline_status(
        self,
        pipeline_id: str,
        new_status: PipelineStatus | str,
        *,
        final_patch_run_id: str | None = None,
        final_patch_sha256: str | None = None,
    ) -> PipelineRecord:
        """Atomically transition a pipeline's status enforcing fail-closed approval rules."""
        safe_id = _validate_run_id(pipeline_id)
        try:
            target = (
                new_status if isinstance(new_status, PipelineStatus) else PipelineStatus(new_status)
            )
        except ValueError as exc:
            raise LedgerTransitionError(f"Unknown pipeline status: {new_status!r}") from exc

        if target is PipelineStatus.APPROVED:
            if not final_patch_run_id or not final_patch_sha256:
                raise LedgerError(
                    "APPROVED pipeline requires non-empty final_patch_run_id and final_patch_sha256."
                )
            _validate_run_id(final_patch_run_id)
        elif final_patch_run_id is not None or final_patch_sha256 is not None:
            raise LedgerError(
                f"Pipeline status {target.value!r} must not set final_patch_run_id or final_patch_sha256."
            )

        now = _utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM pipelines WHERE pipeline_id = ?",
                    (safe_id,),
                ).fetchone()
                if row is None:
                    raise LedgerNotFoundError(f"Pipeline not found: {safe_id!r}")
                current = PipelineStatus(row["status"])
                if target not in VALID_PIPELINE_TRANSITIONS[current]:
                    raise LedgerTransitionError(
                        f"Invalid transition for pipeline {safe_id!r}: {current.value} -> {target.value}"
                    )
                next_patch_run_id = (
                    row["final_patch_run_id"] if final_patch_run_id is None else final_patch_run_id
                )
                next_patch_sha = (
                    row["final_patch_sha256"] if final_patch_sha256 is None else final_patch_sha256
                )
                self._conn.execute(
                    """
                    UPDATE pipelines
                    SET status = ?,
                        final_patch_run_id = ?,
                        final_patch_sha256 = ?,
                        updated_at = ?
                    WHERE pipeline_id = ?
                    """,
                    (target.value, next_patch_run_id, next_patch_sha, now, safe_id),
                )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._secure_db_files()
            return self.get_pipeline(safe_id)

    def record_pipeline_stage(
        self,
        *,
        pipeline_id: str,
        stage_name: str,
        attempt: int,
        run_id: str,
        status: str,
        verdict: str | None = None,
        summary: str | None = None,
    ) -> PipelineStageRecord:
        """Append a stage row referencing an existing run_id."""
        safe_pid = _validate_run_id(pipeline_id)
        safe_rid = _validate_run_id(run_id)
        if stage_name not in VALID_PIPELINE_STAGES:
            raise LedgerError(
                f"Invalid pipeline stage_name {stage_name!r}; expected one of {sorted(VALID_PIPELINE_STAGES)}."
            )
        if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
            raise LedgerError(f"attempt must be an integer >= 1, got {attempt!r}")
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                seq = self._next_stage_seq(safe_pid)
                self._conn.execute(
                    """
                    INSERT INTO pipeline_stages (
                        pipeline_id, stage_seq, stage_name, attempt, run_id,
                        status, verdict, summary, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        safe_pid,
                        seq,
                        stage_name,
                        attempt,
                        safe_rid,
                        status,
                        verdict,
                        summary,
                        now,
                        now,
                    ),
                )
                self._conn.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                self._conn.execute("ROLLBACK")
                raise LedgerError(
                    f"Failed to record stage {stage_name!r} for pipeline {safe_pid!r}: {exc}"
                ) from exc
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._secure_db_files()
            return PipelineStageRecord(
                pipeline_id=safe_pid,
                stage_seq=seq,
                stage_name=stage_name,
                attempt=attempt,
                run_id=safe_rid,
                status=status,
                verdict=verdict,
                summary=summary,
                created_at=now,
                updated_at=now,
            )

    def update_pipeline_stage(
        self,
        pipeline_id: str,
        stage_seq: int,
        *,
        status: str,
        verdict: str | None = None,
        summary: str | None = None,
    ) -> PipelineStageRecord:
        """Update status, verdict, and summary for an existing pipeline stage."""
        safe_pid = _validate_run_id(pipeline_id)
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """
                    UPDATE pipeline_stages
                    SET status = ?,
                        verdict = ?,
                        summary = ?,
                        updated_at = ?
                    WHERE pipeline_id = ? AND stage_seq = ?
                    """,
                    (status, verdict, summary, now, safe_pid, stage_seq),
                )
                if cur.rowcount == 0:
                    raise LedgerNotFoundError(
                        f"Pipeline stage not found: {safe_pid!r} seq={stage_seq}"
                    )
                row = self._conn.execute(
                    "SELECT * FROM pipeline_stages WHERE pipeline_id = ? AND stage_seq = ?",
                    (safe_pid, stage_seq),
                ).fetchone()
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._secure_db_files()
            assert row is not None
            return _row_to_pipeline_stage(row)

    def store_pipeline_patch(self, pipeline_id: str, patch_text: str) -> tuple[Path, str, int]:
        """Persist the final approved fix.patch (0o600) under `<artifact_dir>/<pipeline_id>/`."""
        safe_pid = _validate_run_id(pipeline_id)
        with self._lock:
            pipe = self.get_pipeline(safe_pid)
            if pipe.status is not PipelineStatus.APPROVED:
                raise LedgerError(
                    f"Refusing to store final fix.patch for unapproved pipeline {safe_pid!r} ({pipe.status.value})."
                )
            data = patch_text.encode("utf-8")
            digest = hashlib.sha256(data).hexdigest()
            if digest != pipe.final_patch_sha256:
                raise LedgerError(
                    f"Final patch SHA-256 mismatch for pipeline {safe_pid!r}."
                )
            _ensure_private_dir(self.artifact_dir)
            return write_private_file(self.artifact_dir / safe_pid, "fix.patch", data)

    def get_pipeline(self, pipeline_id: str) -> PipelineRecord:
        safe_pid = _validate_run_id(pipeline_id)
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT * FROM pipelines WHERE pipeline_id = ?",
                    (safe_pid,),
                ).fetchone()
            except sqlite3.OperationalError as exc:
                if "no such table" in str(exc).lower():
                    raise LedgerNotFoundError(
                        f"Pipeline not found (schema not migrated): {safe_pid!r}"
                    ) from exc
                raise LedgerError(f"Failed to query pipeline {safe_pid!r}: {exc}") from exc
            if row is None:
                raise LedgerNotFoundError(f"Pipeline not found: {safe_pid!r}")
            return _row_to_pipeline(row)

    def list_pipelines(self, limit: int = 20) -> list[PipelineRecord]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise LedgerError(f"limit must be an integer >= 1, got {limit!r}")
        with self._lock:
            try:
                rows = self._conn.execute(
                    "SELECT * FROM pipelines ORDER BY created_at DESC, rowid DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            except sqlite3.OperationalError as exc:
                if "no such table" in str(exc).lower():
                    return []
                raise LedgerError(f"Failed to list pipelines: {exc}") from exc
            return [_row_to_pipeline(row) for row in rows]

    def get_pipeline_stages(self, pipeline_id: str) -> list[PipelineStageRecord]:
        safe_pid = _validate_run_id(pipeline_id)
        with self._lock:
            try:
                rows = self._conn.execute(
                    "SELECT * FROM pipeline_stages WHERE pipeline_id = ? ORDER BY stage_seq ASC",
                    (safe_pid,),
                ).fetchall()
            except sqlite3.OperationalError as exc:
                if "no such table" in str(exc).lower():
                    return []
                raise LedgerError(f"Failed to query pipeline stages for {safe_pid!r}: {exc}") from exc
            return [_row_to_pipeline_stage(row) for row in rows]

    def inspect_pipeline(self, pipeline_id: str) -> PipelineInspection:
        with self._lock:
            pipe = self.get_pipeline(pipeline_id)
            stages = tuple(self.get_pipeline_stages(pipe.pipeline_id))
            patch_candidate = self.artifact_dir / pipe.pipeline_id / "fix.patch"
            final_patch_path = str(patch_candidate) if patch_candidate.is_file() else None
            return PipelineInspection(
                pipeline=pipe,
                stages=stages,
                final_patch_path=final_patch_path,
            )
