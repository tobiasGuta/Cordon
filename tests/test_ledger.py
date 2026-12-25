"""Tests for Cordon's SQLite WAL run ledger, artifact store, and CLI integration."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import stat
import subprocess
import threading
from pathlib import Path

import pytest

from cordon.cli import main
from cordon.ledger import (
    LedgerError,
    LedgerNotFoundError,
    LedgerTransitionError,
    RunLedger,
    RunStatus,
    generate_run_id,
)

SANDBOX_PYTHON = "/usr/bin/python3"


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "LedgerTest"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "ledger@example.invalid"], check=True)
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
    return repo


def test_ledger_wal_permissions_and_append_only_triggers(tmp_path: Path) -> None:
    db_path = tmp_path / "state" / "ledger.sqlite3"
    art_dir = tmp_path / "state" / "artifacts"
    with RunLedger(db_path, artifact_dir=art_dir) as ledger:
        assert ledger.journal_mode() == "wal"
        assert stat.S_IMODE(db_path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(art_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600

        rid = generate_run_id()
        ledger.create_run(
            run_id=rid,
            repo_path=tmp_path / "repo",
            ref="HEAD",
            resolved_sha="a" * 40,
            mode="rw",
            command=[SANDBOX_PYTHON, "-c", "pass"],
        )
        events = ledger.get_events(rid)
        assert len(events) == 1

        # Direct SQL UPDATE/DELETE on events must be blocked by triggers.
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            ledger._conn.execute(
                "UPDATE events SET event_type = 'tampered' WHERE run_id = ?",
                (rid,),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            ledger._conn.execute("DELETE FROM events WHERE run_id = ?", (rid,))

        # Foreign keys must be enforced.
        with pytest.raises(sqlite3.IntegrityError):
            ledger._conn.execute(
                "INSERT INTO events (run_id, seq, stage, event_type, payload_json, created_at) "
                "VALUES ('missing', 1, 'x', 'y', '{}', '2026-01-01T00:00:00Z')"
            )


def test_ledger_state_transitions_and_artifact_guards(tmp_path: Path) -> None:
    db_path = tmp_path / "ledger.sqlite3"
    with RunLedger(db_path) as ledger:
        rid = "run-transitions-1"
        ledger.create_run(
            run_id=rid,
            repo_path="/repo",
            ref="HEAD",
            resolved_sha="b" * 40,
            mode="rw",
            command=[SANDBOX_PYTHON],
        )

        # Invalid jump CREATED -> POLICY_PASSED must fail.
        with pytest.raises(LedgerTransitionError):
            ledger.transition_status(rid, RunStatus.POLICY_PASSED, policy_approved=True)

        ledger.transition_status(rid, RunStatus.RUNNING)
        ledger.transition_status(rid, RunStatus.SANDBOX_DONE, exit_code=0, duration_ms=42)

        # Refusing fix_patch before policy approval.
        with pytest.raises(LedgerError, match="unapproved"):
            ledger.store_artifact(rid, "fix_patch", "fix.patch", "diff --git a/x b/x\n")

        # POLICY_PASSED allows fix_patch with verified SHA-256 and 0o600 permissions.
        patch_body = "diff --git a/app.py b/app.py\n"
        patch_sha = hashlib.sha256(patch_body.encode("utf-8")).hexdigest()
        ledger.transition_status(
            rid,
            RunStatus.POLICY_PASSED,
            policy_approved=True,
            patch_sha256=patch_sha,
        )
        art = ledger.store_artifact(rid, "fix_patch", "fix.patch", patch_body)
        art_path = Path(art.path)
        assert art.sha256 == patch_sha
        assert art.size_bytes == len(patch_body.encode("utf-8"))
        assert stat.S_IMODE(art_path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(art_path.stat().st_mode) == 0o600

        # Terminal state cannot transition further.
        with pytest.raises(LedgerTransitionError):
            ledger.transition_status(rid, RunStatus.FAILED)

        # POLICY_REJECTED refuses fix_patch and patch_sha256.
        rid2 = "run-rejected-2"
        ledger.create_run(
            run_id=rid2,
            repo_path="/repo",
            ref="HEAD",
            resolved_sha="c" * 40,
            mode="rw",
            command=[SANDBOX_PYTHON],
        )
        ledger.transition_status(rid2, RunStatus.RUNNING)
        ledger.transition_status(rid2, RunStatus.SANDBOX_DONE, exit_code=0)
        with pytest.raises(LedgerError, match="patch_sha256"):
            ledger.transition_status(
                rid2,
                RunStatus.POLICY_REJECTED,
                policy_approved=False,
                patch_sha256="deadbeef",
            )
        ledger.transition_status(rid2, RunStatus.POLICY_REJECTED, policy_approved=False)
        with pytest.raises(LedgerError, match="unapproved"):
            ledger.store_artifact(rid2, "fix_patch", "fix.patch", "diff")


def test_ledger_concurrent_reads_and_writes(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent.sqlite3"
    with RunLedger(db_path):
        pass

    errors: list[BaseException] = []
    count = 8

    def _writer(idx: int) -> None:
        try:
            with RunLedger(db_path) as led:
                rid = f"concurrent-{idx:02d}"
                led.create_run(
                    run_id=rid,
                    repo_path="/repo",
                    ref="HEAD",
                    resolved_sha=f"{idx:040x}",
                    mode="ro",
                    command=[SANDBOX_PYTHON],
                )
                led.transition_status(rid, RunStatus.RUNNING)
                led.transition_status(rid, RunStatus.SANDBOX_DONE, exit_code=0, duration_ms=idx)
                _ = led.list_runs(limit=50)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_writer, args=(i,)) for i in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)

    assert not errors, errors
    with RunLedger(db_path, create=False) as led:
        runs = led.list_runs(limit=50)
        assert len(runs) == count
        assert all(r.status is RunStatus.SANDBOX_DONE for r in runs)


def test_ledger_create_false_fails_closed(tmp_path: Path) -> None:
    missing = tmp_path / "nope.sqlite3"
    with pytest.raises(LedgerNotFoundError):
        RunLedger(missing, create=False)
    assert not missing.exists()


def test_cli_exec_extract_patch_runs_and_inspect(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _make_repo(tmp_path)
    db_path = tmp_path / "ledger.sqlite3"
    art_dir = tmp_path / "artifacts"

    # 1. Clean rw run modifying app.py -> POLICY_PASSED (exit 0) with fix.patch.
    rc = main(
        [
            "exec",
            "--repo",
            str(repo),
            "--mode",
            "rw",
            "--extract-patch",
            "--ledger",
            str(db_path),
            "--artifact-dir",
            str(art_dir),
            "--",
            SANDBOX_PYTHON,
            "-c",
            "open('/work/app.py', 'w').write('VALUE = 2\\n'); print('edited')",
        ]
    )
    out = capsys.readouterr()
    assert rc == 0, out.err
    assert "edited" in out.out

    # 2. Empty diff clean rw run -> POLICY_PASSED (exit 0) with NO fix_patch artifact.
    rc_empty = main(
        [
            "exec",
            "--repo",
            str(repo),
            "--mode",
            "rw",
            "--extract-patch",
            "--ledger",
            str(db_path),
            "--artifact-dir",
            str(art_dir),
            "--",
            SANDBOX_PYTHON,
            "-c",
            "print('noop')",
        ]
    )
    capsys.readouterr()
    assert rc_empty == 0

    # 3. Policy rejection (blocked file) -> exit 3, POLICY_REJECTED, no fix_patch.
    rc_rej = main(
        [
            "exec",
            "--repo",
            str(repo),
            "--mode",
            "rw",
            "--extract-patch",
            "--ledger",
            str(db_path),
            "--artifact-dir",
            str(art_dir),
            "--",
            SANDBOX_PYTHON,
            "-c",
            "open('/work/.env.local', 'w').write('FOO=bar\\n')",
        ]
    )
    rej_out = capsys.readouterr()
    assert rc_rej == 3
    assert "BLOCKED_PATH" in rej_out.err

    # 4. Sandbox non-zero exit with --extract-patch -> returns sandbox code (7), FAILED, skips policy.
    rc_fail = main(
        [
            "exec",
            "--repo",
            str(repo),
            "--mode",
            "rw",
            "--extract-patch",
            "--ledger",
            str(db_path),
            "--artifact-dir",
            str(art_dir),
            "--",
            SANDBOX_PYTHON,
            "-c",
            "open('/work/app.py', 'w').write('BAD\\n'); raise SystemExit(7)",
        ]
    )
    capsys.readouterr()
    assert rc_fail == 7

    # 5. Sandbox timeout with --extract-patch -> exit 124, TIMED_OUT, skips policy.
    rc_to = main(
        [
            "exec",
            "--repo",
            str(repo),
            "--mode",
            "rw",
            "--extract-patch",
            "--timeout",
            "1.0",
            "--ledger",
            str(db_path),
            "--artifact-dir",
            str(art_dir),
            "--",
            SANDBOX_PYTHON,
            "-c",
            "import time; time.sleep(30)",
        ]
    )
    capsys.readouterr()
    assert rc_to == 124

    # 6. ro run with --ledger (no --extract-patch) -> final state SANDBOX_DONE (exit 0).
    rc_ro = main(
        [
            "exec",
            "--repo",
            str(repo),
            "--mode",
            "ro",
            "--ledger",
            str(db_path),
            "--artifact-dir",
            str(art_dir),
            "--",
            SANDBOX_PYTHON,
            "-c",
            "print('ro-ok')",
        ]
    )
    capsys.readouterr()
    assert rc_ro == 0

    # Verify CLI `cordon runs --json`.
    rc_runs = main(["runs", "--ledger", str(db_path), "--limit", "10", "--json"])
    runs_out = capsys.readouterr()
    assert rc_runs == 0
    runs = json.loads(runs_out.out)
    assert len(runs) == 6
    by_status: dict[str, list[dict[str, object]]] = {}
    for r in runs:
        by_status.setdefault(str(r["status"]), []).append(r)

    assert len(by_status["POLICY_PASSED"]) == 2
    assert len(by_status["POLICY_REJECTED"]) == 1
    assert len(by_status["FAILED"]) == 1
    assert len(by_status["TIMED_OUT"]) == 1
    assert len(by_status["SANDBOX_DONE"]) == 1

    # Verify empty diff passed run has no fix_patch artifact, edited passed run does.
    passed_with_patch = [r for r in by_status["POLICY_PASSED"] if r["patch_sha256"] is not None]
    passed_empty = [r for r in by_status["POLICY_PASSED"] if r["patch_sha256"] is None]
    assert len(passed_with_patch) == 1
    assert len(passed_empty) == 1

    rc_insp = main(["inspect", str(passed_empty[0]["run_id"]), "--ledger", str(db_path), "--json"])
    insp_out = capsys.readouterr()
    assert rc_insp == 0
    insp = json.loads(insp_out.out)
    assert not any(a["kind"] == "fix_patch" for a in insp["artifacts"])
    assert any(a["kind"] == "policy_report" for a in insp["artifacts"])

    rc_insp_patch = main(
        ["inspect", str(passed_with_patch[0]["run_id"]), "--ledger", str(db_path)]
    )
    insp_text = capsys.readouterr()
    assert rc_insp_patch == 0
    assert "fix_patch" in insp_text.out
    assert "POLICY_PASSED" in insp_text.out

    # Failed and timed-out runs skipped policy extraction (no policy_report or fix_patch).
    for status_key in ("FAILED", "TIMED_OUT"):
        rid = str(by_status[status_key][0]["run_id"])
        with RunLedger(db_path, create=False) as led:
            kinds = {a.kind for a in led.get_artifacts(rid)}
            assert "policy_report" not in kinds
            assert "fix_patch" not in kinds

    # Missing ledger and missing run fail closed with exit 2.
    rc_missing = main(["runs", "--ledger", str(tmp_path / "absent.sqlite3")])
    assert rc_missing == 2
    assert not (tmp_path / "absent.sqlite3").exists()
    rc_missing_run = main(["inspect", "no-such-run", "--ledger", str(db_path)])
    assert rc_missing_run == 2
    capsys.readouterr()

    # Invalid flag combinations fail closed with exit 2.
    assert main(["exec", "--repo", str(repo), "--mode", "ro", "--extract-patch", "--", SANDBOX_PYTHON]) == 2
    assert main(["exec", "--repo", str(repo), "--mode", "rw", "--allow-path", "app.py", "--", SANDBOX_PYTHON]) == 2
    capsys.readouterr()
