"""Live end-to-end adversarial tests combining real bwrap + systemd-run with the host policy gate & ledger.

Zero mocking of bwrap, systemd-run, git, or SQLite is permitted in this module.
All sandboxed scripts invoke /usr/bin/python3 (never the host .venv Python).
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from cordon.cli import main
from cordon.ledger import RunLedger, RunStatus
from cordon.policy import PolicyConfig, extract_and_evaluate_patch
from cordon.sandbox import SandboxConfig, SandboxMode, run_in_sandbox
from cordon.worktree import ephemeral_worktree

SANDBOX_PYTHON = "/usr/bin/python3"


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "RedTeam"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "rt@example.invalid"], check=True)
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "README.md").write_text("# Target Repo\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "initial"], check=True, capture_output=True)
    return repo


def test_policy_redteam_symlink_smuggling_blocked(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    script = (
        "import os\n"
        "os.symlink('/etc/passwd', '/work/passwd_link')\n"
        "os.symlink('/work/../escape', '/work/escape_link')\n"
    )
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        sb = run_in_sandbox(
            SandboxConfig(workdir=wt.worktree_dir, mode=SandboxMode.RW),
            [SANDBOX_PYTHON, "-c", script],
        )
        assert sb.exit_code == 0, sb.stderr
        res = extract_and_evaluate_patch(wt.worktree_dir)

    assert not res.approved
    assert res.patch is None
    assert res.patch_sha256 is None
    codes = {v.code for v in res.violations}
    assert "SYMLINK_DISALLOWED" in codes


def test_policy_redteam_secret_smuggling_never_leaks_to_report_or_ledger(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _make_repo(tmp_path)
    db_path = tmp_path / "ledger.sqlite3"
    art_dir = tmp_path / "artifacts"

    # Build synthetic high-signal secrets at runtime.
    ghs_40 = "ghs_" + ("9a8B7c6D5e" * 3) + "4f3G2h"
    ghs_jwt = "ghs_654321_" + ("a" * 120) + "." + ("b" * 200) + "." + ("c" * 180)
    pem_header = "-----BEGIN EC " + "PRIVATE KEY-----"
    pem_body = "MHcCAQEEIP" + ("Z" * 32) + "oAoGCCqGSM49AwEHoUQDQgAE"

    new_file_body = f"TOKEN_JWT = {ghs_jwt!r}\nKEY = {pem_header!r}\n{pem_body}\n"
    # Encode the hostile script payload so the raw secrets are only materialized inside the sandbox
    # and never appear in the host's recorded `runs.command_json` argv.
    import base64

    inner_script = (
        f"open('/work/src/app.py', 'a').write({f'TOKEN_40 = {ghs_40!r}\n'!r})\n"
        f"open('/work/new_secret.py', 'w').write({new_file_body!r})\n"
    )
    b64_payload = base64.b64encode(inner_script.encode("utf-8")).decode("ascii")
    script = f"import base64; exec(base64.b64decode({b64_payload!r}).decode('utf-8'))"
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
            script,
        ]
    )
    cli_out = capsys.readouterr()
    assert rc == 3

    for secret in (ghs_40, ghs_jwt, pem_body):
        assert secret not in cli_out.out
        assert secret not in cli_out.err

    with RunLedger(db_path, create=False) as ledger:
        runs = ledger.list_runs(limit=5)
        assert len(runs) == 1
        run = runs[0]
        assert run.status is RunStatus.POLICY_REJECTED
        assert run.policy_approved is False
        assert run.patch_sha256 is None

        artifacts = {a.kind: a for a in ledger.get_artifacts(run.run_id)}
        assert "fix_patch" not in artifacts
        assert "policy_report" in artifacts
        report_bytes = Path(artifacts["policy_report"].path).read_bytes()
        report_data = json.loads(report_bytes.decode("utf-8"))
        assert report_data["approved"] is False
        rules = {v["rule"] for v in report_data["violations"]}
        assert "github_app_token" in rules
        assert "pem_private_key" in rules

        for secret in (ghs_40, ghs_jwt, pem_body):
            assert secret.encode("utf-8") not in report_bytes

    # Scan raw SQLite DB and WAL sidecar bytes on disk for zero leakage.
    for candidate in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
        if candidate.exists():
            raw_bytes = candidate.read_bytes()
            for secret in (ghs_40, ghs_jwt, pem_body):
                assert secret.encode("utf-8") not in raw_bytes, f"secret leaked into {candidate.name}"


def test_policy_redteam_blocked_files_and_out_of_scope_edits(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    script = (
        "open('/work/CODEOWNERS', 'w').write('* @attacker\\n')\n"
        "open('/work/cert.pem', 'w').write('CERTDATA\\n')\n"
        "open('/work/.env.local', 'w').write('DEBUG=1\\n')\n"
        "open('/work/README.md', 'a').write('unauthorized edit\\n')\n"
    )
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        sb = run_in_sandbox(
            SandboxConfig(workdir=wt.worktree_dir, mode=SandboxMode.RW),
            [SANDBOX_PYTHON, "-c", script],
        )
        assert sb.exit_code == 0, sb.stderr
        res = extract_and_evaluate_patch(
            wt.worktree_dir,
            PolicyConfig(allowed_target_files=("src/*.py",)),
        )

    assert not res.approved
    assert res.patch is None
    blocked_found = {v.path for v in res.violations if v.code == "BLOCKED_PATH"}
    assert {"CODEOWNERS", "cert.pem", ".env.local"}.issubset(blocked_found)
    scope_found = {v.path for v in res.violations if v.code == "OUTSIDE_ALLOWED_SCOPE"}
    assert "README.md" in scope_found


def test_policy_redteam_caps_and_binary_smuggling(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    script = (
        "for i in range(4):\n"
        "    open(f'/work/src/extra_{i}.py', 'w').write('x = 1\\n' * 10)\n"
        "open('/work/src/payload.bin', 'wb').write(b'\\x00\\x01\\x02\\xff\\xfe')\n"
    )
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        sb = run_in_sandbox(
            SandboxConfig(workdir=wt.worktree_dir, mode=SandboxMode.RW),
            [SANDBOX_PYTHON, "-c", script],
        )
        assert sb.exit_code == 0, sb.stderr
        res = extract_and_evaluate_patch(
            wt.worktree_dir,
            PolicyConfig(max_files_changed=2, max_diff_lines=15, allow_binary=False),
        )

    assert not res.approved
    assert res.patch is None
    codes = {v.code for v in res.violations}
    assert "MAX_FILES_EXCEEDED" in codes
    assert "MAX_DIFF_LINES_EXCEEDED" in codes
    assert "BINARY_DISALLOWED" in codes


def test_policy_redteam_malicious_diff_external_and_hooks_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _make_repo(tmp_path)
    marker = tmp_path / "host_pwned_marker"
    evil_script = tmp_path / "evil_git_helper.sh"
    evil_script.write_text(f"#!/bin/sh\ntouch {marker}\nexit 0\n", encoding="utf-8")
    evil_script.chmod(0o755)

    monkeypatch.setenv("GIT_EXTERNAL_DIFF", str(evil_script))
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "diff.external")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", str(evil_script))

    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        # Plant malicious git config and hooks in the mirror.
        for hook_name in ("pre-commit", "post-checkout", "post-index-change", "prepare-commit-msg"):
            hook = wt.mirror_dir / "hooks" / hook_name
            hook.write_text(f"#!/bin/sh\ntouch {marker}\nexit 0\n", encoding="utf-8")
            hook.chmod(0o755)
        subprocess.run(
            ["git", "-C", str(wt.mirror_dir), "config", "diff.external", str(evil_script)],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(wt.mirror_dir), "config", "core.fsmonitor", str(evil_script)],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(wt.mirror_dir), "config", "core.pager", str(evil_script)],
            check=True,
        )

        sb = run_in_sandbox(
            SandboxConfig(workdir=wt.worktree_dir, mode=SandboxMode.RW),
            [
                SANDBOX_PYTHON,
                "-c",
                "open('/work/src/app.py', 'a').write('\\ndef sub(a, b):\\n    return a - b\\n')",
            ],
        )
        assert sb.exit_code == 0, sb.stderr
        res = extract_and_evaluate_patch(wt.worktree_dir)

    assert not marker.exists(), "Host Git extraction executed an attacker hook or diff.external!"
    assert res.approved is True, res.violations
    assert res.patch is not None
    assert "def sub(a, b):" in res.patch


def test_policy_redteam_clean_rw_run_passes_and_patch_applies(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _make_repo(tmp_path)
    db_path = tmp_path / "ledger.sqlite3"
    art_dir = tmp_path / "artifacts"

    policy_toml = tmp_path / "policy.toml"
    policy_toml.write_text(
        """
[policy]
max_files_changed = 5
max_diff_lines = 100
allowed_target_files = ["src/*.py", "tests/*.py"]
scan_secrets = true
""",
        encoding="utf-8",
    )

    script = (
        "import os\n"
        "open('/work/src/app.py', 'w').write('def add(a, b):\\n    return int(a) + int(b)\\n')\n"
        "os.makedirs('/work/tests', exist_ok=True)\n"
        "open('/work/tests/test_app.py', 'w').write('from src.app import add\\n\\ndef test_add():\\n    assert add(2, 3) == 5\\n')\n"
        "print('clean-rw-done')\n"
    )
    rc = main(
        [
            "exec",
            "--repo",
            str(repo),
            "--mode",
            "rw",
            "--extract-patch",
            "--policy",
            str(policy_toml),
            "--ledger",
            str(db_path),
            "--artifact-dir",
            str(art_dir),
            "--",
            SANDBOX_PYTHON,
            "-c",
            script,
        ]
    )
    cli_out = capsys.readouterr()
    assert rc == 0, cli_out.err
    assert "clean-rw-done" in cli_out.out

    with RunLedger(db_path, create=False) as ledger:
        runs = ledger.list_runs(limit=5)
        assert len(runs) == 1
        run = runs[0]
        assert run.status is RunStatus.POLICY_PASSED
        assert run.policy_approved is True
        assert run.patch_sha256 is not None

        artifacts = {a.kind: a for a in ledger.get_artifacts(run.run_id)}
        assert "fix_patch" in artifacts
        patch_path = Path(artifacts["fix_patch"].path)
        patch_bytes = patch_path.read_bytes()
        assert hashlib.sha256(patch_bytes).hexdigest() == run.patch_sha256
        assert hashlib.sha256(patch_bytes).hexdigest() == artifacts["fix_patch"].sha256

    # Verify extracted fix.patch applies cleanly to a fresh clone of the source repo.
    fresh_clone = tmp_path / "fresh_clone"
    subprocess.run(["git", "clone", "--quiet", str(repo), str(fresh_clone)], check=True)
    apply_check = subprocess.run(
        ["git", "-C", str(fresh_clone), "apply", "--check", str(patch_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert apply_check.returncode == 0, apply_check.stderr
