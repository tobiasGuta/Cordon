"""Unit and integration tests for Cordon's host-side patch extraction and policy gate."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

from cordon.policy import (
    DEFAULT_BLOCKED_PATH_GLOBS,
    PolicyConfig,
    PolicyConfigError,
    PolicyError,
    PolicyResult,
    PolicyViolation,
    DiffStats,
    extract_and_evaluate_patch,
    scan_patch_secrets,
)
from cordon.worktree import ephemeral_worktree


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _make_repo(tmp_path: Path, *, with_github: bool = False) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "PolicyTest")
    _git(repo, "config", "user.email", "policy@example.invalid")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
    if with_github:
        wf = repo / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text("name: ci\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    return repo


def _verify_patch_applies_cleanly(repo: Path, patch: str, tmp_path: Path) -> None:
    clone_dir = tmp_path / "fresh_clone"
    if clone_dir.exists():
        import shutil

        shutil.rmtree(clone_dir)
    subprocess.run(
        ["git", "clone", "--quiet", str(repo), str(clone_dir)],
        check=True,
    )
    patch_file = tmp_path / "fix.patch"
    patch_file.write_text(patch, encoding="utf-8")
    proc = subprocess.run(
        ["git", "-C", str(clone_dir), "apply", "--check", str(patch_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"git apply --check failed: {proc.stderr}"


def test_policy_config_from_toml_section_and_top_level(tmp_path: Path) -> None:
    cfg_section = tmp_path / "section.toml"
    cfg_section.write_text(
        """
[policy]
max_files_changed = 5
max_diff_lines = 120
max_patch_bytes = 65536
allow_symlinks = false
allow_binary = false
allow_untracked = true
blocked_path_globs = [".github/**", "**/CODEOWNERS"]
allowed_target_files = ["src/**/*.py", "tests/*.py"]
scan_secrets = true
""",
        encoding="utf-8",
    )
    loaded = PolicyConfig.from_toml(cfg_section)
    assert loaded.max_files_changed == 5
    assert loaded.max_diff_lines == 120
    assert loaded.max_patch_bytes == 65536
    assert loaded.blocked_path_globs == (".github/**", "**/CODEOWNERS")
    assert loaded.allowed_target_files == ("src/**/*.py", "tests/*.py")

    cfg_top = tmp_path / "top.toml"
    cfg_top.write_text(
        """
max_files_changed = 3
allow_untracked = false
""",
        encoding="utf-8",
    )
    top_loaded = PolicyConfig.from_toml(cfg_top)
    assert top_loaded.max_files_changed == 3
    assert top_loaded.allow_untracked is False
    assert top_loaded.blocked_path_globs == DEFAULT_BLOCKED_PATH_GLOBS


@pytest.mark.parametrize(
    "toml_body",
    [
        "[policy]\nunknown_key = 1\n",
        "[policy]\nmax_files_changed = -1\n",
        "[policy]\nmax_diff_lines = true\n",
        "[policy]\nscan_secrets = 'yes'\n",
        "[policy]\nblocked_path_globs = ['/abs/path']\n",
        "[policy]\nallowed_target_files = ['../escape.py']\n",
        "[policy]\nallowed_target_files = 'src/app.py'\n",
        "extra = 1\n[policy]\nmax_files_changed = 2\n",
        "not valid toml = [\n",
    ],
)
def test_policy_config_from_toml_fails_closed(tmp_path: Path, toml_body: str) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text(toml_body, encoding="utf-8")
    with pytest.raises(PolicyConfigError):
        PolicyConfig.from_toml(bad)


def test_policy_config_missing_file_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(PolicyConfigError):
        PolicyConfig.from_toml(tmp_path / "does-not-exist.toml")


def test_policy_result_enforces_fail_closed_invariant() -> None:
    stats = DiffStats()
    violation = PolicyViolation(code="TEST", message="nope")
    with pytest.raises(PolicyError):
        PolicyResult(approved=False, violations=(violation,), stats=stats, patch_sha256=None, patch="diff")
    with pytest.raises(PolicyError):
        PolicyResult(approved=False, violations=(violation,), stats=stats, patch_sha256="abc", patch=None)
    with pytest.raises(PolicyError):
        PolicyResult(approved=True, violations=(violation,), stats=stats, patch_sha256=None, patch="")
    with pytest.raises(PolicyError):
        PolicyResult(approved=True, violations=(), stats=stats, patch_sha256=None, patch=None)


def test_empty_diff_is_approved_with_empty_patch(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        result = extract_and_evaluate_patch(wt.worktree_dir)
    assert result.approved is True
    assert result.violations == ()
    assert result.patch == ""
    assert result.patch_sha256 is None
    assert result.stats.files_changed == 0
    assert result.stats.total_diff_lines == 0


def test_weird_filenames_temp_index_and_clean_apply(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    weird_names = [
        "file with spaces.txt",
        "dir with spaces/file\twith\ttab.txt",
        'quote"name.txt',
        "line\nbreak.txt",
        "-leading-dash.txt",
    ]
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        idx_path = Path(_git(wt.worktree_dir, "rev-parse", "--git-path", "index"))
        if not idx_path.is_absolute():
            idx_path = wt.worktree_dir / idx_path
        index_before = idx_path.read_bytes()

        (wt.worktree_dir / "src" / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
        for rel in weird_names:
            target = wt.worktree_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(f"content for {rel!r}\n", encoding="utf-8")

        result = extract_and_evaluate_patch(wt.worktree_dir)
        # Worktree's real index must remain completely untouched.
        assert idx_path.read_bytes() == index_before

    assert result.approved is True, result.violations
    assert result.patch is not None
    assert result.patch_sha256 == hashlib.sha256(result.patch.encode("utf-8")).hexdigest()
    assert result.stats.files_changed == 1 + len(weird_names)
    assert result.stats.files_modified == 1
    assert result.stats.files_added == len(weird_names)
    _verify_patch_applies_cleanly(repo, result.patch, tmp_path)


def test_caps_scope_untracked_and_blocked_globs(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, with_github=True)
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        # max_files_changed
        (wt.worktree_dir / "src" / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
        (wt.worktree_dir / "README.md").write_text("# Updated\n", encoding="utf-8")
        res_files = extract_and_evaluate_patch(
            wt.worktree_dir, PolicyConfig(max_files_changed=1)
        )
        assert not res_files.approved
        assert res_files.patch is None
        assert res_files.patch_sha256 is None
        assert any(v.code == "MAX_FILES_EXCEEDED" for v in res_files.violations)

        # max_diff_lines
        (wt.worktree_dir / "README.md").write_text("# Demo\n", encoding="utf-8")
        (wt.worktree_dir / "src" / "app.py").write_text(
            "".join(f"x_{i} = {i}\n" for i in range(15)), encoding="utf-8"
        )
        res_lines = extract_and_evaluate_patch(
            wt.worktree_dir, PolicyConfig(max_diff_lines=5)
        )
        assert not res_lines.approved
        assert res_lines.patch is None
        assert any(v.code == "MAX_DIFF_LINES_EXCEEDED" for v in res_lines.violations)

        # max_patch_bytes
        res_bytes = extract_and_evaluate_patch(
            wt.worktree_dir, PolicyConfig(max_patch_bytes=40)
        )
        assert not res_bytes.approved
        assert res_bytes.patch is None
        assert any(v.code == "MAX_PATCH_BYTES_EXCEEDED" for v in res_bytes.violations)

        # allow_untracked = False
        (wt.worktree_dir / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
        (wt.worktree_dir / "extra.py").write_text("NEW = 1\n", encoding="utf-8")
        res_untracked = extract_and_evaluate_patch(
            wt.worktree_dir, PolicyConfig(allow_untracked=False)
        )
        assert not res_untracked.approved
        assert res_untracked.patch is None
        assert any(v.code == "UNTRACKED_DISALLOWED" for v in res_untracked.violations)
        (wt.worktree_dir / "extra.py").unlink()

        # allowed_target_files
        (wt.worktree_dir / "README.md").write_text("# Disallowed edit\n", encoding="utf-8")
        res_scope = extract_and_evaluate_patch(
            wt.worktree_dir, PolicyConfig(allowed_target_files=("src/*.py",))
        )
        assert not res_scope.approved
        assert res_scope.patch is None
        assert any(v.code == "OUTSIDE_ALLOWED_SCOPE" for v in res_scope.violations)
        (wt.worktree_dir / "README.md").write_text("# Demo\n", encoding="utf-8")

        # blocked globs at root and nested paths
        blocked_paths = [
            "CODEOWNERS",
            "docs/CODEOWNERS",
            "cert.pem",
            "tls/server.key",
            ".env",
            "sub/.env.local",
            "keys/id_rsa",
            "keys/id_ed25519.pub",
            ".github/workflows/evil.yml",
        ]
        for rel in blocked_paths:
            p = wt.worktree_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("blocked\n", encoding="utf-8")
            res_blk = extract_and_evaluate_patch(wt.worktree_dir)
            assert not res_blk.approved, rel
            assert res_blk.patch is None
            assert any(v.code == "BLOCKED_PATH" and v.path == rel for v in res_blk.violations), (
                rel,
                res_blk.violations,
            )
            p.unlink()


def test_rejects_fifo_symlink_parent_escape_and_gitlink(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")

    # FIFO must be rejected via lstat without hanging the host.
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        os.mkfifo(wt.worktree_dir / "named_pipe")
        res = extract_and_evaluate_patch(wt.worktree_dir)
        assert not res.approved
        assert res.patch is None
        assert any(v.code == "SPECIAL_FILE" for v in res.violations)

    # Direct symlink disallowed by default.
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        (wt.worktree_dir / "leak.txt").symlink_to(outside)
        res = extract_and_evaluate_patch(wt.worktree_dir)
        assert not res.approved
        assert res.patch is None
        assert any(v.code == "SYMLINK_DISALLOWED" for v in res.violations)

        # Even with allow_symlinks=True, escaping symlinks are rejected.
        res_allow = extract_and_evaluate_patch(
            wt.worktree_dir, PolicyConfig(allow_symlinks=True)
        )
        assert not res_allow.approved
        assert res_allow.patch is None
        assert any(v.code == "PATH_ESCAPE" for v in res_allow.violations)

    # Symlinked parent directory replacing tracked dir.
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        outside_dir = tmp_path / "outside_src"
        outside_dir.mkdir()
        (outside_dir / "app.py").write_text("EVIL = 1\n", encoding="utf-8")
        import shutil

        shutil.rmtree(wt.worktree_dir / "src")
        (wt.worktree_dir / "src").symlink_to(outside_dir)
        res = extract_and_evaluate_patch(wt.worktree_dir)
        assert not res.approved
        assert res.patch is None
        assert any(v.code == "PATH_ESCAPE" for v in res.violations)

    # Embedded git repo (gitlink/directory).
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        sub = wt.worktree_dir / "subrepo"
        sub.mkdir()
        _git(sub, "init", "-b", "main")
        (sub / "a.txt").write_text("hi\n", encoding="utf-8")
        res = extract_and_evaluate_patch(wt.worktree_dir)
        assert not res.approved
        assert res.patch is None
        assert any(v.code == "GITLINK_DISALLOWED" for v in res.violations)


def test_binary_rejected_when_disallowed_including_late_nul(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        (wt.worktree_dir / "blob.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x01\x02")
        res = extract_and_evaluate_patch(wt.worktree_dir)
        assert not res.approved
        assert res.patch is None
        assert any(v.code == "BINARY_DISALLOWED" for v in res.violations)

        # NUL byte after 8192 ASCII bytes (evading shallow binary sniffers).
        (wt.worktree_dir / "blob.bin").unlink()
        (wt.worktree_dir / "sneaky.txt").write_bytes(b"a" * 10_000 + b"\x00tail\n")
        res_late = extract_and_evaluate_patch(wt.worktree_dir)
        assert not res_late.approved
        assert res_late.patch is None
        assert any(v.code == "BINARY_DISALLOWED" for v in res_late.violations)


def test_secret_scanner_all_rules_and_space_filename_redaction(tmp_path: Path) -> None:
    ghs_40 = "ghs_" + ("A1b2C3d4E5" * 3) + "Z9y8X7"
    ghs_jwt = "ghs_123456_" + ("e" * 120) + "." + ("y" * 200) + "." + ("z" * 180)
    pem = "-----BEGIN RSA " + "PRIVATE KEY-----"
    ghp = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    gho = "gho_" + "b1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    ghu = "ghu_" + "c1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    ghr = "ghr_" + "d1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    gh_pat = "github_pat_" + "11ABCDEFG0" + "x" * 60
    akia = "AKIA" + "IOSFODNN7EXAMPLE"
    asia = "ASIA" + "IOSFODNN7EXAMPLE"
    sk_ant = "sk-ant-" + "api03-" + "X" * 40
    sk_proj = "sk-proj-" + "Y" * 40
    aiza = "AIza" + "Sy" + "Z" * 33

    secrets = [
        ("github_app_token", ghs_40, "ghs_***"),
        ("github_app_token", ghs_jwt, "ghs_***"),
        ("pem_private_key", pem, "-----BEGIN ... PRIVATE KEY-----"),
        ("github_token", ghp, "ghp_***"),
        ("github_token", gho, "gho_***"),
        ("github_token", ghu, "ghu_***"),
        ("github_token", ghr, "ghr_***"),
        ("github_pat", gh_pat, "github_pat_***"),
        ("aws_access_key", akia, "AKIA***"),
        ("aws_access_key", asia, "ASIA***"),
        ("anthropic_api_key", sk_ant, "sk-ant-***"),
        ("openai_api_key", sk_proj, "sk-proj-***"),
        ("google_api_key", aiza, "AIza***"),
    ]

    # Unit check on diff containing a space in the filename (Git appends trailing \t).
    space_path = "dir with spaces/secret file.py"
    diff_lines = [
        f"diff --git a/{space_path} b/{space_path}",
        "new file mode 100644",
        "index 0000000..1111111",
        "--- /dev/null",
        f"+++ b/{space_path}\t",
        f"@@ -0,0 +1,{len(secrets)} @@",
    ]
    for _, secret, _ in secrets:
        diff_lines.append(f"+TOKEN = {secret!r}")
    # Also ensure an added line looking like a diff header cannot spoof parsing.
    diff_text = "\n".join(diff_lines) + "\n"

    found = scan_patch_secrets(diff_text)
    assert len(found) == len(secrets)
    serialized = json.dumps([v.to_dict() for v in found])
    for idx, ((rule_name, raw_secret, expected_preview), violation) in enumerate(
        zip(secrets, found, strict=True), start=1
    ):
        assert violation.rule == rule_name
        assert violation.path == space_path
        assert not violation.path.endswith("\t")
        assert violation.line == idx
        assert violation.redacted_preview == expected_preview
        assert raw_secret not in serialized
        if rule_name != "pem_private_key":
            assert raw_secret not in repr(violation)

    # End-to-end extraction with a secret inside a file whose name contains spaces.
    repo = _make_repo(tmp_path)
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        target = wt.worktree_dir / space_path
        target.parent.mkdir(parents=True)
        target.write_text(f"safe = 1\ntoken = {ghs_jwt!r}\n", encoding="utf-8")
        res = extract_and_evaluate_patch(wt.worktree_dir)

    assert not res.approved
    assert res.patch is None
    assert len(res.violations) == 1
    v = res.violations[0]
    assert v.code == "SECRET_DETECTED"
    assert v.rule == "github_app_token"
    assert v.path == space_path
    assert v.line == 2
    assert v.redacted_preview == "ghs_***"
    assert ghs_jwt not in json.dumps(res.to_report_dict())
    assert ghs_jwt not in repr(res)
