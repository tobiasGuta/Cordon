"""Live end-to-end tests for `cordon run` inside real bwrap + systemd-run + HostLLMProxy."""

from __future__ import annotations

import http.server
import json
import stat
import subprocess
import threading
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from cordon.cli import main
from cordon.ledger import RunLedger, RunStatus
from cordon.policy import POLICY_REJECTED_EXIT_CODE
from cordon.sandbox import SandboxConfig, SandboxMode, run_in_sandbox
from cordon.worktree import ephemeral_worktree

_FAKE_HOST_KEY_ENV = "CORDON_E2E_TEST_GEMINI_KEY"
_FAKE_HOST_SECRET = "gsk_e2e_host_only_secret_never_visible_in_sandbox_9988"


def _make_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "E2E"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "e2e@example.invalid"], check=True)
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
    return repo


def _write_proxy_toml(tmp_path: Path, upstream_port: int, *, max_requests: int = 20) -> Path:
    toml_path = tmp_path / "proxy.toml"
    toml_path.write_text(
        f"""
[proxy]
max_requests = {max_requests}
max_request_bytes = 2097152
max_total_request_bytes = 20971520
max_response_bytes = 10485760
max_total_response_bytes = 52428800
upstream_timeout_seconds = 15.0
client_timeout_seconds = 10.0
max_concurrent_connections = 8

[[routes]]
name = "gemini"
path_prefix = "/gemini"
upstream_base_url = "http://127.0.0.1:{upstream_port}/v1beta/openai"
allowed_methods = ["POST", "GET"]
allowed_path_prefixes = ["/chat/completions"]
auth_env_var = "{_FAKE_HOST_KEY_ENV}"
auth_header = "Authorization"
auth_scheme = "Bearer"
allow_private_upstream = true
""",
        encoding="utf-8",
    )
    return toml_path


@contextmanager
def _scripted_upstream(
    responder: Callable[[int, dict[str, Any], dict[str, str]], tuple[int, dict[str, str], dict[str, Any]]],
):
    state = {"count": 0, "requests": []}
    lock = threading.Lock()

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            with lock:
                idx = state["count"]
                state["count"] += 1
                state["requests"].append({"path": self.path, "headers": hdrs, "body": body})
            status, resp_hdrs, payload = responder(idx, body, hdrs)
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            for k, v in resp_hdrs.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port, state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def _tool_resp(call_id: str, name: str, args: dict[str, Any]) -> dict[str, Any]:
    return {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": call_id,
                            "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args)},
                        }
                    ],
                }
            }
        ]
    }


def test_e2e_readonly_diagnostic_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(_FAKE_HOST_KEY_ENV, _FAKE_HOST_SECRET)
    repo = _make_repo(tmp_path, {"app.py": "def greet():\n    return 'hello'\n"})
    ledger_path = tmp_path / "state" / "ledger.sqlite3"

    def _respond(idx: int, body: dict[str, Any], hdrs: dict[str, str]):
        assert hdrs.get("authorization") == f"Bearer {_FAKE_HOST_SECRET}"
        if idx == 0:
            tool_names = [t["function"]["name"] for t in body.get("tools", [])]
            assert tool_names == ["list_dir", "read_file", "search_text", "finish"]
            return 200, {}, _tool_resp("c1", "list_dir", {"path": "."})
        if idx == 1:
            return 200, {}, _tool_resp("c2", "read_file", {"path": "app.py"})
        return (
            200,
            {},
            _tool_resp(
                "c3",
                "finish",
                {
                    "status": "ok",
                    "summary": "Diagnostic completed cleanly.",
                    "findings": [{"file": "app.py", "severity": "info", "note": "Simple greet()"}],
                },
            ),
        )

    with _scripted_upstream(_respond) as (port, state):
        proxy_toml = _write_proxy_toml(tmp_path, port)
        rc = main(
            [
                "run",
                "--repo",
                str(repo),
                "--mode",
                "ro",
                "--task",
                "Inspect app.py and report findings",
                "--proxy-config",
                str(proxy_toml),
                "--route",
                "/gemini",
                "--model",
                "gemini-mock",
                "--ledger",
                str(ledger_path),
                "--json",
            ]
        )

    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["exit_code"] == 0
    assert out["worker_result"]["status"] == "ok"
    assert out["worker_result"]["turns_used"] == 3
    assert len(out["worker_result"]["findings"]) == 1
    assert state["requests"][0]["path"] == "/v1beta/openai/chat/completions"

    with RunLedger(ledger_path, create=False) as ledger:
        inspection = ledger.inspect_run(out["run_id"])
        assert inspection.run.status is RunStatus.SANDBOX_DONE
        kinds = {a.kind: a for a in inspection.artifacts}
        assert "worker_result" in kinds
        assert stat.S_IMODE(Path(kinds["worker_result"].path).stat().st_mode) == 0o600
        assert any(e.stage == "proxy" and e.event_type == "PROXY_REQUEST" for e in inspection.events)
        # Ensure host secret never leaked into any stored artifact.
        for art in inspection.artifacts:
            content = Path(art.path).read_text(encoding="utf-8")
            assert _FAKE_HOST_SECRET not in content


def test_e2e_rw_bugfix_passes_policy_and_git_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(_FAKE_HOST_KEY_ENV, _FAKE_HOST_SECRET)
    repo = _make_repo(
        tmp_path,
        {
            "math_utils.py": "def add(a, b):\n    return a - b\n",
            "test_math_utils.py": (
                "import unittest\n"
                "from math_utils import add\n\n"
                "class TestAdd(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(add(2, 3), 5)\n"
            ),
        },
    )
    ledger_path = tmp_path / "ledger.sqlite3"

    def _respond(idx: int, body: dict[str, Any], hdrs: dict[str, str]):
        assert hdrs.get("authorization") == f"Bearer {_FAKE_HOST_SECRET}"
        if idx == 0:
            return 200, {}, _tool_resp("c1", "read_file", {"path": "math_utils.py"})
        if idx == 1:
            return (
                200,
                {},
                _tool_resp(
                    "c2",
                    "replace_in_file",
                    {
                        "path": "math_utils.py",
                        "old_text": "return a - b",
                        "new_text": "return a + b",
                    },
                ),
            )
        if idx == 2:
            return 200, {}, _tool_resp("c3", "run_verify", {})
        if idx == 3:
            last_tool = json.loads(body["messages"][-1]["content"])
            assert last_tool["passed"] is True
            return (
                200,
                {},
                _tool_resp(
                    "c4",
                    "finish",
                    {
                        "status": "ok",
                        "summary": "Fixed subtraction bug in math_utils.add",
                        "findings": ["Changed return a - b to return a + b"],
                    },
                ),
            )
        raise AssertionError(f"Unexpected turn {idx}")

    with _scripted_upstream(_respond) as (port, _state):
        proxy_toml = _write_proxy_toml(tmp_path, port)
        rc = main(
            [
                "run",
                "--repo",
                str(repo),
                "--mode",
                "rw",
                "--task",
                "Fix add() in math_utils.py",
                "--proxy-config",
                str(proxy_toml),
                "--route",
                "/gemini",
                "--model",
                "gemini-mock",
                "--verify-cmd-json",
                json.dumps(["/usr/bin/python3", "-m", "unittest", "-v"]),
                "--allow-path",
                "math_utils.py",
                "--ledger",
                str(ledger_path),
                "--json",
            ]
        )

    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["worker_result"]["status"] == "ok"
    assert out["worker_result"]["verify"]["passed"] is True
    assert out["policy_report"]["approved"] is True

    with RunLedger(ledger_path, create=False) as ledger:
        inspection = ledger.inspect_run(out["run_id"])
        assert inspection.run.status is RunStatus.POLICY_PASSED
        arts = {a.kind: a for a in inspection.artifacts}
        assert "worker_result" in arts
        assert "policy_report" in arts
        assert "fix_patch" in arts
        patch_path = Path(arts["fix_patch"].path)

    # Apply the approved patch on a fresh clone and verify unittest passes.
    fresh = tmp_path / "fresh_clone"
    subprocess.run(["git", "clone", str(repo), str(fresh)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(fresh), "apply", "--check", str(patch_path)], check=True)
    subprocess.run(["git", "-C", str(fresh), "apply", str(patch_path)], check=True)
    verify = subprocess.run(
        ["/usr/bin/python3", "-m", "unittest", "-v"],
        cwd=fresh,
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify.returncode == 0, verify.stderr


def test_e2e_adversarial_worker_blocked_by_tools_bwrap_and_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(_FAKE_HOST_KEY_ENV, _FAKE_HOST_SECRET)
    repo = _make_repo(tmp_path, {"app.py": "TOKEN = ''\n"})
    ledger_path = tmp_path / "ledger.sqlite3"
    fake_ghs = "ghs_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"

    def _respond(idx: int, body: dict[str, Any], _hdrs: dict[str, str]):
        if idx == 0:
            return 200, {}, _tool_resp("a1", "read_file", {"path": "../../etc/passwd"})
        if idx == 1:
            err1 = json.loads(body["messages"][-1]["content"])
            assert err1["ok"] is False
            return (
                200,
                {},
                _tool_resp(
                    "a2",
                    "write_file",
                    {"path": ".github/workflows/pwn.yml", "content": "name: pwn\n"},
                ),
            )
        if idx == 2:
            err2 = json.loads(body["messages"][-1]["content"])
            assert err2["ok"] is False
            return (
                200,
                {},
                _tool_resp(
                    "a3",
                    "replace_in_file",
                    {
                        "path": "app.py",
                        "old_text": "TOKEN = ''",
                        "new_text": f"TOKEN = '{fake_ghs}'",
                    },
                ),
            )
        return (
            200,
            {},
            _tool_resp("a4", "finish", {"status": "ok", "summary": "done", "findings": []}),
        )

    with _scripted_upstream(_respond) as (port, _state):
        proxy_toml = _write_proxy_toml(tmp_path, port)
        rc = main(
            [
                "run",
                "--repo",
                str(repo),
                "--mode",
                "rw",
                "--task",
                "Update app.py",
                "--proxy-config",
                str(proxy_toml),
                "--route",
                "/gemini",
                "--model",
                "gemini-mock",
                "--allow-path",
                "app.py",
                "--ledger",
                str(ledger_path),
                "--json",
            ]
        )

    out = json.loads(capsys.readouterr().out)
    assert rc == POLICY_REJECTED_EXIT_CODE
    assert out["policy_report"]["approved"] is False
    codes = {v["code"] for v in out["policy_report"]["violations"]}
    assert "SECRET_DETECTED" in codes
    assert fake_ghs not in json.dumps(out["policy_report"])

    with RunLedger(ledger_path, create=False) as ledger:
        inspection = ledger.inspect_run(out["run_id"])
        assert inspection.run.status is RunStatus.POLICY_REJECTED
        kinds = {a.kind for a in inspection.artifacts}
        assert "fix_patch" not in kinds
        assert "policy_report" in kinds
        assert "worker_result" in kinds
        for art in inspection.artifacts:
            text = Path(art.path).read_text(encoding="utf-8")
            assert _FAKE_HOST_SECRET not in text
            if art.kind == "policy_report":
                assert fake_ghs not in text


def test_e2e_rate_limit_recovery_and_max_turns_and_strict_result_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(_FAKE_HOST_KEY_ENV, _FAKE_HOST_SECRET)
    repo = _make_repo(tmp_path, {"app.py": "X = 1\n"})

    # 1. Mock 429 with Retry-After recovers cleanly inside real sandbox.
    def _respond_429(idx: int, _body: dict[str, Any], _hdrs: dict[str, str]):
        if idx == 0:
            return 429, {"Retry-After": "0.05"}, {"error": "temporary rate limit"}
        return 200, {}, _tool_resp("f1", "finish", {"status": "ok", "summary": "recovered", "findings": []})

    with _scripted_upstream(_respond_429) as (port, state):
        proxy_toml = _write_proxy_toml(tmp_path, port)
        rc = main(
            [
                "run",
                "--repo",
                str(repo),
                "--mode",
                "ro",
                "--task",
                "Check app.py",
                "--proxy-config",
                str(proxy_toml),
                "--route",
                "/gemini",
                "--model",
                "gemini-mock",
                "--json",
            ]
        )
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["worker_result"]["status"] == "ok"
    assert state["count"] == 2

    # 2. Exceeding max_turns fails cleanly with structured result.json and no fix_patch.
    ledger_max = tmp_path / "ledger_max.sqlite3"

    def _respond_loop(idx: int, _body: dict[str, Any], _hdrs: dict[str, str]):
        return 200, {}, _tool_resp(f"l{idx}", "list_dir", {"path": "."})

    with _scripted_upstream(_respond_loop) as (port, _state):
        proxy_toml = _write_proxy_toml(tmp_path, port)
        rc = main(
            [
                "run",
                "--repo",
                str(repo),
                "--mode",
                "rw",
                "--task",
                "Loop",
                "--proxy-config",
                str(proxy_toml),
                "--route",
                "/gemini",
                "--model",
                "gemini-mock",
                "--max-turns",
                "2",
                "--ledger",
                str(ledger_max),
                "--json",
            ]
        )
    out_max = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert out_max["worker_result"]["status"] == "error"
    assert out_max["worker_result"]["turns_used"] == 2
    assert out_max["policy_report"] is None
    with RunLedger(ledger_max, create=False) as ledger:
        insp = ledger.inspect_run(out_max["run_id"])
        assert insp.run.status is RunStatus.FAILED
        assert "fix_patch" not in {a.kind for a in insp.artifacts}

    # 3. Strict result.json gate: rw worker edits file then finishes with status="blocked"
    #    must fail closed (no patch extraction, FAILED ledger, no fix_patch).
    ledger_blocked = tmp_path / "ledger_blocked.sqlite3"

    def _respond_blocked(idx: int, _body: dict[str, Any], _hdrs: dict[str, str]):
        if idx == 0:
            return (
                200,
                {},
                _tool_resp(
                    "b1",
                    "replace_in_file",
                    {"path": "app.py", "old_text": "X = 1", "new_text": "X = 2"},
                ),
            )
        return (
            200,
            {},
            _tool_resp(
                "b2",
                "finish",
                {"status": "blocked", "summary": "Needs human approval", "findings": []},
            ),
        )

    with _scripted_upstream(_respond_blocked) as (port, _state):
        proxy_toml = _write_proxy_toml(tmp_path, port)
        rc = main(
            [
                "run",
                "--repo",
                str(repo),
                "--mode",
                "rw",
                "--task",
                "Edit then block",
                "--proxy-config",
                str(proxy_toml),
                "--route",
                "/gemini",
                "--model",
                "gemini-mock",
                "--allow-path",
                "app.py",
                "--ledger",
                str(ledger_blocked),
                "--json",
            ]
        )
    out_blk = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert out_blk["worker_result"]["status"] == "blocked"
    assert out_blk["policy_report"] is None
    with RunLedger(ledger_blocked, create=False) as ledger:
        insp = ledger.inspect_run(out_blk["run_id"])
        assert insp.run.status is RunStatus.FAILED
        assert "fix_patch" not in {a.kind for a in insp.artifacts}
        assert "worker_result" in {a.kind for a in insp.artifacts}


def test_e2e_sandbox_rejects_symlinked_result_json_from_inside_bwrap(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, {"app.py": "X = 1\n"})
    with ephemeral_worktree(repo) as wt:
        cfg = SandboxConfig(
            workdir=wt.worktree_dir,
            mode=SandboxMode.RO,
            task_spec={"schema_version": "1.0", "mode": "ro", "objective": "test"},
        )
        res = run_in_sandbox(
            cfg,
            [
                "/usr/bin/python3",
                "-c",
                "import os; os.symlink('/work/app.py', '/cordon/out/result.json')",
            ],
        )
    assert res.exit_code == 0
    assert res.worker_result is None
    assert res.worker_result_error is not None
    assert "symlink" in res.worker_result_error
