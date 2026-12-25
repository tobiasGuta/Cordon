"""Live end-to-end tests for `cordon pipeline` inside real bwrap + systemd-run + HostLLMProxy."""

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
from cordon.ledger import PipelineStatus, RunLedger

_FAKE_HOST_KEY_ENV = "CORDON_PIPE_E2E_KEY"
_FAKE_HOST_SECRET = "gsk_pipe_e2e_secret_never_visible_in_sandbox_5544"


def _make_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "PipeE2E"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "pipe@example.invalid"], check=True)
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
    return repo


def _write_dual_route_proxy_toml(tmp_path: Path, upstream_port: int) -> Path:
    toml_path = tmp_path / "proxy.toml"
    toml_path.write_text(
        f"""
[proxy]
max_requests = 60
max_request_bytes = 2097152
max_total_request_bytes = 20971520
max_response_bytes = 10485760
max_total_response_bytes = 52428800
upstream_timeout_seconds = 15.0
client_timeout_seconds = 10.0
max_concurrent_connections = 8

[[routes]]
name = "fast"
path_prefix = "/route-fast"
upstream_base_url = "http://127.0.0.1:{upstream_port}/fast"
allowed_methods = ["POST"]
allowed_path_prefixes = ["/chat/completions"]
auth_env_var = "{_FAKE_HOST_KEY_ENV}"
auth_header = "Authorization"
auth_scheme = "Bearer"
allow_private_upstream = true

[[routes]]
name = "judge"
path_prefix = "/route-judge"
upstream_base_url = "http://127.0.0.1:{upstream_port}/judge"
allowed_methods = ["POST"]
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
    responder: Callable[[str, dict[str, Any], dict[str, str]], tuple[int, dict[str, Any]]],
):
    state: dict[str, Any] = {"requests": []}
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
                state["requests"].append({"path": self.path, "headers": hdrs, "body": body})
            status, payload = responder(self.path, body, hdrs)
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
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


def _detect_role(body: dict[str, Any]) -> str:
    sys_msg = body["messages"][0]["content"]
    if "reconnaissance worker" in sys_msg:
        return "recon"
    if "cold-review judge" in sys_msg:
        return "judge"
    return "patch"


def _calc_repo_files() -> dict[str, str]:
    return {
        "calc.py": "def add(a, b):\n    return a - b\n",
        "test_calc.py": (
            "import unittest\n"
            "from calc import add\n\n"
            "class TestCalc(unittest.TestCase):\n"
            "    def test_add(self):\n"
            "        self.assertEqual(add(2, 3), 5)\n"
        ),
    }


def test_e2e_pipeline_happy_path_and_cold_judge_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(_FAKE_HOST_KEY_ENV, _FAKE_HOST_SECRET)
    repo = _make_repo(tmp_path, _calc_repo_files())
    ledger_path = tmp_path / "ledger.sqlite3"
    counters = {"recon": 0, "patch": 0, "judge": 0}
    patch_rationalization = "RATIONALIZATION_SECRET_MUST_NEVER_REACH_JUDGE_8821"
    judge_seen_messages: list[str] = []

    def _respond(path: str, body: dict[str, Any], hdrs: dict[str, str]):
        assert hdrs.get("authorization") == f"Bearer {_FAKE_HOST_SECRET}"
        role = _detect_role(body)
        idx = counters[role]
        counters[role] += 1

        if role == "recon":
            assert path == "/fast/chat/completions"
            assert body["model"] == "model-fast"
            if idx == 0:
                return 200, _tool_resp("r1", "read_file", {"path": "calc.py"})
            return 200, _tool_resp(
                "r2",
                "finish",
                {
                    "status": "ok",
                    "summary": "Found subtraction bug in calc.py",
                    "findings": ["calc.py:add subtracts instead of adding"],
                    "candidate_files": ["calc.py"],
                    "root_cause": "add(a, b) returns a - b instead of a + b",
                },
            )

        if role == "patch":
            assert path == "/fast/chat/completions"
            assert body["model"] == "model-fast"
            if idx == 0:
                return 200, _tool_resp(
                    "p1",
                    "replace_in_file",
                    {"path": "calc.py", "old_text": "return a - b", "new_text": "return a + b"},
                )
            return 200, _tool_resp(
                "p2",
                "finish",
                {"status": "ok", "summary": f"Trust me it is fixed. {patch_rationalization}"},
            )

        # Judge
        assert path == "/judge/chat/completions"
        assert body["model"] == "model-judge"
        judge_seen_messages.append(json.dumps(body["messages"]))
        if idx == 0:
            assert "UNPATCHED BASE COMMIT" in body["messages"][0]["content"]
            assert "UNPATCHED BASE COMMIT" in body["messages"][1]["content"]
            return 200, _tool_resp("j1", "read_input", {"name": "fix.patch"})
        if idx == 1:
            patch_tool_out = json.loads(body["messages"][-1]["content"])
            assert patch_tool_out["ok"] is True
            assert "+    return a + b" in patch_tool_out["content"]
            return 200, _tool_resp("j2", "read_input", {"name": "verify_summary.json"})
        verify_tool_out = json.loads(body["messages"][-1]["content"])
        assert verify_tool_out["ok"] is True
        verify_json = json.loads(verify_tool_out["content"])
        assert verify_json["host_verify"]["passed"] is True
        assert verify_json["host_verify"]["exit_code"] == 0
        return 200, _tool_resp(
            "j3",
            "finish",
            {
                "status": "ok",
                "summary": "Diff is minimal and host verification passed.",
                "verdict": "approve",
                "blocking_issues": [],
            },
        )

    with _scripted_upstream(_respond) as (port, _state):
        proxy_toml = _write_dual_route_proxy_toml(tmp_path, port)
        rc = main(
            [
                "pipeline",
                "--repo",
                str(repo),
                "--task",
                "Fix add() in calc.py so test_calc.py passes",
                "--proxy-config",
                str(proxy_toml),
                "--recon-route",
                "/route-fast",
                "--recon-model",
                "model-fast",
                "--patch-route",
                "/route-fast",
                "--patch-model",
                "model-fast",
                "--judge-route",
                "/route-judge",
                "--judge-model",
                "model-judge",
                "--verify-cmd-json",
                json.dumps(["/usr/bin/python3", "-m", "unittest", "-v"]),
                "--ledger",
                str(ledger_path),
                "--json",
            ]
        )

    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["status"] == "APPROVED"
    assert out["exit_code"] == 0
    assert out["final_patch_path"] is not None

    # Judge NEVER saw Patcher chat or rationalizations.
    for msg_blob in judge_seen_messages:
        assert patch_rationalization not in msg_blob

    # Final patch has 0o600 permissions and applies cleanly to the original repo.
    patch_file = Path(out["final_patch_path"])
    assert stat.S_IMODE(patch_file.stat().st_mode) == 0o600
    check = subprocess.run(
        ["git", "-C", str(repo), "apply", "--check", str(patch_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert check.returncode == 0, check.stderr

    # Verify CLI inspection commands: pipelines, inspect-pipeline, inspect.
    rc_list = main(["pipelines", "--ledger", str(ledger_path), "--json"])
    assert rc_list == 0
    pipes = json.loads(capsys.readouterr().out)
    assert len(pipes) == 1
    assert pipes[0]["pipeline_id"] == out["pipeline_id"]
    assert pipes[0]["status"] == "APPROVED"

    rc_insp = main(["inspect-pipeline", out["pipeline_id"], "--ledger", str(ledger_path), "--json"])
    assert rc_insp == 0
    insp = json.loads(capsys.readouterr().out)
    assert [s["stage_name"] for s in insp["stages"]] == ["recon", "patch", "verify", "judge"]
    assert insp["stages"][3]["verdict"] == "approve"
    assert insp["final_patch_path"] == str(patch_file)

    # Every stage run_id is inspectable with `cordon inspect`.
    for stg in insp["stages"]:
        rc_run = main(["inspect", stg["run_id"], "--ledger", str(ledger_path), "--json"])
        assert rc_run == 0
        run_insp = json.loads(capsys.readouterr().out)
        assert run_insp["run"]["run_id"] == stg["run_id"]


def test_e2e_pipeline_host_verify_catches_lying_patcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(_FAKE_HOST_KEY_ENV, _FAKE_HOST_SECRET)
    repo = _make_repo(tmp_path, _calc_repo_files())
    ledger_path = tmp_path / "ledger.sqlite3"
    counters = {"recon": 0, "patch": 0, "judge": 0}

    def _respond(_path: str, body: dict[str, Any], _hdrs: dict[str, str]):
        role = _detect_role(body)
        idx = counters[role]
        counters[role] += 1
        if role == "recon":
            return 200, _tool_resp(
                "r1",
                "finish",
                {"status": "ok", "summary": "calc.py bug", "candidate_files": ["calc.py"], "root_cause": "bug"},
            )
        if role == "patch":
            if idx == 0:
                # Deliberately broken edit, skipping run_verify.
                return 200, _tool_resp(
                    "p1",
                    "replace_in_file",
                    {"path": "calc.py", "old_text": "return a - b", "new_text": "return a * b"},
                )
            return 200, _tool_resp("p2", "finish", {"status": "ok", "summary": "All unit tests pass!"})
        raise AssertionError("Cold Judge must NOT be called when Host Verify fails!")

    with _scripted_upstream(_respond) as (port, _state):
        proxy_toml = _write_dual_route_proxy_toml(tmp_path, port)
        rc = main(
            [
                "pipeline",
                "--repo",
                str(repo),
                "--task",
                "Fix add() in calc.py",
                "--proxy-config",
                str(proxy_toml),
                "--route",
                "/route-fast",
                "--model",
                "model-fast",
                "--judge-route",
                "/route-judge",
                "--judge-model",
                "model-judge",
                "--verify-cmd-json",
                json.dumps(["/usr/bin/python3", "-m", "unittest"]),
                "--ledger",
                str(ledger_path),
                "--json",
            ]
        )

    out = json.loads(capsys.readouterr().out)
    assert rc == 5
    assert out["status"] == "REJECTED_VERIFY"
    assert out["final_patch_path"] is None
    assert counters["judge"] == 0


def test_e2e_pipeline_host_verify_timeout_rejected_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(_FAKE_HOST_KEY_ENV, _FAKE_HOST_SECRET)
    repo = _make_repo(tmp_path, _calc_repo_files())
    counters = {"recon": 0, "patch": 0, "judge": 0}

    def _respond(_path: str, body: dict[str, Any], _hdrs: dict[str, str]):
        role = _detect_role(body)
        idx = counters[role]
        counters[role] += 1
        if role == "recon":
            return 200, _tool_resp(
                "r1",
                "finish",
                {"status": "ok", "summary": "calc.py", "candidate_files": ["calc.py"], "root_cause": "bug"},
            )
        if role == "patch":
            if idx == 0:
                return 200, _tool_resp(
                    "p1",
                    "replace_in_file",
                    {"path": "calc.py", "old_text": "return a - b", "new_text": "return a + b"},
                )
            return 200, _tool_resp("p2", "finish", {"status": "ok", "summary": "fixed"})
        raise AssertionError("Judge must not be called when Host Verify times out!")

    with _scripted_upstream(_respond) as (port, _state):
        proxy_toml = _write_dual_route_proxy_toml(tmp_path, port)
        rc = main(
            [
                "pipeline",
                "--repo",
                str(repo),
                "--task",
                "Fix calc.py",
                "--proxy-config",
                str(proxy_toml),
                "--route",
                "/route-fast",
                "--model",
                "model-fast",
                "--verify-timeout",
                "0.5",
                "--verify-cmd-json",
                json.dumps(["/usr/bin/python3", "-c", "import time; time.sleep(5)"]),
                "--json",
            ]
        )

    out = json.loads(capsys.readouterr().out)
    assert rc == 5
    assert out["status"] == "REJECTED_VERIFY"
    assert counters["judge"] == 0


def test_e2e_pipeline_cold_judge_rejection_and_bounded_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(_FAKE_HOST_KEY_ENV, _FAKE_HOST_SECRET)
    repo = _make_repo(tmp_path, _calc_repo_files())

    # Subcase A: max_patch_attempts=1 -> REJECTED_JUDGE (exit 4), no approved patch.
    counters_a = {"recon": 0, "patch": 0, "judge": 0}

    def _respond_reject(_path: str, body: dict[str, Any], _hdrs: dict[str, str]):
        role = _detect_role(body)
        idx = counters_a[role]
        counters_a[role] += 1
        if role == "recon":
            return 200, _tool_resp(
                "r1",
                "finish",
                {"status": "ok", "summary": "calc.py", "candidate_files": ["calc.py"], "root_cause": "bug"},
            )
        if role == "patch":
            if idx == 0:
                return 200, _tool_resp(
                    "p1",
                    "replace_in_file",
                    {"path": "calc.py", "old_text": "return a - b", "new_text": "return a + b"},
                )
            return 200, _tool_resp("p2", "finish", {"status": "ok", "summary": "fixed"})
        return 200, _tool_resp(
            "j1",
            "finish",
            {
                "status": "ok",
                "summary": "Missing docstring check",
                "verdict": "reject",
                "blocking_issues": ["Add one-line docstring to add()"],
            },
        )

    ledger_a = tmp_path / "ledger_a.sqlite3"
    with _scripted_upstream(_respond_reject) as (port, _state):
        proxy_toml = _write_dual_route_proxy_toml(tmp_path, port)
        rc_a = main(
            [
                "pipeline",
                "--repo",
                str(repo),
                "--task",
                "Fix add()",
                "--proxy-config",
                str(proxy_toml),
                "--route",
                "/route-fast",
                "--model",
                "model-fast",
                "--judge-route",
                "/route-judge",
                "--judge-model",
                "model-judge",
                "--max-patch-attempts",
                "1",
                "--ledger",
                str(ledger_a),
                "--json",
            ]
        )

    out_a = json.loads(capsys.readouterr().out)
    assert rc_a == 4
    assert out_a["status"] == "REJECTED_JUDGE"
    assert out_a["final_patch_path"] is None
    with RunLedger(ledger_a, create=False) as ledger:
        assert ledger.get_pipeline(out_a["pipeline_id"]).status is PipelineStatus.REJECTED_JUDGE

    # Subcase B: max_patch_attempts=2 -> Attempt 2 gets ONLY blocking_issues in fresh worktree -> APPROVED (exit 0).
    attempt_prompts: list[str] = []
    attempt1_marker = "ATTEMPT_ONE_PATCHER_CHAT_MARKER_7711"
    state_b = {"recon": 0, "patch_attempt": 0, "patch_turn": 0, "judge_attempt": 0}

    def _respond_retry(_path: str, body: dict[str, Any], _hdrs: dict[str, str]):
        role = _detect_role(body)
        if role == "recon":
            return 200, _tool_resp(
                "r1",
                "finish",
                {"status": "ok", "summary": "calc.py", "candidate_files": ["calc.py"], "root_cause": "bug"},
            )
        if role == "patch":
            user_prompt = body["messages"][1]["content"]
            if len(body["messages"]) == 2:
                state_b["patch_attempt"] += 1
                state_b["patch_turn"] = 0
                attempt_prompts.append(user_prompt)
            turn = state_b["patch_turn"]
            state_b["patch_turn"] += 1
            if state_b["patch_attempt"] == 1:
                if turn == 0:
                    return 200, _tool_resp(
                        "p1a",
                        "replace_in_file",
                        {"path": "calc.py", "old_text": "return a - b", "new_text": "return a + b"},
                    )
                return 200, _tool_resp("p1b", "finish", {"status": "ok", "summary": attempt1_marker})
            # Attempt 2 must see structured blocking_issues, NOT attempt 1 marker.
            assert "Add one-line docstring to add()" in user_prompt
            assert attempt1_marker not in user_prompt
            if turn == 0:
                return 200, _tool_resp(
                    "p2a",
                    "replace_in_file",
                    {
                        "path": "calc.py",
                        "old_text": "def add(a, b):\n    return a - b",
                        "new_text": 'def add(a, b):\n    """Return sum."""\n    return a + b',
                    },
                )
            return 200, _tool_resp("p2b", "finish", {"status": "ok", "summary": "Fixed with docstring"})

        state_b["judge_attempt"] += 1
        if state_b["judge_attempt"] == 1:
            return 200, _tool_resp(
                "j1",
                "finish",
                {
                    "status": "ok",
                    "summary": "Missing docstring",
                    "verdict": "reject",
                    "blocking_issues": ["Add one-line docstring to add()"],
                },
            )
        return 200, _tool_resp(
            "j2",
            "finish",
            {
                "status": "ok",
                "summary": "Docstring added and bug fixed",
                "verdict": "approve",
                "blocking_issues": [],
            },
        )

    ledger_b = tmp_path / "ledger_b.sqlite3"
    with _scripted_upstream(_respond_retry) as (port, _state):
        proxy_toml = _write_dual_route_proxy_toml(tmp_path, port)
        rc_b = main(
            [
                "pipeline",
                "--repo",
                str(repo),
                "--task",
                "Fix add() and document it",
                "--proxy-config",
                str(proxy_toml),
                "--route",
                "/route-fast",
                "--model",
                "model-fast",
                "--judge-route",
                "/route-judge",
                "--judge-model",
                "model-judge",
                "--max-patch-attempts",
                "2",
                "--verify-cmd-json",
                json.dumps(["/usr/bin/python3", "-m", "unittest"]),
                "--ledger",
                str(ledger_b),
                "--json",
            ]
        )

    out_b = json.loads(capsys.readouterr().out)
    assert rc_b == 0
    assert out_b["status"] == "APPROVED"
    assert len(attempt_prompts) == 2
    assert state_b["judge_attempt"] == 2
    assert "Add one-line docstring to add()" in attempt_prompts[1]
    assert attempt1_marker not in attempt_prompts[1]


def test_e2e_pipeline_recon_scope_escalation_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(_FAKE_HOST_KEY_ENV, _FAKE_HOST_SECRET)
    repo = _make_repo(
        tmp_path,
        {
            "allowed.py": "VALUE = 1\n",
            "other.py": "OTHER = 1\n",
            ".github/workflows/ci.yml": "name: ci\n",
        },
    )
    ledger_path = tmp_path / "ledger.sqlite3"
    patch_saw_other_error = {"seen": False}
    patch_turns = {"n": 0}

    def _respond(_path: str, body: dict[str, Any], _hdrs: dict[str, str]):
        role = _detect_role(body)
        if role == "recon":
            return 200, _tool_resp(
                "r1",
                "finish",
                {
                    "status": "ok",
                    "summary": "Nominating escalated paths",
                    "candidate_files": [
                        ".github/workflows/ci.yml",
                        "other.py",
                        "../escape.py",
                        "allowed.py",
                    ],
                    "root_cause": "VALUE should be 2",
                },
            )
        if role == "patch":
            n = patch_turns["n"]
            patch_turns["n"] += 1
            if n == 0:
                # Try writing out-of-scope file -> must be blocked by allowed_target_files!
                return 200, _tool_resp(
                    "p1",
                    "write_file",
                    {"path": "other.py", "content": "OTHER = 999\n"},
                )
            if n == 1:
                tool_out = json.loads(body["messages"][-1]["content"])
                assert tool_out["ok"] is False
                patch_saw_other_error["seen"] = True
                return 200, _tool_resp(
                    "p2",
                    "replace_in_file",
                    {"path": "allowed.py", "old_text": "VALUE = 1", "new_text": "VALUE = 2"},
                )
            return 200, _tool_resp("p3", "finish", {"status": "ok", "summary": "Updated allowed.py"})
        return 200, _tool_resp(
            "j1",
            "finish",
            {"status": "ok", "summary": "Clean change", "verdict": "approve", "blocking_issues": []},
        )

    with _scripted_upstream(_respond) as (port, _state):
        proxy_toml = _write_dual_route_proxy_toml(tmp_path, port)
        rc = main(
            [
                "pipeline",
                "--repo",
                str(repo),
                "--task",
                "Update VALUE to 2",
                "--proxy-config",
                str(proxy_toml),
                "--route",
                "/route-fast",
                "--model",
                "model-fast",
                "--allow-path",
                "allowed.py",
                "--ledger",
                str(ledger_path),
                "--json",
            ]
        )

    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["status"] == "APPROVED"
    assert out["scope"]["effective_allowed_files"] == ["allowed.py"]
    rejected = {entry["path"]: entry["reason"] for entry in out["scope"]["rejected_candidates"]}
    assert rejected[".github/workflows/ci.yml"] == "blocked_component:.github"
    assert rejected["other.py"] == "outside_user_allowlist"
    assert rejected["../escape.py"] == "path_traversal"
    assert patch_saw_other_error["seen"] is True
