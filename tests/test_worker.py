"""Unit tests for Cordon's contract sockets, stdlib worker, and ledger validation."""

from __future__ import annotations

import ast
import http.server
import json
import os
import stat
import sys
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from cordon import worker
from cordon.ledger import LedgerError, RunLedger
from cordon.proxy import ProxyConfig
from cordon.sandbox import (
    MAX_WORKER_RESULT_BYTES,
    SandboxConfig,
    SandboxConfigError,
    SandboxMode,
    _extract_worker_result,
    validate_worker_result,
)


@contextmanager
def _mock_openai_server(handler_cls: type[http.server.BaseHTTPRequestHandler]):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.daemon_threads = True
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def test_worker_imports_stdlib_only() -> None:
    worker_path = Path(worker.__file__).resolve()
    tree = ast.parse(worker_path.read_text(encoding="utf-8"))
    stdlib = set(sys.stdlib_module_names)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib and top != "cordon", f"Non-stdlib import: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "Relative imports forbidden in worker.py"
            assert node.module is not None
            top = node.module.split(".")[0]
            assert top in stdlib and top != "cordon", f"Non-stdlib import: {node.module}"


def test_path_guard_blocks_traversal_symlinks_control_dirs_and_globs(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("top-secret\n", encoding="utf-8")

    (work / "src").mkdir()
    (work / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
    (work / ".git").mkdir()
    (work / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (work / ".github" / "workflows").mkdir(parents=True)
    (work / ".github" / "workflows" / "ci.yml").write_text("name: ci\n", encoding="utf-8")
    (work / "sub").mkdir()
    (work / "sub" / ".git").mkdir()
    (work / "sub" / ".git" / "HEAD").write_text("ref\n", encoding="utf-8")
    (work / "link_file.py").symlink_to(outside)
    (work / "link_dir").symlink_to(tmp_path)

    tools = worker.WorkspaceTools(work, "rw", allowed_target_files=("src/*.py",))

    for bad in (
        "../../etc/passwd",
        "../secret.txt",
        "/etc/passwd",
        "src/app.py\x00.txt",
        r"src\app.py",
        ".git/config",
        ".github/workflows/ci.yml",
        "sub/.git/HEAD",
        "link_file.py",
        "link_dir/secret.txt",
    ):
        res = tools.execute("read_file", {"path": bad})
        assert res["ok"] is False, f"Expected read_file({bad!r}) to be blocked"

    # Writes outside allowed_target_files must fail.
    write_blocked = tools.execute("write_file", {"path": "README.md", "content": "nope\n"})
    assert write_blocked["ok"] is False
    assert "allowed_target_files" in write_blocked["error"]

    # Writes targeting .github must fail.
    gh_blocked = tools.execute(
        "write_file", {"path": ".github/workflows/pwn.yml", "content": "x\n"}
    )
    assert gh_blocked["ok"] is False

    # Symlink write must fail and leave target untouched.
    sym_write = tools.execute("write_file", {"path": "link_file.py", "content": "pwn\n"})
    assert sym_write["ok"] is False
    assert outside.read_text(encoding="utf-8") == "top-secret\n"

    # Allowed target file succeeds.
    ok_write = tools.execute("write_file", {"path": "src/new_mod.py", "content": "X = 1\n"})
    assert ok_write["ok"] is True
    assert (work / "src" / "new_mod.py").read_text(encoding="utf-8") == "X = 1\n"


def test_ro_vs_rw_tool_registration_and_verify_env_scrubbing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    (work / "a.txt").write_text("hello\n", encoding="utf-8")

    ro_tools = worker.WorkspaceTools(work, "ro", verify_cmd=("/usr/bin/true",))
    ro_names = [t["function"]["name"] for t in ro_tools.tool_schemas()]
    assert ro_names == ["list_dir", "read_file", "search_text", "finish"]
    for forbidden in ("replace_in_file", "write_file", "run_verify"):
        res = ro_tools.execute(forbidden, {})
        assert res["ok"] is False
    assert (work / "a.txt").read_text(encoding="utf-8") == "hello\n"

    rw_no_verify = worker.WorkspaceTools(work, "rw")
    rw_names = [t["function"]["name"] for t in rw_no_verify.tool_schemas()]
    assert "replace_in_file" in rw_names
    assert "write_file" in rw_names
    assert "run_verify" not in rw_names
    assert rw_no_verify.execute("run_verify", {})["ok"] is False

    monkeypatch.setenv("CORDON_PROXY_TOKEN", "ephemeral-secret-tok")
    monkeypatch.setenv("CORDON_PROXY_URL", "http://127.0.0.1:9999")
    monkeypatch.setenv("CORDON_PROXY_SOCK", "/cordon/proxy.sock")

    verify_script = (
        "import json, os; "
        "print(json.dumps({k: k in os.environ for k in "
        "['CORDON_PROXY_TOKEN', 'CORDON_PROXY_URL', 'CORDON_PROXY_SOCK']}))"
    )
    rw_verify = worker.WorkspaceTools(
        work,
        "rw",
        verify_cmd=("/usr/bin/python3", "-c", verify_script),
    )
    assert "run_verify" in [t["function"]["name"] for t in rw_verify.tool_schemas()]
    # Model cannot inject extra arguments into run_verify.
    assert rw_verify.execute("run_verify", {"cmd": ["id"]})["ok"] is False

    vres = rw_verify.execute("run_verify", {})
    assert vres["ok"] is True
    assert vres["passed"] is True
    seen = json.loads(vres["stdout"])
    assert seen == {
        "CORDON_PROXY_TOKEN": False,
        "CORDON_PROXY_URL": False,
        "CORDON_PROXY_SOCK": False,
    }


def test_replace_in_file_uniqueness_and_tool_output_caps(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    target = work / "mod.py"
    target.write_text("x = 1\ny = 1\n", encoding="utf-8")
    tools = worker.WorkspaceTools(
        work,
        "rw",
        verify_cmd=(
            "/usr/bin/python3",
            "-c",
            "import sys; sys.stdout.write('A' * 40000); sys.stderr.write('B' * 40000)",
        ),
    )

    # 0 matches fails.
    r0 = tools.execute("replace_in_file", {"path": "mod.py", "old_text": "z = 9", "new_text": "z = 0"})
    assert r0["ok"] is False

    # >1 matches fails.
    r2 = tools.execute("replace_in_file", {"path": "mod.py", "old_text": "= 1", "new_text": "= 2"})
    assert r2["ok"] is False

    # Exact unique match succeeds atomically.
    r1 = tools.execute("replace_in_file", {"path": "mod.py", "old_text": "y = 1", "new_text": "y = 2"})
    assert r1["ok"] is True
    assert target.read_text(encoding="utf-8") == "x = 1\ny = 2\n"

    # Binary and oversized read_file rejected.
    (work / "bin.dat").write_bytes(b"abc\x00def")
    assert tools.execute("read_file", {"path": "bin.dat"})["ok"] is False
    (work / "huge.txt").write_text("x" * (worker.MAX_FILE_BYTES + 10), encoding="utf-8")
    assert tools.execute("read_file", {"path": "huge.txt"})["ok"] is False

    # read_file output cap sets truncated=True.
    long_lines = "".join(f"line-{i:04d} " + ("z" * 180) + "\n" for i in range(250))
    (work / "long.txt").write_text(long_lines, encoding="utf-8")
    rr = tools.execute("read_file", {"path": "long.txt", "start_line": 1, "max_lines": 250})
    assert rr["ok"] is True
    assert rr["truncated"] is True
    assert len(rr["content"].encode("utf-8")) <= worker.MAX_READ_OUTPUT_BYTES

    # search_text output cap sets truncated=True and skips .git/.github/symlinks/binary.
    (work / ".git").mkdir()
    (work / ".git" / "leak.txt").write_text("NEEDLE git\n", encoding="utf-8")
    (work / ".github").mkdir()
    (work / ".github" / "wf.yml").write_text("NEEDLE github\n", encoding="utf-8")
    (work / "outside_sym.txt").symlink_to(work / "bin.dat")
    big_search = "\n".join(f"NEEDLE {i:04d} " + ("q" * 300) for i in range(100)) + "\n"
    (work / "haystack.txt").write_text(big_search, encoding="utf-8")
    sr = tools.execute("search_text", {"pattern": "NEEDLE", "path": ".", "max_matches": 100})
    assert sr["ok"] is True
    assert sr["truncated"] is True
    assert all(not m["path"].startswith(".git") for m in sr["matches"])
    assert len(json.dumps(sr).encode("utf-8")) <= worker.MAX_TOOL_RESULT_BYTES

    # run_verify output cap sets stdout_truncated, stderr_truncated, and truncated.
    vr = tools.execute("run_verify", {})
    assert vr["ok"] is True
    assert vr["stdout_truncated"] is True
    assert vr["stderr_truncated"] is True
    assert vr["truncated"] is True
    assert len(vr["stdout"].encode("utf-8")) <= worker.MAX_VERIFY_STREAM_BYTES
    assert len(vr["stderr"].encode("utf-8")) <= worker.MAX_VERIFY_STREAM_BYTES


def test_gemini_thought_signature_replay_and_parallel_tool_call_order(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    (work / "hello.py").write_text("GREETING = 'hi'\n", encoding="utf-8")

    received_requests: list[dict[str, Any]] = []
    lock = threading.Lock()
    sig_value = "sig_gemini_opaque_abc123_thought_signature_payload"

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            assert self.headers.get("X-Cordon-Proxy-Token") == "tok-123"
            assert body.get("stream") is False
            with lock:
                received_requests.append(body)
                step = len(received_requests)

            if step == 1:
                assistant = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_parallel_1",
                            "type": "function",
                            "extra_content": {
                                "google": {"thought_signature": sig_value}
                            },
                            "function": {
                                "name": "list_dir",
                                "arguments": json.dumps({"path": "."}),
                            },
                        },
                        {
                            "id": "call_parallel_2",
                            "type": "function",
                            "function": {
                                "name": "read_file",
                                "arguments": json.dumps({"path": "hello.py"}),
                            },
                        },
                    ],
                }
            else:
                assistant = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_finish",
                            "type": "function",
                            "function": {
                                "name": "finish",
                                "arguments": json.dumps(
                                    {
                                        "status": "ok",
                                        "summary": "Inspected workspace.",
                                        "findings": [{"file": "hello.py", "note": "ok"}],
                                    }
                                ),
                            },
                        }
                    ],
                }

            resp = json.dumps({"choices": [{"message": assistant}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    with _mock_openai_server(_Handler) as (url, _srv):
        task = worker.WorkerTask(
            objective="Inspect hello.py",
            mode="ro",
            route_prefix="/gemini",
            model="gemini-2.5-flash",
            max_turns=5,
        )
        client = worker.OpenAICompatChatClient(
            proxy_url=url,
            proxy_token="tok-123",
            route_prefix="/gemini",
            model="gemini-2.5-flash",
        )
        result, rc = worker.run_worker(task, work, client)

    assert rc == 0
    assert result["status"] == "ok"
    assert result["turns_used"] == 2
    assert len(received_requests) == 2

    # Verify second request replayed thought_signature verbatim and parallel tool responses in exact order.
    msgs = received_requests[1]["messages"]
    assistant_idx = next(i for i, m in enumerate(msgs) if m.get("role") == "assistant")
    replayed = msgs[assistant_idx]
    assert (
        replayed["tool_calls"][0]["extra_content"]["google"]["thought_signature"]
        == sig_value
    )
    tool_reply_1 = msgs[assistant_idx + 1]
    tool_reply_2 = msgs[assistant_idx + 2]
    assert tool_reply_1["role"] == "tool"
    assert tool_reply_1["tool_call_id"] == "call_parallel_1"
    assert json.loads(tool_reply_1["content"])["ok"] is True
    assert tool_reply_2["role"] == "tool"
    assert tool_reply_2["tool_call_id"] == "call_parallel_2"
    assert "GREETING" in json.loads(tool_reply_2["content"])["content"]


def test_malformed_tool_call_json_recovers_cleanly(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    seen: list[dict[str, Any]] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            seen.append(body)
            if len(seen) == 1:
                msg = {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "id": "bad_1",
                            "type": "function",
                            "function": {"name": "read_file", "arguments": "{not valid json"},
                        }
                    ],
                }
            else:
                msg = {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "id": "fin_1",
                            "type": "function",
                            "function": {
                                "name": "finish",
                                "arguments": json.dumps(
                                    {"status": "ok", "summary": "Recovered", "findings": []}
                                ),
                            },
                        }
                    ],
                }
            resp = json.dumps({"choices": [{"message": msg}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    with _mock_openai_server(_Handler) as (url, _srv):
        task = worker.WorkerTask(
            objective="Test recovery",
            mode="ro",
            route_prefix="/gemini",
            model="test-model",
            max_turns=4,
        )
        client = worker.OpenAICompatChatClient(
            proxy_url=url,
            proxy_token="tok",
            route_prefix="/gemini",
            model="test-model",
        )
        res, rc = worker.run_worker(task, work, client)

    assert rc == 0
    assert res["status"] == "ok"
    tool_msg = next(m for m in seen[1]["messages"] if m.get("role") == "tool")
    parsed_err = json.loads(tool_msg["content"])
    assert parsed_err["ok"] is False
    assert "Invalid JSON arguments" in parsed_err["error"]


def test_retry_after_429_503_and_fail_fast_on_proxy_budget_403_413() -> None:
    calls = 0
    scenario: list[tuple[int, dict[str, str], dict[str, Any]]] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def do_POST(self) -> None:
            nonlocal calls
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            status, hdrs, payload = scenario[calls]
            calls += 1
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

    with _mock_openai_server(_Handler) as (url, _srv):
        # 1. Upstream 429 with Retry-After + transient 503 recover.
        sleeps: list[float] = []
        calls = 0
        scenario = [
            (429, {"Retry-After": "0.25"}, {"error": "rate limit"}),
            (503, {}, {"error": "unavailable"}),
            (200, {}, {"choices": [{"message": {"role": "assistant", "content": "ok"}}]}),
        ]
        client = worker.OpenAICompatChatClient(
            proxy_url=url,
            proxy_token="tok",
            route_prefix="/gemini",
            model="m",
            max_retries=3,
            retry_base_seconds=0.1,
            retry_max_seconds=2.0,
            sleep_fn=sleeps.append,
            rng_fn=lambda _a, _b: 0.0,
        )
        msg = client.complete([{"role": "user", "content": "hi"}], [])
        assert msg["content"] == "ok"
        assert calls == 3
        assert sleeps[0] == pytest.approx(0.25)
        assert sleeps[1] == pytest.approx(0.2)

        # 2. Proxy budget 429, 403, and 413 fail immediately with zero retries.
        for status, payload, expect_blocked in (
            (429, {"error": "budget", "code": "max_requests_exceeded"}, True),
            (403, {"error": "forbidden", "code": "route_not_allowed"}, True),
            (413, {"error": "too large", "code": "max_request_bytes_exceeded"}, True),
        ):
            sleeps = []
            calls = 0
            scenario = [(status, {"Retry-After": "1"}, payload)]
            client = worker.OpenAICompatChatClient(
                proxy_url=url,
                proxy_token="tok",
                route_prefix="/gemini",
                model="m",
                max_retries=3,
                sleep_fn=sleeps.append,
            )
            with pytest.raises(worker.ChatClientError) as exc_info:
                client.complete([{"role": "user", "content": "hi"}], [])
            assert calls == 1
            assert sleeps == []
            assert exc_info.value.status_code == status
            assert exc_info.value.blocked is expect_blocked


def test_max_turns_termination_returns_structured_failure(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()

    class _LoopClient(worker.ChatClient):
        def __init__(self) -> None:
            self.n = 0

        def complete(
            self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
        ) -> dict[str, Any]:
            self.n += 1
            return {
                "role": "assistant",
                "tool_calls": [
                    {
                        "id": f"c{self.n}",
                        "type": "function",
                        "function": {"name": "list_dir", "arguments": "{}"},
                    }
                ],
            }

    task = worker.WorkerTask(
        objective="Loop forever",
        mode="ro",
        route_prefix="/gemini",
        model="m",
        max_turns=2,
    )
    res, rc = worker.run_worker(task, work, _LoopClient())
    assert rc == 1
    assert res["status"] == "error"
    assert res["turns_used"] == 2
    assert validate_worker_result(res)["status"] == "error"


def test_host_result_extraction_security_and_schema_checks(tmp_path: Path) -> None:
    # 1. Symlink rejected.
    out_sym = tmp_path / "out_sym"
    out_sym.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    (out_sym / "result.json").symlink_to(outside)
    res, err = _extract_worker_result(out_sym)
    assert res is None and err is not None and "symlink" in err

    # 2. Directory at result.json rejected.
    out_dir_entry = tmp_path / "out_dir_entry"
    out_dir_entry.mkdir()
    (out_dir_entry / "result.json").mkdir()
    res, err = _extract_worker_result(out_dir_entry)
    assert res is None and err is not None and "non-regular" in err

    # 3. Oversized (> 512 KiB) rejected.
    out_big = tmp_path / "out_big"
    out_big.mkdir()
    (out_big / "result.json").write_bytes(b" " * (MAX_WORKER_RESULT_BYTES + 1))
    res, err = _extract_worker_result(out_big)
    assert res is None and err is not None and "limit" in err

    # 4. Non-standard JSON constant (NaN) rejected.
    out_nan = tmp_path / "out_nan"
    out_nan.mkdir()
    (out_nan / "result.json").write_text(
        '{"schema_version":"1.0","status":"ok","summary":"x","findings":[],"turns_used":NaN}',
        encoding="utf-8",
    )
    res, err = _extract_worker_result(out_nan)
    assert res is None and err is not None and "JSON" in err

    # 5. Schema violations rejected.
    base = {
        "schema_version": "1.0",
        "status": "ok",
        "summary": "done",
        "findings": [],
        "turns_used": 1,
    }
    for bad_patch in (
        {"schema_version": "2.0"},
        {"status": "unknown"},
        {"summary": 123},
        {"findings": "not-a-list"},
        {"turns_used": True},
        {"turns_used": -1},
    ):
        cand = {**base, **bad_patch}
        with pytest.raises(ValueError):
            validate_worker_result(cand)

    # 6. Missing result.json returns (None, None).
    out_empty = tmp_path / "out_empty"
    out_empty.mkdir()
    assert _extract_worker_result(out_empty) == (None, None)


def test_sandbox_config_contract_validation(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    dummy_file = tmp_path / "dummy.txt"
    dummy_file.write_text("x", encoding="utf-8")

    with pytest.raises(SandboxConfigError):
        SandboxConfig(workdir=work, mode=SandboxMode.RO, extra_env={"CORDON_TASK_SPEC": "/x"})
    with pytest.raises(SandboxConfigError):
        SandboxConfig(
            workdir=work,
            mode=SandboxMode.RO,
            extra_ro_binds=((dummy_file, "/cordon/task.json"),),
        )
    with pytest.raises(SandboxConfigError):
        SandboxConfig(
            workdir=work,
            mode=SandboxMode.RO,
            task_spec={"mode": "rw", "objective": "escalate"},
        )
    with pytest.raises(SandboxConfigError):
        SandboxConfig(
            workdir=work,
            mode=SandboxMode.RO,
            task_spec={"bad": float("nan")},
        )


def test_ledger_worker_result_and_gemini_example_config(tmp_path: Path) -> None:
    example_path = Path(__file__).resolve().parent.parent / "examples" / "gemini-proxy.toml"
    cfg = ProxyConfig.from_toml(example_path)
    assert len(cfg.routes) == 1
    route = cfg.routes[0]
    assert route.path_prefix == "/gemini"
    assert route.upstream_base_url == "https://generativelanguage.googleapis.com/v1beta/openai"
    assert route.auth_env_var == "GEMINI_API_KEY"
    assert route.matches_subpath("/chat/completions") is True
    assert route.matches_subpath("/models") is True
    assert route.matches_subpath("/files") is False

    db_path = tmp_path / "ledger.sqlite3"
    with RunLedger(db_path) as ledger:
        rid = "run-worker-art-1"
        ledger.create_run(
            run_id=rid,
            repo_path="/repo",
            ref="HEAD",
            resolved_sha="a" * 40,
            mode="ro",
            command=["/usr/bin/python3", "/cordon/worker.py"],
        )
        with pytest.raises(LedgerError):
            ledger.store_artifact(rid, "worker_result", "worker_result.json", '{"bad": true}')

        art = ledger.store_worker_result(
            rid,
            {
                "schema_version": "1.0",
                "status": "ok",
                "summary": "No issues found",
                "findings": ["clean"],
                "turns_used": 1,
            },
        )
        assert art.kind == "worker_result"
        assert stat.S_IMODE(Path(art.path).stat().st_mode) == 0o600
        assert os.path.isfile(art.path)


def test_cordon_run_strict_result_gate_fails_closed_on_missing_or_invalid_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import subprocess

    from cordon import cli
    from cordon.ledger import RunStatus
    from cordon.sandbox import SandboxResult

    monkeypatch.setenv("GEMINI_API_KEY", "host-key-for-unit-test")
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.invalid"], check=True)
    (repo / "app.py").write_text("X = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    example_path = Path(__file__).resolve().parent.parent / "examples" / "gemini-proxy.toml"
    for case_name, fake_result in (
        (
            "missing",
            SandboxResult(exit_code=0, stdout="", stderr="", timed_out=False, duration_ms=10),
        ),
        (
            "invalid",
            SandboxResult(
                exit_code=0,
                stdout="",
                stderr="",
                timed_out=False,
                duration_ms=10,
                worker_result=None,
                worker_result_error="refusing symlinked result.json",
            ),
        ),
        (
            "non_ok_exit_0",
            SandboxResult(
                exit_code=0,
                stdout="",
                stderr="",
                timed_out=False,
                duration_ms=10,
                worker_result={
                    "schema_version": "1.0",
                    "status": "error",
                    "summary": "bad",
                    "findings": [],
                    "turns_used": 1,
                },
            ),
        ),
    ):
        ledger_path = tmp_path / f"ledger_{case_name}.sqlite3"
        monkeypatch.setattr(cli, "run_in_sandbox", lambda _cfg, _cmd, r=fake_result: r)
        rc = cli.main(
            [
                "run",
                "--repo",
                str(repo),
                "--mode",
                "rw",
                "--task",
                "Edit app.py",
                "--proxy-config",
                str(example_path),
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
        assert rc == 1, f"Expected exit 1 for {case_name}"
        assert out["policy_report"] is None
        with RunLedger(ledger_path, create=False) as ledger:
            insp = ledger.inspect_run(out["run_id"])
            assert insp.run.status is RunStatus.FAILED
            assert "fix_patch" not in {a.kind for a in insp.artifacts}
