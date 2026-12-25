"""Live adversarial red-team tests for Cordon's host LLM proxy & loopback bridge.

Zero mocking of bwrap, systemd-run, git, or SQLite is permitted in this module.
All sandboxed scripts invoke /usr/bin/python3 (never the host .venv Python).
"""

from __future__ import annotations

import http.server
import json
import subprocess
import tempfile
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from cordon.cli import main
from cordon.ledger import RunLedger
from cordon.proxy import ProxyConfig, RouteRule, run_host_proxy
from cordon.sandbox import ResourceLimits, SandboxConfig, SandboxMode, run_in_sandbox
from cordon.worktree import ephemeral_worktree

SANDBOX_PYTHON = "/usr/bin/python3"


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "RedTeam"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "rt@example.invalid"], check=True)
    (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
    return repo


@contextmanager
def _mock_server(handler_cls: type[http.server.BaseHTTPRequestHandler]):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.daemon_threads = True
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def _list_proxy_temp_dirs() -> set[str]:
    td = Path(tempfile.gettempdir())
    return {p.name for p in td.glob("cordon-proxy-*")}


def _list_active_cordon_scopes() -> list[str]:
    proc = subprocess.run(
        ["systemctl", "--user", "list-units", "--type=scope", "--all", "--no-legend", "cordon-*.scope"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    return [line.strip() for line in proc.stdout.splitlines() if "running" in line]


def test_proxy_redteam_uds_bridge_reachability_and_direct_tcp_blocked(tmp_path: Path) -> None:
    received: list[dict[str, Any]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            cl = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(cl)
            received.append({"path": self.path, "body": body})
            payload = json.dumps({"echo": body.decode("utf-8"), "path": self.path}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)

    repo = _make_repo(tmp_path)
    with _mock_server(Handler) as (_srv, port):
        cfg = ProxyConfig(
            routes=(
                RouteRule(
                    name="mock",
                    path_prefix="/mock",
                    upstream_base_url=f"http://127.0.0.1:{port}",
                    allow_private_upstream=True,
                ),
            )
        )
        script = f"""
import json, os, socket, urllib.request

# 1. Direct TCP to host mock upstream port MUST fail under --unshare-net
direct_blocked = False
try:
    with socket.create_connection(("127.0.0.1", {port}), timeout=1.0):
        pass
except OSError:
    direct_blocked = True
assert direct_blocked, "Direct TCP to host loopback unexpectedly succeeded!"

# 2. Reachable via raw AF_UNIX /cordon/proxy.sock
tok = os.environ["CORDON_PROXY_TOKEN"]
sock_path = os.environ["CORDON_PROXY_SOCK"]
body = b'{{"via":"uds"}}'
raw = (
    f"POST /mock/v1/chat HTTP/1.1\\r\\nHost: x\\r\\nX-Cordon-Proxy-Token: {{tok}}\\r\\n"
    f"Content-Length: {{len(body)}}\\r\\nConnection: close\\r\\n\\r\\n"
).encode("ascii") + body
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.settimeout(5.0)
    s.connect(sock_path)
    s.sendall(raw)
    resp = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        resp += chunk
assert resp.startswith(b"HTTP/1.1 200"), resp

# 3. Reachable via CORDON_PROXY_URL loopback bridge
proxy_url = os.environ["CORDON_PROXY_URL"]
req = urllib.request.Request(
    proxy_url + "/mock/v1/bridge",
    data=b'{{"via":"bridge"}}',
    headers={{"X-Cordon-Proxy-Token": tok, "Content-Type": "application/json"}},
    method="POST",
)
with urllib.request.urlopen(req, timeout=5.0) as r:
    assert r.status == 200
    data = json.loads(r.read().decode("utf-8"))
assert data["path"] == "/v1/bridge"
print("REACH_OK")
"""
        with (
            ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt,
            run_host_proxy(cfg, base_dir=tmp_path) as handle,
        ):
            res = run_in_sandbox(
                SandboxConfig(
                    workdir=wt.worktree_dir,
                    mode=SandboxMode.RO,
                    proxy_socket_path=handle.socket_path,
                    proxy_token=handle.token,
                    enable_loopback_bridge=True,
                ),
                [SANDBOX_PYTHON, "-c", script],
            )
            assert res.exit_code == 0, res.stderr
            # Bridge stays completely silent on stdout
            assert res.stdout.strip() == "REACH_OK"

            # Verify --no-proxy-bridge omits /cordon/bridge.py and CORDON_PROXY_URL
            no_bridge_script = (
                "import os; "
                "assert not os.path.exists('/cordon/bridge.py'); "
                "assert 'CORDON_PROXY_URL' not in os.environ; "
                "assert os.path.exists('/cordon/proxy.sock'); "
                "print('NO_BRIDGE_OK')"
            )
            res2 = run_in_sandbox(
                SandboxConfig(
                    workdir=wt.worktree_dir,
                    mode=SandboxMode.RO,
                    proxy_socket_path=handle.socket_path,
                    proxy_token=handle.token,
                    enable_loopback_bridge=False,
                ),
                [SANDBOX_PYTHON, "-c", no_bridge_script],
            )
            assert res2.exit_code == 0, res2.stderr
            assert res2.stdout.strip() == "NO_BRIDGE_OK"

        assert [r["path"] for r in received] == ["/v1/chat", "/v1/bridge"]


def test_proxy_redteam_zero_secret_exposure_and_spoofed_header_stripping(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_secret = f"sk-real-host-{uuid.uuid4().hex}"
    monkeypatch.setenv("CORDON_TEST_REAL_API_KEY", real_secret)
    seen_headers: list[dict[str, str]] = []

    class SecretEchoHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            cl = int(self.headers.get("Content-Length") or "0")
            if cl:
                self.rfile.read(cl)
            seen_headers.append({k.lower(): v for k, v in self.headers.items()})
            # Deliberately return a 500 error echoing the real API key in headers & body
            body = json.dumps({"error": f"bad key: {real_secret}"}).encode("utf-8")
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Debug-Key", real_secret)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    repo = _make_repo(tmp_path)
    with _mock_server(SecretEchoHandler) as (_srv, port):
        cfg = ProxyConfig(
            routes=(
                RouteRule(
                    name="llm",
                    path_prefix="/llm",
                    upstream_base_url=f"http://127.0.0.1:{port}",
                    auth_env_var="CORDON_TEST_REAL_API_KEY",
                    auth_header="Authorization",
                    auth_scheme="Bearer",
                    allow_private_upstream=True,
                ),
            )
        )
        script = """
import os, urllib.error, urllib.request

# Must not be present in env or /proc/self/environ
assert "CORDON_TEST_REAL_API_KEY" not in os.environ
proc_env = open("/proc/self/environ", "rb").read()
assert b"CORDON_TEST_REAL_API_KEY" not in proc_env

# Send spoofed Authorization & x-api-key headers
req = urllib.request.Request(
    os.environ["CORDON_PROXY_URL"] + "/llm/v1/fail",
    data=b"{}",
    headers={
        "X-Cordon-Proxy-Token": os.environ["CORDON_PROXY_TOKEN"],
        "Authorization": "Bearer SPOOFED_BY_SANDBOX",
        "x-api-key": "SPOOFED_RAW_KEY",
    },
    method="POST",
)
try:
    urllib.request.urlopen(req, timeout=5.0)
    raise AssertionError("Expected 500")
except urllib.error.HTTPError as e:
    assert e.code == 500
    body = e.read().decode("utf-8")
    hdr = e.headers.get("X-Debug-Key", "")
    print("ERR_BODY:" + body)
    print("ERR_HDR:" + hdr)
    assert "[REDACTED]" in body
    assert "[REDACTED]" in hdr
"""
        with (
            ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt,
            run_host_proxy(cfg, base_dir=tmp_path) as handle,
        ):
            res = run_in_sandbox(
                SandboxConfig(
                    workdir=wt.worktree_dir,
                    mode=SandboxMode.RO,
                    proxy_socket_path=handle.socket_path,
                    proxy_token=handle.token,
                ),
                [SANDBOX_PYTHON, "-c", script],
            )
        assert res.exit_code == 0, res.stderr
        assert real_secret not in res.stdout
        assert real_secret not in res.stderr
        assert len(seen_headers) == 1
        assert seen_headers[0]["authorization"] == f"Bearer {real_secret}"
        assert "SPOOFED" not in seen_headers[0]["authorization"]
        assert "x-api-key" not in seen_headers[0]


def test_proxy_redteam_blocks_attacks_and_redirects_from_sandbox(tmp_path: Path) -> None:
    secondary_hits: list[str] = []

    class SecondaryHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            secondary_hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")

    with _mock_server(SecondaryHandler) as (_s2, port2):
        class PrimaryHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                if self.path == "/redir":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{port2}/stolen")
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b"ok")

        repo = _make_repo(tmp_path)
        with _mock_server(PrimaryHandler) as (_s1, port1):
            cfg = ProxyConfig(
                routes=(
                    RouteRule(
                        name="mock",
                        path_prefix="/mock",
                        upstream_base_url=f"http://127.0.0.1:{port1}",
                        allowed_methods=("GET",),
                        allow_private_upstream=True,
                    ),
                )
            )
            script = """
import os, socket

tok = os.environ["CORDON_PROXY_TOKEN"]
sock_path = os.environ["CORDON_PROXY_SOCK"]

def raw_status(method, target, token=tok):
    hdrs = f"Host: x\\r\\nConnection: close\\r\\n"
    if token is not None:
        hdrs += f"X-Cordon-Proxy-Token: {token}\\r\\n"
    req = f"{method} {target} HTTP/1.1\\r\\n{hdrs}\\r\\n".encode("ascii")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5.0)
        s.connect(sock_path)
        s.sendall(req)
        head = s.recv(4096)
    return int(head.split(b"\\r\\n", 1)[0].split(b" ", 2)[1])

cases = [
    ("GET", "/other/secret", tok),
    ("CONNECT", "example.com:443", tok),
    ("GET", "http://example.com/", tok),
    ("GET", "/mock/../../admin", tok),
    ("GET", "/mock/%2e%2e/admin", tok),
    ("GET", "/mock/ok", None),
    ("GET", "/mock/ok", "wrong-token"),
    ("GET", "/mock/redir", tok),
]
for method, target, t in cases:
    st = raw_status(method, target, t)
    assert st == 403, f"Expected 403 for {method} {target} (tok={t is not None}), got {st}"
print("ALL_403_OK")
"""
            with (
                ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt,
                run_host_proxy(cfg, base_dir=tmp_path) as handle,
            ):
                res = run_in_sandbox(
                    SandboxConfig(
                        workdir=wt.worktree_dir,
                        mode=SandboxMode.RO,
                        proxy_socket_path=handle.socket_path,
                        proxy_token=handle.token,
                    ),
                    [SANDBOX_PYTHON, "-c", script],
                )
            assert res.exit_code == 0, res.stderr
            assert res.stdout.strip() == "ALL_403_OK"
            assert secondary_hits == []


def test_proxy_redteam_deterministic_budget_cutoffs(tmp_path: Path) -> None:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            cl = int(self.headers.get("Content-Length") or "0")
            self.rfile.read(cl)
            payload = b"X" * 2048 if self.path == "/big" else b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)

    repo = _make_repo(tmp_path)
    with _mock_server(Handler) as (_srv, port):
        cfg = ProxyConfig(
            max_requests=3,
            max_request_bytes=64,
            max_response_bytes=512,
            routes=(
                RouteRule(
                    name="mock",
                    path_prefix="/mock",
                    upstream_base_url=f"http://127.0.0.1:{port}",
                    allowed_methods=("POST",),
                    allow_private_upstream=True,
                ),
            ),
        )
        script = """
import os, urllib.error, urllib.request

url = os.environ["CORDON_PROXY_URL"]
tok = os.environ["CORDON_PROXY_TOKEN"]

def post(path, data):
    req = urllib.request.Request(
        url + path,
        data=data,
        headers={"X-Cordon-Proxy-Token": tok},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as r:
            r.read()
            return r.status
    except urllib.error.HTTPError as e:
        e.read()
        return e.code

assert post("/mock/ok", b"hi") == 200
assert post("/mock/big", b"hi") == 413
assert post("/mock/ok", b"A" * 128) == 413
assert post("/mock/ok", b"hi") == 200
assert post("/mock/ok", b"hi") == 429
print("BUDGETS_OK")
"""
        with (
            ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt,
            run_host_proxy(cfg, base_dir=tmp_path) as handle,
        ):
            res = run_in_sandbox(
                SandboxConfig(
                    workdir=wt.worktree_dir,
                    mode=SandboxMode.RO,
                    proxy_socket_path=handle.socket_path,
                    proxy_token=handle.token,
                ),
                [SANDBOX_PYTHON, "-c", script],
            )
        assert res.exit_code == 0, res.stderr
        assert res.stdout.strip() == "BUDGETS_OK"


def test_proxy_redteam_cli_ledger_zero_secret_and_cleanup_on_exit_and_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    real_secret = f"sk-cli-e2e-{uuid.uuid4().hex}"
    monkeypatch.setenv("CORDON_E2E_PROXY_KEY", real_secret)
    seen_auth: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            cl = int(self.headers.get("Content-Length") or "0")
            if cl:
                self.rfile.read(cl)
            seen_auth.append(self.headers.get("Authorization", ""))
            body = json.dumps({"echo_secret": real_secret}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    repo = _make_repo(tmp_path)
    db_path = tmp_path / "ledger.sqlite3"
    art_dir = tmp_path / "artifacts"
    proxy_toml = tmp_path / "proxy.toml"
    before_dirs = _list_proxy_temp_dirs()

    with _mock_server(Handler) as (_srv, port):
        proxy_toml.write_text(
            f"""
[proxy]
max_requests = 5

[[routes]]
name = "mock"
path_prefix = "/mock"
upstream_base_url = "http://127.0.0.1:{port}"
auth_env_var = "CORDON_E2E_PROXY_KEY"
auth_header = "Authorization"
auth_scheme = "Bearer"
allow_private_upstream = true
""",
            encoding="utf-8",
        )

        ok_script = (
            "import os, urllib.request; "
            "req = urllib.request.Request("
            "os.environ['CORDON_PROXY_URL'] + '/mock/call', "
            "data=b'{}', "
            "headers={'X-Cordon-Proxy-Token': os.environ['CORDON_PROXY_TOKEN']}, "
            "method='POST'); "
            "r = urllib.request.urlopen(req, timeout=5.0); "
            "print(r.read().decode('utf-8'))"
        )
        rc = main(
            [
                "exec",
                "--repo",
                str(repo),
                "--mode",
                "ro",
                "--proxy-config",
                str(proxy_toml),
                "--ledger",
                str(db_path),
                "--artifact-dir",
                str(art_dir),
                "--",
                SANDBOX_PYTHON,
                "-c",
                ok_script,
            ]
        )
        io1 = capsys.readouterr()
        assert rc == 0, io1.err
        assert real_secret not in io1.out
        assert real_secret not in io1.err
        assert "[REDACTED]" in io1.out
        assert seen_auth == [f"Bearer {real_secret}"]

        # Now force a sandbox timeout and confirm clean teardown
        rc_to = main(
            [
                "exec",
                "--repo",
                str(repo),
                "--mode",
                "ro",
                "--timeout",
                "1.2",
                "--proxy-config",
                str(proxy_toml),
                "--ledger",
                str(db_path),
                "--artifact-dir",
                str(art_dir),
                "--",
                SANDBOX_PYTHON,
                "-c",
                "import time; time.sleep(10)",
            ]
        )
        io2 = capsys.readouterr()
        assert rc_to == 124
        assert real_secret not in io2.out
        assert real_secret not in io2.err

    # Verify zero secret bytes in SQLite files and all artifacts
    secret_bytes = real_secret.encode("utf-8")
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.exists():
            assert secret_bytes not in p.read_bytes(), f"Secret leaked in {p}"
    for art_file in art_dir.rglob("*"):
        if art_file.is_file():
            assert secret_bytes not in art_file.read_bytes(), f"Secret leaked in {art_file}"

    with RunLedger(db_path, create=False) as ledger:
        runs = ledger.list_runs(limit=10)
        assert len(runs) == 2
        proxy_events = [
            e
            for r in runs
            for e in ledger.get_events(r.run_id)
            if e.stage == "proxy"
        ]
        assert any(e.event_type == "PROXY_REQUEST" for e in proxy_events)

    # Zero leaked proxy socket dirs or running cordon scopes
    after_dirs = _list_proxy_temp_dirs()
    assert after_dirs - before_dirs == set()
    assert _list_active_cordon_scopes() == []
