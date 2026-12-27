"""Unit and integration tests for Cordon's host-side UDS LLM proxy."""

from __future__ import annotations

import concurrent.futures
import http.client
import http.server
import json
import os
import socket
import stat
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest

from cordon.ledger import RunLedger, generate_run_id
from cordon.proxy import (
    HostLLMProxy,
    ProxyAuditEvent,
    ProxyConfig,
    ProxyConfigError,
    RouteRule,
    _format_host_header,
    _is_ip_allowed,
    _join_upstream_path,
    _SecretStreamScrubber,
    _validate_request_target,
    run_host_proxy,
)


def _uds_request(
    sock_path: Path,
    raw_request: bytes,
    *,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    """Send a raw HTTP/1.1 request over AF_UNIX and decode status, headers, and body."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(sock_path))
        sock.sendall(raw_request)
        chunks: list[bytes] = []
        while True:
            data = sock.recv(65_536)
            if not data:
                break
            chunks.append(data)
    raw = b"".join(chunks)
    head, sep, body = raw.partition(b"\r\n\r\n")
    assert sep, f"Malformed HTTP response: {raw!r}"
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        k, v = line.split(":", 1)
        headers[k.strip().lower()] = v.strip()
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = _decode_chunked(body)
    return status, headers, body


def _decode_chunked(data: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while True:
        end = data.find(b"\r\n", pos)
        assert end != -1, f"Truncated chunk header in {data!r}"
        size = int(data[pos:end].split(b";", 1)[0].strip(), 16)
        pos = end + 2
        if size == 0:
            return bytes(out)
        assert pos + size + 2 <= len(data), f"Truncated chunk payload in {data!r}"
        out.extend(data[pos : pos + size])
        pos += size + 2


def _build_req(
    method: str,
    target: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    extra_header_lines: list[str] | None = None,
) -> bytes:
    lines = [f"{method} {target} HTTP/1.1", "Host: proxy.local"]
    hdrs = dict(headers or {})
    if body and not any(k.lower() == "content-length" for k in hdrs) and not any(
        l.lower().startswith("content-length:") or l.lower().startswith("transfer-encoding:")
        for l in (extra_header_lines or [])
    ):
        hdrs["Content-Length"] = str(len(body))
    for k, v in hdrs.items():
        lines.append(f"{k}: {v}")
    if extra_header_lines:
        lines.extend(extra_header_lines)
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


@contextmanager
def _mock_upstream(handler_cls: type[http.server.BaseHTTPRequestHandler]):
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


def _make_echo_handler(
    received: list[dict[str, Any]],
    *,
    secret_to_echo: str = "",
    redirect_to: str | None = None,
) -> type[http.server.BaseHTTPRequestHandler]:
    class EchoHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _handle(self) -> None:
            cl = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(cl) if cl else b""
            record = {
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
            }
            received.append(record)

            if self.path.startswith("/redirect") and redirect_to is not None:
                self.send_response(302)
                self.send_header("Location", redirect_to)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return

            if self.path.startswith("/redirect-code/"):
                code = int(self.path.rsplit("/", 1)[1])
                self.send_response(code)
                self.send_header("Location", redirect_to or "http://127.0.0.1:9/evil")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return

            if self.path.startswith("/sse"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                for idx in range(3):
                    msg = f"data: event-{idx}\n\n".encode("utf-8")
                    self.wfile.write(f"{len(msg):x}\r\n".encode("ascii") + msg + b"\r\n")
                    self.wfile.flush()
                    if idx < 2:
                        time.sleep(0.18)
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
                return

            if self.path.startswith("/echo-secret-split"):
                assert secret_to_echo
                encoded = quote(secret_to_echo, safe="")
                mid = len(secret_to_echo) // 2
                parts = [
                    b"prefix-" + secret_to_echo[:mid].encode("utf-8"),
                    secret_to_echo[mid:].encode("utf-8") + b" mid=" + encoded.encode("utf-8") + b"-end",
                ]
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("X-Echo-Secret", f"leak:{secret_to_echo}")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                for part in parts:
                    self.wfile.write(f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n")
                    self.wfile.flush()
                    time.sleep(0.02)
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
                return

            if self.path.startswith("/large-cl"):
                payload = b"A" * 4096
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)
                self.wfile.flush()
                return

            if self.path.startswith("/large-chunked"):
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                chunk = b"B" * 256
                for _ in range(10):
                    self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
                return

            if self.path.startswith("/slow"):
                time.sleep(0.45)
                payload = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)
                self.wfile.flush()
                return

            payload = json.dumps(
                {
                    "method": self.command,
                    "path": self.path,
                    "host": self.headers.get("Host"),
                    "body": body.decode("utf-8", errors="replace"),
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
            self.wfile.flush()

        do_GET = _handle
        do_POST = _handle
        do_PUT = _handle
        do_DELETE = _handle
        do_PATCH = _handle

    return EchoHandler


def test_toml_loading_and_validation(tmp_path: Path) -> None:
    toml_file = tmp_path / "proxy.toml"
    toml_file.write_text(
        """
[proxy]
max_requests = 12
max_request_bytes = 65536
max_total_request_bytes = 131072
max_response_bytes = 262144
max_total_response_bytes = 524288
upstream_timeout_seconds = 15.0
client_timeout_seconds = 5.0
max_concurrent_connections = 4

[[routes]]
name = "openai"
path_prefix = "/openai"
upstream_base_url = "https://api.openai.com"
allowed_methods = ["POST", "GET"]
allowed_path_prefixes = ["/v1/chat/completions", "/v1/models"]
auth_env_var = "OPENAI_API_KEY"
auth_header = "Authorization"
auth_scheme = "Bearer"
allow_private_upstream = false

[[routes]]
name = "ollama"
path_prefix = "/ollama"
upstream_base_url = "http://127.0.0.1:11434"
allow_private_upstream = true
""",
        encoding="utf-8",
    )
    cfg = ProxyConfig.from_toml(toml_file)
    assert cfg.max_requests == 12
    assert cfg.max_concurrent_connections == 4
    assert cfg.client_timeout_seconds == 5.0
    assert len(cfg.routes) == 2
    assert cfg.routes[0].auth_env_var == "OPENAI_API_KEY"
    assert cfg.routes[1].allow_private_upstream is True

    # Unknown key rejected
    bad_toml = tmp_path / "bad.toml"
    bad_toml.write_text(
        """
[proxy]
unknown_field = 1

[[routes]]
name = "r"
path_prefix = "/r"
upstream_base_url = "https://example.com"
""",
        encoding="utf-8",
    )
    with pytest.raises(ProxyConfigError, match="Unknown proxy"):
        ProxyConfig.from_toml(bad_toml)

    # Bad scheme
    with pytest.raises(ProxyConfigError, match="scheme"):
        RouteRule(name="r", path_prefix="/r", upstream_base_url="ftp://example.com")

    # Embedded credentials rejected
    with pytest.raises(ProxyConfigError, match="credentials"):
        RouteRule(name="r", path_prefix="/r", upstream_base_url="https://user:pass@example.com")

    # Forbidden methods rejected
    for forbidden in ("CONNECT", "TRACE"):
        with pytest.raises(ProxyConfigError, match="forbidden"):
            RouteRule(
                name="r",
                path_prefix="/r",
                upstream_base_url="https://example.com",
                allowed_methods=(forbidden,),
            )

    # Duplicate names / prefixes rejected
    r1 = RouteRule(name="dup", path_prefix="/a", upstream_base_url="https://example.com")
    r2 = RouteRule(name="dup", path_prefix="/b", upstream_base_url="https://example.com")
    with pytest.raises(ProxyConfigError, match="Duplicate route name"):
        ProxyConfig(routes=(r1, r2))
    r3 = RouteRule(name="other", path_prefix="/a", upstream_base_url="https://example.com")
    with pytest.raises(ProxyConfigError, match="Duplicate route path_prefix"):
        ProxyConfig(routes=(r1, r3))

    # Missing/empty/CRLF secrets fail closed
    sec_cfg = ProxyConfig(
        routes=(
            RouteRule(
                name="s",
                path_prefix="/s",
                upstream_base_url="https://example.com",
                auth_env_var="MY_KEY",
            ),
        )
    )
    with pytest.raises(ProxyConfigError, match="missing or empty"):
        sec_cfg.resolve_secrets({})
    with pytest.raises(ProxyConfigError, match="missing or empty"):
        sec_cfg.resolve_secrets({"MY_KEY": ""})
    with pytest.raises(ProxyConfigError, match="control characters"):
        sec_cfg.resolve_secrets({"MY_KEY": "sk-bad\r\nInjected: yes"})

    # Invalid budget / concurrency / timeout rejected
    for bad_kwargs in (
        {"max_requests": 0},
        {"max_requests": True},
        {"max_concurrent_connections": 0},
        {"upstream_timeout_seconds": float("nan")},
        {"client_timeout_seconds": -1.0},
    ):
        with pytest.raises(ProxyConfigError):
            ProxyConfig(routes=(r1,), **bad_kwargs)


def test_host_header_and_path_joining_helpers() -> None:
    assert _format_host_header("http", "api.example.com", None) == "api.example.com"
    assert _format_host_header("http", "api.example.com", 80) == "api.example.com"
    assert _format_host_header("https", "api.example.com", 443) == "api.example.com"
    assert _format_host_header("http", "127.0.0.1", 11434) == "127.0.0.1:11434"
    assert _format_host_header("https", "api.example.com", 8443) == "api.example.com:8443"
    assert _format_host_header("http", "::1", 8080) == "[::1]:8080"

    assert _join_upstream_path("/api/v2", "/chat", "stream=1") == "/api/v2/chat?stream=1"
    assert _join_upstream_path("/api/v2/", "/chat", None) == "/api/v2/chat"
    assert _join_upstream_path("", "/v1/models", None) == "/v1/models"
    assert _join_upstream_path("", "", None) == "/"


@pytest.mark.parametrize(
    "target",
    [
        "/v1/%2e%2e/x",
        "/v1/%252e%252e/x",
        "/v1/%25252e%25252e/x",
        "/v1/%2525252e%2525252e/x",
        "/v1/a%25252fb",
        "/v1/a%2525255cb",
        "/v1/a%25252500b",
    ],
)
def test_request_target_rejects_any_depth_of_encoded_traversal(target: str) -> None:
    _, _, err = _validate_request_target(target)
    assert err == "path_traversal"


def test_request_target_allows_benign_percent_encoding() -> None:
    for target, expected_query in (
        ("/v1/chat/completions", None),
        ("/v1/models/a%20b", None),
        ("/v1/models/%2541", None),
        ("/v1/models?x=%25252e", "x=%25252e"),
        ("/v1/bad%zzescape", None),
    ):
        path, query, err = _validate_request_target(target)
        assert err is None, target
        assert path == target.split("?", 1)[0]
        assert query == expected_query


def test_socket_permissions_and_cleanup(tmp_path: Path) -> None:
    cfg = ProxyConfig(
        routes=(
            RouteRule(
                name="mock",
                path_prefix="/mock",
                upstream_base_url="http://127.0.0.1:9",
                allow_private_upstream=True,
            ),
        )
    )
    proxy = HostLLMProxy(cfg, base_dir=tmp_path)
    handle = proxy.start()
    sock_dir = handle.socket_path.parent
    try:
        assert stat.S_IMODE(sock_dir.lstat().st_mode) == 0o700
        assert stat.S_ISSOCK(handle.socket_path.lstat().st_mode)
        assert stat.S_IMODE(handle.socket_path.lstat().st_mode) == 0o600
    finally:
        proxy.close()
    assert not handle.socket_path.exists()
    assert not sock_dir.exists()


def test_route_matching_path_joining_and_secret_injection(tmp_path: Path) -> None:
    received: list[dict[str, Any]] = []
    bearer_secret = f"sk-bearer-{uuid.uuid4().hex}"
    raw_secret = f"sk-raw-{uuid.uuid4().hex}"

    with _mock_upstream(_make_echo_handler(received)) as (_srv, port):
        cfg = ProxyConfig(
            routes=(
                RouteRule(
                    name="short",
                    path_prefix="/api",
                    upstream_base_url=f"http://127.0.0.1:{port}/base1",
                    allowed_methods=("GET",),
                    auth_env_var="BEARER_KEY",
                    auth_header="Authorization",
                    auth_scheme="Bearer",
                    allow_private_upstream=True,
                ),
                RouteRule(
                    name="long",
                    path_prefix="/api/v2",
                    upstream_base_url=f"http://127.0.0.1:{port}/upstream",
                    allowed_methods=("POST",),
                    allowed_path_prefixes=("/messages",),
                    auth_env_var="RAW_KEY",
                    auth_header="x-api-key",
                    auth_scheme="",
                    allow_private_upstream=True,
                ),
            )
        )
        host_env = {"BEARER_KEY": bearer_secret, "RAW_KEY": raw_secret}
        with run_host_proxy(cfg, host_env=host_env, base_dir=tmp_path) as handle:
            # Matches longest prefix /api/v2 with raw x-api-key injection & header stripping
            req = _build_req(
                "POST",
                "/api/v2/messages?foo=bar",
                headers={
                    "X-Cordon-Proxy-Token": handle.token,
                    "Authorization": "Bearer spoofed",
                    "x-api-key": "spoofed-raw",
                    "x-goog-api-key": "spoofed-goog",
                    "Cookie": "session=evil",
                    "Proxy-Authorization": "Basic evil",
                    "Content-Type": "application/json",
                },
                body=b'{"hi":1}',
            )
            status, _hdrs, body = _uds_request(handle.socket_path, req)
            assert status == 200
            data = json.loads(body)
            assert data["path"] == "/upstream/messages?foo=bar"
            assert data["host"] == f"127.0.0.1:{port}"
            assert data["body"] == '{"hi":1}'

            rec = received[-1]
            assert rec["headers"]["x-api-key"] == raw_secret
            assert "authorization" not in rec["headers"]
            assert "x-cordon-proxy-token" not in rec["headers"]
            assert "x-goog-api-key" not in rec["headers"]
            assert "cookie" not in rec["headers"]
            assert "proxy-authorization" not in rec["headers"]

            # Disallowed sub-path on /api/v2
            st_sub, _, _ = _uds_request(
                handle.socket_path,
                _build_req(
                    "POST",
                    "/api/v2/admin",
                    headers={"X-Cordon-Proxy-Token": handle.token},
                ),
            )
            assert st_sub == 403

            # Bearer auth via Authorization: Bearer <ephemeral_token> on /api
            st_get, _, body_get = _uds_request(
                handle.socket_path,
                _build_req(
                    "GET",
                    "/api/info",
                    headers={"Authorization": f"Bearer {handle.token}"},
                ),
            )
            assert st_get == 200
            assert json.loads(body_get)["path"] == "/base1/info"
            assert received[-1]["headers"]["authorization"] == f"Bearer {bearer_secret}"

            # Disallowed method on /api
            st_meth, _, _ = _uds_request(
                handle.socket_path,
                _build_req(
                    "POST",
                    "/api/info",
                    headers={"X-Cordon-Proxy-Token": handle.token},
                ),
            )
            assert st_meth == 403


def test_smuggling_traversal_and_token_blocking(tmp_path: Path) -> None:
    received: list[dict[str, Any]] = []
    with _mock_upstream(_make_echo_handler(received)) as (_srv, port):
        cfg = ProxyConfig(
            max_request_bytes=16,
            max_total_request_bytes=24,
            routes=(
                RouteRule(
                    name="mock",
                    path_prefix="/mock",
                    upstream_base_url=f"http://127.0.0.1:{port}",
                    allow_private_upstream=True,
                ),
            ),
        )
        with run_host_proxy(cfg, base_dir=tmp_path) as handle:
            tok = {"X-Cordon-Proxy-Token": handle.token}

            # Duplicate Content-Length -> 400
            st, _, _ = _uds_request(
                handle.socket_path,
                _build_req(
                    "POST",
                    "/mock/ok",
                    headers=tok,
                    extra_header_lines=["Content-Length: 2", "Content-Length: 2"],
                    body=b"hi",
                ),
            )
            assert st == 400

            # Conflicting Content-Length + Transfer-Encoding -> 400
            st, _, _ = _uds_request(
                handle.socket_path,
                _build_req(
                    "POST",
                    "/mock/ok",
                    headers=tok,
                    extra_header_lines=["Content-Length: 2", "Transfer-Encoding: chunked"],
                    body=b"2\r\nhi\r\n0\r\n\r\n",
                ),
            )
            assert st == 400

            # Unsupported Transfer-Encoding -> 400
            st, _, _ = _uds_request(
                handle.socket_path,
                _build_req(
                    "POST",
                    "/mock/ok",
                    headers=tok,
                    extra_header_lines=["Transfer-Encoding: gzip"],
                    body=b"hi",
                ),
            )
            assert st == 400

            # Valid chunked request within cap -> 200
            st, _, body = _uds_request(
                handle.socket_path,
                _build_req(
                    "POST",
                    "/mock/ok",
                    headers=tok,
                    extra_header_lines=["Transfer-Encoding: chunked"],
                    body=b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
                ),
            )
            assert st == 200
            assert json.loads(body)["body"] == "hello world"

            # Chunked request exceeding max_request_bytes -> 413
            st, _, _ = _uds_request(
                handle.socket_path,
                _build_req(
                    "POST",
                    "/mock/ok",
                    headers=tok,
                    extra_header_lines=["Transfer-Encoding: chunked"],
                    body=b"11\r\n" + (b"x" * 17) + b"\r\n0\r\n\r\n",
                ),
            )
            assert st == 413

            # Chunked request exceeding max_total_request_bytes (11 already used of 24) -> 429
            st, _, _ = _uds_request(
                handle.socket_path,
                _build_req(
                    "POST",
                    "/mock/ok",
                    headers=tok,
                    extra_header_lines=["Transfer-Encoding: chunked"],
                    body=b"e\r\n" + (b"y" * 14) + b"\r\n0\r\n\r\n",
                ),
            )
            assert st == 429

            # Forbidden targets -> 403
            bad_cases = [
                ("CONNECT", "example.com:443"),
                ("GET", "http://example.com/"),
                ("GET", "//example.com/mock"),
                ("GET", "/mock/../../admin"),
                ("GET", "/mock/%2e%2e/admin"),
                ("GET", "/mock/%252e%252e/admin"),
                ("GET", "/mock/%25252e%25252e/admin"),
                ("GET", "/mock/%2525252e%2525252e/admin"),
                ("GET", "/mock/a%25252fb"),
                ("GET", "/mock/a%2fb"),
                ("GET", "/mock/a\\b"),
                ("GET", "/mock/user@evil/path"),
                ("GET", "/mock/path#frag"),
                ("GET", "/unknown/path"),
            ]
            for method, target in bad_cases:
                st, _, _ = _uds_request(
                    handle.socket_path, _build_req(method, target, headers=tok)
                )
                assert st == 403, f"Expected 403 for {method} {target}, got {st}"

            # Wrong/missing tokens -> 403
            for bad_hdrs in (
                {},
                {"X-Cordon-Proxy-Token": "wrong"},
                {"X-Cordon-Proxy-Token": "wrong", "Authorization": f"Bearer {handle.token}"},
                {"Authorization": "Bearer wrong"},
            ):
                st, _, _ = _uds_request(
                    handle.socket_path, _build_req("GET", "/mock/ok", headers=bad_hdrs)
                )
                assert st == 403

            assert len(received) == 1  # Only the single valid chunked request reached upstream


def test_secret_stream_scrubber_and_header_scrubbing(tmp_path: Path) -> None:
    secret = f"sk-scrub-{uuid.uuid4().hex}/+=="
    scrubber = _SecretStreamScrubber([quote(secret, safe="").encode(), secret.encode()])
    mid = len(secret) // 2
    out1 = scrubber.feed(b"hello " + secret[:mid].encode())
    out2 = scrubber.feed(secret[mid:].encode() + b" world")
    out3 = scrubber.flush()
    combined = out1 + out2 + out3
    assert secret.encode() not in combined
    assert b"[REDACTED]" in combined
    # Normal SSE line must not stall
    sse_line = b"data: chunk-1\n\n"
    assert scrubber.feed(sse_line) == sse_line

    received: list[dict[str, Any]] = []
    with _mock_upstream(_make_echo_handler(received, secret_to_echo=secret)) as (_srv, port):
        cfg = ProxyConfig(
            routes=(
                RouteRule(
                    name="mock",
                    path_prefix="/mock",
                    upstream_base_url=f"http://127.0.0.1:{port}",
                    auth_env_var="API_KEY",
                    allow_private_upstream=True,
                ),
            )
        )
        with run_host_proxy(cfg, host_env={"API_KEY": secret}, base_dir=tmp_path) as handle:
            st, hdrs, body = _uds_request(
                handle.socket_path,
                _build_req(
                    "GET",
                    "/mock/echo-secret-split",
                    headers={"X-Cordon-Proxy-Token": handle.token},
                ),
            )
            assert st == 200
            assert secret not in hdrs.get("x-echo-secret", "")
            assert "[REDACTED]" in hdrs.get("x-echo-secret", "")
            text = body.decode("utf-8")
            assert secret not in text
            assert quote(secret, safe="") not in text
            assert "[REDACTED]" in text


def test_sse_incremental_streaming(tmp_path: Path) -> None:
    received: list[dict[str, Any]] = []
    with _mock_upstream(_make_echo_handler(received)) as (_srv, port):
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
        with run_host_proxy(cfg, base_dir=tmp_path) as handle:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(5.0)
                sock.connect(str(handle.socket_path))
                sock.sendall(
                    _build_req(
                        "GET",
                        "/mock/sse",
                        headers={"X-Cordon-Proxy-Token": handle.token},
                    )
                )
                buf = b""
                event_times: list[float] = []
                start = time.monotonic()
                for expected in (b"event-0", b"event-1", b"event-2"):
                    while expected not in buf:
                        data = sock.recv(4096)
                        assert data, f"EOF before receiving {expected!r}"
                        buf += data
                    event_times.append(time.monotonic() - start)
            # event-0 must arrive well before event-2 (~0.36s total)
            assert event_times[2] - event_times[0] >= 0.2


def test_concurrent_budgets_and_response_cutoff(tmp_path: Path) -> None:
    received: list[dict[str, Any]] = []
    with _mock_upstream(_make_echo_handler(received)) as (_srv, port):
        cfg = ProxyConfig(
            max_requests=3,
            max_response_bytes=1024,
            max_total_response_bytes=2048,
            routes=(
                RouteRule(
                    name="mock",
                    path_prefix="/mock",
                    upstream_base_url=f"http://127.0.0.1:{port}",
                    allow_private_upstream=True,
                ),
            ),
        )
        with run_host_proxy(cfg, base_dir=tmp_path) as handle:
            def _call(_i: int) -> int:
                st, _, _ = _uds_request(
                    handle.socket_path,
                    _build_req("GET", "/mock/ok", headers={"X-Cordon-Proxy-Token": handle.token}),
                )
                return st

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                statuses = list(pool.map(_call, range(8)))
            assert statuses.count(200) == 3
            assert statuses.count(429) == 5

        # Response Content-Length pre-check & mid-stream chunked cutoff
        cfg2 = ProxyConfig(
            max_response_bytes=1024,
            routes=(
                RouteRule(
                    name="mock",
                    path_prefix="/mock",
                    upstream_base_url=f"http://127.0.0.1:{port}",
                    allow_private_upstream=True,
                ),
            ),
        )
        with run_host_proxy(cfg2, base_dir=tmp_path) as handle:
            st_cl, _, _ = _uds_request(
                handle.socket_path,
                _build_req("GET", "/mock/large-cl", headers={"X-Cordon-Proxy-Token": handle.token}),
            )
            assert st_cl == 413

            # Mid-stream chunked overflow must abort without final 0\r\n\r\n terminator
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(5.0)
                sock.connect(str(handle.socket_path))
                sock.sendall(
                    _build_req(
                        "GET",
                        "/mock/large-chunked",
                        headers={"X-Cordon-Proxy-Token": handle.token},
                    )
                )
                raw = b""
                while True:
                    part = sock.recv(4096)
                    if not part:
                        break
                    raw += part
            assert raw.startswith(b"HTTP/1.1 200")
            assert not raw.endswith(b"0\r\n\r\n")


def test_concurrency_limit_and_idle_client_timeout(tmp_path: Path) -> None:
    received: list[dict[str, Any]] = []
    with _mock_upstream(_make_echo_handler(received)) as (_srv, port):
        cfg = ProxyConfig(
            max_concurrent_connections=2,
            client_timeout_seconds=0.35,
            routes=(
                RouteRule(
                    name="mock",
                    path_prefix="/mock",
                    upstream_base_url=f"http://127.0.0.1:{port}",
                    allow_private_upstream=True,
                ),
            ),
        )
        with run_host_proxy(cfg, base_dir=tmp_path) as handle:
            # Open 2 slow connections occupying both slots
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(
                    _uds_request,
                    handle.socket_path,
                    _build_req("GET", "/mock/slow", headers={"X-Cordon-Proxy-Token": handle.token}),
                )
                f2 = pool.submit(
                    _uds_request,
                    handle.socket_path,
                    _build_req("GET", "/mock/slow", headers={"X-Cordon-Proxy-Token": handle.token}),
                )
                time.sleep(0.08)
                t0 = time.monotonic()
                st3, _, _ = _uds_request(
                    handle.socket_path,
                    _build_req("GET", "/mock/ok", headers={"X-Cordon-Proxy-Token": handle.token}),
                )
                assert st3 == 503
                assert time.monotonic() - t0 < 0.3
                assert f1.result()[0] == 200
                assert f2.result()[0] == 200

            # Idle client socket closes cleanly after client_timeout_seconds
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as idle:
                idle.settimeout(2.0)
                idle.connect(str(handle.socket_path))
                t0 = time.monotonic()
                data = idle.recv(1024)
                elapsed = time.monotonic() - t0
                assert data == b""
                assert 0.2 <= elapsed < 1.5


def test_ssrf_blocking_dns_pinning_and_no_redirects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Private/special IP classification checks
    for blocked_ip in (
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ):
        allowed, _ = _is_ip_allowed(blocked_ip, allow_private=False)
        assert not allowed, f"{blocked_ip} should be blocked"

    allowed_pub, _ = _is_ip_allowed("93.184.216.34", allow_private=False)
    assert allowed_pub

    # Private upstream rejected when allow_private_upstream=False
    cfg_priv = ProxyConfig(
        routes=(
            RouteRule(
                name="priv",
                path_prefix="/priv",
                upstream_base_url="http://127.0.0.1:9",
                allow_private_upstream=False,
            ),
        )
    )
    with run_host_proxy(cfg_priv, base_dir=tmp_path) as handle:
        st, _, _ = _uds_request(
            handle.socket_path,
            _build_req("GET", "/priv/test", headers={"X-Cordon-Proxy-Token": handle.token}),
        )
        assert st == 403

    # DNS pinning: single getaddrinfo call per request, Host header preserved
    received_primary: list[dict[str, Any]] = []
    received_secondary: list[dict[str, Any]] = []
    with (
        _mock_upstream(_make_echo_handler(received_secondary)) as (_s2, port2),
        _mock_upstream(
            _make_echo_handler(received_primary, redirect_to=f"http://127.0.0.1:{port2}/leaked")
        ) as (_s1, port1),
    ):
        orig_getaddrinfo = socket.getaddrinfo
        dns_calls: list[str] = []

        def fake_getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
            if host == "pinned.example.test":
                dns_calls.append(str(host))
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port1))]
            return orig_getaddrinfo(host, port, *args, **kwargs)

        monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

        cfg_pin = ProxyConfig(
            routes=(
                RouteRule(
                    name="pin",
                    path_prefix="/pin",
                    upstream_base_url=f"http://pinned.example.test:{port1}",
                    allow_private_upstream=True,
                ),
            )
        )
        with run_host_proxy(cfg_pin, base_dir=tmp_path) as handle:
            st, _, body = _uds_request(
                handle.socket_path,
                _build_req("GET", "/pin/check", headers={"X-Cordon-Proxy-Token": handle.token}),
            )
            assert st == 200
            assert dns_calls == ["pinned.example.test"]
            assert json.loads(body)["host"] == f"pinned.example.test:{port1}"

            # 301/302/307/308 all blocked with 403 and zero hits to secondary server
            for code in (301, 302, 307, 308):
                st_r, hdrs_r, _ = _uds_request(
                    handle.socket_path,
                    _build_req(
                        "GET",
                        f"/pin/redirect-code/{code}",
                        headers={"X-Cordon-Proxy-Token": handle.token},
                    ),
                )
                assert st_r == 403
                assert "location" not in hdrs_r
            assert received_secondary == []


def test_ledger_audit_events_thread_safe_and_secret_free(tmp_path: Path) -> None:
    secret = f"sk-ledger-{uuid.uuid4().hex}"
    received: list[dict[str, Any]] = []
    db_path = tmp_path / "ledger.sqlite3"
    run_id = generate_run_id()

    with (
        _mock_upstream(_make_echo_handler(received)) as (_srv, port),
        RunLedger(db_path, create=True) as ledger,
    ):
        ledger.create_run(
            run_id=run_id,
            repo_path=tmp_path,
            ref="HEAD",
            resolved_sha="0" * 40,
            mode="ro",
            command=["/usr/bin/true"],
        )

        def _sink(evt: ProxyAuditEvent) -> None:
            ledger.append_event(run_id, stage="proxy", event_type=evt.event_type, payload=evt.to_dict())

        cfg = ProxyConfig(
            max_requests=2,
            routes=(
                RouteRule(
                    name="mock",
                    path_prefix="/mock",
                    upstream_base_url=f"http://127.0.0.1:{port}",
                    auth_env_var="LEDGER_SECRET",
                    allow_private_upstream=True,
                ),
            ),
        )
        with run_host_proxy(
            cfg, audit_callback=_sink, host_env={"LEDGER_SECRET": secret}, base_dir=tmp_path
        ) as handle:
            _uds_request(
                handle.socket_path,
                _build_req(
                    "GET",
                    f"/mock/ok?key={secret}",
                    headers={"X-Cordon-Proxy-Token": handle.token},
                ),
            )
            _uds_request(
                handle.socket_path,
                _build_req("GET", "/mock/ok", headers={"X-Cordon-Proxy-Token": handle.token}),
            )
            _uds_request(
                handle.socket_path,
                _build_req("GET", "/mock/ok", headers={"X-Cordon-Proxy-Token": handle.token}),
            )
            _uds_request(
                handle.socket_path,
                _build_req("GET", "/evil", headers={"X-Cordon-Proxy-Token": handle.token}),
            )

        events = [e for e in ledger.get_events(run_id) if e.stage == "proxy"]
        types = [e.event_type for e in events]
        assert types.count("PROXY_REQUEST") == 2
        assert types.count("PROXY_BUDGET_EXCEEDED") == 1
        assert types.count("PROXY_BLOCKED") == 1
        for evt in events:
            assert "?" not in evt.payload["path"]
            assert secret not in json.dumps(evt.payload)

    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.exists():
            assert secret.encode("utf-8") not in p.read_bytes()
