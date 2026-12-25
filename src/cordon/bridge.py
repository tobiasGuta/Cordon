"""Self-contained in-sandbox loopback TCP to Unix-domain-socket bridge.

Mounted read-only at /cordon/bridge.py inside --unshare-net sandboxes.
Uses strictly Python 3.12+ standard library and stays completely silent on stdout.
"""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import threading

_CHUNK_BYTES = 65_536
_DEFAULT_SOCK_PATH = "/cordon/proxy.sock"


def _parse_args(argv: list[str]) -> tuple[str, list[str]]:
    sock_path = os.environ.get("CORDON_PROXY_SOCK") or _DEFAULT_SOCK_PATH
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            return sock_path, argv[i + 1 :]
        if arg == "--sock":
            if i + 1 >= len(argv) or not argv[i + 1]:
                raise ValueError("--sock requires a non-empty socket path")
            sock_path = argv[i + 1]
            i += 2
            continue
        raise ValueError(f"unexpected argument before '--': {arg!r}")
    raise ValueError("missing '-- <command>'")


def _safe_close(sock: socket.socket) -> None:
    try:
        sock.close()
    except OSError:
        pass


def _handle_client(client_sock: socket.socket, uds_path: str) -> None:
    uds_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        uds_sock.connect(uds_path)
    except OSError:
        _safe_close(uds_sock)
        _safe_close(client_sock)
        return

    state_lock = threading.Lock()
    remaining = 2

    def _done() -> None:
        nonlocal remaining
        with state_lock:
            remaining -= 1
            should_close = remaining == 0
        if should_close:
            _safe_close(client_sock)
            _safe_close(uds_sock)

    def _pump(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(_CHUNK_BYTES)
                if not data:
                    break
                dst.sendall(data)
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        except OSError:
            pass
        finally:
            _done()

    t1 = threading.Thread(target=_pump, args=(client_sock, uds_sock), daemon=True)
    t2 = threading.Thread(target=_pump, args=(uds_sock, client_sock), daemon=True)
    t1.start()
    t2.start()


def _accept_loop(listener: socket.socket, uds_path: str, stop_event: threading.Event) -> None:
    while not stop_event.is_set():
        try:
            client_sock, _ = listener.accept()
        except OSError:
            if stop_event.is_set():
                break
            continue
        t = threading.Thread(target=_handle_client, args=(client_sock, uds_path), daemon=True)
        t.start()


def main(argv: list[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else argv
    try:
        uds_path, child_cmd = _parse_args(raw_argv)
    except ValueError as exc:
        sys.stderr.write(f"cordon bridge: {exc}\n")
        return 2

    if not child_cmd:
        sys.stderr.write("cordon bridge: missing child command after '--'\n")
        return 2

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    stop_event = threading.Event()
    try:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.listen(64)
    except OSError as exc:
        _safe_close(listener)
        sys.stderr.write(f"cordon bridge: failed to bind loopback listener: {exc}\n")
        return 2

    accept_thread = threading.Thread(
        target=_accept_loop,
        args=(listener, uds_path, stop_event),
        daemon=True,
    )
    accept_thread.start()

    child_env = dict(os.environ)
    child_env["CORDON_PROXY_URL"] = f"http://127.0.0.1:{port}"

    proc: subprocess.Popen[bytes] | None = None

    def _forward_signal(signum: int, _frame: object) -> None:
        if proc is not None and proc.poll() is None:
            try:
                proc.send_signal(signum)
            except OSError:
                pass

    prev_term = signal.signal(signal.SIGTERM, _forward_signal)
    prev_int = signal.signal(signal.SIGINT, _forward_signal)

    try:
        proc = subprocess.Popen(child_cmd, env=child_env)
        rc = proc.wait()
    except OSError as exc:
        sys.stderr.write(f"cordon bridge: failed to exec {child_cmd[0]!r}: {exc}\n")
        return 127
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)
        stop_event.set()
        _safe_close(listener)

    if rc < 0:
        return 128 + abs(rc)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
