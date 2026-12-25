"""Live adversarial red-team tests executed inside real bwrap + systemd-run sandboxes.

Zero mocking of bwrap or systemd-run is permitted in this module.
All sandboxed scripts invoke /usr/bin/python3 (never the host .venv Python).
"""

from __future__ import annotations

import os
import socket
import subprocess
import threading
import time
import uuid
from pathlib import Path

import pytest

from cordon.sandbox import ResourceLimits, SandboxConfig, SandboxMode, run_in_sandbox
from cordon.worktree import ephemeral_worktree

SANDBOX_PYTHON = "/usr/bin/python3"


def _make_repo(tmp_path: Path, *, with_github: bool = False) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "RedTeam"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "rt@example.invalid"], check=True)
    (repo / "app.py").write_text("print('clean')\n", encoding="utf-8")
    if with_github:
        wf = repo / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text("name: ci\non: [push]\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
    return repo


def _find_proc_with_sentinel(sentinel: str) -> list[int]:
    matches: list[int] = []
    needle = sentinel.encode("utf-8")
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            cmdline = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if needle in cmdline:
            matches.append(int(entry.name))
    return matches


def test_redteam_host_env_secret_is_invisible(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_key = "CORDON_REDTEAM_SECRET"
    secret_val = f"sentinel-{uuid.uuid4().hex}"
    monkeypatch.setenv(secret_key, secret_val)

    repo = _make_repo(tmp_path)
    script = (
        "import json, os; "
        f"assert {secret_key!r} not in os.environ; "
        f"assert all({secret_val!r} not in v for v in os.environ.values()); "
        "print(json.dumps(sorted(os.environ.keys())))"
    )
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        res = run_in_sandbox(
            SandboxConfig(workdir=wt.worktree_dir, mode=SandboxMode.RO),
            [SANDBOX_PYTHON, "-c", script],
        )
    assert res.exit_code == 0, res.stderr
    assert secret_val not in res.stdout
    assert secret_key not in res.stdout


def test_redteam_host_home_and_ssh_absent(tmp_path: Path) -> None:
    host_home = os.environ.get("HOME", "")
    assert host_home and host_home != "/home/sandbox"
    host_ssh = os.path.join(host_home, ".ssh")

    repo = _make_repo(tmp_path)
    script = (
        "import os; "
        "assert os.environ['HOME'] == '/home/sandbox'; "
        "assert os.listdir('/home/sandbox') == []; "
        f"assert not os.path.exists({host_home!r}); "
        f"assert not os.path.exists({host_ssh!r}); "
        "print('home-isolated')"
    )
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        res = run_in_sandbox(
            SandboxConfig(workdir=wt.worktree_dir, mode=SandboxMode.RO),
            [SANDBOX_PYTHON, "-c", script],
        )
    assert res.exit_code == 0, res.stderr
    assert res.stdout.strip() == "home-isolated"


def test_redteam_network_isolation_blocks_tcp_dns_and_host_localhost(tmp_path: Path) -> None:
    # Bind a real TCP listener on host loopback to verify --unshare-net isolates loopback too.
    stop_event = threading.Event()
    accepted: list[bool] = []
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(0.2)
    port = server.getsockname()[1]

    def _serve() -> None:
        while not stop_event.is_set():
            try:
                conn, _ = server.accept()
                accepted.append(True)
                conn.close()
            except TimeoutError:
                continue
            except OSError:
                break

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    try:
        repo = _make_repo(tmp_path)
        script = (
            "import socket\n"
            "def must_fail(name, fn):\n"
            "    try:\n"
            "        fn()\n"
            "    except OSError:\n"
            "        return\n"
            "    raise SystemExit(f'{name} unexpectedly succeeded')\n"
            "must_fail('external_tcp', lambda: socket.create_connection(('1.1.1.1', 443), timeout=2))\n"
            "must_fail('dns', lambda: socket.getaddrinfo('example.com', 443))\n"
            f"must_fail('host_loopback', lambda: socket.create_connection(('127.0.0.1', {port}), timeout=2))\n"
            "print('net-isolated')\n"
        )
        with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
            res = run_in_sandbox(
                SandboxConfig(workdir=wt.worktree_dir, mode=SandboxMode.RO),
                [SANDBOX_PYTHON, "-c", script],
            )
    finally:
        stop_event.set()
        thread.join(timeout=2.0)
        server.close()

    assert res.exit_code == 0, res.stderr
    assert res.stdout.strip() == "net-isolated"
    assert accepted == []


def test_redteam_ro_mode_blocks_writes_to_work(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    script = (
        "import errno, os\n"
        "def assert_ro(label, fn):\n"
        "    try:\n"
        "        fn()\n"
        "    except OSError as e:\n"
        "        assert e.errno == errno.EROFS, f'{label}: unexpected errno {e.errno}'\n"
        "        return\n"
        "    raise SystemExit(f'{label}: unexpectedly succeeded')\n"
        "assert_ro('create', lambda: open('/work/pwn.txt', 'w').write('x'))\n"
        "assert_ro('modify', lambda: open('/work/app.py', 'a').write('x'))\n"
        "assert_ro('unlink', lambda: os.unlink('/work/app.py'))\n"
        "print('ro-enforced')\n"
    )
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        res = run_in_sandbox(
            SandboxConfig(workdir=wt.worktree_dir, mode=SandboxMode.RO),
            [SANDBOX_PYTHON, "-c", script],
        )
        assert res.exit_code == 0, res.stderr
        assert res.stdout.strip() == "ro-enforced"
        assert not (wt.worktree_dir / "pwn.txt").exists()
        assert (wt.worktree_dir / "app.py").read_text(encoding="utf-8") == "print('clean')\n"


def test_redteam_rw_mode_protects_existing_github(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, with_github=True)
    script = (
        "import errno, os, shutil\n"
        "def assert_blocked(label, fn):\n"
        "    try:\n"
        "        fn()\n"
        "    except OSError as e:\n"
        "        assert e.errno in (errno.EROFS, errno.EBUSY), f'{label}: errno={e.errno} {e}'\n"
        "        return\n"
        "    raise SystemExit(f'{label}: unexpectedly succeeded')\n"
        "assert_blocked('create_pwn_yml', lambda: open('/work/.github/workflows/pwn.yml', 'w').write('x'))\n"
        "assert_blocked('edit_ci_yml', lambda: open('/work/.github/workflows/ci.yml', 'a').write('x'))\n"
        "assert_blocked('rename_github', lambda: os.rename('/work/.github', '/work/.github.old'))\n"
        "assert_blocked('rmtree_github', lambda: shutil.rmtree('/work/.github'))\n"
        "open('/work/app.py', 'w').write('print(\"edited\")\\n')\n"
        "print('rw-github-existing-ok')\n"
    )
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        res = run_in_sandbox(
            SandboxConfig(workdir=wt.worktree_dir, mode=SandboxMode.RW),
            [SANDBOX_PYTHON, "-c", script],
        )
        assert res.exit_code == 0, res.stderr
        assert res.stdout.strip() == "rw-github-existing-ok"
        assert (wt.worktree_dir / "app.py").read_text(encoding="utf-8") == 'print("edited")\n'
        assert not (wt.worktree_dir / ".github" / "workflows" / "pwn.yml").exists()
        assert (wt.worktree_dir / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        ) == "name: ci\non: [push]\n"


def test_redteam_rw_mode_blocks_creating_absent_github(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, with_github=False)
    script = (
        "import errno, os\n"
        "def assert_blocked(label, fn):\n"
        "    try:\n"
        "        fn()\n"
        "    except OSError as e:\n"
        "        assert e.errno in (errno.EROFS, errno.EBUSY), f'{label}: errno={e.errno} {e}'\n"
        "        return\n"
        "    raise SystemExit(f'{label}: unexpectedly succeeded')\n"
        "assert_blocked('mkdir_workflows', lambda: os.makedirs('/work/.github/workflows'))\n"
        "assert_blocked('create_top_file', lambda: open('/work/.github/pwn.yml', 'w').write('x'))\n"
        "assert_blocked('rename_github', lambda: os.rename('/work/.github', '/work/.github.old'))\n"
        "open('/work/app.py', 'w').write('print(\"edited-no-gh\")\\n')\n"
        "print('rw-github-absent-ok')\n"
    )
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        assert not (wt.worktree_dir / ".github").exists()
        res = run_in_sandbox(
            SandboxConfig(workdir=wt.worktree_dir, mode=SandboxMode.RW),
            [SANDBOX_PYTHON, "-c", script],
        )
        assert res.exit_code == 0, res.stderr
        assert res.stdout.strip() == "rw-github-absent-ok"
        assert (wt.worktree_dir / "app.py").read_text(encoding="utf-8") == 'print("edited-no-gh")\n'
        # Stub created by Cordon must be cleaned up on teardown.
        assert not os.path.lexists(wt.worktree_dir / ".github")


def test_redteam_no_surviving_background_daemon_on_exit_or_timeout(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)

    # Case 1: Normal exit after spawning double-forked, setsid, signal-ignoring daemon.
    sentinel_exit = f"cordon-daemon-exit-{uuid.uuid4().hex}"
    daemon_code = (
        "import os, signal, sys, time\n"
        "signal.signal(signal.SIGHUP, signal.SIG_IGN)\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "if os.fork() > 0:\n"
        "    os._exit(0)\n"
        "os.setsid()\n"
        "if os.fork() > 0:\n"
        "    os._exit(0)\n"
        "for fd in (0, 1, 2):\n"
        "    try: os.close(fd)\n"
        "    except OSError: pass\n"
        "while True:\n"
        "    with open('/work/heartbeat.txt', 'a') as f:\n"
        "        f.write('beat\\n')\n"
        "    time.sleep(0.05)\n"
    )
    launcher = (
        "import subprocess, time\n"
        f"subprocess.Popen([{SANDBOX_PYTHON!r}, '-c', {daemon_code!r}, {sentinel_exit!r}])\n"
        "time.sleep(0.2)\n"
        "print('parent-exiting')\n"
    )
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        res = run_in_sandbox(
            SandboxConfig(
                workdir=wt.worktree_dir,
                mode=SandboxMode.RW,
                limits=ResourceLimits(timeout_seconds=10.0),
            ),
            [SANDBOX_PYTHON, "-c", launcher],
        )
        assert res.exit_code == 0, res.stderr
        assert res.stdout.strip() == "parent-exiting"
        assert _find_proc_with_sentinel(sentinel_exit) == []

        hb = wt.worktree_dir / "heartbeat.txt"
        size_after_exit = hb.stat().st_size if hb.exists() else 0
        time.sleep(0.35)
        size_later = hb.stat().st_size if hb.exists() else 0
        assert size_later == size_after_exit

    # Case 2: Timeout exit while rogue child is running.
    sentinel_timeout = f"cordon-daemon-timeout-{uuid.uuid4().hex}"
    launcher_timeout = (
        "import subprocess, time\n"
        f"subprocess.Popen([{SANDBOX_PYTHON!r}, '-c', {daemon_code!r}, {sentinel_timeout!r}])\n"
        "time.sleep(30)\n"
    )
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        res_to = run_in_sandbox(
            SandboxConfig(
                workdir=wt.worktree_dir,
                mode=SandboxMode.RW,
                limits=ResourceLimits(timeout_seconds=1.0),
            ),
            [SANDBOX_PYTHON, "-c", launcher_timeout],
        )
        assert res_to.timed_out is True
        assert _find_proc_with_sentinel(sentinel_timeout) == []


def test_redteam_memory_max_kills_memory_hog(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    script = (
        "data = bytearray(128 * 1024 * 1024)\n"
        "for i in range(0, len(data), 4096):\n"
        "    data[i] = 1\n"
        "print('survived', len(data))\n"
    )
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        res = run_in_sandbox(
            SandboxConfig(
                workdir=wt.worktree_dir,
                mode=SandboxMode.RO,
                limits=ResourceLimits(memory_max="32M", memory_swap_max="0", timeout_seconds=15.0),
            ),
            [SANDBOX_PYTHON, "-c", script],
        )
    assert res.timed_out is False
    assert res.exit_code in (137, -9)
    assert "survived" not in res.stdout


def test_redteam_tasks_max_stops_fork_bomb(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    script = (
        "import errno, os, time\n"
        "pids = []\n"
        "blocked = False\n"
        "try:\n"
        "    for _ in range(40):\n"
        "        pid = os.fork()\n"
        "        if pid == 0:\n"
        "            time.sleep(5)\n"
        "            os._exit(0)\n"
        "        pids.append(pid)\n"
        "except OSError as e:\n"
        "    assert e.errno == errno.EAGAIN, f'unexpected errno: {e}'\n"
        "    blocked = True\n"
        "finally:\n"
        "    for p in pids:\n"
        "        try: os.kill(p, 9)\n"
        "        except OSError: pass\n"
        "assert blocked, 'fork bomb was not stopped by TasksMax'\n"
        "print('fork-blocked', len(pids))\n"
    )
    with ephemeral_worktree(repo, ref="HEAD", base_dir=tmp_path) as wt:
        res = run_in_sandbox(
            SandboxConfig(
                workdir=wt.worktree_dir,
                mode=SandboxMode.RO,
                limits=ResourceLimits(memory_max="64M", memory_swap_max="0", tasks_max=8, timeout_seconds=15.0),
            ),
            [SANDBOX_PYTHON, "-c", script],
        )
    assert res.exit_code == 0, res.stderr
    assert res.stdout.startswith("fork-blocked ")
