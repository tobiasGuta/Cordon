# Cordon

**Cordon** is a model-agnostic, kernel-isolated execution harness and policy gate for AI coding agents on Linux.

## Milestone 1: "The Empty House"

Milestone 1 contains zero LLM SDKs, zero webhooks, zero GitHub API calls, and zero agent prompts. It establishes the containment boundary and proves it holds against deliberately hostile scripts:

- Bare mirror (`--no-hardlinks`) + ephemeral detached Git worktree manager with `core.hooksPath=/dev/null` and `core.fsmonitor=false`.
- `bwrap` (`--unshare-all --die-with-parent --new-session --clearenv`) + `systemd-run --user --scope` cgroup v2 resource containment (`MemoryMax`, `MemorySwapMax=0`, `CPUQuota`, `TasksMax`, hard wall-clock timeout, bounded stdout/stderr capture).
- `ro` and `rw` workspace modes, with `.git` masked in both modes and `.github/` forced read-only/blocked in `rw` mode.
- Minimal CLI (`cordon doctor`, `cordon exec`) using Python 3.12+ standard library only.

See [AGENTS.md](AGENTS.md) for permanent engineering invariants and [docs/CONTRACT.md](docs/CONTRACT.md) for the model-agnostic worker I/O contract.

## Prerequisites (Linux)

- Python 3.12+ (`/usr/bin/python3` for commands inside the sandbox)
- `bubblewrap` (`bwrap`) with unprivileged user namespace support
- `systemd-run --user --scope` with cgroup v2 delegated controllers (`cpu`, `memory`, `pids`)
- `git`

## Install

```bash
uv venv .venv
uv pip install --python .venv/bin/python -e ".[dev]"
```

## Usage

Check host isolation primitives:

```bash
.venv/bin/cordon doctor
```

Run a command inside an ephemeral worktree and kernel sandbox:

```bash
.venv/bin/cordon exec --repo /path/to/repo --ref HEAD --mode ro -- /usr/bin/python3 -c 'import os; print(os.getcwd(), sorted(os.listdir(".")))'
```

## Tests

```bash
.venv/bin/pytest -v
```
