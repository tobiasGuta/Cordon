# Cordon

**Cordon** is a model-agnostic, kernel-isolated execution harness and policy gate for AI coding agents on Linux.

## Milestones 1–4B

Cordon keeps zero third-party runtime dependencies (Python 3.12+ standard library only), zero webhooks, and zero GitHub API calls:

- **Milestone 1 ("The Empty House"):** Bare mirror (`--no-hardlinks`) + ephemeral detached Git worktree manager, `bwrap --unshare-all --clearenv` + `systemd-run --user --scope` cgroup v2 resource containment, `.git` masking, and `.github/` read-only enforcement.
- **Milestone 2 (Policy Gate & Ledger):** Host-side canonical patch extraction, secret scanning, path/diff policy gates (`POLICY_REJECTED` exit code `3`), and SQLite WAL `RunLedger` with `0o600` artifacts.
- **Milestone 3 (Host LLM Proxy):** Credential-injecting host Unix domain socket HTTP/1.1 proxy with loopback bridge (`/cordon/bridge.py`), anti-SSRF/smuggling defenses, streaming secret scrubbing, budgets, and audit logging.
- **Milestone 4A (Contract Sockets & Reference Stdlib Worker):** Dedicated `/cordon/task.json` (`0o444`) and `/cordon/out/result.json` (`0o700` dir, host `lstat`/`O_NOFOLLOW`/`512 KiB` validation) sockets, self-contained stdlib worker (`/cordon/worker.py`) for OpenAI-compatible `/chat/completions` endpoints, and the end-to-end `cordon run` CLI.
- **Milestone 4B (Multi-Stage Local Orchestrator — `cordon pipeline`):** Deterministic **Recon (`ro`) → Patcher (`rw`) → Host Verify (`ro`, no-proxy) → Cold Judge (`ro`)** pipeline with strict Recon scope narrowing, `/cordon/input/` read-only review mounts, stage-scoped proxy route isolation, additive SQLite `pipelines`/`pipeline_stages` tables, and `cordon pipelines` / `cordon inspect-pipeline`.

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

Run the reference stdlib coding/diagnostic worker via `HostLLMProxy` (using `examples/gemini-proxy.toml` and `GEMINI_API_KEY` on the host only):

```bash
.venv/bin/cordon run \
  --repo /path/to/repo \
  --mode rw \
  --task "Fix the failing unit test in math_utils.py" \
  --proxy-config examples/gemini-proxy.toml \
  --route /gemini \
  --model gemini-2.5-flash \
  --verify-cmd-json '["/usr/bin/python3", "-m", "unittest", "-v"]' \
  --allow-path math_utils.py \
  --ledger ~/.local/state/cordon/ledger.sqlite3
```

Run a full multi-stage pipeline (**Recon → Patcher → Host Verify → Cold Judge**, using `examples/pipeline-gemini.toml`):

```bash
.venv/bin/cordon pipeline \
  --repo /path/to/repo \
  --task "Fix the failing unit test in math_utils.py" \
  --proxy-config examples/gemini-proxy.toml \
  --pipeline-config examples/pipeline-gemini.toml \
  --verify-cmd-json '["/usr/bin/python3", "-m", "unittest", "-v"]' \
  --allow-path math_utils.py \
  --ledger ~/.local/state/cordon/ledger.sqlite3

.venv/bin/cordon pipelines --ledger ~/.local/state/cordon/ledger.sqlite3
.venv/bin/cordon inspect-pipeline <pipeline_id> --ledger ~/.local/state/cordon/ledger.sqlite3
```

Pipeline exit codes: `0` (`APPROVED`), `1` (`FAILED`), `2` (CLI/config error), `3` (`REJECTED_POLICY`), `4` (`REJECTED_JUDGE`), `5` (`REJECTED_VERIFY`), `124` (`TIMED_OUT`).

## Tests

```bash
.venv/bin/pytest -v
```
