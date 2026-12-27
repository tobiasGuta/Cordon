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

## How Cordon Works

### Host Containment & Proxy Boundary

```mermaid
flowchart LR
    Repo["Source Git Repo"] --> WT["ephemeral_worktree()<br/>bare mirror (--no-hardlinks)<br/>+ detached worktree"]
    WT --> SB

    subgraph Host["Host Process (Trusted)"]
        WT
        Policy["Policy Gate<br/>extract_and_evaluate_patch()<br/>temp index, secret & path checks"]
        Proxy["HostLLMProxy (UDS)<br/>token check, percent-decode<br/>& SSRF guard, budgets,<br/>secret injection & scrubber"]
        Ledger["RunLedger (SQLite WAL)<br/>runs, events, pipelines,<br/>0o600 artifacts"]
        APIKEY["Host Env API Keys<br/>(never enter sandbox)"]
    end

    APIKEY --> Proxy
    Proxy --> Ledger

    subgraph SB["Sandbox: systemd-run --user --scope + bwrap --unshare-all --clearenv"]
        Work["/work (ro or rw)<br/>/work/.git masked (ro)<br/>/work/.github guarded (ro)"]
        Inputs["/cordon/task.json (ro)<br/>/cordon/input/ (ro, optional)"]
        Worker["/cordon/worker.py (ro)<br/>stdlib only, no shell"]
        Bridge["/cordon/bridge.py (ro)<br/>127.0.0.1:&lt;port&gt; -&gt; UDS"]
        Out["/cordon/out/result.json (rw)<br/>host lstat / O_NOFOLLOW / 512 KiB cap"]
        Worker --> Work
        Worker --> Inputs
        Worker --> Out
        Worker -- "CORDON_PROXY_URL<br/>+ ephemeral token" --> Bridge
    end

    Bridge -- "/cordon/proxy.sock (0o600)" --> Proxy
    Proxy -- "DNS-pinned HTTPS/HTTP<br/>(no 3xx redirects)" --> LLM["Allowlisted Upstream<br/>LLM API"]
    WT -- "post-exit host diff" --> Policy
    Out --> Ledger
    Policy --> Ledger
```

### Multi-Stage Pipeline (`cordon pipeline`)

```mermaid
flowchart TD
    Start["Objective + --allow-path<br/>+ pinned commit SHA"] --> Recon["1. Recon (ro, role=recon)<br/>fresh worktree + stage proxy"]
    Recon -->|"status=ok"| Scope["Host resolve_patcher_scope()<br/>narrow to valid candidates<br/>(never widens --allow-path)"]
    Recon -->|"error / timeout"| Fail1["FAILED (1) / TIMED_OUT (124)"]

    Scope --> Patch["2. Patcher (rw, role=patch)<br/>objective + effective scope + Recon brief<br/>(+ retry feedback if attempt > 1)"]
    Patch -->|"error / timeout"| Fail1
    Patch -->|"worker ok"| Gate["Host Policy Gate<br/>extract_and_evaluate_patch()"]

    Gate -->|"POLICY_REJECTED"| RejPolicy["REJECTED_POLICY (3)<br/>no retry"]
    Gate -->|"empty diff"| Fail1
    Gate -->|"approved patch"| HasVerify{"verify_cmd<br/>configured?"}

    HasVerify -->|"yes"| Verify["3. Host Verify (ro, no proxy)<br/>git apply to fresh worktree<br/>runs verify_cmd in sandbox"]
    HasVerify -->|"no"| SkipJudge

    Verify -->|"fail / timeout"| RetryV{"attempt &lt;<br/>max_patch_attempts?"}
    RetryV -->|"yes (verify tails)"| Patch
    RetryV -->|"no"| RejVerify["REJECTED_VERIFY (5)"]
    Verify -->|"exit 0"| SkipJudge{"skip_judge?"}

    SkipJudge -->|"yes"| Approved["APPROVED (0)"]
    SkipJudge -->|"no"| Judge["4. Cold Judge (ro, role=judge)<br/>unpatched base commit<br/>fix.patch + verify_summary.json<br/>(trust_notice; zero Patcher history)"]

    Judge -->|"verdict=approve"| Approved
    Judge -->|"verdict=reject"| RetryJ{"attempt &lt;<br/>max_patch_attempts?"}
    RetryJ -->|"yes (blocking_issues)"| Patch
    RetryJ -->|"no"| RejJudge["REJECTED_JUDGE (4)"]
    Judge -->|"error / invalid / missing verdict"| RejJudge
    Judge -->|"timeout"| Fail1
```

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
