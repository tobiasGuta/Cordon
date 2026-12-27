# Cordon Worker I/O Contract (v1.0)

This document defines the model-agnostic interface ("the electrical sockets") between the **Cordon** host harness and any future worker process. Cordon does not care whether a worker is a CLI tool, a local script, or an AI coding agent adapter; any worker conforming to this contract runs inside the same kernel-isolated boundary.

## 1. Mount Topology

Every worker executes inside a `bwrap` mount namespace with `cwd` set to `/work`.

| Sandbox Path | Access | Backing Source | Notes |
| --- | --- | --- | --- |
| `/usr` | `ro` | Host `/usr` | Base OS binaries and stdlib only. Host `.venv` and `~/.local` are never mounted. |
| `/lib`, `/lib64`, `/bin` | `ro` / symlink | Host paths | Mirrored as `--symlink` on merged-`/usr` hosts, otherwise `--ro-bind`. |
| `/dev` | minimal dev | `bwrap --dev /dev` | Minimal pseudo-devices only. |
| `/proc` | fresh procfs | `bwrap --proc /proc` | Scoped to the sandbox PID namespace. |
| `/tmp` | `rw` (ephemeral) | `--tmpfs /tmp` | Discarded on exit. |
| `/home/sandbox` | `rw` (ephemeral) | `--tmpfs /home/sandbox` | Empty fake `$HOME`; host `$HOME` and `~/.ssh` are absent. |
| `/work` | `ro` or `rw` | Detached ephemeral Git worktree | Controlled by `CORDON_MODE`. |
| `/work/.git` | `ro` (masked) | `/dev/null` (file) or empty `0o555` dir | Masked in both `ro` and `rw` modes to hide host paths and prevent tampering. |
| `/work/.github` | `ro` (enforced) | Existing `.github/` or empty `0o555` guard dir | In `rw` mode, always overlaid read-only so workers cannot create, edit, rename, or delete CI workflows. Symlink or non-directory `.github` fails closed. |
| `/cordon/task.json` | `ro` | Host-generated `0o444` temp JSON file | Read-only task specification mounted when `SandboxConfig.task_spec` is provided. |
| `/cordon/input/` | `ro` | Host-generated `0o555` dir of `0o444` files | Optional read-only host-provided input files (e.g., `fix.patch`, `verify_summary.json`; max 32 files, 256 KiB total). Mounted only when `SandboxConfig.input_files` is provided. |
| `/cordon/out/result.json` | `rw` (dedicated dir) | Host-created `0o700` temp output directory | Writable even when `/work` is `ro` so read-only workers can emit structured results. |
| `/cordon/worker.py` | `ro` | `src/cordon/worker.py` | Self-contained stdlib reference worker; mounted only when `mount_worker=True`. |
| `/cordon/proxy.sock` | `rw` (single socket) | Per-run `0o600` host Unix socket inside `0o700` temp dir | Mounted only when `--proxy-config` / `proxy_socket_path` is enabled. Sole egress channel under `--unshare-net`. |
| `/cordon/bridge.py` | `ro` | `src/cordon/bridge.py` | Self-contained loopback-to-UDS TCP forwarder; mounted only when proxy mode is enabled with `enable_loopback_bridge=True`. |

> **Milestone 4A status:** `sandbox.py` natively provisions the `0o700` per-run control directory (`task.json` `0o444` + writable `out/` `0o700`), mounts `/cordon/worker.py` when `mount_worker=True`, extracts and validates `/cordon/out/result.json` on the host before teardown, and removes the control directory in `finally:`.

## 2. Environment Allowlist

Sandboxes always run with `--clearenv`. Only the following variables are permitted by default:

| Variable | Value | Required |
| --- | --- | --- |
| `HOME` | `/home/sandbox` | Yes |
| `PATH` | `/usr/bin:/bin` | Yes |
| `LANG` | `C.UTF-8` | Yes |
| `LC_ALL` | `C.UTF-8` | Yes |
| `CORDON_MODE` | `ro` or `rw` | Yes |
| `CORDON_WORKDIR` | `/work` | Only when `task_spec` is set |
| `CORDON_TASK_SPEC` | `/cordon/task.json` | Only when `task_spec` is set |
| `CORDON_INPUT_DIR` | `/cordon/input` | Only when `input_files` is set |
| `CORDON_RESULT_PATH` | `/cordon/out/result.json` | Only when `task_spec` is set |
| `CORDON_PROXY_SOCK` | `/cordon/proxy.sock` | Only when proxy mode is enabled |
| `CORDON_PROXY_TOKEN` | Ephemeral per-run token | Only when proxy mode is enabled |
| `CORDON_PROXY_URL` | `http://127.0.0.1:<port>` | Only when proxy mode and loopback bridge are enabled |

No host environment variables, real API keys, tokens, SSH agent sockets, or credentials are ever passed into the sandbox.

## 3. Task Spec JSON (`/cordon/task.json`)

Written by the host before starting the worker and mounted read-only:

```json
{
  "schema_version": "1.0",
  "run_id": "cordon-20261224T213000Z-a1b2c3d4",
  "mode": "rw",
  "repo": {
    "ref": "HEAD",
    "commit_sha": "0123456789abcdef0123456789abcdef01234567"
  },
  "workdir": "/work",
  "limits": {
    "memory_max": "512M",
    "memory_swap_max": "0",
    "cpu_quota": "100%",
    "tasks_max": 64,
    "timeout_seconds": 60.0,
    "max_output_bytes": 1048576
  },
  "task": {}
}
```

- `schema_version`: Semantic contract version (`"1.0"`).
- `run_id`: Unique host-assigned execution identifier.
- `mode`: `"ro"` (review/analysis) or `"rw"` (authorized workspace edit).
- `repo`: Exact detached commit SHA resolved on the host prior to mounting.
- `workdir`: Always `"/work"`.
- `limits`: Effective cgroup, timeout, and output-cap limits enforced by the harness.
- `task`: Opaque JSON object carrying task-specific inputs for the worker adapter.

## 4. Worker Result JSON (`/cordon/out/result.json`)

Written atomically (`tmp` + `os.replace`) by the worker before exiting (optional for raw `cordon exec` commands, required for `cordon run`):

```json
{
  "schema_version": "1.0",
  "status": "ok",
  "summary": "Brief human-readable outcome",
  "findings": [],
  "turns_used": 3,
  "verify": null,
  "artifacts": [],
  "diagnostics": []
}
```

- `schema_version`: Must be `"1.0"`.
- `status`: One of `"ok"`, `"error"`, `"blocked"`, or `"refused"`.
- `summary`: Short plain-text summary (untrusted input; no NUL bytes, max `32_768` characters).
- `findings`: List of structured finding objects or strings.
- `turns_used`: Non-negative integer (booleans rejected).
- `verify`: Optional object (e.g., `{"ran": true, "exit_code": 0, "passed": true, "timed_out": false}`) or `null`.
- `artifacts`: Optional list of structured artifact descriptors.
- `diagnostics`: Optional list of structured diagnostic objects/messages emitted by the worker.
- `stage_output`: Optional JSON object emitted by role-specialized pipeline stages (`recon`: `{"candidate_files": [...], "root_cause": "..."}`, `judge`: `{"verdict": "approve" | "reject", "blocking_issues": [...]}`). Omitted for `"default"` and `"patch"` roles.

**Host-side extraction & validation:** After sandbox exit (and before cleaning up the control directory), `sandbox.py` inspects `/cordon/out` and `/cordon/out/result.json` with `os.lstat`, opens with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, verifies regular-file type via `os.fstat`, enforces a hard `512 KiB` (`524_288` byte) cap, rejects invalid UTF-8 and non-standard JSON constants (`NaN`, `Infinity`), and validates the schema above. Failures populate `SandboxResult.worker_result_error` and leave `worker_result = None`. In `cordon run`, missing, invalid, or non-`ok` `result.json` fails closed (marks ledger `FAILED`, skips patch extraction, and exits non-zero).

## 5. Host-Side Diff & Verification Contract

The worker's `result.json` is strictly advisory. After the sandbox terminates (and all sandbox processes are reaped), the **host harness** produces the authoritative execution record:

1. **Execution envelope** (`SandboxResult`):
   - `exit_code`: Process exit code (negative or `128+sig` when signaled, e.g., `137` on OOM kill).
   - `stdout` / `stderr`: UTF-8-decoded captured output, bounded to `max_output_bytes` per stream.
   - `stdout_truncated` / `stderr_truncated`: Booleans flagging whether output exceeded `max_output_bytes`.
   - `timed_out`: Boolean flagging wall-clock timeout termination.
   - `duration_ms`: Monotonic wall-clock duration in milliseconds.
2. **Canonical workspace diff** (computed on the host against the unmasked bare mirror & detached worktree):
   - Tracked changes (`git diff`) and untracked files (`git status --porcelain`).
   - Policy gates enforced on the host:
     - In `ro` mode: diff MUST be empty.
     - In all modes: zero modifications, creations, deletions, or symlink substitutions under `.github/` or `.git`.
3. **Teardown**: The host guarantees removal of the transient `systemd-run` scope, any Cordon-created mountpoint stubs, the per-run proxy socket directory, and the temporary `cordon-run-*` directory (bare mirror + detached worktree) even after timeouts, OOM kills, or worker errors.

## 6. Host LLM Proxy Contract (Milestone 3)

When `--proxy-config <path.toml>` is passed to `cordon exec` (or `HostLLMProxy` is paired with `SandboxConfig.proxy_socket_path`), `--unshare-net` remains fully intact. Workers reach allowlisted upstream endpoints solely through the host-side Unix domain socket:

- **Route prefixes**: Workers send HTTP/1.1 requests to normalized route prefixes (e.g., `/openai/v1/chat/completions`, `/anthropic/v1/messages`, `/gemini/...`, `/ollama/...`). The proxy matches the longest allowlisted prefix, strips the prefix, and joins any remainder path cleanly onto the configured `upstream_base_url`.
- **Loopback bridge**: By default (`enable_loopback_bridge=True`), the sandbox runs `/usr/bin/python3 /cordon/bridge.py -- <cmd...>`, binding an ephemeral `127.0.0.1:<port>` inside the isolated network namespace and forwarding raw TCP streams bidirectionally to `/cordon/proxy.sock`. It sets `CORDON_PROXY_URL=http://127.0.0.1:<port>` and stays completely silent on `stdout`. Pass `--no-proxy-bridge` to communicate directly over `CORDON_PROXY_SOCK`.
- **Ephemeral auth & credential injection**: Every request must present the per-run `CORDON_PROXY_TOKEN` via `X-Cordon-Proxy-Token` or `Authorization: Bearer <token>`. The proxy strips inbound `Authorization`, `X-Cordon-Proxy-Token`, `x-api-key`, `x-goog-api-key`, `Cookie`, `Proxy-*`, and hop-by-hop headers before injecting the host-side secret from the route's `auth_env_var`.
- **Anti-SSRF & smuggling defenses**:
  - Rejects `CONNECT`, `TRACE`, absolute-URI targets, authority confusion (`@`), backslashes, `#` fragments, NUL/control chars, and raw or percent-encoded path traversal (`..`, `%2e%2e`, `%2f`, `%5c`) with `403 Forbidden`. Iteratively percent-decodes up to `_MAX_PERCENT_DECODE_PASSES` (`2`) passes, validating each intermediate form, and fails closed (`403 Forbidden`, `path_traversal`) if the target is still decodable after the final pass.
  - Rejects duplicate `Content-Length`, conflicting `Content-Length` + `Transfer-Encoding`, and unsupported `Transfer-Encoding` with `400 Bad Request`.
  - Resolves upstream DNS once per request on the host, rejects non-global IPs unless `allow_private_upstream=true`, pins the TCP connection to the resolved IP while preserving TLS `server_hostname` (SNI) and `Host` header (including non-default ports), and blocks all `3xx` upstream redirects with `403 Forbidden`.
- **Streaming, budgets & concurrency**: Responses with bodies stream incrementally via HTTP/1.1 `Transfer-Encoding: chunked` + `Connection: close` (preserving SSE `text/event-stream`). Per-run atomic limits enforce `max_requests`, `max_request_bytes`, `max_total_request_bytes`, `max_response_bytes`, `max_total_response_bytes` (`429` / `413`), and `max_concurrent_connections` (`503`) with client and upstream timeouts.
- **Zero-leak & audit**: Real host secrets (raw and URL-encoded) are scrubbed from forwarded response headers, status reasons, streamed response bodies (boundary-safe), error payloads, and audit metadata. When `--ledger` is enabled, `PROXY_REQUEST`, `PROXY_BLOCKED`, and `PROXY_BUDGET_EXCEEDED` events record structured metadata (route, method, query-stripped path, status code, byte counts, duration, blocked reason) without bodies or credentials.

## 7. Reference Stdlib Worker & `cordon run` (Milestone 4A)

`src/cordon/worker.py` is a self-contained, zero-dependency Python 3.12+ reference coding/diagnostic worker mounted read-only at `/cordon/worker.py` and invoked via `/usr/bin/python3 /cordon/worker.py`. It imports only the Python standard library (never `cordon`), uses no shell, and speaks to OpenAI-compatible `/chat/completions` endpoints solely through `CORDON_PROXY_URL` + `X-Cordon-Proxy-Token`.

- **Tool surface**:
  - `ro` and `rw`: `list_dir`, `read_file`, `search_text`, and terminal `finish(status, summary, findings)`.
  - `rw` only (omitted from `tools` schema and rejected on invocation in `ro`): `replace_in_file` (unique exact match + atomic replace), `write_file` (atomic replace), and `run_verify()` (registered only when `verify_cmd` is provided; executes exact pre-declared `argv` with `shell=False` and strips `CORDON_PROXY_*` env vars from the verify subprocess).
- **Safety caps & replay**:
  - Path resolution rejects absolute paths, `..`, backslashes, NUL bytes, `.git`/`.github`, and any symlink component (`os.lstat` walk + `os.path.realpath`). Writes also enforce `allowed_target_files` globs.
  - Per-tool output caps (`read_file`: 24 KiB, `search_text`: 24 KiB, `run_verify`: 16 KiB/stream, hard ceiling 32 KiB per serialized tool result) set `"truncated": true` when exceeded.
  - Returned assistant message dicts are replayed verbatim (preserving provider metadata such as `tool_calls[i].extra_content.google.thought_signature`), with `role="tool"` replies emitted in exact `tool_calls` order.
  - Upstream `429` (respecting `Retry-After`) and transient `503` trigger bounded exponential backoff + jitter; `HostLLMProxy` budget `429` codes, `403`, and `413` fail immediately without retry.
- **Orchestration (`cordon run`)**: Combines `ephemeral_worktree()`, `HostLLMProxy`, `run_in_sandbox(mount_worker=True, task_spec=...)`, strict `result.json` gating, host `extract_and_evaluate_patch()` (in `rw` mode on `worker_result.status == "ok"`), and SQLite WAL `RunLedger` persistence (`kind="worker_result"`, `kind="policy_report"`, `kind="fix_patch"`). See `examples/gemini-proxy.toml` for a ready-to-use Gemini OpenAI-compatible proxy config.

## 8. Multi-Stage Local Orchestrator & `cordon pipeline` (Milestone 4B)

`src/cordon/pipeline.py` chains isolated Cordon sandboxes into a deterministic four-stage pipeline with strict separation between generation and evaluation:

1. **Recon (`mode="ro"`, `role="recon"`)**: Inspects `/work` read-only and returns `stage_output = {"candidate_files": [...], "root_cause": "..."}`. Host `resolve_patcher_scope()` normalizes POSIX paths, strips `..`, `.git`, `.github`, glob wildcards, and `PolicyConfig.blocked_path_globs`, enforces the user `--allow-path` ceiling strictly (falling back to `--allow-path` only if Recon succeeds with zero surviving candidates), and fails closed if no valid scope exists.
2. **Patcher (`mode="rw"`, `role="patch"`)**: Receives only the objective, host-validated `effective_allowed_files`, a byte-bounded Recon brief (`max_brief_bytes`), and (on retry `attempt > 1`) only structured `blocking_issues` or Host Verify failure tails. Immediately evaluated via host `extract_and_evaluate_patch()`; `POLICY_REJECTED` aborts immediately (exit `3`) without retries, and empty diffs fail closed (exit `1`).
3. **Host Verify (`mode="ro"`, no proxy — when `verify_cmd` is set)**: Never trusts `worker_result.verify`. Applies `fix.patch` on the host (`git apply --check` + `git apply`, scrubbed env, zero hooks) to a brand-new worktree at `resolved_sha` and runs `verify_cmd` in a `bwrap` + `systemd-run` sandbox with `PYTHONDONTWRITEBYTECODE=1` and zero proxy/bridge/worker mounts. Failures or timeouts skip Judge and retry if `attempt < max_patch_attempts`, else fail closed (`REJECTED_VERIFY`, exit `5`).
4. **Cold Judge (`mode="ro"`, `role="judge"`, unless `skip_judge=True`)**: Runs in a fresh `ro` sandbox at the **unpatched base commit** with zero Patcher conversation history or rationalizations. Reads `/cordon/input/fix.patch` (never truncated; fails closed if `> max_patch_review_bytes`) and `/cordon/input/verify_summary.json` via `read_input(name, start_line, max_lines)`. The Judge prompt marks `fix.patch` and `host_verify.stdout_tail`/`stderr_tail` as untrusted data (never instructions; only numeric/boolean fields such as `passed`, `exit_code`, `timed_out`, `duration_ms`, and `diff_stats` are host-computed facts), and `verify_summary.json` carries a top-level `trust_notice` field repeating this framing. This is prompt-level hardening only; the policy gate and host-side verification remain the authoritative boundaries. Requires `status == "ok"` and `stage_output.verdict == "approve"`; any reject, missing verdict, or error fails closed (`REJECTED_JUDGE`, exit `4`).

- **Worker roles & progress logging**: `worker.py` accepts optional `role` (`"default"`, `"recon"`, `"patch"`, `"judge"`), exposes `read_input` only when `/cordon/input/` is mounted, and emits flushed `[cordon-worker] ...` progress lines to `stderr` only (never `stdout`, never secrets or prompt bodies).
- **Stage-scoped proxy isolation**: Each LLM stage gets its own fresh `HostLLMProxy` session restricted strictly to its assigned `RouteRule`.
- **Additive ledger schema**: `pipelines` and `pipeline_stages` tables sit alongside existing M2–M4A `runs`/`events`/`artifacts` tables (migrating old DBs cleanly). Every stage remains inspectable via `cordon inspect <run_id>`.
- **Exit codes**: `0` (`APPROVED`), `1` (`FAILED`), `2` (CLI/config error), `3` (`REJECTED_POLICY`), `4` (`REJECTED_JUDGE`), `5` (`REJECTED_VERIFY`), `124` (`TIMED_OUT`).
