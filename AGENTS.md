# Cordon Engineering Invariants

Permanent invariants for all changes in this repository.

1. **Containment infrastructure, not an agent framework.** Keep worker execution strictly model-agnostic. Do not add LLM SDKs, webhooks, GitHub API clients, or agent prompts to the core harness.
2. **Never use `shell=True` or shell string interpolation.** Every subprocess invocation must pass an explicit `argv` list.
3. **Zero ambient host secrets.** Sandboxes always run with `bwrap --clearenv` plus an explicit minimal allowlist. Filter the host environment passed to `systemd-run` itself as defense-in-depth.
4. **Fail closed.** Raise explicit errors and abort execution on missing isolation primitives, invalid paths, option-like Git refs, symlinked control entries (`.git`, `.github`), non-directory `.github`, malformed resource limits, or policy violations.
5. **Minimal dependencies.** Milestone 1 runtime dependencies are strictly Python 3.12+ standard library. Only test tooling (`pytest`) belongs in `[project.optional-dependencies].dev`.
6. **Sandbox-resident binaries.** Only minimal system paths (`/usr`, `/lib`, `/lib64`, `/bin`) are mounted inside sandboxes—never host `.venv` or `~/.local`. Commands and tests running inside the sandbox must invoke sandbox-resident executables such as `/usr/bin/python3`.
7. **Host-side truth.** Compute canonical diffs, policy checks, and teardown on the host outside the sandbox. Never trust worker-reported status or files inside `/work/.git`.
