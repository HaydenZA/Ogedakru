# Ogedakru v0.1 Implementation Plan

> **For Hermes:** implement task-by-task, TDD, commit after every task.

**Goal:** A zero-trust agent harness where every capability (tools, skills, hooks, subagents) is a policy-gated plugin, with a Harness2-style self-improvement loop.

**Architecture:** Minimal stdlib-only core (agent loop, provider interface, policy engine, plugin loader). Everything the model can touch is a plugin declaring capabilities; a deny-by-default PolicyEngine grants them; untrusted data is fenced; every decision lands in a hash-chained audit log. The harness itself is data (`HarnessSpec`) so it can be refined by the improve loop.

**Tech Stack:** Python >=3.11, zero runtime dependencies, pytest for dev.

---

## Task 1: Repo scaffold
- Create: `pyproject.toml`, `.gitignore`, `LICENSE`, `docs/PLAN.md`
- Verify: `git log --oneline` shows the scaffold commit.

## Task 2: Security core (zero trust)
- Create: `ogedakru/security/capabilities.py`, `injection.py`, `audit.py`, `policy.py`, `sandbox.py`
- Tests: `tests/test_policy.py`, `tests/test_sandbox.py`, `tests/test_audit.py`, `tests/test_injection.py`
- Behavior: deny-by-default capability decisions; fs path roots with traversal protection; exec regex allowlist; env-scrubbed, resource-limited subprocess; sha256-chained JSONL audit; `fence()` untrusted-data wrapping.
- Verify: `.venv/bin/python -m pytest tests/test_policy.py tests/test_sandbox.py tests/test_audit.py tests/test_injection.py`

## Task 3: Messages, providers, tools
- Create: `ogedakru/types.py`, `ogedakru/models/base.py`, `ogedakru/models/openai_compat.py`, `ogedakru/models/fake.py`, `ogedakru/models/registry.py`, `ogedakru/tools/base.py`, `ogedakru/tools/fs.py`, `ogedakru/tools/shell.py`
- Tests: `tests/test_models.py` (wire format + retry via local http.server), `tests/test_tools.py` (fs jailed to roots, shell via sandbox)
- Verify: `.venv/bin/python -m pytest tests/test_models.py tests/test_tools.py`

## Task 4: Plugin system
- Create: `ogedakru/plugins/manifest.py`, `ogedakru/plugins/api.py`, `ogedakru/plugins/loader.py`
- Tests: `tests/test_plugins.py`
- Behavior: TOML manifests; loader validates name/version/capability syntax; a plugin cannot register a tool whose required capabilities exceed its declared set (PermissionError + audit); load failures are recorded, never fatal to the kernel.
- Verify: `.venv/bin/python -m pytest tests/test_plugins.py`

## Task 5: Builtin plugins
- Create: `ogedakru/plugins/builtin/core_tools/`, `skills/`, `memory/`, `todo/`, `subagents/`
- Tests: `tests/test_builtin.py`
- Behavior: core_tools registers fs/shell; skills plugin loads `SKILL.md` dirs and exposes `load_skill`/`list_skills` (bodies fenced as untrusted); memory JSONL + keyword search; todo in session state; subagents spawn nested AgentLoop (depth-limited via policy).
- Verify: `.venv/bin/python -m pytest tests/test_builtin.py`

## Task 6: Harness spec, agent loop, sessions
- Create: `ogedakru/harness.py`, `ogedakru/loop.py`, `ogedakru/sessions/store.py`, `ogedakru/events.py`
- Tests: `tests/test_loop.py`, `tests/test_sessions.py`
- Behavior: DeepSeek-style robust loop (retry/backoff, per-call policy check, fenced tool results, context trimming, max turns); `HarnessSpec.fingerprint()`; sessions are JSONL and resumable.
- Verify: `.venv/bin/python -m pytest tests/test_loop.py tests/test_sessions.py`

## Task 7: Harness2-style improvement
- Create: `ogedakru/improve/lessons.py`, `trajectories.py`, `propose.py`, `probe.py`, `compose.py`
- Tests: `tests/test_improve.py`
- Behavior: Propose (edits from trajectories) -> Probe (run current vs candidate on probe tasks, heuristic score) -> Compose (adopt wins, record evidence-backed lessons).
- Verify: `.venv/bin/python -m pytest tests/test_improve.py`

## Task 8: Config + CLI
- Create: `ogedakru/config.py`, `ogedakru/cli.py`, `ogedakru/__main__.py`, `ogedakru.toml` example
- Tests: `tests/test_cli.py` (e2e smoke with the `fake` provider)
- Commands: `chat`, `run`, `session list|show`, `plugins list`, `skills list`, `policy show|check`, `audit verify`, `improve`
- Verify: `.venv/bin/python -m ogedakru --help && .venv/bin/python -m pytest tests/test_cli.py`

## Task 9: Docs + example plugin
- Create: `README.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, `docs/PLUGINS.md`, `plugins/examples/hello/`
- Verify: `python -m ogedakru plugins list` shows the example plugin; full suite green.

## Task 10: Final verification
- Full suite + audit chain verify + live-provider smoke if ollama is up.
- Verify: `.venv/bin/python -m pytest` (all green), `git log --oneline` (~10 conventional commits).
