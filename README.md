# Ogedakru

A **zero-trust agent harness** where every capability — tools, skills, hooks,
subagents — is a policy-gated plugin. Ogedakru amalgamates the best ideas from
six harnesses:

| Source | What Ogedakru took |
|---|---|
| Claude Code | skills as loadable data, lifecycle hooks, subagents, todo tracking, sessions |
| OpenAI Codex | approval modes, sandboxed exec, project instruction files, policy engine |
| pi | minimal, auditable core — everything else is a plugin |
| Hermes | SKILL.md loading, memory, delegation, plugin manifests |
| DeepSeek | robust tool-call loop: retries, per-call gating, context management |
| Harness² | harness-as-data (`HarnessSpec`), Propose–Probe–Compose self-improvement with evidence-backed lessons |

**Zero runtime dependencies.** The core is Python 3.11+ stdlib only — the
entire supply chain is readable in an afternoon.

## The context tier: billion-context, long-term memory, always-on Headroom

Three always-on systems make the live window irrelevant:

- **Headroom (always on).** Before every provider call, the ContextManager
  guarantees the live window occupies at most `(1 - headroom)` of the
  context budget — floored at 10%, it can be tuned but never disabled. When
  the window overflows, the oldest whole exchanges are **compacted** into a
  short summary (model-written, structural fallback), never silently
  dropped, and a tool_call is never separated from its result.
- **Billion-context (the archive).** Compaction never destroys anything:
  full-fidelity originals live forever in the session JSONL archive, and
  compaction records replay on resume. The `recall` plugin makes the whole
  archive addressable by the model — `recall_search` scores every message
  the harness has ever seen, `recall_session` digests a past run. Effectively
  unbounded context for any model, whatever its real window.
- **Long-term local memory.** The memory plugin persists notes and
  **automatically captures an episode (task + final answer) of every finished
  top-level run**, deduplicated per session+task. Search is semantic via
  provider embeddings when available (ollama `nomic-embed-text` etc.), with
  idf-weighted lexical search as the always-works fallback.

## Quick start

```bash
uv venv --python 3.12 .venv && uv pip install --python .venv/bin/python pytest
.venv/bin/python -m ogedakru --help

# scripted offline run (no model needed)
cp ogedakru.toml.example ogedakru.toml  # edit: provider kind "fake", scripted = true, script_path
.venv/bin/python -m ogedakru run "read the hello file"

# with a local model (ollama serving an OpenAI-compatible endpoint)
.venv/bin/python -m ogedakru --provider openai-compat --model qwen3:8b \
    --config ogedakru.toml run "summarize this repo"
```

## The zero-trust model in one paragraph

Nothing runs with ambient authority. Every action is a **Capability**
(`tool:fs_read`, `fs:/path/**`, `exec:^git status$`, `spawn:subagent`, ...)
checked against a **deny-by-default policy**; every decision is appended to a
**hash-chained audit log**; plugin code cannot contribute a tool needing
capabilities it did not declare in its manifest; all tool output, skill bodies
and subagent replies enter context inside **UNTRUSTED-DATA fences**; shell
commands run in a **sandbox** (scrubbed environment, jailed cwd, rlimits,
timeout, output caps); secrets are passed by environment-variable reference,
never stored or logged. See `docs/SECURITY.md` for the threat model and the
honest list of v0.1 limitations.

## Commands

```
ogedakru run "task"            one-shot task (exit 0 only on a clean final answer)
ogedakru chat                  REPL; /exit /new /api
ogedakru --api NAME chat       launch straight onto a named API server
ogedakru session list|show ID  inspect durable JSONL sessions
ogedakru plugins               loaded plugins + registered tools
ogedakru skills                installed SKILL.md skills
ogedakru policy show|check CAP inspect the allowlist
ogedakru audit                 verify the audit hash chain
ogedakru auth list|add|remove  manage named credentials (secrets referenced, never stored)
ogedakru doctor                provider, apis, plugins, audit, skills health check
ogedakru improve [--apply]     Harness²-style Propose–Probe–Compose refinement
```

## Credentials

Ogedakru authenticates on its own. It needs no other agent, no keychain
daemon and no helper process to hold a credential.

A credential is a **descriptor**: a name, the host it is bound to, and where
the secret lives (an environment-variable *name*, or a path to an owner-only
file). The descriptor never contains the secret, so it is safe to write to
`ogedakru.toml`, commit, or read back. The secret is resolved at call time,
attached to the request inside the process, and dropped — it is never
returned by a tool, written to disk, or put in the audit log.

```toml
[auth.nvidia]
host = "integrate.api.nvidia.com"
base_url = "https://integrate.api.nvidia.com/v1"
source = "env"                    # or "file"
source_ref = "NVIDIA_API_KEY"     # a variable NAME, or a path to a 0600 file
```

```bash
ogedakru auth list
ogedakru auth add nvidia --host integrate.api.nvidia.com \
    --base-url https://integrate.api.nvidia.com/v1 --env NVIDIA_API_KEY
ogedakru auth remove nvidia
```

The model gets two tools: `auth_status` (what is configured, whether it
resolves, a non-reversible fingerprint) and `auth_call` (an authenticated
request). `auth_call` checks `net:<host>` against the policy first, refuses
caller-supplied credential headers, sends the credential only to the host it
was issued for, and scrubs the secret out of the response body — a server
that echoes `Authorization` must not leak it into context.

There is deliberately **no flag for a secret value**: a secret typed on a
command line ends up in your shell history.

**A secret travels to exactly one origin.** Every request that carries a
credential — the model's own API key included — goes through an origin-bound
opener (`ogedakru/http.py`). urllib follows redirects and re-sends the
headers, so without that guard a 302 from a model server would hand your API
key to whatever host it names, and the call would still report success. A
cross-origin redirect is refused; a redirect that stays on the configured
origin is ordinary and still followed.

## API servers (multi-server)

More than one server can interact with the harness. Declare named APIs in
`ogedakru.toml` (see the `[apis.<name>]` tables in the example config), or
manage them live in the chat REPL:

```
ogedakru chat
> /api                                      # list servers
> /api add box2 http://gpu-box:4444/v1 --model qwen3:8b
> /api use box2                             # switch (shorthand: /api box2)
> /api use default                         # back to the config [provider]
> /api remove box2
```

Launch straight onto a server with `ogedakru --api ollama chat`. Runtime-added
servers persist in `.ogedakru/apis.json` and survive restarts. Secrets are
never stored: pass `--api-key-env VAR` (or `api_key_env` in config) and the
key is read from the environment at call time.

### Token-gated prefill (TokenGate protocol)

Set `gate_keep_budget = K` on any API server (config, or live:
`/api add box2 http://host:8080/v1 --model m --gate-keep 2000`) and the
harness switches to **gate mode** for that server:

- Every request that carries a `<state>` span also carries
  `max_kept_prefill_tokens: K`, and a TokenGate-capable server
  (arXiv 2610.26754) skims that span — a learned gate keeps the top-K
  tokens of it, and only those cost compute and KV above the gate layer.
  The field rides only when a span is present: a budget with no span is a
  protocol error (`400`, "requires at least one `<state>...</state>` span"),
  and a span exists only after gate-mode compaction has built its first
  carryall. The paper's reported 1.4–11.3x faster TTFT and 1.5–3.4x lower
  peak memory are the AUTHORS' numbers, measured on their hardware and
  their models — this repository has neither reproduced nor measured them.
- Execution is the server's half: onekru, the engine this stack targets,
  implements the wire protocol (parse, strip, validate, and echo what it
  parsed as `tokengate.executed: false`) but does NOT execute the gate yet,
  so gate mode currently changes what is SENT, not what is computed.
- Compaction changes shape: instead of guessing a lossy summary, the raw
  removed exchange rides in one fenced `<state>` carryall and the model's
  gate skims it. When the rolling carryall exceeds the budget, the oldest
  chars are evicted (the session archive retains full fidelity regardless).
- The carryall is part of the archive, not just the live window: a
  gate-mode compaction record stores the raw text and is replayed on
  resume as the same `<state>` span, so `run --session …` keeps gating.
  (Without the span a resumed session could not legally send the budget at
  all — it would silently fall back to ungated prefill.)
- Ungated servers ignore the span; plain servers ignore the field.

## Layout

```
ogedakru/
  security/     capabilities, policy engine, sandbox, audit chain, fencing
  models/       OpenAI-compatible provider (chat + embeddings), scripted fake
  tools/        fs (jailed), shell (sandboxed), registry
  plugins/      manifest + loader (privilege envelope) + builtin plugins
  sessions/     resumable JSONL sessions (the billion-context archive)
  improve/      Propose → Probe → Compose + lessons
  context.py    Headroom: always-on compaction + headroom invariant
  loop.py       the agent loop        harness.py  HarnessSpec-as-data
  kernel.py     boot/wiring           cli.py      the control surface
plugins/examples/hello/        minimal external plugin
docs/                          ARCHITECTURE, SECURITY, PLUGINS, PLAN
```

## Testing

```bash
.venv/bin/python -m pytest        # 293 tests, no network required
```

MIT licensed. Author: Hayden.
