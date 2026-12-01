# Architecture

## Boot order (kernel.py)

```
Config (ogedakru.toml)
  → AuditLog          first, so everything after is recorded
  → Policy (+PolicyEngine)   deny-by-default, grants from config
  → EventBus, ToolRegistry
  → PluginLoader      discovers + loads plugins (fail-soft, envelope-checked)
  → SessionStore
  → ModelProvider     from registry ("fake" | "openai-compat")
```

## The loop (loop.py)

One `AgentLoop.run(task)`:

1. system message = `HarnessSpec.system_prompt` + `BOUNDARY_RULE` (+ project instructions)
2. history loaded from session (resumable JSONL)
3. per turn: `provider.complete(messages, tool_specs)` — the provider owns retries/backoff
4. per tool call: `PolicyEngine.check(tool:<name>)` → denied calls return
   `DENIED by policy` to the model (audited); allowed calls execute in a
   `ToolContext` whose every path/exec escape re-checks policy
5. tool output is **fenced** (`<<<UNTRUSTED-DATA source=tool:...`) before entering context
6. **Headroom (always on)**: before every provider call, `ContextManager.ensure_headroom`
   compacts the oldest whole exchanges into fenced summaries when the live
   window exceeds `(1 - headroom)` of the budget (floored at 10%). Compacted
   originals persist in the session archive; compaction records replay on
   resume; a tool_call is never separated from its result. The recall plugin
   addresses the archive (`recall_search` / `recall_session`).
7. hooks fire on `loop:start`, `turn:start`, `tool:before/after`, `loop:error`, `loop:end`

## Harness-as-data (Harness²)

`HarnessSpec` = system prompt, tool allowlist, params, limits, provider.
It is a plain dataclass with a content `fingerprint()`; sessions and audit
records reference it, and `ogedakru improve` treats it as the refinement target.

## The improvement loop (improve/)

- **Propose**: a model reads trajectories (extracted from sessions) + the
  current harness + prior lessons, emits structured edits. Invalid ops are
  dropped, never guessed into shape.
- **Probe**: each candidate harness runs head-to-head against the current one
  on probe tasks; scoring is heuristic and printed honestly (completion,
  efficiency, tool churn).
- **Compose**: a proposal is adopted only when its decided wins outnumber
  losses — ties prove nothing. Every adoption writes a **lesson** with the
  probe evidence attached. Nothing is applied to disk without `--apply`
  (writes `.ogedakru/harness.json`, which `run`/`chat` pick up).

## Security layering

```
policy (which capabilities exist at all)
  └── plugin envelope (what a plugin may contribute)
        └── per-call check (what may run right now)
              └── sandbox (how it runs once allowed)
                    └── audit (what actually happened)
                          └── fencing (what the model may treat as data)
```

Each layer assumes the one above it can fail. The sandbox re-checks exec
rules, the tool context re-checks paths, the audit chain detects tampering,
and the system prompt tells the model that fenced content is data.
