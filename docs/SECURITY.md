# Security model (zero trust)

## Threat model

Ogedakru assumes every one of these is hostile or compromised at any time:

1. **Plugin code** — may try to register capabilities it never declared
2. **Tool output** — files, command output, skill bodies (prompt injection)
3. **Subagent replies** — a compromised child must not gain parent authority
4. **The model** — may be manipulated by (2) or (3) into destructive calls
5. **The environment** — secrets in env vars, hostile cwd, fork bombs

## Controls

| Threat | Control |
|---|---|
| 1 plugin escalation | manifest envelope: `PluginContext.register_tool` refuses tools whose `required_caps` exceed the declared list; envelope violations are audited as `plugin.envelope_violation` |
| 1 plugin escape | a plugin's entry file must resolve INSIDE the plugin's own directory: a manifest naming `../evil.py` (or a symlink pointing out) is refused and audited as an envelope violation, so a manifest cannot load and run code from outside its envelope |
| 2 prompt injection | every tool result, skill body and subagent reply is wrapped in `<<<UNTRUSTED-DATA source=...` fences; `BOUNDARY_RULE` is appended to every system prompt; oversized blobs are truncated |
| 3 subagent authority | children get a reduced toolset, isolated context, depth bounded by `policy.max_spawn_depth` (0 = delegation disabled), and their replies are fenced |
| 4 model misuse | deny-by-default policy; every tool call is checked per invocation; denials are visible to the model and audited; interactive approval is opt-in (`--ask`) |
| 4 destructive commands | exec allowlist regexes (fullmatch — no prefix smuggling); the sandbox *re-checks* the rules |
| 5 env leakage | sandbox builds a minimal environment from scratch (`PATH`, `HOME`, `TMPDIR`, `LANG`, `SHELL`, `USER`) — `os.environ` is never inherited; secret-looking vars cannot be passed even deliberately |
| 5 resource abuse | rlimits (CPU, 1 GiB address space, 64 fds), wall-clock timeout with process-group kill, output caps |
| 5 path escape | fs tools resolve `..` before checking roots (`realpath`); cwd must be inside an allowed root |
| secret sent to the wrong host | every request that carries a credential is sent through an origin-bound opener (`ogedakru/http.py`): a redirect that leaves the configured origin is refused, so urllib cannot re-send the `Authorization` header to another host |
| forensic tampering | hash-chained JSONL audit: every record's sha256 covers its content and the previous record's hash; `ogedakru audit` verifies the chain |
| a scripted model in a deployment | the scripted (`fake`) provider replays a recorded model, so it answers whatever the script file wants and, with no script, answers "ok" forever — a deployment would look healthy while the model does nothing. A deployment may therefore not use it unless it declares itself scripted (`[provider] scripted = true` in the config, or `--scripted` / `--provider fake` on the command line). The check runs at every point where a provider is selected: the run's own provider, a named API server named by a config, a switch to one, and a runtime API server. A config that merely omits the provider falls back to the scripted one and is refused rather than silently replaying a script |

Secrets: providers take `api_key_env` — a variable *name*, resolved at call
time from the environment, never written to config, sessions, or logs.

The same rule governs the `auth` plugin's named credentials. A credential is
a *descriptor* (host, base URL, and the *name* of an env var or the path of
an owner-only file); the secret itself is resolved at call time, attached to
the request in-process, and dropped. It is never returned by a tool, written
to the registry, or put in the audit log.

| Threat | Control |
|---|---|
| secret exfiltration via a tool | no tool returns a secret; `auth_status` returns only a sha256 fingerprint; `auth_call` scrubs the secret from the response body and headers, so a server that echoes `Authorization` cannot leak it into context |
| credential aimed at the wrong host | a credential is bound to one host; `auth_call` refuses any URL whose origin differs from the credential's `base_url`, and refuses to follow a redirect that leaves that origin (urllib would otherwise re-send the `Authorization` header to the new host) |
| caller smuggling in its own key | `auth_call` rejects `Authorization`/`x-api-key`/`Cookie`/`Proxy-Authorization` supplied by the caller, so the stored credential is always the only one in play |
| credential reaching a host the operator did not allow | `auth_call` checks `net:<host>` against the deny-by-default policy before the request is made |
| secret file readable by other users | a `file` source must be mode 0600; a group/world-accessible secret file is refused |
| secret in shell history | no CLI flag accepts a secret value; only a reference to one |
| secret in an exception message | a secret or URL containing control characters is refused before the request; every failure message is scrubbed of the secret before it is shown or audited (urllib quotes the offending header value when it rejects one) |

## Honest limitations (v0.1)

- **Plugins run in-process.** The manifest envelope gates what plugins may
  *contribute*, and policy gates what their tools may *do*, but in-process
  code can still touch Python objects directly. True isolation needs
  out-of-process plugin hosts (roadmap: v0.2, subprocess + capability FDs).
- **Hash chains can't detect tail truncation** without an external anchor
  (verified: a valid prefix verifies clean). Middle-record tampering,
  reordering and seq gaps *are* detected. Roadmap: signed checkpoints.
- **No network isolation in the sandbox on macOS.** Linux can use
  netns/unshare; macOS would need seatbelt profiles. v0.1 handles network by
  policy only (no `net:`-capable tools are builtin).
- **RLIMIT_AS can misbehave** with some runtimes (JITs); tune or drop the
  limit per deployment.
- **The improve loop's probe scoring is heuristic** (completion, turns, tool
  churn) — it is evidence, not proof. Adoption requires wins > losses, but a
  determined adversary controlling the provider could bias it; keep
  `--apply` review in the loop.
- **A scripted provider is refused in a deployment** — see the control table
  above. The scripted (`fake`) provider must be declared, never inherited.

## Reporting

Security-relevant events are all in one JSONL: policy decisions, plugin
loads/violations, fs writes, subagent spawns, loop endings with harness
fingerprints. `ogedakru audit` verifies; `ogedakru doctor` summarizes health.
