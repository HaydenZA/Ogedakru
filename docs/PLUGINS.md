# Writing Ogedakru plugins

A plugin is a directory with two files:

```
plugins/my-plugin/
  plugin.toml     # the manifest = the privilege envelope
  plugin.py       # entry: defines register(ctx)
```

## plugin.toml

```toml
[plugin]
name = "my-plugin"            # lowercase [a-z0-9_-], 2-64 chars
version = "1.0.0"
description = "What it does"
entry = "plugin.py"           # optional, default "plugin.py"
capabilities = [              # the MAXIMUM this plugin may contribute
  "tool:my_tool",
  "hook:tool:before",
]
```

Unknown manifest sections are rejected. Capabilities must parse (see
`ogedakru/security/capabilities.py`): `tool`, `plugin`, `fs`, `exec`, `net`,
`provider`, `spawn`, `hook`, `session` — `fs` scopes are fnmatch globs,
`exec` scopes are fullmatch regexes, `*` is a kind-wide wildcard.

## plugin.py

```python
from ogedakru.tools.base import Tool, ToolResult

class MyTool(Tool):
    name = "my_tool"
    description = "..."
    parameters = {"type": "object", "properties": {"x": {"type": "string"}},
                  "required": ["x"]}
    required_caps = []        # extra capabilities needed at RUN time

    def run(self, args, ctx):
        d = ctx.check_path("read", args["x"])     # policy escape hatch
        if not d.granted:
            return ToolResult(False, "", error=f"DENIED by policy: {d.reason}")
        return ToolResult(True, f"got {args['x']}")

def register(ctx):
    ctx.register_tool(MyTool())     # envelope-checked against the manifest
    # ctx.subscribe("tool:before", hook)   # needs "hook:tool:before" declared
    # ctx.log("...")                       # audited
```

## The envelope rule (enforced, tested)

A plugin may only contribute tools whose `required_caps` are a subset of the
manifest's `capabilities`. Registering `tool:shell` with an empty
declaration raises `PermissionError`, is audited as
`plugin.envelope_violation`, and the tool never enters the registry. Hook
subscriptions are gated the same way by `hook:<event>` capabilities.

## Loading

Plugin roots come from `config.builtin_plugins_path` (the bundled plugins)
plus `[plugins] paths` in `ogedakru.toml`. Loading is **fail-soft**: an
exception in `register()` records a failed `plugin.load` audit record and
the kernel boots without that plugin — but an envelope violation is a loud,
separately-audited event.

## Plugin-owned storage

`ctx.storage_dir` gives the plugin a directory under
`.ogedakru/storage/<plugin>/` — intentionally outside the fs-tool jail, because
the plugin *is* the storage layer for its data (see the memory plugin).
Writes are still auditable by the plugin itself.

## Conventions from the builtins

- `core_tools` — fs/shell, thin wrappers that delegate every decision to policy
- `skills` — loads `SKILL.md` (+ optional `+++toml+++` frontmatter) at boot,
  serves bodies on demand as untrusted data (progressive disclosure)
- `memory` — JSONL storage + keyword scoring
- `todo` — session-state task tracking
- `subagents` — `delegate` tool spawning nested loops; declares
  `spawn:subagent` because it *uses* it at run time
- `auth` — named, host-bound credentials; resolves the secret at call time
  and never returns it. Declares `net:*` because it *makes* network calls,
  and checks `net:<host>` per call against the policy
- `recall` — searches the durable session archive

See `plugins/examples/hello/` for the smallest working plugin.

## What a tool gets at run time

`ToolContext` is the only handle a tool receives. `ctx.kernel` is the
**Kernel** — the object holding `config`, `sessions`, `registry`, `provider`,
`engine`, `audit` and `bus`. `ctx.depth` is the nesting depth of the loop
that owns the call (0 for a top-level run, 1 inside a delegated subagent).

Use `ctx.check(cap)` for a capability decision, `ctx.check_path(mode, path)`
for a path, and `ctx.check_exec(argv)` for a command. Each one is audited.
`ctx.audit.append(...)` records your own decisions.
