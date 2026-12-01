"""Shell tool - argv only, policy-checked, then sandboxed."""
from __future__ import annotations

from .base import Tool, ToolResult, ToolContext
from ..security import sandbox


class Shell(Tool):
    name = "shell"
    description = (
        "Run a command as an argv list (no shell interpolation). Commands must "
        "match the policy exec allowlist; execution is sandboxed (scrubbed env, "
        "jailed cwd, resource limits, timeout, output cap)."
    )
    parameters = {
        "type": "object",
        "properties": {
            "command": {
                "type": "array",
                "items": {"type": "string"},
                "description": "argv list, e.g. [\"git\", \"status\"]",
            },
            "timeout": {"type": "number", "maximum": 600},
        },
        "required": ["command"],
    }

    def run(self, args: dict, ctx: ToolContext) -> ToolResult:
        argv = args.get("command")
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            return ToolResult(False, "", error="command must be a non-empty array of strings")
        d = ctx.check_exec(argv)
        if not d.granted:
            return ToolResult(False, "", error=f"DENIED by policy: {d.reason}")
        try:
            r = sandbox.run(
                argv,
                cwd=ctx.workspace,
                allowed_roots=ctx.engine.policy.read_roots,
                exec_rules=ctx.engine.policy.exec_allowed,
                timeout=float(args.get("timeout", 30.0)),
            )
        except sandbox.SandboxError as exc:
            return ToolResult(False, "", error=f"sandbox refused: {exc}")
        out = f"exit={r.rc}"
        if r.stdout:
            out += f"\nstdout:\n{r.stdout}"
        if r.stderr:
            out += f"\nstderr:\n{r.stderr}"
        ok = r.rc == 0
        return ToolResult(ok, out, error=None if ok else out, data={"rc": r.rc})
