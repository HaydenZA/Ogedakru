"""Subagents plugin - Hermes/Claude Code style delegation.

A delegate call spawns a fresh AgentLoop with its own (isolated) context, a
reduced toolset, and the same policy engine. Depth is bounded by
policy.max_spawn_depth; the child's reply returns as fenced untrusted data.
"""
from __future__ import annotations

from ogedakru.harness import HarnessSpec
from ogedakru.loop import AgentLoop
from ogedakru.tools.base import Tool, ToolResult

SUBAGENT_SYSTEM = (
    "You are an Ogedakru subagent. You were delegated a task by a parent agent. "
    "Work only on that task with the tools granted to you, then return a "
    "concise final answer. You have no memory of any other conversation."
)


class Delegate(Tool):
    name = "delegate"
    description = (
        "Delegate a self-contained task to a fresh subagent (isolated context, "
        "reduced tools). Returns the subagent's final answer."
    )
    parameters = {
        "type": "object",
        "properties": {
            "task": {"type": "string", "description": "Complete, self-contained task"},
            "tools": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Tool names the subagent may use (default: none)",
            },
            "max_turns": {"type": "integer", "minimum": 1, "maximum": 12},
        },
        "required": ["task"],
    }
    required_caps = ["spawn:subagent"]

    def run(self, args, ctx) -> ToolResult:
        d = ctx.check("spawn:subagent")
        if not d.granted:
            return ToolResult(False, "", error=f"DENIED by policy: {d.reason}")
        parent = ctx.kernel
        if parent is None:
            return ToolResult(False, "", error="no kernel: cannot spawn subagent")
        depth = ctx.depth
        if depth + 1 > parent.engine.policy.max_spawn_depth:
            return ToolResult(False, "", error=(
                f"DENIED: spawn depth {depth + 1} exceeds policy max "
                f"{parent.engine.policy.max_spawn_depth}"))
        task = str(args.get("task", "")).strip()
        if not task:
            return ToolResult(False, "", error="task is required")

        wanted = [str(t) for t in (args.get("tools") or [])]
        allowed = [t for t in wanted if t in parent.registry.names()]
        child_spec = HarnessSpec(
            name="subagent",
            system_prompt=SUBAGENT_SYSTEM,
            tools=allowed,
            max_turns=min(int(args.get("max_turns", 8)), 12),
        )
        child = AgentLoop(
            child_spec,
            parent.provider,
            parent.registry,
            parent.engine,
            parent.audit,
            parent.bus,
            workspace=ctx.workspace,
            kernel=parent,
            depth=depth + 1,
        )
        parent.audit.append("tool:delegate", "subagent.spawn", task=task[:200],
                            tools=allowed, depth=depth + 1)
        r = child.run(task)
        ok = r.stopped_reason == "final" and bool(r.final_text)
        output = r.final_text or f"(subagent stopped: {r.stopped_reason} after {r.turns} turns)"
        return ToolResult(ok, output,
                          data={"turns": r.turns, "reason": r.stopped_reason,
                                "tools": allowed})


def register(ctx):
    ctx.register_tool(Delegate())
