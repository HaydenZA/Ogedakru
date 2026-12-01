"""Trajectory extraction from sessions - the raw evidence for the improver."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Trajectory:
    task: str
    final_text: str
    turns: int
    tool_calls: list[dict] = field(default_factory=list)   # {name, args, denied}
    denials: int = 0
    errors: int = 0
    stopped_reason: str = "final"
    fingerprint: str = ""


def extract(records: list[dict]) -> Trajectory:
    """Build a Trajectory from a session's record list."""
    task, final, turns = "", "", 0
    calls: list[dict] = []
    denials = errors = 0
    reason = "final"
    for rec in records:
        t = rec.get("type")
        if t == "message":
            if rec.get("role") == "user" and not task:
                task = (rec.get("content") or "")[:500]
            if rec.get("role") == "assistant":
                turns += 1
                final = rec.get("content") or final
                for c in rec.get("tool_calls") or []:
                    calls.append({"name": c["name"], "args": c.get("arguments") or {}})
            if rec.get("role") == "tool":
                content = rec.get("content", "")
                if "DENIED" in content:
                    denials += 1
                if "tool crashed" in content:
                    errors += 1
        elif t == "usage":
            turns = max(turns, int(rec.get("turns", turns)))
    return Trajectory(task=task, final_text=final, turns=turns, tool_calls=calls,
                      denials=denials, errors=errors, stopped_reason=reason)


def describe(tr: Trajectory) -> str:
    calls = ", ".join(c["name"] for c in tr.tool_calls) or "(none)"
    return (f"task: {tr.task!r}\n"
            f"turns: {tr.turns}, tool calls: [{calls}], denials: {tr.denials}, "
            f"errors: {tr.errors}, stopped: {tr.stopped_reason}\n"
            f"final: {tr.final_text[:400]!r}")
