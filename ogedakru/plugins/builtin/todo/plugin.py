"""Todo plugin - Claude Code-style task tracking, persisted in session state."""
from __future__ import annotations

from ogedakru.tools.base import Tool, ToolResult

_STATUSES = ("todo", "doing", "done")


def _render(items: list[dict]) -> str:
    if not items:
        return "(no todos)"
    icons = {"todo": "[ ]", "doing": "[~]", "done": "[x]"}
    return "\n".join(f"{icons.get(i['status'], '[?]')} #{i['id']} {i['text']}" for i in items)


class TodoWrite(Tool):
    name = "todo_write"
    description = "Replace the todo list. Each item: {text, status: todo|doing|done, id?}."
    parameters = {
        "type": "object",
        "properties": {
            "items": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "text": {"type": "string"},
                        "status": {"type": "string", "enum": list(_STATUSES)},
                        "id": {"type": "integer"},
                    },
                    "required": ["text", "status"],
                },
            }
        },
        "required": ["items"],
    }

    def run(self, args, ctx) -> ToolResult:
        raw = args.get("items")
        if not isinstance(raw, list):
            return ToolResult(False, "", error="items must be an array")
        items = []
        for i, it in enumerate(raw, 1):
            if not isinstance(it, dict) or not str(it.get("text", "")).strip():
                return ToolResult(False, "", error=f"item {i} needs non-empty text")
            status = it.get("status", "todo")
            if status not in _STATUSES:
                return ToolResult(False, "", error=f"item {i}: bad status {status!r}")
            items.append({"id": int(it.get("id", i)), "text": str(it["text"]),
                          "status": status})
        if ctx.session is not None:
            ctx.session.set_state("todo", items)
            return ToolResult(True, _render(items))
        return ToolResult(True, _render(items) + "\n(no session - not persisted)",
                          data={"items": items})


class TodoList(Tool):
    name = "todo_list"
    description = "Show the current todo list."
    parameters = {"type": "object", "properties": {}}

    def run(self, args, ctx) -> ToolResult:
        if ctx.session is not None and "todo" in ctx.session.state:
            return ToolResult(True, _render(ctx.session.state["todo"]))
        return ToolResult(True, "(no todos)")


def register(ctx):
    ctx.register_tool(TodoWrite())
    ctx.register_tool(TodoList())
