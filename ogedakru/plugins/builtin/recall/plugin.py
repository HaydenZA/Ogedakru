"""Recall plugin - the billion-context window.

Headroom compacts the live window but never destroys anything: full-fidelity
originals live in the session JSONL archive forever. These tools make the
archive addressable by the model, so any token the harness has ever seen can
be pulled back into context on demand. Results are fenced as untrusted data
like all tool output.
"""
from __future__ import annotations

import re

from ogedakru.tools.base import Tool, ToolResult


def _terms(query: str) -> set[str]:
    return {t for t in re.findall(r"\w+", query.lower()) if len(t) > 1}


def _score(text: str, terms: set[str]) -> int:
    low = text.lower()
    return sum(1 for t in terms if t in low)


class RecallSearch(Tool):
    name = "recall_search"
    description = (
        "Search ALL past sessions - the full-fidelity archive, including "
        "content that was compacted out of the live window. Returns scored "
        "snippets with session ids."
    )
    parameters = {
        "type": "object",
        "properties": {
            "query": {"type": "string"},
            "limit": {"type": "integer", "minimum": 1, "maximum": 20},
        },
        "required": ["query"],
    }

    def run(self, args, ctx) -> ToolResult:
        kernel = ctx.kernel
        if kernel is None:
            return ToolResult(False, "", error="no kernel: archive unavailable")
        query = str(args.get("query", ""))
        terms = _terms(query)
        if not terms:
            return ToolResult(False, "", error="query is required")
        limit = min(int(args.get("limit", 8) or 8), 20)
        hits: list[tuple[int, str, float, str]] = []
        for sid in kernel.sessions.list():
            try:
                sess = kernel.sessions.load(sid)
            except Exception:
                continue
            for rec in sess.records:
                rtype = rec.get("type")
                if rtype == "message":
                    text = rec.get("content", "")
                elif rtype == "compaction":
                    text = rec.get("summary", "")
                else:
                    continue
                s = _score(text, terms)
                if s > 0:
                    hits.append((s, sid, rec.get("ts", 0), text[:300]))
        hits.sort(key=lambda h: (-h[0], -h[2]))
        if not hits:
            return ToolResult(True, f"(no recall hits for {query!r})")
        lines = [f"[{sid} score={s}] {text}" for s, sid, _, text in hits[:limit]]
        return ToolResult(True, "\n".join(lines),
                         data={"hits": len(hits), "sessions": len(kernel.sessions.list())})


class RecallSession(Tool):
    name = "recall_session"
    description = "Digest a past session: tasks, tool calls, compactions, conclusions."
    parameters = {
        "type": "object",
        "properties": {"session_id": {"type": "string"}},
        "required": ["session_id"],
    }

    def run(self, args, ctx) -> ToolResult:
        kernel = ctx.kernel
        if kernel is None:
            return ToolResult(False, "", error="no kernel: archive unavailable")
        sid = str(args.get("session_id", "")).strip()
        if sid not in kernel.sessions.list():
            return ToolResult(False, "", error=f"no such session {sid!r}")
        try:
            sess = kernel.sessions.load(sid)
        except Exception:
            return ToolResult(False, "", error=f"failed to load session {sid!r}")
        lines: list[str] = []
        for rec in sess.records:
            rtype = rec.get("type")
            if rtype == "message":
                role = rec.get("role")
                if role == "user":
                    lines.append(f"task: {rec.get('content', '')[:200]}")
                elif role == "assistant":
                    for c in rec.get("tool_calls") or []:
                        lines.append(f"called: {c.get('name')}")
                    if rec.get("content"):
                        lines.append(f"said: {rec['content'][:200]}")
            elif rtype == "compaction":
                lines.append(f"[compacted x{rec.get('removed_messages', '?')}] "
                             f"{rec.get('summary', '')[:150]}")
        if not lines:
            return ToolResult(True, "(empty session)")
        return ToolResult(True, "\n".join(lines[:60]))


def register(ctx):
    ctx.register_tool(RecallSearch())
    ctx.register_tool(RecallSession())
