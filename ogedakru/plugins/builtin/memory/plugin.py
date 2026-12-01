"""Memory plugin - durable long-term local memory.

Three layers:
  * lexical search (idf-weighted, always works, stdlib only)
  * semantic search via provider embeddings when the provider supports them
    (ollama nomic-embed-text etc.); any embedding failure falls back to lexical
  * automatic episodic capture: every finished top-level run stores
    task + final answer as an episode, deduplicated by (session, task)

Storage lives in the plugin-owned storage dir, outside the fs-tool jail by
design; writes are audited.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import time
from typing import Callable

from ogedakru.tools.base import Tool, ToolResult

__all__ = ["MemoryStore", "MemorySave", "MemorySearch", "register"]


def _cos(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


class MemoryStore:
    def __init__(self, path: str) -> None:
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    def save(self, key: str, text: str, *, tags: list[str] | None = None,
             session_id: str | None = None) -> None:
        rec = {"ts": round(time.time(), 3), "key": key, "text": text,
               "tags": tags or [], "session_id": session_id}
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, separators=(",", ":"), ensure_ascii=False) + "\n")

    def has_key(self, key: str) -> bool:
        return any(r.get("key") == key for r in self.all())

    def all(self) -> list[dict]:
        if not os.path.exists(self.path):
            return []
        out = []
        with open(self.path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return out

    # -- search ------------------------------------------------------------------
    def search(self, query: str, top: int = 10,
               embed: Callable[[list[str]], list[list[float]] | None] | None = None,
               ) -> list[tuple[float, dict]]:
        records = self.all()
        if not records:
            return []
        if embed is not None:
            hits = self._semantic(query, records, top, embed)
            if hits is not None:
                return hits
        return self._lexical(query, records, top)

    def _semantic(self, query, records, top, embed):
        subset = records[:500]  # v0.1 cap, documented in README
        try:
            vecs = embed([query] + [f"{r['key']}: {r['text']}" for r in subset])
            if not vecs or len(vecs) != len(subset) + 1:
                return None
            qv, rvs = vecs[0], vecs[1:]
            scored = []
            for rv, r in zip(rvs, subset):
                if any(rv):
                    scored.append((_cos(qv, rv), r))
            scored = [(s, r) for s, r in scored if s > 0.05]
            scored.sort(key=lambda x: (-x[0], -x[1].get("ts", 0)))
            return scored[:top]
        except Exception:
            return None  # any embedding problem -> lexical fallback

    @staticmethod
    def _lexical(query, records, top):
        terms = {t for t in re.findall(r"\w+", query.lower()) if len(t) > 1}
        if not terms:
            return []
        docs = [(r, f"{r.get('key', '')} {r.get('text', '')}".lower()) for r in records]
        # idf: rare matched terms count more than common ones
        df = {t: sum(1 for _, d in docs if t in d) for t in terms}
        n = max(len(docs), 1)
        scored = []
        for r, d in docs:
            s = sum(math.log((n + 1) / (df[t] + 1)) + 1.0 for t in terms if t in d)
            if s > 0:
                scored.append((s / (1.0 + len(d) / 500.0), r))
        scored.sort(key=lambda x: (-x[0], -x[1].get("ts", 0)))
        return scored[:top]


class MemorySave(Tool):
    name = "memory_save"
    description = "Save a durable memory: a short key plus the note text."
    parameters = {
        "type": "object",
        "properties": {"key": {"type": "string"}, "text": {"type": "string"}},
        "required": ["key", "text"],
    }

    def __init__(self, store: MemoryStore) -> None:
        self.store = store

    def run(self, args, ctx) -> ToolResult:
        key = str(args.get("key", "")).strip()
        text = str(args.get("text", "")).strip()
        if not key or not text:
            return ToolResult(False, "", error="key and text are required")
        self.store.save(key, text)
        ctx.audit.append("tool:memory_save", "memory.save", key=key)
        return ToolResult(True, f"saved memory {key!r}")


class MemorySearch(Tool):
    name = "memory_search"
    description = ("Search long-term memory. Uses provider embeddings when "
                   "available (semantic), else idf-weighted keywords.")
    parameters = {
        "type": "object",
        "properties": {"query": {"type": "string"}},
        "required": ["query"],
    }

    def __init__(self, store: MemoryStore) -> None:
        self.store = store

    def run(self, args, ctx) -> ToolResult:
        query = str(args.get("query", ""))
        embed = None
        if ctx.kernel is not None:
            embed = getattr(ctx.kernel.provider, "embed", None)
        hits = self.store.search(query, embed=embed)
        if not hits:
            return ToolResult(True, "(no matching memories)")
        lines = [f"[{score:.2f}] {rec['key']}: {rec['text']}" for score, rec in hits]
        return ToolResult(True, "\n".join(lines))


def register(ctx):
    store = MemoryStore(os.path.join(ctx.storage_dir, "memory.jsonl"))
    ctx.register_tool(MemorySave(store))
    ctx.register_tool(MemorySearch(store))

    # long-term episodic capture: every finished top-level run is remembered
    def on_loop_end(ev) -> None:
        d = ev.data or {}
        if d.get("depth", 0) != 0 or d.get("reason") not in ("final", "max_turns"):
            return
        sid = d.get("session_id") or "-"
        task = str(d.get("task", "")).strip()
        final = str(d.get("final_text", "")).strip()
        if not task or not final:
            return
        digest = hashlib.sha256(task.encode()).hexdigest()[:10]
        key = f"episode:{sid}:{digest}"
        if store.has_key(key):
            return  # same task in same session: keep the first capture
        store.save(key, f"task: {task}\nresult: {final}",
                   tags=["episode"], session_id=sid)
        ctx.log(f"auto-captured episode {key}")

    ctx.subscribe("loop:end", on_loop_end)
