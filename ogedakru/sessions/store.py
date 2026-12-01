"""Durable JSONL sessions - resumable and inspectable."""
from __future__ import annotations

from dataclasses import asdict
import json
import os
import secrets
import time
from typing import Any

from ..types import Message, ToolCall


def message_to_record(m: Message) -> dict[str, Any]:
    return {
        "type": "message",
        "role": m.role,
        "content": m.content,
        "tool_calls": [asdict(c) for c in (m.tool_calls or [])] or None,
        "tool_call_id": m.tool_call_id,
        "name": m.name,
        "meta": m.meta,
    }


def record_to_message(r: dict[str, Any]) -> Message:
    calls = None
    if r.get("tool_calls"):
        calls = [ToolCall(c["id"], c["name"], c.get("arguments") or {}) for c in r["tool_calls"]]
    return Message(r["role"], r.get("content") or "", tool_calls=calls,
                   tool_call_id=r.get("tool_call_id"), name=r.get("name"),
                   meta=r.get("meta") or {})


def new_session_id() -> str:
    """Collision-resistant: millisecond timestamp + random suffix."""
    return f"s-{int(time.time() * 1000):x}-{secrets.token_hex(3)}"


class Session:
    def __init__(self, path: str, session_id: str | None = None) -> None:
        self.path = path
        self.id = session_id or new_session_id()
        self.state: dict[str, Any] = {}
        self._records: list[dict[str, Any]] = []
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    # -- writing ---------------------------------------------------------------
    def append(self, record: dict[str, Any]) -> None:
        rec = {"ts": round(time.time(), 3), **record}
        self._records.append(rec)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(record_line(rec))

    def append_message(self, m: Message) -> None:
        self.append(message_to_record(m))

    def set_state(self, key: str, value: Any) -> None:
        self.state[key] = value
        self.append({"type": "state", "state": self.state})

    # -- reading ---------------------------------------------------------------
    @property
    def records(self) -> list[dict[str, Any]]:
        return list(self._records)

    def messages(self) -> list[Message]:
        """Messages plus replayed compaction summaries, in record order -
        resumed sessions keep their compressed history (billion-context).

        A gate-mode compaction replays as its `<state>` carryall, not as a
        summary: the span is what makes the keep budget legal on the wire
        (a budget with no span is a 400 on a compliant server), so a
        resumed session must still carry it."""
        from ..security.injection import fence
        from ..context import STATE_OPEN, STATE_CLOSE
        out: list[Message] = []
        for r in self._records:
            if r.get("type") == "message":
                out.append(record_to_message(r))
            elif r.get("type") == "compaction":
                raw = r.get("raw")
                if r.get("gate") and raw:
                    out.append(Message(
                        "system",
                        f"{STATE_OPEN}{fence(raw, source='state-carryall')}{STATE_CLOSE}",
                        meta={"compaction": True, "untrusted": True,
                              "gate": True, "raw": raw}))
                else:
                    out.append(Message("system",
                                       fence(r.get("summary", ""), source="compaction"),
                                       meta={"compaction": True, "untrusted": True}))
        return out

    @classmethod
    def load(cls, path: str) -> "Session":
        sid = os.path.basename(path).removesuffix(".jsonl")
        s = cls(path, sid)
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    rec = json.loads(line)
                    s._records.append(rec)
                    if rec.get("type") == "state":
                        s.state = rec.get("state", {})
        return s


def record_line(rec: dict[str, Any]) -> str:
    return json.dumps(rec, separators=(",", ":"), ensure_ascii=False) + "\n"


class SessionStore:
    def __init__(self, root: str) -> None:
        self.root = root
        os.makedirs(root, exist_ok=True)

    def new(self) -> Session:
        sid = new_session_id()
        s = Session(os.path.join(self.root, f"{sid}.jsonl"), sid)
        s.append({"type": "session_open"})
        return s

    def list(self) -> list[str]:
        return sorted(f[:-6] for f in os.listdir(self.root) if f.endswith(".jsonl"))

    def load(self, session_id: str) -> Session:
        return Session.load(os.path.join(self.root, f"{session_id}.jsonl"))
