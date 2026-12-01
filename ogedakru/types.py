"""Core message / response types (OpenAI-compatible wire format)."""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any, Literal

Role = Literal["system", "user", "assistant", "tool"]


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass
class Message:
    role: Role
    content: str = ""
    tool_calls: list[ToolCall] | None = None
    tool_call_id: str | None = None
    name: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)

    # -- constructors ---------------------------------------------------------
    @staticmethod
    def system(text: str) -> "Message":
        return Message("system", text)

    @staticmethod
    def user(text: str) -> "Message":
        return Message("user", text)

    @staticmethod
    def assistant(text: str = "", tool_calls: list[ToolCall] | None = None) -> "Message":
        return Message("assistant", text, tool_calls=tool_calls)

    @staticmethod
    def tool_result(call_id: str, name: str, text: str, *, untrusted: bool = True) -> "Message":
        return Message("tool", text, tool_call_id=call_id, name=name,
                       meta={"untrusted": untrusted, "source": f"tool:{name}"})

    # -- wire format ----------------------------------------------------------
    def to_wire(self) -> dict[str, Any]:
        d: dict[str, Any] = {"role": self.role, "content": self.content}
        if self.tool_calls:
            d["tool_calls"] = [
                {
                    "id": c.id,
                    "type": "function",
                    "function": {"name": c.name, "arguments": json.dumps(c.arguments)},
                }
                for c in self.tool_calls
            ]
        if self.tool_call_id is not None:
            d["tool_call_id"] = self.tool_call_id
        if self.name is not None:
            d["name"] = self.name
        return d

    @classmethod
    def from_wire(cls, d: dict[str, Any]) -> "Message":
        calls: list[ToolCall] | None = None
        if d.get("tool_calls"):
            calls = []
            for c in d["tool_calls"]:
                fn = c.get("function", {})
                raw = fn.get("arguments", "{}")
                try:
                    args = json.loads(raw) if isinstance(raw, str) else dict(raw)
                    if not isinstance(args, dict):
                        args = {"_raw": str(args)}
                except (json.JSONDecodeError, TypeError):
                    args = {"_raw": str(raw)}
                calls.append(ToolCall(c.get("id", ""), fn.get("name", "?"), args))
        return cls(
            role=d.get("role", "assistant"),
            content=d.get("content") or "",
            tool_calls=calls,
            tool_call_id=d.get("tool_call_id"),
            name=d.get("name"),
        )


@dataclass
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


@dataclass
class ModelResponse:
    message: Message
    stop_reason: str = "stop"
    usage: Usage = field(default_factory=Usage)
