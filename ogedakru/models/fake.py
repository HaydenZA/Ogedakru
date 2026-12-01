"""Scripted provider for tests, CI and offline improve-loop probing."""
from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

from .base import ModelProvider
from ..types import Message, ModelResponse, ToolCall, Usage


class FakeProvider(ModelProvider):
    """Replays a script of steps. A step is a ModelResponse or a dict like
    {"content": "...", "tool_calls": [{"name": "...", "args": {...}}]}.
    When the script runs dry it repeats the final step."""

    name = "fake"

    def __init__(self, script: list[Any] | None = None, script_path: str | None = None,
                 **_: Any) -> None:
        if script_path:
            with open(script_path, "r", encoding="utf-8") as fh:
                script = json.load(fh)
        self.script = script or [{"content": "ok"}]
        self.calls: list[list[Message]] = []
        self.seen = 0

    def _next(self) -> ModelResponse:
        idx = min(self.seen, len(self.script) - 1)
        step = self.script[idx]
        self.seen = idx + 1
        if isinstance(step, ModelResponse):
            return step
        calls = [
            ToolCall(f"call_{i}", c["name"], c.get("args", {}))
            for i, c in enumerate(step.get("tool_calls", []))
        ]
        msg = Message.assistant(step.get("content", ""), tool_calls=calls or None)
        return ModelResponse(msg, stop_reason="tool_calls" if calls else "stop")

    def complete(self, messages, tools=None, *, temperature=0.7, max_tokens=4096,
                 timeout=120.0) -> ModelResponse:
        self.calls.append(list(messages))
        return self._next()

    @classmethod
    def from_script_file(cls, path: str) -> "FakeProvider":
        with open(path, "r", encoding="utf-8") as fh:
            return cls(json.load(fh))

    # deterministic hashed bag-of-words embeddings (for semantic-memory tests)
    def embed(self, texts: list[str]) -> list[list[float]] | None:
        out: list[list[float]] = []
        for t in texts:
            v = [0.0] * 64
            for w in re.findall(r"\w+", str(t).lower()):
                idx = int(hashlib.sha256(w.encode()).hexdigest()[:8], 16) % 64
                v[idx] += 1.0
            norm = math.sqrt(sum(x * x for x in v)) or 1.0
            out.append([round(x / norm, 6) for x in v])
        return out
