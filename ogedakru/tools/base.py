"""Tool base class + registry + the per-call security context."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, TYPE_CHECKING

from ..security.policy import PolicyEngine, Decision
from ..security.audit import AuditLog
from ..events import EventBus

if TYPE_CHECKING:  # avoid import cycle
    from ..sessions.store import Session


@dataclass
class ToolResult:
    ok: bool
    output: str
    error: str | None = None
    data: Any = None


@dataclass
class ToolContext:
    """The only handle a tool gets at run time - every escape goes through policy."""

    engine: PolicyEngine
    audit: AuditLog
    bus: EventBus
    workspace: str
    session: "Session | None" = None
    kernel: Any = None
    # The nesting depth of the loop that owns this call. Lives here rather
    # than on the kernel because depth is a property of the LOOP chain, not
    # of the kernel - a child subagent is one level deeper than its parent.
    depth: int = 0

    def check(self, cap_str: str) -> Decision:
        from ..security.capabilities import Capability
        return self.engine.check(Capability.parse(cap_str))

    def check_path(self, mode: str, path: str) -> Decision:
        return self.engine.check_path(mode, path)

    def check_exec(self, argv: list[str]) -> Decision:
        return self.engine.check_exec(argv)


class Tool(ABC):
    name: str = "tool"
    description: str = ""
    # JSON schema for the function's parameters
    parameters: dict = {"type": "object", "properties": {}, "required": []}

    def spec(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }

    @abstractmethod
    def run(self, args: dict, ctx: ToolContext) -> ToolResult:
        raise NotImplementedError


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool, *, owner: str = "core") -> None:
        if not tool.name or not tool.name.replace("_", "").replace("-", "").isalnum():
            raise ValueError(f"invalid tool name {tool.name!r}")
        if tool.name in self._tools:
            raise ValueError(f"tool {tool.name!r} already registered")
        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool:
        if name not in self._tools:
            raise KeyError(f"no such tool: {name!r}")
        return self._tools[name]

    def names(self) -> list[str]:
        return sorted(self._tools)

    def specs(self, only: list[str] | None = None) -> list[dict]:
        tools = [self._tools[n] for n in (only or self._tools) if n in self._tools]
        return [t.spec() for t in tools]
