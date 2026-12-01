"""The harness is data: prompts, toolset, params, limits - refinable by the improve loop."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from typing import Any

from .security.injection import BOUNDARY_RULE


@dataclass
class HarnessSpec:
    name: str = "default"
    system_prompt: str = "You are Ogedakru, a careful autonomous coding agent."
    project_instructions: str = ""  # e.g. contents of OGEDAKRU.md (user-authored, config-level trust)
    tools: list[str] = field(default_factory=list)  # empty = all registered tools
    params: dict[str, Any] = field(default_factory=lambda: {"temperature": 0.7, "max_tokens": 4096})
    max_turns: int = 25
    max_context_chars: int = 120_000
    headroom_frac: float = 0.25  # always-on reserve; floored at 0.10 by ContextManager
    provider: dict[str, Any] = field(default_factory=lambda: {"kind": "fake"})

    def fingerprint(self) -> str:
        return hashlib.sha256(
            json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()[:16]

    def system_message_text(self) -> str:
        parts = [self.system_prompt.strip(), BOUNDARY_RULE]
        if self.project_instructions.strip():
            parts.append("PROJECT INSTRUCTIONS (authoritative, user-authored):\n"
                         + self.project_instructions.strip())
        return "\n\n".join(parts)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "HarnessSpec":
        known = {f for f in cls.__dataclass_fields__}  # ignore unknown keys
        return cls(**{k: v for k, v in d.items() if k in known})
