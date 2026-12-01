"""Lifecycle event bus (Claude Code-style hooks, plugin-subscribable)."""
from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any, Callable


@dataclass
class Event:
    name: str
    ts: float
    data: dict[str, Any] = field(default_factory=dict)


Hook = Callable[[Event], Any]


class EventBus:
    def __init__(self) -> None:
        self._hooks: dict[str, list[tuple[str, Hook, str]]] = {}
        self._n = 0

    def subscribe(self, event: str, hook: Hook, subscriber: str = "?") -> str:
        """Returns a token; subscriber is recorded for the audit log."""
        self._n += 1
        token = f"hook-{self._n}"
        self._hooks.setdefault(event, []).append((token, hook, subscriber))
        return token

    def unsubscribe(self, token: str) -> bool:
        for event, lst in self._hooks.items():
            for i, (tok, _, _) in enumerate(lst):
                if tok == token:
                    lst.pop(i)
                    return True
        return False

    def emit(self, event: str, **data) -> list[dict[str, Any]]:
        ev = Event(event, time.time(), data)
        results = []
        for _, hook, subscriber in self._hooks.get(event, []):
            try:
                results.append({"subscriber": subscriber, "result": hook(ev)})
            except Exception as exc:  # hooks must never break the loop
                results.append({"subscriber": subscriber, "error": repr(exc)})
        return results

    def subscribers(self) -> dict[str, list[str]]:
        return {e: [s for _, _, s in lst] for e, lst in self._hooks.items()}
