"""Capability tokens - the currency of Ogedakru's zero-trust policy layer.

Nothing in Ogedakru runs with ambient authority. Every action a plugin, tool or
subagent takes is expressed as a Capability and checked against the policy.
"""
from __future__ import annotations

from dataclasses import dataclass
import fnmatch
import re

KINDS = (
    "tool",      # tool:<name> - invoke a registered tool
    "plugin",    # plugin:<name> - plugin is loaded at all
    "fs",        # fs:<glob> - access a path (fnmatch glob, ** matches everything)
    "exec",      # exec:<regex> - run a command matching a fullmatch regex
    "net",       # net:<host> - contact a host
    "provider",  # provider:call - make a model call
    "spawn",     # spawn:<name> - spawn a named subagent kind
    "hook",      # hook:<event> - subscribe to a lifecycle event
    "session",   # session:<op> - session operations (read/write/resume)
)

_FS_KINDS = {"fs"}
_RE_KINDS = {"exec"}


@dataclass(frozen=True)
class Capability:
    kind: str
    scope: str

    def __post_init__(self) -> None:
        if self.kind not in KINDS:
            raise ValueError(f"unknown capability kind: {self.kind!r}")
        if not self.scope:
            raise ValueError("capability scope must be non-empty")

    def __str__(self) -> str:
        return f"{self.kind}:{self.scope}"

    @classmethod
    def parse(cls, raw: str) -> "Capability":
        if not isinstance(raw, str) or ":" not in raw:
            raise ValueError(f"malformed capability: {raw!r}")
        kind, _, scope = raw.partition(":")
        return cls(kind, scope)

    def matches(self, requested: "Capability") -> bool:
        """True if this (granted) capability satisfies the requested one."""
        if self.kind != requested.kind:
            return False
        if self.kind in _FS_KINDS:
            return fnmatch.fnmatch(requested.scope, self.scope)
        if self.kind in _RE_KINDS:
            try:
                return re.fullmatch(self.scope, requested.scope) is not None
            except re.error:
                return False
        return self.scope == "*" or self.scope == requested.scope
