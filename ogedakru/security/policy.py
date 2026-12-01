"""Deny-by-default policy engine.

A Policy is plain data (loadable from ogedakru.toml); the PolicyEngine applies it,
supports an optional interactive approval fallback, and records every decision
in the audit log. If there is no rule allowing an action, the answer is no.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import os
import re
import tomllib
from typing import Callable

from .capabilities import Capability
from .audit import AuditLog


@dataclass(frozen=True)
class Decision:
    granted: bool
    reason: str

    def __bool__(self) -> bool:  # convenience: `if engine.check(cap):`
        return self.granted


@dataclass
class Policy:
    default: str = "deny"  # "deny" | "allow"
    grants: dict[str, bool] = field(default_factory=dict)  # cap-string (exact or prefix*)
    read_roots: list[str] = field(default_factory=list)
    write_roots: list[str] = field(default_factory=list)
    exec_allowed: list[str] = field(default_factory=list)  # fullmatch regexes
    net_hosts: list[str] = field(default_factory=list)
    max_spawn_depth: int = 0

    @classmethod
    def load(cls, path: str | os.PathLike) -> "Policy":
        with open(path, "rb") as fh:
            raw = tomllib.load(fh)
        return cls(
            default=raw.get("policy", {}).get("default", "deny"),
            grants={str(k): bool(v) for k, v in raw.get("grants", {}).items()},
            read_roots=list(raw.get("fs", {}).get("read_roots", [])),
            write_roots=list(raw.get("fs", {}).get("write_roots", [])),
            exec_allowed=list(raw.get("exec", {}).get("allowed", [])),
            net_hosts=list(raw.get("net", {}).get("hosts", [])),
            max_spawn_depth=int(raw.get("subagents", {}).get("max_depth", 0)),
        )

    # -- capability decisions -------------------------------------------------
    def decide(self, cap: Capability) -> Decision:
        s = str(cap)
        # exact grant/deny wins; then longest prefix wildcard ("tool:*")
        if s in self.grants:
            return Decision(self.grants[s], f"explicit rule for {s}")
        best: tuple[int, bool] | None = None
        for rule, allowed in self.grants.items():
            if rule.endswith("*") and s.startswith(rule[:-1]):
                if best is None or len(rule) > best[0]:
                    best = (len(rule), allowed)
        if best is not None:
            return Decision(best[1], f"wildcard rule {self._rule_for(s, best[0])}")
        if self.default == "allow":
            return Decision(True, "policy default=allow")
        return Decision(False, f"no rule grants {s} (default=deny)")

    @staticmethod
    def _rule_for(s: str, prefix_len: int) -> str:
        return s[:prefix_len] + "*"

    # -- path decisions -------------------------------------------------------
    @staticmethod
    def _under(path: str, root: str) -> bool:
        rp, rr = os.path.realpath(path), os.path.realpath(root)
        return rp == rr or rp.startswith(rr + os.sep)

    def path_decision(self, mode: str, path: str) -> Decision:
        roots = self.read_roots if mode == "read" else self.write_roots
        for root in roots:
            if self._under(path, root):
                return Decision(True, f"{mode} within root {root}")
        return Decision(
            False,
            f"{mode} of {path!r} outside {mode} roots {roots or '(none configured)'}",
        )

    # -- exec decisions -------------------------------------------------------
    def exec_decision(self, argv: list[str]) -> Decision:
        cmd = " ".join(argv)
        for pattern in self.exec_allowed:
            try:
                if re.fullmatch(pattern, cmd):
                    return Decision(True, f"matches exec rule {pattern!r}")
            except re.error:
                continue
        return Decision(False, f"command {cmd!r} matches no exec rule")


class PolicyEngine:
    """Applies a Policy, optionally with an interactive approval fallback."""

    def __init__(
        self,
        policy: Policy,
        audit: AuditLog | None = None,
        approver: Callable[[Capability, str], bool] | None = None,
    ) -> None:
        self.policy = policy
        self.audit = audit
        self.approver = approver

    def check(self, cap: Capability) -> Decision:
        d = self.policy.decide(cap)
        if not d.granted and self.approver is not None:
            if self.approver(cap, d.reason):
                d = Decision(True, "approved interactively")
        self._audit("policy.check", cap, d)
        return d

    def check_path(self, mode: str, path: str) -> Decision:
        d = self.policy.path_decision(mode, path)
        self._audit("policy.path", Capability("fs", f"{mode}:{path}"), d)
        return d

    def check_exec(self, argv: list[str]) -> Decision:
        d = self.policy.exec_decision(argv)
        self._audit("policy.exec", Capability("exec", " ".join(argv)), d)
        return d

    def _audit(self, action: str, cap: Capability, d: Decision) -> None:
        if self.audit is not None:
            self.audit.append("policy", action, decision="granted" if d.granted else "denied",
                              capability=str(cap), reason=d.reason)
