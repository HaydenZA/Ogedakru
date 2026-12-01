import json
import os

import pytest

from ogedakru.security.audit import AuditLog
from ogedakru.security.capabilities import Capability
from ogedakru.security.policy import Decision, Policy, PolicyEngine


def make_policy(**kw) -> Policy:
    return Policy(read_roots=[kw.pop("read_roots", ["/tmp/proj"])], **kw)


class TestCapabilities:
    def test_parse_and_str(self):
        cap = Capability.parse("tool:fs_read")
        assert cap.kind == "tool" and cap.scope == "fs_read"
        assert str(cap) == "tool:fs_read"

    def test_invalid_kind(self):
        with pytest.raises(ValueError):
            Capability("nuclear", "launch")

    def test_malformed(self):
        with pytest.raises(ValueError):
            Capability.parse("no-colon-here")

    def test_fs_glob_matching(self):
        granted = Capability("fs", "/tmp/proj/**")
        assert granted.matches(Capability("fs", "/tmp/proj/a/b.txt"))
        assert not granted.matches(Capability("fs", "/etc/passwd"))

    def test_exec_regex_matching(self):
        granted = Capability("exec", r"git (status|log)")
        assert granted.matches(Capability("exec", "git status"))
        assert not granted.matches(Capability("exec", "git push --force"))

    def test_star_scope(self):
        assert Capability("tool", "*").matches(Capability("tool", "anything"))


class TestPolicyDecide:
    def test_deny_by_default(self):
        d = make_policy().decide(Capability.parse("tool:anything"))
        assert d.granted is False

    def test_exact_grant(self):
        p = make_policy(grants={"tool:fs_read": True})
        assert p.decide(Capability.parse("tool:fs_read")).granted
        assert not p.decide(Capability.parse("tool:fs_write")).granted

    def test_explicit_deny_beats_wildcard(self):
        p = make_policy(grants={"tool:*": True, "tool:shell": False})
        assert p.decide(Capability.parse("tool:fs_read")).granted
        assert not p.decide(Capability.parse("tool:shell")).granted

    def test_default_allow(self):
        p = make_policy(default="allow")
        assert p.decide(Capability.parse("net:evil.example")).granted


class TestPolicyPaths:
    def test_read_within_root(self, tmp_path):
        p = Policy(read_roots=[str(tmp_path)])
        assert p.path_decision("read", str(tmp_path / "a.txt")).granted

    def test_traversal_is_resolved(self, tmp_path):
        # ../ traversal resolving outside the root must be denied
        p = Policy(read_roots=[str(tmp_path)])
        sneaky = str(tmp_path / "sub" / ".." / ".." / "etc" / "passwd")
        assert not p.path_decision("read", sneaky).granted

    def test_write_requires_write_root(self, tmp_path):
        p = Policy(read_roots=[str(tmp_path)])
        assert not p.path_decision("write", str(tmp_path / "out.txt")).granted
        p2 = Policy(read_roots=[str(tmp_path)], write_roots=[str(tmp_path / "out")])
        assert p2.path_decision("write", str(tmp_path / "out" / "x.txt")).granted
        assert not p2.path_decision("write", str(tmp_path / "other.txt")).granted


class TestPolicyExec:
    def test_regex_fullmatch(self):
        p = Policy(exec_allowed=[r"git (status|diff|log)"])
        assert p.exec_decision(["git", "status"]).granted
        assert not p.exec_decision(["git", "push"]).granted
        # fullmatch: no prefix smuggling
        assert not p.exec_decision(["git", "status", "&&", "rm", "-rf", "/"]).granted

    def test_invalid_regex_does_not_crash(self):
        p = Policy(exec_allowed=[r"[unclosed", r"echo hi"])
        assert p.exec_decision(["echo", "hi"]).granted
        assert not p.exec_decision(["echo", "bye"]).granted


class TestPolicyEngine:
    def test_decisions_audited(self, tmp_path):
        audit = AuditLog(tmp_path / "audit.jsonl")
        eng = PolicyEngine(make_policy(grants={"tool:fs_read": True}), audit=audit)
        assert eng.check(Capability.parse("tool:fs_read")).granted
        assert not eng.check(Capability.parse("tool:shell")).granted
        ok, err, n = audit.verify()
        assert ok and err is None and n == 2
        lines = [json.loads(l) for l in open(audit.path)]
        assert {r["decision"] for r in lines} == {"granted", "denied"}

    def test_interactive_approval_fallback(self, tmp_path):
        asked = []

        def approver(cap, reason):
            asked.append(str(cap))
            return True

        eng = PolicyEngine(make_policy(), approver=approver)
        assert eng.check(Capability.parse("net:example.com")).granted
        assert asked == ["net:example.com"]

    def test_policy_load_toml(self, tmp_path):
        cfg = tmp_path / "policy.toml"
        cfg.write_text(
            '[policy]\ndefault = "deny"\n'
            '[grants]\n"tool:fs_read" = true\n'
            "[fs]\nread_roots = ['/tmp/proj']\n"
            "[exec]\nallowed = ['ls .*']\n"
            "[subagents]\nmax_depth = 2\n"
        )
        p = Policy.load(cfg)
        assert p.grants["tool:fs_read"] and p.max_spawn_depth == 2
        assert p.exec_decision(["ls", "-la"]).granted
