import pytest

from ogedakru.events import EventBus
from ogedakru.harness import HarnessSpec
from ogedakru.loop import AgentLoop
from ogedakru.models.fake import FakeProvider
from ogedakru.security.audit import AuditLog
from ogedakru.security.capabilities import Capability
from ogedakru.security.injection import BEGIN
from ogedakru.security.policy import Policy, PolicyEngine
from ogedakru.sessions.store import Session
from ogedakru.tools.base import Tool, ToolContext, ToolRegistry, ToolResult


class Echo(Tool):
    name = "echo"
    description = "echo text"
    parameters = {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}

    def run(self, args, ctx):
        return ToolResult(True, args.get("text", ""))


class Counter(Tool):
    name = "counter"
    description = "returns a counter file's value +1"
    parameters = {"type": "object", "properties": {}}

    def run(self, args, ctx):
        p = f"{ctx.workspace}/count"
        try:
            n = int(open(p).read() or 0)
        except OSError:
            n = 0
        with open(p, "w") as fh:
            fh.write(str(n + 1))
        return ToolResult(True, str(n + 1))


class Boom(Tool):
    name = "boom"
    description = "always crashes"
    parameters = {"type": "object", "properties": {}}

    def run(self, args, ctx):
        raise RuntimeError("kaboom")


def make_loop(script, tmp_path, *, grants=("tool:echo", "tool:counter", "tool:boom"),
              spec_overrides=None, session=None):
    registry = ToolRegistry()
    for t in (Echo(), Counter(), Boom()):
        registry.register(t)
    policy = Policy(grants={g: True for g in grants}, max_spawn_depth=2)
    audit = AuditLog(tmp_path / "audit.jsonl")
    bus = EventBus()
    spec = HarnessSpec(max_turns=spec_overrides.get("max_turns", 8) if spec_overrides else 8,
                       max_context_chars=(spec_overrides or {}).get("max_context_chars", 100_000))
    provider = FakeProvider(script)
    loop = AgentLoop(spec, provider, registry, policy and PolicyEngine(policy, audit=audit),
                     audit, bus, session=session, workspace=str(tmp_path))
    return loop, provider, audit, bus


class TestAgentLoop:
    def test_direct_final_answer(self, tmp_path):
        loop, provider, *_ = make_loop([{"content": "the answer"}], tmp_path)
        r = loop.run("question")
        assert r.final_text == "the answer" and r.stopped_reason == "final" and r.turns == 1

    def test_tool_call_then_final(self, tmp_path):
        loop, provider, audit, bus = make_loop([
            {"content": "", "tool_calls": [{"name": "echo", "args": {"text": "ping"}}]},
            {"content": "got ping"},
        ], tmp_path)
        seen = []
        bus.subscribe("tool:before", lambda ev: seen.append(("before", ev.data["name"])), "t")
        bus.subscribe("tool:after", lambda ev: seen.append(("after", ev.data["name"])), "t")
        r = loop.run("use echo")
        assert r.final_text == "got ping"
        assert r.tool_calls == 1 and r.turns == 2
        assert ("before", "echo") in seen and ("after", "echo") in seen
        # tool result entered context fenced
        tool_msg = provider.calls[1][-1]
        assert tool_msg.role == "tool" and BEGIN in tool_msg.content and "ping" in tool_msg.content

    def test_policy_denial_reaches_model(self, tmp_path):
        loop, provider, *_ = make_loop([
            {"content": "", "tool_calls": [{"name": "echo", "args": {"text": "x"}}]},
            {"content": "ok, denied"},
        ], tmp_path, grants=())  # nothing granted
        loop.run("use echo")
        tool_msg = provider.calls[1][-1]
        assert "DENIED by policy" in tool_msg.content

    def test_unknown_tool(self, tmp_path):
        loop, provider, *_ = make_loop([
            {"content": "", "tool_calls": [{"name": "nonexistent", "args": {}}]},
            {"content": "sorry"},
        ], tmp_path)
        loop.run("go")
        # deny-by-default: unknown tools are refused by policy before lookup
        assert "DENIED by policy" in provider.calls[1][-1].content

    def test_granted_but_unregistered_tool(self, tmp_path):
        loop, provider, *_ = make_loop([
            {"content": "", "tool_calls": [{"name": "ghost", "args": {}}]},
            {"content": "sorry"},
        ], tmp_path, grants=("tool:ghost",))
        loop.run("go")
        assert "no such tool" in provider.calls[1][-1].content

    def test_crashing_tool_is_contained(self, tmp_path):
        loop, provider, *_ = make_loop([
            {"content": "", "tool_calls": [{"name": "boom", "args": {}}]},
            {"content": "recovered"},
        ], tmp_path)
        r = loop.run("go")
        assert r.final_text == "recovered"
        assert "kaboom" in provider.calls[1][-1].content

    def test_max_turns_stop(self, tmp_path):
        # provider always wants the counter tool; loop must stop at max_turns
        loop, provider, *_ = make_loop(
            [{"content": "", "tool_calls": [{"name": "counter", "args": {}}]}] * 50,
            tmp_path, spec_overrides={"max_turns": 3},
        )
        r = loop.run("loop forever")
        assert r.stopped_reason == "max_turns" and r.turns == 3

    def test_session_persists_messages(self, tmp_path):
        sess = Session(str(tmp_path / "s.jsonl"), "sess-test")
        loop, provider, *_ = make_loop([
            {"content": "", "tool_calls": [{"name": "echo", "args": {"text": "a"}}]},
            {"content": "done"},
        ], tmp_path, session=sess)
        loop.run("task")
        msgs = Session.load(str(tmp_path / "s.jsonl")).messages()
        assert [m.role for m in msgs] == ["user", "assistant", "tool", "assistant"]

    def test_usage_accumulates(self, tmp_path):
        loop, provider, *_ = make_loop([
            {"content": "", "tool_calls": [{"name": "echo", "args": {"text": "x"}}]},
            {"content": "done"},
        ], tmp_path)
        r = loop.run("t")
        assert r.usage.prompt_tokens == 0  # fake provider reports nothing

    def test_headroom_compacts_old_exchanges(self, tmp_path):
        big = "A" * 900
        script = []
        for i in range(6):
            script.append({"content": "", "tool_calls": [{"name": "echo", "args": {"text": big}}]})
        script.append({"content": "finally"})
        loop, provider, audit, _ = make_loop(
            script, tmp_path, spec_overrides={"max_context_chars": 3000})
        loop.context.model_summarizer = None  # structural summaries: no script use
        r = loop.run("t")
        assert r.final_text == "finally"
        assert r.compactions >= 1
        # the fenced summary entered the transcript the model later saw
        contents = [m.content for call in provider.calls for m in call]
        assert any("compacted exchange" in c for c in contents)
        # headroom invariant held at every provider call
        from ogedakru.context import size_of
        for call in provider.calls:
            assert size_of(list(call)) <= loop.context.live_limit

    def test_audit_records_loop_end(self, tmp_path):
        loop, provider, audit, *_ = make_loop([{"content": "hi"}], tmp_path)
        loop.run("t")
        recs = [l for l in open(audit.path)]
        assert any("loop.end" in r for r in recs)
