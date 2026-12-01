from ogedakru.improve.lessons import Lessons
from ogedakru.improve.propose import Proposal, propose
from ogedakru.improve.probe import _score, apply_proposal
from ogedakru.improve.compose import compose
from ogedakru.improve.trajectories import Trajectory, describe, extract
from ogedakru.harness import HarnessSpec
from ogedakru.loop import LoopResult
from ogedakru.models.fake import FakeProvider
from ogedakru.security.audit import AuditLog
from ogedakru.security.policy import Policy, PolicyEngine
from ogedakru.events import EventBus
from ogedakru.tools.base import ToolRegistry


class TestLessons:
    def test_add_and_read(self, tmp_path):
        l = Lessons(str(tmp_path / "lessons.jsonl"))
        l.add("prefer fs_list before fs_read", evidence=["t1: 0.5->0.9"], score=0.9)
        recs = l.all()
        assert len(recs) == 1 and "fs_list" in recs[0]["text"]
        assert recs[0]["evidence"] == ["t1: 0.5->0.9"]

    def test_summary_empty(self, tmp_path):
        assert "no lessons" in Lessons(str(tmp_path / "x.jsonl")).summary()


class TestTrajectories:
    def test_extract_from_records(self):
        records = [
            {"type": "message", "role": "user", "content": "fix the bug"},
            {"type": "message", "role": "assistant", "content": "",
             "tool_calls": [{"id": "c", "name": "fs_read", "arguments": {"path": "a"}}]},
            {"type": "message", "role": "tool", "content": "DENIED by policy: nope"},
            {"type": "message", "role": "assistant", "content": "could not proceed"},
        ]
        tr = extract(records)
        assert tr.task == "fix the bug"
        assert tr.denials == 1 and tr.turns == 2
        assert tr.tool_calls[0]["name"] == "fs_read"
        assert "denials: 1" in describe(tr)


class TestPropose:
    def test_extracts_valid_json(self, tmp_path):
        provider = FakeProvider([{"content":
            '[{"op": "append_system_prompt", "value": "Always fs_list first.",'
            ' "rationale": "evidence: read before list caused 2 denials"}]'}])
        spec = HarnessSpec()
        out = propose(provider, spec, [Trajectory(task="t", final_text="", turns=1)])
        assert len(out) == 1 and out[0].op == "append_system_prompt"

    def test_drops_invalid_ops_and_garbage(self):
        provider = FakeProvider([{"content":
            '[{"op": "rm_rf", "value": "/"}, "just a string",'
            ' {"op": "set_param", "value": {"temperature": 0.2}}]'}])
        out = propose(provider, HarnessSpec(), [])
        assert len(out) == 1 and out[0].op == "set_param"

        provider2 = FakeProvider([{"content": "no json here at all"}])
        assert propose(provider2, HarnessSpec(), []) == []


class TestProbe:
    def test_score_heuristics(self):
        good = LoopResult(final_text="done", turns=1, stopped_reason="final")
        bad = LoopResult(final_text="", turns=5, stopped_reason="max_turns")
        err = LoopResult(final_text="", turns=0, stopped_reason="error")
        s_good, _ = _score(good)
        s_bad, _ = _score(bad)
        s_err, why = _score(err)
        assert s_good > s_bad > s_err == 0.0
        assert "error" in why

    def test_apply_proposal_does_not_mutate(self):
        spec = HarnessSpec(system_prompt="base")
        p = Proposal(op="append_system_prompt", value="be concise")
        s2 = apply_proposal(spec, p)
        assert spec.system_prompt == "base"
        assert "be concise" in s2.system_prompt
        assert s2.fingerprint() != spec.fingerprint()

    def test_apply_proposal_rejects_junk(self):
        spec = HarnessSpec()
        for p in [Proposal(op="set_system_prompt", value="x"),   # too short
                  Proposal(op="set_param", value={"evil": 1}),   # unknown key
                  Proposal(op="set_tools", value="not-a-list")]:
            assert apply_proposal(spec, p) is spec


def make_env(tmp_path, grants=None):
    policy = Policy(grants=grants if grants is not None else {"tool:echo": True})
    audit = AuditLog(tmp_path / "audit.jsonl")
    return PolicyEngine(policy, audit=audit), audit, EventBus(), ToolRegistry()


class TestCompose:
    def test_winning_proposal_adopted_with_lesson(self, tmp_path):
        engine, audit, bus, registry = make_env(tmp_path)
        lessons = Lessons(str(tmp_path / "lessons.jsonl"))
        base = HarnessSpec(system_prompt="You are a test agent.")

        class Dispatch(FakeProvider):
            """Baseline wastes turns on echo calls; candidate finishes fast."""

            def complete(self, messages, tools=None, **kw):
                first = messages[0].content if messages else ""
                if "Harness Composer" in first:
                    self.script = [{"content": "Finish quickly; baseline churned tools."}]
                elif "be efficient" in first:
                    self.script = [{"content": "fast final"}]
                else:
                    self.script = [
                        {"content": "", "tool_calls": [{"name": "echo", "args": {}}]},
                        {"content": "", "tool_calls": [{"name": "echo", "args": {}}]},
                        {"content": "slow final"},
                    ]
                return super().complete(messages, tools, **kw)

        report = compose(
            base,
            [Proposal(op="append_system_prompt", value="be efficient",
                      rationale="evidence: baseline churns tool calls")],
            ["do the thing quickly"],
            Dispatch(), registry, engine, audit, bus, str(tmp_path), lessons,
        )
        assert len(report.adopted) == 1 and report.adopted[0]["wins"] == 1
        assert report.refined_spec is not None
        assert "be efficient" in report.refined_spec.system_prompt
        assert report.lessons_added == 1
        assert lessons.all()[0]["evidence"]  # evidence recorded
        ok, _, _ = audit.verify()
        assert ok

    def test_losing_proposal_rejected(self, tmp_path):
        engine, audit, bus, registry = make_env(tmp_path)
        lessons = Lessons(str(tmp_path / "lessons.jsonl"))
        base = HarnessSpec(system_prompt="You are a test agent.")

        class Dispatch(FakeProvider):
            def complete(self, messages, tools=None, **kw):
                sys_text = messages[0].content if messages else ""
                if "be wasteful" in sys_text:
                    self.script = [{"content": "a"}, {"content": "b"},
                                   {"content": "c"}, {"content": "d"}]
                else:
                    self.script = [{"content": "quick final"}]
                return super().complete(messages, tools, **kw)

        report = compose(
            base,
            [Proposal(op="append_system_prompt", value="be wasteful",
                      rationale="bad idea")],
            ["task one"],
            Dispatch(), registry, engine, audit, bus, str(tmp_path), lessons,
        )
        assert report.adopted == []
        assert report.refined_spec.fingerprint() == base.fingerprint()
        assert lessons.all() == []

    def test_propose_then_compose_end_to_end(self, tmp_path):
        engine, audit, bus, registry = make_env(tmp_path)
        lessons = Lessons(str(tmp_path / "lessons.jsonl"))
        base = HarnessSpec(system_prompt="You are a test agent.")

        traj = Trajectory(task="t", final_text="ok", turns=3, denials=1)
        proposer = FakeProvider([{"content":
            '[{"op": "append_system_prompt", "value": "check permissions first",'
            ' "rationale": "denial observed"}]'}])
        proposals = propose(proposer, base, [traj], lessons)
        assert proposals and proposals[0].op == "append_system_prompt"

        class Dispatch(FakeProvider):
            def complete(self, messages, tools=None, **kw):
                first = messages[0].content if messages else ""
                if "Harness Composer" in first:
                    self.script = [{"content": "Check permissions before acting."}]
                elif "check permissions first" in first:
                    self.script = [{"content": "good final"}]
                else:
                    self.script = [
                        {"content": "", "tool_calls": [{"name": "echo", "args": {}}]},
                        {"content": "", "tool_calls": [{"name": "echo", "args": {}}]},
                        {"content": "", "tool_calls": [{"name": "echo", "args": {}}]},
                        {"content": "ok final"},
                    ]
                return super().complete(messages, tools, **kw)

        report = compose(base, proposals, ["task"], Dispatch(), registry,
                         engine, audit, bus, str(tmp_path), lessons)
        assert len(report.adopted) == 1
        assert "check permissions first" in report.refined_spec.system_prompt
