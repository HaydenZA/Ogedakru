import pytest

from ogedakru.context import (CEIL_HEADROOM, FLOOR_HEADROOM, ContextManager,
                            structural_summary)
from ogedakru.harness import HarnessSpec
from ogedakru.security.audit import AuditLog
from ogedakru.security.injection import BEGIN
from ogedakru.sessions.store import Session
from ogedakru.types import Message, ToolCall


def big_conv(n=6, size=900):
    """system, user task, then n (assistant+tool) exchange units."""
    msgs = [Message.system("sys"), Message.user("do the thing")]
    for i in range(n):
        msgs.append(Message.assistant("", tool_calls=[ToolCall(f"c{i}", "echo", {"x": i})]))
        msgs.append(Message.tool_result(f"c{i}", "echo", "A" * size))
    return msgs


class TestBudget:
    def test_live_limit_reserves_headroom(self):
        cm = ContextManager(HarnessSpec(max_context_chars=10_000, headroom_frac=0.25))
        assert cm.live_limit == 7_500

    def test_headroom_floored_always_on(self):
        cm = ContextManager(HarnessSpec(max_context_chars=10_000, headroom_frac=0.0))
        assert cm.headroom_frac == FLOOR_HEADROOM
        assert cm.live_limit == int(10_000 * (1 - FLOOR_HEADROOM))

    def test_headroom_ceiling(self):
        cm = ContextManager(HarnessSpec(max_context_chars=10_000, headroom_frac=1.5))
        assert cm.headroom_frac == CEIL_HEADROOM


class TestCompaction:
    def test_under_budget_noop(self):
        cm = ContextManager(HarnessSpec(max_context_chars=100_000))
        msgs = big_conv(n=2)
        n = len(msgs)
        assert cm.ensure_headroom(msgs) == 0
        assert len(msgs) == n

    def test_over_budget_compacts_with_structural_summary(self, tmp_path):
        audit = AuditLog(tmp_path / "a.jsonl")
        cm = ContextManager(HarnessSpec(max_context_chars=4_000, headroom_frac=0.25),
                             audit=audit)
        msgs = big_conv(n=6)  # ~5.4k chars > 3k live limit
        assert cm.ensure_headroom(msgs) >= 1
        # headroom invariant: ALWAYS under live limit after the call
        from ogedakru.context import size_of
        assert size_of(msgs) <= cm.live_limit
        # a fenced summary message was inserted
        summary = next(m for m in msgs if m.meta.get("compaction"))
        assert BEGIN in summary.content
        assert "compacted exchange" in summary.content
        # audited
        recs = [l for l in open(audit.path)]
        assert any("compaction" in r for r in recs)

    def test_primary_task_and_tail_protected(self):
        cm = ContextManager(HarnessSpec(max_context_chars=4_000))
        msgs = big_conv(n=6)
        task_text = msgs[1].content
        cm.ensure_headroom(msgs)
        assert msgs[0].role == "system"
        assert msgs[1].content == task_text  # primary task never compacted
        assert msgs[-1].role == "tool"       # in-flight exchange untouched

    def test_pair_integrity_after_compaction(self):
        cm = ContextManager(HarnessSpec(max_context_chars=4_000))
        msgs = big_conv(n=6)
        cm.ensure_headroom(msgs)
        # every assistant tool_call still has its tool result right after it
        for i, m in enumerate(msgs):
            if m.role == "assistant" and m.tool_calls:
                assert i + 1 < len(msgs) and msgs[i + 1].role == "tool"

    def test_model_summarizer_used(self):
        cm = ContextManager(HarnessSpec(max_context_chars=4_000),
                            model_summarizer=lambda text: "MODEL SUMMARY of " + text[:40])
        msgs = big_conv(n=6)
        cm.ensure_headroom(msgs)
        summary = next(m for m in msgs if m.meta.get("compaction"))
        assert "MODEL SUMMARY" in summary.content
        assert cm.compactions[0].method == "model"

    def test_model_summarizer_failure_falls_back(self):
        def boom(text):
            raise RuntimeError("no model")
        cm = ContextManager(HarnessSpec(max_context_chars=4_000), model_summarizer=boom)
        msgs = big_conv(n=6)
        cm.ensure_headroom(msgs)
        assert cm.compactions[0].method == "structural"

    def test_pathological_single_result_trimmed_with_recall_hint(self):
        cm = ContextManager(HarnessSpec(max_context_chars=1_500, headroom_frac=0.25))
        msgs = [Message.system("sys"), Message.user("t"),
                Message.assistant("", tool_calls=[ToolCall("c0", "fs_read", {})]),
                Message.tool_result("c0", "fs_read", "Z" * 10_000)]
        cm.ensure_headroom(msgs)
        from ogedakru.context import size_of
        assert size_of(msgs) <= cm.live_limit
        assert any("recall_search" in m.content for m in msgs)

    def test_compaction_record_persisted_to_session(self, tmp_path):
        sess = Session(str(tmp_path / "s.jsonl"), "ctx-test")
        cm = ContextManager(HarnessSpec(max_context_chars=4_000), session=sess)
        msgs = big_conv(n=6)
        cm.ensure_headroom(msgs)
        s2 = Session.load(str(tmp_path / "s.jsonl"))
        assert any(r.get("type") == "compaction" for r in s2.records)
        # replay: compaction summary returns as a message on resume
        replayed = s2.messages()
        assert any(m.meta.get("compaction") for m in replayed)


class TestStructuralSummary:
    def test_contents(self):
        span = [
            Message.user("deploy the app"),
            Message.assistant("", tool_calls=[ToolCall("c", "fs_read", {}),
                                              ToolCall("d", "shell", {})]),
            Message.tool_result("c", "fs_read", "file contents here"),
            Message.tool_result("d", "shell", "DENIED by policy: no rule"),
            Message.assistant("could not run shell"),
        ]
        s = structural_summary(span)
        assert "deploy the app" in s
        assert "fs_read x1" in s and "shell x1" in s
        assert "1 policy denial" in s
        assert "file contents here" in s
        assert "could not run shell" in s
