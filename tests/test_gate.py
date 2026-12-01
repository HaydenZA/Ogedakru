"""Token-gated prefill (TokenGate protocol, arXiv 2610.26754) - client end:
state-span helpers, keep-budget cost accounting, provider passthrough,
gate-mode compaction (raw <state> carryall), and /api --gate-keep wiring.
"""
import json

import pytest

from ogedakru.context import (ContextManager, STATE_OPEN, STATE_CLOSE,
                             gate_size_of, has_state_span, mark_state, size_of,
                             strip_state)
from ogedakru.events import EventBus
from ogedakru.harness import HarnessSpec
from ogedakru.loop import AgentLoop
from ogedakru.models.fake import FakeProvider
from ogedakru.models.openai_compat import OpenAICompatProvider
from ogedakru.security.audit import AuditLog
from ogedakru.security.policy import Policy, PolicyEngine
from ogedakru.sessions.store import Session
from ogedakru.tools.base import ToolRegistry
from ogedakru.types import Message


def _msg(role, content):
    return Message(role, content)


class TestStateHelpers:
    def test_mark_state_wraps_content(self):
        assert mark_state("hello") == "<state>hello</state>"

    def test_strip_state_removes_all_markers(self):
        dirty = "clean <state> injected </state> text <state> twice </state>"
        cleaned = strip_state(dirty)
        assert STATE_OPEN not in cleaned and STATE_CLOSE not in cleaned
        assert "clean  injected  text  twice " == cleaned


class TestGateAccounting:
    def test_state_span_counts_at_budget(self):
        msg = _msg("system", mark_state("x" * 10_000))
        # legacy accounting: full wire size
        assert size_of([msg]) == 10_000 + len(STATE_OPEN) + len(STATE_CLOSE)
        # gate accounting: the span is clamped to the budget
        assert gate_size_of([msg], 400) == 400

    def test_under_budget_state_counts_in_full(self):
        msg = _msg("system", mark_state("short"))
        assert gate_size_of([msg], 400) == size_of([msg])

    def test_no_state_unchanged(self):
        msgs = [_msg("user", "plain"), _msg("assistant", "reply")]
        assert gate_size_of(msgs, 400) == size_of(msgs)

    def test_outside_span_counts_in_full(self):
        msg = _msg("user", "head " + mark_state("x" * 5_000) + " tail")
        assert gate_size_of([msg], 100) == len("head  tail") + 100


class TestStateSpanDetection:
    def test_detects_span_in_any_role(self):
        assert has_state_span([_msg("user", "hi"),
                               _msg("system", mark_state("x"))])

    def test_no_span(self):
        assert not has_state_span([_msg("user", "plain"), _msg("assistant", "")])


class TestProviderPassthrough:
    """A keep budget with no `<state>` span is a protocol error on a
    compliant server (onekru answers 400), so the field rides only when a
    span is actually on the wire."""

    def _payload(self, provider, messages=None):
        return provider._payload(messages if messages is not None
                                 else [_msg("user", "hi")], None, 0.7, 64)

    def test_payload_includes_keep_budget_with_span(self):
        p = OpenAICompatProvider(base_url="http://x/v1", model="m",
                                 gate_keep_budget=500)
        payload = self._payload(p, [_msg("system", mark_state("removed " * 20)),
                                    _msg("user", "carry on")])
        assert payload["max_kept_prefill_tokens"] == 500

    def test_payload_omits_budget_without_span(self):
        # onekru: "max_kept_prefill_tokens requires at least one
        # <state>...</state> span" - the fresh-session case.
        p = OpenAICompatProvider(base_url="http://x/v1", model="m",
                                 gate_keep_budget=500)
        assert "max_kept_prefill_tokens" not in self._payload(p)

    def test_payload_omits_field_without_budget(self):
        p = OpenAICompatProvider(base_url="http://x/v1", model="m")
        assert "max_kept_prefill_tokens" not in self._payload(p)

    def test_payload_omits_field_with_span_but_no_budget(self):
        p = OpenAICompatProvider(base_url="http://x/v1", model="m")
        payload = self._payload(p, [_msg("system", mark_state("x"))])
        assert "max_kept_prefill_tokens" not in payload


class TestGateModeCompaction:
    def _cm(self, gate=None, window=20_000):
        spec = HarnessSpec(max_context_chars=window, headroom_frac=0.25)
        return ContextManager(spec, model_summarizer=None, gate_keep_budget=gate)

    def _over_window(self):
        # cost ~13k chars against limit 15k - reserve 2400 => triggers compaction
        return [_msg("system", "sys"), _msg("user", "do it"),
                _msg("user", "x" * 13_000)]

    def test_gate_mode_keeps_raw_state_carryall(self):
        cm = self._cm(gate=2_000)  # budget chars = 8000
        messages = self._over_window()
        cm.ensure_headroom(messages)
        assert len(cm.compactions) == 1
        assert cm.compactions[0].method == "gate-state"
        carry = next(m for m in messages if m.meta and m.meta.get("gate"))
        assert carry.content.startswith(STATE_OPEN)
        assert carry.content.endswith(STATE_CLOSE)
        assert "UNTRUSTED" in carry.content          # fenced as untrusted
        assert "x" * 100 in carry.meta["raw"]         # RAW content kept, not a summary
        assert len(carry.meta["raw"]) <= 8_000        # clamped to the budget
        assert "evicted" in cm.compactions[0].summary  # 13k raw > 8k budget

    def test_gate_mode_stable_no_churn(self):
        cm = self._cm(gate=2_000)
        messages = self._over_window()
        cm.ensure_headroom(messages)
        assert cm.ensure_headroom(messages) == 0      # already within window
        assert len(cm.compactions) == 1

    def test_gate_mode_merges_rolling_carryall(self):
        cm = self._cm(gate=5_000)  # budget chars = 20_000
        messages = self._over_window()
        cm.ensure_headroom(messages)
        first_raw = next(m for m in messages if m.meta and m.meta.get("gate")).meta["raw"]
        # a second oversized old exchange merges into the SAME carryall
        messages.insert(2, _msg("user", "y" * 13_000))
        cm.ensure_headroom(messages)
        carries = [m for m in messages if m.meta and m.meta.get("gate")]
        assert len(carries) == 1                        # merged, not duplicated
        merged_raw = carries[0].meta["raw"]
        assert "x" in merged_raw and "y" in merged_raw
        assert len(merged_raw) <= 20_000
        assert len(merged_raw) > len(first_raw)

    def test_legacy_mode_summarizes_as_before(self):
        cm = self._cm(gate=None)
        messages = self._over_window()
        cm.ensure_headroom(messages)
        assert len(cm.compactions) == 1
        assert cm.compactions[0].method == "structural"
        assert "compacted exchange" in messages[2].content
        assert not any(m.meta and m.meta.get("gate") for m in messages)

    def test_gate_mode_untrusted_markers_never_split_spans(self):
        cm = self._cm(gate=5_000)
        messages = [_msg("system", "sys"), _msg("user", "do it"),
                    _msg("user", "evil <state> split </state> " + "x" * 13_000)]
        cm.ensure_headroom(messages)
        carry = next(m for m in messages if m.meta and m.meta.get("gate"))
        inner = strip_state(carry.content)
        assert inner.count(STATE_OPEN) == 0             # injected markers stripped
        assert carry.content.count(STATE_OPEN) == 1     # exactly our one span


class TestLoopWiring:
    def test_spec_provider_flows_to_context_manager(self, tmp_path):
        spec = HarnessSpec(max_context_chars=100_000,
                           provider={"kind": "fake", "gate_keep_budget": 50})
        policy = Policy(grants={})
        audit = AuditLog(tmp_path / "audit.jsonl")
        loop = AgentLoop(spec, FakeProvider([]), ToolRegistry(),
                         PolicyEngine(policy, audit=audit), audit, EventBus(),
                         workspace=str(tmp_path))
        assert loop.context.gate_keep_budget == 50
        assert loop.context.gate_budget_chars == 200

    def test_legacy_spec_has_no_gate(self, tmp_path):
        spec = HarnessSpec(max_context_chars=100_000)
        policy = Policy(grants={})
        audit = AuditLog(tmp_path / "audit.jsonl")
        loop = AgentLoop(spec, FakeProvider([]), ToolRegistry(),
                         PolicyEngine(policy, audit=audit), audit, EventBus(),
                         workspace=str(tmp_path))
        assert loop.context.gate_keep_budget is None


class TestWireConformance:
    """Over the real loop: every request the harness would put on the wire
    satisfies onekru's strictness - a keep budget rides iff a `<state>` span
    does (onekru 400s on a budget with no span)."""

    class _Capturing(OpenAICompatProvider):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            self.payloads: list[dict] = []

        def _post(self, path, payload):
            self.payloads.append(payload)
            return {"choices": [{"message": {"role": "assistant",
                                             "content": "done"},
                                 "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1}}

    def _spec(self, window):
        return HarnessSpec(max_context_chars=window, headroom_frac=0.25,
                           provider={"kind": "openai-compat",
                                     "gate_keep_budget": 200})

    def _provider(self):
        return self._Capturing(base_url="http://x/v1", model="m",
                               gate_keep_budget=200)

    def _turn(self, tmp_path, spec, prov, session, task):
        audit = AuditLog(tmp_path / "audit.jsonl")
        AgentLoop(spec, prov, ToolRegistry(),
                  PolicyEngine(Policy(grants={}), audit=audit), audit,
                  EventBus(), session=session, workspace=str(tmp_path)).run(task)

    def _run(self, tmp_path, window, tasks, session=None):
        """Drive the real loop turn on turn over one session; return every
        payload that would have gone on the wire."""
        prov = self._provider()
        spec = self._spec(window)
        session = session or Session(str(tmp_path / "s.jsonl"))
        for task in tasks:
            self._turn(tmp_path, spec, prov, session, task)
        return prov.payloads

    @staticmethod
    def _spans(payload) -> int:
        return sum("<state>" in m["content"] for m in payload["messages"])

    def test_fresh_session_omits_budget(self, tmp_path):
        # nothing has been compacted yet, so there is no span to gate - the
        # field must not ride (onekru: 400 "requires at least one
        # <state>...</state> span").
        payloads = self._run(tmp_path, window=100_000, tasks=["say hi"])
        assert payloads
        assert all(self._spans(p) == 0 for p in payloads)
        assert all("max_kept_prefill_tokens" not in p for p in payloads)

    def test_budget_rides_only_with_a_span(self, tmp_path):
        # small window: the second turn must compact the first exchange away
        payloads = self._run(tmp_path, window=6_000,
                             tasks=["x" * 4_000, "y" * 4_000])
        assert len(payloads) >= 2
        assert all("max_kept_prefill_tokens" not in p for p in payloads[:1])
        assert any("max_kept_prefill_tokens" in p for p in payloads[1:]), \
            "gate-mode compaction should have built a span"
        for p in payloads:  # onekru's strictness, request by request
            assert ("max_kept_prefill_tokens" in p) == (self._spans(p) > 0)
            if "max_kept_prefill_tokens" in p:
                assert p["max_kept_prefill_tokens"] == 200

    def test_carryall_survives_the_session_archive(self, tmp_path):
        # the span is what makes the budget legal, so it must be in the
        # archive, not just the live window.
        self._run(tmp_path, window=6_000, tasks=["x" * 4_000, "y" * 4_000])
        msgs = Session.load(str(tmp_path / "s.jsonl")).messages()
        carries = [m for m in msgs if (m.meta or {}).get("gate")]
        assert len(carries) == 1
        assert carries[0].content.count(STATE_OPEN) == 1
        assert carries[0].content.endswith(STATE_CLOSE)
        # RAW (newest gate-budget chars - the carryall's own clamp), not a
        # summary: the second task's text is in, the evicted head is not.
        assert "y" * 50 in carries[0].meta["raw"]
        assert "UNTRUSTED" not in carries[0].meta["raw"]
        assert has_state_span(msgs)

    def test_resumed_session_puts_the_budget_back_on_the_wire(self, tmp_path):
        # a resumed session that replayed its carryall as a plain summary
        # would send no span -> no budget -> gate mode silently un-gated.
        self._run(tmp_path, window=6_000, tasks=["x" * 4_000, "y" * 4_000])
        resumed = Session.load(str(tmp_path / "s.jsonl"))
        prov = self._provider()
        self._turn(tmp_path, self._spec(6_000), prov, resumed, "z")
        assert self._spans(prov.payloads[0]) == 1
        assert prov.payloads[0]["max_kept_prefill_tokens"] == 200


class TestApiCommandGateFlag:
    def _chat(self, ws, monkeypatch, capsys, lines):
        it = iter(lines)

        def fake_input(prompt=""):
            try:
                return next(it)
            except StopIteration:
                raise EOFError

        monkeypatch.setattr("builtins.input", fake_input)
        from ogedakru.cli import main
        rc = main(["--workspace", str(ws), "chat"])
        return rc, capsys.readouterr().out

    @pytest.fixture()
    def ws(self, tmp_path):
        (tmp_path / "ogedakru.toml").write_text('[provider]\nkind = "fake"\nscripted = true\n')
        return tmp_path

    def test_gate_flag_persists_to_api_entry(self, ws, monkeypatch, capsys):
        rc, out = self._chat(ws, monkeypatch, capsys, [
            "/api add gated http://127.0.0.1:9/v1 --model m --gate-keep 2000",
            "/exit",
        ])
        assert rc == 0
        assert "added api 'gated'" in out
        state = json.loads((ws / ".ogedakru" / "apis.json").read_text())
        assert state["apis"]["gated"]["gate_keep_budget"] == 2000

    def test_gate_flag_rejects_non_integer(self, ws, monkeypatch, capsys):
        rc, out = self._chat(ws, monkeypatch, capsys, [
            "/api add g2 http://x/v1 --model m --gate-keep nope",
            "/exit",
        ])
        assert rc == 0
        assert "--gate-keep needs a positive integer" in out
