"""Headroom: the always-on context manager.

Invariant: before every provider call, the live context occupies at most
(1 - headroom_frac) of the context window, so there is ALWAYS headroom for
the next tool result and the model's reply. Headroom cannot be disabled -
it is floored at FLOOR_HEADROOM (0.10) even if config asks for less.

Nothing is ever lost (billion-context): compacted exchanges are replaced in
the live window by a short summary, the full-fidelity originals stay in the
session JSONL archive, and compaction records are replayed on resume. The
recall plugin addresses that archive, so every token the harness has ever
seen remains reachable.

Compaction summaries are generated FROM untrusted tool output, so they are
fenced as untrusted data themselves.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .harness import HarnessSpec
from .types import Message
from .security.injection import fence
from .security.audit import AuditLog
from .sessions.store import Session

FLOOR_HEADROOM = 0.10  # always-on: headroom can be tuned, never disabled
CEIL_HEADROOM = 0.90
_SUMMARY_RESERVE = 2400  # chars reserved for the compaction summary message
_RECALL_HINT = "[oversized tool result trimmed - recover it with recall_search]"

# -- token-gated prefill (TokenGate protocol: arXiv 2610.26754) ---------------
# A gated server (onekru P1+) skims a marked <state> span of the prompt: a
# learned gate keeps its top-K tokens and only those cost compute + KV above
# the gate layer. The harness marks the span; the wire field is
# `max_kept_prefill_tokens` (K, in tokens). The harness accounts in chars,
# so the budget is approximated at 4 chars/token.
STATE_OPEN = "<state>"
STATE_CLOSE = "</state>"
_GATE_CHARS_PER_TOKEN = 4


def mark_state(text: str) -> str:
    """Wrap content as one prunable state span for a gated server."""
    return f"{STATE_OPEN}{text}{STATE_CLOSE}"


def strip_state(text: str) -> str:
    """Remove any state markers - untrusted content must never split our spans."""
    return text.replace(STATE_OPEN, "").replace(STATE_CLOSE, "")


def _state_spans(text: str) -> list[tuple[int, int]]:
    """(start, end) offsets of each <state>...</state> span, markers included."""
    spans: list[tuple[int, int]] = []
    pos = 0
    while True:
        i = text.find(STATE_OPEN, pos)
        if i == -1:
            break
        j = text.find(STATE_CLOSE, i + len(STATE_OPEN))
        if j == -1:
            break
        spans.append((i, j + len(STATE_CLOSE)))
        pos = j + len(STATE_CLOSE)
    return spans


def has_state_span(messages: list[Message]) -> bool:
    """True when any message on the wire carries a `<state>` span.

    The keep budget is sent ONLY when this is true. A budget with no span is
    a protocol error: a compliant server answers 400 ("max_kept_prefill_tokens
    requires at least one <state>...</state> span"), and a span exists only
    after gate-mode compaction has built its first carryall - so a gated
    server on a fresh conversation must not be sent the field at all.
    """
    return any(STATE_OPEN in m.content for m in messages)


def gate_size_of(messages: list[Message], budget_chars: int) -> int:
    """Wire size as the ENGINE sees it: state-span chars count at most the
    keep budget (top-K), everything else counts in full."""
    total = 0
    for m in messages:
        spans = _state_spans(m.content)
        state_chars = sum(end - start for start, end in spans)
        kept_chars = sum(min(end - start, budget_chars) for start, end in spans)
        total += len(m.content) - state_chars + kept_chars
        total += sum(len(c.name) for c in (m.tool_calls or []))
    return total


def size_of(messages: list[Message]) -> int:
    return sum(len(m.content) + sum(len(c.name) for c in (m.tool_calls or []))
               for m in messages)


def structural_summary(span: list[Message]) -> str:
    """Model-free compaction: who asked what, what ran, what came back."""
    task = next((m.content for m in span if m.role == "user"), "")
    counts: dict[str, int] = {}
    denied = errors = 0
    outputs: list[str] = []
    finals: list[str] = []
    for m in span:
        if m.role == "assistant":
            for c in m.tool_calls or []:
                counts[c.name] = counts.get(c.name, 0) + 1
            if m.content:
                finals.append(m.content)
        elif m.role == "tool":
            if "DENIED" in m.content:
                denied += 1
            elif "crashed" in m.content:
                errors += 1
            else:
                outputs.append(m.content)
    parts = []
    if task:
        parts.append(f"user task: {task[:200]!r}")
    if counts:
        parts.append("tools: " + ", ".join(f"{k} x{v}" for k, v in sorted(counts.items())))
    if denied:
        parts.append(f"{denied} policy denial(s)")
    if errors:
        parts.append(f"{errors} failed call(s)")
    for o in outputs[-2:]:
        parts.append(f"result: {o.strip()[:160]!r}")
    for f_ in finals[-1:]:
        parts.append(f"assistant said: {f_[:200]!r}")
    return "compacted exchange - " + "; ".join(parts)


@dataclass
class CompactionRecord:
    summary: str
    removed_messages: int
    removed_chars: int
    method: str  # "model" | "structural"


class ContextManager:
    def __init__(
        self,
        spec: HarnessSpec,
        *,
        session: Session | None = None,
        audit: AuditLog | None = None,
        model_summarizer: Callable[[str], str] | None = None,
        gate_keep_budget: int | None = None,
    ) -> None:
        self.spec = spec
        self.session = session
        self.audit = audit
        self.model_summarizer = model_summarizer
        self.gate_keep_budget = gate_keep_budget
        self.compactions: list[CompactionRecord] = []

    @property
    def headroom_frac(self) -> float:
        return min(max(self.spec.headroom_frac, FLOOR_HEADROOM), CEIL_HEADROOM)

    @property
    def live_limit(self) -> int:
        return int(self.spec.max_context_chars * (1 - self.headroom_frac))

    @property
    def gate_budget_chars(self) -> int | None:
        """Keep budget in harness chars (approx 4 chars/token), or None."""
        if not self.gate_keep_budget:
            return None
        return max(1, int(self.gate_keep_budget) * _GATE_CHARS_PER_TOKEN)

    def _cost(self, messages: list[Message]) -> int:
        budget = self.gate_budget_chars
        return size_of(messages) if budget is None else gate_size_of(messages, budget)

    # -- the always-on call (invoked before every provider call) --------------
    @staticmethod
    def _tail_start(messages: list[Message]) -> int:
        """Index where the in-flight exchange begins: the last assistant
        message with tool calls and everything after it are protected."""
        last_a = max((i for i, m in enumerate(messages)
                      if m.role == "assistant" and m.tool_calls), default=-1)
        return last_a if last_a >= 0 else len(messages)

    def ensure_headroom(self, messages: list[Message]) -> int:
        """Compact until the live window is within (window - headroom).
        Returns the number of compactions performed this call."""
        before = len(self.compactions)
        limit = self.live_limit
        if self._cost(messages) <= limit - _SUMMARY_RESERVE:
            return 0

        protect_head = 2   # system message + the primary task
        tail_start = self._tail_start(messages)
        removed: list[Message] = []
        i = protect_head
        while (self._cost(messages) + _SUMMARY_RESERVE > limit
               and i < tail_start):
            m = messages[i]
            if m.role == "assistant" and m.tool_calls:
                j = i + 1
                while j < len(messages) and messages[j].role == "tool":
                    j += 1
                removed.extend(messages[i:j])
                del messages[i:j]  # whole unit: calls + their results
            else:
                removed.append(m)
                del messages[i:i + 1]
            tail_start = self._tail_start(messages)

        if removed:
            if self.gate_budget_chars is not None:
                summary, method = self._merge_state_carryall(messages, removed,
                                                             protect_head)
            else:
                summary, method = self._summarize(removed)
                body = fence(summary, source="compaction")
                msg = Message("system", body,
                              meta={"compaction": True, "untrusted": True})
                messages.insert(protect_head, msg)
            rec = CompactionRecord(summary, len(removed), size_of(removed), method)
            self.compactions.append(rec)
            if self.session is not None:
                extra: dict[str, Any] = {}
                if method == "gate-state":
                    # A gate-mode carryall must survive the session boundary:
                    # the span is what makes the keep budget legal on the
                    # wire, so it is archived with the record and rebuilt on
                    # resume (bounds: summary 4000 chars, raw the gate budget).
                    carry = next((m for m in messages if (m.meta or {}).get("gate")),
                                 None)
                    if carry is not None:
                        extra = {"gate": True,
                                 "raw": str(carry.meta.get("raw", ""))[:self.gate_budget_chars]}
                self.session.append({"type": "compaction", "method": method,
                                     "removed_messages": len(removed),
                                     "summary": summary[:4000], **extra})
            if self.audit is not None:
                self.audit.append("context", "compaction", method=method,
                                  removed_messages=len(removed))

        # pathological fallback: window too small even after compaction.
        # Trim the largest tool results OUTSIDE the protected tail first;
        # touch the tail only if nothing else is left.
        tail_start = self._tail_start(messages)
        while self._cost(messages) > limit:
            zone = [m for m in messages[:tail_start]
                    if m.role == "tool" and m.content != _RECALL_HINT]
            if not zone:
                zone = [m for m in messages
                        if m.role == "tool" and m.content != _RECALL_HINT]
            if not zone:
                break
            max(zone, key=lambda m: len(m.content)).content = _RECALL_HINT
        return len(self.compactions) - before

    # -- state carryall (gate mode) ----------------------------------------------
    def _merge_state_carryall(self, messages: list[Message],
                              removed: list[Message], at: int) -> tuple[str, str]:
        """Gate mode compaction: keep the RAW removed exchange inside one
        <state> span instead of guessing a summary - the model skims it.
        Prior carryalls merge into the new one (a rolling state region);
        when the merged raw exceeds the keep budget the OLDEST chars are
        evicted (the session archive retains full fidelity either way)."""
        budget = self.gate_budget_chars
        assert budget is not None  # gate mode is checked by the caller
        parts: list[str] = []
        kept_msgs: list[Message] = []
        for m in messages:
            if m.meta and m.meta.get("gate") and m.meta.get("compaction"):
                parts.append(m.meta.get("raw", strip_state(m.content)))
            else:
                kept_msgs.append(m)
        messages[:] = kept_msgs
        parts += [f"[{m.role}] {strip_state(m.content)}" for m in removed]
        raw = "\n".join(parts)
        evicted = 0
        if len(raw) > budget:
            evicted = len(raw) - budget
            raw = raw[-budget:]
        body = mark_state(fence(raw, source="state-carryall"))
        msg = Message("system", body,
                      meta={"compaction": True, "untrusted": True,
                            "gate": True, "raw": raw})
        messages.insert(at, msg)
        note = (f"state carryall: kept {len(raw)} chars raw inside <state>"
                + (f", evicted {evicted} oldest chars (archive retains them)"
                   if evicted else ", nothing evicted"))
        return note, "gate-state"

    # -- summaries ---------------------------------------------------------------
    def _summarize(self, removed: list[Message]) -> tuple[str, str]:
        if self.model_summarizer is not None:
            try:
                text = "\n".join(f"[{m.role}] {m.content[:600]}" for m in removed)
                out = self.model_summarizer(text)
                if out and out.strip():
                    return out.strip()[:2000], "model"
            except Exception:
                pass
        return structural_summary(removed), "structural"
