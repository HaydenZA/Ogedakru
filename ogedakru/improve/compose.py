"""Compose: adopt proposals whose probe won, record lessons with evidence.
The refined harness is returned as data; nothing is auto-applied to disk."""
from __future__ import annotations

from dataclasses import dataclass, field

from ..harness import HarnessSpec
from ..models.base import ModelProvider
from ..types import Message
from ..security.policy import PolicyEngine
from ..events import EventBus
from .lessons import Lessons
from .propose import Proposal, propose
from .probe import ProbeResult, apply_proposal, run_variant
from .trajectories import Trajectory


@dataclass
class ComposeReport:
    adopted: list[dict] = field(default_factory=list)
    rejected: list[dict] = field(default_factory=list)
    lessons_added: int = 0
    refined_spec: HarnessSpec | None = None


COMPOSER_PROMPT = """You are the Harness Composer. Two runs of the same task were \
executed: one with the current harness, one with a candidate edit. Write ONE \
short lesson (max 2 sentences) capturing what the contrast shows about this \
kind of task. Evidence-first, no filler.

TASK: {task}
CURRENT HARNESS RESULT: {current}
CANDIDATE RESULT: {candidate}
CHANGE: {change}

Reply with ONLY the lesson text."""


def _lesson(provider: ModelProvider, task: str, cur_desc: str, cand_desc: str,
            change: str) -> str:
    prompt = COMPOSER_PROMPT.format(task=task[:300], current=cur_desc,
                                    candidate=cand_desc, change=change)
    try:
        resp = provider.complete([Message.user(prompt)], None, temperature=0.2,
                                 max_tokens=256)
        text = resp.message.content.strip()
        return text[:500] if text else ""
    except Exception:
        return ""


def compose(spec: HarnessSpec, proposals: list[Proposal], probe_tasks: list[str],
            provider: ModelProvider, registry, engine: PolicyEngine, audit,
            bus: EventBus, workspace: str, lessons: Lessons, kernel=None,
            margin: float = 0.05) -> ComposeReport:
    """Probe each proposal head-to-head on the tasks; adopt winners into a
    refined spec; write evidence-backed lessons."""
    report = ComposeReport()
    refined = spec
    for p in proposals:
        candidate = apply_proposal(refined, p)
        if candidate is refined:
            report.rejected.append({"proposal": p.op, "reason": "malformed/no-op"})
            continue
        wins, ties = 0.0, 0
        details = []
        for task in probe_tasks:
            cur_score, cur_why, _ = run_variant(refined, provider, registry, engine,
                                                audit, bus, task, workspace, kernel)
            cand_score, cand_why, _ = run_variant(candidate, provider, registry, engine,
                                                  audit, bus, task, workspace, kernel)
            details.append(ProbeResult(task, cur_score, cand_score, cur_why, cand_why))
            if cand_score > cur_score + margin:
                wins += 1
            elif abs(cand_score - cur_score) <= margin:
                ties += 1
        total = len(probe_tasks) or 1
        losses = total - wins - ties
        # adopt ONLY on evidence: more decided wins than losses (ties prove nothing)
        if wins > losses and wins > 0:
            change = f"{p.op} -> {str(p.value)[:120]} ({p.rationale[:120]})"
            refined = candidate
            lesson = _lesson(provider, probe_tasks[0] if probe_tasks else "",
                             f"{details[0].current_score:.2f} {details[0].current_reason}",
                             f"{details[0].candidate_score:.2f} {details[0].candidate_reason}",
                             change) if details else ""
            evidence = [f"{d.task[:60]}: {d.current_score:.2f}->{d.candidate_score:.2f}"
                        for d in details]
            lessons.add(lesson or f"adopted {p.op}: {p.rationale[:200]}",
                        evidence=evidence, score=wins / total)
            report.adopted.append({"proposal": p.op, "value": p.value,
                                   "wins": wins, "ties": ties, "tasks": total})
        else:
            report.rejected.append({"proposal": p.op, "value": p.value,
                                    "wins": wins, "ties": ties, "tasks": total,
                                    "reason": "candidate did not outperform"})
    report.refined_spec = refined
    report.lessons_added = len(report.adopted)
    audit.append("improve", "compose.done", adopted=len(report.adopted),
                 rejected=len(report.rejected),
                 from_fingerprint=spec.fingerprint(),
                 to_fingerprint=refined.fingerprint())
    return report
