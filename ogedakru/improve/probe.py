"""Probe: run the current harness vs a candidate variant on probe tasks and
score them. Scoring is heuristic and honest: completion beats non-completion,
fewer denials/errors and fewer wasted turns score higher."""
from __future__ import annotations

from dataclasses import dataclass, field
import json

from ..harness import HarnessSpec
from ..loop import AgentLoop
from ..models.base import ModelProvider
from ..security.policy import PolicyEngine
from ..security.audit import AuditLog
from ..security.capabilities import Capability
from ..events import EventBus
from ..tools.base import ToolRegistry
from ..types import Usage


@dataclass
class ProbeResult:
    task: str
    current_score: float
    candidate_score: float
    current_reason: str = ""
    candidate_reason: str = ""


def _score(result) -> tuple[float, str]:
    """Heuristic score in [0, 1]."""
    if result.stopped_reason == "error":
        return 0.0, "provider/loop error"
    s = 0.5
    reason = []
    if result.stopped_reason == "final" and result.final_text.strip():
        s += 0.3
        reason.append("completed")
    else:
        reason.append(f"stopped: {result.stopped_reason}")
    # denials are visible to us only through the loop's tool messages; the
    # caller counts them from the audit trail - here we reward fewer turns
    if result.turns <= 2:
        s += 0.1
        reason.append("efficient")
    if result.tool_calls > result.turns * 4:
        s -= 0.1
        reason.append("tool churn")
    return max(0.0, min(1.0, s)), ", ".join(reason)


def run_variant(spec: HarnessSpec, provider: ModelProvider, registry: ToolRegistry,
                engine: PolicyEngine, audit: AuditLog, bus: EventBus, task: str,
                workspace: str, kernel=None) -> tuple[float, str, object]:
    loop = AgentLoop(spec, provider, registry, engine, audit, bus,
                     workspace=workspace, kernel=kernel)
    result = loop.run(task)
    score, reason = _score(result)
    return score, reason, result


def apply_proposal(spec: HarnessSpec, proposal) -> HarnessSpec:
    """Return a NEW spec with the proposal applied (never mutate the input)."""
    import dataclasses
    from .propose import Proposal
    assert isinstance(proposal, Proposal)
    d = dataclasses.asdict(spec)
    op, value = proposal.op, proposal.value
    if op == "set_system_prompt":
        if not isinstance(value, str) or len(value.strip()) < 8:
            return spec
        d["system_prompt"] = value
    elif op == "append_system_prompt":
        if not isinstance(value, str) or len(value.strip()) < 4:
            return spec
        d["system_prompt"] = d["system_prompt"].rstrip() + "\n\n" + value.strip()
    elif op == "set_param":
        if not isinstance(value, dict) or not value:
            return spec
        params = {**d["params"]}
        for k, v in value.items():
            if k in ("temperature", "max_tokens", "max_turns", "max_context_chars"):
                params[k] = v
        if params == d["params"]:
            return spec
        d["params"] = params
    elif op == "set_tools":
        if not isinstance(value, list):
            return spec
        tools = [str(t) for t in value]
        if tools == d["tools"]:
            return spec
        d["tools"] = tools
    else:
        return spec
    return HarnessSpec.from_dict(d)
