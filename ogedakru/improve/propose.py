"""Propose: a model reads trajectories + the current harness and emits
candidate edits. Output schema (JSON array):
  [{"op": "set_system_prompt"|"append_system_prompt"|"set_param"|"set_tools",
    "value": ..., "rationale": "..."}]
Malformed proposals are dropped, never guessed into shape."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from ..harness import HarnessSpec
from ..models.base import ModelProvider
from ..types import Message
from .lessons import Lessons
from .trajectories import Trajectory, describe

VALID_OPS = {"set_system_prompt", "append_system_prompt", "set_param", "set_tools"}

PROPOSER_PROMPT = """You are the Harness Improver. You refine an agent harness \
(the system around a model: system prompt, tools, parameters) using evidence \
from execution trajectories.

CURRENT HARNESS:
{harness}

EVIDENCE FROM TRAJECTORIES:
{trajectories}

LESSONS FROM PREVIOUS TASKS:
{lessons}

Propose 0-3 candidate edits as a JSON array. Each edit:
{{"op": "set_system_prompt" | "append_system_prompt" | "set_param" | "set_tools",
  "value": <string|number|string[]>, "rationale": "<why the evidence supports this>"}}

Rules: every edit must cite observed evidence; prefer small reversible edits; \
"set_param" keys are temperature, max_tokens, max_turns, max_context_chars. \
Respond with ONLY the JSON array."""


@dataclass
class Proposal:
    op: str
    value: Any
    rationale: str = ""
    probe_score: float | None = None


def _extract_json_array(text: str) -> list[dict] | None:
    m = re.search(r"\[.*\]", text, re.S)
    if not m:
        return None
    try:
        arr = json.loads(m.group(0))
        return arr if isinstance(arr, list) else None
    except json.JSONDecodeError:
        return None


def propose(provider: ModelProvider, spec: HarnessSpec, trajectories: list[Trajectory],
            lessons: Lessons | None = None) -> list[Proposal]:
    import dataclasses
    harness_json = json.dumps(spec.to_dict(), indent=2)[:4000]
    traj_text = "\n\n".join(describe(t) for t in trajectories) or "(no trajectories)"
    lesson_text = lessons.summary() if lessons else "(none)"
    prompt = PROPOSER_PROMPT.format(harness=harness_json, trajectories=traj_text,
                                    lessons=lesson_text)
    resp = provider.complete([Message.user(prompt)], None, temperature=0.3, max_tokens=2048)
    arr = _extract_json_array(resp.message.content)
    if arr is None:
        return []
    out: list[Proposal] = []
    for item in arr:
        if not isinstance(item, dict):
            continue
        op = str(item.get("op", ""))
        if op not in VALID_OPS:
            continue
        out.append(Proposal(op=op, value=item.get("value"),
                            rationale=str(item.get("rationale", ""))))
    return out
