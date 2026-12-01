"""The agent loop - DeepSeek-style robustness: per-call policy gate, fenced
tool results, provider retries (in the provider), context trimming, hooks,
and full session persistence."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .harness import HarnessSpec
from .types import Message, ModelResponse, ToolCall, Usage
from .tools.base import ToolContext, ToolRegistry, ToolResult
from .security.capabilities import Capability
from .security.policy import PolicyEngine
from .security.audit import AuditLog
from .security.injection import fence
from .events import EventBus
from .models.base import ModelProvider
from .sessions.store import Session
from .context import ContextManager


@dataclass
class LoopResult:
    final_text: str
    turns: int
    usage: Usage = field(default_factory=Usage)
    tool_calls: int = 0
    stopped_reason: str = "final"  # final | max_turns | error
    compactions: int = 0


class AgentLoop:
    def __init__(
        self,
        spec: HarnessSpec,
        provider: ModelProvider,
        registry: ToolRegistry,
        engine: PolicyEngine,
        audit: AuditLog,
        bus: EventBus,
        *,
        session: Session | None = None,
        workspace: str = ".",
        kernel: Any = None,
        depth: int = 0,
    ) -> None:
        self.spec = spec
        self.provider = provider
        self.registry = registry
        self.engine = engine
        self.audit = audit
        self.bus = bus
        self.session = session
        self.workspace = workspace
        self.kernel = kernel
        self.depth = depth
        self.ctx = ToolContext(engine=engine, audit=audit, bus=bus,
                               workspace=workspace, session=session, kernel=kernel,
                               depth=depth)
        self.context = ContextManager(spec, session=session, audit=audit,
                                      model_summarizer=self._model_summary,
                                      gate_keep_budget=(spec.provider or {}).get("gate_keep_budget"))

    def _model_summary(self, span_text: str) -> str:
        """Model-driven compaction; any failure falls back to structural."""
        prompt = ("Summarize this conversation segment for an agent continuing "
                  "the task. Keep every fact, decision, file path and result; "
                  "drop politeness. Max 150 words.\n\n" + span_text)
        resp = self.provider.complete([Message.user(prompt)], None,
                                      temperature=0.2, max_tokens=512)
        return resp.message.content

    # -- main --------------------------------------------------------------------
    def run(self, user_text: str) -> LoopResult:
        self.bus.emit("loop:start", harness=self.spec.name, depth=self.depth, task=user_text[:200])
        system = Message.system(self.spec.system_message_text())
        history = self.session.messages() if self.session else []
        user_msg = Message.user(user_text)
        if self.session is not None:
            self.session.append_message(user_msg)
        messages: list[Message] = [system] + history + [user_msg]
        usage = Usage()
        n_tool_calls = 0
        result = LoopResult("", 0, usage, 0, "max_turns")

        for turn in range(1, self.spec.max_turns + 1):
            self.bus.emit("turn:start", turn=turn, depth=self.depth)
            # Headroom (always on): compact before every provider call so the
            # window always has room for the next tool result + reply
            self.context.ensure_headroom(messages)
            try:
                resp = self.provider.complete(
                    messages,
                    self.registry.specs(self.spec.tools or None),
                    temperature=self.spec.params.get("temperature", 0.7),
                    max_tokens=int(self.spec.params.get("max_tokens", 4096)),
                )
            except Exception as exc:
                self.bus.emit("loop:error", error=repr(exc), depth=self.depth)
                self.audit.append("loop", "provider.error", decision="failed", error=repr(exc))
                result = LoopResult("", turn, usage, n_tool_calls, "error")
                break
            usage.prompt_tokens += resp.usage.prompt_tokens
            usage.completion_tokens += resp.usage.completion_tokens
            assistant = resp.message
            self._remember(messages, assistant)

            if not assistant.tool_calls:
                result = LoopResult(assistant.content, turn, usage, n_tool_calls, "final")
                break

            for call in assistant.tool_calls:
                n_tool_calls += 1
                self.bus.emit("tool:before", name=call.name, args=call.arguments, depth=self.depth)
                tool_msg = self._execute(call)
                self._remember(messages, tool_msg)
                self.bus.emit("tool:after", name=call.name, ok="DENIED" not in tool_msg.content,
                              depth=self.depth)
        else:
            result = LoopResult("", self.spec.max_turns, usage, n_tool_calls, "max_turns")

        result.compactions = len(self.context.compactions)
        self.audit.append("loop", "loop.end", decision=result.stopped_reason,
                          turns=result.turns, tool_calls=result.tool_calls,
                          harness=self.spec.name, fingerprint=self.spec.fingerprint())
        self.bus.emit("loop:end", reason=result.stopped_reason, depth=self.depth,
                      session_id=self.session.id if self.session else None,
                      task=user_text[:500],
                      final_text=(result.final_text or "")[:2000])
        return result

    # -- pieces ---------------------------------------------------------------
    def _remember(self, messages: list[Message], m: Message) -> None:
        messages.append(m)
        if self.session is not None:
            self.session.append_message(m)

    def _execute(self, call: ToolCall) -> Message:
        cap = Capability("tool", call.name)
        d = self.engine.check(cap)
        if not d.granted:
            return Message.tool_result(call.id, call.name,
                                       f"DENIED by policy: {d.reason}", untrusted=False)
        try:
            tool = self.registry.get(call.name)
        except KeyError:
            return Message.tool_result(call.id, call.name, f"no such tool: {call.name}",
                                       untrusted=False)
        try:
            res: ToolResult = tool.run(call.arguments, self.ctx)
        except Exception as exc:
            res = ToolResult(False, "", error=f"tool crashed: {type(exc).__name__}: {exc}")
        text = res.output if res.ok and not res.error else (res.error or res.output or "(empty)")
        if res.ok and res.output and res.error:
            text = f"{res.output}\nwarning: {res.error}"
        return Message.tool_result(call.id, call.name, fence(text, source=f"tool:{call.name}"))
