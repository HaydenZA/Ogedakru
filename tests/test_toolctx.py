"""The tool-context contract: what a tool gets at run time.

loop.py builds the ToolContext that every tool receives. It must hand the
tool the KERNEL (config, sessions, registry, provider) - the same object
PluginContext.kernel is. Getting this wrong is invisible to unit tests that
construct a ToolContext by hand, and only shows up when a real agent loop
runs a tool that reaches for kernel state.

These tests drive a REAL AgentLoop, because that is the only way to see what
the loop actually hands over.
"""
from __future__ import annotations

import json

from ogedakru.config import Config
from ogedakru.kernel import Kernel
from ogedakru.loop import AgentLoop
from ogedakru.tools.base import Tool, ToolResult


def make_kernel(tmp_path, grants=None, max_spawn_depth=2):
    cfg = Config(
        workspace=str(tmp_path),
        provider_kind="fake",
        read_roots=[str(tmp_path)],
        write_roots=[str(tmp_path / "out")],
        max_spawn_depth=max_spawn_depth,
        grants=grants if grants is not None else {},
    )
    return Kernel(cfg)


def tool_messages(kernel):
    """Every tool result the provider saw, newest last."""
    out = []
    for call in kernel.provider.calls:
        for m in call:
            if m.role == "tool":
                out.append((m.name, m.content))
    return out


class ProbeKernel(Tool):
    """A tool that reports what it was handed."""
    name = "probe_kernel"

    def run(self, args, ctx) -> ToolResult:
        k = ctx.kernel
        return ToolResult(True, json.dumps({
            "kernel_type": type(k).__name__,
            "has_config": hasattr(k, "config"),
            "has_sessions": hasattr(k, "sessions"),
            "has_registry": hasattr(k, "registry"),
            "has_provider": hasattr(k, "provider"),
            "has_engine": hasattr(k, "engine"),
        }))


class TestToolContextKernel:
    def test_a_tool_receives_the_kernel_not_the_loop(self, tmp_path):
        k = make_kernel(tmp_path, grants={"tool:probe_kernel": True})
        k.registry.register(ProbeKernel())
        k.provider.script = [
            {"content": "", "tool_calls": [{"name": "probe_kernel", "args": {}}]},
            {"content": "done"},
        ]
        AgentLoop(k.build_spec(), k.provider, k.registry, k.engine, k.audit,
                  k.bus, workspace=k.config.workspace, kernel=k).run("probe")
        name, content = tool_messages(k)[-1]
        assert "tool crashed" not in content, content
        body = content.split("<<<UNTRUSTED-DATA", 1)[1]
        body = body.split(">>>END-UNTRUSTED", 1)[0]
        # strip the leading "source='...'" attribute line
        body = body.split("\n", 1)[1]
        info = json.loads(body.strip())
        assert info["kernel_type"] == "Kernel"
        assert info["has_config"] and info["has_sessions"]
        assert info["has_registry"] and info["has_provider"]

    def test_recall_search_works_in_a_real_loop(self, tmp_path):
        """recall needs kernel.sessions - it must not crash at run time."""
        k = make_kernel(tmp_path, grants={"tool:recall_search": True})
        k.provider.script = [
            {"content": "", "tool_calls": [
                {"name": "recall_search", "args": {"query": "anything"}}]},
            {"content": "done"},
        ]
        AgentLoop(k.build_spec(), k.provider, k.registry, k.engine, k.audit,
                  k.bus, workspace=k.config.workspace, kernel=k).run("recall")
        name, content = tool_messages(k)[-1]
        assert "tool crashed" not in content, content

    def test_recall_session_works_in_a_real_loop(self, tmp_path):
        k = make_kernel(tmp_path, grants={"tool:recall_session": True})
        sess = k.sessions.new()
        k.provider.script = [
            {"content": "", "tool_calls": [
                {"name": "recall_session", "args": {"session_id": sess.id}}]},
            {"content": "done"},
        ]
        AgentLoop(k.build_spec(), k.provider, k.registry, k.engine, k.audit,
                  k.bus, session=sess, workspace=k.config.workspace,
                  kernel=k).run("recall")
        name, content = tool_messages(k)[-1]
        assert "tool crashed" not in content, content

    def test_memory_search_works_in_a_real_loop(self, tmp_path):
        k = make_kernel(tmp_path, grants={"tool:memory_search": True,
                                          "tool:memory_save": True})
        k.provider.script = [
            {"content": "", "tool_calls": [
                {"name": "memory_search", "args": {"query": "nothing"}}]},
            {"content": "done"},
        ]
        AgentLoop(k.build_spec(), k.provider, k.registry, k.engine, k.audit,
                  k.bus, workspace=k.config.workspace, kernel=k).run("mem")
        name, content = tool_messages(k)[-1]
        assert "tool crashed" not in content, content

    def test_delegate_still_works_in_a_real_loop(self, tmp_path):
        """delegate needs the loop's depth; the fix must not break it."""
        k = make_kernel(tmp_path, grants={"tool:delegate": True,
                                          "spawn:subagent": True,
                                          "tool:fs_list": True})
        k.provider.script = [
            {"content": "", "tool_calls": [{"name": "delegate", "args": {
                "task": "count things", "tools": ["fs_list"]}}]},
            {"content": "", "tool_calls": [
                {"name": "fs_list", "args": {"path": "."}}]},
            {"content": "child final: 42"},
            {"content": "parent wraps up: 42"},
        ]
        result = AgentLoop(k.build_spec(max_turns=10), k.provider, k.registry,
                           k.engine, k.audit, k.bus,
                           workspace=k.config.workspace, kernel=k).run("delegate please")
        assert result.final_text == "parent wraps up: 42"
        assert "child final: 42" in tool_messages(k)[-1][1]

    def test_delegate_still_enforces_the_depth_limit(self, tmp_path):
        k = make_kernel(tmp_path, grants={"tool:delegate": True,
                                          "spawn:subagent": True},
                        max_spawn_depth=0)
        k.provider.script = [
            {"content": "", "tool_calls": [
                {"name": "delegate", "args": {"task": "t"}}]},
            {"content": "ok"},
        ]
        AgentLoop(k.build_spec(), k.provider, k.registry, k.engine, k.audit,
                  k.bus, workspace=k.config.workspace, kernel=k).run("go")
        assert "DENIED" in tool_messages(k)[-1][1]
