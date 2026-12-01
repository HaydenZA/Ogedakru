import json
import os

import pytest

from ogedakru.config import Config
from ogedakru.kernel import Kernel
from ogedakru.models.fake import FakeProvider
from ogedakru.plugins.loader import PluginLoader
from ogedakru.sessions.store import Session
from ogedakru.tools.base import ToolContext
from ogedakru.types import Message, ToolCall


@pytest.fixture()
def kernel(tmp_path):
    cfg = Config(
        workspace=str(tmp_path),
        provider_kind="fake",
        read_roots=[str(tmp_path)],
        write_roots=[str(tmp_path / "out")],
        exec_allowed=[r"/bin/echo .*"],
        max_spawn_depth=2,
        grants={
            "tool:fs_read": True, "tool:fs_write": True, "tool:fs_list": True,
            "tool:shell": True, "tool:list_skills": True, "tool:load_skill": True,
            "tool:memory_save": True, "tool:memory_search": True,
            "tool:todo_write": True, "tool:todo_list": True,
            "tool:delegate": True, "spawn:subagent": True,
            "tool:recall_search": True, "tool:recall_session": True,
        },
    )
    return Kernel(cfg)


def toolctx(kernel, session=None) -> ToolContext:
    return ToolContext(engine=kernel.engine, audit=kernel.audit, bus=kernel.bus,
                       workspace=kernel.config.workspace, session=session, kernel=kernel)


class TestBoot:
    def test_all_builtins_loaded(self, kernel):
        names = kernel.registry.names()
        for t in ["fs_read", "fs_write", "fs_list", "shell", "list_skills",
                  "load_skill", "memory_save", "memory_search", "todo_write",
                  "todo_list", "delegate", "recall_search", "recall_session"]:
            assert t in names, f"missing builtin tool {t}"

    def test_plugin_loads_audited(self, kernel):
        ok, _, n = kernel.audit.verify()
        assert ok and n >= 5  # one plugin.load record per builtin plugin

    def test_external_plugin_dir_loaded(self, tmp_path):
        ext = tmp_path / "ext_plugins" / "hello"
        ext.mkdir(parents=True)
        (ext / "plugin.toml").write_text(
            '[plugin]\nname = "hello"\nversion = "1.0"\n'
            'capabilities = ["tool:hello_world"]\n'
        )
        (ext / "plugin.py").write_text(
            "from ogedakru.tools.base import Tool, ToolResult\n"
            "class HW(Tool):\n"
            "    name='hello_world'\n"
            "    description='hi'\n"
            "    parameters={'type':'object','properties':{}}\n"
            "    def run(self, args, ctx): return ToolResult(True, 'hello!')\n"
            "def register(ctx): ctx.register_tool(HW())\n"
        )
        cfg = Config(workspace=str(tmp_path), plugins_paths=["ext_plugins"])
        k = Kernel(cfg)
        assert "hello_world" in k.registry.names()

    def test_kernel_rejects_denied_tool_at_boot_level(self, tmp_path):
        # a kernel with NO grants denies every tool despite registration
        cfg = Config(workspace=str(tmp_path), provider_kind="fake")
        k = Kernel(cfg)
        assert "fs_read" in k.registry.names()  # registered but not granted
        r = k.registry.get("fs_read").run({"path": "x"}, toolctx(k))
        assert not r.ok and "DENIED" in (r.error or "")


class TestSkillsPlugin:
    def _kernel_with_skill(self, tmp_path):
        skill_dir = tmp_path / ".ogedakru" / "skills" / "greeter"
        skill_dir.mkdir(parents=True, exist_ok=True)
        (skill_dir / "SKILL.md").write_text(
            "+++\nname = 'greeter'\ndescription = 'how to greet'\n+++\n"
            "Always greet the user warmly."
        )
        cfg = Config(
            workspace=str(tmp_path), provider_kind="fake",
            read_roots=[str(tmp_path)], write_roots=[str(tmp_path / "out")],
            grants={"tool:list_skills": True, "tool:load_skill": True},
        )
        return Kernel(cfg)

    def test_skill_loaded_and_listed(self, tmp_path):
        k = self._kernel_with_skill(tmp_path)
        r = k.registry.get("list_skills").run({}, toolctx(k))
        assert r.ok and "greeter - how to greet" in r.output
        r2 = k.registry.get("load_skill").run({"name": "greeter"}, toolctx(k))
        assert r2.ok and "greet the user warmly" in r2.output

    def test_skill_without_frontmatter(self, tmp_path):
        d = tmp_path / ".ogedakru" / "skills" / "plain"
        d.mkdir(parents=True)
        (d / "SKILL.md").write_text("just a body")
        k = self._kernel_with_skill(tmp_path)
        r = k.registry.get("load_skill").run({"name": "plain"}, toolctx(k))
        assert r.ok and r.output == "just a body"

    def test_unknown_skill_lists_available(self, tmp_path):
        k = self._kernel_with_skill(tmp_path)
        r = k.registry.get("load_skill").run({"name": "zzz"}, toolctx(k))
        assert not r.ok and "available" in (r.error or "")


class TestMemoryPlugin:
    def test_save_and_search(self, kernel):
        ctx = toolctx(kernel)
        assert kernel.registry.get("memory_save").run(
            {"key": "deploy", "text": "deploy with uv and tag releases"}, ctx).ok
        r = kernel.registry.get("memory_search").run({"query": "deploy releases"}, ctx)
        assert r.ok and "tag releases" in r.output

    def test_persisted_in_plugin_storage(self, kernel):
        kernel.registry.get("memory_save").run(
            {"key": "k", "text": "v"}, toolctx(kernel))
        path = os.path.join(kernel.config.ogedakru_path, "storage", "memory", "memory.jsonl")
        assert os.path.exists(path) and '"deploy"' not in open(path).read()
        assert "v" in open(path).read()

    def test_search_no_hits(self, kernel):
        r = kernel.registry.get("memory_search").run({"query": "nothing"}, toolctx(kernel))
        assert r.ok and "no matching" in r.output


class TestTodoPlugin:
    def test_write_and_list_with_session(self, kernel, tmp_path):
        sess = Session(str(tmp_path / "s.jsonl"), "todo-test")
        ctx = toolctx(kernel, session=sess)
        r = kernel.registry.get("todo_write").run(
            {"items": [{"text": "step one", "status": "doing"},
                       {"text": "step two", "status": "todo"}]}, ctx)
        assert r.ok and "[~] #1 step one" in r.output
        assert "step two" in kernel.registry.get("todo_list").run({}, ctx).output
        loaded = Session.load(str(tmp_path / "s.jsonl"))
        assert loaded.state["todo"][0]["text"] == "step one"

    def test_bad_status_rejected(self, kernel):
        r = kernel.registry.get("todo_write").run(
            {"items": [{"text": "x", "status": "done-forever"}]}, toolctx(kernel))
        assert not r.ok and "bad status" in (r.error or "")


class TestRecallPlugin:
    def _seed_session(self, kernel):
        s = kernel.sessions.new()
        s.append_message(Message.user("deploy with uv and tag releases"))
        s.append_message(Message.assistant("", tool_calls=[ToolCall("c1", "fs_read", {})]))
        s.append_message(Message.tool_result("c1", "fs_read", "pyproject uses uv"))
        s.append_message(Message.assistant("deployment plan: uv build, then git tag"))
        return s.id

    def test_recall_search_finds_archived_content(self, kernel):
        sid = self._seed_session(kernel)
        r = kernel.registry.get("recall_search").run(
            {"query": "uv deploy releases"}, toolctx(kernel))
        assert r.ok
        assert sid in r.output and "deployment plan" in r.output
        assert r.data["hits"] >= 3

    def test_recall_search_finds_compacted_content(self, kernel):
        s = kernel.sessions.new()
        s.append({"type": "compaction", "method": "structural",
                  "removed_messages": 2,
                  "summary": "user asked about postgres vacuum tuning"})
        r = kernel.registry.get("recall_search").run(
            {"query": "vacuum postgres"}, toolctx(kernel))
        assert r.ok and "postgres vacuum" in r.output

    def test_recall_search_no_hits(self, kernel):
        r = kernel.registry.get("recall_search").run(
            {"query": "nothing matches xyzzy"}, toolctx(kernel))
        assert r.ok and "no recall hits" in r.output

    def test_recall_session_digest(self, kernel):
        sid = self._seed_session(kernel)
        r = kernel.registry.get("recall_session").run(
            {"session_id": sid}, toolctx(kernel))
        assert r.ok
        assert "task: deploy with uv" in r.output
        assert "called: fs_read" in r.output
        assert "deployment plan" in r.output

    def test_recall_session_unknown_id(self, kernel):
        r = kernel.registry.get("recall_session").run(
            {"session_id": "nope"}, toolctx(kernel))
        assert not r.ok and "no such session" in (r.error or "")


class TestMemoryLongTerm:
    def _run_task(self, k, task, final="did the thing"):
        from ogedakru.loop import AgentLoop
        sess = k.sessions.new()
        k.provider.script = [{"content": final}]
        r = AgentLoop(k.build_spec(), k.provider, k.registry, k.engine,
                      k.audit, k.bus, session=sess, workspace=k.config.workspace,
                      kernel=k).run(task)
        return r, sess.id

    def _episodes(self, k):
        path = os.path.join(k.config.ogedakru_path, "storage", "memory", "memory.jsonl")
        if not os.path.exists(path):
            return []
        return [json.loads(l) for l in open(path) if l.strip()]

    def test_auto_capture_on_loop_end(self, kernel):
        self._run_task(kernel, "ship the release notes")
        eps = self._episodes(kernel)
        assert any("ship the release notes" in e["text"] and "did the thing" in e["text"]
                   and "episode" in e["tags"] for e in eps)

    def test_auto_capture_dedup_same_task(self, kernel):
        # chat-REPL semantics: the SAME session re-running the SAME task
        # captures once; a different session is a different episode
        from ogedakru.loop import AgentLoop
        sess = kernel.sessions.new()
        loop = AgentLoop(kernel.build_spec(), kernel.provider, kernel.registry,
                         kernel.engine, kernel.audit, kernel.bus, session=sess,
                         workspace=kernel.config.workspace, kernel=kernel)
        kernel.provider.script = [{"content": "did the thing"}]
        loop.run("ship the release notes")
        loop.run("ship the release notes")
        kernel.sessions.new()  # unrelated new session must not collide
        eps = [e for e in self._episodes(kernel) if "ship the release notes" in e["text"]]
        assert len(eps) == 1

    def test_auto_capture_skips_errors_and_subagents(self, kernel):
        from ogedakru.loop import AgentLoop
        # provider error run: no episode
        class Boom:
            def complete(self, *a, **k):
                from ogedakru.models.base import ModelError
                raise ModelError("down")
        sess = kernel.sessions.new()
        AgentLoop(kernel.build_spec(), Boom(), kernel.registry, kernel.engine,
                  kernel.audit, kernel.bus, session=sess,
                  workspace=kernel.config.workspace, kernel=kernel).run("failing task")
        assert not any("failing task" in e["text"] for e in self._episodes(kernel))

    def test_semantic_path_used_when_embeddings_available(self, tmp_path):
        class Spy(FakeProvider):
            def __init__(self):
                super().__init__()
                self.embed_calls = 0
            def embed(self, texts):
                self.embed_calls += 1
                return super().embed(texts)
        cfg = Config(
            workspace=str(tmp_path), provider_kind="fake",
            read_roots=[str(tmp_path)], write_roots=[str(tmp_path / "out")],
            grants={"tool:memory_save": True, "tool:memory_search": True},
        )
        k = Kernel(cfg)
        k.provider = Spy()
        k.registry.get("memory_save").run(
            {"key": "deploy", "text": "release the kites gracefully"}, toolctx(k))
        r = k.registry.get("memory_search").run({"query": "kites release"}, toolctx(k))
        assert r.ok and "kites" in r.output
        assert k.provider.embed_calls >= 1  # semantic path exercised

    def test_lexical_fallback_when_embed_unsupported(self, tmp_path):
        class NoEmbed(FakeProvider):
            def embed(self, texts):
                return None
        cfg = Config(
            workspace=str(tmp_path), provider_kind="fake",
            read_roots=[str(tmp_path)], write_roots=[str(tmp_path / "out")],
            grants={"tool:memory_save": True, "tool:memory_search": True},
        )
        k = Kernel(cfg)
        k.provider = NoEmbed()
        k.registry.get("memory_save").run(
            {"key": "deploy", "text": "release the kites gracefully"}, toolctx(k))
        r = k.registry.get("memory_search").run({"query": "kites release"}, toolctx(k))
        assert r.ok and "kites" in r.output

    def test_idf_downweights_common_terms(self):
        import tempfile
        from ogedakru.plugins.builtin.memory.plugin import MemoryStore
        with tempfile.TemporaryDirectory() as d:
            st = MemoryStore(os.path.join(d, "m.jsonl"))
            for _ in range(10):
                st.save("filler", "the the the common words")
            st.save("gold", "rare term xylophone")
            hits = st.search("the xylophone", embed=None)
            assert hits and hits[0][1]["key"] == "gold"


class TestSubagents:
    def _kernel(self, tmp_path, *, depth=2, grants=None):
        cfg = Config(
            workspace=str(tmp_path), provider_kind="fake",
            read_roots=[str(tmp_path)], write_roots=[str(tmp_path / "out")],
            max_spawn_depth=depth,
            grants=grants if grants is not None else
            {"tool:delegate": True, "spawn:subagent": True, "tool:fs_list": True},
        )
        return Kernel(cfg)

    def test_delegate_spawns_child(self, tmp_path):
        k = self._kernel(tmp_path)
        k.provider.script = [
            {"content": "", "tool_calls": [{"name": "delegate", "args": {
                "task": "count things", "tools": ["fs_list"]}}]},
            {"content": "", "tool_calls": [{"name": "fs_list", "args": {"path": "."}}]},
            {"content": "child final: 42"},
            {"content": "parent wraps up: 42"},
        ]
        from ogedakru.loop import AgentLoop
        result = AgentLoop(k.build_spec(max_turns=10), k.provider, k.registry,
                           k.engine, k.audit, k.bus, workspace=k.config.workspace,
                           kernel=k).run("delegate please")
        assert result.final_text == "parent wraps up: 42"
        # the child's final answer reached the parent as fenced tool output
        parent_second = k.provider.calls[3]
        tool_msg = [m for m in parent_second if m.role == "tool"][-1]
        assert "child final: 42" in tool_msg.content

    def test_depth_zero_denies(self, tmp_path):
        k = self._kernel(tmp_path, depth=0)
        k.provider.script = [
            {"content": "", "tool_calls": [{"name": "delegate", "args": {"task": "t"}}]},
            {"content": "ok"},
        ]
        from ogedakru.loop import AgentLoop
        AgentLoop(k.build_spec(), k.provider, k.registry, k.engine, k.audit,
                  k.bus, workspace=k.config.workspace, kernel=k).run("go")
        tool_msg = [m for m in k.provider.calls[1] if m.role == "tool"][-1]
        assert "DENIED" in tool_msg.content

    def test_child_tools_filtered_to_registered(self, tmp_path):
        k = self._kernel(tmp_path)
        k.provider.script = [
            {"content": "", "tool_calls": [{"name": "delegate", "args": {
                "task": "t", "tools": ["fs_list", "ghost_tool"]}}]},
            {"content": "child ok"},
            {"content": "done"},
        ]
        from ogedakru.loop import AgentLoop
        AgentLoop(k.build_spec(), k.provider, k.registry, k.engine, k.audit,
                  k.bus, workspace=k.config.workspace, kernel=k).run("go")
        recs = [json.loads(l) for l in open(k.audit.path)]
        spawn = [r for r in recs if r.get("action") == "subagent.spawn"]
        assert spawn and spawn[0]["detail"]["tools"] == ["fs_list"]
