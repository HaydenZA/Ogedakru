import os

import pytest

from ogedakru.events import EventBus
from ogedakru.security.audit import AuditLog
from ogedakru.security.policy import Policy, PolicyEngine
from ogedakru.tools.base import Tool, ToolContext, ToolRegistry, ToolResult
from ogedakru.tools.fs import FsList, FsRead, FsWrite
from ogedakru.tools.shell import Shell


@pytest.fixture()
def env(tmp_path):
    proj = tmp_path / "proj"
    (proj / "sub").mkdir(parents=True)
    (proj / "hello.txt").write_text("hello world\n")
    (proj / "blob.bin").write_bytes(b"\x00\x01\x02binary")
    policy = Policy(
        read_roots=[str(proj)],
        write_roots=[str(proj / "out")],
        exec_allowed=[r"/bin/echo .*", r"git status", r"/usr/bin/false"],
    )
    audit = AuditLog(tmp_path / "audit.jsonl")
    ctx = ToolContext(engine=PolicyEngine(policy, audit=audit), audit=audit,
                      bus=EventBus(), workspace=str(proj))
    return ctx, proj, tmp_path


class TestRegistry:
    def test_register_get_specs(self):
        reg = ToolRegistry()
        reg.register(FsRead())
        assert reg.names() == ["fs_read"]
        spec = reg.specs()[0]
        assert spec["function"]["name"] == "fs_read"

    def test_duplicate_rejected(self):
        reg = ToolRegistry()
        reg.register(FsRead())
        with pytest.raises(ValueError, match="already registered"):
            reg.register(FsRead())

    def test_unknown_tool(self):
        with pytest.raises(KeyError):
            ToolRegistry().get("nope")

    def test_specs_filtered(self):
        reg = ToolRegistry()
        reg.register(FsRead())
        reg.register(FsWrite())
        assert reg.specs(only=["fs_read"]) [0]["function"]["name"] == "fs_read"


class TestFsTools:
    def test_read_within_root(self, env):
        ctx, proj, _ = env
        r = FsRead().run({"path": "hello.txt"}, ctx)
        assert r.ok and r.output == "hello world\n"

    def test_read_outside_root_denied(self, env):
        ctx, _, tmp_path = env
        secret = tmp_path / "secret.txt"
        secret.write_text("s3cret")
        r = FsRead().run({"path": str(secret)}, ctx)
        assert not r.ok and "DENIED" in r.error

    def test_read_traversal_denied(self, env):
        ctx, proj, _ = env
        r = FsRead().run({"path": str(proj / "sub" / ".." / ".." / ".." / "etc" / "passwd")}, ctx)
        assert not r.ok and "DENIED" in r.error

    def test_read_binary_sniffed(self, env):
        ctx, proj, _ = env
        r = FsRead().run({"path": "blob.bin"}, ctx)
        assert r.ok and "binary file" in r.output

    def test_read_line_window(self, env):
        ctx, proj, _ = env
        (proj / "lines.txt").write_text("l1\nl2\nl3\n")
        r = FsRead().run({"path": "lines.txt", "offset_lines": 2, "limit_lines": 1}, ctx)
        assert r.ok and r.output == "2|l2"

    def test_write_within_write_root(self, env):
        ctx, proj, _ = env
        r = FsWrite().run({"path": "out/x.txt", "content": "data"}, ctx)
        assert r.ok
        assert (proj / "out" / "x.txt").read_text() == "data"

    def test_write_outside_write_root_denied(self, env):
        ctx, proj, _ = env
        r = FsWrite().run({"path": "hello.txt", "content": "overwrite!"}, ctx)
        assert not r.ok and "DENIED" in r.error
        assert (proj / "hello.txt").read_text() == "hello world\n"

    def test_list(self, env):
        ctx, proj, _ = env
        r = FsList().run({"path": "."}, ctx)
        assert r.ok and "hello.txt" in r.output and "sub" in r.output

    def test_decisions_audited(self, env):
        ctx, _, _ = env
        FsRead().run({"path": "hello.txt"}, ctx)
        FsRead().run({"path": "/etc/passwd"}, ctx)
        ok, _, n = ctx.audit.verify()
        assert ok and n >= 2


class TestShellTool:
    def test_allowed_command(self, env):
        ctx, _, _ = env
        r = Shell().run({"command": ["/bin/echo", "hi"]}, ctx)
        assert r.ok and "hi" in r.output and "exit=0" in r.output

    def test_denied_command(self, env):
        ctx, _, _ = env
        r = Shell().run({"command": ["curl", "http://evil.example"]}, ctx)
        assert not r.ok and "DENIED" in r.error

    def test_rejects_string_command(self, env):
        ctx, _, _ = env
        r = Shell().run({"command": "echo hi; rm -rf /"}, ctx)
        assert not r.ok and "array" in r.error

    def test_failing_rc(self, env):
        ctx, _, _ = env
        r = Shell().run({"command": ["/usr/bin/false"]}, ctx)
        assert not r.ok and "exit=" in (r.error or "")
