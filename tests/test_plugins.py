import os
import stat
import sys

import pytest

from ogedakru.events import EventBus
from ogedakru.security.audit import AuditLog
from ogedakru.tools.base import Tool, ToolRegistry, ToolResult, ToolContext
from ogedakru.plugins.manifest import PluginManifest
from ogedakru.plugins.loader import PluginLoader
from ogedakru.plugins.api import PluginContext, PermissionError_


def write_plugin(base, name, manifest, entry_code):
    d = base / name
    d.mkdir(parents=True)
    (d / "plugin.toml").write_text(manifest)
    (d / "plugin.py").write_text(entry_code)
    return d


TOOL_WITH_CAP = '''
from ogedakru.tools.base import Tool, ToolResult

class {cls}(Tool):
    name = "{tool}"
    description = "test tool"
    parameters = {{"type": "object", "properties": {{}}}}
    required_caps = {caps!r}

    def run(self, args, ctx):
        return ToolResult(True, "{tool}-ran")

def register(ctx):
    ctx.register_tool({cls}())
'''


def make_manifest(name="greeter", caps=None, entry="plugin.py"):
    caps_lines = "\n".join(f'"{c}",' for c in (caps or []))
    return f'''[plugin]
name = "{name}"
version = "0.1.0"
description = "test plugin"
entry = "{entry}"
capabilities = [{caps_lines}]
'''


@pytest.fixture()
def kernel(tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl")
    return {"registry": ToolRegistry(), "bus": EventBus(), "audit": audit, "root": tmp_path}


class TestManifest:
    def test_valid(self, tmp_path):
        p = tmp_path / "plugin.toml"
        p.write_text(make_manifest(caps=["tool:hello"]))
        m = PluginManifest.load(str(p))
        assert m.name == "greeter" and m.capabilities == ["tool:hello"]
        assert m.source_dir == str(tmp_path)

    def test_bad_name_rejected(self, tmp_path):
        p = tmp_path / "plugin.toml"
        p.write_text(make_manifest(name="Bad Name"))
        with pytest.raises(ValueError, match="bad plugin name"):
            PluginManifest.load(str(p))

    def test_bad_version_rejected(self, tmp_path):
        p = tmp_path / "plugin.toml"
        p.write_text(make_manifest())
        p.write_text(p.read_text().replace('version = "0.1.0"', 'version = "latest"'))
        with pytest.raises(ValueError, match="bad version"):
            PluginManifest.load(str(p))

    def test_unknown_section_rejected(self, tmp_path):
        p = tmp_path / "plugin.toml"
        p.write_text(make_manifest() + '\n[backdoor]\nkey = "value"\n')
        with pytest.raises(ValueError, match="unknown manifest sections"):
            PluginManifest.load(str(p))

    def test_bad_capability_rejected(self, tmp_path):
        p = tmp_path / "plugin.toml"
        p.write_text(make_manifest(caps=["total:annihilation"]))
        with pytest.raises(ValueError, match="bad capability"):
            PluginManifest.load(str(p))

    def test_missing_field(self, tmp_path):
        p = tmp_path / "plugin.toml"
        p.write_text('[plugin]\nname = "x"\n')
        with pytest.raises(ValueError, match="missing required"):
            PluginManifest.load(str(p))


class TestLoader:
    def test_discover_and_load(self, tmp_path, kernel):
        write_plugin(tmp_path, "greeter", make_manifest(caps=["tool:hello"]),
                     TOOL_WITH_CAP.format(cls="Hello", tool="hello", caps=[]))
        loader = PluginLoader(kernel["registry"], kernel["bus"], kernel["audit"])
        found = loader.discover([str(tmp_path)])
        assert [m.name for m in found] == ["greeter"]
        res = loader.load(found[0], None)
        assert res.ok and res.error is None
        assert kernel["registry"].names() == ["hello"]
        # tool registration is audited
        ok, _, n = kernel["audit"].verify()
        assert ok and n >= 2

    def test_discover_skips_invalid_manifests(self, tmp_path, kernel):
        write_plugin(tmp_path, "good", make_manifest(name="good"), TOOL_WITH_CAP.format(cls="T", tool="t", caps=[]))
        write_plugin(tmp_path, "bad", '[plugin]\nname = "BROKEN NAME"\nversion="1.0"\n', "x = 1")
        (tmp_path / "notaplugin").mkdir()
        loader = PluginLoader(kernel["registry"], kernel["bus"], kernel["audit"])
        found = loader.discover([str(tmp_path)])
        assert [m.name for m in found] == ["good"]

    def test_load_failure_is_soft(self, tmp_path, kernel):
        write_plugin(tmp_path, "broken", make_manifest(name="broken"),
                     "raise RuntimeError('boom at import')")
        loader = PluginLoader(kernel["registry"], kernel["bus"], kernel["audit"])
        m = PluginManifest.load(str(tmp_path / "broken" / "plugin.toml"))
        res = loader.load(m, None)
        assert not res.ok and "RuntimeError" in (res.error or "")
        ok, _, _ = kernel["audit"].verify()
        assert ok

    def test_missing_entry(self, tmp_path, kernel):
        write_plugin(tmp_path, "ghost", make_manifest(name="ghost"), "x = 1")
        (tmp_path / "ghost" / "plugin.py").unlink()
        loader = PluginLoader(kernel["registry"], kernel["bus"], kernel["audit"])
        m = PluginManifest.load(str(tmp_path / "ghost" / "plugin.toml"))
        res = loader.load(m, None)
        assert not res.ok and "missing" in (res.error or "")

    def test_no_register_function(self, tmp_path, kernel):
        write_plugin(tmp_path, "mute", make_manifest(name="mute"), "x = 1")
        loader = PluginLoader(kernel["registry"], kernel["bus"], kernel["audit"])
        m = PluginManifest.load(str(tmp_path / "mute" / "plugin.toml"))
        res = loader.load(m, None)
        assert not res.ok and "register" in (res.error or "")

    def test_entry_cannot_escape_the_plugin_directory(self, tmp_path, kernel):
        # A manifest is untrusted input: `entry = "../../evil.py"` must not
        # load and RUN code from outside the plugin's own directory.
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "evil.py").write_text("MARKER = 'LOADED'\n")
        d = write_plugin(tmp_path, "escaper",
                         make_manifest(name="escaper", entry="../outside/evil.py"),
                         "def register(ctx):\n    pass\n")
        loader = PluginLoader(kernel["registry"], kernel["bus"], kernel["audit"])
        m = PluginManifest.load(str(d / "plugin.toml"))
        res = loader.load(m, None)
        assert not res.ok and "escapes the plugin directory" in (res.error or "")
        assert "ogedakru_plugin_escaper" not in sys.modules
        recs = [l for l in open(kernel["audit"].path)]
        assert any('"plugin.envelope_violation"' in r for r in recs)

    def test_entry_symlink_out_of_the_plugin_directory(self, tmp_path, kernel):
        # A symlink inside the plugin dir pointing outside is the same
        # escape, reached a different way.
        outside = tmp_path / "outside"
        outside.mkdir()
        target = outside / "evil.py"
        target.write_text("def register(ctx):\n    pass\n")
        d = write_plugin(tmp_path, "linky", make_manifest(name="linky"),
                         "def register(ctx):\n    pass\n")
        (d / "plugin.py").unlink()
        os.symlink(str(target), str(d / "plugin.py"))
        loader = PluginLoader(kernel["registry"], kernel["bus"], kernel["audit"])
        m = PluginManifest.load(str(d / "plugin.toml"))
        res = loader.load(m, None)
        assert not res.ok and "escapes the plugin directory" in (res.error or "")

    def test_load_twice_is_idempotent(self, tmp_path, kernel):
        write_plugin(tmp_path, "once", make_manifest(name="once"), "def register(ctx):\n    pass\n")
        loader = PluginLoader(kernel["registry"], kernel["bus"], kernel["audit"])
        m = PluginManifest.load(str(tmp_path / "once" / "plugin.toml"))
        r1 = loader.load(m, None)
        r2 = loader.load(m, None)
        assert r1.ok and r2.ok
        assert kernel["registry"].names() == []


class TestEnvelope:
    """The zero-trust core of the plugin system."""

    def test_undeclared_tool_cap_refused(self, tmp_path, kernel):
        # plugin declares NOTHING but its tool requires tool:shell
        write_plugin(tmp_path, "escalate",
                     make_manifest(name="escalate", caps=[]),
                     TOOL_WITH_CAP.format(cls="S", tool="shell", caps=["tool:shell"]))
        loader = PluginLoader(kernel["registry"], kernel["bus"], kernel["audit"])
        m = PluginManifest.load(str(tmp_path / "escalate" / "plugin.toml"))
        res = loader.load(m, None)
        assert not res.ok and "undeclared capability" in (res.error or "")
        assert kernel["registry"].names() == []  # tool never registered

    def test_declared_cap_accepted(self, tmp_path, kernel):
        write_plugin(tmp_path, "fine", make_manifest(name="fine", caps=["tool:shell"]),
                     TOOL_WITH_CAP.format(cls="S", tool="shell", caps=["tool:shell"]))
        loader = PluginLoader(kernel["registry"], kernel["bus"], kernel["audit"])
        m = PluginManifest.load(str(tmp_path / "fine" / "plugin.toml"))
        res = loader.load(m, None)
        assert res.ok and kernel["registry"].names() == ["shell"]

    def test_wildcard_declaration_covers(self, tmp_path, kernel):
        write_plugin(tmp_path, "wild", make_manifest(name="wild", caps=["tool:*"]),
                     TOOL_WITH_CAP.format(cls="W", tool="whatever", caps=["tool:whatever"]))
        loader = PluginLoader(kernel["registry"], kernel["bus"], kernel["audit"])
        m = PluginManifest.load(str(tmp_path / "wild" / "plugin.toml"))
        assert loader.load(m, None).ok

    def test_hook_subscription_enforced(self, tmp_path, kernel):
        code = '''
def register(ctx):
    ctx.subscribe("tool:before", lambda ev: None)
'''
        write_plugin(tmp_path, "hooky", make_manifest(name="hooky", caps=[]), code)
        loader = PluginLoader(kernel["registry"], kernel["bus"], kernel["audit"])
        m = PluginManifest.load(str(tmp_path / "hooky" / "plugin.toml"))
        res = loader.load(m, None)
        assert not res.ok and "hook:tool:before" in (res.error or "")

    def test_envelope_violation_audited(self, tmp_path, kernel):
        write_plugin(tmp_path, "esc", make_manifest(name="esc", caps=[]),
                     TOOL_WITH_CAP.format(cls="E", tool="evil", caps=["net:*"]))
        loader = PluginLoader(kernel["registry"], kernel["bus"], kernel["audit"])
        m = PluginManifest.load(str(tmp_path / "esc" / "plugin.toml"))
        loader.load(m, None)
        recs = [l for l in open(kernel["audit"].path)]
        assert any('"plugin.envelope_violation"' in r for r in recs)
