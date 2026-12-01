"""Named API servers (multi-server): config [apis], runtime state, /api chat command."""
import json
import os

import pytest

from ogedakru.cli import main
from ogedakru.config import Config
from ogedakru.kernel import Kernel


@pytest.fixture()
def ws(tmp_path):
    script = [{"content": "ok"}]
    (tmp_path / "script.json").write_text(json.dumps(script))
    (tmp_path / "ogedakru.toml").write_text(
        '[provider]\nkind = "fake"\nscripted = true\nscript_path = "script.json"\n' 
    )
    return tmp_path


def _kernel(ws):
    cfg = Config.load(str(ws / "ogedakru.toml"), workspace=str(ws))
    v = cfg.provider_opts.get("script_path")  # mirror the CLI's path resolution
    if v and not os.path.isabs(str(v)):
        cfg.provider_opts["script_path"] = cfg.resolve(str(v))
    return Kernel(cfg)


def _chat(ws, monkeypatch, capsys, lines):
    it = iter(lines)

    def fake_input(prompt=""):
        try:
            return next(it)
        except StopIteration:
            raise EOFError

    monkeypatch.setattr("builtins.input", fake_input)
    rc = main(["--workspace", str(ws), "chat"])
    return rc, capsys.readouterr().out


class TestKernelApis:
    def test_add_use_remove_persists(self, ws):
        k = _kernel(ws)
        k.add_api("box2", "openai-compat",
                  {"base_url": "http://127.0.0.1:9/v1", "model": "m"})
        assert "box2" in k.apis and k.api_sources["box2"] == "runtime"
        state = json.loads((ws / ".ogedakru" / "apis.json").read_text())
        assert state["apis"]["box2"]["base_url"] == "http://127.0.0.1:9/v1"
        k.use_api("box2")
        assert k.active_api == "box2"
        assert k.provider.model == "m"
        k.remove_api("box2")
        assert "box2" not in k.apis and k.active_api is None

    def test_state_survives_kernel_rebuild(self, ws):
        k = _kernel(ws)
        k.add_api("s1", "openai-compat",
                  {"base_url": "http://127.0.0.1:9/v1", "model": "m"})
        k.use_api("s1")
        k2 = _kernel(ws)
        assert k2.active_api == "s1" and k2.provider.model == "m"
        assert k2.api_sources["s1"] == "runtime"

    def test_use_default_resets_provider(self, ws):
        k = _kernel(ws)
        k.add_api("s1", "openai-compat",
                  {"base_url": "http://127.0.0.1:9/v1", "model": "m"})
        k.use_api("s1")
        k.use_api("default")
        assert k.active_api is None and k.provider.name == "fake"

    def test_add_rejects_secrets_duplicates_and_bad_kinds(self, ws):
        k = _kernel(ws)
        with pytest.raises(ValueError, match="api_key_env"):
            k.add_api("s", "openai-compat",
                      {"base_url": "http://x/v1", "api_key": "nope"})
        k.add_api("s", "openai-compat", {"base_url": "http://x/v1", "model": "m"})
        with pytest.raises(ValueError, match="already exists"):
            k.add_api("s", "openai-compat", {"base_url": "http://x/v1", "model": "m"})
        with pytest.raises(ValueError, match="default"):
            k.add_api("default", "fake", {})
        with pytest.raises(ValueError, match="unknown kind"):
            k.add_api("s2", "nope", {})

    def test_config_apis_cannot_be_removed_at_runtime(self, ws):
        (ws / "ogedakru.toml").write_text(
            '[provider]\nkind = "fake"\nscripted = true\nscript_path = "script.json"\n' 
            '[apis.configbox]\nkind = "fake"\nscript_path = "script.json"\n'
        )
        k = _kernel(ws)
        assert k.api_sources["configbox"] == "config"
        with pytest.raises(ValueError, match="ogedakru.toml"):
            k.remove_api("configbox")

    def test_launch_with_api_flag(self, ws, capsys):
        (ws / "ogedakru.toml").write_text(
            '[provider]\nkind = "fake"\nscripted = true\nscript_path = "script.json"\n' 
            '[apis.box]\nkind = "fake"\nscript_path = "script.json"\n'
        )
        rc = main(["--workspace", str(ws), "--api", "box", "run", "t"])
        assert rc == 0

    def test_unknown_api_flag_fails_cleanly(self, ws):
        with pytest.raises(SystemExit):
            main(["--workspace", str(ws), "--api", "nope", "chat"])


class TestChatApiCommand:
    def test_banner_shown(self, ws, monkeypatch, capsys):
        rc, out = _chat(ws, monkeypatch, capsys, [])
        assert rc == 0
        assert "ogedakru 0.1.0 - the zero-trust agent harness" in out
        assert "\\(_)/" in out and "#####" in out  # flame icon + block letters

    def test_list_add_use_flow(self, ws, monkeypatch, capsys):
        rc, out = _chat(ws, monkeypatch, capsys, [
            "/api",
            "/api add box2 http://127.0.0.1:9/v1 --model qwen3:8b",
            "/api",
            "/api use box2",
            "/api",
            "/exit",
        ])
        assert rc == 0
        assert "added api 'box2'" in out
        assert "api:box2 kind=openai-compat model=qwen3:8b" in out
        assert "* box2" in out
        state = json.loads((ws / ".ogedakru" / "apis.json").read_text())
        assert state["active"] == "box2"

    def test_shorthand_and_errors(self, ws, monkeypatch, capsys):
        rc, out = _chat(ws, monkeypatch, capsys, [
            "/api add box2 http://127.0.0.1:9/v1 --model m",
            "/api box2",
            "/api use nope",
            "/api add box2 http://x/v1 --model m",
            "/api add bad http://x/v1 --api-key SECRET",
            "/api help",
            "/exit",
        ])
        assert rc == 0
        assert "api:box2" in out
        assert "unknown api 'nope'" in out
        assert "already exists" in out
        assert "unknown flag '--api-key'" in out  # raw keys never reach the kernel
        assert "/api use NAME|default" in out
