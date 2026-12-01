"""The scripted ("fake") provider must be declared, never defaulted.

The scripted provider replays a recorded model: it answers whatever the
script file wants, and with no script it answers "ok" forever. In a
deployment that failure is silent and total -- the run looks healthy while
the model does nothing. These tests pin the refusal on every path that can
select a provider: a config file, the command line, a named API server, a
runtime API server, and the in-process library path.
"""
import json

import pytest

from ogedakru.cli import main
from ogedakru.config import Config, ProviderNotPermitted
from ogedakru.kernel import Kernel
from ogedakru.models.fake import FakeProvider

# A config that names a real provider. It never talks to the network: the
# provider is constructed lazily and this suite never calls it.
REAL = ('[provider]\nkind = "openai-compat"\n'
        'base_url = "http://127.0.0.1:9/v1"\nmodel = "m"\n')


@pytest.fixture()
def ws(tmp_path):
    (tmp_path / "script.json").write_text(json.dumps([{"content": "ok"}]))
    return tmp_path


def _config(ws, body):
    path = ws / "ogedakru.toml"
    path.write_text(body)
    return Config.load(str(path), workspace=str(ws))


class TestConfigFile:
    def test_a_config_that_grants_the_scripted_provider_is_refused(self, ws):
        cfg = _config(ws, '[provider]\nkind = "fake"\n')
        with pytest.raises(ProviderNotPermitted, match="scripted provider"):
            Kernel(cfg)

    def test_a_config_that_merely_forgets_the_provider_is_refused(self, ws):
        # the dangerous case: a deployment config that never names a provider
        # falls back to the scripted one and looks healthy while doing nothing
        cfg = _config(ws, "[limits]\nmax_turns = 3\n")
        with pytest.raises(ProviderNotPermitted, match="scripted provider"):
            Kernel(cfg)

    def test_a_config_that_declares_a_scripted_run_is_permitted(self, ws):
        cfg = _config(ws, '[provider]\nkind = "fake"\nscripted = true\n')
        assert isinstance(Kernel(cfg).provider, FakeProvider)

    def test_a_config_that_names_a_real_provider_is_never_refused(self, ws):
        cfg = _config(ws, REAL)
        assert not isinstance(Kernel(cfg).provider, FakeProvider)


class TestCommandLine:
    def test_the_cli_refuses_the_scripted_default(self, ws):
        # no config at all: the provider falls back to the scripted one
        with pytest.raises(SystemExit) as exc:
            main(["--workspace", str(ws), "run", "hello"])
        assert "scripted provider" in str(exc.value)

    def test_the_cli_refuses_a_config_that_grants_the_scripted_provider(self, ws):
        (ws / "ogedakru.toml").write_text('[provider]\nkind = "fake"\n')
        with pytest.raises(SystemExit) as exc:
            main(["--workspace", str(ws), "run", "hello"])
        assert "scripted provider" in str(exc.value)

    def test_the_cli_permits_a_scripted_provider_named_on_the_command_line(self, ws):
        # naming it on the command line IS the declaration
        assert main(["--workspace", str(ws), "--provider", "fake", "run", "hello"]) == 0


class TestNamedApiServer:
    def test_a_config_api_server_cannot_smuggle_the_scripted_provider(self, ws):
        cfg = _config(ws, REAL + '[apis.box]\nkind = "fake"\n')
        cfg.active_api = "box"
        with pytest.raises(ProviderNotPermitted, match="scripted provider"):
            Kernel(cfg)

    def test_switching_to_a_scripted_api_server_is_refused(self, ws):
        cfg = _config(ws, REAL + '[apis.box]\nkind = "fake"\n')
        kernel = Kernel(cfg)
        with pytest.raises(ProviderNotPermitted, match="scripted provider"):
            kernel.use_api("box")

    def test_a_declared_scripted_run_may_use_a_scripted_api_server(self, ws):
        cfg = _config(ws, '[provider]\nkind = "fake"\nscripted = true\n'
                           '[apis.box]\nkind = "fake"\n')
        kernel = Kernel(cfg)
        kernel.use_api("box")
        assert isinstance(kernel.provider, FakeProvider)


class TestRuntimeApiServer:
    def test_adding_a_scripted_api_server_is_refused(self, ws):
        cfg = _config(ws, REAL)
        kernel = Kernel(cfg)
        with pytest.raises(ProviderNotPermitted, match="scripted provider"):
            kernel.add_api("box", "fake", {})
        # a refusal must not leave a half-created server behind
        assert "box" not in kernel.apis


class TestInProcess:
    def test_an_in_process_config_may_use_the_scripted_provider(self, ws):
        # the caller is in this process and named the provider explicitly
        cfg = Config(workspace=str(ws), provider_kind="fake")
        assert isinstance(Kernel(cfg).provider, FakeProvider)
