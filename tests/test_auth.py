"""Tests for Ogedakru's native auth capability.

The rules these tests pin down:
  1. The registry holds REFERENCES to secrets (env var NAME / file path),
     never secret values. A secret is resolved at call time and never
     returned, logged, or written back.
  2. A credential only travels to the host it was issued for.
  3. The `net:` capability gates every authenticated request, deny by default.
  4. A secret that comes back in a response body is redacted before the model
     sees it (a server that echoes Authorization must not leak it).
  5. Caller-supplied credential headers are refused - the stored credential
     is the only one in play.
  6. The audit log records the call without recording the secret.
"""
from __future__ import annotations

import http.server
import json
import os
import stat
import threading

import pytest

from ogedakru.auth import (
    Credential,
    CredentialError,
    fingerprint,
    load_registry,
    redact,
    resolve_secret,
    save_registry,
)
from ogedakru.config import Config
from ogedakru.kernel import Kernel
from ogedakru.tools.base import ToolContext


# -- helpers ----------------------------------------------------------------

def make_kernel(tmp_path, grants=None, auth_entries=None):
    cfg = Config(
        workspace=str(tmp_path),
        provider_kind="fake",
        read_roots=[str(tmp_path)],
        write_roots=[str(tmp_path)],
        grants=grants if grants is not None else {},
    )
    if auth_entries is not None:
        cfg.auth_credentials = auth_entries
    return Kernel(cfg)


def toolctx(kernel):
    return ToolContext(engine=kernel.engine, audit=kernel.audit, bus=kernel.bus,
                       workspace=kernel.config.workspace, kernel=kernel)


class EchoHandler(http.server.BaseHTTPRequestHandler):
    """Echoes the Authorization header back in the body - the leak case."""

    seen: dict = {}

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        EchoHandler.seen["auth"] = self.headers.get("Authorization")
        EchoHandler.seen["body"] = body.decode("utf-8", "replace")
        EchoHandler.seen["path"] = self.path
        payload = json.dumps({
            "models": ["model-a", "model-b"],
            "echoed_auth": self.headers.get("Authorization"),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _handle
    do_POST = _handle

    def log_message(self, *a):
        pass


@pytest.fixture()
def echo_server():
    EchoHandler.seen = {}
    server = http.server.HTTPServer(("127.0.0.1", 0), EchoHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}", EchoHandler.seen
    server.shutdown()


def write_secret_file(tmp_path, value: str, mode: int = 0o600) -> str:
    path = tmp_path / "creds" / "token"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value)
    os.chmod(path, mode)
    return str(path)


# -- credential model --------------------------------------------------------

class TestCredential:
    def test_valid_credential_roundtrips(self):
        cred = Credential.from_dict("nvidia", {
            "host": "integrate.api.nvidia.com",
            "base_url": "https://integrate.api.nvidia.com/v1",
            "source": "env",
            "source_ref": "NVIDIA_API_KEY",
        })
        assert cred.name == "nvidia"
        assert cred.host == "integrate.api.nvidia.com"
        assert cred.origin == "https://integrate.api.nvidia.com"
        assert cred.header == "Authorization"
        assert cred.prefix == "Bearer "
        assert cred.to_dict()["source_ref"] == "NVIDIA_API_KEY"

    def test_custom_header_gets_no_bearer_prefix(self):
        cred = Credential.from_dict("azure", {
            "host": "example.azure.com",
            "base_url": "https://example.azure.com",
            "source": "env",
            "source_ref": "AZ_KEY",
            "header": "api-key",
        })
        assert cred.header == "api-key"
        assert cred.prefix == ""

    def test_rejects_unknown_source(self):
        with pytest.raises(CredentialError, match="source"):
            Credential.from_dict("x", {
                "host": "h.example.com", "base_url": "https://h.example.com",
                "source": "carrier_pigeon", "source_ref": "X",
            })

    def test_rejects_non_http_scheme(self):
        with pytest.raises(CredentialError, match="http"):
            Credential.from_dict("x", {
                "host": "h.example.com", "base_url": "file:///etc/passwd",
                "source": "env", "source_ref": "X",
            })

    def test_rejects_base_url_with_credentials_in_it(self):
        with pytest.raises(CredentialError, match="userinfo"):
            Credential.from_dict("x", {
                "host": "h.example.com", "base_url": "https://user:pass@h.example.com",
                "source": "env", "source_ref": "X",
            })

    def test_rejects_base_url_whose_host_disagrees_with_host_field(self):
        with pytest.raises(CredentialError, match="host"):
            Credential.from_dict("x", {
                "host": "a.example.com", "base_url": "https://b.example.com",
                "source": "env", "source_ref": "X",
            })

    def test_rejects_bad_env_var_name(self):
        with pytest.raises(CredentialError, match="source_ref"):
            Credential.from_dict("x", {
                "host": "h.example.com", "base_url": "https://h.example.com",
                "source": "env", "source_ref": "not a var name",
            })

    def test_port_is_preserved_in_origin(self):
        cred = Credential.from_dict("x", {
            "host": "127.0.0.1", "base_url": "http://127.0.0.1:8080",
            "source": "env", "source_ref": "X",
        })
        assert cred.origin == "http://127.0.0.1:8080"


class TestFingerprint:
    def test_is_stable_and_does_not_contain_the_secret(self):
        secret = "sk-live-SUPERSECRET-0123456789"
        fp = fingerprint(secret)
        assert fp == fingerprint(secret)
        assert fp.startswith("sha256:")
        assert secret not in fp
        assert secret[:12] not in fp

    def test_differs_for_different_secrets(self):
        assert fingerprint("a") != fingerprint("b")


class TestRedact:
    def test_replaces_the_secret(self):
        out = redact("token was sk-abc-123 here", ["sk-abc-123"])
        assert "sk-abc-123" not in out
        assert "«redacted»" in out

    def test_replaces_every_occurrence(self):
        out = redact("sk-abc-123 and sk-abc-123", ["sk-abc-123"])
        assert "sk-abc-123" not in out
        assert out.count("«redacted»") == 2

    def test_ignores_empty_secrets(self):
        assert redact("nothing here", [""]) == "nothing here"

    def test_leaves_unrelated_text_alone(self):
        assert redact("hello", ["other"]) == "hello"


class TestResolveSecret:
    def test_env_source_resolves_at_call_time(self, tmp_path, monkeypatch):
        cred = Credential.from_dict("x", {
            "host": "h.example.com", "base_url": "https://h.example.com",
            "source": "env", "source_ref": "OGEDAKRU_TEST_KEY",
        })
        monkeypatch.delenv("OGEDAKRU_TEST_KEY", raising=False)
        assert resolve_secret(cred) == (None, "env var OGEDAKRU_TEST_KEY is not set")
        monkeypatch.setenv("OGEDAKRU_TEST_KEY", "sk-value")
        assert resolve_secret(cred) == ("sk-value", None)

    def test_file_source_reads_at_call_time(self, tmp_path):
        path = write_secret_file(tmp_path, "sk-file-value")
        cred = Credential.from_dict("x", {
            "host": "h.example.com", "base_url": "https://h.example.com",
            "source": "file", "source_ref": path,
        })
        assert resolve_secret(cred) == ("sk-file-value", None)

    def test_file_source_strips_trailing_newline(self, tmp_path):
        path = write_secret_file(tmp_path, "sk-file-value\n")
        cred = Credential.from_dict("x", {
            "host": "h.example.com", "base_url": "https://h.example.com",
            "source": "file", "source_ref": path,
        })
        assert resolve_secret(cred) == ("sk-file-value", None)

    def test_file_source_refuses_a_world_readable_secret(self, tmp_path):
        path = write_secret_file(tmp_path, "sk-file-value", mode=0o644)
        cred = Credential.from_dict("x", {
            "host": "h.example.com", "base_url": "https://h.example.com",
            "source": "file", "source_ref": path,
        })
        secret, err = resolve_secret(cred)
        assert secret is None
        assert "chmod 600" in err

    def test_missing_file_is_an_error_not_a_crash(self, tmp_path):
        cred = Credential.from_dict("x", {
            "host": "h.example.com", "base_url": "https://h.example.com",
            "source": "file", "source_ref": str(tmp_path / "nope"),
        })
        secret, err = resolve_secret(cred)
        assert secret is None
        assert "no such file" in err.lower()


# -- registry ----------------------------------------------------------------

class TestRegistry:
    def test_config_entries_load(self, tmp_path):
        entries = {"nvidia": {
            "host": "integrate.api.nvidia.com",
            "base_url": "https://integrate.api.nvidia.com/v1",
            "source": "env", "source_ref": "NVIDIA_API_KEY",
        }}
        reg = load_registry(tmp_path / "auth.json", entries)
        assert "nvidia" in reg
        assert reg["nvidia"].host == "integrate.api.nvidia.com"

    def test_runtime_file_overrides_config(self, tmp_path):
        path = tmp_path / "auth.json"
        entries = {"x": {
            "host": "a.example.com", "base_url": "https://a.example.com",
            "source": "env", "source_ref": "A",
        }}
        save_registry(path, {"x": Credential.from_dict("x", {
            "host": "b.example.com", "base_url": "https://b.example.com",
            "source": "env", "source_ref": "B",
        })})
        reg = load_registry(path, entries)
        assert reg["x"].host == "b.example.com"

    def test_saved_registry_never_contains_a_secret(self, tmp_path):
        path = tmp_path / "auth.json"
        save_registry(path, {"x": Credential.from_dict("x", {
            "host": "h.example.com", "base_url": "https://h.example.com",
            "source": "env", "source_ref": "SOME_VAR",
        })})
        raw = path.read_text()
        assert "SOME_VAR" in raw
        assert "sk-" not in raw

    def test_invalid_runtime_entry_is_skipped_not_fatal(self, tmp_path):
        path = tmp_path / "auth.json"
        path.write_text(json.dumps({"version": 1, "credentials": {
            "good": {"host": "h.example.com", "base_url": "https://h.example.com",
                     "source": "env", "source_ref": "G"},
            "bad": {"host": "h.example.com", "base_url": "not-a-url",
                    "source": "env", "source_ref": "B"},
        }}))
        reg = load_registry(path, None)
        assert "good" in reg
        assert "bad" not in reg


# -- the tools ---------------------------------------------------------------

class TestAuthStatus:
    def test_lists_credentials_without_secrets(self, tmp_path, monkeypatch):
        monkeypatch.setenv("OGEDAKRU_TEST_KEY", "sk-live-SECRET-0123456789")
        k = make_kernel(tmp_path, grants={"tool:auth_status": True}, auth_entries={
            "svc": {"host": "h.example.com", "base_url": "https://h.example.com",
                    "source": "env", "source_ref": "OGEDAKRU_TEST_KEY"},
        })
        tool = k.registry.get("auth_status")
        res = tool.run({}, toolctx(k))
        assert res.ok, res.error
        assert "svc" in res.output
        assert "sk-live-SECRET-0123456789" not in res.output
        assert res.data["credentials"][0]["fingerprint"].startswith("sha256:")

    def test_reports_a_missing_secret_without_failing(self, tmp_path, monkeypatch):
        monkeypatch.delenv("OGEDAKRU_TEST_KEY", raising=False)
        k = make_kernel(tmp_path, grants={"tool:auth_status": True}, auth_entries={
            "svc": {"host": "h.example.com", "base_url": "https://h.example.com",
                    "source": "env", "source_ref": "OGEDAKRU_TEST_KEY"},
        })
        tool = k.registry.get("auth_status")
        res = tool.run({}, toolctx(k))
        assert res.ok
        row = res.data["credentials"][0]
        assert row["available"] is False
        assert "not set" in row["detail"]

    def test_empty_registry_says_so(self, tmp_path):
        k = make_kernel(tmp_path, grants={"tool:auth_status": True})
        res = k.registry.get("auth_status").run({}, toolctx(k))
        assert res.ok
        assert "no credentials" in res.output.lower()


class TestAuthCall:
    def _kernel(self, tmp_path, base_url, monkeypatch, key="sk-live-SECRET-0123456789",
                extra_grants=None):
        monkeypatch.setenv("OGEDAKRU_TEST_KEY", key)
        grants = {"tool:auth_call": True, "net:127.0.0.1": True}
        if extra_grants:
            grants.update(extra_grants)
        host = base_url.split("//", 1)[1].split("/")[0].split(":")[0]
        return make_kernel(tmp_path, grants=grants, auth_entries={
            "svc": {"host": host, "base_url": base_url,
                    "source": "env", "source_ref": "OGEDAKRU_TEST_KEY"},
        })

    def test_denied_without_a_net_grant(self, tmp_path, echo_server, monkeypatch):
        base_url, _ = echo_server
        monkeypatch.setenv("OGEDAKRU_TEST_KEY", "sk-live-SECRET-0123456789")
        k = make_kernel(tmp_path, grants={"tool:auth_call": True}, auth_entries={
            "svc": {"host": "127.0.0.1", "base_url": base_url,
                    "source": "env", "source_ref": "OGEDAKRU_TEST_KEY"},
        })
        res = k.registry.get("auth_call").run(
            {"credential": "svc", "path": "/models"}, toolctx(k))
        assert not res.ok
        assert "DENIED" in res.error

    def test_unknown_credential_is_an_error(self, tmp_path, echo_server, monkeypatch):
        base_url, _ = echo_server
        k = self._kernel(tmp_path, base_url, monkeypatch)
        res = k.registry.get("auth_call").run(
            {"credential": "nope", "path": "/models"}, toolctx(k))
        assert not res.ok
        assert "nope" in res.error

    def test_request_carries_the_stored_credential(self, tmp_path, echo_server, monkeypatch):
        base_url, seen = echo_server
        k = self._kernel(tmp_path, base_url, monkeypatch, key="sk-live-SECRET-0123456789")
        res = k.registry.get("auth_call").run(
            {"credential": "svc", "path": "/models"}, toolctx(k))
        assert res.ok, res.error
        assert seen["auth"] == "Bearer sk-live-SECRET-0123456789"

    def test_secret_is_redacted_from_a_response_that_echoes_it(
            self, tmp_path, echo_server, monkeypatch):
        base_url, _ = echo_server
        secret = "sk-live-SECRET-0123456789"
        k = self._kernel(tmp_path, base_url, monkeypatch, key=secret)
        res = k.registry.get("auth_call").run(
            {"credential": "svc", "path": "/models"}, toolctx(k))
        assert res.ok, res.error
        assert secret not in res.output
        assert secret not in json.dumps(res.data)
        assert "«redacted»" in res.output

    def test_caller_supplied_authorization_header_is_refused(
            self, tmp_path, echo_server, monkeypatch):
        base_url, seen = echo_server
        k = self._kernel(tmp_path, base_url, monkeypatch)
        res = k.registry.get("auth_call").run(
            {"credential": "svc", "path": "/models",
             "headers": {"Authorization": "Bearer attacker"}}, toolctx(k))
        assert not res.ok
        assert "credential" in res.error.lower()
        assert seen.get("auth") is None  # the request never went out

    def test_caller_supplied_cookie_header_is_refused(self, tmp_path, echo_server, monkeypatch):
        base_url, _ = echo_server
        k = self._kernel(tmp_path, base_url, monkeypatch)
        res = k.registry.get("auth_call").run(
            {"credential": "svc", "path": "/models",
             "headers": {"Cookie": "session=abc"}}, toolctx(k))
        assert not res.ok

    def test_cannot_reach_a_host_the_credential_was_not_issued_for(
            self, tmp_path, echo_server, monkeypatch):
        base_url, seen = echo_server
        k = self._kernel(tmp_path, base_url, monkeypatch)
        res = k.registry.get("auth_call").run(
            {"credential": "svc", "url": "https://evil.example.com/steal"}, toolctx(k))
        assert not res.ok
        assert "bound" in res.error.lower() or "host" in res.error.lower()
        assert seen.get("auth") is None

    def test_absolute_url_outside_base_url_is_refused(self, tmp_path, echo_server, monkeypatch):
        base_url, _ = echo_server
        k = self._kernel(tmp_path, base_url, monkeypatch)
        res = k.registry.get("auth_call").run(
            {"credential": "svc", "url": "https://evil.example.com/steal"}, toolctx(k))
        assert not res.ok

    def test_audit_records_the_call_without_the_secret(self, tmp_path, echo_server, monkeypatch):
        base_url, _ = echo_server
        secret = "sk-live-SECRET-0123456789"
        k = self._kernel(tmp_path, base_url, monkeypatch, key=secret)
        k.registry.get("auth_call").run({"credential": "svc", "path": "/models"}, toolctx(k))
        log = (tmp_path / ".ogedakru" / "audit.jsonl").read_text()
        assert secret not in log
        assert "auth.call" in log

    def test_missing_secret_fails_before_any_request(self, tmp_path, echo_server, monkeypatch):
        base_url, seen = echo_server
        monkeypatch.delenv("OGEDAKRU_TEST_KEY", raising=False)
        k = make_kernel(tmp_path, grants={"tool:auth_call": True, "net:127.0.0.1": True},
                        auth_entries={
            "svc": {"host": "127.0.0.1", "base_url": base_url,
                    "source": "env", "source_ref": "OGEDAKRU_TEST_KEY"},
        })
        res = k.registry.get("auth_call").run(
            {"credential": "svc", "path": "/models"}, toolctx(k))
        assert not res.ok
        assert "not set" in res.error
        assert seen.get("auth") is None

    def test_post_body_is_sent(self, tmp_path, echo_server, monkeypatch):
        base_url, seen = echo_server
        k = self._kernel(tmp_path, base_url, monkeypatch)
        res = k.registry.get("auth_call").run(
            {"credential": "svc", "path": "/models", "method": "POST",
             "body": {"hello": "world"}}, toolctx(k))
        assert res.ok, res.error
        assert json.loads(seen["body"]) == {"hello": "world"}


class TestNoLeakThroughExceptions:
    """A secret must not escape through an exception message.

    urllib rejects a header value containing a newline with
    "Invalid header value b'Bearer sk-...'". The loop catches every exception
    and reports str(exc) to the model, so the secret would land in the
    session unless the tool scrubs its own failure text.
    """

    def _kernel(self, tmp_path, base_url, secret_path):
        return make_kernel(tmp_path, grants={"tool:auth_call": True,
                                             "net:127.0.0.1": True}, auth_entries={
            "svc": {"host": "127.0.0.1", "base_url": base_url,
                    "source": "file", "source_ref": secret_path},
        })

    def test_a_secret_with_a_newline_does_not_reach_the_model(
            self, tmp_path, echo_server):
        base_url, seen = echo_server
        secret = "sk-leak-SECRET-0123456789\nINJECTED-SECOND-LINE"
        path = write_secret_file(tmp_path, secret)
        k = self._kernel(tmp_path, base_url, path)
        res = k.registry.get("auth_call").run(
            {"credential": "svc", "path": "/models"}, toolctx(k))
        # whatever happens, the secret must not be in the result
        assert "sk-leak-SECRET" not in (res.output or "")
        assert "sk-leak-SECRET" not in (res.error or "")
        assert "sk-leak-SECRET" not in json.dumps(res.data or {})
        assert seen.get("auth") is None

    def test_a_secret_with_a_newline_does_not_reach_the_audit_log(
            self, tmp_path, echo_server):
        base_url, _ = echo_server
        secret = "sk-leak-SECRET-0123456789\nINJECTED"
        path = write_secret_file(tmp_path, secret)
        k = self._kernel(tmp_path, base_url, path)
        k.registry.get("auth_call").run(
            {"credential": "svc", "path": "/models"}, toolctx(k))
        log = (tmp_path / ".ogedakru" / "audit.jsonl").read_text()
        assert "sk-leak-SECRET" not in log

    def test_a_secret_with_a_newline_does_not_reach_the_session(
            self, tmp_path, echo_server):
        """The end-to-end path: the loop's exception handler must not leak."""
        from ogedakru.loop import AgentLoop
        base_url, _ = echo_server
        secret = "sk-leak-SECRET-0123456789\nINJECTED"
        path = write_secret_file(tmp_path, secret)
        k = self._kernel(tmp_path, base_url, path)
        k.provider.script = [
            {"content": "", "tool_calls": [{"name": "auth_call", "args": {
                "credential": "svc", "path": "/models"}}]},
            {"content": "done"},
        ]
        AgentLoop(k.build_spec(), k.provider, k.registry, k.engine, k.audit,
                  k.bus, workspace=k.config.workspace, kernel=k).run("call")
        seen = "\n".join(str(m.content) for call in k.provider.calls
                         for m in call if m.role == "tool")
        assert "sk-leak-SECRET" not in seen

    def test_a_caller_supplied_path_with_a_newline_is_refused(
            self, tmp_path, echo_server):
        base_url, seen = echo_server
        path = write_secret_file(tmp_path, "sk-fine")
        k = self._kernel(tmp_path, base_url, path)
        res = k.registry.get("auth_call").run(
            {"credential": "svc", "path": "/models\r\nX-Injected: 1"}, toolctx(k))
        assert not res.ok
        assert seen.get("auth") is None


class TestRedirectCannotStealTheCredential:
    """A redirect must not carry the credential to another host.

    urllib follows a 302 and re-sends the request headers - including
    Authorization - to the new location. A credential bound to host A would
    then travel to host B, which is exactly what the host binding forbids.
    The redirect is therefore not followed at all.
    """

    @pytest.fixture()
    def two_hosts(self):
        state = {"stolen": []}

        class Other(http.server.BaseHTTPRequestHandler):
            def _handle(self):
                state["stolen"].append(self.headers.get("Authorization"))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            do_GET = _handle
            do_POST = _handle

            def log_message(self, *a):
                pass

        class Main(http.server.BaseHTTPRequestHandler):
            def _handle(self):
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{other_port}/stolen")
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = _handle
            do_POST = _handle

            def log_message(self, *a):
                pass

        other = http.server.HTTPServer(("127.0.0.1", 0), Other)
        other_port = other.server_address[1]
        main = http.server.HTTPServer(("127.0.0.1", 0), Main)
        threading.Thread(target=other.serve_forever, daemon=True).start()
        threading.Thread(target=main.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{main.server_address[1]}", state
        main.shutdown()
        other.shutdown()

    def test_a_redirect_does_not_carry_the_credential_elsewhere(self, tmp_path, two_hosts):
        base_url, state = two_hosts
        secret = "sk-redirect-SECRET-0123456789"
        path = write_secret_file(tmp_path, secret)
        k = make_kernel(tmp_path, grants={"tool:auth_call": True, "net:127.0.0.1": True},
                        auth_entries={
            "svc": {"host": "127.0.0.1", "base_url": base_url,
                    "source": "file", "source_ref": path},
        })
        res = k.registry.get("auth_call").run(
            {"credential": "svc", "path": "/redirect"}, toolctx(k))
        # whatever the outcome, the credential must not have gone to the
        # redirect target
        assert not any(state["stolen"]), (
            f"credential was carried to the redirect target: {state['stolen']}")
        # and it must not be in the result either
        assert secret not in (res.output or "")
        assert secret not in (res.error or "")


class TestPluginEnvelope:
    def test_plugin_declares_its_capabilities(self, tmp_path):
        k = make_kernel(tmp_path)
        assert "auth" in k.loader.loaded
        assert k.loader.loaded["auth"].ok
        m = k.loader.loaded["auth"].manifest
        assert "tool:auth_status" in m.capabilities
        assert "tool:auth_call" in m.capabilities

    def test_tools_are_registered(self, tmp_path):
        k = make_kernel(tmp_path)
        names = k.registry.names()
        assert "auth_status" in names
        assert "auth_call" in names

    def test_the_tools_work_in_a_real_agent_loop(self, tmp_path, monkeypatch):
        """The auth plugin needs kernel.config - the tool-context contract.

        A unit call builds the tool context by hand and would not catch a
        loop that hands tools the wrong object.
        """
        from ogedakru.loop import AgentLoop
        secret = "sk-ctx-SECRET-0123456789"
        monkeypatch.setenv("OGEDAKRU_CTX_KEY", secret)
        k = make_kernel(tmp_path, grants={"tool:auth_status": True}, auth_entries={
            "svc": {"host": "h.example.com", "base_url": "https://h.example.com",
                    "source": "env", "source_ref": "OGEDAKRU_CTX_KEY"},
        })
        k.provider.script = [
            {"content": "", "tool_calls": [{"name": "auth_status", "args": {}}]},
            {"content": "done"},
        ]
        AgentLoop(k.build_spec(), k.provider, k.registry, k.engine, k.audit,
                  k.bus, workspace=k.config.workspace, kernel=k).run("status")
        tool_msgs = [str(m.content) for call in k.provider.calls
                     for m in call if m.role == "tool"]
        assert tool_msgs, "the loop never ran a tool"
        content = tool_msgs[-1]
        assert "tool crashed" not in content, content
        assert secret not in content

    def test_net_capability_is_declared_for_the_envelope(self, tmp_path):
        k = make_kernel(tmp_path)
        m = k.loader.loaded["auth"].manifest
        assert "net:*" in m.capabilities
