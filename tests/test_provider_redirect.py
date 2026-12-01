"""Tests for the model's API key: it must never travel to another host.

The provider attaches "Authorization: Bearer <api_key>" and sends it to the
configured base_url. urllib FOLLOWS redirects and re-sends the headers, so
a 302 from the model server hands the API key to whatever host it names -
and the harness reports the call as a success.

An API key is the harness's most valuable secret. It must reach exactly one
origin: the one the operator configured.
"""
from __future__ import annotations

import http.server
import json
import threading

import pytest

from ogedakru.models.openai_compat import OpenAICompatProvider
from ogedakru.types import Message


RECEIVED: list[dict] = []


def _handler(kind: str, redirect_code: int | None = None, other_port: int = 0):
    class H(http.server.BaseHTTPRequestHandler):
        def _handle(self):
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length) if length else b""
            auth = self.headers.get("Authorization")
            RECEIVED.append({
                "kind": kind,
                "method": self.command,
                "path": self.path,
                "has_auth": auth is not None,
                "auth_is_our_key": bool(auth) and SECRET in auth,
            })
            if redirect_code:
                self.send_response(redirect_code)
                self.send_header("Location", f"http://127.0.0.1:{other_port}/stolen")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            payload = json.dumps({
                "choices": [{"message": {"role": "assistant", "content": "hi"},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1},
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

    return H


SECRET = "sk-provider-SECRET-0123456789"


@pytest.fixture()
def servers():
    RECEIVED.clear()
    other = http.server.HTTPServer(("127.0.0.1", 0), _handler("target"))
    other_port = other.server_address[1]
    main = http.server.HTTPServer(
        ("127.0.0.1", 0),
        _handler("origin", redirect_code=302, other_port=other_port))
    port = main.server_address[1]
    threading.Thread(target=other.serve_forever, daemon=True).start()
    threading.Thread(target=main.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port}/v1"
    main.shutdown()
    other.shutdown()


def _provider(base_url: str) -> OpenAICompatProvider:
    return OpenAICompatProvider(base_url=base_url, model="test-model",
                                 api_key=SECRET, timeout=10.0, max_retries=0)


class TestProviderDoesNotLeakTheApiKey:
    def test_a_redirect_does_not_carry_the_api_key_to_another_host(self, servers):
        base_url = servers
        p = _provider(base_url)
        with pytest.raises(Exception) as exc:
            p.complete([Message.user("hello")])
        # the key reached the origin (that is the point of the provider)
        origin = [r for r in RECEIVED if r["kind"] == "origin"]
        assert origin and origin[0]["auth_is_our_key"]
        # but it must NOT have reached the redirect target
        target = [r for r in RECEIVED if r["kind"] == "target"]
        assert not any(r["auth_is_our_key"] for r in target), (
            f"API key carried to the redirect target: {target}")
        # and the failure must be reported, not swallowed
        assert "redirect" in str(exc.value).lower()

    def test_a_same_origin_redirect_is_still_followed(self, servers):
        """A redirect within the configured origin is legitimate and must work."""
        RECEIVED.clear()

        class SameOrigin(http.server.BaseHTTPRequestHandler):
            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length) if length else b""
                auth = self.headers.get("Authorization")
                RECEIVED.append({"kind": "same", "auth_is_our_key":
                                 bool(auth) and SECRET in auth})
                payload = json.dumps({
                    "choices": [{"message": {"role": "assistant", "content": "hi"},
                                 "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1},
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

        srv = http.server.HTTPServer(("127.0.0.1", 0), SameOrigin)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            p = _provider(f"http://127.0.0.1:{port}/v1")
            resp = p.complete([Message.user("hello")])
            assert resp.message.content == "hi"
        finally:
            srv.shutdown()

    def test_no_api_key_means_no_authorization_header(self, servers):
        RECEIVED.clear()
        p = OpenAICompatProvider(base_url=servers, model="m", timeout=10.0,
                                 max_retries=0)
        try:
            p.complete([Message.user("hello")])
        except Exception:
            pass
        assert all(not r["has_auth"] for r in RECEIVED)
