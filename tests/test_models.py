import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from ogedakru.models.base import ModelError
from ogedakru.models.fake import FakeProvider
from ogedakru.models.openai_compat import OpenAICompatProvider
from ogedakru.types import Message, ToolCall, Usage


class TestMessages:
    def test_wire_roundtrip_with_tool_calls(self):
        m = Message.assistant("thinking", tool_calls=[ToolCall("c1", "fs_read", {"path": "/x"})])
        w = m.to_wire()
        assert w["tool_calls"][0]["function"]["arguments"] == '{"path": "/x"}'
        back = Message.from_wire(w)
        assert back.tool_calls[0].name == "fs_read"
        assert back.tool_calls[0].arguments == {"path": "/x"}

    def test_invalid_json_args_become_raw(self):
        m = Message.from_wire({
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "c1", "function": {"name": "shell", "arguments": "{oops"}}],
        })
        assert m.tool_calls[0].arguments == {"_raw": "{oops"}

    def test_tool_result_meta(self):
        m = Message.tool_result("c1", "fs_read", "data")
        assert m.meta["untrusted"] and m.meta["source"] == "tool:fs_read"


class TestFakeProvider:
    def test_script_replay_in_order(self):
        p = FakeProvider([
            {"content": "", "tool_calls": [{"name": "fs_read", "args": {"path": "a"}}]},
            {"content": "done"},
        ])
        r1 = p.complete([Message.user("hi")])
        assert r1.message.tool_calls[0].name == "fs_read"
        r2 = p.complete([Message.user("hi")])
        assert r2.message.content == "done"
        assert len(p.calls) == 2

    def test_repeats_last_when_dry(self):
        p = FakeProvider([{"content": "end"}])
        for _ in range(3):
            assert p.complete([]).message.content == "end"

    def test_embed_deterministic_and_normalized(self):
        p = FakeProvider([])
        a = p.embed(["hello world", "hello world"])
        assert a[0] == a[1]
        assert len(a[0]) == 64
        assert abs(sum(x * x for x in a[0]) - 1.0) < 1e-3

    def test_embed_similarity_ordering(self):
        p = FakeProvider([])
        v1, v2, v3 = p.embed(["release the kites", "kites the release",
                              "zzz qqq www"])
        cos12 = sum(x * y for x, y in zip(v1, v2))
        cos13 = sum(x * y for x, y in zip(v1, v3))
        assert cos12 > cos13


class TestOpenAICompat:
    def _server(self, responses):
        hits = {"n": 0}

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                hits["n"] += 1
                # drain the request body: closing with unread inbound data
                # makes the kernel send RST, which races the response bytes
                length = int(self.headers.get("Content-Length", 0) or 0)
                if length:
                    self.rfile.read(length)
                if hits["n"] <= len(responses):
                    status, body = responses[hits["n"] - 1]
                else:
                    status, body = 200, responses[-1][1]
                payload = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        # wait until the socket actually accepts, to avoid startup races
        import socket, time
        port = srv.server_address[1]
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.02)
        return srv, hits

    def _ok_body(self):
        return {
            "choices": [{
                "message": {"role": "assistant", "content": "hello there"},
                "finish_reason": "stop",
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        }

    def test_happy_path(self):
        srv, hits = self._server([(200, self._ok_body())])
        try:
            p = OpenAICompatProvider(f"http://127.0.0.1:{srv.server_port}", "m", max_retries=0)
            r = p.complete([Message.user("hi")])
            assert r.message.content == "hello there"
            assert r.usage == Usage(10, 5) and r.usage.total_tokens == 15
            assert hits["n"] == 1
        finally:
            srv.shutdown()
            srv.server_close()

    def test_retries_on_500_then_succeeds(self):
        srv, hits = self._server([(500, {"error": "boom"}), (200, self._ok_body())])
        try:
            p = OpenAICompatProvider(f"http://127.0.0.1:{srv.server_port}", "m", backoff=0.01)
            r = p.complete([Message.user("hi")])
            assert r.message.content == "hello there"
            assert hits["n"] == 2
        finally:
            srv.shutdown()
            srv.server_close()

    def test_4xx_not_retried(self):
        srv, hits = self._server([(401, {"error": "bad key"})])
        try:
            p = OpenAICompatProvider(f"http://127.0.0.1:{srv.server_port}", "m", max_retries=2, backoff=0.01)
            with pytest.raises(ModelError, match="HTTP 401"):
                p.complete([Message.user("hi")])
            assert hits["n"] == 1
        finally:
            srv.shutdown()
            srv.server_close()

    def test_malformed_response(self):
        srv, _ = self._server([(200, {"nope": True})])
        try:
            p = OpenAICompatProvider(f"http://127.0.0.1:{srv.server_port}", "m", max_retries=0)
            with pytest.raises(ModelError, match="malformed"):
                p.complete([Message.user("hi")])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_api_key_from_env(self, monkeypatch):
        monkeypatch.setenv("TEST_KEY_ENV", "abc123")
        p = OpenAICompatProvider.from_config({
            "base_url": "http://x", "model": "m", "api_key_env": "TEST_KEY_ENV",
        })
        assert p.api_key == "abc123"

    # -- embeddings ---------------------------------------------------------
    def test_embed_parses_and_sorts_by_index(self):
        body = {"data": [{"index": 1, "embedding": [0.2, 0.0]},
                         {"index": 0, "embedding": [0.1, 0.0]}]}
        srv, hits = self._server([(200, body)])
        try:
            p = OpenAICompatProvider(f"http://127.0.0.1:{srv.server_port}", "m",
                                     max_retries=0)
            vecs = p.embed(["a", "b"])
            assert vecs == [[0.1, 0.0], [0.2, 0.0]]
            assert hits["n"] == 1
        finally:
            srv.shutdown()
            srv.server_close()

    def test_embed_empty_list(self):
        p = OpenAICompatProvider("http://x", "m", max_retries=0)
        assert p.embed([]) == []

    def test_embed_model_override(self):
        p = OpenAICompatProvider("http://x", "chat-m", embed_model="nomic-embed-text")
        assert p.embed_model == "nomic-embed-text"

    def test_embed_malformed_response(self):
        srv, _ = self._server([(200, {"nope": True})])
        try:
            p = OpenAICompatProvider(f"http://127.0.0.1:{srv.server_port}", "m",
                                     max_retries=0)
            with pytest.raises(ModelError, match="embeddings"):
                p.embed(["a"])
        finally:
            srv.shutdown()
            srv.server_close()
