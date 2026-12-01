from ogedakru.sessions.store import Session, SessionStore, record_to_message
from ogedakru.types import Message, ToolCall


class TestSession:
    def test_append_and_load_roundtrip(self, tmp_path):
        path = str(tmp_path / "sess.jsonl")
        s = Session(path, "test-1")
        s.append_message(Message.user("hello"))
        s.append_message(Message.assistant("hi", tool_calls=[ToolCall("c1", "fs_read", {"a": 1})]))
        s.append_message(Message.tool_result("c1", "fs_read", "fenced"))
        s2 = Session.load(path)
        msgs = s2.messages()
        assert [m.role for m in msgs] == ["user", "assistant", "tool"]
        assert msgs[1].tool_calls[0].name == "fs_read"
        assert msgs[1].tool_calls[0].arguments == {"a": 1}
        assert msgs[2].meta["untrusted"] is True

    def test_state_persists(self, tmp_path):
        path = str(tmp_path / "sess.jsonl")
        s = Session(path, "test-2")
        s.set_state("todo", [{"text": "x", "status": "todo"}])
        s2 = Session.load(path)
        assert s2.state["todo"][0]["text"] == "x"

    def test_records_have_ts(self, tmp_path):
        path = str(tmp_path / "sess.jsonl")
        s = Session(path, "test-3")
        s.append({"type": "note", "text": "hi"})
        assert s.records[0]["ts"] > 0


class TestStore:
    def test_new_list_load(self, tmp_path):
        store = SessionStore(str(tmp_path / "sessions"))
        s1 = store.new()
        assert store.list() == [s1.id]
        loaded = store.load(s1.id)
        assert loaded.records[0]["type"] == "session_open"
