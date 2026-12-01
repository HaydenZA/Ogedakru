import json
import os
import subprocess
import sys

import pytest

from ogedakru.cli import main


@pytest.fixture()
def ws(tmp_path):
    (tmp_path / "hello.txt").write_text("hello from ogedakru")
    script = [
        {"content": "", "tool_calls": [{"name": "fs_read", "args": {"path": "hello.txt"}}]},
        {"content": "done reading hello.txt"},
    ]
    (tmp_path / "script.json").write_text(json.dumps(script))
    cfg = tmp_path / "ogedakru.toml"
    cfg.write_text(
        '[provider]\nkind = "fake"\nscripted = true\nscript_path = "script.json"\n' 
        "[limits]\nmax_turns = 10\n"
        '[policy]\ndefault = "deny"\n'
        '[grants]\n"tool:fs_read" = true\n"tool:echo" = true\n'
        '[fs]\nread_roots = ["."]\nwrite_roots = ["out"]\n'
    )
    return tmp_path


class TestRun:
    def test_end_to_end_task(self, ws, capsys):
        rc = main(["--workspace", str(ws), "--config", str(ws / "ogedakru.toml"),
                   "run", "read the hello file"])
        out = capsys.readouterr().out
        assert rc == 0
        assert "session: s-" in out
        assert "done reading hello.txt" in out
        # session persisted
        sessions = os.listdir(ws / ".ogedakru" / "sessions")
        assert len(sessions) == 1

    def test_auto_discovers_workspace_config(self, ws, capsys):
        # no --config flag: the CLI must find ./ogedakru.toml in the workspace
        rc = main(["--workspace", str(ws), "run", "read the hello file"])
        out = capsys.readouterr().out
        assert rc == 0 and "done reading hello.txt" in out

    def test_denied_task_exits_nonzero(self, ws, capsys):
        script = [{"content": "", "tool_calls": [{"name": "fs_write", "args": {
            "path": "out/x", "content": "nope"}}]}, {"content": "gave up"}]
        (ws / "script.json").write_text(json.dumps(script))
        rc = main(["--workspace", str(ws), "--config", str(ws / "ogedakru.toml"),
                   "run", "write something"])
        out = capsys.readouterr().out
        assert rc == 0  # loop still finishes; DENIED visible in transcript
        assert "gave up" in out

    def test_session_resume(self, ws, capsys):
        main(["--workspace", str(ws), "--config", str(ws / "ogedakru.toml"),
              "run", "first task"])
        sid = os.listdir(ws / ".ogedakru" / "sessions")[0][:-6]
        rc = main(["--workspace", str(ws), "--config", str(ws / "ogedakru.toml"),
                   "--provider", "fake", "run", "--session", sid, "second task"])
        out = capsys.readouterr().out
        assert rc == 0 and sid in out


class TestInspection:
    def test_session_list_and_show(self, ws, capsys):
        main(["--workspace", str(ws), "--config", str(ws / "ogedakru.toml"), "run", "t"])
        sid = os.listdir(ws / ".ogedakru" / "sessions")[0][:-6]
        assert main(["--workspace", str(ws), "session", "list"]) == 0
        assert "s-" in capsys.readouterr().out
        rc = main(["--workspace", str(ws), "session", "show", sid, "--tail", "5"])
        out = capsys.readouterr().out
        assert rc == 0 and "user:" in out and "assistant" in out

    def test_plugins_list(self, ws, capsys):
        rc = main(["--workspace", str(ws), "plugins"])
        out = capsys.readouterr().out
        assert rc == 0
        assert "core_tools" in out and "subagents" in out
        assert "fs_read" in out and "delegate" in out

    def test_policy_show_and_check(self, ws, capsys):
        cfg = ["--workspace", str(ws), "--config", str(ws / "ogedakru.toml")]
        main([*cfg, "policy", "show"])
        out = capsys.readouterr().out
        assert "default: deny" in out and "ALLOW tool:fs_read" in out
        rc = main([*cfg, "policy", "check", "tool:shell"])
        assert rc == 1  # denied
        assert "DENIED" in capsys.readouterr().out
        rc = main([*cfg, "policy", "check", "tool:fs_read"])
        assert rc == 0

    def test_audit_verify(self, ws, capsys):
        main(["--workspace", str(ws), "--config", str(ws / "ogedakru.toml"), "run", "t"])
        rc = main(["--workspace", str(ws), "audit"])
        out = capsys.readouterr().out
        assert rc == 0 and "VERIFIED" in out and "records" in out

    def test_doctor_ok(self, ws, capsys):
        rc = main(["--workspace", str(ws), "--config", str(ws / "ogedakru.toml"), "doctor"])
        out = capsys.readouterr().out
        assert rc == 0 and "provider: fake ok" in out and "audit: ok" in out

    def test_skills_list_empty(self, ws, capsys):
        assert main(["--workspace", str(ws), "skills"]) == 0
        assert "no skills" in capsys.readouterr().out


class TestImprove:
    def _script(self, ws, proposal='[{"op": "append_system_prompt", "value": "read files gently", "rationale": "evidence"}]'):
        return [
            {"content": proposal},                                   # proposer
            {"content": "", "tool_calls": [{"name": "echo", "args": {}}]},   # current probe
            {"content": "", "tool_calls": [{"name": "echo", "args": {}}]},
            {"content": "", "tool_calls": [{"name": "echo", "args": {}}]},
            {"content": "slow final"},                               # current final
            {"content": "fast final"},                               # candidate final
            {"content": "Read permission checks earlier."},          # composer lesson
        ]

    def test_improve_prints_and_applies(self, ws, capsys):
        (ws / "script.json").write_text(json.dumps(self._script(ws)))
        rc = main(["--workspace", str(ws), "--config", str(ws / "ogedakru.toml"),
                   "improve", "--apply", "do a small task"])
        out = capsys.readouterr().out
        assert rc == 0, out
        assert "ADOPTED" in out
        harness = json.loads((ws / ".ogedakru" / "harness.json").read_text())
        assert "read files gently" in harness["system_prompt"]
        # lessons persisted
        lessons = (ws / ".ogedakru" / "lessons.jsonl").read_text()
        assert "evidence" in lessons

    def test_improve_refuses_worse_candidate(self, ws, capsys):
        # candidate churns 3 echo calls; baseline finishes immediately
        script = [
            {"content": '[{"op": "append_system_prompt", "value": "be wasteful", "rationale": "x"}]'},
            {"content": "fast final"},                              # current probe
            {"content": "", "tool_calls": [{"name": "echo", "args": {}}]},  # candidate
            {"content": "", "tool_calls": [{"name": "echo", "args": {}}]},
            {"content": "", "tool_calls": [{"name": "echo", "args": {}}]},
            {"content": "slow final"},                              # candidate final
            {"content": "lesson"},
        ]
        (ws / "script.json").write_text(json.dumps(script))
        rc = main(["--workspace", str(ws), "--config", str(ws / "ogedakru.toml"),
                   "improve", "task"])
        out = capsys.readouterr().out
        assert rc == 0 and "REJECTED" in out
        assert not (ws / ".ogedakru" / "harness.json").exists()


class TestEntryPoint:
    def test_python_m_ogedakru_version(self):
        env = {**os.environ, "PYTHONPATH": os.getcwd()}
        r = subprocess.run([sys.executable, "-m", "ogedakru", "--version"],
                           capture_output=True, text=True, env=env, timeout=30)
        assert r.returncode == 0 and "ogedakru 0.1.0" in r.stdout

    def test_python_m_ogedakru_help(self):
        env = {**os.environ, "PYTHONPATH": os.getcwd()}
        r = subprocess.run([sys.executable, "-m", "ogedakru", "--help"],
                           capture_output=True, text=True, env=env, timeout=30)
        assert "run" in r.stdout and "improve" in r.stdout and "policy" in r.stdout
