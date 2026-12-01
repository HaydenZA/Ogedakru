import subprocess
import sys

import pytest

from ogedakru.security.sandbox import SandboxError, run, scrub_env

PY = sys.executable


class TestScrubEnv:
    def test_minimal_env_never_inherits(self, monkeypatch):
        monkeypatch.setenv("OGEDAKRU_TEST_TOKEN", "super-secret")
        env = scrub_env()
        assert "OGEDAKRU_TEST_TOKEN" not in env
        assert env["PATH"] == "/usr/bin:/bin:/usr/sbin:/sbin"

    def test_refuses_secret_looking_extra(self):
        with pytest.raises(SandboxError):
            scrub_env({"MY_API_KEY": "hunter2"})

    def test_benign_extra_passes(self):
        assert scrub_env({"LC_ALL": "C"})["LC_ALL"] == "C"


class TestRun:
    def test_basic_echo(self, tmp_path):
        r = run(["/bin/echo", "hello"], cwd=str(tmp_path), allowed_roots=[str(tmp_path)])
        assert r.rc == 0 and r.stdout == "hello\n"

    def test_env_scrubbed_in_child(self, tmp_path, monkeypatch):
        monkeypatch.setenv("OGEDAKRU_SECRET_TOKEN", "nope")
        r = run(
            [PY, "-c", "import os; print(os.environ.get('OGEDAKRU_SECRET_TOKEN', '<unset>'))"],
            cwd=str(tmp_path), allowed_roots=[str(tmp_path)],
        )
        assert "<unset>" in r.stdout

    def test_cwd_outside_roots_refused(self, tmp_path):
        with pytest.raises(SandboxError):
            run(["/bin/echo", "x"], cwd=str(tmp_path), allowed_roots=[str(tmp_path / "sub")])

    def test_exec_rules_defense_in_depth(self, tmp_path):
        r = run(
            ["/bin/echo", "x"], cwd=str(tmp_path),
            allowed_roots=[str(tmp_path)], exec_rules=[r"git status"],
        )
        assert r.rc == 126 and "DENIED" in r.stderr

    def test_timeout_kills(self, tmp_path):
        r = run(
            [PY, "-c", "import time; time.sleep(30)"],
            cwd=str(tmp_path), allowed_roots=[str(tmp_path)], timeout=1.0,
        )
        assert r.timed_out and r.rc == 124

    def test_output_truncation(self, tmp_path):
        r = run(
            [PY, "-c", "print('A' * 500_000)"],
            cwd=str(tmp_path), allowed_roots=[str(tmp_path)], max_output=10_000,
        )
        assert r.truncated and len(r.stdout) < 12_000

    def test_rejects_shell_string(self, tmp_path):
        with pytest.raises(SandboxError):
            run("echo hi; rm -rf /", cwd=str(tmp_path))

    def test_missing_binary(self, tmp_path):
        r = run(["/no/such/binary"], cwd=str(tmp_path), allowed_roots=[str(tmp_path)])
        assert r.rc == 127
