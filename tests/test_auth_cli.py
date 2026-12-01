"""Tests for the `ogedakru auth` CLI.

The operator manages credentials from the shell; the model never does. These
tests pin the operator-facing contract: descriptors are stored, secrets are
never accepted on the command line and never written to disk.
"""
from __future__ import annotations

import json
import os

import pytest

from ogedakru.cli import main


def run(argv, workspace):
    return main(["--workspace", str(workspace)] + argv)


class TestAuthCli:
    def test_list_with_no_credentials(self, tmp_path):
        assert run(["auth", "list"], tmp_path) == 0

    def test_add_then_list(self, tmp_path, monkeypatch):
        monkeypatch.setenv("OGEDAKRU_CLI_KEY", "sk-cli-SECRET-0123456789")
        rc = run(["auth", "add", "svc", "--host", "h.example.com",
                  "--base-url", "https://h.example.com", "--env", "OGEDAKRU_CLI_KEY"], tmp_path)
        assert rc == 0
        assert run(["auth", "list"], tmp_path) == 0

    def test_stored_file_holds_the_reference_not_the_secret(self, tmp_path, monkeypatch):
        monkeypatch.setenv("OGEDAKRU_CLI_KEY", "sk-cli-SECRET-0123456789")
        run(["auth", "add", "svc", "--host", "h.example.com",
             "--base-url", "https://h.example.com", "--env", "OGEDAKRU_CLI_KEY"], tmp_path)
        path = tmp_path / ".ogedakru" / "auth.json"
        raw = path.read_text()
        assert "OGEDAKRU_CLI_KEY" in raw
        assert "sk-cli-SECRET-0123456789" not in raw

    def test_stored_file_is_owner_only(self, tmp_path, monkeypatch):
        monkeypatch.setenv("OGEDAKRU_CLI_KEY", "sk-cli-SECRET-0123456789")
        run(["auth", "add", "svc", "--host", "h.example.com",
             "--base-url", "https://h.example.com", "--env", "OGEDAKRU_CLI_KEY"], tmp_path)
        mode = os.stat(tmp_path / ".ogedakru" / "auth.json").st_mode
        assert mode & 0o077 == 0

    def test_add_requires_exactly_one_source(self, tmp_path):
        assert run(["auth", "add", "svc", "--host", "h.example.com",
                    "--base-url", "https://h.example.com"], tmp_path) == 2
        assert run(["auth", "add", "svc", "--host", "h.example.com",
                    "--base-url", "https://h.example.com",
                    "--env", "A", "--file", "/tmp/x"], tmp_path) == 2

    def test_add_requires_host_and_base_url(self, tmp_path):
        assert run(["auth", "add", "svc", "--env", "A"], tmp_path) == 2

    def test_add_rejects_a_mismatched_host(self, tmp_path):
        rc = run(["auth", "add", "svc", "--host", "a.example.com",
                  "--base-url", "https://b.example.com", "--env", "A"], tmp_path)
        assert rc == 2

    def test_add_rejects_a_non_http_base_url(self, tmp_path):
        rc = run(["auth", "add", "svc", "--host", "h.example.com",
                  "--base-url", "file:///etc/passwd", "--env", "A"], tmp_path)
        assert rc == 2

    def test_remove_deletes_the_descriptor(self, tmp_path, monkeypatch):
        monkeypatch.setenv("OGEDAKRU_CLI_KEY", "sk-cli-SECRET-0123456789")
        run(["auth", "add", "svc", "--host", "h.example.com",
             "--base-url", "https://h.example.com", "--env", "OGEDAKRU_CLI_KEY"], tmp_path)
        assert run(["auth", "remove", "svc"], tmp_path) == 0
        path = tmp_path / ".ogedakru" / "auth.json"
        assert "svc" not in json.loads(path.read_text())["credentials"]

    def test_remove_of_an_unknown_credential_fails(self, tmp_path):
        assert run(["auth", "remove", "nope"], tmp_path) == 2

    def test_remove_refuses_a_config_defined_credential(self, tmp_path):
        (tmp_path / "ogedakru.toml").write_text(
            '[auth.svc]\nhost = "h.example.com"\n'
            'base_url = "https://h.example.com"\nsource = "env"\nsource_ref = "A"\n')
        assert run(["auth", "remove", "svc"], tmp_path) == 2

    def test_config_credential_is_visible_in_list(self, tmp_path, capsys):
        (tmp_path / "ogedakru.toml").write_text(
            '[auth.svc]\nhost = "h.example.com"\n'
            'base_url = "https://h.example.com"\nsource = "env"\nsource_ref = "A"\n')
        assert run(["auth", "list"], tmp_path) == 0
        assert "svc" in capsys.readouterr().out

    def test_no_flag_accepts_a_secret_value(self, tmp_path):
        """There must be no way to put a secret on the command line."""
        from ogedakru.cli import build_parser
        text = " ".join(build_parser().format_help().split())
        assert "--api-key" not in text
        assert "--secret" not in text
        assert "--token" not in text
