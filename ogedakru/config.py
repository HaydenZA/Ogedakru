"""Configuration (ogedakru.toml) with explicit defaults."""
from __future__ import annotations

from dataclasses import dataclass, field
import os
import tomllib
from typing import Any

import ogedakru


class ProviderNotPermitted(ValueError):
    """Raised when a run may not use the provider it asked for."""


@dataclass
class Config:
    workspace: str = "."
    provider_kind: str = "fake"
    provider_opts: dict[str, Any] = field(default_factory=dict)
    # A scripted run replays a recorded model instead of calling one. It is
    # the right tool for tests, CI and offline probing, and the wrong tool for
    # a deployment, where it silently answers whatever the script file wants.
    # A deployment therefore has to declare itself scripted.
    scripted: bool = False
    # True when this config governs a deployment run: a config file was
    # requested, or the command line is driving it. A config built in process
    # by a test or an embedding caller leaves this False, because that caller
    # named every field explicitly.
    deployment: bool = False
    system_prompt: str = ""
    tools: list[str] = field(default_factory=list)
    max_turns: int = 25
    max_context_chars: int = 120_000
    headroom: float = 0.25
    temperature: float = 0.7
    max_tokens: int = 4096
    # policy
    policy_default: str = "deny"
    grants: dict[str, bool] = field(default_factory=dict)
    read_roots: list[str] = field(default_factory=list)
    write_roots: list[str] = field(default_factory=list)
    exec_allowed: list[str] = field(default_factory=list)
    net_hosts: list[str] = field(default_factory=list)
    max_spawn_depth: int = 0
    # layout
    ogedakru_dir: str = ".ogedakru"
    plugins_paths: list[str] = field(default_factory=list)
    skills_paths: list[str] = field(default_factory=list)
    interactive: bool = False
    # named API servers (multi-server): [apis.<name>] tables + runtime state
    apis: dict[str, dict[str, Any]] = field(default_factory=dict)
    active_api: str | None = None
    # named credentials for the auth plugin: [auth.<name>] tables
    auth_credentials: dict[str, dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | None, workspace: str | None = None) -> "Config":
        cfg = cls(workspace=workspace or os.getcwd())
        raw: dict[str, Any] = {}
        if path and os.path.isfile(path):
            with open(path, "rb") as fh:
                raw = tomllib.load(fh)
            cfg.deployment = True
        p = raw.get("provider", {})
        cfg.provider_kind = str(p.get("kind", cfg.provider_kind))
        if "scripted" in p:
            cfg.scripted = bool(p["scripted"])
        opts = {k: v for k, v in p.items() if k not in ("kind", "scripted")}
        cfg.provider_opts = {**opts, **cfg.provider_opts}
        lim = raw.get("limits", {})
        cfg.max_turns = int(lim.get("max_turns", cfg.max_turns))
        cfg.max_context_chars = int(lim.get("max_context_chars", cfg.max_context_chars))
        cfg.headroom = float(lim.get("headroom", cfg.headroom))
        cfg.temperature = float(lim.get("temperature", cfg.temperature))
        cfg.max_tokens = int(lim.get("max_tokens", cfg.max_tokens))
        pol = raw.get("policy", {})
        cfg.policy_default = str(pol.get("default", cfg.policy_default))
        cfg.grants = {str(k): bool(v) for k, v in raw.get("grants", {}).items()}
        cfg.read_roots = list(raw.get("fs", {}).get("read_roots", [])) or cfg.read_roots
        cfg.write_roots = list(raw.get("fs", {}).get("write_roots", [])) or cfg.write_roots
        cfg.exec_allowed = list(raw.get("exec", {}).get("allowed", []))
        cfg.net_hosts = list(raw.get("net", {}).get("hosts", []))
        cfg.max_spawn_depth = int(raw.get("subagents", {}).get("max_depth", cfg.max_spawn_depth))
        cfg.plugins_paths = list(raw.get("plugins", {}).get("paths", []))
        cfg.skills_paths = list(raw.get("skills", {}).get("paths", []))
        cfg.apis = {str(n): dict(e) for n, e in raw.get("apis", {}).items()}
        cfg.auth_credentials = {
            str(n): dict(e) for n, e in raw.get("auth", {}).items() if isinstance(e, dict)
        }
        cfg.system_prompt = str(raw.get("harness", {}).get("system_prompt", cfg.system_prompt))
        cfg.tools = [str(t) for t in raw.get("harness", {}).get("tools", [])]
        return cfg

    def assert_provider_permitted(self, kind: str, *, where: str) -> None:
        """Refuse the scripted provider in a deployment that did not declare it.

        The scripted ("fake") provider replays a recorded model: it answers
        whatever the script file wants, and with no script it answers "ok"
        forever. That is a legitimate offline and probing tool and a silent
        catastrophe in a deployment, where the run looks healthy while the
        model does nothing. A deployment therefore has to say so -- either in
        the config that grants it, or by naming it on the command line.
        """
        if kind != "fake":
            return
        if self.scripted or not self.deployment:
            return
        raise ProviderNotPermitted(
            f"the scripted provider 'fake' is not permitted for {where}: it "
            "replays a recorded model instead of calling one. Declare the run "
            "as scripted ([provider] scripted = true in the config, or "
            "--scripted on the command line), or name a real provider "
            '([provider] kind = "openai-compat").'
        )

    def resolve(self, rel: str) -> str:
        return rel if os.path.isabs(rel) else os.path.join(self.workspace, rel)

    @property
    def ogedakru_path(self) -> str:
        return self.resolve(self.ogedakru_dir)

    @property
    def builtin_plugins_path(self) -> str:
        return os.path.join(os.path.dirname(ogedakru.__file__), "plugins", "builtin")
