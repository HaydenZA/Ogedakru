"""The Kernel wires policy + audit + plugins + provider + sessions together.

Boot order matters: audit first (so plugin loads are recorded), then policy,
then registry/bus, then plugins (envelope-checked), then the provider.
"""
from __future__ import annotations

import json
import os
from typing import Any

from .config import Config
from .events import EventBus
from .harness import HarnessSpec
from .models.base import ModelProvider
from .models import registry as provider_registry
from .plugins.loader import PluginLoader
from .security.audit import AuditLog
from .security.policy import Policy, PolicyEngine
from .sessions.store import SessionStore
from .tools.base import ToolRegistry


class Kernel:
    def __init__(self, config: Config) -> None:
        self.config = config
        ws = config.workspace
        os.makedirs(os.path.join(ws, config.ogedakru_dir), exist_ok=True)

        self.audit = AuditLog(os.path.join(ws, config.ogedakru_dir, "audit.jsonl"))
        self.policy = Policy(
            default=config.policy_default,
            grants=dict(config.grants),
            read_roots=[os.path.abspath(config.resolve(r)) for r in config.read_roots],
            write_roots=[os.path.abspath(config.resolve(r)) for r in config.write_roots],
            exec_allowed=list(config.exec_allowed),
            net_hosts=list(config.net_hosts),
            max_spawn_depth=config.max_spawn_depth,
        )
        self.engine = PolicyEngine(self.policy, audit=self.audit)
        self.bus = EventBus()
        self.registry = ToolRegistry()
        self.loader = PluginLoader(self.registry, self.bus, self.audit)
        self.sessions = SessionStore(os.path.join(ws, config.ogedakru_dir, "sessions"))
        self.storage_dir = os.path.join(ws, config.ogedakru_dir, "storage")
        os.makedirs(self.storage_dir, exist_ok=True)
        # named API servers (multi-server): config [apis] merged with runtime state
        self.apis_path = os.path.join(ws, config.ogedakru_dir, "apis.json")
        state = self._load_apis_state()
        self.apis: dict[str, dict[str, Any]] = {**config.apis, **state.get("apis", {})}
        self.api_sources: dict[str, str] = {n: "runtime" for n in state.get("apis", {})}
        self.api_sources.update({n: "config" for n in config.apis})
        for entry in self.apis.values():  # config entries may carry relative paths
            if entry.get("script_path"):
                entry["script_path"] = config.resolve(str(entry["script_path"]))
        self.active_api: str | None = config.active_api or state.get("active")
        if self.active_api and self.active_api not in self.apis:
            known = ", ".join(sorted(self.apis)) or "(none configured)"
            raise ValueError(f"unknown api {self.active_api!r}; available: {known}")
        if self.active_api:
            entry = dict(self.apis[self.active_api])
            kind = str(entry.pop("kind"))
            config.assert_provider_permitted(
                kind, where=f"the {self.active_api!r} API server")
            self.provider: ModelProvider = provider_registry.create(kind, **entry)
        else:
            config.assert_provider_permitted(
                config.provider_kind, where="the run's provider")
            self.provider: ModelProvider = provider_registry.create(
                config.provider_kind, **config.provider_opts
            )
        self.load_plugins()

    # -- plugins -----------------------------------------------------------------
    def load_plugins(self) -> None:
        roots = [self.config.builtin_plugins_path] + [
            self.config.resolve(p) for p in self.config.plugins_paths
        ]
        manifests = self.loader.discover(roots)
        self.loader.load_all(manifests, self)

    # -- named APIs (multi-server) ------------------------------------------------
    def _load_apis_state(self) -> dict[str, Any]:
        try:
            with open(self.apis_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_apis_state(self) -> None:
        runtime = {n: e for n, e in self.apis.items()
                   if self.api_sources.get(n) == "runtime"}
        with open(self.apis_path, "w", encoding="utf-8") as fh:
            json.dump({"active": self.active_api, "apis": runtime}, fh, indent=2)
            fh.write("\n")

    def add_api(self, name: str, kind: str, opts: dict[str, Any]) -> None:
        if not name or " " in name or name == "default":
            raise ValueError("api name must be non-empty, no spaces, and not 'default'")
        if name in self.apis:
            raise ValueError(f"api {name!r} already exists; switch with /api use {name}")
        if kind not in provider_registry.available():
            raise ValueError(
                f"unknown kind {kind!r}; available: {provider_registry.available()}")
        self.config.assert_provider_permitted(kind, where=f"the {name!r} API server")
        entry = {"kind": kind, **opts}
        if "api_key" in entry:
            # zero-trust: secrets only by environment-variable reference
            raise ValueError("refusing to store api_key; pass api_key_env=<VAR> instead")
        if entry.get("script_path"):
            entry["script_path"] = self.config.resolve(str(entry["script_path"]))
        self.apis[name] = entry
        self.api_sources[name] = "runtime"
        self._save_apis_state()

    def remove_api(self, name: str) -> None:
        if name not in self.apis:
            raise ValueError(f"unknown api {name!r}")
        if self.api_sources.get(name) == "config":
            raise ValueError(f"api {name!r} is defined in ogedakru.toml; remove it there")
        del self.apis[name]
        self.api_sources.pop(name, None)
        if self.active_api == name:
            self.active_api = None
        self._save_apis_state()

    def use_api(self, name: str) -> None:
        if name == "default":
            self.config.assert_provider_permitted(
                self.config.provider_kind, where="the run's provider")
            self.active_api = None
            self._save_apis_state()
            self.provider = provider_registry.create(
                self.config.provider_kind, **self.config.provider_opts
            )
            return
        if name not in self.apis:
            raise ValueError(f"unknown api {name!r}; available: "
                             f"{', '.join(sorted(self.apis)) or '(none)'}")
        entry = dict(self.apis[name])
        kind = str(entry.pop("kind"))
        self.config.assert_provider_permitted(
            kind, where=f"the {name!r} API server")
        self.active_api = name
        self._save_apis_state()
        self.provider = provider_registry.create(kind, **entry)

    def provider_summary(self) -> str:
        if self.active_api:
            e = self.apis[self.active_api]
            bits = [f"api:{self.active_api}", f"kind={e.get('kind')}"]
            bits += [f"{k}={e[k]}" for k in ("model", "base_url", "script_path") if e.get(k)]
            return " ".join(bits)
        return f"kind={self.config.provider_kind}"

    # -- harness -------------------------------------------------------------------
    def build_spec(self, **overrides) -> HarnessSpec:
        base = dict(
            system_prompt=self.config.system_prompt or HarnessSpec.system_prompt,
            tools=list(self.config.tools),
            params={"temperature": self.config.temperature, "max_tokens": self.config.max_tokens},
            max_turns=self.config.max_turns,
            max_context_chars=self.config.max_context_chars,
            headroom_frac=self.config.headroom,
            provider=({"api": self.active_api, **self.apis[self.active_api]}
                      if self.active_api
                      else {"kind": self.config.provider_kind, **self.config.provider_opts}),
        )
        base.update(overrides)
        return HarnessSpec(**base)
