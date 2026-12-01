"""Plugin discovery and loading.

Plugins live in directories: <root>/<plugin_name>/plugin.toml + entry file.
Loading is fail-soft: a broken plugin is audited and skipped, never fatal -
but a plugin that tries to ESCAPE its declared envelope is a hard error.
Plugin code runs in-process in v0.1 (see docs/SECURITY.md for the isolation
roadmap); the manifest envelope + policy engine are the trust boundary.
"""
from __future__ import annotations

from dataclasses import dataclass
import importlib.util
import os
import sys
from typing import Any

from .manifest import PluginManifest
from .api import PluginContext
from ..tools.base import ToolRegistry
from ..security.audit import AuditLog
from ..events import EventBus


@dataclass
class LoadResult:
    manifest: PluginManifest
    ok: bool
    error: str | None = None


class PluginLoader:
    def __init__(self, registry: ToolRegistry, bus: EventBus, audit: AuditLog) -> None:
        self.registry = registry
        self.bus = bus
        self.audit = audit
        self.loaded: dict[str, LoadResult] = {}

    # -- discovery -------------------------------------------------------------
    @staticmethod
    def discover(roots: list[str]) -> list[PluginManifest]:
        found: list[PluginManifest] = []
        for root in roots:
            if not os.path.isdir(root):
                continue
            for name in sorted(os.listdir(root)):
                d = os.path.join(root, name)
                mf = os.path.join(d, "plugin.toml")
                if os.path.isdir(d) and os.path.isfile(mf):
                    try:
                        found.append(PluginManifest.load(mf))
                    except ValueError:
                        # invalid manifests are surfaced by the caller via load()
                        continue
        return found

    def available_manifests(self, roots: list[str]) -> list[dict]:
        out = []
        for root in roots:
            if not os.path.isdir(root):
                continue
            for name in sorted(os.listdir(root)):
                mf_path = os.path.join(root, name, "plugin.toml")
                if os.path.isdir(os.path.join(root, name)) and os.path.isfile(mf_path):
                    try:
                        m = PluginManifest.load(mf_path)
                        out.append({"name": m.name, "version": m.version,
                                    "description": m.description,
                                    "capabilities": m.capabilities,
                                    "path": m.source_dir})
                    except ValueError as exc:
                        out.append({"name": name, "invalid": str(exc), "path": root})
        return out

    # -- loading -----------------------------------------------------------------
    def load(self, manifest: PluginManifest, kernel: Any) -> LoadResult:
        if manifest.name in self.loaded:
            return self.loaded[manifest.name]
        entry_path = os.path.join(manifest.source_dir, manifest.entry)
        if not os.path.isfile(entry_path):
            res = LoadResult(manifest, False, f"entry file missing: {entry_path}")
            self._record(res)
            return res
        # The entry file must live INSIDE the plugin's own directory. A
        # manifest is untrusted input: `entry = "../../evil.py"` would load
        # and run code from outside the plugin's envelope, which is exactly
        # what the envelope exists to prevent. The check is on the resolved
        # realpath, so a symlink inside the plugin dir cannot point out of
        # it either.
        root = os.path.realpath(manifest.source_dir)
        resolved = os.path.realpath(entry_path)
        if resolved != root and not resolved.startswith(root + os.sep):
            res = LoadResult(
                manifest, False,
                f"entry file escapes the plugin directory: {manifest.entry!r} "
                f"resolves to {resolved!r}, outside {root!r}")
            self.audit.append("loader", "plugin.envelope_violation",
                              decision="denied", plugin=manifest.name,
                              detail=manifest.entry)
            self._record(res)
            return res
        module_name = f"ogedakru_plugin_{manifest.name}"
        try:
            spec = importlib.util.spec_from_file_location(module_name, entry_path)
            if spec is None or spec.loader is None:
                raise ImportError(f"cannot build import spec for {entry_path}")
            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            spec.loader.exec_module(module)
            register = getattr(module, "register", None)
            if not callable(register):
                raise ImportError("plugin entry must define register(ctx)")
            ctx = PluginContext(manifest, self.registry, self.bus, self.audit, kernel=kernel)
            register(ctx)
            res = LoadResult(manifest, True)
        except Exception as exc:
            res = LoadResult(manifest, False, f"{type(exc).__name__}: {exc}")
            if isinstance(exc, PermissionError):
                # envelope escape: loud, not silent
                self.audit.append("loader", "plugin.envelope_violation",
                                  decision="denied", plugin=manifest.name)
        self._record(res)
        return res

    def _record(self, res: LoadResult) -> None:
        self.loaded[res.manifest.name] = res
        self.audit.append(
            "loader", "plugin.load",
            decision="ok" if res.ok else "failed",
            plugin=res.manifest.name, version=res.manifest.version,
            error=res.error,
        )

    def load_all(self, manifests: list[PluginManifest], kernel: Any) -> list[LoadResult]:
        return [self.load(m, kernel) for m in manifests]
