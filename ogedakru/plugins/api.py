"""PluginContext - the only handle a plugin receives.

Zero-trust rule enforced here: a plugin can only contribute tools that need
capabilities it *declared* in its manifest. Registering a tool whose
required capabilities exceed the declaration raises PermissionError and is
audited. Hooks likewise: a plugin may only subscribe to events it declared
via hook:<event> capabilities.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from ..tools.base import Tool, ToolRegistry
from ..security.capabilities import Capability
from ..security.audit import AuditLog
from ..events import EventBus

if TYPE_CHECKING:
    from .manifest import PluginManifest


class PermissionError_(PermissionError):
    """Raised when a plugin exceeds its declared privilege envelope."""


class PluginContext:
    def __init__(self, manifest: "PluginManifest", registry: ToolRegistry,
                 bus: EventBus, audit: AuditLog, kernel=None) -> None:
        self.manifest = manifest
        self._registry = registry
        self._bus = bus
        self._audit = audit
        self.kernel = kernel

    @property
    def storage_dir(self) -> str:
        """Plugin-owned storage outside the fs-tool jail (audited writes)."""
        import os
        d = os.path.join(self.kernel.config.ogedakru_path, "storage",
                         self.manifest.name) if self.kernel is not None else ".ogedakru/storage"
        os.makedirs(d, exist_ok=True)
        return d

    # -- what the plugin declared --------------------------------------------
    def has(self, cap_str: str) -> bool:
        cap = Capability.parse(cap_str)
        return any(Capability.parse(c).matches(cap) for c in self.manifest.capabilities)

    # -- contributions (all envelope-checked) ----------------------------------
    def register_tool(self, tool: Tool) -> None:
        for need in getattr(tool, "required_caps", []):
            if not self.has(need):
                self._audit.append(
                    f"plugin:{self.manifest.name}", "plugin.register_tool",
                    decision="denied", tool=tool.name, undeclared=need,
                )
                raise PermissionError_(
                    f"plugin {self.manifest.name!r} tried to register tool "
                    f"{tool.name!r} requiring undeclared capability {need!r}"
                )
        self._registry.register(tool)
        self._audit.append(
            f"plugin:{self.manifest.name}", "plugin.register_tool",
            tool=tool.name, caps=list(getattr(tool, "required_caps", [])),
        )

    def subscribe(self, event: str, hook, subscriber: str | None = None) -> str:
        if not self.has(f"hook:{event}"):
            self._audit.append(
                f"plugin:{self.manifest.name}", "plugin.subscribe",
                decision="denied", event=event,
            )
            raise PermissionError_(
                f"plugin {self.manifest.name!r} did not declare hook:{event}"
            )
        token = self._bus.subscribe(event, hook, subscriber or self.manifest.name)
        self._audit.append(f"plugin:{self.manifest.name}", "plugin.subscribe", event=event)
        return token

    def log(self, message: str) -> None:
        self._audit.append(f"plugin:{self.manifest.name}", "plugin.log", message=message[:500])
