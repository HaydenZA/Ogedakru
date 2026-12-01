"""Plugin manifests - the untrusted-input contract of a plugin.

A manifest declares what a plugin IS and what it NEEDS. The loader treats the
manifest as the plugin's maximum privilege envelope: anything the plugin's
code tries to do beyond the declared capabilities is refused (see api.py).
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re
import tomllib

NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
SEMVER_RE = re.compile(r"^\d+\.\d+(\.\d+)?$")
KNOWN_KEYS = {"plugin", "permissions"}


@dataclass
class PluginManifest:
    name: str
    version: str
    description: str = ""
    entry: str = "plugin.py"
    capabilities: list[str] = field(default_factory=list)
    source_dir: str = ""

    @classmethod
    def load(cls, path: str) -> "PluginManifest":
        """path points at plugin.toml; raises ValueError on any violation."""
        with open(path, "rb") as fh:
            try:
                raw = tomllib.load(fh)
            except tomllib.TOMLDecodeError as exc:
                raise ValueError(f"{path}: invalid TOML: {exc}") from exc
        unknown = set(raw) - KNOWN_KEYS
        if unknown:
            raise ValueError(f"{path}: unknown manifest sections: {sorted(unknown)}")
        p = raw.get("plugin", {})
        for req in ("name", "version"):
            if not p.get(req):
                raise ValueError(f"{path}: missing required field plugin.{req}")
        name, version = str(p["name"]), str(p["version"])
        if not NAME_RE.fullmatch(name):
            raise ValueError(f"{path}: bad plugin name {name!r} (lowercase [a-z0-9_-], 2-64 chars)")
        if not SEMVER_RE.fullmatch(version):
            raise ValueError(f"{path}: bad version {version!r} (expect MAJOR.MINOR[.PATCH])")
        caps = [str(c) for c in p.get("capabilities", [])]
        for c in caps:
            try:
                from ..security.capabilities import Capability
                Capability.parse(c)
            except ValueError as exc:
                raise ValueError(f"{path}: bad capability {c!r}: {exc}") from exc
        return cls(
            name=name,
            version=version,
            description=str(p.get("description", "")),
            entry=str(p.get("entry", "plugin.py")),
            capabilities=caps,
            source_dir=str(path.rsplit("/", 1)[0] if "/" in path else "."),
        )
