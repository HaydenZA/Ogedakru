"""Native credential handling for Ogedakru.

Ogedakru's secret model, stated once: **a secret is referenced, never stored
and never shown.** This module is the framework's own implementation of that
model, and it is the reason the harness needs no other agent to authenticate.

A credential is a *descriptor*:

    {
      "host": "integrate.api.nvidia.com",
      "base_url": "https://integrate.api.nvidia.com/v1",
      "source": "env",              # "env" | "file"
      "source_ref": "NVIDIA_API_KEY",  # a variable NAME, or a file path
      "header": "Authorization",    # optional
      "prefix": "Bearer ",          # optional
    }

The descriptor names *where* the secret lives; it never contains it. The
secret is resolved at call time from the environment or from a file with
owner-only permissions, attached to the request inside the process, and
dropped. It is never returned by a tool, written to the registry, or put in
the audit log.

This mirrors how the rest of the framework treats secrets: providers take
`api_key_env`, a variable *name*, resolved at call time
(ogedakru/models/openai_compat.py). The kernel refuses to store an api_key
(ogedakru/kernel.py). This module extends that rule to named, host-bound
credentials for tools.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .http import origin_of

__all__ = [
    "Credential",
    "CredentialError",
    "REDACTION",
    "fingerprint",
    "load_registry",
    "redact",
    "resolve_secret",
    "save_registry",
]

REDACTION = "«redacted»"

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD")


class CredentialError(ValueError):
    """A credential descriptor is malformed, or a secret cannot be resolved."""


# -- descriptors -------------------------------------------------------------

@dataclass(frozen=True)
class Credential:
    """A named, host-bound reference to a secret. Holds no secret material."""

    name: str
    host: str
    base_url: str
    origin: str
    source: str
    source_ref: str
    header: str
    prefix: str

    @classmethod
    def from_dict(cls, name: str, raw: dict[str, Any]) -> "Credential":
        if not _NAME_RE.match(str(name)):
            raise CredentialError(
                f"bad credential name {name!r} (lowercase [a-z0-9_-], 1-64 chars)")
        host = str(raw.get("host", "")).strip()
        if not host:
            raise CredentialError(f"credential {name!r}: host is required")
        base_url = str(raw.get("base_url", "")).strip()
        if not base_url:
            raise CredentialError(f"credential {name!r}: base_url is required")
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https"):
            raise CredentialError(
                f"credential {name!r}: base_url must be http(s), got {parts.scheme!r}")
        if parts.username or parts.password:
            raise CredentialError(
                f"credential {name!r}: base_url must not carry userinfo")
        if not parts.hostname:
            raise CredentialError(f"credential {name!r}: base_url has no host")
        if parts.hostname.lower() != host.lower():
            raise CredentialError(
                f"credential {name!r}: base_url host {parts.hostname!r} does not match "
                f"host {host!r}")
        source = str(raw.get("source", "env")).strip()
        if source not in ("env", "file"):
            raise CredentialError(
                f"credential {name!r}: source must be 'env' or 'file', got {source!r}")
        source_ref = str(raw.get("source_ref", "")).strip()
        if not source_ref:
            raise CredentialError(f"credential {name!r}: source_ref is required")
        if source == "env" and not _ENV_NAME_RE.match(source_ref):
            raise CredentialError(
                f"credential {name!r}: source_ref must be an environment variable name")
        header = str(raw.get("header", "Authorization")).strip() or "Authorization"
        prefix = raw.get("prefix")
        if prefix is None:
            prefix = "Bearer " if header.lower() == "authorization" else ""
        else:
            prefix = str(prefix)
        # The SAME function the redirect guard uses, so the credential's
        # origin and the opener's origin can never disagree.
        origin = origin_of(base_url)
        return cls(
            name=str(name),
            host=host,
            base_url=base_url.rstrip("/"),
            origin=origin,
            source=source,
            source_ref=source_ref,
            header=header,
            prefix=prefix,
        )

    def to_dict(self) -> dict[str, Any]:
        """The serialisable descriptor. Never contains secret material."""
        return {
            "host": self.host,
            "base_url": self.base_url,
            "source": self.source,
            "source_ref": self.source_ref,
            "header": self.header,
            "prefix": self.prefix,
        }


# -- secrets -----------------------------------------------------------------

def fingerprint(secret: str) -> str:
    """A non-reversible identifier for a secret.

    Lets an operator confirm *which* credential is in use without the value
    ever being revealed. sha256 of the secret, truncated.
    """
    digest = hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()
    return f"sha256:{digest[:16]}"


def redact(text: str, secrets: list[str]) -> str:
    """Replace every occurrence of each secret with a redaction marker.

    A server can echo an Authorization header back in its response body. The
    model must never see that, so the response is scrubbed on the way out.
    """
    out = str(text)
    for secret in secrets:
        if secret:
            out = out.replace(secret, REDACTION)
    return out


def resolve_secret(cred: Credential) -> tuple[str | None, str | None]:
    """Resolve a credential's secret NOW. Returns (secret, error).

    The secret is read fresh on every call so that rotating the environment
    variable takes effect without restarting the harness. A file source must
    be owner-only: a world-readable secret file is refused, because the
    harness cannot vouch for who else can read it.
    """
    if cred.source == "env":
        value = os.environ.get(cred.source_ref)
        if value is None or value == "":
            return None, f"env var {cred.source_ref} is not set"
        return value, None
    if cred.source == "file":
        path = os.path.expanduser(cred.source_ref)
        try:
            mode = os.stat(path).st_mode
        except OSError:
            return None, f"no such file: {path}"
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            return None, (f"secret file {path} is group/world accessible; "
                          "chmod 600 it before use")
        try:
            with open(path, "r", encoding="utf-8") as fh:
                value = fh.read().strip()
        except OSError as exc:
            return None, f"cannot read secret file {path}: {exc.strerror or exc}"
        if not value:
            return None, f"secret file {path} is empty"
        return value, None
    return None, f"unsupported source {cred.source!r}"


# -- registry ----------------------------------------------------------------

def load_registry(path: str | os.PathLike, config_entries: dict[str, Any] | None
                  ) -> dict[str, Credential]:
    """Merge config-declared credentials with runtime-added ones.

    Runtime entries win over config entries of the same name, mirroring how
    named APIs merge ([apis] in config vs .ogedakru/apis.json). A malformed
    entry is skipped rather than fatal: one bad credential must not stop the
    harness from booting.
    """
    merged: dict[str, Any] = {}
    for name, raw in (config_entries or {}).items():
        merged[str(name)] = dict(raw)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        data = {}
    for name, raw in (data.get("credentials") or {}).items():
        if isinstance(raw, dict):
            merged[str(name)] = dict(raw)
    out: dict[str, Credential] = {}
    for name, raw in merged.items():
        try:
            out[name] = Credential.from_dict(name, raw)
        except CredentialError:
            continue
    return out


def save_registry(path: str | os.PathLike, creds: dict[str, Credential]) -> None:
    """Persist credential DESCRIPTORS.

    Only descriptors are written. A secret can never reach this file,
    because no descriptor contains one.
    """
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    payload = {
        "version": 1,
        "credentials": {name: cred.to_dict() for name, cred in sorted(creds.items())},
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)
        fh.write("\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


# -- request helpers ---------------------------------------------------------

def normalise_method(method: str | None) -> str:
    m = str(method or "GET").strip().upper()
    if m not in _METHODS:
        raise CredentialError(f"unsupported method {m!r}")
    return m
