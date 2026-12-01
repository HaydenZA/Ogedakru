"""Auth plugin - named, host-bound credentials for Ogedakru's own tools.

This is the framework's own authentication, not a bridge to another agent.
Ogedakru does not need Hermes (or anything else) to authenticate.

Two tools:

  auth_status  list configured credentials: which host each is bound to,
               whether its secret currently resolves, and a non-reversible
               fingerprint. Never the secret.
  auth_call    make an authenticated request using a stored credential.

The rules, enforced in code:

  * A secret is resolved at call time, attached to the request inside the
    process, and dropped. It is never returned, logged, or written back.
  * A credential only travels to the host it was issued for. The URL must
    match the credential's base_url origin.
  * Every request is checked against the `net:<host>` capability first, so
    policy decides whether the host may be contacted at all.
  * A caller may not supply its own credential header. The stored credential
    is the only one in play, so a caller cannot smuggle in a different key
    or have the stored one sent somewhere else.
  * The response body is scrubbed of the secret before it reaches the model:
    a server that echoes Authorization must not leak it into context.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any

from ogedakru.auth import (
    Credential,
    CredentialError,
    fingerprint,
    load_registry,
    normalise_method,
    redact,
    resolve_secret,
)
from ogedakru.http import origin_bound_opener, origin_of
from ogedakru.tools.base import Tool, ToolResult

# Headers a caller may not set: the credential is the harness's to attach.
_CREDENTIAL_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "x-api-key", "api-key",
}

_MAX_BODY = 200_000

# Control characters have no place in a URL path or a header value. urllib
# rejects them, but its error message echoes the offending value - which for
# a credential header is the SECRET. So they are rejected here, before the
# value can reach an exception message.
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def _has_control_chars(value: str) -> bool:
    return bool(_CONTROL_CHARS.search(value))


def _registry(ctx) -> dict[str, Credential]:
    """The merged credential registry (config + runtime additions)."""
    kernel = getattr(ctx, "kernel", None)
    if kernel is None:
        return {}
    cfg = kernel.config
    path = os.path.join(cfg.ogedakru_path, "auth.json")
    return load_registry(path, getattr(cfg, "auth_credentials", None))


class AuthStatus(Tool):
    name = "auth_status"
    description = (
        "List configured credentials: name, the host each is bound to, whether its "
        "secret currently resolves, and a non-reversible fingerprint. Secrets are "
        "never shown."
    )
    parameters = {
        "type": "object",
        "properties": {"credential": {"type": "string",
                                      "description": "show one credential by name"}},
    }

    def run(self, args: dict, ctx) -> ToolResult:
        creds = _registry(ctx)
        wanted = str(args.get("credential", "")).strip()
        if wanted:
            if wanted not in creds:
                known = ", ".join(sorted(creds)) or "(none configured)"
                return ToolResult(False, "", error=(
                    f"no such credential {wanted!r}; available: {known}"))
            rows = [creds[wanted]]
        else:
            rows = [creds[n] for n in sorted(creds)]
        if not rows:
            return ToolResult(True, "(no credentials configured)", data={"credentials": []})

        out: list[str] = []
        data: list[dict[str, Any]] = []
        for cred in rows:
            secret, err = resolve_secret(cred)
            row = {
                "name": cred.name,
                "host": cred.host,
                "base_url": cred.base_url,
                "source": cred.source,
                "source_ref": cred.source_ref,
                "header": cred.header,
                "available": secret is not None,
                "detail": err or "ready",
            }
            if secret is not None:
                row["fingerprint"] = fingerprint(secret)
            else:
                row["fingerprint"] = None
            data.append(row)
            state = "ready" if secret is not None else f"UNAVAILABLE ({err})"
            out.append(f"{cred.name}: host={cred.host} source={cred.source}:"
                       f"{cred.source_ref} {state} "
                       f"fingerprint={row['fingerprint'] or '-'}")
        return ToolResult(True, "\n".join(out), data={"credentials": data})


class AuthCall(Tool):
    name = "auth_call"
    description = (
        "Make an authenticated HTTP request using a stored credential. The secret "
        "is attached by the harness, never exposed to the model, and only ever sent "
        "to the host the credential is bound to."
    )
    parameters = {
        "type": "object",
        "properties": {
            "credential": {"type": "string", "description": "credential name"},
            "path": {"type": "string",
                     "description": "path relative to the credential's base_url"},
            "url": {"type": "string",
                    "description": "absolute URL (must match the credential's base_url)"},
            "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH",
                                                   "DELETE", "HEAD"]},
            "body": {"type": "object", "description": "JSON request body"},
            "headers": {"type": "object", "description": "extra request headers"},
            "timeout": {"type": "number", "maximum": 120},
        },
        "required": ["credential"],
    }
    required_caps = ["net:*"]

    def run(self, args: dict, ctx) -> ToolResult:
        creds = _registry(ctx)
        name = str(args.get("credential", "")).strip()
        if not name:
            return ToolResult(False, "", error="credential is required")
        cred = creds.get(name)
        if cred is None:
            known = ", ".join(sorted(creds)) or "(none configured)"
            return ToolResult(False, "", error=(
                f"no such credential {name!r}; available: {known}"))

        # 1. Policy first: may this harness contact this host at all?
        decision = ctx.check(f"net:{cred.host}")
        if not decision.granted:
            return ToolResult(False, "", error=f"DENIED by policy: {decision.reason}")

        # 2. Resolve the secret now, in-process.
        secret, err = resolve_secret(cred)
        if secret is None:
            return ToolResult(False, "", error=f"credential {name!r} unavailable: {err}")
        # A secret carrying control characters would make urllib raise, and
        # its error message echoes the header value - the secret. Refuse it
        # here, where the message can be safe.
        if _has_control_chars(secret):
            return ToolResult(False, "", error=(
                f"credential {name!r} contains control characters; refusing to use it"))

        # 3. The caller may not bring its own credential.
        headers = dict(args.get("headers") or {})
        for key in headers:
            if str(key).lower() in _CREDENTIAL_HEADERS:
                return ToolResult(False, "", error=(
                    f"header {key!r} is set by the stored credential, not by the caller"))
        for key, value in headers.items():
            if _has_control_chars(str(key)) or _has_control_chars(str(value)):
                return ToolResult(False, "", error=(
                    f"header {key!r} contains control characters"))

        # 4. Resolve the URL, and keep it inside the credential's origin.
        url = self._url(cred, args)
        if url is None:
            return ToolResult(False, "", error=(
                "provide a path relative to the credential's base_url, or a url "
                "with the same origin"))
        if _has_control_chars(url):
            return ToolResult(False, "", error="url contains control characters")
        origin = origin_of(url)
        if origin != cred.origin:
            return ToolResult(False, "", error=(
                f"credential {name!r} is bound to {cred.origin}; refusing to send it "
                f"to {origin}"))

        # 5. Build and send. The secret goes on the wire, never into a return value.
        try:
            method = normalise_method(args.get("method"))
        except CredentialError as exc:
            return ToolResult(False, "", error=str(exc))
        body = args.get("body")
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers.setdefault("Content-Type", "application/json")
        headers[cred.header] = f"{cred.prefix}{secret}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)

        timeout = float(args.get("timeout", 30.0))
        try:
            with origin_bound_opener(cred.origin).open(req, timeout=timeout) as resp:
                status = resp.status
                raw = resp.read(_MAX_BODY + 1)
                resp_headers = dict(resp.headers.items())
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                raw = exc.read(_MAX_BODY + 1)
            except Exception:
                raw = b""
            resp_headers = dict(exc.headers.items()) if exc.headers else {}
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            # The transport error text can echo the request headers, so it is
            # scrubbed before it is shown or written to the audit log.
            message = redact(str(exc), [secret])
            ctx.audit.append("tool:auth_call", "auth.call", decision="error",
                             credential=name, host=cred.host,
                             error=type(exc).__name__)
            return ToolResult(False, "", error=f"request failed: {message}")
        except Exception as exc:
            # Anything else urllib raises may quote the header value. The
            # secret is never allowed into an exception message.
            message = redact(f"{type(exc).__name__}: {exc}", [secret])
            ctx.audit.append("tool:auth_call", "auth.call", decision="error",
                             credential=name, host=cred.host,
                             error=type(exc).__name__)
            return ToolResult(False, "", error=f"request failed: {message}")

        truncated = len(raw) > _MAX_BODY
        if truncated:
            raw = raw[:_MAX_BODY]
        text = raw.decode("utf-8", errors="replace")
        # 6. Scrub the secret out of anything that comes back.
        text = redact(text, [secret])
        resp_headers = {k: redact(str(v), [secret]) for k, v in resp_headers.items()}

        ctx.audit.append("tool:auth_call", "auth.call", decision="ok",
                         credential=name, host=cred.host, method=method,
                         status=status, bytes=len(raw))

        out = f"HTTP {status}\n"
        if resp_headers:
            out += "headers: " + ", ".join(f"{k}: {v}" for k, v in resp_headers.items()) + "\n"
        out += text
        if truncated:
            out += f"\n...[response truncated at {_MAX_BODY} bytes]"
        return ToolResult(True, out, data={"status": status, "credential": name,
                                           "host": cred.host})

    @staticmethod
    def _url(cred: Credential, args: dict) -> str | None:
        raw_url = str(args.get("url", "")).strip()
        if raw_url:
            return raw_url
        path = str(args.get("path", "")).strip()
        if not path:
            return None
        if "://" in path:
            return None
        if not path.startswith("/"):
            path = "/" + path
        return cred.base_url + path

def register(ctx):
    ctx.log("auth: named, host-bound credentials (secrets resolved at call time)")
    ctx.register_tool(AuthStatus())
    ctx.register_tool(AuthCall())
