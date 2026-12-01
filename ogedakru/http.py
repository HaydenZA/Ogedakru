"""HTTP helpers shared by the provider and the auth plugin.

The one rule here: **a secret travels to exactly one origin.**

urllib follows redirects and re-sends the request headers - `Authorization`
included - to the new location. A 302 from a model server, or from any API
the harness calls with a credential, therefore hands that credential to
whatever host the redirect names, and the call still reports success.

`origin_bound_opener` refuses to follow a redirect that leaves the origin the
operator configured. A redirect that stays on the same origin is ordinary
and is still followed.
"""
from __future__ import annotations

import urllib.error
import urllib.request
from urllib.parse import urlsplit

__all__ = ["origin_of", "origin_bound_opener"]


def origin_of(url: str) -> str:
    """The scheme+host+port an URL belongs to.

    The host is lower-cased because hostnames are case-insensitive: a
    redirect to the SAME host spelled differently must still count as
    same-origin. The port stays significant - a different port is a
    different origin.
    """
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    netloc = host
    if parts.port:
        netloc = f"{host}:{parts.port}"
    elif parts.username or parts.password:
        # userinfo is not part of the origin; keep it out of the comparison
        netloc = host
    return f"{parts.scheme}://{netloc}"


class _NoCrossOriginRedirect(urllib.request.HTTPRedirectHandler):
    """Follows redirects, but never off the configured origin."""

    def __init__(self, origin: str) -> None:
        super().__init__()
        self.origin = origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        newurl = str(newurl)
        target = origin_of(newurl)
        if target != self.origin:
            raise urllib.error.HTTPError(
                newurl, code,
                f"refusing to follow a redirect off {self.origin} to {target}",
                headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def origin_bound_opener(origin: str) -> urllib.request.OpenerDirector:
    """An opener that will not carry credentials across an origin boundary."""
    return urllib.request.build_opener(_NoCrossOriginRedirect(origin))
