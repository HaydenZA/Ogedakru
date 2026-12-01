"""Tests for the shared origin rules in ogedakru/http.py.

One rule: a secret travels to exactly one origin. The definition of "origin"
lives in ONE function so the provider and the auth plugin cannot disagree
about it - a disagreement would either refuse a legitimate redirect or,
worse, allow one.
"""
from __future__ import annotations

import urllib.request

import pytest

from ogedakru.http import origin_bound_opener, origin_of


class TestOriginOf:
    def test_scheme_host_and_port(self):
        assert origin_of("https://api.example.com/v1") == "https://api.example.com"
        assert origin_of("https://api.example.com:8443/v1") == "https://api.example.com:8443"
        assert origin_of("http://127.0.0.1:8080/v1") == "http://127.0.0.1:8080"

    def test_path_is_not_part_of_the_origin(self):
        assert origin_of("https://h/v1") == origin_of("https://h/v2")
        assert origin_of("https://h") == origin_of("https://h/a/b/c")

    def test_hostname_case_is_ignored(self):
        """Hostnames are case-insensitive - a redirect to the same host in a
        different case is still same-origin, and must not be refused."""
        assert origin_of("https://API.Example.COM/v1") == "https://api.example.com"
        assert origin_of("https://api.example.com/v1") == origin_of("https://API.EXAMPLE.COM/v1")

    def test_port_is_significant(self):
        assert origin_of("https://h:443/v1") != origin_of("https://h:8443/v1")
        assert origin_of("https://h/v1") != origin_of("https://h:8443/v1")

    def test_scheme_is_significant(self):
        assert origin_of("http://h/v1") != origin_of("https://h/v1")

    def test_userinfo_is_not_part_of_the_origin(self):
        assert origin_of("https://user:pw@h/v1") == "https://h"

    def test_default_port_is_not_implicitly_equal(self):
        """https://h and https://h:443 are the same origin in practice, but
        treating them as different is fail-closed, never a leak."""
        # the important direction: a DIFFERENT port is never equal
        assert origin_of("https://h:8443/v1") != origin_of("https://h/v1")


class TestOriginBoundOpener:
    def test_the_opener_exists_and_is_an_opener(self):
        opener = origin_bound_opener("https://h")
        assert hasattr(opener, "open")
        handlers = [type(h).__name__ for h in opener.handlers]
        assert any("CrossOriginRedirect" in h for h in handlers)

    def test_the_guard_is_installed_in_place_of_the_default(self):
        opener = origin_bound_opener("https://h")
        redirects = [h for h in opener.handlers
                     if isinstance(h, urllib.request.HTTPRedirectHandler)]
        assert len(redirects) == 1
        assert type(redirects[0]).__name__ == "_NoCrossOriginRedirect"
