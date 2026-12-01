"""OpenAI-compatible chat-completions provider (ollama, llama.cpp server,
vLLM, OpenAI itself). Stdlib urllib only - no supply chain in the core."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any

from .base import ModelError, ModelProvider
from ..context import has_state_span
from ..http import origin_bound_opener, origin_of
from ..types import Message, ModelResponse, Usage


class OpenAICompatProvider(ModelProvider):
    name = "openai-compat"

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str | None = None,
        timeout: float = 120.0,
        max_retries: int = 3,
        backoff: float = 1.5,
        extra_headers: dict[str, str] | None = None,
        embed_model: str | None = None,
        gate_keep_budget: int | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff = backoff
        self.extra_headers = extra_headers or {}
        self.embed_model = embed_model
        self.gate_keep_budget = gate_keep_budget

    # -- request --------------------------------------------------------------
    def _payload(self, messages, tools, temperature, max_tokens) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [m.to_wire() for m in messages],
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        if self.gate_keep_budget and has_state_span(messages):
            # TokenGate protocol (arXiv 2610.26754): the server skims the
            # <state> span and keeps only this many tokens of it. The field
            # rides ONLY when a span is on the wire: a budget with no span is
            # rejected by a compliant server (400), and a span exists only
            # once gate-mode compaction has built a carryall.
            payload["max_kept_prefill_tokens"] = int(self.gate_keep_budget)
        return payload

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        data = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json", **self.extra_headers}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        last_err: Exception | None = None
        # The API key goes to exactly one origin. urllib follows redirects and
        # re-sends the headers, so an unguarded opener would hand the key to
        # whatever host a 302 names - and report the call as a success.
        opener = origin_bound_opener(origin_of(self.base_url))
        for attempt in range(self.max_retries + 1):
            try:
                with opener.open(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read().decode())
            except urllib.error.HTTPError as exc:
                body = ""
                try:
                    body = exc.read().decode()[:500]
                except Exception:
                    pass
                # A refused cross-origin redirect arrives here as an
                # HTTPError; keep its reason so the operator can see that the
                # request was refused rather than merely failing.
                reason = getattr(exc, "reason", "") or ""
                if "redirect" in str(reason).lower():
                    last_err = ModelError(f"provider refused: {reason}")
                    raise last_err from exc
                last_err = ModelError(f"HTTP {exc.code}: {body}")
                if exc.code not in (429, 500, 502, 503, 504):
                    raise last_err from exc
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                last_err = ModelError(f"provider transport error: {exc!r}")
            if attempt < self.max_retries:
                time.sleep(self.backoff * (2 ** attempt))
        raise last_err or ModelError("provider failed")

    # -- public ---------------------------------------------------------------
    def complete(self, messages, tools=None, *, temperature=0.7, max_tokens=4096,
                 timeout=120.0) -> ModelResponse:
        payload = self._payload(messages, tools, temperature, max_tokens)
        return self._parse(self._post("/chat/completions", payload))

    def _parse(self, raw: dict[str, Any]) -> ModelResponse:
        try:
            choice = raw["choices"][0]
            msg = Message.from_wire(choice["message"])
            usage = raw.get("usage", {}) or {}
            return ModelResponse(
                msg,
                stop_reason=choice.get("finish_reason", "stop"),
                usage=Usage(
                    prompt_tokens=int(usage.get("prompt_tokens", 0)),
                    completion_tokens=int(usage.get("completion_tokens", 0)),
                ),
            )
        except (KeyError, IndexError, TypeError) as exc:
            raise ModelError(f"malformed provider response: {exc!r}: {str(raw)[:300]}") from exc

    @classmethod
    def from_config(cls, opts: dict[str, Any]) -> "OpenAICompatProvider":
        opts = dict(opts)
        key_env = opts.pop("api_key_env", None)
        api_key = os.environ.get(key_env) if key_env else None
        return cls(api_key=api_key, **opts)

    # -- embeddings (local ollama e.g. nomic-embed-text, or any /embeddings) ----
    def embed(self, texts: list[str]) -> list[list[float]] | None:
        if not texts:
            return []
        raw = self._post("/embeddings", {
            "model": self.embed_model or self.model,
            "input": [str(t) for t in texts],
        })
        try:
            data = sorted(raw["data"], key=lambda d: int(d.get("index", 0)))
            return [list(d["embedding"]) for d in data]
        except (KeyError, TypeError) as exc:
            raise ModelError(f"malformed embeddings response: {exc!r}") from exc
