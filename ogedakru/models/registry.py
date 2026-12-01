"""Provider registry - config selects a provider by name."""
from __future__ import annotations

from typing import Any, Callable

from .base import ModelProvider
from .fake import FakeProvider
from .openai_compat import OpenAICompatProvider

_FACTORIES: dict[str, Callable[..., ModelProvider]] = {}


def register(kind: str, factory: Callable[..., ModelProvider]) -> None:
    _FACTORIES[kind] = factory


register("fake", lambda **opts: FakeProvider(**opts))
register("openai-compat", lambda **opts: OpenAICompatProvider.from_config(opts))
register("openai", lambda **opts: OpenAICompatProvider.from_config(opts))


def create(kind: str, **opts: Any) -> ModelProvider:
    if kind not in _FACTORIES:
        raise ValueError(f"unknown provider kind {kind!r}; available: {sorted(_FACTORIES)}")
    return _FACTORIES[kind](**opts)


def available() -> list[str]:
    return sorted(_FACTORIES)
