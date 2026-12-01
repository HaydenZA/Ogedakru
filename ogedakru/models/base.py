"""ModelProvider interface."""
from __future__ import annotations

from abc import ABC, abstractmethod

from ..types import Message, ModelResponse


class ModelError(RuntimeError):
    pass


class ModelProvider(ABC):
    name: str = "base"

    @abstractmethod
    def complete(
        self,
        messages: list[Message],
        tools: list[dict] | None = None,
        *,
        temperature: float = 0.7,
        max_tokens: int = 4096,
        timeout: float = 120.0,
    ) -> ModelResponse:
        """One chat completion. Providers must be stateless across calls."""
        raise NotImplementedError

    def embed(self, texts: list[str]) -> list[list[float]] | None:
        """Optional embedding support for semantic memory. Return None when
        unsupported - callers must fall back to lexical search."""
        return None
