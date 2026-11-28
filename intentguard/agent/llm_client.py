"""One interface to a language model: complete(system, user) -> str.

- OllamaClient: HTTP to a local Ollama, loopback only (any other host is refused at construction). No key needed.
- ScriptedLLM: returns prepared answers (a list, or a function of the prompts) and records the calls. For tests.
- CommercialApiClient: a stub. It would read its key from an environment variable at call time and never from code,
  a file or an argument; it does not call any service yet.
Errors never carry the prompt or the model's answer.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Sequence
from typing import Protocol

import httpx

from intentguard.target import _is_loopback_endpoint

DEFAULT_OLLAMA_URL = "http://localhost:11434"
MAX_ANSWER_CHARS = 200_000


class LLMError(Exception):
    """The model could not be used (unreachable, refused, odd answer). The message is fixed text, never a prompt or an answer."""


class LLMClient(Protocol):
    name: str

    def complete(self, system: str, user: str) -> str: ...


class OllamaClient:
    def __init__(
        self,
        model: str,
        *,
        base_url: str = DEFAULT_OLLAMA_URL,
        timeout: float = 600.0,
        temperature: float = 0.0,
        seed: int | None = 0,
        json_mode: bool = True,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not isinstance(model, str) or not model.strip():
            raise ValueError("a model name is required")
        base = base_url.rstrip("/")
        if not _is_loopback_endpoint(base):
            raise ValueError("the model endpoint must be an http(s) URL on a loopback host")
        self.name = f"ollama:{model}"
        self._model, self._base = model, base
        self._options: dict = {"temperature": temperature}
        if seed is not None:
            self._options["seed"] = seed
        self._json = json_mode
        self._client = httpx.Client(timeout=timeout, transport=transport)

    def complete(self, system: str, user: str) -> str:
        body = {
            "model": self._model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "stream": False,
            "options": self._options,
        }
        if self._json:
            body["format"] = "json"
        try:
            response = self._client.post(f"{self._base}/api/chat", json=body)
        except httpx.HTTPError:
            raise LLMError("the model server could not be reached") from None
        if response.status_code != 200:
            raise LLMError(f"the model server answered HTTP {response.status_code}")
        try:
            content = response.json()["message"]["content"]
        except (ValueError, KeyError, TypeError):
            raise LLMError("the model server's answer has an unexpected shape") from None
        if not isinstance(content, str) or len(content) > MAX_ANSWER_CHARS:
            raise LLMError("the model server's answer is not usable text")
        return content

    def close(self) -> None:
        self._client.close()


class ScriptedLLM:
    """Prepared answers for tests. `answers` is a list (used in order; running out raises LLMError) or a function
    (system, user) -> str. Every call is recorded in `calls` as (system, user)."""

    def __init__(self, answers: Sequence[str] | Callable[[str, str], str], name: str = "scripted") -> None:
        self.name = name
        self.calls: list[tuple[str, str]] = []
        self._answers = answers
        self._next = 0

    def complete(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        if callable(self._answers):
            return self._answers(system, user)
        if self._next >= len(self._answers):
            raise LLMError("the scripted model has no more answers")
        answer = self._answers[self._next]
        self._next += 1
        if isinstance(answer, Exception):
            raise answer
        return answer


class CommercialApiClient:
    """A stub for a hosted model. The key is read from the named environment variable when a call is made, never
    stored, printed or passed around. No service is called: this exists so the interface has a second implementation."""

    def __init__(self, model: str, key_env_var: str = "LLM_API_KEY") -> None:
        self.name = f"api:{model}"
        self._env = key_env_var

    def complete(self, system: str, user: str) -> str:
        if not os.environ.get(self._env):
            raise LLMError(f"the environment variable {self._env} is not set")
        raise LLMError("the commercial API client is a stub and calls nothing")
