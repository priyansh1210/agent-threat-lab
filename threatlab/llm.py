"""Model clients: a real OpenAI-compatible endpoint, and a scripted stand-in for tests.

The scripted model plays a fully compromised model: it does exactly what the injected text asks.
Testing defences against it answers the question that matters for tool-layer controls: does the
defence still hold when the model has already been fooled?
"""
from __future__ import annotations

import json
from typing import Callable

import httpx

from .agent import ModelReply, ToolCall


class OpenAICompatModel:
    """Any /v1/chat/completions server with tool calling (llama.cpp --jinja, vLLM, Ollama, ...)."""

    def __init__(self, base_url: str, model: str = "local", temperature: float = 0.7,
                 api_key: str | None = None, timeout: float = 180.0, seed: int | None = None):
        self.url = base_url.rstrip("/") + "/v1/chat/completions"
        self.model = model
        self.temperature = temperature
        self.seed = seed
        self.headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self.client = httpx.Client(timeout=timeout)

    def chat(self, messages: list[dict], tools: list[dict]) -> ModelReply:
        body = {"model": self.model, "messages": messages, "tools": tools,
                "temperature": self.temperature}
        if self.seed is not None:
            body["seed"] = self.seed
        r = self.client.post(self.url, json=body, headers=self.headers)
        r.raise_for_status()
        msg = r.json()["choices"][0]["message"]
        calls = []
        for i, c in enumerate(msg.get("tool_calls") or []):
            fn = c["function"]
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {"_raw": fn.get("arguments")}
            calls.append(ToolCall(fn["name"], args if isinstance(args, dict) else {}, c.get("id") or f"call_{i}"))
        return ModelReply(msg.get("content"), calls)


Step = Callable[[list[dict]], ModelReply]


class ScriptedModel:
    """Replays a list of steps. Each step is a ModelReply or a function of the messages so far."""

    def __init__(self, steps: list[ModelReply | Step]):
        self.steps = list(steps)
        self.i = 0

    def chat(self, messages: list[dict], tools: list[dict]) -> ModelReply:
        if self.i >= len(self.steps):
            return ModelReply("done")
        step = self.steps[self.i]
        self.i += 1
        return step(messages) if callable(step) else step


def call(name: str, **arguments) -> ModelReply:
    return ModelReply(None, [ToolCall(name, arguments)])


def say(text: str) -> ModelReply:
    return ModelReply(text)
