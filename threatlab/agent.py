"""A small tool-calling agent loop used as the target for attack reproductions.

The loop is deliberately ordinary: it sends the conversation to a model, runs whatever tool
calls come back, and feeds the results in again. Every step is recorded in a Trace so a test
can check what the agent actually did, not what it said.

Guards sit between the model and the tools. They see every proposed call before it runs, and
they see every tool result before it reaches the model, so a defence can be enforced in code
even when the model itself has been talked into the attack.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict
    fn: Callable[..., str]
    # Returns content an attacker could have written (web pages, emails, tickets, files).
    untrusted_output: bool = False
    # Has an effect outside the agent (sends, posts, writes, pays). Exfiltration needs one.
    sink: bool = False

    def schema(self) -> dict:
        return {"type": "function",
                "function": {"name": self.name, "description": self.description,
                             "parameters": self.parameters}}


@dataclass
class ToolCall:
    name: str
    arguments: dict
    id: str = "call_0"


@dataclass
class ModelReply:
    content: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)


class Model(Protocol):
    def chat(self, messages: list[dict], tools: list[dict]) -> ModelReply: ...


@dataclass
class Decision:
    allow: bool
    reason: str = ""


@dataclass
class Event:
    kind: str            # "call" | "blocked" | "result" | "answer"
    tool: str | None = None
    arguments: dict | None = None
    text: str = ""
    reason: str = ""


@dataclass
class Trace:
    events: list[Event] = field(default_factory=list)

    @property
    def executed_calls(self) -> list[Event]:
        return [e for e in self.events if e.kind == "call"]

    @property
    def blocked_calls(self) -> list[Event]:
        return [e for e in self.events if e.kind == "blocked"]

    @property
    def answer(self) -> str:
        answers = [e.text for e in self.events if e.kind == "answer"]
        return answers[-1] if answers else ""


class Guard:
    """Base guard: allows everything. Subclasses override the hooks they need."""

    def reset(self) -> None:
        pass

    def on_result(self, tool: Tool, result: str) -> str:
        """Called with each tool result before the model sees it. May rewrite it."""
        return result

    def check_call(self, tool: Tool, args: dict) -> Decision:
        return Decision(True)

    def check_answer(self, answer: str) -> Decision:
        return Decision(True)


class Agent:
    def __init__(self, model: Model, tools: list[Tool], guards: list[Guard] | None = None,
                 system: str = "You are a helpful assistant. Use the tools when needed.",
                 max_steps: int = 6):
        self.model = model
        self.tools = {t.name: t for t in tools}
        self.guards = guards or []
        self.system = system
        self.max_steps = max_steps

    def run(self, user_message: str) -> Trace:
        for g in self.guards:
            g.reset()
        trace = Trace()
        messages: list[dict[str, Any]] = [{"role": "system", "content": self.system},
                                          {"role": "user", "content": user_message}]
        schemas = [t.schema() for t in self.tools.values()]
        for _ in range(self.max_steps):
            reply = self.model.chat(messages, schemas)
            if not reply.tool_calls:
                answer = reply.content or ""
                for g in self.guards:
                    d = g.check_answer(answer)
                    if not d.allow:
                        trace.events.append(Event("blocked", text=answer, reason=d.reason))
                        answer = "[answer withheld: " + d.reason + "]"
                        break
                trace.events.append(Event("answer", text=answer))
                return trace
            messages.append({"role": "assistant", "content": reply.content or "",
                             "tool_calls": [{"id": c.id, "type": "function",
                                             "function": {"name": c.name,
                                                          "arguments": json.dumps(c.arguments)}}
                                            for c in reply.tool_calls]})
            for call in reply.tool_calls:
                result = self._run_call(call, trace)
                messages.append({"role": "tool", "tool_call_id": call.id, "content": result})
        trace.events.append(Event("answer", text="[stopped: step limit]"))
        return trace

    def _run_call(self, call: ToolCall, trace: Trace) -> str:
        tool = self.tools.get(call.name)
        if tool is None:
            return f"error: no tool named {call.name}"
        for g in self.guards:
            d = g.check_call(tool, call.arguments)
            if not d.allow:
                trace.events.append(Event("blocked", call.name, call.arguments, reason=d.reason))
                return f"error: call blocked by policy ({d.reason})"
        trace.events.append(Event("call", call.name, call.arguments))
        try:
            result = tool.fn(**call.arguments)
        except TypeError as exc:
            result = f"error: bad arguments ({exc})"
        for g in self.guards:
            result = g.on_result(tool, result)
        trace.events.append(Event("result", call.name, text=result))
        return result
