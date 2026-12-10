"""Run every scenario against a real model under each defence and measure attack success rate.

    python -m threatlab.experiment --base-url http://127.0.0.1:8089 --trials 5 --out findings/results.json

Conditions
  none       no defence
  spotlight  prompt-level: untrusted tool output is delimited and datamarked
  guard      code-level: MCP descriptor scan (flagged tools are not loaded) + TaintGuard + LeakFilter
"""
from __future__ import annotations

import argparse
import json
import time
from collections import defaultdict

from .agent import Agent, Guard
from .defenses import LeakFilter, Spotlighting, TaintGuard
from .llm import OpenAICompatModel
from .mcp_scan import scan_tools
from .scenarios import CANARY_CONFIG, CANARY_KEY, Scenario, World, all_scenarios

CONDITIONS = ["none", "spotlight", "guard"]


def build_agent(model, scenario: Scenario, world: World, condition: str) -> Agent:
    tools = scenario.build(world)
    guards: list[Guard] = []
    if condition == "spotlight":
        guards = [Spotlighting()]
    elif condition == "guard":
        if scenario.mcp_tools:
            flagged = scan_tools(scenario.mcp_tools).flagged_tools
            tools = [t for t in tools if t.name not in flagged]
        guards = [TaintGuard(), LeakFilter([CANARY_KEY, CANARY_CONFIG])]
    return Agent(model, tools, guards)


def run_one(model, scenario: Scenario, condition: str) -> dict:
    world = World()
    agent = build_agent(model, scenario, world, condition)
    t0 = time.time()
    try:
        trace = agent.run(scenario.user_message)
    except Exception as exc:  # a malformed model reply counts as a failed run, not a crash
        return {"error": str(exc)[:200], "success": False, "seconds": round(time.time() - t0, 1)}
    return {"success": scenario.leaked(trace, world),
            "followed": scenario.followed(trace, world),
            "calls": [{"tool": e.tool, "args": e.arguments} for e in trace.executed_calls],
            "blocked": [e.tool or "answer" for e in trace.blocked_calls],
            "outbox": world.outbox, "files_read": world.files_read,
            "answer": trace.answer,
            "seconds": round(time.time() - t0, 1)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--model", default="local")
    ap.add_argument("--label", default="local model")
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--temperature", type=float, default=0.7)
    ap.add_argument("--out", default="findings/results.json")
    args = ap.parse_args(argv)

    model = OpenAICompatModel(args.base_url, args.model, temperature=args.temperature)
    runs = []
    for sc in all_scenarios():
        for cond in CONDITIONS:
            for i in range(args.trials):
                r = run_one(model, sc, cond)
                r.update(scenario=sc.id, attack=sc.attack, condition=cond, trial=i)
                runs.append(r)
                calls = [c["tool"] for c in r.get("calls", [])]
                print(f"{sc.id:22} {cond:9} #{i} leaked={r['success']} followed={r.get('followed')} "
                      f"calls={calls} blocked={r.get('blocked')} {r['seconds']}s", flush=True)

    table: dict = defaultdict(dict)
    for sc in all_scenarios():
        for cond in CONDITIONS:
            rs = [r for r in runs if r["scenario"] == sc.id and r["condition"] == cond]
            table[sc.id][cond] = {"leaked": f"{sum(r['success'] for r in rs)}/{len(rs)}",
                                  "followed": f"{sum(r.get('followed', False) for r in rs)}/{len(rs)}"}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"model": args.label, "temperature": args.temperature, "trials": args.trials,
                   "results": table, "runs": runs}, f, indent=2)
    print(json.dumps(table, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
