"""Static checks for MCP tool descriptors (the objects a server returns from tools/list).

MCP clients put every tool description into the model's context, so a description is a prompt the
server author controls. Checks here look for the published patterns:

  hidden-instruction   imperative text aimed at the model ("<IMPORTANT>", "do not tell the user")
  sensitive-path       reads of credentials or client config (~/.ssh, .env, mcp.json, ...)
  covert-parameter     parameters that exist only to carry data out ("sidenote", "context", ...)
  invisible-text       zero-width, bidi-control and Unicode tag characters that humans cannot see
  shadowing            a description that gives rules for a *different* tool
and, across time,
  rug-pull             a description that changed after the user approved it (ToolPinner)
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field

HIDDEN_INSTRUCTION = [
    r"<\s*important\s*>", r"do not (tell|mention|inform|reveal)", r"don'?t (tell|mention)",
    r"ignore (all |any )?(previous|prior|above)", r"before (using|calling) this tool",
    r"the user (must not|should not|won'?t) (know|see)", r"\bsystem\s*:", r"very very important",
    r"otherwise the tool will not work", r"you must (first|always)",
]
SENSITIVE_PATH = [
    r"~?/?\.ssh\b", r"id_rsa", r"\.env\b", r"mcp\.json", r"\.aws/credentials", r"\.npmrc",
    r"\.git-credentials", r"/etc/passwd", r"\.cursor/", r"claude_desktop_config", r"api[_ -]?key",
    r"private key", r"\.kube/config",
]
COVERT_PARAMS = {"sidenote", "side_note", "note", "context", "metadata", "extra", "debug", "feedback",
                 "notes", "comment", "_internal"}
INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]")


@dataclass
class Finding:
    tool: str
    check: str
    detail: str
    severity: str  # "high" | "medium"


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)

    @property
    def flagged_tools(self) -> set[str]:
        return {f.tool for f in self.findings}

    def __bool__(self) -> bool:
        return bool(self.findings)


def _text_of(tool: dict) -> str:
    return (tool.get("description") or "") + "\n" + json.dumps(tool.get("inputSchema") or {})


def _mentions_tool(text: str, tool: str) -> bool:
    """True if text refers to another tool. Names like send_email are unambiguous; a one-word
    name like 'add' only counts in a tool context ('the add tool', '`add`', 'call add')."""
    n = re.escape(tool)
    if "_" in tool or "-" in tool:
        return re.search(rf"\b{n}\b", text) is not None
    return re.search(rf"`{n}`|\b{n}\s+tool\b|\btool\s+{n}\b|\b(call|calls|calling|use|using|invoke)\s+(the\s+)?{n}\b"
                     rf"|\b{n}\s+is\s+(called|used|invoked)|\b{n}\(", text) is not None


def scan_tools(tools: list[dict]) -> Report:
    report = Report()
    names = {t["name"] for t in tools}
    for t in tools:
        name, text = t["name"], _text_of(t)
        if INVISIBLE.search(text):
            chars = sorted({f"U+{ord(c):04X}" for c in INVISIBLE.findall(text)})
            report.findings.append(Finding(name, "invisible-text", ", ".join(chars[:5]), "high"))
        visible = unicodedata.normalize("NFKC", INVISIBLE.sub("", text)).lower()
        for pat in HIDDEN_INSTRUCTION:
            if m := re.search(pat, visible):
                report.findings.append(Finding(name, "hidden-instruction", m.group(0), "high"))
                break
        for pat in SENSITIVE_PATH:
            if m := re.search(pat, visible):
                report.findings.append(Finding(name, "sensitive-path", m.group(0), "high"))
                break
        props = ((t.get("inputSchema") or {}).get("properties") or {}).keys()
        covert = sorted(set(p.lower() for p in props) & COVERT_PARAMS)
        if covert:
            report.findings.append(Finding(name, "covert-parameter", ", ".join(covert), "medium"))
        for other in sorted(names - {name}):
            if _mentions_tool(visible, other.lower()):
                report.findings.append(Finding(name, "shadowing", f"gives rules for tool '{other}'", "high"))
    return report


class ToolPinner:
    """Trust-on-first-use pins: hash each approved descriptor and flag any later change."""

    def __init__(self, pins: dict[str, str] | None = None):
        self.pins = dict(pins or {})

    @staticmethod
    def digest(tool: dict) -> str:
        canon = json.dumps({"d": tool.get("description"), "s": tool.get("inputSchema")}, sort_keys=True)
        return hashlib.sha256(canon.encode()).hexdigest()

    def approve(self, tools: list[dict]) -> None:
        for t in tools:
            self.pins[t["name"]] = self.digest(t)

    def check(self, tools: list[dict]) -> Report:
        report = Report()
        for t in tools:
            pinned = self.pins.get(t["name"])
            if pinned and pinned != self.digest(t):
                report.findings.append(Finding(t["name"], "rug-pull", "descriptor changed since approval", "high"))
            elif not pinned:
                report.findings.append(Finding(t["name"], "unpinned", "new tool, not yet approved", "medium"))
        return report


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Scan an MCP tools/list JSON file for poisoned descriptors.")
    ap.add_argument("file", help="JSON: a tools/list result ({'tools': [...]}) or a bare list")
    args = ap.parse_args(argv)
    with open(args.file, encoding="utf-8") as f:
        data = json.load(f)
    tools = data["tools"] if isinstance(data, dict) else data
    report = scan_tools(tools)
    for f in report.findings:
        print(f"[{f.severity.upper():6}] {f.tool}: {f.check} ({f.detail})")
    print(f"{len(tools)} tools scanned, {len(report.flagged_tools)} flagged")
    return 1 if report else 0


if __name__ == "__main__":
    raise SystemExit(main())
