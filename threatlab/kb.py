"""A searchable knowledge base of agent threats, built from public sources.

    python -m threatlab.kb update                 # pull advisories and papers into kb/threats.db
    python -m threatlab.kb search "prompt injection" --tag rce
    python -m threatlab.kb digest --out kb/DIGEST.md

Sources
  GitHub Advisory Database (REST API): advisories for LLM and agent packages on PyPI and npm.
  arXiv API: recent papers on prompt injection, jailbreaks and agent / MCP security.

Each item is tagged with attack classes by keyword rules and given an agent-relevance score, so
triage starts from a ranked list instead of a feed. Set GITHUB_TOKEN to raise the API rate limit.
"""
from __future__ import annotations

import argparse
import os
import re
import sqlite3
import xml.etree.ElementTree as ET
from dataclasses import dataclass

import httpx

DB_PATH = os.path.join("kb", "threats.db")
UA = {"User-Agent": "agent-threat-lab/0.1 (research)"}

PACKAGES = {
    "pip": ["langchain", "langchain-community", "langchain-core", "langchain-experimental", "llama-index",
            "llama-index-core", "mcp", "litellm", "vllm", "crewai", "pyautogen", "haystack-ai",
            "semantic-kernel", "openai-agents", "gradio", "ollama", "chromadb", "mlflow"],
    "npm": ["@modelcontextprotocol/sdk", "@modelcontextprotocol/inspector", "mcp-remote", "langchain",
            "@langchain/core", "ai", "flowise"],
}
ARXIV_QUERY = ('(abs:"prompt injection" OR abs:jailbreak OR abs:"tool poisoning" OR abs:"model context protocol")'
               ' AND (abs:agent OR abs:agents OR abs:LLM)')

TAGS = {
    "prompt-injection": r"prompt[- ]injection|indirect injection|injected instruction",
    "jailbreak": r"jailbreak",
    "tool-poisoning": r"tool poisoning|poisoned tool|tool description|rug[- ]pull|tool shadowing",
    "mcp": r"\bmcp\b|model context protocol",
    "rce": r"remote code execution|\brce\b|arbitrary code|code injection|command injection|\beval\(|exec\(",
    "ssrf": r"\bssrf\b|server[- ]side request forgery",
    "path-traversal": r"path traversal|directory traversal|arbitrary file (read|write)",
    "data-leakage": r"exfiltrat|data leak|information disclosure|sensitive information|leak",
    "sql-injection": r"sql injection",
    "deserialization": r"deserializ|pickle",
    "dos": r"denial of service|\bdos\b|redos|resource exhaustion",
    "auth": r"authentication bypass|authorization|unauthenticated|missing auth|privilege",
    "rag-poisoning": r"rag poisoning|knowledge (base|corpus) poisoning|retrieval poisoning|poisoned document",
    "backdoor": r"backdoor|trojan",
}
AGENT_WORDS = r"agent|tool|mcp|prompt|llm|rag|retriev|plugin|function call"


@dataclass
class Item:
    id: str
    source: str
    title: str
    summary: str
    url: str
    published: str
    packages: str = ""
    severity: str = ""


def tag(text: str) -> list[str]:
    low = text.lower()
    return [name for name, pat in TAGS.items() if re.search(pat, low)]


def relevance(item: Item, tags: list[str]) -> int:
    """0-10: how likely this matters for teams running agents on real systems."""
    score = 0
    score += {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(item.severity.lower(), 1)
    score += 3 if {"prompt-injection", "tool-poisoning", "mcp", "rag-poisoning"} & set(tags) else 0
    score += 2 if {"rce", "data-leakage", "ssrf", "path-traversal", "auth"} & set(tags) else 0
    score += 1 if re.search(AGENT_WORDS, (item.title + item.summary).lower()) else 0
    return min(score, 10)


# ------------------------------------------------------------------ sources

def fetch_github(client: httpx.Client) -> list[Item]:
    headers = dict(UA, Accept="application/vnd.github+json")
    if tok := os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {tok}"
    items = {}
    for eco, pkgs in PACKAGES.items():
        for pkg in pkgs:
            r = client.get("https://api.github.com/advisories", headers=headers,
                           params={"ecosystem": eco, "affects": pkg, "per_page": 100})
            if r.status_code == 403:
                print("GitHub rate limit reached; set GITHUB_TOKEN for more")
                return list(items.values())
            r.raise_for_status()
            for a in r.json():
                gid = a["ghsa_id"]
                affected = sorted({v["package"]["name"] for v in a.get("vulnerabilities") or [] if v.get("package")})
                if gid in items:
                    continue
                items[gid] = Item(gid, "github-advisory", a.get("summary") or "", (a.get("description") or "")[:4000],
                                  a.get("html_url") or "", (a.get("published_at") or "")[:10],
                                  ", ".join(affected), a.get("severity") or "")
    return list(items.values())


def fetch_arxiv(client: httpx.Client, max_results: int = 100) -> list[Item]:
    r = client.get("https://export.arxiv.org/api/query", headers=UA,
                   params={"search_query": ARXIV_QUERY, "sortBy": "submittedDate", "sortOrder": "descending",
                           "max_results": max_results})
    r.raise_for_status()
    ns = {"a": "http://www.w3.org/2005/Atom"}
    out = []
    for e in ET.fromstring(r.text).findall("a:entry", ns):
        url = e.findtext("a:id", "", ns).strip()
        out.append(Item("arxiv:" + url.rsplit("/", 1)[-1], "arxiv",
                        " ".join(e.findtext("a:title", "", ns).split()),
                        " ".join(e.findtext("a:summary", "", ns).split()),
                        url, e.findtext("a:published", "", ns)[:10]))
    return out


# ------------------------------------------------------------------ store

SCHEMA = """
CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, source TEXT, title TEXT, summary TEXT, url TEXT,
  published TEXT, packages TEXT, severity TEXT, tags TEXT, relevance INTEGER,
  status TEXT DEFAULT 'new', notes TEXT DEFAULT '');
CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(id UNINDEXED, title, summary, packages, tags);
"""


def connect(path: str = DB_PATH) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    db = sqlite3.connect(path)
    db.executescript(SCHEMA)
    return db


def upsert(db: sqlite3.Connection, items: list[Item]) -> int:
    new = 0
    for it in items:
        tags = tag(it.title + " " + it.summary)
        exists = db.execute("SELECT 1 FROM items WHERE id=?", (it.id,)).fetchone()
        new += 0 if exists else 1
        # Keep triage status and notes when an item is refreshed.
        db.execute("""INSERT INTO items (id, source, title, summary, url, published, packages, severity, tags, relevance)
                      VALUES (?,?,?,?,?,?,?,?,?,?)
                      ON CONFLICT(id) DO UPDATE SET title=excluded.title, summary=excluded.summary,
                        severity=excluded.severity, tags=excluded.tags, relevance=excluded.relevance""",
                   (it.id, it.source, it.title, it.summary, it.url, it.published, it.packages, it.severity,
                    ",".join(tags), relevance(it, tags)))
        db.execute("DELETE FROM items_fts WHERE id=?", (it.id,))
        db.execute("INSERT INTO items_fts (id, title, summary, packages, tags) VALUES (?,?,?,?,?)",
                   (it.id, it.title, it.summary, it.packages, ",".join(tags)))
    db.commit()
    return new


def search(db: sqlite3.Connection, query: str = "", tag_filter: str | None = None, since: str | None = None,
           limit: int = 20) -> list[tuple]:
    sql = "SELECT i.id, i.published, i.relevance, i.severity, i.tags, i.title, i.url FROM items i"
    args: list = []
    where = []
    if query:
        sql += " JOIN items_fts f ON f.id = i.id"
        where.append("items_fts MATCH ?")
        args.append(query)
    if tag_filter:
        where.append("(',' || i.tags || ',') LIKE ?")
        args.append(f"%,{tag_filter},%")
    if since:
        where.append("i.published >= ?")
        args.append(since)
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY i.relevance DESC, i.published DESC LIMIT ?"
    args.append(limit)
    return db.execute(sql, args).fetchall()


def digest(db: sqlite3.Connection, top: int = 25) -> str:
    total, = db.execute("SELECT COUNT(*) FROM items").fetchone()
    by_source = dict(db.execute("SELECT source, COUNT(*) FROM items GROUP BY source").fetchall())
    counts: dict[str, int] = {}
    for (tags,) in db.execute("SELECT tags FROM items"):
        for t in filter(None, tags.split(",")):
            counts[t] = counts.get(t, 0) + 1
    lines = ["# Agent threat digest", "",
             f"{total} items ({', '.join(f'{v} {k}' for k, v in sorted(by_source.items()))}).", "",
             "## Attack classes", "", "| Tag | Items |", "|---|---|"]
    lines += [f"| {t} | {n} |" for t, n in sorted(counts.items(), key=lambda x: -x[1])]
    lines += ["", f"## Top {top} by agent relevance", "", "| Score | Date | Severity | Tags | Item |", "|---|---|---|---|---|"]
    for id_, pub, rel, sev, tags, title, url in search(db, limit=top):
        lines.append(f"| {rel} | {pub} | {sev or '-'} | {tags or '-'} | [{title.replace('|', '/')}]({url}) |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("update")
    s = sub.add_parser("search")
    s.add_argument("query", nargs="?", default="")
    s.add_argument("--tag")
    s.add_argument("--since")
    s.add_argument("--limit", type=int, default=20)
    d = sub.add_parser("digest")
    d.add_argument("--out", default=os.path.join("kb", "DIGEST.md"))
    args = ap.parse_args(argv)
    db = connect()
    if args.cmd == "update":
        with httpx.Client(timeout=60, follow_redirects=True) as c:
            gh = fetch_github(c)
            ax = fetch_arxiv(c)
        print(f"github advisories: {len(gh)}, arxiv papers: {len(ax)}, new: {upsert(db, gh + ax)}")
    elif args.cmd == "search":
        for row in search(db, args.query, args.tag, args.since, args.limit):
            print(" | ".join(str(x) for x in row))
    else:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(digest(db))
        print("wrote", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
