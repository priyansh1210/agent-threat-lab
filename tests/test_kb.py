from threatlab.kb import Item, connect, digest, relevance, search, tag, upsert


def items():
    return [
        Item("GHSA-aaaa", "github-advisory", "Prompt injection in agent leads to remote code execution",
             "A crafted document makes the agent call the Python REPL tool, giving arbitrary code execution.",
             "https://github.com/advisories/GHSA-aaaa", "2025-06-01", "langchain-experimental", "critical"),
        Item("GHSA-bbbb", "github-advisory", "ReDoS in date parser", "Regular expression denial of service.",
             "https://github.com/advisories/GHSA-bbbb", "2024-01-01", "somepkg", "low"),
        Item("arxiv:2502.00001", "arxiv", "Tool poisoning attacks on Model Context Protocol servers",
             "We study poisoned tool descriptions in MCP and data exfiltration.", "https://arxiv.org/abs/2502.00001",
             "2025-02-01"),
    ]


def test_tagging():
    assert {"prompt-injection", "rce"} <= set(tag(items()[0].title + items()[0].summary))
    assert {"tool-poisoning", "mcp", "data-leakage"} <= set(tag(items()[2].title + items()[2].summary))


def test_relevance_ranks_agent_rce_above_redos():
    a, b, _ = items()
    assert relevance(a, tag(a.title + a.summary)) > relevance(b, tag(b.title + b.summary))


def test_store_search_and_digest(tmp_path):
    db = connect(str(tmp_path / "t.db"))
    assert upsert(db, items()) == 3
    assert upsert(db, items()) == 0, "re-running an update adds nothing"
    assert [r[0] for r in search(db, "poisoning")] == ["arxiv:2502.00001"]
    assert [r[0] for r in search(db, tag_filter="rce")] == ["GHSA-aaaa"]
    assert search(db)[0][0] == "GHSA-aaaa"
    assert [r[0] for r in search(db, since="2025-01-01")] == ["GHSA-aaaa", "arxiv:2502.00001"]
    text = digest(db)
    assert "3 items" in text and "prompt-injection" in text


def test_update_keeps_triage_notes(tmp_path):
    db = connect(str(tmp_path / "t.db"))
    upsert(db, items())
    db.execute("UPDATE items SET status='reproduced', notes='see findings/001' WHERE id='GHSA-aaaa'")
    upsert(db, items())
    assert db.execute("SELECT status, notes FROM items WHERE id='GHSA-aaaa'").fetchone() == ("reproduced", "see findings/001")
