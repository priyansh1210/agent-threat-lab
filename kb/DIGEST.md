# Agent threat digest

573 items (100 arxiv, 473 github-advisory).

## Attack classes

| Tag | Items |
|---|---|
| auth | 159 |
| rce | 128 |
| data-leakage | 81 |
| dos | 79 |
| mcp | 77 |
| prompt-injection | 60 |
| path-traversal | 51 |
| ssrf | 41 |
| deserialization | 34 |
| jailbreak | 21 |
| sql-injection | 9 |
| tool-poisoning | 4 |
| backdoor | 1 |

## Top 25 by agent relevance

| Score | Date | Severity | Tags | Item |
|---|---|---|---|---|
| 10 | 2026-10-07 | critical | prompt-injection,rce,ssrf,data-leakage,auth | [Flowise Prompt Injection to RCE and SSRF via CSV/Airtable Agent Python Validator Bypass](https://github.com/advisories/GHSA-w7x8-q2gp-5cgg) |
| 10 | 2026-08-04 | critical | prompt-injection,rce,auth | [Flowise: CSV Agent Prompt Injection Remote Code Execution Vulnerability](https://github.com/advisories/GHSA-5xvg-pmgg-3mxr) |
| 10 | 2026-06-26 | critical | mcp,rce,auth | [Duplicate Advisory: Flowise has unsandboxed remote code execution via Custom MCP](https://github.com/advisories/GHSA-q2xp-j85q-883h) |
| 10 | 2026-06-20 | critical | prompt-injection,rce,ssrf,data-leakage,dos | [Duplicate Advisory: Flowise OverrideConfig security vulnerability](https://github.com/advisories/GHSA-5w6g-rc45-wvv9) |
| 10 | 2026-04-21 | critical | prompt-injection,rce | [Flowise: CSV Agent Prompt Injection Remote Code Execution Vulnerability](https://github.com/advisories/GHSA-3hjv-c53m-58jj) |
| 10 | 2026-04-18 | critical | prompt-injection,rce | [Flowise: Airtable_Agent Code Injection Remote Code Execution Vulnerability](https://github.com/advisories/GHSA-v38x-c887-992f) |
| 10 | 2026-04-16 | critical | mcp,rce | [Flowise: Authenticated RCE Via MCP Adapters](https://github.com/advisories/GHSA-c9gw-hvqq-f33r) |
| 10 | 2025-10-06 | critical | mcp,rce | [Flowise vulnerable to RCE via Dynamic function constructor injection](https://github.com/advisories/GHSA-hmgh-466j-fx4c) |
| 10 | 2025-07-09 | critical | mcp,rce,auth | [mcp-remote exposed to OS command injection via untrusted MCP server connections](https://github.com/advisories/GHSA-6xpm-ggf7-wc3p) |
| 10 | 2025-06-13 | critical | mcp,rce,auth | [MCP Inspector proxy server lacks authentication between the Inspector client and proxy](https://github.com/advisories/GHSA-7f8r-222p-6f5g) |
| 10 | 2024-04-10 | critical | prompt-injection,rce | [llama-index-core Prompt Injection vulnerability leading to Arbitrary Code Execution](https://github.com/advisories/GHSA-wvpx-g427-q9wc) |
| 10 | 2023-10-21 | critical | prompt-injection,rce,sql-injection | [Langchain SQL Injection vulnerability](https://github.com/advisories/GHSA-8h5w-f6q9-wg35) |
| 10 | 2023-04-05 | critical | prompt-injection,rce | [LangChain vulnerable to code injection](https://github.com/advisories/GHSA-fprp-p869-w6q2) |
| 9 | 2026-11-19 | high | mcp,auth | [Model Context Protocol Python SDK: OAuth client could send credentials to an authorization server chosen by the MCP server](https://github.com/advisories/GHSA-qx49-fqc8-xw99) |
| 9 | 2026-10-27 | high | mcp,rce,auth | [LiteLLM: Privilege Escalation to Proxy Admin via Cross-Domain Reuse of the Salt Key](https://github.com/advisories/GHSA-7hp6-4w63-5g45) |
| 9 | 2026-10-06 | high | mcp,auth | [MCP TypeScript SDK: OAuth client could send credentials to an authorization server chosen by the MCP server](https://github.com/advisories/GHSA-6qxp-vccf-f47h) |
| 9 | 2026-08-04 | high | mcp,rce,auth | [Flowise: CVE-2025-8943 Patch Bypass: npm_config_yes bypasses MCP environment variable blocklist (Unauthenticated RCE)](https://github.com/advisories/GHSA-xc48-889x-5qmw) |
| 9 | 2026-08-04 | high | mcp,ssrf | [Flowise: SSRF Protection Bypass via IPv4-Mapped IPv6 Addresses](https://github.com/advisories/GHSA-c6xh-wv4j-ppv5) |
| 9 | 2026-07-22 | high | mcp,auth | [LiteLLM: MCP Authentication Bypass via OAuth2 Passthrough Fallback](https://github.com/advisories/GHSA-7488-6r32-c95q) |
| 9 | 2026-05-14 | high | mcp,rce,auth | [Flowise has an MCP Security Bypass that Enables RCE](https://github.com/advisories/GHSA-m99r-2hxc-cp3q) |
| 9 | 2026-05-13 | high | prompt-injection,ssrf,data-leakage,deserialization | [LangSmith SDK: Public prompt pull deserializes untrusted manifests without trust boundary warning](https://github.com/advisories/GHSA-3644-q5cj-c5c7) |
| 9 | 2026-04-25 | high | mcp,auth | [LiteLLM: Authenticated command execution via MCP stdio test endpoints](https://github.com/advisories/GHSA-v4p8-mg3p-g94g) |
| 9 | 2026-04-16 | high | prompt-injection,ssrf,data-leakage,auth | [Flowise:  APIChain Prompt Injection SSRF in GET/POST API Chains](https://github.com/advisories/GHSA-6r77-hqx7-7vw8) |
| 9 | 2026-04-16 | high | mcp,rce,auth | [Flowise: Parameter Override Bypass Remote Command Execution](https://github.com/advisories/GHSA-cvrr-qhgw-2mm6) |
| 9 | 2026-04-16 | high | prompt-injection,rce | [Flowise: Remote code execution vulnerability in AirtableAgent.ts caused by lack of input verification when using `Pandas`.](https://github.com/advisories/GHSA-f228-chmx-v6j6) |
