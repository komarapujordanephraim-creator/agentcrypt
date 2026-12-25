# Changelog

## 2.2.0 (December 2026)

- New: `agentcrypt lock` records the reviewed MCP servers and approval settings, and `agentcrypt scan --lock FILE` reports what changed since (rules AC501 to AC506). This finds changes that break no other rule, such as one pinned version replaced by another.
- The GitHub Action has a `lock` input.
- Fix: a malformed server URL (for example an unclosed `[` in the host) or a permission list of the wrong type stopped the whole scan with an error.
- JSON output has a `lock` field. Without `--lock`, findings are the same as in 2.1.2.

## 2.1.2 (December 2026)

- Fix: AC403 no longer reports a shell call that appears only in a trailing code comment (for example `x = 1  # never call os.system( here`). This was a false positive, and it also made the repository's own CI self-scan fail since 2.1.0.
- New test: the repository scans itself clean with `--fail-on medium`, the same check CI runs.

## 2.1.1 (December 2026)

- Fix: a settings file passed on its own (`agentcrypt scan .claude/settings.json`) or its folder (`agentcrypt scan .claude`) was reported as "Files checked: 0", because the folder that names the file's kind was not part of the path being classified. The scanner now uses the last folders of the real path when the relative path alone is not enough, so all three ways of scanning give the same result. Found while scanning a public Claude Code configuration for an external review.

## 2.1.0 (December 2026)

- New rule AC403: MCP server runs shell commands (`child_process.exec`, `subprocess(..., shell=True)`, `os.system`, `spawn(..., {shell: true})` and similar). High inside a tool handler, medium elsewhere in MCP server code.
- AC402 no longer flags zero-width joiners (U+200C / U+200D) used inside Persian, Arabic, Urdu and Indic words, where they are normal spelling. Hidden zero-width characters elsewhere are still reported.

## 2.0.0 (December 2026)

Rewrite of AgentCrypt Scan with structured parsing instead of line patterns.

- Understands MCP configs for Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Cline, Gemini CLI and Codex (JSON, JSONC and TOML).
- 24 rules in four groups: MCP servers (AC1xx), agent permissions (AC2xx), instruction files (AC3xx), tool poisoning in MCP server source (AC4xx).
- Secrets are masked in every output; references such as `${env:NAME}`, `${input:id}` and `$NAME` are recognised as safe.
- Baselines (`--write-baseline` / `--baseline`) and inline `agentcrypt: ignore[RULE]` comments.
- Text, JSON, SARIF 2.1.0 (with security-severity), Markdown and a standalone HTML report.
- Tested against the official MCP servers, both MCP SDKs, OpenAI Codex, the GitHub MCP server and VS Code Copilot Chat after tuning, the only findings left were real ones (example configs with unpinned servers).
- Zero dependencies, Python 3.9+.
