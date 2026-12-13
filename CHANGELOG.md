# Changelog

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
