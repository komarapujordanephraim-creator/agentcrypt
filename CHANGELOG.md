# Changelog

## 2.0.0 (December 2026)

Rewrite of AgentCrypt Scan with structured parsing instead of line patterns.

- Understands MCP configs for Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Cline, Gemini CLI and Codex (JSON, JSONC and TOML).
- 24 rules in four groups: MCP servers (AC1xx), agent permissions (AC2xx), instruction files (AC3xx), tool poisoning in MCP server source (AC4xx).
- Secrets are masked in every output; references such as `${env:NAME}`, `${input:id}` and `$NAME` are recognised as safe.
- Baselines (`--write-baseline` / `--baseline`) and inline `agentcrypt: ignore[RULE]` comments.
- Text, JSON, SARIF 2.1.0 (with security-severity), Markdown and a standalone HTML report.
- Tested against the official MCP servers, both MCP SDKs, OpenAI Codex, the GitHub MCP server and VS Code Copilot Chat after tuning, the only findings left were real ones (example configs with unpinned servers).
- Zero dependencies, Python 3.9+.
