"""Find agent-related files and decide what kind each one is."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Iterator, List, Optional

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".tox",
             ".mypy_cache", ".pytest_cache", "site-packages", ".next", ".cache", "target", "vendor"}
MAX_BYTES = 2_000_000

MCP_JSON_NAMES = {"mcp.json", ".mcp.json", "claude_desktop_config.json", "mcp_config.json", "mcp-config.json",
                  "cline_mcp_settings.json", "mcp_settings.json"}
INSTRUCTION_NAMES = {"agents.md", "claude.md", "claude.local.md", "gemini.md", "skill.md", ".cursorrules",
                     ".windsurfrules", ".clinerules", "copilot-instructions.md", "agent.md", "rules.md"}
SOURCE_EXT = {".py", ".ts", ".tsx", ".js", ".mjs", ".cjs"}
MCP_SOURCE_HINT = re.compile(r"(?:modelcontextprotocol|FastMCP|from\s+mcp\b|import\s+mcp\b|McpServer|@mcp\.tool|server\.tool\(|registerTool\()")


@dataclass
class Target:
    path: str        # absolute
    rel: str         # relative to scan root, forward slashes
    kind: str        # mcp_json | claude_settings | gemini_settings | codex_toml | instructions | source
    client: str      # best guess at the agent client


def _client_for(rel_lower: str, name: str) -> str:
    if ".cursor/" in rel_lower or name == ".cursorrules":
        return "Cursor"
    if ".vscode/" in rel_lower or name.endswith(".instructions.md") or name == "copilot-instructions.md":
        return "VS Code / Copilot"
    if ".claude/" in rel_lower or name in ("claude.md", "claude.local.md", ".mcp.json"):
        return "Claude Code"
    if name == "claude_desktop_config.json":
        return "Claude Desktop"
    if ".gemini/" in rel_lower or name == "gemini.md":
        return "Gemini CLI"
    if ".codex/" in rel_lower:
        return "Codex"
    if ".windsurf" in rel_lower or name in (".windsurfrules", "mcp_config.json"):
        return "Windsurf"
    if "cline" in name:
        return "Cline"
    if name == "agents.md":
        return "Any agent (AGENTS.md)"
    if name == "skill.md":
        return "Agent skill"
    return ""


def classify(rel: str) -> Optional[str]:
    low = rel.lower()
    name = low.rsplit("/", 1)[-1]
    if name in ("settings.json", "settings.local.json") and "/.claude/" in "/" + low:
        return "claude_settings"
    if name == "settings.json" and "/.gemini/" in "/" + low:
        return "gemini_settings"
    if name == "settings.json" and "/.vscode/" in "/" + low:
        return "vscode_settings"
    if name == "config.toml" and "/.codex/" in "/" + low:
        return "codex_toml"
    if name in MCP_JSON_NAMES:
        return "mcp_json"
    if name in INSTRUCTION_NAMES or name.endswith((".mdc", ".instructions.md", ".prompt.md", ".chatmode.md")):
        return "instructions"
    if name.endswith(".md") and any(seg in "/" + low for seg in ("/.claude/commands/", "/.claude/agents/", "/skills/", "/.cursor/rules/", "/.github/prompts/", "/.github/instructions/")):
        return "instructions"
    if os.path.splitext(name)[1] in SOURCE_EXT:
        return "source"
    if name.endswith(".json") or name.endswith(".toml"):
        return "maybe_config"
    return None


def _tail(folder: str, depth: int = 2) -> str:
    """The last `depth` folder names of an absolute path, forward slashes."""
    parts = [p for p in os.path.abspath(folder).replace(os.sep, "/").split("/") if p]
    return "/".join(parts[-depth:])


def _with_context(rel: str, ctx: str):
    """Classify rel; if that gives nothing specific, retry with the scan
    root's own folder names in front (scanning .claude/ or a single
    .claude/settings.json directly). Returns (rel_to_report, kind)."""
    k = classify(rel)
    if k not in (None, "maybe_config", "source") or not ctx:
        return rel, k
    wide = ctx + "/" + rel
    k2 = classify(wide)
    if k2 not in (None, "maybe_config", "source"):
        # report from the agent folder onwards, not the user's whole path
        low = wide.lower()
        for marker in (".claude/", ".gemini/", ".vscode/", ".codex/", ".cursor/", ".github/", "skills/"):
            i = low.rfind(marker)
            if i != -1:
                return wide[i:], k2
        return wide, k2
    return rel, k


def walk(root: str, extra_skip: Optional[List[str]] = None) -> Iterator[Target]:
    root = os.path.abspath(root)
    skip = SKIP_DIRS | set(extra_skip or [])
    if os.path.isfile(root):
        rel = os.path.basename(root)
        # A file passed on its own loses the folders that name its kind
        # (.claude/settings.json scanned directly is just "settings.json").
        # Fall back to the last folders of its real path.
        rel, k = _with_context(rel, _tail(os.path.dirname(root)))
        if k:
            yield Target(root, rel, k, _client_for(rel.lower(), os.path.basename(rel).lower()))
        return
    ctx = _tail(root)
    for dp, dns, fns in os.walk(root, followlinks=False):
        dns[:] = sorted(d for d in dns if d not in skip and not os.path.islink(os.path.join(dp, d)))
        for fn in sorted(fns):
            full = os.path.join(dp, fn)
            if os.path.islink(full):
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            rel, k = _with_context(rel, ctx)
            if not k:
                continue
            try:
                if os.path.getsize(full) > MAX_BYTES:
                    continue
            except OSError:
                continue
            yield Target(full, rel, k, _client_for(rel.lower(), fn.lower()))


def read_text(path: str) -> Optional[str]:
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_BYTES + 1)
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")
