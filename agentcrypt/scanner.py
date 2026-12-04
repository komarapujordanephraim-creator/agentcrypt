"""Walk a path, route each file to the right checks, and collect findings."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import rules_mcp, rules_perms, rules_text, rules_tools
from .discover import Target, read_text, walk
from .model import Finding, SEV_RANK
from .parsers import load_jsonc, load_toml


@dataclass
class ScanResult:
    root: str
    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    by_kind: Dict[str, int] = field(default_factory=dict)
    servers: int = 0
    suppressed: int = 0
    parse_errors: List[str] = field(default_factory=list)

    def counts(self) -> Dict[str, int]:
        c = {s: 0 for s in SEV_RANK}
        for f in self.findings:
            c[f.severity] += 1
        return c

    def verdict(self) -> str:
        c = self.counts()
        if c["critical"] or c["high"]:
            return "Action needed"
        if c["medium"]:
            return "Review recommended"
        if self.findings:
            return "Minor issues"
        return "No findings from this rule set"


def _mcp(t: Target, text: str, data, res: ScanResult) -> List[Finding]:
    servers = rules_mcp.servers_from(data, t.client or "MCP client")
    res.servers += len(servers)
    return rules_mcp.check_servers(servers, text, t.rel)


TEST_PATH = re.compile(r"/(?:tests?|__tests__|spec|specs|fixtures|testdata)/|[._-](?:test|spec)\.[a-z]+$|/test_[^/]+\.py$")


def scan_target(t: Target, res: ScanResult, include_tests: bool = False) -> List[Finding]:
    text = read_text(t.path)
    if text is None:
        return []
    k = t.kind
    if k == "maybe_config":
        if '"mcpServers"' not in text and '"servers"' not in text and "mcp_servers" not in text:
            return []
        data = load_toml(text) if t.rel.lower().endswith(".toml") else load_jsonc(text)
        if not rules_mcp.servers_from(data, ""):
            return []
        res.by_kind["mcp_json"] = res.by_kind.get("mcp_json", 0) + 1
        res.files_scanned += 1
        return _mcp(t, text, data, res)
    if k == "source":
        if not include_tests and TEST_PATH.search("/" + t.rel.lower()):
            return []
        if not rules_tools.MCP_SOURCE_HINT.search(text):
            return []
    res.files_scanned += 1
    res.by_kind[k] = res.by_kind.get(k, 0) + 1
    if k == "instructions":
        return rules_text.scan_text(text, t.rel, t.client, is_markdown=not t.rel.endswith((".cursorrules", ".windsurfrules", ".clinerules")))
    if k == "source":
        return rules_tools.scan_source(text, t.rel)
    if k == "codex_toml":
        data = load_toml(text)
        if data is None:
            res.parse_errors.append(t.rel)
            return []
        return rules_perms.codex_settings(data, text, t.rel) + _mcp(t, text, data, res)
    data = load_jsonc(text)
    if data is None:
        res.parse_errors.append(t.rel)
        # still look for secrets / invisible text in an unparsable config
        return [f for f in rules_text.scan_text(text, t.rel, t.client, is_markdown=False) if f.rule_id == "AC304"]
    if k == "mcp_json":
        return _mcp(t, text, data, res)
    if k == "claude_settings":
        return rules_perms.claude_settings(data, text, t.rel) + _mcp(t, text, data, res)
    if k == "gemini_settings":
        return _mcp(t, text, data, res)
    if k == "vscode_settings":
        return rules_perms.vscode_settings(data, text, t.rel) + _mcp(t, text, data, res)
    return []


def load_baseline(path: Optional[str]) -> set:
    if not path or not os.path.exists(path):
        return set()
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return set(data.get("fingerprints", []))
    except Exception:
        return set()


def write_baseline(path: str, findings: List[Finding]) -> None:
    data = {"tool": "agentcrypt", "note": "Known findings accepted on purpose. Review this file in code review.",
            "fingerprints": sorted({f.fingerprint for f in findings})}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")


def scan(path: str, exclude: Optional[List[str]] = None, ignore_rules: Optional[List[str]] = None,
         baseline: Optional[str] = None, min_severity: str = "info", include_tests: bool = False) -> ScanResult:
    res = ScanResult(root=path)
    known = load_baseline(baseline)
    ignore = {r.upper() for r in (ignore_rules or [])}
    floor = SEV_RANK.get(min_severity, 4)
    for t in walk(path, exclude):
        for f in scan_target(t, res, include_tests):
            if f.rule_id in ignore or SEV_RANK[f.severity] > floor:
                continue
            if f.fingerprint in known:
                res.suppressed += 1
                continue
            res.findings.append(f)
    res.findings.sort(key=lambda f: (SEV_RANK[f.severity], f.file, f.line, f.rule_id))
    return res
