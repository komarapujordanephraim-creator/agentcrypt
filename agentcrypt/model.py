"""Core data types: rules, findings and the rule registry."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # lower = worse


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str          # mcp | permissions | instructions | tool-poisoning
    why: str
    fix: str
    refs: tuple = ()       # e.g. ("OWASP LLM01:2025",)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    file: str
    line: int
    message: str
    evidence: str
    fix: str
    why: str = ""
    refs: List[str] = field(default_factory=list)
    client: str = ""       # e.g. "Claude Code", "Cursor", "VS Code"
    server: str = ""       # MCP server name, when relevant

    @property
    def fingerprint(self) -> str:
        """Stable id for baselines: rule + file + server + normalised evidence (not line number)."""
        raw = "|".join([self.rule_id, self.file.replace("\\", "/"), self.server, " ".join(self.evidence.split())])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint
        return d


REGISTRY: Dict[str, Rule] = {}


def rule(id: str, title: str, severity: str, category: str, why: str, fix: str, refs=()) -> Rule:
    assert severity in SEVERITIES, severity
    r = Rule(id, title, severity, category, why, fix, tuple(refs))
    REGISTRY[id] = r
    return r


def make(r: Rule, file: str, line: int, message: str, evidence: str,
         client: str = "", server: str = "", severity: Optional[str] = None) -> Finding:
    ev = evidence.strip()
    if len(ev) > 200:
        ev = ev[:197] + "..."
    return Finding(rule_id=r.id, title=r.title, severity=severity or r.severity, category=r.category,
                   file=file, line=max(1, line), message=message, evidence=ev, fix=r.fix, why=r.why,
                   refs=list(r.refs), client=client, server=server)
