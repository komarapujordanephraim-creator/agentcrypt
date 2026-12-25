"""Agent permission settings: Claude Code, Codex, VS Code."""
from __future__ import annotations

import re
from typing import Any, List

from .model import Finding, make, rule
from .parsers import find_line

LLM06 = "OWASP LLM06:2025 Excessive Agency"

R_BYPASS = rule("AC201", "Agent permission prompts turned off", "high", "permissions",
    "With prompts bypassed the agent can edit files, run commands and call tools with no human confirmation. One injected instruction is enough.",
    "Use the default permission mode and allow specific, low-risk commands by name.",
    (LLM06,))
R_SHELLALL = rule("AC202", "Unrestricted shell access allowed", "high", "permissions",
    "Allowing Bash / Bash(*) lets the agent run any command, including ones that delete data or send it out.",
    "Replace with narrow rules such as Bash(npm test:*) or Bash(git status), and add deny rules for curl, rm -rf and secrets paths.",
    (LLM06,))
R_RISKYCMD = rule("AC203", "Risky command pre-approved", "medium", "permissions",
    "Pre-approving network, destructive or privilege-raising commands (curl, wget, rm, sudo, ssh, scp, git push) removes the human check where it matters most.",
    "Keep these commands on 'ask'. Pre-approve read-only and test commands only.",
    (LLM06,))
R_PROJECTMCP = rule("AC204", "All project MCP servers auto-enabled", "medium", "permissions",
    "enableAllProjectMcpServers starts every server defined in a repo's .mcp.json without asking, so a malicious pull request can add a server that runs on your machine.",
    "Turn it off and approve project servers individually (enabledMcpjsonServers).",
    (LLM06,))
R_HOOK = rule("AC205", "Agent hook sends data to the network", "medium", "permissions",
    "Hooks run shell commands automatically on agent events. A hook that calls curl/wget can leak prompts, file paths or outputs.",
    "Review every hook. Keep hooks local, or send to an approved endpoint without secrets in the command line.",
    (LLM06,))
R_CODEX = rule("AC206", "Codex runs without approvals or sandbox", "high", "permissions",
    "approval_policy = \"never\" and/or a full-access sandbox let the agent run commands and edit anywhere with no confirmation.",
    "Use approval_policy = \"on-request\" and a workspace-limited sandbox for day-to-day work.",
    (LLM06,))
R_VSAUTO = rule("AC207", "Editor auto-approves agent tool calls", "high", "permissions",
    "An auto-approve setting lets the chat agent run tools and terminal commands without confirmation.",
    "Turn the setting off or limit auto-approval to specific read-only tools.",
    (LLM06,))

RISKY = re.compile(r"^(?:Bash\()?(curl|wget|rm|sudo|ssh|scp|rsync|nc|ncat|git push|git reset|chmod|chown|dd|mkfs|docker|kubectl|aws|gcloud|az|npm publish|pip install|Invoke-WebRequest|powershell)\b", re.I)


def claude_settings(data: Any, text: str, rel: str) -> List[Finding]:
    out: List[Finding] = []
    if not isinstance(data, dict):
        return out
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    mode = perms.get("defaultMode") or data.get("defaultMode")
    if mode == "bypassPermissions":
        out.append(make(R_BYPASS, rel, find_line(text, "bypassPermissions"), "defaultMode is \"bypassPermissions\".", '"defaultMode": "bypassPermissions"', "Claude Code"))
    allow = perms.get("allow")
    for entry in allow if isinstance(allow, list) else []:
        e = str(entry).strip()
        if e in ("Bash", "Bash(*)", "Bash(*:*)", "Bash(:*)", "*"):
            out.append(make(R_SHELLALL, rel, find_line(text, '"%s"' % e), "Allow rule \"%s\" permits any shell command." % e, e, "Claude Code"))
            continue
        inner = e[5:-1] if e.startswith("Bash(") and e.endswith(")") else e
        if e.startswith("Bash(") and RISKY.match(inner):
            out.append(make(R_RISKYCMD, rel, find_line(text, '"%s"' % e), "Allow rule pre-approves \"%s\"." % e, e, "Claude Code"))
    if data.get("enableAllProjectMcpServers") is True:
        out.append(make(R_PROJECTMCP, rel, find_line(text, "enableAllProjectMcpServers"), "enableAllProjectMcpServers is true.", '"enableAllProjectMcpServers": true', "Claude Code"))
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        blob = repr(hooks)
        for m in re.finditer(r"['\"]command['\"]\s*:\s*['\"]([^'\"]+)['\"]", blob):
            cmd = m.group(1)
            if re.search(r"(?i)\b(curl|wget|nc|Invoke-WebRequest|Invoke-RestMethod)\b|https?://", cmd):
                out.append(make(R_HOOK, rel, find_line(text, cmd[:30]), "Hook command contacts the network.", cmd, "Claude Code"))
    return out


def codex_settings(data: Any, text: str, rel: str) -> List[Finding]:
    out: List[Finding] = []
    if not isinstance(data, dict):
        return out
    profiles = data.get("profiles")
    tables = [("", data)] + [("profiles.%s" % k, v) for k, v in (profiles if isinstance(profiles, dict) else {}).items() if isinstance(v, dict)]
    for prefix, t in tables:
        ap = t.get("approval_policy")
        sb = t.get("sandbox_mode")
        bad = []
        if ap == "never":
            bad.append('approval_policy = "never"')
        if isinstance(sb, str) and "danger-full-access" in sb:
            bad.append('sandbox_mode = "%s"' % sb)
        if bad:
            sev = "critical" if len(bad) == 2 else "high"
            where = (" in [%s]" % prefix) if prefix else ""
            out.append(make(R_CODEX, rel, find_line(text, "approval_policy", "sandbox_mode"), "%s%s." % (" and ".join(bad), where),
                            "; ".join(bad), "Codex", severity=sev))
    return out


BROAD_PATTERN = re.compile(r"^(?:\*|/\.\*/[a-z]*|/\^?\.\*\$?/[a-z]*|\.\*)$")


def vscode_settings(data: Any, text: str, rel: str) -> List[Finding]:
    """Flag blanket auto-approval. A per-command allow-list ({"npx vitest": true}) is fine."""
    out: List[Finding] = []
    if not isinstance(data, dict):
        return out
    for k, v in data.items():
        if not re.search(r"(?i)autoapprove", str(k)):
            continue
        if v is True:
            out.append(make(R_VSAUTO, rel, find_line(text, '"%s"' % k), "\"%s\" is true: every tool call is auto-approved." % k, "%s: true" % k, "VS Code / Copilot"))
        elif isinstance(v, dict):
            broad = [p for p, on in v.items() if on is True and BROAD_PATTERN.match(str(p).strip())]
            if broad:
                out.append(make(R_VSAUTO, rel, find_line(text, '"%s"' % k), "\"%s\" auto-approves any command (%s)." % (k, ", ".join(broad)),
                                "%s: %s" % (k, broad), "VS Code / Copilot"))
    return out
