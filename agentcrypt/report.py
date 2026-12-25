"""Output formats: text, JSON, SARIF 2.1.0, Markdown and a standalone HTML report."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import List

from . import __version__
from .model import REGISTRY, SEVERITIES, Finding
from .scanner import ScanResult

REPO = "https://github.com/komarapujordanephraim-creator/agentcrypt"
DISCLAIMER = ("AgentCrypt is pattern-based. It can miss real issues and can flag harmless text. "
              "A clean result does not prove an agent setup is safe. Use it as a starting point for review.")
COLORS = {"critical": "\033[1;91m", "high": "\033[91m", "medium": "\033[93m", "low": "\033[94m", "info": "\033[37m"}
RESET = "\033[0m"


def text(res: ScanResult, color: bool = False) -> str:
    c = res.counts()
    kinds = ", ".join("%s: %d" % (k.replace("_", " "), v) for k, v in sorted(res.by_kind.items())) or "none"
    lines = ["AgentCrypt %s  \u00b7  %s" % (__version__, res.root),
             "Files checked: %d (%s)   MCP servers: %d   Suppressed by baseline: %d" % (res.files_scanned, kinds, res.servers, res.suppressed),
             "Findings: %d  (critical %d, high %d, medium %d, low %d)   Verdict: %s" % (
                 len(res.findings), c["critical"], c["high"], c["medium"], c["low"], res.verdict()), ""]
    if res.lock:
        changes = sum(1 for f in res.findings if f.category == "drift")
        lines.insert(3, "Compared with lock: %s (%s)" % (res.lock, "%d change(s)" % changes if changes else "no changes"))
    for f in res.findings:
        tag = "[%s]" % f.severity.upper()
        if color:
            tag = COLORS[f.severity] + tag + RESET
        where = "%s:%d" % (f.file, f.line)
        lines.append("%-11s %s %s  %s" % (tag, f.rule_id, f.title, where))
        lines.append("            %s" % f.message)
        if f.evidence:
            lines.append("            > %s" % f.evidence)
        lines.append("            Fix: %s" % f.fix)
        lines.append("")
    if res.parse_errors:
        lines.append("Could not parse: " + ", ".join(res.parse_errors))
        lines.append("")
    lines.append(DISCLAIMER)
    return "\n".join(lines)


def to_json(res: ScanResult) -> str:
    return json.dumps({
        "tool": "agentcrypt", "version": __version__, "root": res.root,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "files_scanned": res.files_scanned, "by_kind": res.by_kind, "mcp_servers": res.servers,
        "suppressed": res.suppressed, "lock": res.lock, "parse_errors": res.parse_errors,
        "counts": res.counts(), "verdict": res.verdict(),
        "findings": [f.to_dict() for f in res.findings],
        "disclaimer": DISCLAIMER,
    }, indent=2, ensure_ascii=False)


SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


def to_sarif(res: ScanResult) -> str:
    used = sorted({f.rule_id for f in res.findings})
    rules = []
    for rid in used:
        r = REGISTRY[rid]
        rules.append({
            "id": rid, "name": r.title.replace(" ", ""),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.why},
            "help": {"text": r.fix, "markdown": "**Why:** %s\n\n**Fix:** %s" % (r.why, r.fix)},
            "helpUri": "%s#%s" % (REPO, rid.lower()),
            "properties": {"tags": ["security", "ai-agents", r.category] + list(r.refs),
                           "security-severity": SECURITY_SEVERITY[r.severity]},
            "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
        })
    results = []
    for f in res.findings:
        results.append({
            "ruleId": f.rule_id, "level": SARIF_LEVEL[f.severity],
            "message": {"text": "%s %s" % (f.message, ("Fix: " + f.fix) if f.fix else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file, "uriBaseId": "%SRCROOT%"},
                                                "region": {"startLine": f.line}}}],
            "partialFingerprints": {"agentcrypt/v1": f.fingerprint},
            "properties": {"severity": f.severity, "client": f.client, "server": f.server},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "AgentCrypt", "version": __version__, "informationUri": REPO, "rules": rules}},
                  "results": results, "originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///"}}}],
    }, indent=2, ensure_ascii=False)


def to_markdown(res: ScanResult) -> str:
    c = res.counts()
    out = ["# AgentCrypt report", "",
           "**Verdict:** %s  " % res.verdict(),
           "**Findings:** %d (critical %d \u00b7 high %d \u00b7 medium %d \u00b7 low %d) \u00b7 files checked %d \u00b7 MCP servers %d" % (
               len(res.findings), c["critical"], c["high"], c["medium"], c["low"], res.files_scanned, res.servers), ""]
    if res.findings:
        out += ["| Severity | Rule | Where | What |", "|---|---|---|---|"]
        for f in res.findings:
            msg = f.message.replace("|", "\\|")
            out.append("| %s | %s %s | `%s:%d` | %s |" % (f.severity.upper(), f.rule_id, f.title, f.file, f.line, msg))
        out.append("")
        out.append("## How to fix")
        for rid in sorted({f.rule_id for f in res.findings}):
            r = REGISTRY[rid]
            out.append("- **%s %s:** %s" % (rid, r.title, r.fix))
    out += ["", "_%s_" % DISCLAIMER]
    return "\n".join(out)


def _e(s) -> str:
    return html.escape(str(s), quote=True)


def to_html(res: ScanResult) -> str:
    c = res.counts()
    rows = []
    for f in res.findings:
        rows.append(
            "<tr data-sev='%s'><td><span class='sev %s'>%s</span></td><td><code>%s</code><br>%s</td><td><code>%s:%d</code>%s</td>"
            "<td>%s<details><summary>Evidence &amp; fix</summary><pre>%s</pre><p><b>Why:</b> %s</p><p><b>Fix:</b> %s</p><p class='refs'>%s</p></details></td></tr>" % (
                _e(f.severity), _e(f.severity), _e(f.severity.upper()), _e(f.rule_id), _e(f.title), _e(f.file), f.line,
                ("<br><small>%s</small>" % _e(f.client)) if f.client else "", _e(f.message), _e(f.evidence), _e(f.why), _e(f.fix), _e(" \u00b7 ".join(f.refs))))
    stats = "".join("<div class='stat'><b class='%s'>%d</b><span>%s</span></div>" % (s, c[s], s) for s in SEVERITIES[:4])
    filters = "".join("<button data-f='%s'>%s</button>" % (s, s.upper()) for s in ["all"] + list(SEVERITIES[:4]))
    body = "\n".join(rows) or "<tr><td colspan='4'>No findings from this rule set. This does not prove the setup is safe.</td></tr>"
    page = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>AgentCrypt report</title>
<style>
:root{--bg:#04060c;--fg:#eef2ff;--mut:#9aa8c7;--cy:#22d3ee;--vi:#a78bfa;--line:rgba(148,163,196,.18)}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
.wrap{max-width:1160px;margin:0 auto;padding:32px 20px}h1{font-size:30px;margin:6px 0}.eb{font:600 12px ui-monospace,monospace;letter-spacing:.2em;color:var(--cy)}
.mut{color:var(--mut)}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0}
.stat{border:1px solid var(--line);border-radius:16px;padding:14px;background:rgba(255,255,255,.04)}.stat b{font-size:30px;display:block}.stat span{color:var(--mut);text-transform:uppercase;font-size:12px;letter-spacing:.1em}
b.critical{color:#ff4d6d}b.high{color:#ff9f43}b.medium{color:#f5c451}b.low{color:#60a5fa}
.bar{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}button{background:rgba(255,255,255,.06);color:var(--fg);border:1px solid var(--line);border-radius:999px;padding:6px 14px;cursor:pointer}
button[aria-pressed=true]{background:#fff;color:#04060c}input{background:rgba(0,0,0,.4);color:var(--fg);border:1px solid var(--line);border-radius:10px;padding:8px 12px;min-width:240px}
table{width:100%;border-collapse:collapse;margin-top:10px}td,th{text-align:left;padding:10px;border-bottom:1px solid var(--line);vertical-align:top}th{font:600 11px ui-monospace,monospace;letter-spacing:.14em;color:var(--cy)}
.sev{font:700 11px ui-monospace,monospace;padding:3px 8px;border-radius:6px;border:1px solid}.sev.critical{color:#ff4d6d}.sev.high{color:#ff9f43}.sev.medium{color:#f5c451}.sev.low{color:#60a5fa}.sev.info{color:#9aa8c7}
pre{white-space:pre-wrap;word-break:break-all;background:#02040a;border:1px solid var(--line);border-radius:10px;padding:10px;font-size:13px}
code{font-family:ui-monospace,monospace;color:var(--cy)}summary{cursor:pointer;color:var(--vi);margin-top:6px}.refs{color:var(--mut);font-size:12px}
@media(max-width:720px){.stats{grid-template-columns:1fr 1fr}td:nth-child(3){display:none}}
</style></head><body><div class="wrap">
<div class="eb">AGENTCRYPT \u00b7 AI AGENT &amp; MCP SECURITY</div><h1>{{verdict}}</h1>
<p class="mut">{{root}} \u00b7 {{files}} files checked \u00b7 {{servers}} MCP servers \u00b7 generated {{gen}} \u00b7 v{{ver}}</p>
<div class="stats">{{stats}}</div>
<div class="bar">{{filters}}<input id="q" type="search" placeholder="Search findings" aria-label="Search findings"></div>
<table><thead><tr><th>Severity</th><th>Rule</th><th>Where</th><th>Finding</th></tr></thead><tbody id="rows">{{body}}</tbody></table>
<p class="mut" style="margin-top:24px">{{disc}}</p></div>
<script>
(function(){var f='all',q='';var rows=[].slice.call(document.querySelectorAll('#rows tr[data-sev]'));
function apply(){rows.forEach(function(r){var ok=(f==='all'||r.getAttribute('data-sev')===f)&&(!q||r.textContent.toLowerCase().indexOf(q)>=0);r.style.display=ok?'':'none';});}
[].forEach.call(document.querySelectorAll('button[data-f]'),function(b){b.setAttribute('aria-pressed',b.getAttribute('data-f')==='all');b.addEventListener('click',function(){f=b.getAttribute('data-f');[].forEach.call(document.querySelectorAll('button[data-f]'),function(x){x.setAttribute('aria-pressed',x===b)});apply();});});
document.getElementById('q').addEventListener('input',function(e){q=e.target.value.toLowerCase();apply();});})();
</script></body></html>"""
    vals = {"verdict": _e(res.verdict()), "root": _e(res.root), "files": res.files_scanned, "servers": res.servers,
        "gen": _e(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")), "ver": _e(__version__),
        "stats": stats, "filters": filters, "disc": _e(DISCLAIMER)}
    for k, v in vals.items():
        page = page.replace("{{%s}}" % k, str(v))
    # findings last, so text from scanned files can never be treated as a template token
    return page.replace("{{body}}", body)
