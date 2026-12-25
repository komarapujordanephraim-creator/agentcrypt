"""Command-line interface: `agentcrypt scan PATH`."""
from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import __version__
from .model import REGISTRY, SEV_RANK
from . import lock, report
from .scanner import scan, write_baseline

FORMATS = ("text", "json", "sarif", "markdown", "html")


def _write(path: Optional[str], content: str) -> None:
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
            if not content.endswith("\n"):
                fh.write("\n")
    else:
        sys.stdout.write(content + ("\n" if not content.endswith("\n") else ""))


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="agentcrypt", description="Offline security scanner for AI-agent and MCP configurations.")
    p.add_argument("--version", action="version", version="agentcrypt %s" % __version__)
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="scan a file or folder")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--format", "-f", choices=FORMATS, default="text", help="output format (default: text)")
    s.add_argument("--output", "-o", help="write the report to this file instead of stdout")
    s.add_argument("--sarif", help="also write SARIF to this file")
    s.add_argument("--html", help="also write an HTML report to this file")
    s.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info", "none"), default="high",
                   help="exit 1 if a finding at this severity or worse exists (default: high)")
    s.add_argument("--min-severity", choices=tuple(SEV_RANK), default="info", help="hide findings below this severity")
    s.add_argument("--exclude", action="append", default=[], help="directory name to skip (repeatable)")
    s.add_argument("--ignore-rule", action="append", default=[], help="rule id to ignore, e.g. AC101 (repeatable)")
    s.add_argument("--baseline", help="JSON file of accepted findings to suppress")
    s.add_argument("--write-baseline", metavar="FILE", help="write current findings to FILE as the new baseline, then exit 0")
    s.add_argument("--lock", metavar="FILE", help="also report servers and permissions that changed since `agentcrypt lock` wrote FILE")
    s.add_argument("--include-tests", action="store_true", help="also check MCP server source in test folders (skipped by default: tests often hold attack strings on purpose)")
    s.add_argument("--no-color", action="store_true", help="disable colours in text output")

    k = sub.add_parser("lock", help="record the reviewed MCP servers and permissions in a lock file")
    k.add_argument("path", nargs="?", default=".")
    k.add_argument("--output", "-o", default="agentcrypt.lock.json", help="lock file to write (default: agentcrypt.lock.json)")
    k.add_argument("--exclude", action="append", default=[], help="directory name to skip (repeatable)")

    sub.add_parser("rules", help="list all rules")

    a = p.parse_args(argv)
    if a.cmd == "rules":
        for rid in sorted(REGISTRY):
            r = REGISTRY[rid]
            print("%-6s %-8s %-15s %s" % (rid, r.severity, r.category, r.title))
        return 0
    if a.cmd not in ("scan", "lock"):
        p.print_help()
        return 2
    if not os.path.exists(a.path):
        print("agentcrypt: path not found: %s" % a.path, file=sys.stderr)
        return 2

    if a.cmd == "lock":
        res = scan(a.path, exclude=a.exclude)
        if res.parse_errors:
            print("agentcrypt: could not parse %s, so no lock was written" % ", ".join(res.parse_errors), file=sys.stderr)
            return 2
        _write(a.output, lock.dumps(res.snapshot))
        print("Lock written to %s: %d MCP server(s) and %d permission setting(s) in %d file(s)." % (
            a.output, sum(len(e["mcp"]) for e in res.snapshot.values()),
            sum(len(e["permissions"]) for e in res.snapshot.values()), len(res.snapshot)))
        if res.findings:
            print("A lock records the setup as it is, not as safe: this scan has %d finding(s). Run `agentcrypt scan`." % len(res.findings))
        return 0

    try:
        res = scan(a.path, exclude=a.exclude, ignore_rules=a.ignore_rule, baseline=a.baseline, min_severity=a.min_severity,
                   include_tests=a.include_tests, lock_file=a.lock)
    except lock.LockError as e:
        print("agentcrypt: %s" % e, file=sys.stderr)
        return 2
    if a.write_baseline:
        write_baseline(a.write_baseline, res.findings)
        print("Baseline with %d finding(s) written to %s" % (len(res.findings), a.write_baseline))
        return 0

    color = a.format == "text" and not a.output and not a.no_color and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
    render = {"text": lambda r: report.text(r, color), "json": report.to_json, "sarif": report.to_sarif,
              "markdown": report.to_markdown, "html": report.to_html}[a.format]
    _write(a.output, render(res))
    if a.sarif:
        _write(a.sarif, report.to_sarif(res))
    if a.html:
        _write(a.html, report.to_html(res))
        if a.format == "text" and not a.output:
            print("HTML report written to %s" % a.html)

    if a.fail_on != "none":
        limit = SEV_RANK[a.fail_on]
        if any(SEV_RANK[f.severity] <= limit for f in res.findings):
            return 1
    return 0
