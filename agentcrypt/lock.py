"""Record the reviewed agent setup in a lock file and report what changed since.

The other rules ask "is this setting risky?". A change can be unreviewed
without being risky by itself: a pinned package moves to another pinned
version, or one https endpoint is swapped for another. The lock file holds the
setup somebody approved, so that kind of change becomes visible.

What is recorded, per config file:

* each MCP server: how it starts or where it connects, its env variables,
  headers and other settings, its auto-approval, and whether it is disabled
* agent permission settings: Claude Code, Codex and VS Code approval rules

Values that look like secrets, by format or by name, are replaced before the
lock is written. See ``_value`` and ``_args``.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qsl, urlsplit

from .model import Finding, make, rule
from .parsers import find_line
from .rules_mcp import LLM03, LLM06, Server
from .secrets import SECRET_KEY_NAME, entropy, is_reference, known_token, secret_in_pair

LOCK_VERSION = 1

R_ADDED = rule("AC501", "MCP server added since the lock", "high", "drift",
    "A server that is not in the lock file has not been reviewed. It starts with the agent and offers the model new tools.",
    "Review the server. If it is wanted, run `agentcrypt lock` again and commit the lock file in the same change.",
    (LLM03, LLM06))
R_TARGET = rule("AC502", "MCP server command or URL changed since the lock", "high", "drift",
    "The same server name now runs other code or talks to another address. Pinned versions and https do not show this.",
    "Check who changed it and why. If it is right, run `agentcrypt lock` again and commit the lock file in the same change.",
    (LLM03,))
R_ENV = rule("AC503", "MCP server environment, headers or other settings changed since the lock", "medium", "drift",
    "An environment variable can point a trusted server at another address or give it a stronger credential.",
    "Check the changed names. If they are right, run `agentcrypt lock` again and commit the lock file in the same change.",
    (LLM03,))
R_APPROVAL = rule("AC504", "Approval or permission setting changed since the lock", "high", "drift",
    "The agent may now do something without asking that needed a human yes when the setup was reviewed.",
    "Check the changed setting. If it is right, run `agentcrypt lock` again and commit the lock file in the same change.",
    (LLM06,))
R_REMOVED = rule("AC505", "MCP server removed since the lock", "info", "drift",
    "The lock lists a server that is no longer configured. This is usually a clean-up.",
    "Run `agentcrypt lock` again so the lock matches the project.",
    (LLM03,))
R_UNREAD = rule("AC506", "Locked config file could not be checked", "high", "drift",
    "The lock covers this file, but it is missing or could not be read, so its servers and permissions were not compared.",
    "Fix the file, or run `agentcrypt lock` again if it was removed on purpose.",
    (LLM03,))


class LockError(Exception):
    """The lock file is missing or cannot be used."""


# ---- what goes into the lock ----------------------------------------------

def _digest(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _value(key: str, value: Any) -> str:
    """How an env or header value is recorded.

    References (${env:TOKEN}) are kept, because they hold no secret. A value that
    is, or by its name may be, a secret is recorded only as present, without a
    digest: a short secret could be guessed from one. Other values become a digest.
    """
    if not isinstance(value, str):
        value = json.dumps(value, sort_keys=True)
    if is_reference(value):
        return value.strip()
    if re.search(r"(?i)env_?(var|http)", key) and not known_token(value):
        return _digest(value)      # Codex bearer_token_env_var holds the name of a variable, not a secret
    if SECRET_KEY_NAME.search(key) or known_token(value) or secret_in_pair(key, value):
        return "secret, value not stored"
    return _digest(value)


def _random_looking(s: str) -> bool:
    return len(s) >= 16 and bool(re.search(r"\d", s)) and bool(re.search(r"[A-Za-z]", s)) and entropy(s) >= 3.0


def _url(url: str) -> str:
    """URL without credentials. Random-looking path parts (secret links) become a digest."""
    if not re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", url):
        return url
    try:
        u = urlsplit(url)
        host = u.netloc.rsplit("@", 1)[-1]
    except ValueError:
        return _digest(url)
    out = "%s://%s%s%s" % (u.scheme.lower(), "<credentials>@" if "@" in u.netloc else "", host.lower(),
                           "/".join(_digest(p) if _random_looking(p) else p for p in u.path.split("/")))
    if u.query:
        out += "?" + "&".join("%s=%s" % (k, _value(k, v)) for k, v in parse_qsl(u.query, keep_blank_values=True))
    return out


_ASSIGNED = re.compile(r"(?i)([\w.\-]*(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|credential|authorization)[\w.\-]*[\"']?\s*[=:]\s*[\"']?)([^\s\"'&;|]+)")


def _scrub(text: str) -> str:
    """Remove secrets from free text such as a shell command."""
    hit = known_token(text)
    while hit:
        text = text.replace(hit[1], "<secret>")
        hit = known_token(text)
    return _ASSIGNED.sub(lambda m: m.group(0) if is_reference(m.group(2)) or m.group(2).startswith("<") else m.group(1) + "<secret>", text)


def _args(args: List[str]) -> List[str]:
    out: List[str] = []
    secret_next = False
    for a in args:
        if secret_next and not a.startswith("-"):
            out.append(a if is_reference(a) else "<secret>")
            secret_next = False
            continue
        secret_next = False
        m = re.match(r"^(-{0,2}[A-Za-z_][\w.\-]*)=(.*)$", a, re.S)
        if m and (SECRET_KEY_NAME.search(m.group(1)) or known_token(m.group(2))):
            out.append("%s=%s" % (m.group(1), m.group(2) if is_reference(m.group(2)) else "<secret>"))
            continue
        if a.startswith("-") and SECRET_KEY_NAME.search(a):
            secret_next = True
            out.append(a)
            continue
        clean = _scrub(a)
        out.append(clean if clean != a else _url(a))
    return out


def server_entry(s: Server) -> Dict[str, Any]:
    auto = s.auto
    if isinstance(auto, list):
        auto = sorted(str(x) for x in auto)
    return {"command": _scrub(s.command), "args": _args(s.args), "url": _url(s.url) if s.url else "",
            "env": {str(k): _value(str(k), v) for k, v in sorted(s.env.items(), key=lambda i: str(i[0]))},
            "headers": {str(k): _value(str(k), v) for k, v in sorted(s.headers.items(), key=lambda i: str(i[0]))},
            "other": {str(k): _value(str(k), v) for k, v in sorted(s.other.items(), key=lambda i: str(i[0]))},
            "auto_approve": auto or None, "disabled": s.disabled}


def _list(v: Any) -> List[str]:
    return [str(x) for x in v] if isinstance(v, list) else []


def claude_entry(data: Any) -> List[str]:
    if not isinstance(data, dict):
        return []
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    out = ["%s: %s" % (k, x) for k in ("allow", "ask", "deny", "additionalDirectories") for x in _list(perms.get(k))]
    mode = perms.get("defaultMode") or data.get("defaultMode")
    if mode:
        out.append("defaultMode: %s" % mode)
    if data.get("enableAllProjectMcpServers") is True:
        out.append("enableAllProjectMcpServers: true")
    out += ["enabledMcpjsonServers: %s" % x for x in _list(data.get("enabledMcpjsonServers"))]
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event, groups in hooks.items():
            for g in groups if isinstance(groups, list) else []:
                for h in g["hooks"] if isinstance(g, dict) and isinstance(g.get("hooks"), list) else []:
                    if isinstance(h, dict) and h.get("command"):
                        out.append("hook %s [%s]: %s" % (event, g.get("matcher") or "*", " ".join(_args(str(h["command"]).split()))))
    return sorted(set(out))


def codex_entry(data: Any) -> List[str]:
    if not isinstance(data, dict):
        return []
    profiles = data.get("profiles")
    tables = [("", data)] + [("profiles.%s." % k, v) for k, v in (profiles if isinstance(profiles, dict) else {}).items() if isinstance(v, dict)]
    return sorted("%s%s: %s" % (p, k, t[k]) for p, t in tables for k in ("approval_policy", "sandbox_mode") if k in t)


def vscode_entry(data: Any) -> List[str]:
    if not isinstance(data, dict):
        return []
    out = []
    for k, v in data.items():
        if not re.search(r"(?i)autoapprove", str(k)):
            continue
        if isinstance(v, dict):
            out += ["%s: %s = %s" % (k, p, json.dumps(on, sort_keys=True)) for p, on in v.items()]
        else:
            out.append("%s: %s" % (k, json.dumps(v, sort_keys=True)))
    return sorted(out)


# ---- the file --------------------------------------------------------------

def dumps(snapshot: Dict[str, Dict]) -> str:
    return json.dumps({
        "tool": "agentcrypt", "lock_version": LOCK_VERSION,
        "note": "Reviewed agent setup. Change it only with `agentcrypt lock`, and review the difference like code.",
        "files": {rel: snapshot[rel] for rel in sorted(snapshot)},
    }, indent=2, ensure_ascii=False, sort_keys=False) + "\n"


def load(path: str) -> Dict[str, Dict]:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as e:
        raise LockError("cannot read lock file %s: %s" % (path, e))
    if not isinstance(data, dict) or data.get("tool") != "agentcrypt" or not isinstance(data.get("files"), dict):
        raise LockError("%s is not an agentcrypt lock file" % path)
    if data.get("lock_version") != LOCK_VERSION:
        raise LockError("%s has lock_version %s, this version reads %d" % (path, data.get("lock_version"), LOCK_VERSION))
    for rel, entry in data["files"].items():
        if not isinstance(entry, dict) or not isinstance(entry.get("mcp"), dict) or not isinstance(entry.get("permissions"), list) \
                or not all(isinstance(s, dict) for s in entry["mcp"].values()):
            raise LockError("%s: entry for %s is damaged" % (path, rel))
    return data["files"]


# ---- comparison ------------------------------------------------------------

def _show(e: Dict[str, Any]) -> str:
    return e.get("url") or " ".join([str(e.get("command") or "")] + [str(a) for a in e.get("args") or []])


def _names(old: Dict[str, str], new: Dict[str, str]) -> List[str]:
    out = ["%s added" % k for k in new if k not in old]
    out += ["%s removed" % k for k in old if k not in new]
    return out + ["%s changed" % k for k in new if k in old and new[k] != old[k]]


def _auto_added(old: Any, new: Any) -> bool:
    """True when the new auto-approval covers something the old one did not."""
    if not new or new == old:
        return False
    if old is True:
        return False
    if isinstance(old, list) and isinstance(new, list):
        return bool(set(new) - set(old))
    return True


_STRICT = ("approval_policy: untrusted", "approval_policy: on-request", "sandbox_mode: read-only", "defaultMode: default", "defaultMode: plan")


def _loosened(line: str, added: bool) -> bool:
    """Whether a permission line that was added or removed gives the agent more freedom."""
    if line.startswith("deny: "):
        return not added
    if line.startswith("ask: ") or line.endswith(_STRICT):
        return False
    if re.search(r"= false$|: false$", line):
        return not added
    return added


def compare(locked: Dict[str, Dict], current: Dict[str, Dict], texts: Dict[str, str], unread: List[str]) -> List[Finding]:
    out: List[Finding] = []
    for rel in sorted(set(locked) | set(current)):
        text = texts.get(rel, "")
        if rel in locked and rel not in current:
            if rel in unread or rel not in texts:
                why = "could not be parsed" if rel in unread else "was not found (scan the same folder the lock was made for)"
                n = len(locked[rel]["mcp"])
                out.append(make(R_UNREAD, rel, 1, "This file %s. The lock has %d MCP server(s) and %d permission setting(s) for it." % (
                    why, n, len(locked[rel]["permissions"])), rel))
                continue
        old = locked.get(rel, {"mcp": {}, "permissions": []})
        new = current.get(rel, {"mcp": {}, "permissions": []})
        for name in sorted(set(old["mcp"]) | set(new["mcp"])):
            a, b = old["mcp"].get(name), new["mcp"].get(name)
            line = find_line(text, '"%s"' % name, "[mcp_servers.%s]" % name, name)
            if a is None:
                out.append(make(R_ADDED, rel, line, "Server \"%s\" is not in the lock%s." % (name, " (disabled)" if b["disabled"] else ""),
                                _show(b), server=name, severity="low" if b["disabled"] else None))
                continue
            if b is None:
                out.append(make(R_REMOVED, rel, 1, "Server \"%s\" is in the lock but no longer configured." % name, _show(a), server=name))
                continue
            low = "low" if b["disabled"] else None
            if [a.get(k) for k in ("command", "args", "url")] != [b[k] for k in ("command", "args", "url")]:
                out.append(make(R_TARGET, rel, line, "Server \"%s\" was: %s" % (name, _show(a)[:200]), "now: " + _show(b), server=name, severity=low))
            diff = ["env " + d for d in _names(a.get("env") or {}, b["env"])] + ["header " + d for d in _names(a.get("headers") or {}, b["headers"])] \
                + ["setting " + d for d in _names(a.get("other") or {}, b["other"])]
            if diff:
                out.append(make(R_ENV, rel, line, "Server \"%s\": %s." % (name, ", ".join(diff)), ", ".join(diff), server=name, severity=low))
            if a.get("auto_approve") != b["auto_approve"]:
                more = _auto_added(a.get("auto_approve"), b["auto_approve"])
                out.append(make(R_APPROVAL, rel, line, "Server \"%s\": auto-approval changed from %s to %s." % (
                    name, json.dumps(a.get("auto_approve")), json.dumps(b["auto_approve"])), "auto-approval: %s" % json.dumps(b["auto_approve"]),
                    server=name, severity=low if low else (None if more else "low")))
            if bool(a.get("disabled")) != b["disabled"]:
                out.append(make(R_APPROVAL, rel, line, "Server \"%s\" is now %s." % (name, "disabled" if b["disabled"] else "enabled"),
                                "disabled: %s" % json.dumps(b["disabled"]), server=name, severity="low" if b["disabled"] else None))
        before, after = set(map(str, old["permissions"])), set(new["permissions"])
        for lines, added in ((sorted(after - before), True), (sorted(before - after), False)):
            for p in lines:
                key = p.split(": ", 1)[-1]
                out.append(make(R_APPROVAL, rel, find_line(text, key) if added else 1, "Permission setting %s: %s" % ("added" if added else "removed", p),
                                p, severity=None if _loosened(p, added) else "low"))
    return out
