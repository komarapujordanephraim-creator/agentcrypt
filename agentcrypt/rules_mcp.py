"""Structured checks for MCP server definitions across clients.

Supported shapes:
  {"mcpServers": {name: {...}}}  Claude Desktop, Claude Code (.mcp.json), Cursor, Windsurf, Cline, Gemini
  {"servers": {name: {...}}}     VS Code .vscode/mcp.json
  [mcp_servers.<id>]             Codex config.toml
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse, parse_qsl

from .model import Finding, make, rule
from .parsers import find_line
from .secrets import secret_in_pair, known_token, mask, is_reference

LLM02 = "OWASP LLM02:2025 Sensitive Information Disclosure"
LLM03 = "OWASP LLM03:2025 Supply Chain"
LLM06 = "OWASP LLM06:2025 Excessive Agency"

R_UNPINNED = rule("AC101", "MCP server package not pinned to a version", "medium", "mcp",
    "npx/uvx/bunx (or a Docker image without a tag or digest) fetch whatever is newest each time the agent starts. "
    "A compromised or renamed package then runs with the agent's access, with no code change in your repo.",
    "Pin an exact version (npx -y pkg@1.4.2, uvx pkg==0.9.1, image@sha256:...) and review upgrades like any dependency.",
    (LLM03,))
R_SECRET = rule("AC102", "Secret written directly in MCP config", "critical", "mcp",
    "Keys in env, headers, args or URLs are committed with the repo, copied into backups and readable by every tool that can read the file, including the agent.",
    "Rotate the key now. Reference it instead: ${env:NAME} or ${input:name} (VS Code), $NAME (Gemini), bearer_token_env_var (Codex), or the client's secret store.",
    (LLM02,))
R_HTTP = rule("AC103", "Remote MCP server over plain HTTP", "medium", "mcp",
    "Tool calls, results and any auth headers travel unencrypted and can be read or changed on the network.",
    "Use https:// for every non-local server.",
    (LLM02,))
R_AUTO = rule("AC104", "MCP tool calls approved automatically", "medium", "mcp",
    "autoApprove / alwaysAllow / trust:true let the model call tools with no human confirmation, so one injected instruction can trigger real actions.",
    "Remove blanket approval. Auto-approve only read-only tools by exact name, and keep a human yes for anything that writes, sends, deletes, pays or runs commands.",
    (LLM06,))
R_SHELL = rule("AC105", "MCP server started through a shell that downloads code", "high", "mcp",
    "A server command like `sh -c \"curl ... | sh\"` runs whatever the remote URL serves at every agent start.",
    "Install the server once from a pinned, verified release and launch the binary directly.",
    (LLM03, LLM06))
R_FS = rule("AC106", "Filesystem MCP server exposes the whole disk or home folder", "high", "mcp",
    "Giving a filesystem server '/', '~' or the home directory lets the agent read SSH keys, browser data and every project, and write to them.",
    "Point the server at the specific project folder(s) it needs, read-only where possible.",
    (LLM06, LLM02))
R_DOCKER = rule("AC107", "MCP server container runs with host-level access", "high", "mcp",
    "--privileged, host networking, the Docker socket or a root bind mount let code in the container control the host.",
    "Drop the flag. Mount only the folders the server needs, read-only, and keep default networking.",
    (LLM06,))
R_URLSECRET = rule("AC108", "Secret passed in an MCP server URL", "high", "mcp",
    "Tokens in query strings end up in logs, proxies and browser history.",
    "Send credentials in a header that references an environment variable, not in the URL.",
    (LLM02,))

LAUNCHERS = {"npx", "bunx", "pnpx", "uvx"}
DLX = {"pnpm": "dlx", "yarn": "dlx", "bun": "x", "npm": "exec"}
SHELLS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
FLOATING = {"latest", "next", "canary", "beta", "alpha", "*", "x"}
WRITEISH = re.compile(r"(?i)write|delete|remove|rm\b|exec|run|shell|command|bash|terminal|send|post|push|commit|merge|deploy|pay|transfer|create|update|edit|move|kill|drop|insert|email|message|publish|upload")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}


@dataclass
class Server:
    name: str
    client: str
    command: str = ""
    args: List[str] = field(default_factory=list)
    env: Dict[str, Any] = field(default_factory=dict)
    url: str = ""
    headers: Dict[str, Any] = field(default_factory=dict)
    auto: Any = None          # list of tool names, True, or None
    auto_key: str = ""
    disabled: bool = False
    other: Dict[str, Any] = field(default_factory=dict)   # settings no rule reads (cwd, envFile, tool filters, ...)


def _as_list(v) -> List[str]:
    if isinstance(v, list):
        return [str(x) for x in v]
    if isinstance(v, str):
        return v.split()
    return []


_READ = {"command", "args", "env", "url", "httpUrl", "serverUrl", "headers", "http_headers", "autoApprove", "alwaysAllow",
         "auto_approve", "trust", "disabled", "enabled"}


def servers_from(data: Any, client: str) -> List[Server]:
    out: List[Server] = []
    if not isinstance(data, dict):
        return out
    blocks = []
    for key in ("mcpServers", "servers", "mcp_servers"):
        v = data.get(key)
        if isinstance(v, dict):
            blocks.append(v)
    # Claude Code ~/.claude.json style: {"projects": {path: {"mcpServers": {...}}}}
    proj = data.get("projects")
    if isinstance(proj, dict):
        for pv in proj.values():
            if isinstance(pv, dict) and isinstance(pv.get("mcpServers"), dict):
                blocks.append(pv["mcpServers"])
    for block in blocks:
        for name, cfg in block.items():
            if not isinstance(cfg, dict):
                continue
            if not any(k in cfg for k in ("command", "url", "httpUrl", "serverUrl", "args", "type")):
                continue
            s = Server(name=str(name), client=client)
            s.command = str(cfg.get("command") or "")
            s.args = _as_list(cfg.get("args"))
            if s.command and " " in s.command.strip() and not s.args:
                parts = s.command.split()
                s.command, s.args = parts[0], parts[1:]
            env = cfg.get("env") or {}
            s.env = env if isinstance(env, dict) else {}
            s.url = str(cfg.get("url") or cfg.get("httpUrl") or cfg.get("serverUrl") or "")
            h = cfg.get("headers") or cfg.get("http_headers") or {}
            s.headers = h if isinstance(h, dict) else {}
            for k in ("autoApprove", "alwaysAllow", "auto_approve"):
                if k in cfg:
                    s.auto, s.auto_key = cfg[k], k
            if cfg.get("trust") is True:
                s.auto, s.auto_key = True, "trust"
            s.disabled = bool(cfg.get("disabled")) or cfg.get("enabled") is False
            s.other = {k: v for k, v in cfg.items() if k not in _READ}
            out.append(s)
    return out


def _npm_pinned(spec: str) -> bool:
    body = spec[1:] if spec.startswith("@") else spec
    if "@" not in body:
        return False
    ver = body.split("@", 1)[1]
    return bool(ver) and ver.lower() not in FLOATING and not ver.startswith(("^", "~", ">", "<")) and re.match(r"^v?\d", ver) is not None


def _py_pinned(spec: str) -> bool:
    if "==" in spec:
        return re.search(r"==\s*\d", spec) is not None
    if "@" in spec and not spec.startswith(("git+", "http")):
        return re.search(r"@\s*v?\d", spec) is not None
    if spec.startswith("git+") and "@" in spec.split("/")[-1]:
        return re.search(r"@[0-9a-f]{7,40}$", spec) is not None
    return False


def _first_positional(args: List[str], takes_value=("--from", "--with", "-p", "--package", "--python", "--registry", "--index-url", "--cache")) -> Optional[str]:
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a in takes_value:
            skip = True
            continue
        if a.startswith("-"):
            continue
        return a
    return None


def unpinned_reason(s: Server) -> Optional[str]:
    cmd = os.path.basename(s.command.replace("\\", "/")).lower()
    args = list(s.args)
    if cmd.endswith(".cmd") or cmd.endswith(".exe"):
        cmd = cmd.rsplit(".", 1)[0]
    if cmd in DLX and args and args[0] == DLX[cmd]:
        cmd, args = "npx", args[1:]
    if cmd in ("npx", "bunx", "pnpx"):
        if "--package" in args or "-p" in args:
            i = args.index("--package") if "--package" in args else args.index("-p")
            spec = args[i + 1] if i + 1 < len(args) else ""
        else:
            spec = _first_positional(args) or ""
        if spec and not _npm_pinned(spec):
            return "%s %s (no exact version)" % (cmd, spec)
    elif cmd == "uvx":
        spec = args[args.index("--from") + 1] if "--from" in args and args.index("--from") + 1 < len(args) else (_first_positional(args) or "")
        if spec and not _py_pinned(spec):
            return "uvx %s (no exact version)" % spec
    elif cmd in ("docker", "podman") and "run" in args:
        rest = args[args.index("run") + 1:]
        image, skip = None, False
        value_flags = {"-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network", "--net", "-w", "--workdir",
                       "--env-file", "--mount", "--user", "-u", "--entrypoint", "--platform", "--add-host", "--label", "-l", "--pid", "--cap-add"}
        for a in rest:
            if skip:
                skip = False; continue
            if a in value_flags:
                skip = True; continue
            if a.startswith("-"):
                continue
            image = a; break
        if image and "@sha256:" not in image:
            tag = image.rsplit("/", 1)[-1].split(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else ""
            if not tag or tag in FLOATING:
                return "container image %s (%s)" % (image, "tag 'latest'" if tag else "no tag or digest")
    return None


def _is_local(host: str) -> bool:
    host = (host or "").lower().strip("[]")
    return host in LOCAL_HOSTS or host.endswith(".localhost") or host.endswith(".local") or host.startswith("127.")


def check_servers(servers: List[Server], text: str, rel: str) -> List[Finding]:
    out: List[Finding] = []
    for s in servers:
        anchor = find_line(text, '"%s"' % s.name, "[mcp_servers.%s]" % s.name, "mcp_servers.%s" % s.name, s.name)
        start = text.find('"%s"' % s.name)
        if start < 0:
            start = max(0, text.find(s.name))

        def at(*needles):
            ln = find_line(text, *needles, start=start) if start >= 0 else 1
            return ln if ln >= anchor else anchor

        tag = " (disabled)" if s.disabled else ""
        sev_down = "low" if s.disabled else None

        reason = unpinned_reason(s)
        if reason:
            out.append(make(R_UNPINNED, rel, at(s.args[0] if s.args else s.command), "Server \"%s\": %s%s" % (s.name, reason, tag),
                            " ".join([s.command] + s.args), s.client, s.name, severity=sev_down))

        for where, mapping in (("env", s.env), ("headers", s.headers)):
            for k, v in mapping.items():
                hit = secret_in_pair(str(k), v if isinstance(v, str) else "")
                if not hit and isinstance(v, str) and k.lower() == "authorization" and not is_reference(v) and len(v) > 20:
                    hit = ("Authorization header value", v)
                if hit:
                    label, raw = hit
                    sev = "critical" if known_token(raw) else "high"
                    out.append(make(R_SECRET, rel, at(str(k)), "Server \"%s\": %s in %s.%s%s" % (s.name, label, where, k, tag),
                                    '%s: "%s"' % (k, mask(raw)), s.client, s.name, severity=sev_down or sev))
        for a in s.args:
            hit = known_token(a)
            if hit:
                out.append(make(R_SECRET, rel, at(hit[1][:12]), "Server \"%s\": %s passed as a command-line argument%s" % (s.name, hit[0], tag),
                                mask(hit[1]), s.client, s.name, severity=sev_down))
        if s.url:
            try:
                u = urlparse(s.url)
                u.hostname
            except ValueError:      # e.g. an unclosed [ in the host: not a usable address, keep scanning
                u = urlparse("")
            if u.scheme == "http" and not _is_local(u.hostname or ""):
                out.append(make(R_HTTP, rel, at(s.url[:40]), "Server \"%s\" connects to %s over HTTP%s" % (s.name, u.hostname, tag),
                                s.url, s.client, s.name, severity=sev_down))
            for qk, qv in parse_qsl(u.query, keep_blank_values=False):
                if re.search(r"(?i)token|key|secret|password|auth|sig", qk) and qv and not is_reference(qv):
                    out.append(make(R_URLSECRET, rel, at(qk + "="), "Server \"%s\": credential in URL parameter '%s'%s" % (s.name, qk, tag),
                                    s.url.replace(qv, mask(qv)), s.client, s.name, severity=sev_down))
        if s.auto:
            items = s.auto if isinstance(s.auto, list) else []
            broad = s.auto is True or "*" in [str(x) for x in items] or any(WRITEISH.search(str(x)) for x in items)
            if s.auto is True or items:
                what = "all tools (trust: true)" if s.auto_key == "trust" else ("all tools" if s.auto is True or "*" in items else ", ".join(map(str, items[:6])))
                out.append(make(R_AUTO, rel, at(s.auto_key), "Server \"%s\": %s auto-approves %s%s" % (s.name, s.auto_key, what, tag),
                                "%s: %s" % (s.auto_key, json.dumps(s.auto)), s.client, s.name,
                                severity=sev_down or ("high" if broad else "medium")))
        cmd = os.path.basename(s.command.replace("\\", "/")).lower()
        if cmd in SHELLS:
            joined = " ".join(s.args)
            if re.search(r"(?i)\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b|https?://", joined):
                out.append(make(R_SHELL, rel, at(s.command), "Server \"%s\" runs a shell command that fetches remote code%s" % (s.name, tag),
                                " ".join([s.command] + s.args), s.client, s.name, severity=sev_down))
        all_args = " ".join([s.command] + s.args)
        if "server-filesystem" in all_args or re.search(r"(?i)filesystem", s.name) and cmd in LAUNCHERS:
            for a in s.args:
                norm = a.rstrip("/\\")
                if a in ("/", "~", "$HOME", "${HOME}", "%USERPROFILE%", "C:\\", "C:/", "C:") or norm in ("", "~", "/Users", "/home", "C:", "/root") \
                        or re.fullmatch(r"(?:/Users|/home)/[^/]+", norm) or re.fullmatch(r"(?i)C:[\\/]Users[\\/][^\\/]+", norm):
                    out.append(make(R_FS, rel, at(a), "Server \"%s\" can access %s%s" % (s.name, a, tag),
                                    all_args, s.client, s.name, severity=sev_down))
                    break
        if cmd in ("docker", "podman"):
            j = " ".join(s.args)
            bad = []
            if "--privileged" in s.args:
                bad.append("--privileged")
            if re.search(r"(?:--network|--net)[= ]host\b", j):
                bad.append("host network")
            if "docker.sock" in j:
                bad.append("Docker socket mounted")
            if re.search(r"(?:-v|--volume)[= ]/:/", j) or re.search(r"(?:-v|--volume)[= ](?:~|\$HOME|/Users/[^:/]+|/home/[^:/]+):", j):
                bad.append("host root/home mounted")
            if re.search(r"--pid[= ]host\b", j):
                bad.append("host PID namespace")
            if re.search(r"--cap-add[= ](?:ALL|SYS_ADMIN)\b", j):
                bad.append("extra kernel capabilities")
            if bad:
                out.append(make(R_DOCKER, rel, at("docker", "podman"), "Server \"%s\": %s%s" % (s.name, ", ".join(bad), tag),
                                all_args, s.client, s.name, severity=sev_down))
    return out
