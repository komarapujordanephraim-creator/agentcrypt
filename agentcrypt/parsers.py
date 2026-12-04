"""Tolerant parsers for agent config files (no third-party dependencies).

* JSONC: JSON with // and /* */ comments and trailing commas (VS Code, Cursor, Claude settings).
* TOML: uses tomllib on Python 3.11+, otherwise a small fallback that understands the subset
  Codex config files use (tables, strings, numbers, booleans, arrays, simple inline tables).
"""
from __future__ import annotations

import json
import re
from typing import Any, Optional

try:  # Python 3.11+
    import tomllib as _toml  # type: ignore
except Exception:  # pragma: no cover - exercised on 3.9/3.10
    _toml = None


def strip_jsonc(text: str) -> str:
    """Remove comments and trailing commas, keeping line numbers intact."""
    out, i, n = [], 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1]); i += 2; continue
            if c == '"':
                in_str = False
            i += 1; continue
        if c == '"':
            in_str = True; out.append(c); i += 1; continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i < n and not (text[i] == "*" and i + 1 < n and text[i + 1] == "/"):
                out.append("\n" if text[i] == "\n" else " "); i += 1
            i += 2; continue
        out.append(c); i += 1
    s = "".join(out)
    return re.sub(r",(\s*[}\]])", r"\1", s)


def load_jsonc(text: str) -> Optional[Any]:
    text = text.lstrip("\ufeff")
    for candidate in (text, strip_jsonc(text)):
        try:
            return json.loads(candidate)
        except Exception:
            continue
    return None


# ---------------------------------------------------------------- TOML fallback
_KEY = r'(?:[A-Za-z0-9_-]+|"[^"]*")'


def _unq(k: str) -> str:
    k = k.strip()
    return k[1:-1] if len(k) >= 2 and k[0] == k[-1] == '"' else k


def _split_top(s: str, sep: str = ","):
    parts, depth, cur, q = [], 0, [], None
    for ch in s:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
            continue
        if ch in "\"'":
            q = ch; cur.append(ch); continue
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append("".join(cur)); cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur))
    return parts


def _value(v: str):
    v = v.strip()
    if not v:
        return ""
    if v[0] in "\"'":
        q = v[0]
        if v.startswith(q * 3):
            return v[3:-3]
        end = v.find(q, 1)
        inner = v[1:end] if end > 0 else v[1:]
        return inner.encode("utf-8").decode("unicode_escape") if q == '"' and "\\" in inner else inner
    if v[0] == "[":
        return [_value(x) for x in _split_top(v[1:v.rfind("]")])]
    if v[0] == "{":
        d = {}
        for part in _split_top(v[1:v.rfind("}")]):
            if "=" in part:
                k, _, val = part.partition("=")
                d[_unq(k)] = _value(val)
        return d
    if v in ("true", "false"):
        return v == "true"
    try:
        return int(v.replace("_", ""))
    except ValueError:
        try:
            return float(v)
        except ValueError:
            return v.split("#")[0].strip()


def _strip_comment(line: str) -> str:
    q = None
    for i, ch in enumerate(line):
        if q:
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
        elif ch == "#":
            return line[:i]
    return line


def _fallback_toml(text: str) -> dict:
    root: dict = {}
    cur = root
    for raw in text.splitlines():
        line = _strip_comment(raw).strip()
        if not line:
            continue
        m = re.match(r"^\[\[?\s*(.+?)\s*\]\]?$", line)
        if m:
            cur = root
            for k in re.findall(_KEY, m.group(1)):
                cur = cur.setdefault(_unq(k), {})
            continue
        if "=" in line:
            k, _, v = line.partition("=")
            keys = [_unq(x) for x in re.findall(_KEY, k)]
            tgt = cur
            for kk in keys[:-1]:
                tgt = tgt.setdefault(kk, {})
            if keys:
                tgt[keys[-1]] = _value(v)
    return root


def load_toml(text: str) -> Optional[dict]:
    if _toml is not None:
        try:
            return _toml.loads(text)
        except Exception:
            pass
    try:
        return _fallback_toml(text)
    except Exception:
        return None


def find_line(text: str, *needles: str, start: int = 0) -> int:
    """1-based line of the first needle found (in order of preference); 1 if none."""
    for nd in needles:
        if not nd:
            continue
        i = text.find(nd, start)
        if i >= 0:
            return text.count("\n", 0, i) + 1
    return 1
