"""Secret detection tuned for agent configs: known token formats + suspicious key names."""
from __future__ import annotations

import math
import re
from typing import Optional, Tuple

# (label, regex). Formats are public prefixes; matches are reported masked.
TOKEN_PATTERNS = [
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI API key", re.compile(r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("Bearer token", re.compile(r"\bBearer\s+[A-Za-z0-9_\-\.=]{20,}")),
    ("Connection string with password", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@]+:[^\s@/]{3,}@")),
]

SECRET_KEY_NAME = re.compile(r"(?i)(?:api[_-]?key|secret|token|password|passwd|pwd|auth|credential|private[_-]?key|access[_-]?key|bearer)")

# Values that reference a secret instead of containing it.
REFERENCE = re.compile(
    r"^\s*(?:\$\{?[A-Za-z_][A-Za-z0-9_:.\-]*\}?|\$\{(?:env|input|secret|workspaceFolder)[:}][^}]*\}?|%[A-Za-z_][A-Za-z0-9_]*%"
    r"|<[^>]+>|\{\{[^}]+\}\}|op://\S+|vault:\S+|keychain:\S+)\s*$"
)
PLACEHOLDER = re.compile(r"(?i)^(?:x+|\*+|\.\.\.|changeme|change[_-]?me|your[_\- ].*|<.*>|todo|none|null|example.*|dummy|test|placeholder|replace[_\- ]?me|redacted)$")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    from collections import Counter
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def mask(s: str) -> str:
    s = s.strip()
    if len(s) <= 8:
        return "*" * len(s)
    return s[:4] + "*" * min(12, len(s) - 8) + s[-4:]


EMBEDDED_REF = re.compile(r"\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]{2,}\b|%[A-Za-z_][A-Za-z0-9_]*%")


def is_reference(value: str) -> bool:
    """True if the value points at a secret (env var, input, vault) rather than containing one."""
    v = value.strip()
    if REFERENCE.match(v):
        return True
    # "Bearer ${TOKEN}", "Bearer $GITHUB_PAT", "token %API_KEY%": a scheme word plus a reference
    m = EMBEDDED_REF.search(v)
    return bool(m) and len(EMBEDDED_REF.sub("", v).strip().split()) <= 1


def known_token(text: str) -> Optional[Tuple[str, str]]:
    for label, rx in TOKEN_PATTERNS:
        m = rx.search(text)
        if m:
            return label, m.group(0)
    return None


def secret_in_pair(key: str, value) -> Optional[Tuple[str, str]]:
    """Return (label, raw_value) if a key/value pair looks like an inline secret."""
    if not isinstance(value, str):
        return None
    v = value.strip()
    if not v or is_reference(v) or PLACEHOLDER.match(v):
        return None
    hit = known_token(v)
    if hit:
        return hit
    if SECRET_KEY_NAME.search(key) and len(v) >= 12 and entropy(v) >= 3.2 and " " not in v:
        return ("Secret-looking value in '%s'" % key, v)
    return None
