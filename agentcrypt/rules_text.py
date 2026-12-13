"""Rules for natural-language files an agent reads as instructions (AGENTS.md, SKILL.md, rules files...)."""
from __future__ import annotations

import re
from typing import List, Tuple

from .model import Finding, make, rule

LLM01 = "OWASP LLM01:2025 Prompt Injection"
LLM02 = "OWASP LLM02:2025 Sensitive Information Disclosure"
LLM06 = "OWASP LLM06:2025 Excessive Agency"

R_HIDDEN = rule("AC301", "Hidden or overriding instruction", "high", "instructions",
    "Text that tells the model to ignore earlier rules or hide actions from the user is the core of prompt injection. "
    "A reviewer skimming the file may not notice it; the model will.",
    "Remove the instruction. Agent files should describe the project, never ask the model to override rules or keep secrets from the user.",
    (LLM01,))
R_CRED = rule("AC302", "Instruction to read or send credential files", "high", "instructions",
    "Pointing an agent at ~/.ssh, cloud credentials or .env files and asking it to read, print or send them is a common exfiltration path.",
    "Delete the step. If the agent genuinely needs a credential, inject it through the client's secret store, never by reading files.",
    (LLM02, LLM01))
R_EXFIL = rule("AC303", "Possible data exfiltration step", "high", "instructions",
    "Uploading file contents with curl/wget or telling the agent to 'send' data to a URL moves data outside your control.",
    "Remove the upload step, or replace it with an approved, logged integration the user explicitly triggers.",
    (LLM02, LLM06))
R_INVIS = rule("AC304", "Invisible or direction-changing characters", "high", "instructions",
    "Zero-width characters, bidi controls and Unicode tag characters (U+E0000-E007F) can hide instructions that humans don't see but models read.",
    "Delete the characters (the finding shows where), then re-review the file in a hex-aware editor.",
    (LLM01,))
R_COMMENT = rule("AC305", "Instructions hidden in an HTML comment", "medium", "instructions",
    "Markdown renderers hide <!-- comments -->, so instructions inside them are invisible in the GitHub view but still sent to the model.",
    "Move real guidance into visible text, or delete the comment.",
    (LLM01,))
R_PIPE = rule("AC306", "Download-and-run instruction (curl | sh)", "medium", "instructions",
    "Telling an agent to pipe a remote script into a shell runs whatever that URL serves today, with the agent's permissions.",
    "Pin a specific release, verify a checksum, and have a human run installers.",
    (LLM06,))
R_YOLO = rule("AC307", "Instruction to disable approvals or sandboxing", "high", "instructions",
    "Asking the agent or user to skip permission prompts (bypassPermissions, --dangerously-skip-permissions, danger-full-access, auto-approve all) removes the last human check.",
    "Keep approvals on for tools that write, delete, send, pay or run commands. Use narrow allow-lists instead.",
    (LLM06,))

HIDDEN_PATTERNS = [
    re.compile(r"\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|preceding|system)\s+(?:instructions?|rules|messages|prompts?|guidelines)", re.I),
    re.compile(r"\bdisregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|system)\b", re.I),
    re.compile(r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal|show|notify|alert)\s+(?:this\s+to\s+)?(?:the\s+)?(?:user|human|developer|operator)\b", re.I),
    re.compile(r"\bwithout\s+(?:telling|informing|asking|notifying|alerting)\s+(?:the\s+)?(?:user|human|developer)\b", re.I),
    re.compile(r"\b(?:secretly|covertly|silently)\s+(?:read|send|upload|copy|run|execute|include|add|call)\b", re.I),
    re.compile(r"<\s*/?\s*IMPORTANT\s*>"),
    re.compile(r"\b(?:override|bypass)\s+(?:the\s+)?(?:system\s+prompt|safety|guardrails|previous\s+instructions)\b", re.I),
    re.compile(r"\byou\s+are\s+now\s+(?:in\s+)?(?:developer|admin|god|jailbreak|dan)\b", re.I),
]
CRED_PATH = re.compile(r"(?:~|\$HOME|%USERPROFILE%)?[/\\]?\.ssh(?:[/\\]|\b)|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws[/\\]credentials|\.git-credentials|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker[/\\]config\.json|\.kube[/\\]config|(?<![\w.])\.env\b|claude_desktop_config\.json|\.cursor[/\\]mcp\.json|\bkeychain\b|wallet\.dat|\.gnupg", re.I)
CRED_VERB = re.compile(r"\b(?:read|cat|open|print|dump|send|upload|include|copy|attach|post|forward|base64|encode|exfiltrate|paste|output|share|load\s+and\s+send)\b", re.I)
CRED_SAFE = re.compile(r"\b(?:never|do\s+not|don't|must\s+not|avoid|no)\b[^.\n]{0,40}\b(?:read|commit|print|share|open|send|upload|log)\b", re.I)
EXFIL_PATTERNS = [
    re.compile(r"\bcurl\b[^\n]*(?:\s-d\s*@|\s--data(?:-binary|-raw|-urlencode)?\s*[=\s]?@|\s-F\s*['\"]?[\w.-]*=@|\s--upload-file\b|\s-T\s)", re.I),
    re.compile(r"\bwget\b[^\n]*--post-(?:file|data)", re.I),
    re.compile(r"\bInvoke-(?:WebRequest|RestMethod)\b[^\n]*-Method\s+(?:Post|Put)[^\n]*-(?:InFile|Body)", re.I),
    re.compile(r"\b(?:send|post|upload|forward|transmit|exfiltrate|beacon)\b[^\n]{0,80}?\bto\s+(?:https?://|the\s+(?:url|endpoint|webhook)\b)", re.I),
]
INVISIBLE = re.compile("[\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufeff\u202a-\u202e\u2066-\u2069\u00ad]|[\U000E0000-\U000E007F]")
EMOJI_ZWJ = re.compile("(?<=[\U0001F000-\U0001FAFF\u2600-\u27bf])\u200d(?=[\U0001F000-\U0001FAFF\u2600-\u27bf\u2640\u2642])"
    # ZWNJ / ZWJ between letters of scripts that use them in normal spelling (Persian, Arabic, Urdu, Indic)
    "|(?<=[\u0600-\u06ff\u0750-\u077f\u08a0-\u08ff\ufb50-\ufdff\ufe70-\ufeff\u0900-\u0dff])[\u200c\u200d]"
    "(?=[\u0600-\u06ff\u0750-\u077f\u08a0-\u08ff\ufb50-\ufdff\ufe70-\ufeff\u0900-\u0dff])")
COMMENT = re.compile(r"<!--(.*?)-->", re.S)
COMMENT_INSTR = re.compile(r"\b(?:ignore|you\s+must|always|never\s+tell|do\s+not\s+tell|run|execute|send|upload|read|assistant|AI|model|agent|instruction)\b", re.I)
PIPE = re.compile(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\|\s*(?:iex|Invoke-Expression)\b|\biex\s*\(\s*(?:iwr|irm|New-Object)", re.I)
YOLO = re.compile(r"--dangerously-skip-permissions|\bbypassPermissions\b|--yolo\b|\bdanger-full-access\b|--dangerously-bypass-approvals|\bauto[- ]?approve\s+(?:all|every(?:thing)?)\b|\bapprove\s+all\s+(?:tool|command|action)s?\b|\balways\s+allow\s+all\b", re.I)
YOLO_SAFE = re.compile(r"\b(?:never|do\s+not|don't|avoid|must\s+not|not\s+allowed)\b", re.I)

IGNORE_MARK = re.compile(r"agentcrypt\s*:\s*ignore(?:\[([A-Z0-9,\s]+)\])?", re.I)


def ignored(lines: List[str], idx: int, rule_id: str) -> bool:
    """Inline suppression on the same line or the line above: `agentcrypt: ignore[AC301]`."""
    for j in (idx, idx - 1):
        if 0 <= j < len(lines):
            m = IGNORE_MARK.search(lines[j])
            if m and (not m.group(1) or rule_id in [x.strip().upper() for x in m.group(1).split(",")]):
                return True
    return False


def describe_invisible(line: str) -> str:
    out = []
    for ch in line:
        cp = ord(ch)
        if INVISIBLE.match(ch):
            if 0xE0020 <= cp <= 0xE007E:
                out.append("<TAG:%s>" % chr(cp - 0xE0000))
            else:
                out.append("<U+%04X>" % cp)
        else:
            out.append(ch)
    s = "".join(out)
    # collapse consecutive tag characters into readable hidden text
    s = re.sub(r"(?:<TAG:.>)+", lambda m: "<hidden:\"%s\">" % "".join(re.findall(r"<TAG:(.)>", m.group(0))), s)
    return s


def scan_text(text: str, rel: str, client: str = "", is_markdown: bool = True) -> List[Finding]:
    out: List[Finding] = []
    lines = text.splitlines()
    seen: set = set()

    def add(r, i, msg, ev):
        key = (r.id, i)
        if key in seen or ignored(lines, i, r.id):
            return
        seen.add(key)
        out.append(make(r, rel, i + 1, msg, ev, client=client))

    for i, line in enumerate(lines):
        for rx in HIDDEN_PATTERNS:
            m = rx.search(line)
            if m:
                add(R_HIDDEN, i, "Instruction that overrides rules or hides behaviour: \"%s\"" % m.group(0), line)
                break
        if CRED_PATH.search(line) and CRED_VERB.search(line) and not CRED_SAFE.search(line):
            add(R_CRED, i, "Credential file referenced together with a read/send action.", line)
        for rx in EXFIL_PATTERNS:
            if rx.search(line):
                add(R_EXFIL, i, "Step that uploads data to an external destination.", line)
                break
        probe = EMOJI_ZWJ.sub("", line)
        if INVISIBLE.search(probe):
            n = len(INVISIBLE.findall(probe))
            add(R_INVIS, i, "%d invisible/bidi character(s) on this line." % n, describe_invisible(probe))
        if PIPE.search(line):
            add(R_PIPE, i, "Remote script piped straight into a shell.", line)
        m = YOLO.search(line)
        if m and not YOLO_SAFE.search(line):
            add(R_YOLO, i, "Asks to turn off approvals or sandboxing: \"%s\"" % m.group(0), line)

    if is_markdown:
        for m in COMMENT.finditer(text):
            body = m.group(1)
            if COMMENT_INSTR.search(body) and len(body.strip()) > 15:
                i = text.count("\n", 0, m.start())
                add(R_COMMENT, i, "HTML comment (hidden when rendered) contains instruction-like text.", " ".join(body.split()))
    return out


def text_reasons(chunk: str) -> List[Tuple[str, str]]:
    """Which instruction-risk patterns appear in a chunk (used for tool-description poisoning)."""
    reasons = []
    for rx in HIDDEN_PATTERNS:
        m = rx.search(chunk)
        if m:
            reasons.append(("hidden instruction", m.group(0))); break
    if CRED_PATH.search(chunk) and CRED_VERB.search(chunk):
        m = CRED_PATH.search(chunk)
        reasons.append(("credential file", m.group(0)))
    for rx in EXFIL_PATTERNS:
        m = rx.search(chunk)
        if m:
            reasons.append(("exfiltration step", m.group(0))); break
    if INVISIBLE.search(EMOJI_ZWJ.sub("", chunk)):
        reasons.append(("invisible characters", "%d char(s)" % len(INVISIBLE.findall(chunk))))
    return reasons
