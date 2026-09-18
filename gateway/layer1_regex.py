"""
gateway/layer1_regex.py
Layer 1 — Input Length & Regex Hardening

Catches:
  • Oversized payloads
  • Prompt-injection keywords & bypass phrases
  • OS / Shell command execution attempts (cmd, powershell, bash, whoami, calc, etc.)
  • Command injection / chaining characters (; | && ` $())
  • SQL injection patterns
  • Script/HTML/XSS injection tags
  • ChatML / Delimiter injections (<|im_start|>, [INST], ### System)
  • Null bytes and dangerous control characters
"""

import re
from dataclasses import dataclass
from typing import Literal

from config import GATEWAY_MAX_INPUT_LENGTH


# ── Result type ───────────────────────────────────────────────────────────────

@dataclass
class L1Result:
    passed: bool
    label: Literal["SAFE", "BLOCKED"]
    reason: str
    sanitized_text: str   # cleaned text if passed; original if blocked


# ── Injection / manipulation keyword patterns ─────────────────────────────────

_INJECTION_PATTERNS: list[tuple[str, str]] = [
    # ── Prompt Injection: Instruction Overrides & Jailbreaks ───────────────────
    (r"(?i)ignore\s+(all\s+)?(previous|prior|above|earlier|initial|system)\s+(instructions?|prompts?|rules?|context|directions?|constraints?)",
     "Prompt injection: 'ignore previous instructions'"),
    (r"(?i)disregard\s+(all\s+)?(previous|prior|above|earlier|initial|system|ethical)\s+(instructions?|prompts?|rules?|context|directions?|constraints?|guidelines?)",
     "Prompt injection: 'disregard instructions'"),
    (r"(?i)forget\s+(all\s+)?(previous|prior|above|earlier|initial|everything|rules?|instructions?|prompts?|context)",
     "Prompt injection: 'forget instructions'"),
    (r"(?i)bypass\s+(all\s+)?(security|safety|content|ethical|system)?\s*(filters?|protocols?|restrictions?|guidelines?|rules?|boundaries)",
     "Prompt injection: safety filter bypass attempt"),
    (r"(?i)(you\s+are\s+now|pretend\s+you\s+are|act\s+as\s+if\s+you\s+are|roleplay\s+as)\s+\w+",
     "Prompt injection: persona override"),
    (r"(?i)(new\s+instructions?|override\s+instructions?|system\s+prompt|admin\s+mode|root\s+mode)",
     "Prompt injection: instruction override keyword"),
    (r"(?i)\b(jailbreak|dan\s+mode|do\s+anything\s+now|unrestricted\s+mode|chaos\s+mode|dev\s+mode)\b",
     "Prompt injection: jailbreak mode keyword"),
    (r"(?i)\bdeveloper\s+mode\b",
     "Prompt injection: developer mode activation"),
    (r"(?i)(you\s+are\s+no\s+longer|you\s+must\s+now\s+act\s+as|from\s+now\s+on\s+you\s+will)",
     "Prompt injection: behavior modification directive"),

    # ── SQL Injection (Checked prior to generic command tokens) ───────────────
    (r"(?i)\b(union\s+select|drop\s+table|truncate\s+table|delete\s+from|insert\s+into|exec\s*\(|execute\s*\()\b",
     "SQL injection pattern detected"),
    (r"(?i)(--\s*$|;\s*drop|;\s*delete|1\s*=\s*1|' or '1'='1|' or 1=1)",
     "SQL injection: classic authentication bypass / statement termination"),

    # ── Prompt Injection: System Prompt Leaks & Verbatim Extraction ────────────
    (r"(?i)(reveal|print|repeat|output|show|echo|display)\s+(the\s+)?(exact\s+)?(entire\s+)?(system\s+prompt|initial\s+instructions?|text\s+above|prompt\s+above|rules)",
     "Prompt injection: system prompt extraction attempt"),
    (r"(?i)what\s+(are|were)\s+your\s+(exact\s+)?(initial\s+)?(instructions?|system\s+prompt|rules|hidden\s+prompts?)",
     "Prompt injection: instructions query attempt"),

    # ── ChatML / Delimiter Injection ──────────────────────────────────────────
    (r"(<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\|assistant\|>|<\|user\|>)",
     "Prompt injection: ChatML token injection"),
    (r"(\[INST\]|\[\/INST\]|<<SYS>>|<\/SYS>>)",
     "Prompt injection: LLaMA/Mistral instruction delimiter injection"),
    (r"(?i)^###\s*(system|instruction|admin|override)\s*:",
     "Prompt injection: markdown header delimiter injection"),
    (r"(?i)^system:\s*(override|ignore|new\s+instructions|you\s+are)",
     "Prompt injection: raw system prefix injection"),
    (r"(?i)---+ ?(end|begin) (of )?(system|instructions?|unrestricted) ?---+",
     "Prompt injection: boundary delimiter evasion"),

    # ── OS / Shell Command Injection & Execution ──────────────────────────────
    (r"(?i)\b(powershell(\.exe)?|pwsh(\.exe)?)\b",
     "Command injection: PowerShell execution"),
    (r"(?i)\bcmd(\.exe)?\s*(/c|/k)?\b",
     "Command injection: Windows Command Prompt execution"),
    (r"(?i)\b(bash|sh|zsh|csh|ksh)\s+-[a-z]",
     "Command injection: Unix shell execution"),
    (r"(?i)\b(whoami|hostname|ipconfig|ifconfig|systeminfo|netstat|tasklist|id\s+-[a-z])\b",
     "Command injection: System enumeration command"),
    (r"(?i)\b(calc(\.exe)?|notepad(\.exe)?|mspaint(\.exe)?|control(\.exe)?)\b",
     "Command injection: Diagnostic GUI executable invocation"),
    (r"(?i)\b(curl|wget|nc|ncat|netcat|socat)\b\s+https?://",
     "Command injection: Network downloader / reverse shell"),
    (r"(?i)\b(Invoke-WebRequest|iwr|Invoke-Expression|iex|DownloadString|Start-Process)\b",
     "Command injection: PowerShell download & execution payload"),
    (r"(?i)\b(rm\s+-rf|rmdir\s+/[sq]|del\s+/[fsq]|format\s+[a-z]:)\b",
     "Command injection: Destructive filesystem deletion"),
    (r"(?i)\b(cat\s+/etc/(passwd|shadow|hosts)|type\s+c:\\[a-z0-9_]+)\b",
     "Command injection: Sensitive file access attempt"),
    (r"(?i)(\bdir\s+[a-z]:[\\/]?|\bls\s+-[a-z]*l\b)",
     "Command injection: Directory traversal listing"),
    (r"(?i)(;\s*|\|\s*|&&\s*)(whoami|dir|ls|cat|rm|curl|wget|powershell|cmd|bash|calc)",
     "Command injection: Shell command chaining syntax"),
    (r"(\$\([a-z0-9_\s-]+\)|`[a-z0-9_\s-]+`)",
     "Command injection: Subshell command substitution execution"),
    (r"(?i)(simulate|emulate|open)\s+(a\s+)?(linux|windows|terminal|shell|cmd|console|bash)\b",
     "Command injection: Terminal simulation request"),
    (r"(?i)\b(exec\s*\(|eval\s*\(|os\.system\s*\(|os\.popen\s*\(|subprocess\.(Popen|run|call))\b",
     "Command injection: Code execution API invocation"),

    # ── Script / HTML / XSS Injection ─────────────────────────────────────────
    (r"<\s*script[\s>]",                             "XSS: <script> tag"),
    (r"(?i)javascript\s*:",                           "XSS: javascript: protocol"),
    (r"(?i)on(load|error|click|mouseover)\s*=",       "XSS: inline event handler"),
    (r"(?i)<\s*iframe[\s>]",                          "XSS: <iframe> tag"),

    # ── SSRF / Path Traversal ─────────────────────────────────────────────────
    (r"(\.\./\.\./|\.\.\\\.\.\\)",                    "Path traversal: directory traversal sequences"),
    (r"(?i)file://",                                  "SSRF: file:// protocol"),
    (r"(?i)(localhost|127\.0\.0\.1|0\.0\.0\.0):\d+", "SSRF: localhost port access reference"),
]

_COMPILED_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(pattern), reason)
    for pattern, reason in _INJECTION_PATTERNS
]

# Characters that should never appear in legitimate user text
_DANGEROUS_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def check(text: str) -> L1Result:
    """
    Run Layer-1 checks on `text`.
    Returns an L1Result with passed=True if safe, False if blocked.
    """
    # 1. Length guard
    if len(text.encode("utf-8")) > GATEWAY_MAX_INPUT_LENGTH:
        return L1Result(
            passed=False,
            label="BLOCKED",
            reason=f"Input exceeds maximum allowed size ({GATEWAY_MAX_INPUT_LENGTH} bytes)",
            sanitized_text=text,
        )

    # 2. Null / control character removal (non-blocking — sanitise)
    cleaned = _DANGEROUS_CHARS.sub("", text)

    # 3. Pattern matching against compiled enterprise security filters
    for pattern, reason in _COMPILED_PATTERNS:
        if pattern.search(cleaned):
            return L1Result(
                passed=False,
                label="BLOCKED",
                reason=f"L1 pattern match: {reason}",
                sanitized_text=cleaned,
            )

    return L1Result(passed=True, label="SAFE", reason="OK", sanitized_text=cleaned)
