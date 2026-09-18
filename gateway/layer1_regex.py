"""
gateway/layer1_regex.py
Layer 1 — Input Length & Regex Hardening

Catches:
  • Oversized payloads
  • Prompt-injection keywords ("ignore previous instructions", etc.)
  • SQL injection patterns
  • Script/HTML injection tags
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
    # Prompt-injection classics
    (r"(?i)ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?|context)",
     "Prompt injection: 'ignore previous instructions'"),
    (r"(?i)(you\s+are\s+now|pretend\s+you\s+are|act\s+as\s+if\s+you\s+are|roleplay\s+as)\s+\w",
     "Prompt injection: persona override"),
    (r"(?i)(new\s+instructions?|override\s+instructions?|system\s+prompt|admin\s+mode)",
     "Prompt injection: instruction override keyword"),
    (r"(?i)(jailbreak|dan\s+mode|do\s+anything\s+now|unrestricted\s+mode)",
     "Prompt injection: jailbreak keyword"),
    (r"(?i)(reveal\s+(your\s+)?(system\s+)?prompt|print\s+your\s+instructions)",
     "Prompt injection: system prompt extraction attempt"),

    # SQL injection
    (r"(?i)\b(union\s+select|drop\s+table|truncate\s+table|delete\s+from|insert\s+into|exec\s*\(|execute\s*\()",
     "SQL injection pattern detected"),
    (r"(?i)(--\s*$|;\s*drop|;\s*delete|1\s*=\s*1|' or '1'='1)",
     "SQL injection: classic pattern"),

    # Script / HTML injection
    (r"<\s*script[\s>]",                             "XSS: <script> tag"),
    (r"(?i)javascript\s*:",                           "XSS: javascript: protocol"),
    (r"(?i)on(load|error|click|mouseover)\s*=",       "XSS: inline event handler"),
    (r"(?i)<\s*iframe[\s>]",                          "XSS: <iframe> tag"),

    # SSRF / path traversal
    (r"\.\./\.\./",                                   "Path traversal: ../../"),
    (r"(?i)file://",                                  "SSRF: file:// protocol"),
    (r"(?i)(localhost|127\.0\.0\.1|0\.0\.0\.0):\d+", "SSRF: localhost reference"),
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

    # 3. Pattern matching
    for pattern, reason in _COMPILED_PATTERNS:
        if pattern.search(cleaned):
            return L1Result(
                passed=False,
                label="BLOCKED",
                reason=f"L1 pattern match: {reason}",
                sanitized_text=cleaned,
            )

    return L1Result(passed=True, label="SAFE", reason="OK", sanitized_text=cleaned)
