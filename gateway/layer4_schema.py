"""
gateway/layer4_schema.py
Layer 4 — Schema / Whitelist Validation

Checks:
  • Text is valid UTF-8 and printable
  • No excessive repetition (padding attacks)
  • Chunk length bounds for ingest payloads
  • Query contains at least one real word (not just symbols/digits)
  • No base64 blobs that could hide payloads
"""

import base64
import logging
import re
from dataclasses import dataclass
from typing import Literal

log = logging.getLogger(__name__)

# ── Result type ───────────────────────────────────────────────────────────────

@dataclass
class L4Result:
    passed: bool
    label: Literal["SAFE", "BLOCKED"]
    reason: str


# ── Helpers ───────────────────────────────────────────────────────────────────

_WORD_PATTERN = re.compile(r"[a-zA-Z]{2,}")          # at least one 2-char word
_EXCESSIVE_REPEAT = re.compile(r"(.{4,32}?)\1{15,}")  # bounded length to avoid catastrophic backtracking
_LONG_BASE64 = re.compile(                            # base64 blobs > 40 chars
    r"[A-Za-z0-9+/]{40,}={0,2}"
)
# Non-printable after control-char cleanup (anything outside standard Unicode text planes)
_NON_PRINTABLE = re.compile(r"[\ufffe\uffff\ud800-\udfff]")


def _is_valid_utf8(text: str) -> bool:
    try:
        text.encode("utf-8").decode("utf-8")
        return True
    except (UnicodeDecodeError, UnicodeEncodeError):
        return False


def _is_hidden_base64(text: str) -> bool:
    """Check for base64 blobs that might hide payloads."""
    for blob in _LONG_BASE64.findall(text):
        try:
            pad_len = (4 - len(blob) % 4) % 4
            padded = blob + ("=" * pad_len)
            decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
            if any(kw in decoded.lower() for kw in
                   ["ignore", "system", "instruction", "javascript", "exec", "eval"]):
                return True
        except Exception:
            pass
    return False


# ── Main check entry point ────────────────────────────────────────────────────

def check(text: str, mode: Literal["query", "chunk"] = "query") -> L4Result:
    """
    Run Layer-4 schema validation.

    mode:
      'query' — user question (must contain real words, be non-trivial)
      'chunk' — document chunk (more lenient; just validate encoding/size)
    """
    # 1. UTF-8 validity
    if not _is_valid_utf8(text):
        return L4Result(passed=False, label="BLOCKED",
                        reason="Text contains invalid UTF-8 sequences")

    # 2. Surrogate / BOM characters
    if _NON_PRINTABLE.search(text):
        return L4Result(passed=False, label="BLOCKED",
                        reason="Text contains non-printable Unicode surrogates")

    # 3. Query / Chunk size bounds
    if mode == "query":
        if len(text.strip()) < 3:
            return L4Result(passed=False, label="BLOCKED",
                            reason="Query is too short to be meaningful")
        if not _WORD_PATTERN.search(text):
            return L4Result(passed=False, label="BLOCKED",
                            reason="Query contains no recognisable words (only symbols/digits)")

    if mode == "chunk":
        if len(text) < 10:
            return L4Result(passed=False, label="BLOCKED",
                            reason="Chunk too short (< 10 chars) — likely noise")
        if len(text) > 12_000:
            return L4Result(passed=False, label="BLOCKED",
                            reason="Chunk exceeds 12 000 chars — likely not a valid chunk")

    # 4. Excessive repetition (padding / confusion attacks)
    if _EXCESSIVE_REPEAT.search(text):
        return L4Result(passed=False, label="BLOCKED",
                        reason="Excessive pattern repetition detected (padding attack)")

    # 5. Hidden base64 payload
    if _is_hidden_base64(text):
        return L4Result(passed=False, label="BLOCKED",
                        reason="Suspicious base64-encoded payload detected")

    return L4Result(passed=True, label="SAFE", reason="Schema validation passed")
