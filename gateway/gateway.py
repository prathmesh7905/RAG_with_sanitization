"""
gateway/gateway.py
Secure Gateway Orchestrator

Runs all 5 layers sequentially for text queries, and all file-specific
layers for uploaded documents. Returns a unified GatewayResult.

Usage:
    result = gateway.check_query("What is the revenue for Q3?")
    result = gateway.check_file("/path/to/doc.pdf", file_bytes)

If any layer blocks, the pipeline short-circuits and logs the event.
"""

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from gateway import layer1_regex, layer2_file, layer3_ollama, layer4_schema, layer5_ratelimit

log = logging.getLogger(__name__)

# ── Unified result ────────────────────────────────────────────────────────────

@dataclass
class GatewayResult:
    passed: bool
    label: Literal["SAFE", "BLOCKED"]
    blocking_layer: str               # which layer blocked (empty if passed)
    reason: str
    sanitized_text: str = ""
    sanitized_bytes: bytes = field(default_factory=bytes)
    sha256: str = ""
    mime_type: str = ""
    is_duplicate: bool = False
    ollama_available: bool = True
    layer_results: dict = field(default_factory=dict)


# ── Query pipeline ────────────────────────────────────────────────────────────

def check_query(text: str) -> GatewayResult:
    """
    Run all applicable layers for a text query.
    Layers: L1 → L3 → L4 → L5
    (L2 is file-only)
    """
    layer_results: dict = {}

    # ── Layer 1 ───────────────────────────────────────────────────────────────
    l1 = layer1_regex.check(text)
    layer_results["L1_regex"] = {"label": l1.label, "reason": l1.reason}
    if not l1.passed:
        _log_block("query", "L1", l1.label, l1.reason)
        return GatewayResult(
            passed=False, label="BLOCKED", blocking_layer="L1_regex",
            reason=l1.reason, sanitized_text=text,
            layer_results=layer_results,
        )
    clean_text = l1.sanitized_text

    # ── Layer 3 (Ollama/Qwen) ─────────────────────────────────────────────────
    l3 = layer3_ollama.check(clean_text)
    layer_results["L3_ollama"] = {
        "label": l3.label,
        "reason": l3.reason,
        "ollama_available": l3.ollama_available,
    }
    if not l3.passed:
        _log_block("query", "L3", l3.label, l3.reason)
        return GatewayResult(
            passed=False, label="BLOCKED", blocking_layer="L3_ollama",
            reason=l3.reason, sanitized_text=clean_text,
            ollama_available=l3.ollama_available,
            layer_results=layer_results,
        )

    # ── Layer 4 ───────────────────────────────────────────────────────────────
    l4 = layer4_schema.check(clean_text, mode="query")
    layer_results["L4_schema"] = {"label": l4.label, "reason": l4.reason}
    if not l4.passed:
        _log_block("query", "L4", l4.label, l4.reason)
        return GatewayResult(
            passed=False, label="BLOCKED", blocking_layer="L4_schema",
            reason=l4.reason, sanitized_text=clean_text,
            ollama_available=l3.ollama_available,
            layer_results=layer_results,
        )

    # ── Layer 5 ───────────────────────────────────────────────────────────────
    l5 = layer5_ratelimit.check(clean_text)
    layer_results["L5_rate"] = {
        "label": l5.label,
        "reason": l5.reason,
        "is_duplicate": l5.is_duplicate,
    }
    if not l5.passed:
        _log_block("query", "L5", l5.label, l5.reason)
        return GatewayResult(
            passed=False, label="BLOCKED", blocking_layer="L5_rate",
            reason=l5.reason, sanitized_text=clean_text,
            ollama_available=l3.ollama_available,
            layer_results=layer_results,
        )

    log.debug("Gateway: query PASSED all layers")
    return GatewayResult(
        passed=True, label="SAFE",
        blocking_layer="", reason="All layers passed",
        sanitized_text=clean_text,
        is_duplicate=l5.is_duplicate,
        ollama_available=l3.ollama_available,
        layer_results=layer_results,
    )


# ── File pipeline ─────────────────────────────────────────────────────────────

def check_file(file_path: str | Path, file_bytes: bytes) -> GatewayResult:
    """
    Run all applicable layers for a file upload.
    Layers: L1 (filename) → L2 (file) → L3 (text sample) → L4 (chunk) → L5
    """
    layer_results: dict = {}
    path = Path(file_path)

    # ── Layer 1: check filename ────────────────────────────────────────────────
    l1 = layer1_regex.check(path.name)
    layer_results["L1_regex"] = {"label": l1.label, "reason": l1.reason}
    if not l1.passed:
        _log_block("ingest", "L1", l1.label, l1.reason)
        return GatewayResult(
            passed=False, label="BLOCKED", blocking_layer="L1_filename",
            reason=l1.reason, layer_results=layer_results,
        )

    # ── Layer 2: file magic + sanitisation ────────────────────────────────────
    l2 = layer2_file.check(file_path, file_bytes)
    layer_results["L2_file"] = {
        "label": l2.label, "reason": l2.reason,
        "sha256": l2.sha256, "mime": l2.mime_type,
        "is_duplicate": l2.is_duplicate,
    }
    if not l2.passed:
        _log_block("ingest", "L2", l2.label, l2.reason)
        return GatewayResult(
            passed=False, label="BLOCKED", blocking_layer="L2_file",
            reason=l2.reason, sha256=l2.sha256, mime_type=l2.mime_type,
            layer_results=layer_results,
        )

    sanitized_bytes = l2.sanitized_bytes or file_bytes

    # ── Layer 3: sample text from file ────────────────────────────────────────
    sample_text = _extract_text_sample(sanitized_bytes, path.suffix.lower())
    l3 = layer3_ollama.check(sample_text)
    layer_results["L3_ollama"] = {
        "label": l3.label, "reason": l3.reason,
        "ollama_available": l3.ollama_available,
    }
    if not l3.passed:
        _log_block("ingest", "L3", l3.label, l3.reason)
        return GatewayResult(
            passed=False, label="BLOCKED", blocking_layer="L3_ollama",
            reason=l3.reason, sha256=l2.sha256, mime_type=l2.mime_type,
            ollama_available=l3.ollama_available,
            layer_results=layer_results,
        )

    # ── Layer 4: validate extracted text ──────────────────────────────────────
    l4 = layer4_schema.check(sample_text, mode="chunk")
    layer_results["L4_schema"] = {"label": l4.label, "reason": l4.reason}
    if not l4.passed:
        _log_block("ingest", "L4", l4.label, l4.reason)
        return GatewayResult(
            passed=False, label="BLOCKED", blocking_layer="L4_schema",
            reason=l4.reason, sha256=l2.sha256, mime_type=l2.mime_type,
            layer_results=layer_results,
        )

    # ── Layer 5: rate limit ────────────────────────────────────────────────────
    l5 = layer5_ratelimit.check(path.name)
    layer_results["L5_rate"] = {"label": l5.label, "reason": l5.reason}
    if not l5.passed:
        _log_block("ingest", "L5", l5.label, l5.reason)
        return GatewayResult(
            passed=False, label="BLOCKED", blocking_layer="L5_rate",
            reason=l5.reason, sha256=l2.sha256, mime_type=l2.mime_type,
            layer_results=layer_results,
        )

    log.debug("Gateway: file PASSED all layers — sha256=%s", l2.sha256[:12])
    return GatewayResult(
        passed=True, label="SAFE",
        blocking_layer="", reason="All layers passed",
        sanitized_bytes=sanitized_bytes,
        sha256=l2.sha256, mime_type=l2.mime_type,
        is_duplicate=l2.is_duplicate,
        ollama_available=l3.ollama_available,
        layer_results=layer_results,
    )


# ── Helpers ───────────────────────────────────────────────────────────────────

def _log_block(event_type: str, layer: str, label: str, reason: str) -> None:
    log.warning("GATEWAY BLOCK [%s] layer=%s label=%s reason=%s",
                event_type, layer, label, reason)


def _extract_text_sample(data: bytes, ext: str, max_chars: int = 3000) -> str:
    """Quick text extraction from file bytes for L3 sampling."""
    try:
        if ext == ".pdf":
            try:
                import pymupdf as fitz
            except ImportError:
                import fitz
            doc = fitz.open(stream=data, filetype="pdf")
            text = "\n".join(page.get_text() for page in doc[:3])  # first 3 pages
            doc.close()
            return text[:max_chars]
        elif ext == ".docx":
            import docx, io
            doc = docx.Document(io.BytesIO(data))
            return "\n".join(p.text for p in doc.paragraphs)[:max_chars]
        else:
            return data.decode("utf-8", errors="ignore")[:max_chars]
    except Exception as exc:
        log.warning("Text extraction for L3 sampling failed: %s", exc)
        return data.decode("utf-8", errors="ignore")[:max_chars]
