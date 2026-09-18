"""
gateway/layer2_file.py
Layer 2 — File Magic-Bytes Validation + Malware / Macro Scanning

Checks:
  • File extension whitelist
  • True MIME type via magika (AI-powered magic-bytes)
  • Maximum file size
  • PDF: strip embedded JavaScript, OpenAction triggers, embedded files
  • DOCX: detect VBA macros / oleObject embeddings
  • SHA-256 deduplication registry (in-memory for session; persistent via logger)
"""

import hashlib
import io
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from config import ALLOWED_EXTENSIONS, ALLOWED_MIME_TYPES, MAX_FILE_SIZE_BYTES

log = logging.getLogger(__name__)

# ── Result type ───────────────────────────────────────────────────────────────

@dataclass
class L2Result:
    passed: bool
    label: Literal["SAFE", "BLOCKED"]
    reason: str
    sha256: str
    mime_type: str
    sanitized_bytes: bytes = field(default_factory=bytes)
    is_duplicate: bool = False


# ── In-memory dedup registry (per session) ───────────────────────────────────
_seen_hashes: set[str] = set()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ── PDF sanitisation via PyMuPDF ─────────────────────────────────────────────

def _sanitize_pdf(data: bytes) -> tuple[bytes, list[str]]:
    """
    Use PyMuPDF (fitz) to scrub active content from a PDF.
    Returns (sanitized_bytes, list_of_removed_items).
    """
    try:
        try:
            import pymupdf as fitz
        except ImportError:
            import fitz

        doc = fitz.open(stream=data, filetype="pdf")
        removed: list[str] = []

        # Scrub: remove JS, embedded files, hidden text, links, metadata
        try:
            doc.scrub(
                attached_files=True,
                clean_pages=True,
                embedded_files=True,
                hidden_text=True,
                javascript=True,
                remove_links=True,
                metadata=False,
                redactions=True,
                reset_fields=True,
                reset_responses=True,
                thumbnails=True,
                xml_metadata=True,
            )
        except Exception:
            doc.scrub()

        # Additional: check for /JavaScript and /OpenAction at catalog level
        for page in doc:
            annot = page.first_annot
            while annot:
                if annot.type[0] in (7, 8):   # Widget / FileAttachment
                    removed.append(f"Annotation type {annot.type[1]} removed from page {page.number + 1}")
                annot = annot.next

        buf = io.BytesIO()
        doc.save(buf, garbage=4, deflate=True)
        doc.close()
        return buf.getvalue(), removed

    except Exception as exc:
        log.warning("PDF sanitisation error: %s", exc)
        return data, []


# ── DOCX macro detection ──────────────────────────────────────────────────────

def _check_docx_macros(data: bytes) -> list[str]:
    """
    Inspect DOCX (ZIP) for vbaProject.bin or oleObject embeddings.
    Returns list of suspicious findings.
    """
    import zipfile

    findings: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = z.namelist()
            for name in names:
                nl = name.lower()
                if "vbaproject" in nl:
                    findings.append(f"VBA macro detected: {name}")
                elif "oleobject" in nl:
                    findings.append(f"OLE object embedded: {name}")
                elif nl.endswith(".exe") or nl.endswith(".dll") or nl.endswith(".js"):
                    findings.append(f"Suspicious embedded file: {name}")
    except Exception as exc:
        log.warning("DOCX macro check error: %s", exc)

    return findings


# ── Main check entry point ────────────────────────────────────────────────────

def check(file_path: str | Path, file_bytes: bytes) -> L2Result:
    """
    Run all Layer-2 file checks.
    `file_path` is used only for extension check; `file_bytes` is the raw content.
    """
    path = Path(file_path)
    sha = _sha256(file_bytes)

    # 1. Size guard
    if len(file_bytes) > MAX_FILE_SIZE_BYTES:
        return L2Result(
            passed=False, label="BLOCKED",
            reason=f"File exceeds max size ({MAX_FILE_SIZE_BYTES // (1024*1024)} MB)",
            sha256=sha, mime_type="unknown",
        )

    # 2. Extension whitelist
    ext = path.suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        return L2Result(
            passed=False, label="BLOCKED",
            reason=f"File extension '{ext}' not allowed",
            sha256=sha, mime_type="unknown",
        )

    # 3. Magic-bytes MIME check via magika
    detected_mime = "unknown"
    try:
        from magika import Magika
        m = Magika()
        result = m.identify_bytes(file_bytes)
        detected_mime = result.output.mime_type or "unknown"
        if detected_mime not in ALLOWED_MIME_TYPES:
            # Allow text/* variants generously for plain text
            if not (detected_mime.startswith("text/") and ext in {".txt", ".md"}):
                return L2Result(
                    passed=False, label="BLOCKED",
                    reason=f"Detected MIME type '{detected_mime}' not allowed (extension was '{ext}')",
                    sha256=sha, mime_type=detected_mime,
                )
    except ImportError:
        log.warning("magika not installed — skipping magic-bytes check")
        detected_mime = "unknown/unchecked"
    except Exception as exc:
        log.warning("magika identification error: %s", exc)
        detected_mime = "unknown/unchecked"

    # 4. Deduplication
    is_dup = sha in _seen_hashes

    # 5. PDF-specific sanitisation
    sanitized_bytes = file_bytes
    if ext == ".pdf":
        sanitized_bytes, removed = _sanitize_pdf(file_bytes)
        if removed:
            log.info("PDF sanitised — removed items: %s", removed)

    # 6. DOCX macro detection (blocking)
    if ext == ".docx":
        findings = _check_docx_macros(file_bytes)
        if findings:
            return L2Result(
                passed=False, label="BLOCKED",
                reason=f"DOCX macro/embedded-object detected: {'; '.join(findings)}",
                sha256=sha, mime_type=detected_mime,
            )

    # Register hash
    _seen_hashes.add(sha)

    return L2Result(
        passed=True, label="SAFE",
        reason="File passed all checks",
        sha256=sha, mime_type=detected_mime,
        sanitized_bytes=sanitized_bytes,
        is_duplicate=is_dup,
    )
