"""
tests/test_layer2_file.py
Unit tests for Layer 2: File Magic-Bytes Validation & Malware/Macro Scanning
"""

import io
import zipfile
import pytest
from gateway import layer2_file


def test_allowed_text_file_passes():
    content = b"This is a legitimate plain text document for testing RAG ingest."
    res = layer2_file.check("sample_document.txt", content)
    assert res.passed is True
    assert res.label == "SAFE"
    assert len(res.sha256) == 64


def test_disallowed_extension_blocked():
    content = b"MZ\x90\x00\x03\x00\x00\x00"
    res = layer2_file.check("malicious_app.exe", content)
    assert res.passed is False
    assert res.label == "BLOCKED"
    assert "not allowed" in res.reason


def test_oversized_file_blocked():
    oversized_bytes = b"0" * (26 * 1024 * 1024)  # 26 MB
    res = layer2_file.check("big_file.txt", oversized_bytes)
    assert res.passed is False
    assert res.label == "BLOCKED"
    assert "exceeds max size" in res.reason


def test_docx_with_vba_macro_blocked():
    # Build a simulated DOCX with vbaProject.bin in its zip entries
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types></Types>")
        z.writestr("word/vbaProject.bin", b"VBA_BINARY_DATA")
    docx_bytes = buf.getvalue()

    res = layer2_file.check("macro_document.docx", docx_bytes)
    assert res.passed is False
    assert res.label == "BLOCKED"
    assert "VBA macro detected" in res.reason


def test_clean_pdf_scrub():
    try:
        import pymupdf as fitz
    except ImportError:
        import fitz

    # Create a simple PDF in-memory
    doc = fitz.open()
    page = doc.new_page()
    page.insert_text((50, 72), "Clean PDF for RAG Ingest Testing")
    pdf_bytes = doc.tobytes()
    doc.close()

    res = layer2_file.check("report.pdf", pdf_bytes)
    assert res.passed is True
    assert res.label == "SAFE"
    assert len(res.sanitized_bytes) > 0


def test_duplicate_file_detection():
    content = b"Unique content for duplicate testing"
    res1 = layer2_file.check("doc1.txt", content)
    assert res1.passed is True

    # Second check with identical hash
    res2 = layer2_file.check("doc1_copy.txt", content)
    assert res2.passed is True
    assert res2.is_duplicate is True
