"""
tests/test_services.py
Unit tests for Gemini client and Supabase client error handling and chunking
"""

from unittest.mock import MagicMock, patch
import pytest
from services import gemini_client, supabase_client


def test_chunking_logic():
    long_text = "word " * 600
    chunks = supabase_client._split_into_chunks(long_text)
    assert len(chunks) >= 2
    assert all(isinstance(c, str) and len(c) > 0 for c in chunks)


def test_gemini_client_empty_chunks():
    res = gemini_client.generate_answer("What is the meaning of life?", [])
    assert res.success is True
    assert "couldn't find any relevant information" in res.answer


def test_supabase_client_unconfigured_graceful():
    with patch("services.supabase_client.is_supabase_configured", return_value=False):
        res_ingest = supabase_client.ingest_file(b"test text content", "test.txt")
        assert res_ingest.success is False
        assert "not configured" in res_ingest.error.lower()

        res_query = supabase_client.query_chunks("test query")
        assert res_query.success is False
        assert "not configured" in res_query.error.lower()
