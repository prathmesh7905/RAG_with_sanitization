"""
services/supabase_client.py
Communicates with Supabase:
  1. Primary: Supabase Edge Functions (/ingest, /query)
  2. Seamless Fallback: Direct Supabase Database & Gemini Embeddings if Edge Functions
     are not deployed (e.g. HTTP 404 NOT_FOUND).

Both modes use the Supabase URL, anon key, and Gemini API key.
"""

import hashlib
import io
import logging
from typing import Any

import httpx

from config import (
    CHUNK_OVERLAP_TOKENS,
    CHUNK_SIZE_TOKENS,
    GEMINI_API_KEY,
    INGEST_ENDPOINT,
    MAX_CHUNKS_RETURNED,
    QUERY_ENDPOINT,
    SIMILARITY_THRESHOLD,
    SUPABASE_ANON_KEY,
    SUPABASE_URL,
    is_gemini_configured,
    is_supabase_configured,
)

log = logging.getLogger(__name__)

_TIMEOUT = 60.0  # seconds
_sb_client = None


# ── Direct Supabase Python Client (Fallback) ──────────────────────────────────

def _get_supabase_client():
    global _sb_client
    if _sb_client is None:
        from supabase import create_client
        _sb_client = create_client(SUPABASE_URL, SUPABASE_ANON_KEY)
    return _sb_client


def _embed_text(text: str, is_query: bool = False) -> list[float]:
    """Generate 768-dim embedding vector via Gemini gemini-embedding-001."""
    if not is_gemini_configured():
        raise ValueError("GEMINI_API_KEY not configured in .env for text embedding.")

    task_type = "RETRIEVAL_QUERY" if is_query else "RETRIEVAL_DOCUMENT"

    # Use new google-genai SDK (no FutureWarning)
    try:
        from google import genai
        from google.genai import types as genai_types
        client = genai.Client(api_key=GEMINI_API_KEY)
        for model_name in ("gemini-embedding-001", "gemini-embedding-2-preview"):
            try:
                result = client.models.embed_content(
                    model=model_name,
                    contents=text,
                    config=genai_types.EmbedContentConfig(
                        task_type=task_type,
                        output_dimensionality=768,
                    ),
                )
                vec = result.embeddings[0].values
                if vec:
                    return list(vec)
            except Exception as exc:
                log.warning("New SDK embed with %s failed: %s", model_name, exc)
    except ImportError:
        pass

    # Fallback to legacy google.generativeai (still works but shows FutureWarning)
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        import google.generativeai as genai_legacy
        genai_legacy.configure(api_key=GEMINI_API_KEY)
        legacy_task = "retrieval_query" if is_query else "retrieval_document"
        for model_name in ("models/gemini-embedding-001", "models/gemini-embedding-2-preview"):
            try:
                res = genai_legacy.embed_content(
                    model=model_name,
                    content=text,
                    task_type=legacy_task,
                    output_dimensionality=768,
                )
                vec = res.get("embedding", [])
                if vec:
                    return vec
            except Exception as exc:
                log.warning("Legacy embed with %s failed: %s", model_name, exc)

    raise RuntimeError("Failed to generate embedding with any available Gemini embedding model.")


def _direct_ingest(
    chunks: list[str],
    source_file: str,
    sha256: str,
    on_progress: Any = None,
) -> "IngestResult":
    """Direct database ingestion fallback when Edge Functions are not deployed."""
    try:
        log.info("Direct DB Ingest: embedding %d chunks locally with Gemini...", len(chunks))
        client = _get_supabase_client()
        rows = []

        for idx, chunk in enumerate(chunks):
            embedding = _embed_text(chunk, is_query=False)
            rows.append({
                "source_file": source_file,
                "chunk_index": idx,
                "content": chunk,
                "embedding": embedding,
                "sha256_hash": sha256 or None,
            })
            if on_progress:
                on_progress(idx + 1, len(chunks))

        # Insert rows into documents table
        client.table("documents").insert(rows).execute()
        log.info("Direct DB Ingest: successfully inserted %d chunks into 'documents' table", len(rows))
        return IngestResult(
            success=True,
            inserted=len(rows),
            chunks_total=len(chunks),
            source_file=source_file,
        )
    except Exception as exc:
        log.error("Direct DB Ingest failed: %s", exc, exc_info=True)
        err_msg = str(exc)
        if "row-level security" in err_msg.lower() or "42501" in err_msg:
            err_msg = "Supabase RLS is blocking inserts. Run the RLS policy section in supabase/migrations/001_setup_pgvector.sql in your Supabase SQL Editor."
        return IngestResult(
            success=False,
            inserted=0,
            chunks_total=len(chunks),
            error=err_msg,
            source_file=source_file,
        )


def _direct_query(question: str) -> "QueryResult":
    """Direct database query fallback when Edge Functions are not deployed."""
    try:
        log.info("Direct DB Query: embedding question with Gemini...")
        query_vec = _embed_text(question, is_query=True)
        client = _get_supabase_client()

        # Call match_documents RPC
        res = client.rpc(
            "match_documents",
            {
                "query_embedding": query_vec,
                "match_threshold": SIMILARITY_THRESHOLD,
                "match_count": MAX_CHUNKS_RETURNED,
            },
        ).execute()

        chunks = res.data or []
        log.info("Direct DB Query: returned %d chunks from 'match_documents' RPC", len(chunks))
        return QueryResult(success=True, chunks=chunks)
    except Exception as exc:
        log.error("Direct DB Query failed: %s", exc, exc_info=True)
        return QueryResult(success=False, chunks=[], error=f"Direct DB Query error: {exc}")


# ── HTTP headers ──────────────────────────────────────────────────────────────

def _headers() -> dict[str, str]:
    return {
        "Authorization": f"Bearer {SUPABASE_ANON_KEY}",
        "Content-Type": "application/json",
        "apikey": SUPABASE_ANON_KEY,
    }


# ── Text chunking ─────────────────────────────────────────────────────────────

def _extract_text(file_bytes: bytes, ext: str) -> str:
    """Extract plain text from file bytes."""
    try:
        if ext == ".pdf":
            try:
                import pymupdf as fitz
            except ImportError:
                import fitz
            doc = fitz.open(stream=file_bytes, filetype="pdf")
            text = "\n\n".join(page.get_text() for page in doc)
            doc.close()
            return text
        elif ext == ".docx":
            import docx
            doc = docx.Document(io.BytesIO(file_bytes))
            return "\n".join(p.text for p in doc.paragraphs)
        else:
            return file_bytes.decode("utf-8", errors="ignore")
    except Exception as exc:
        log.error("Text extraction failed: %s", exc)
        return file_bytes.decode("utf-8", errors="ignore")


def _split_into_chunks(text: str) -> list[str]:
    """
    Word / token sliding window chunker.
    Uses CHUNK_SIZE_TOKENS and CHUNK_OVERLAP_TOKENS from config.
    Falls back gracefully if tiktoken is unavailable.
    """
    try:
        import tiktoken
        enc = tiktoken.get_encoding("cl100k_base")
        tokens = enc.encode(text)

        chunks = []
        start = 0
        step = max(1, CHUNK_SIZE_TOKENS - CHUNK_OVERLAP_TOKENS)
        while start < len(tokens):
            end = min(start + CHUNK_SIZE_TOKENS, len(tokens))
            chunk_tokens = tokens[start:end]
            chunk_text = enc.decode(chunk_tokens).strip()
            if chunk_text:
                chunks.append(chunk_text)
            start += step
        return chunks

    except Exception:
        # Fallback: split by words
        words = text.split()
        chunk_size = CHUNK_SIZE_TOKENS          # approximate: 1 token ≈ 1 word
        overlap    = CHUNK_OVERLAP_TOKENS
        step = max(1, chunk_size - overlap)
        chunks = []
        i = 0
        while i < len(words):
            chunk = " ".join(words[i : i + chunk_size])
            if chunk.strip():
                chunks.append(chunk)
            i += step
        return chunks


# ── File SHA-256 ──────────────────────────────────────────────────────────────

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ── Ingest ────────────────────────────────────────────────────────────────────

class IngestResult:
    def __init__(self, success: bool, inserted: int, chunks_total: int,
                 error: str = "", source_file: str = ""):
        self.success = success
        self.inserted = inserted
        self.chunks_total = chunks_total
        self.error = error
        self.source_file = source_file


def ingest_file(
    file_bytes: bytes,
    file_name: str,
    sha256: str = "",
    on_progress: Any = None,          # optional callback(chunk_n, total)
) -> IngestResult:
    """
    Extract text from file, chunk it, and ingest into Supabase pgvector.
    Attempts Edge Function first; falls back to Direct DB mode if Edge Functions
    are not deployed (404 NOT_FOUND).
    """
    ext = "." + file_name.rsplit(".", 1)[-1].lower() if "." in file_name else ".txt"
    sha = sha256 or _sha256(file_bytes)

    # Check configuration
    if not is_supabase_configured():
        return IngestResult(
            success=False, inserted=0, chunks_total=0,
            error="Supabase credentials not configured in .env (SUPABASE_URL / SUPABASE_ANON_KEY).",
            source_file=file_name,
        )

    # 1. Extract text
    text = _extract_text(file_bytes, ext)
    if not text.strip():
        return IngestResult(
            success=False, inserted=0, chunks_total=0,
            error="No text could be extracted from the file.",
            source_file=file_name,
        )

    # 2. Chunk
    chunks = _split_into_chunks(text)
    if not chunks:
        return IngestResult(
            success=False, inserted=0, chunks_total=0,
            error="File produced no valid chunks.",
            source_file=file_name,
        )

    log.info("Ingesting '%s' → %d chunks", file_name, len(chunks))

    # 3. Try POST to edge function first
    try:
        payload = {
            "chunks": chunks,
            "source_file": file_name,
            "sha256": sha,
        }
        with httpx.Client(timeout=_TIMEOUT) as client:
            resp = client.post(INGEST_ENDPOINT, json=payload, headers=_headers())
            if resp.status_code == 404:
                log.info("Supabase Edge Function /ingest returned 404. Falling back to Direct DB mode.")
                return _direct_ingest(chunks, file_name, sha, on_progress)

            resp.raise_for_status()
            data = resp.json()
            inserted = data.get("inserted", len(chunks))

        if on_progress:
            on_progress(len(chunks), len(chunks))

        return IngestResult(
            success=True, inserted=inserted,
            chunks_total=len(chunks), source_file=file_name,
        )

    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            log.info("Edge function not found (404). Falling back to Direct DB mode.")
            return _direct_ingest(chunks, file_name, sha, on_progress)
        err = f"HTTP {exc.response.status_code}: {exc.response.text[:200]}"
        log.error("Ingest HTTP error: %s", err)
        return IngestResult(success=False, inserted=0, chunks_total=len(chunks),
                            error=err, source_file=file_name)
    except Exception as exc:
        log.error("Edge function ingest failed: %s", exc)
        return IngestResult(
            success=False, inserted=0, chunks_total=len(chunks),
            error=f"Edge Function ingest failed: {exc}", source_file=file_name,
        )


# ── Query ─────────────────────────────────────────────────────────────────────

class QueryResult:
    def __init__(self, success: bool, chunks: list[dict], error: str = ""):
        self.success = success
        self.chunks = chunks     # list of {content, source_file, similarity}
        self.error = error


def query_chunks(question: str) -> QueryResult:
    """
    Query Supabase for matching chunks.
    Attempts Edge Function first; falls back to Direct DB mode if Edge Functions
    are not deployed (404 NOT_FOUND).
    """
    if not is_supabase_configured():
        return QueryResult(
            success=False, chunks=[],
            error="Supabase credentials not configured in .env (SUPABASE_URL / SUPABASE_ANON_KEY)."
        )

    try:
        payload = {
            "question": question,
            "match_count": MAX_CHUNKS_RETURNED,
            "match_threshold": SIMILARITY_THRESHOLD,
        }
        with httpx.Client(timeout=_TIMEOUT) as client:
            resp = client.post(QUERY_ENDPOINT, json=payload, headers=_headers())
            if resp.status_code == 404:
                log.info("Supabase Edge Function /query returned 404. Falling back to Direct DB mode.")
                return _direct_query(question)

            resp.raise_for_status()
            data = resp.json()

        chunks = data.get("chunks", [])
        log.info("Query returned %d chunks from Edge Function", len(chunks))
        return QueryResult(success=True, chunks=chunks)

    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            log.info("Edge function not found (404). Falling back to Direct DB mode.")
            return _direct_query(question)
        err = f"HTTP {exc.response.status_code}: {exc.response.text[:200]}"
        log.error("Query HTTP error: %s", err)
        return QueryResult(success=False, chunks=[], error=err)
    except Exception as exc:
        log.error("Edge function query failed: %s", exc)
        return QueryResult(
            success=False, chunks=[], error=f"Edge Function query failed: {exc}"
        )
