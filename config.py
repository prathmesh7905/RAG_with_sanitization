"""
config.py — centralised configuration loader.
All modules import from here; never import dotenv elsewhere.
"""

import os
import shutil
import logging
from pathlib import Path
from dotenv import load_dotenv

log = logging.getLogger(__name__)

# Load .env from the project root (parent of this file's directory)
_root_dir = Path(__file__).parent
_env_path = _root_dir / ".env"
_example_env_path = _root_dir / ".env.example"

# Auto-create .env from .env.example if missing
if not _env_path.exists() and _example_env_path.exists():
    try:
        shutil.copyfile(_example_env_path, _env_path)
    except Exception as exc:
        log.warning("Could not auto-create .env from .env.example: %s", exc)

load_dotenv(dotenv_path=_env_path, override=False)


def _get_val(key: str, default: str = "") -> str:
    val = os.getenv(key)
    if val is not None and val.strip():
        return val.strip()
    return default


def is_placeholder(val: str) -> bool:
    """Check if value is empty or an obvious template placeholder."""
    if not val:
        return True
    low = val.lower()
    return any(p in low for p in ["your_", "your-", "xyzxyz", "example", "placeholder"])


# ── Gemini ────────────────────────────────────────────────────────────────────
GEMINI_API_KEY: str = _get_val("GEMINI_API_KEY", "")
GEMINI_MODEL: str = _get_val("GEMINI_MODEL", "gemini-3.6-flash")

def is_gemini_configured() -> bool:
    return bool(GEMINI_API_KEY and not is_placeholder(GEMINI_API_KEY))


# ── Supabase ──────────────────────────────────────────────────────────────────
SUPABASE_URL: str = _get_val("SUPABASE_URL", "https://your_project_id.supabase.co")
SUPABASE_ANON_KEY: str = _get_val("SUPABASE_ANON_KEY", "")

# Edge function endpoints (derived)
INGEST_ENDPOINT: str = f"{SUPABASE_URL.rstrip('/')}/functions/v1/ingest"
QUERY_ENDPOINT: str  = f"{SUPABASE_URL.rstrip('/')}/functions/v1/query"

def is_supabase_configured() -> bool:
    return bool(
        SUPABASE_URL
        and not is_placeholder(SUPABASE_URL)
        and SUPABASE_ANON_KEY
        and not is_placeholder(SUPABASE_ANON_KEY)
    )


# ── Ollama ────────────────────────────────────────────────────────────────────
_raw_ollama_url = _get_val("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
# Normalize localhost to 127.0.0.1 on Windows to bypass 2-second IPv6 ::1 resolution delay
if "://localhost" in _raw_ollama_url:
    OLLAMA_BASE_URL: str = _raw_ollama_url.replace("://localhost", "://127.0.0.1")
else:
    OLLAMA_BASE_URL: str = _raw_ollama_url

OLLAMA_MODEL: str    = _get_val("OLLAMA_MODEL", "qwen2.5:3b")


# ── Gateway ───────────────────────────────────────────────────────────────────
GATEWAY_MAX_INPUT_LENGTH: int    = int(_get_val("GATEWAY_MAX_INPUT_LENGTH", "8192"))
GATEWAY_RATE_LIMIT_PER_MINUTE: int = int(_get_val("GATEWAY_RATE_LIMIT_PER_MINUTE", "20"))
SIMILARITY_THRESHOLD: float      = float(_get_val("GATEWAY_SIMILARITY_THRESHOLD", "0.50"))
MAX_CHUNKS_RETURNED: int         = int(_get_val("GATEWAY_MAX_CHUNKS_RETURNED", "5"))


# ── Chunking ──────────────────────────────────────────────────────────────────
CHUNK_SIZE_TOKENS: int   = int(_get_val("CHUNK_SIZE_TOKENS", "512"))
CHUNK_OVERLAP_TOKENS: int = int(_get_val("CHUNK_OVERLAP_TOKENS", "50"))


# ── Local storage ─────────────────────────────────────────────────────────────
LOG_DB_PATH: str = _get_val("LOG_DB_PATH", "./data/sanitization_log.db")


# ── Allowed file types ────────────────────────────────────────────────────────
ALLOWED_MIME_TYPES: set[str] = {
    "application/pdf",
    "text/plain",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "text/markdown",
    "text/x-markdown",
}
ALLOWED_EXTENSIONS: set[str] = {".pdf", ".txt", ".docx", ".md"}
MAX_FILE_SIZE_BYTES: int = 25 * 1024 * 1024  # 25 MB
