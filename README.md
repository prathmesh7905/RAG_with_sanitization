<div align="center">

# 🛡️ Agentic RAG with Secure Local Gateway

### A Hardened Local Desktop RAG System with Multi-Layer Attack Mitigation, Supabase pgvector Edge Functions, Local Ollama Sanitization, and Grounded Gemini Synthesis.

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Supabase](https://img.shields.io/badge/Supabase-pgvector-3ECF8E?style=for-the-badge&logo=supabase&logoColor=white)](https://supabase.com/)
[![Google Gemini](https://img.shields.io/badge/Google%20Gemini-Flash-8E75C2?style=for-the-badge&logo=google&logoColor=white)](https://ai.google.dev/)
[![Ollama](https://img.shields.io/badge/Ollama-Qwen2.5-white?style=for-the-badge&logo=ollama&logoColor=black)](https://ollama.com/)
[![CustomTkinter](https://img.shields.io/badge/GUI-CustomTkinter-blue?style=for-the-badge)](https://customtkinter.tomschimansky.com/)
[![License](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)](LICENSE)

</div>

---

## 🌟 Overview

**Agentic RAG** is an enterprise-grade, standalone Python desktop application (built with CustomTkinter—**zero web servers required**) engineered to protect Retrieval-Augmented Generation systems from prompt injection, malicious documents, indirect injection, and query manipulation.

Before untrusted user documents or queries ever reach vector databases or cloud LLMs, they pass through a **5-Layer Defense-in-Depth Security Gateway**. In this pipeline:
- **Local Ollama with Qwen2.5:3b** operates strictly as an isolated security classifier to analyze intent without corrupting or influencing generation.
- **Supabase Edge Functions** handle distributed chunking, pgvector embedding generation, and cosine similarity retrieval.
- **Google Gemini** performs grounded synthesis citing only verified document provenance chunks.
- A **hidden security dashboard** provides live telemetry, threat distribution charts, and audit logs.

---

## 🏛️ System Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│              LOCAL PYTHON DESKTOP GUI (CustomTkinter)                  │
│                                                                        │
│   ┌──────────────┐       ┌──────────────┐      ┌────────────────────┐  │
│   │  INGEST TAB  │       │  QUERY TAB   │      │ HIDDEN DASHBOARD   │  │
│   │  (Documents) │       │  (Ask AI)    │      │ (Ctrl+Shift+D)     │  │
│   └──────┬───────┘       └──────┬───────┘      └─────────┬──────────┘  │
│          │                      │                        │             │
│   ┌──────▼──────────────────────▼────────────────────────▼──────────┐  │
│   │               5-LAYER SECURE LOCAL GATEWAY                      │  │
│   │                                                                 │  │
│   │  [Layer 1] Regex & Character Hardening (XSS, SQLi, Null-byte)   │  │
│   │  [Layer 2] File Inspection (Magic Bytes, PDF Scrub, Macro Scan) │  │
│   │  [Layer 3] Ollama Qwen2.5 Security Classifier (Zero-touch)      │  │
│   │  [Layer 4] Schema & Structure Whitelist (BOM, Unicode, Base64)  │  │
│   │  [Layer 5] Sliding Rate Limiter & SHA-256 Deduplication         │  │
│   └──────┬──────────────────────────────────────────────────────────┘  │
│          │                                                             │
│   ┌──────▼──────────────────────────────────────────────────────────┐  │
│   │              LOCAL SQLITE AUDIT STORE & TELEMETRY               │  │
│   └──────┬──────────────────────────────────────────────────────────┘  │
└──────────┼─────────────────────────────────────────────────────────────┘
           │ HTTPS (Supabase Anon Key + Bearer)
     ┌─────▼────────────────────────────────────────────────────────┐
     │                   SUPABASE EDGE FUNCTIONS                     │
     │                                                              │
     │   POST /ingest  → Chunk -> Gemini text-embedding -> pgvector │
     │   POST /query   → Query Embedding -> Cosine Match Function   │
     └─────┬────────────────────────────────────────────────────────┘
           │ Verified Top-k Context Chunks
     ┌─────▼────────────────────────────────────────────────────────┐
     │                       GOOGLE GEMINI                          │
     │                                                              │
     │   Grounded Synthesis + Document Provenance Attribution       │
     └──────────────────────────────────────────────────────────────┘
```

---

## 🔒 5-Layer Defense-in-Depth Gateway

| Layer | Module | Threat Mitigations & Enforcement |
|---|---|---|
| **L1: Regex & Length Hardening** | `gateway/layer1_regex.py` | Detects classic prompt injection keywords (`"ignore previous instructions"`, `"system prompt"`), SQL injection, XSS (`<script>`, inline handlers), path traversal, and enforces max byte boundaries. |
| **L2: File Malware & Scrubbing** | `gateway/layer2_file.py` | Google Magika AI magic-byte MIME identification; PyMuPDF active content stripping (strips `/JS`, `/OpenAction`, `/Launch`, annotations); Word DOCX VBA macro scanning; SHA-256 deduplication. |
| **L3: Ollama Qwen Classifier** | `gateway/layer3_ollama.py` | Local zero-temperature classification into `SAFE`, `INJECTION`, `MANIPULATION`, or `MALICIOUS`. Treats input as inert data—fails open safely if Ollama is unreachable. |
| **L4: Schema & Unicode Guard** | `gateway/layer4_schema.py` | Validates UTF-8 encoding; blocks Unicode surrogates; flags excessive repetition (padding attacks); inspects hidden base64 payloads; validates meaningful token presence. |
| **L5: Rate Limiter & Dedup** | `gateway/layer5_ratelimit.py` | Rolling 60-second sliding rate window; burst throttle (>8 calls in 5s); query deduplication caching. |

---

## 🚀 Getting Started

### 1. Prerequisites
- **Python 3.10+**
- **Ollama** installed locally ([ollama.com](https://ollama.com/))
  ```bash
  ollama pull qwen2.5:3b
  ollama run qwen2.5:3b
  ```
- **Supabase Account** with a project created ([supabase.com](https://supabase.com/))
- **Google AI Studio Gemini API Key** ([aistudio.google.com](https://aistudio.google.com/))

---

### 2. Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/your-username/agentic-rag-secure.git
   cd agentic-rag-secure
   ```

2. **Create and activate a virtual environment:**
   ```bash
   # Windows (PowerShell)
   python -m venv venv
   .\venv\Scripts\Activate.ps1

   # Linux / macOS
   python3 -m venv venv
   source venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment variables:**
   ```bash
   # Copy example configuration template
   cp .env.example .env
   ```
   Open `.env` in your editor and fill in your credentials:
   ```env
   GEMINI_API_KEY=your_gemini_api_key_here
   GEMINI_MODEL=gemini-2.0-flash

   SUPABASE_URL=https://your_project_id.supabase.co
   SUPABASE_ANON_KEY=your_supabase_anon_key_here

   OLLAMA_BASE_URL=http://localhost:11434
   OLLAMA_MODEL=qwen2.5:3b
   ```

---

### 3. Supabase Setup & Edge Functions

1. **Apply the pgvector database migration:**
   In your Supabase Dashboard -> **SQL Editor**, execute the contents of:
   [`supabase/migrations/001_setup_pgvector.sql`](supabase/migrations/001_setup_pgvector.sql)

2. **Deploy the Edge Functions:**
   Install the Supabase CLI, link your project, and deploy:
   ```bash
   supabase login
   supabase link --project-ref your_project_ref

   # Set Gemini API key for server-side embeddings in Supabase
   supabase secrets set GEMINI_API_KEY="your_gemini_api_key_here"

   # Deploy functions
   supabase functions deploy ingest
   supabase functions deploy query
   ```

---

## 🖥️ Usage

### Launch Desktop Application
```bash
python main.py
```

### CLI Diagnostic & Utility Commands
```bash
# Verify status of Ollama, Supabase, and Gemini connectivity
python main.py --check-services

# Execute sanity tests on all 5 gateway layers
python main.py --test-gateway

# Export SQLite audit records to CSV
python main.py --export-logs

# Launch GUI with debug logging
python main.py --debug
```

### Run Comprehensive Automated Tests
```bash
pytest tests/ -v
```

---

## 📊 Hidden Security Dashboard

Press **`Ctrl + Shift + D`** anywhere in the application to reveal the secret **Security Intelligence Dashboard**:
- **Live Metrics**: Total invocations, verified safe requests, blocked attacks, and percentage block rate.
- **Threat Distribution**: Interactive pie chart displaying ratios of `SAFE` vs `INJECTION`, `MANIPULATION`, and `MALICIOUS`.
- **Activity Timeline**: 24-hour event frequency line chart.
- **7-Day Block Ratio**: Historical trend bar chart.
- **Audit Table**: Full event telemetry stored in local SQLite (`data/sanitization_log.db`).
- **CSV Exporter**: Export audit logs for compliance audits and incident response.

---

## 📁 Project Directory Structure

```
rag_app/
├── .env.example                  # Template configuration for credentials
├── .gitignore                    # Git ignore file protecting keys and data
├── config.py                     # Centralized configuration loader & validators
├── main.py                       # Application entry point with CLI diagnostics
├── requirements.txt              # Production and testing dependencies
│
├── gateway/                      # 5-Layer Security Gateway
│   ├── __init__.py
│   ├── gateway.py                # Main orchestrator pipeline
│   ├── layer1_regex.py           # Length check & regex injection hardening
│   ├── layer2_file.py            # Magic-byte check, PDF sanitizing, macro detector
│   ├── layer3_ollama.py          # Local Qwen2.5:3b classification model
│   ├── layer4_schema.py          # Unicode, surrogate & structure whitelist
│   └── layer5_ratelimit.py       # Sliding rate limiter & hash dedup cache
│
├── gui/                          # Modern Obsidian & Electric Indigo Desktop UI
│   ├── app.py                    # Root window, brand bar, and health indicators
│   ├── ingest_tab.py             # File upload and scanning pipeline
│   ├── query_tab.py              # Prompt interface, badges, and response viewer
│   └── dashboard_tab.py          # Hidden security dashboard with telemetry charts
│
├── services/                     # Backend Integrations
│   ├── __init__.py
│   ├── gemini_client.py          # Grounded response synthesis via Google Gemini
│   ├── logger.py                 # Thread-safe local SQLite audit logger
│   └── supabase_client.py        # /ingest and /query edge function client
│
├── supabase/                     # Backend Database & Edge Functions
│   ├── functions/
│   │   ├── ingest/index.ts       # Edge function: chunking, embedding, pgvector insert
│   │   └── query/index.ts        # Edge function: question embedding & vector search
│   └── migrations/
│       ├── 001_setup_pgvector.sql    # pgvector schema, HNSW index & search function
│       └── 002_lock_down_documents.sql # Security lockdown & RLS policies
│
└── tests/                        # Automated Unit & Integration Tests
    ├── test_gateway.py
    ├── test_layer1_regex.py
    ├── test_layer2_file.py
    ├── test_layer3_ollama.py
    ├── test_layer4_schema.py
    ├── test_layer5_ratelimit.py
    ├── test_logger.py
    └── test_services.py
```

---

## 🛡️ Security Best Practices

1. **Never commit `.env`**: The project `.gitignore` prevents private keys from being exposed.
2. **Key Isolation**: `SUPABASE_SERVICE_ROLE_KEY` is never loaded or exposed to the client; all privileged operations run securely within Supabase Edge Functions.
3. **Data Privacy**: Audit logs store SHA-256 hashes of queries rather than raw user text to prevent accidental PII retention.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
