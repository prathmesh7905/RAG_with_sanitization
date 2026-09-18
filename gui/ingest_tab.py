"""
gui/ingest_tab.py
Ingest (Upload) Tab — Modern Obsidian & Electric Indigo Design.

Flow:
  1. User selects document(s) via file dialog
  2. For each document:
       a. Run 5-layer security gateway (L1-L5)
       b. If SAFE -> Send chunks to Supabase Edge Function (/ingest)
       c. Log audit event in local SQLite store
       d. Render real-time progress and security status
"""

import logging
import threading
from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from gateway import gateway
from services import logger, supabase_client

log = logging.getLogger(__name__)

# ── Design Tokens ─────────────────────────────────────────────────────────────
_BG          = "#0A0D14"   # Deep Night Obsidian
_CARD        = "#111726"   # Midnight Slate Card
_SURFACE     = "#172033"   # Elevated interactive surface
_BORDER      = "#1E293B"   # Subtle Slate Border

_ACCENT      = "#6366F1"   # Electric Indigo
_ACCENT_HOVER= "#4F46E5"   # Royal Indigo Hover
_CYAN        = "#38BDF8"   # Electric Cyan

_SUCCESS     = "#10B981"   # Emerald Green
_WARN        = "#F59E0B"   # Amber Warning
_DANGER      = "#EF4444"   # Crimson Red

_TEXT_MAIN   = "#F8FAFC"   # Slate-50 Crisp White
_TEXT_MUTED  = "#94A3B8"   # Slate-400 Neutral Grey
_TEXT_DIM    = "#64748B"   # Slate-500 Dim Grey

_FONT_FAMILY = "Segoe UI"
_CODE_FONT   = "Cascadia Code"


class IngestTab(ctk.CTkFrame):
    def __init__(self, parent, **kwargs):
        super().__init__(parent, fg_color=_BG, **kwargs)
        self._build_ui()

    def _build_ui(self):
        # ── Header Title & Badge ───────────────────────────────────────────────
        header_frame = ctk.CTkFrame(self, fg_color="transparent")
        header_frame.pack(fill="x", padx=32, pady=(20, 4))

        ctk.CTkLabel(
            header_frame,
            text="Document Ingestion Pipeline",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=20, weight="bold"),
            text_color=_TEXT_MAIN,
        ).pack(side="left")

        shield_pill = ctk.CTkFrame(
            header_frame,
            fg_color=_SURFACE,
            corner_radius=12,
            border_width=1,
            border_color=_BORDER,
        )
        shield_pill.pack(side="left", padx=12)
        ctk.CTkLabel(
            shield_pill,
            text=" 🔒 5-Layer Gateway Verified ",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=11, weight="bold"),
            text_color=_SUCCESS,
        ).pack(padx=8, pady=3)

        ctk.CTkLabel(
            self,
            text="Supported file formats: PDF, DOCX, TXT, Markdown  ·  Max size: 25 MB per document",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=12),
            text_color=_TEXT_MUTED,
        ).pack(anchor="w", padx=32, pady=(0, 16))

        # ── Upload Zone Card ───────────────────────────────────────────────────
        upload_card = ctk.CTkFrame(
            self,
            fg_color=_CARD,
            corner_radius=12,
            border_width=1,
            border_color=_BORDER,
        )
        upload_card.pack(fill="x", padx=32, pady=(0, 14))

        card_content = ctk.CTkFrame(upload_card, fg_color="transparent")
        card_content.pack(pady=22, padx=20)

        # Upload icon with modern styling
        ctk.CTkLabel(
            card_content,
            text="📁",
            font=ctk.CTkFont(size=32),
        ).pack(pady=(0, 6))

        ctk.CTkLabel(
            card_content,
            text="Select documents to sanitize, chunk, and embed into Supabase pgvector",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=13, weight="bold"),
            text_color=_TEXT_MAIN,
        ).pack(pady=(0, 4))

        ctk.CTkLabel(
            card_content,
            text="Files undergo magic-byte malware detection, PDF JS sanitization, and intent classification",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=11),
            text_color=_TEXT_MUTED,
        ).pack(pady=(0, 14))

        self._pick_btn = ctk.CTkButton(
            card_content,
            text="  Browse Files  ",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=13, weight="bold"),
            fg_color=_ACCENT,
            hover_color=_ACCENT_HOVER,
            text_color=_TEXT_MAIN,
            corner_radius=8,
            height=38,
            width=170,
            command=self._pick_files,
        )
        self._pick_btn.pack()

        # ── Progress Bar & Status Line ─────────────────────────────────────────
        prog_frame = ctk.CTkFrame(self, fg_color="transparent")
        prog_frame.pack(fill="x", padx=32, pady=(0, 4))

        self._progress = ctk.CTkProgressBar(
            prog_frame,
            fg_color=_CARD,
            progress_color=_ACCENT,
            height=6,
            corner_radius=3,
        )
        self._progress.pack(fill="x", side="left", expand=True)
        self._progress.set(0)

        self._progress_label = ctk.CTkLabel(
            self,
            text="Pipeline ready",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=11),
            text_color=_TEXT_DIM,
        )
        self._progress_label.pack(anchor="w", padx=32, pady=(0, 10))

        # ── Activity Log Panel ─────────────────────────────────────────────────
        log_header = ctk.CTkFrame(self, fg_color="transparent")
        log_header.pack(fill="x", padx=32, pady=(6, 6))

        ctk.CTkLabel(
            log_header,
            text="Pipeline Activity Log",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=12, weight="bold"),
            text_color=_TEXT_MAIN,
        ).pack(side="left")

        ctk.CTkLabel(
            log_header,
            text="  (Live Sanitization & Chunking Telemetry)",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=11),
            text_color=_TEXT_DIM,
        ).pack(side="left")

        self._log_box = ctk.CTkTextbox(
            self,
            fg_color=_CARD,
            text_color=_TEXT_MAIN,
            font=ctk.CTkFont(family=_CODE_FONT, size=11),
            height=280,
            corner_radius=10,
            border_width=1,
            border_color=_BORDER,
        )
        self._log_box.pack(fill="both", expand=True, padx=32, pady=(0, 20))
        self._log_box.configure(state="disabled")

    # ── File Picker ────────────────────────────────────────────────────────────

    def _pick_files(self):
        paths = filedialog.askopenfilenames(
            title="Select documents to ingest",
            filetypes=[
                ("Supported Documents", "*.pdf *.docx *.txt *.md"),
                ("PDF Documents", "*.pdf"),
                ("Word Documents", "*.docx"),
                ("Text Files", "*.txt"),
                ("Markdown Files", "*.md"),
                ("All Files", "*.*"),
            ],
        )
        if paths:
            self._pick_btn.configure(state="disabled", fg_color=_BORDER)
            self._progress.set(0)
            self._progress_label.configure(text="Initializing security scan...", text_color=_TEXT_MUTED)
            thread = threading.Thread(
                target=self._process_files,
                args=(list(paths),),
                daemon=True,
            )
            thread.start()

    # ── Background Worker ──────────────────────────────────────────────────────

    def _process_files(self, paths: list[str]):
        total = len(paths)
        for i, path in enumerate(paths, 1):
            p = Path(path)
            self.after(0, self._set_progress, i - 1, total, f"Scanning: {p.name}")
            self._append_log(f"\n[{i}/{total}] ───────────────────────────────────────────────────")
            self._append_log(f"  TARGET FILE: {p.name}")

            try:
                file_bytes = p.read_bytes()
            except Exception as exc:
                self._append_log(f"  ❌ IO ERROR: Unable to read file ({exc})", _DANGER)
                continue

            # Gateway Inspection
            self._append_log("  🔒 Running 5-layer security gateway inspection...", _TEXT_MUTED)
            gw = gateway.check_file(path, file_bytes)

            logger.log_event(
                event_type="ingest",
                layer=gw.blocking_layer or "GATEWAY",
                label=gw.label,
                reason=gw.reason,
                sha256=gw.sha256,
                extra={"file": p.name, "mime": gw.mime_type, "layers": gw.layer_results},
            )

            if not gw.passed:
                self._append_log(
                    f"  🚫 INGESTION BLOCKED [{gw.blocking_layer}]: {gw.reason}", _DANGER
                )
                if gw.is_duplicate:
                    self._append_log("  ℹ Duplicate file hash detected this session", _WARN)
                continue

            if gw.is_duplicate:
                self._append_log("  ⚠️ Duplicate file hash re-ingestion permitted", _WARN)

            ollama_info = "" if gw.ollama_available else " (Ollama offline; L3 skipped)"
            self._append_log(f"  ✅ Gateway Status: VERIFIED SAFE{ollama_info}", _SUCCESS)

            # Supabase Ingestion
            self._append_log("  ☁️ Dispatching chunks to Supabase Edge Function...", _TEXT_MUTED)
            result = supabase_client.ingest_file(
                file_bytes=gw.sanitized_bytes or file_bytes,
                file_name=p.name,
                sha256=gw.sha256,
            )

            if result.success:
                self._append_log(
                    f"  ✨ SUCCESS: {result.inserted}/{result.chunks_total} chunks stored with pgvector embeddings",
                    _SUCCESS,
                )
            else:
                self._append_log(f"  ❌ INGESTION FAILED: {result.error}", _DANGER)

            self.after(0, self._set_progress, i, total, f"Completed: {p.name}")

        self.after(0, self._done, total)

    # ── UI State Update Handlers ───────────────────────────────────────────────

    def _set_progress(self, done: int, total: int, label: str):
        if not self.winfo_exists():
            return
        self._progress.set(done / total if total else 0)
        self._progress_label.configure(text=label)

    def _done(self, total: int):
        if not self.winfo_exists():
            return
        self._progress.set(1)
        self._progress_label.configure(
            text=f"Batch complete: processed {total} document(s)",
            text_color=_SUCCESS,
        )
        self._pick_btn.configure(
            state="normal",
            fg_color=_ACCENT,
            hover_color=_ACCENT_HOVER,
        )

    def _append_log(self, text: str, color: str = _TEXT_MAIN):
        def _update():
            if not self.winfo_exists():
                return
            self._log_box.configure(state="normal")
            self._log_box.insert("end", text + "\n")
            self._log_box.configure(state="disabled")
            self._log_box.see("end")
        if self.winfo_exists():
            self.after(0, _update)
