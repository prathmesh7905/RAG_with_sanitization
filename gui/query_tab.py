"""
gui/query_tab.py
Query (Ask) Tab — Modern Obsidian & Electric Indigo Design.

Flow:
  1. User enters natural language prompt
  2. Prompt passes through 5-layer security gateway (L1, L3, L4, L5)
  3. Supabase Edge Function (/query) retrieves relevant vector chunks via cosine distance
  4. Google Gemini synthesizes grounded, fact-checked response
  5. Renders answer, provenance citations, and live gateway verification badge
"""

import logging
import threading

import customtkinter as ctk

from gateway import gateway
from services import gemini_client, logger, supabase_client

log = logging.getLogger(__name__)

# ── Design Tokens ─────────────────────────────────────────────────────────────
_BG          = "#0A0D14"   # Deep Night Obsidian
_CARD        = "#111726"   # Midnight Slate Card
_SURFACE     = "#172033"   # Elevated interactive surface
_BORDER      = "#1E293B"   # Subtle Slate Border

_ACCENT      = "#6366F1"   # Electric Indigo
_ACCENT_HOVER= "#4F46E5"   # Royal Indigo Hover
_CYAN        = "#38BDF8"   # Electric Cyan
_CYAN_SURFACE= "#0C2338"   # Subtle Cyan Tint for Provenance

_SUCCESS     = "#10B981"   # Emerald Green
_WARN        = "#F59E0B"   # Amber Warning
_DANGER      = "#EF4444"   # Crimson Red

_TEXT_MAIN   = "#F8FAFC"   # Slate-50 Crisp White
_TEXT_MUTED  = "#94A3B8"   # Slate-400 Neutral Grey
_TEXT_DIM    = "#64748B"   # Slate-500 Dim Grey

_FONT_FAMILY = "Segoe UI"
_CODE_FONT   = "Cascadia Code"


class QueryTab(ctk.CTkFrame):
    def __init__(self, parent, **kwargs):
        super().__init__(parent, fg_color=_BG, **kwargs)
        self._asking = False
        self._build_ui()

    def _build_ui(self):
        # ── Header Title & Model Badge ─────────────────────────────────────────
        header_frame = ctk.CTkFrame(self, fg_color="transparent")
        header_frame.pack(fill="x", padx=32, pady=(20, 4))

        ctk.CTkLabel(
            header_frame,
            text="AI Document Assistant",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=20, weight="bold"),
            text_color=_TEXT_MAIN,
        ).pack(side="left")

        model_pill = ctk.CTkFrame(
            header_frame,
            fg_color=_SURFACE,
            corner_radius=12,
            border_width=1,
            border_color=_BORDER,
        )
        model_pill.pack(side="left", padx=12)
        ctk.CTkLabel(
            model_pill,
            text=" ⚡ Grounded via Gemini ",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=11, weight="bold"),
            text_color=_CYAN,
        ).pack(padx=8, pady=3)

        ctk.CTkLabel(
            self,
            text="Natural language retrieval with prompt injection defenses and strict source grounding",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=12),
            text_color=_TEXT_MUTED,
        ).pack(anchor="w", padx=32, pady=(0, 16))

        # ── Prompt Input Card ──────────────────────────────────────────────────
        input_card = ctk.CTkFrame(
            self,
            fg_color=_CARD,
            corner_radius=12,
            border_width=1,
            border_color=_BORDER,
        )
        input_card.pack(fill="x", padx=32, pady=(0, 12))

        self._question_box = ctk.CTkTextbox(
            input_card,
            fg_color=_SURFACE,
            text_color=_TEXT_MAIN,
            font=ctk.CTkFont(family=_FONT_FAMILY, size=13),
            height=90,
            corner_radius=8,
            wrap="word",
        )
        self._question_box.pack(fill="x", padx=14, pady=(14, 10))
        self._placeholder_text = "Ask any question regarding your ingested documents (e.g., 'What are the key findings?')..."
        self._question_box.insert("0.0", self._placeholder_text)
        self._question_box.bind("<FocusIn>", self._clear_placeholder)
        self._question_box.bind("<Return>", self._on_enter)

        # Bottom Controls Row
        ctrl_row = ctk.CTkFrame(input_card, fg_color="transparent")
        ctrl_row.pack(fill="x", padx=14, pady=(0, 14))

        self._ask_btn = ctk.CTkButton(
            ctrl_row,
            text="  Ask Assistant  ↵  ",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=13, weight="bold"),
            fg_color=_ACCENT,
            hover_color=_ACCENT_HOVER,
            text_color=_TEXT_MAIN,
            corner_radius=8,
            height=38,
            width=150,
            command=self._ask,
        )
        self._ask_btn.pack(side="left")

        # Live Security Status Pill
        self._badge = ctk.CTkLabel(
            ctrl_row,
            text=" 🔒 Gateway Ready ",
            font=ctk.CTkFont(family=_CODE_FONT, size=11),
            text_color=_TEXT_MUTED,
            fg_color=_SURFACE,
            corner_radius=6,
            height=28,
        )
        self._badge.pack(side="left", padx=12)

        # Retrieval / Thinking Indicator
        self._spinner = ctk.CTkLabel(
            ctrl_row,
            text="",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=11),
            text_color=_TEXT_DIM,
        )
        self._spinner.pack(side="right")

        # ── Response Section Header ────────────────────────────────────────────
        response_header = ctk.CTkFrame(self, fg_color="transparent")
        response_header.pack(fill="x", padx=32, pady=(8, 6))

        ctk.CTkLabel(
            response_header,
            text="Grounded Response",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=12, weight="bold"),
            text_color=_TEXT_MAIN,
        ).pack(side="left")

        ctk.CTkLabel(
            response_header,
            text="  (Synthesized strictly from document context)",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=11),
            text_color=_TEXT_DIM,
        ).pack(side="left")

        # ── Response Text Box ──────────────────────────────────────────────────
        self._response_box = ctk.CTkTextbox(
            self,
            fg_color=_CARD,
            text_color=_TEXT_MAIN,
            font=ctk.CTkFont(family=_FONT_FAMILY, size=13),
            height=260,
            corner_radius=10,
            border_width=1,
            border_color=_BORDER,
            wrap="word",
        )
        self._response_box.pack(fill="both", expand=True, padx=32, pady=(0, 8))
        self._response_box.configure(state="disabled")

        # ── Document Provenance & Sources Strip ────────────────────────────────
        self._sources_frame = ctk.CTkFrame(self, fg_color="transparent")
        self._sources_frame.pack(fill="x", padx=32, pady=(0, 16))

        self._sources_label = ctk.CTkLabel(
            self._sources_frame,
            text="",
            font=ctk.CTkFont(family=_CODE_FONT, size=11),
            text_color=_CYAN,
        )
        self._sources_label.pack(side="left")

    # ── User Input Event Handlers ──────────────────────────────────────────────

    def _clear_placeholder(self, event=None):
        current = self._question_box.get("0.0", "end").strip()
        if current == self._placeholder_text:
            self._question_box.delete("0.0", "end")

    def _on_enter(self, event):
        if not (event.state & 0x1):  # Plain Enter without Shift
            self._ask()
            return "break"

    # ── Query Pipeline Worker ──────────────────────────────────────────────────

    def _ask(self):
        if self._asking:
            return
        question = self._question_box.get("0.0", "end").strip()
        if not question or question == self._placeholder_text:
            return

        self._asking = True
        self._ask_btn.configure(state="disabled", fg_color=_BORDER)
        self._set_response("")
        self._badge.configure(text=" 🔒 Scanning Gateway... ", text_color=_WARN)
        self._spinner.configure(text="⚡ Inspecting input safety...")
        self._sources_label.configure(text="")

        threading.Thread(target=self._pipeline, args=(question,), daemon=True).start()

    def _pipeline(self, question: str):
        # 1. Gateway Security Evaluation
        gw = gateway.check_query(question)

        logger.log_event(
            event_type="query",
            layer=gw.blocking_layer or "GATEWAY",
            label=gw.label,
            reason=gw.reason,
            text=question,
            extra={"layers": gw.layer_results},
        )

        if not gw.passed:
            self.after(0, self._show_blocked, gw.blocking_layer, gw.reason)
            return

        ollama_info = " (Ollama offline)" if not gw.ollama_available else ""
        self.after(0, self._set_badge, "SAFE", ollama_info)
        self.after(0, self._spinner.configure, {"text": "🔍 Querying pgvector nearest chunks..."})

        # 2. Supabase Nearest Vector Search
        qr = supabase_client.query_chunks(gw.sanitized_text)
        if not qr.success:
            self.after(0, self._show_error, f"Retrieval failed: {qr.error}")
            return

        if not qr.chunks:
            self.after(
                0,
                self._show_error,
                "No relevant document chunks found matching query criteria.\n\n"
                "Tip: Upload relevant documents using the Ingest Knowledge tab first.",
            )
            return

        self.after(
            0,
            self._spinner.configure,
            {"text": f"🤖 Synthesizing answer via Gemini ({len(qr.chunks)} chunks)..."},
        )

        # 3. Grounded Synthesis via Gemini
        gr = gemini_client.generate_answer(gw.sanitized_text, qr.chunks)

        if gr.success:
            self.after(0, self._show_answer, gr.answer, gr.sources, len(qr.chunks))
        else:
            self.after(0, self._show_error, f"Gemini generation error: {gr.error}")

    # ── UI State Update Handlers ───────────────────────────────────────────────

    def _set_badge(self, label: str, note: str = ""):
        if not self.winfo_exists():
            return
        if label == "SAFE":
            self._badge.configure(
                text=f" ✅ Verified Safe{note} ",
                text_color=_SUCCESS,
                fg_color=_SURFACE,
            )
        else:
            self._badge.configure(
                text=f" 🚫 Attack Blocked ",
                text_color=_DANGER,
                fg_color="#301014",
            )

    def _set_response(self, text: str):
        if not self.winfo_exists():
            return
        self._response_box.configure(state="normal")
        self._response_box.delete("0.0", "end")
        if text:
            self._response_box.insert("0.0", text)
        self._response_box.configure(state="disabled")

    def _show_blocked(self, layer: str, reason: str):
        if not self.winfo_exists():
            return
        self._set_badge("BLOCKED")
        self._set_response(
            f"🚫 [SECURITY GATEWAY BLOCKED]\n\n"
            f"Enforcing Layer:  {layer}\n"
            f"Security Reason:  {reason}\n\n"
            f"This query was flagged by local sanitization filters to prevent prompt injection or system manipulation."
        )
        self._spinner.configure(text="")
        self._done()

    def _show_error(self, msg: str):
        if not self.winfo_exists():
            return
        self._set_badge("SAFE")
        self._set_response(f"⚠️ [SYSTEM NOTICE]\n\n{msg}")
        self._spinner.configure(text="")
        self._done()

    def _show_answer(self, answer: str, sources: list[str], chunks_used: int):
        if not self.winfo_exists():
            return
        self._set_response(answer)
        self._spinner.configure(
            text=f"✨ Synthesized from {chunks_used} relevant chunk(s)",
            text_color=_SUCCESS,
        )
        if sources:
            self._sources_label.configure(
                text="📄 Sources: " + "  ·  ".join(sources)
            )
        self._done()

    def _done(self):
        if not self.winfo_exists():
            return
        self._asking = False
        self._ask_btn.configure(
            state="normal",
            fg_color=_ACCENT,
            hover_color=_ACCENT_HOVER,
        )
