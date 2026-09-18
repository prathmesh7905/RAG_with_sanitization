"""
gui/app.py
Main Application Window — Modern Obsidian Slate & Electric Indigo Theme.

Layout:
  • 2 visible tabs: Ingest, Query
  • 1 hidden tab: Security Dashboard (unlocked via Ctrl+Shift+D)
  • Top status bar with service health indicators
"""

import logging
import threading
import urllib.request
import urllib.error

import customtkinter as ctk

from config import GEMINI_MODEL, OLLAMA_BASE_URL, OLLAMA_MODEL, SUPABASE_URL
from gui.ingest_tab import IngestTab
from gui.query_tab import QueryTab
from gui.dashboard_tab import DashboardTab

log = logging.getLogger(__name__)

# ── Theme Configuration ────────────────────────────────────────────────────────
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# ── Modern Obsidian & Electric Indigo Design System ────────────────────────────
# Core Surfaces
_BG          = "#0A0D14"   # Deep Night Obsidian
_CARD        = "#111726"   # Midnight Slate Card
_SURFACE     = "#172033"   # Elevated interactive surface
_BORDER      = "#1E293B"   # Subtle Slate Border
_BORDER_GLOW = "#312E81"   # Subtle Indigo Border Glow

# Brand & Accents
_ACCENT      = "#6366F1"   # Electric Indigo (Primary Accent)
_ACCENT_HOVER= "#4F46E5"   # Royal Indigo (Hover)
_CYAN        = "#38BDF8"   # Electric Cyan (Secondary / Info Accent)
_VIOLET      = "#8B5CF6"   # Electric Violet

# Semantic Status Tokens
_SUCCESS     = "#10B981"   # Emerald Green (SAFE / Verified)
_SUCCESS_BG  = "#064E3B"   # Deep Emerald Surface
_WARN        = "#F59E0B"   # Vibrant Amber (Warning / Duplicate)
_DANGER      = "#EF4444"   # Crimson Red (Blocked / Attack Detected)

# Typography Neutrals
_TEXT_MAIN   = "#F8FAFC"   # Slate-50 Crisp White
_TEXT_MUTED  = "#94A3B8"   # Slate-400 Clean Neutral Grey
_TEXT_DIM    = "#64748B"   # Slate-500 Subtle Dim Grey

# Fonts
_FONT_FAMILY = "Segoe UI"
_CODE_FONT   = "Cascadia Code"


class RAGApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Agentic RAG  |  Secure Gateway & Intelligence")
        self.geometry("980x740")
        self.minsize(840, 640)
        self.configure(fg_color=_BG)
        self.iconbitmap(default="")

        self._dashboard_unlocked = False
        self._build_ui()
        self._bind_shortcuts()
        self._check_services()

    def _build_ui(self):
        # ── Top App Bar ────────────────────────────────────────────────────────
        header_bar = ctk.CTkFrame(
            self,
            fg_color=_CARD,
            height=48,
            corner_radius=0,
            border_width=0,
        )
        header_bar.pack(fill="x", side="top")
        header_bar.pack_propagate(False)

        # Brand / Logo Left
        brand_frame = ctk.CTkFrame(header_bar, fg_color="transparent")
        brand_frame.pack(side="left", fill="y", padx=(16, 0))

        logo_badge = ctk.CTkFrame(
            brand_frame,
            fg_color=_SURFACE,
            corner_radius=6,
            border_width=1,
            border_color=_BORDER,
        )
        logo_badge.pack(side="left", pady=8, padx=(0, 10))
        ctk.CTkLabel(
            logo_badge,
            text=" 🛡️ ",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=13),
        ).pack(padx=3, pady=2)

        ctk.CTkLabel(
            brand_frame,
            text="Agentic RAG",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=14, weight="bold"),
            text_color=_TEXT_MAIN,
        ).pack(side="left")

        ctk.CTkLabel(
            brand_frame,
            text="  /  Secure Gateway",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=12),
            text_color=_TEXT_MUTED,
        ).pack(side="left")

        # Top Right Services & Shortcut Hint
        right_frame = ctk.CTkFrame(header_bar, fg_color="transparent")
        right_frame.pack(side="right", fill="y", padx=16)

        # Dashboard shortcut badge
        kbd_badge = ctk.CTkFrame(
            right_frame,
            fg_color=_SURFACE,
            corner_radius=6,
            border_width=1,
            border_color=_BORDER,
        )
        kbd_badge.pack(side="right", pady=10, padx=(10, 0))
        ctk.CTkLabel(
            kbd_badge,
            text=" Ctrl+Shift+D ",
            font=ctk.CTkFont(family=_CODE_FONT, size=10, weight="bold"),
            text_color=_CYAN,
        ).pack(padx=4, pady=2)

        ctk.CTkLabel(
            right_frame,
            text="Dashboard:",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=11),
            text_color=_TEXT_DIM,
        ).pack(side="right")

        # Vertical Divider
        ctk.CTkFrame(
            right_frame,
            fg_color=_BORDER,
            width=1,
            height=20,
        ).pack(side="right", fill="y", pady=12, padx=12)

        # Service indicators
        self._svc_frame = ctk.CTkFrame(right_frame, fg_color="transparent")
        self._svc_frame.pack(side="right", fill="y")

        self._indicators: dict[str, ctk.CTkLabel] = {}
        for name in ("Ollama", "Supabase", "Gemini"):
            ctk.CTkLabel(
                self._svc_frame,
                text=name,
                font=ctk.CTkFont(family=_FONT_FAMILY, size=11),
                text_color=_TEXT_MUTED,
            ).pack(side="left", padx=(8, 3))
            dot = ctk.CTkLabel(
                self._svc_frame,
                text="●",
                font=ctk.CTkFont(family=_FONT_FAMILY, size=11),
                text_color=_WARN,
            )
            dot.pack(side="left", padx=(0, 6))
            self._indicators[name] = dot

        # Subtle 1px accent boundary under header
        ctk.CTkFrame(self, fg_color=_BORDER, height=1, corner_radius=0).pack(
            fill="x", side="top"
        )

        # ── Main Tab View ──────────────────────────────────────────────────────
        self._tabview = ctk.CTkTabview(
            self,
            fg_color=_BG,
            segmented_button_fg_color=_CARD,
            segmented_button_selected_color=_ACCENT,
            segmented_button_selected_hover_color=_ACCENT_HOVER,
            segmented_button_unselected_color=_CARD,
            segmented_button_unselected_hover_color=_SURFACE,
            text_color=_TEXT_MAIN,
            text_color_disabled=_TEXT_DIM,
            corner_radius=10,
            border_width=0,
        )
        self._tabview.pack(fill="both", expand=True, padx=12, pady=8)

        # Standard Visible Tabs
        self._tabview.add("  ⬆  Ingest Knowledge  ")
        self._tabview.add("  🔍  Query Assistant  ")

        self._ingest_tab = IngestTab(self._tabview.tab("  ⬆  Ingest Knowledge  "))
        self._ingest_tab.pack(fill="both", expand=True)

        self._query_tab = QueryTab(self._tabview.tab("  🔍  Query Assistant  "))
        self._query_tab.pack(fill="both", expand=True)

        self._dashboard_tab: DashboardTab | None = None
        self._is_closing = False
        self.protocol("WM_DELETE_WINDOW", self._on_closing)

    def _on_closing(self):
        """Clean shutdown: release figures, close database, and terminate process immediately."""
        self._is_closing = True
        try:
            import matplotlib.pyplot as plt
            plt.close("all")
        except Exception:
            pass

        try:
            from services import logger
            logger.close()
        except Exception:
            pass

        try:
            self.quit()
            self.destroy()
        except Exception:
            pass

        # Terminate any remaining threads and release terminal immediately
        import os
        os._exit(0)

    def _bind_shortcuts(self):
        self.bind_all("<Control-Shift-D>", self._toggle_dashboard)
        self.bind_all("<Control-Shift-d>", self._toggle_dashboard)

    def _toggle_dashboard(self, event=None):
        if self._is_closing:
            return
        tab_name = "  📊  Security Dashboard  "
        if not self._dashboard_unlocked:
            self._tabview.add(tab_name)
            self._dashboard_tab = DashboardTab(self._tabview.tab(tab_name))
            self._dashboard_tab.pack(fill="both", expand=True)
            self._dashboard_unlocked = True
            log.info("Security Dashboard unlocked via hotkey")

        self._tabview.set(tab_name)
        if self._dashboard_tab:
            threading.Thread(target=self._dashboard_tab.refresh, daemon=True).start()

    def _check_services(self):
        if self._is_closing:
            return
        threading.Thread(target=self._ping_all, daemon=True).start()
        # Schedule periodic re-check so newly started services turn green automatically
        self.after(8000, self._check_services)

    def _ping_all(self):
        if self._is_closing:
            return
        results = {
            "Ollama":   self._ping_ollama(),
            "Supabase": self._ping_supabase(),
            "Gemini":   self._ping_gemini(),
        }
        if not self._is_closing:
            try:
                self.after(0, self._update_indicators, results)
            except Exception:
                pass

    def _ping_ollama(self) -> bool:
        # Check normalized URL first, then fallback
        base_urls = [OLLAMA_BASE_URL.rstrip("/")]
        if "127.0.0.1" in OLLAMA_BASE_URL:
            base_urls.append(OLLAMA_BASE_URL.replace("127.0.0.1", "localhost").rstrip("/"))
        elif "localhost" in OLLAMA_BASE_URL:
            base_urls.append(OLLAMA_BASE_URL.replace("localhost", "127.0.0.1").rstrip("/"))

        for base in base_urls:
            try:
                req = urllib.request.Request(f"{base}/api/tags", method="GET")
                with urllib.request.urlopen(req, timeout=2.5) as resp:
                    import json as _json
                    data = _json.loads(resp.read())
                    if isinstance(data.get("models"), list):
                        return True
            except Exception:
                continue
        return False

    def _ping_supabase(self) -> bool:
        try:
            req = urllib.request.Request(SUPABASE_URL, method="GET")
            with urllib.request.urlopen(req, timeout=3.5):
                return True
        except Exception as exc:
            return "HTTP Error" in str(exc)

    def _ping_gemini(self) -> bool:
        try:
            from config import is_gemini_configured, GEMINI_API_KEY
            if not is_gemini_configured():
                return False
            import google.generativeai as genai
            genai.configure(api_key=GEMINI_API_KEY)
            models = list(genai.list_models())
            return len(models) > 0
        except Exception:
            return False

    def _update_indicators(self, results: dict[str, bool]):
        if self._is_closing or not self.winfo_exists():
            return
        for name, ok in results.items():
            colour = _SUCCESS if ok else _DANGER
            if name in self._indicators and self._indicators[name].winfo_exists():
                self._indicators[name].configure(text_color=colour)
