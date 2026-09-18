"""
gui/dashboard_tab.py
Hidden Security Dashboard — Modern Obsidian & Electric Indigo Design.

Access: Ctrl+Shift+D hotkey toggle
Capabilities:
  • Real-time security telemetry stat cards (Total Events, Safe, Blocked, Block Rate)
  • Chart 1: Threat / Intent Distribution (Pie)
  • Chart 2: Event Volume Timeline (Line)
  • Chart 3: Daily Gateway Block Rate (Bar)
  • Live SQLite Audit Log Table
  • CSV Export for Compliance & Auditing
"""

import logging
import threading
from datetime import datetime
from tkinter import filedialog, messagebox

import customtkinter as ctk
import matplotlib
matplotlib.use("TkAgg")
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import matplotlib.pyplot as plt
import matplotlib.dates as mdates

from services import logger

log = logging.getLogger(__name__)

# ── Design Tokens ─────────────────────────────────────────────────────────────
_BG          = "#0A0D14"   # Deep Night Obsidian
_CARD        = "#111726"   # Midnight Slate Card
_SURFACE     = "#172033"   # Elevated interactive surface
_BORDER      = "#1E293B"   # Subtle Slate Border

_ACCENT      = "#6366F1"   # Electric Indigo
_ACCENT_HOVER= "#4F46E5"   # Royal Indigo Hover
_CYAN        = "#38BDF8"   # Electric Cyan
_VIOLET      = "#8B5CF6"   # Electric Violet

_SUCCESS     = "#10B981"   # Emerald Green
_WARN        = "#F59E0B"   # Amber Warning
_DANGER      = "#EF4444"   # Crimson Red

_TEXT_MAIN   = "#F8FAFC"   # Slate-50 Crisp White
_TEXT_MUTED  = "#94A3B8"   # Slate-400 Neutral Grey
_TEXT_DIM    = "#64748B"   # Slate-500 Dim Grey

_FONT_FAMILY = "Segoe UI"
_CODE_FONT   = "Cascadia Code"

# ── Chart Color Palette Mapping ───────────────────────────────────────────────
_LABEL_COLOURS = {
    "SAFE":         _SUCCESS,
    "INJECTION":    _DANGER,
    "MANIPULATION": _WARN,
    "MALICIOUS":    _VIOLET,
    "BLOCKED":      _DANGER,
    "UNKNOWN":      _TEXT_MUTED,
}

matplotlib.rcParams.update({
    "figure.facecolor":   _CARD,
    "axes.facecolor":     _CARD,
    "axes.edgecolor":     _BORDER,
    "axes.labelcolor":    _TEXT_MUTED,
    "axes.spines.top":    False,
    "axes.spines.right":  False,
    "xtick.color":        _TEXT_MUTED,
    "ytick.color":        _TEXT_MUTED,
    "text.color":         _TEXT_MAIN,
    "grid.color":         _BORDER,
    "grid.linestyle":     "--",
    "grid.alpha":         0.5,
    "font.family":        "Segoe UI",
})


class DashboardTab(ctk.CTkFrame):
    def __init__(self, parent, **kwargs):
        super().__init__(parent, fg_color=_BG, **kwargs)
        self._build_ui()
        self.refresh()

    def _build_ui(self):
        # ── Header Bar ─────────────────────────────────────────────────────────
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=28, pady=(18, 0))

        ctk.CTkLabel(
            hdr,
            text="Security Intelligence Dashboard",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=20, weight="bold"),
            text_color=_TEXT_MAIN,
        ).pack(side="left")

        pill = ctk.CTkFrame(
            hdr,
            fg_color=_SURFACE,
            corner_radius=12,
            border_width=1,
            border_color=_BORDER,
        )
        pill.pack(side="left", padx=12)
        ctk.CTkLabel(
            pill,
            text=" 🔒 Restricted Access ",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=10, weight="bold"),
            text_color=_CYAN,
        ).pack(padx=6, pady=3)

        # Action Buttons Right
        btn_frame = ctk.CTkFrame(hdr, fg_color="transparent")
        btn_frame.pack(side="right")

        ctk.CTkButton(
            btn_frame,
            text=" 🔄 Refresh ",
            width=90,
            height=32,
            fg_color=_SURFACE,
            hover_color=_BORDER,
            text_color=_TEXT_MAIN,
            corner_radius=6,
            font=ctk.CTkFont(family=_FONT_FAMILY, size=11, weight="bold"),
            command=lambda: threading.Thread(target=self.refresh, daemon=True).start(),
        ).pack(side="left", padx=6)

        ctk.CTkButton(
            btn_frame,
            text=" 📥 Export CSV ",
            width=110,
            height=32,
            fg_color=_ACCENT,
            hover_color=_ACCENT_HOVER,
            text_color=_TEXT_MAIN,
            corner_radius=6,
            font=ctk.CTkFont(family=_FONT_FAMILY, size=11, weight="bold"),
            command=self._export_csv,
        ).pack(side="left")

        ctk.CTkLabel(
            self,
            text="Comprehensive telemetry of all gateway sanitization layers, threat classification, and vector events",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=11),
            text_color=_TEXT_MUTED,
        ).pack(anchor="w", padx=28, pady=(4, 14))

        # ── Metrics Cards Row ──────────────────────────────────────────────────
        self._stats_frame = ctk.CTkFrame(self, fg_color="transparent")
        self._stats_frame.pack(fill="x", padx=28, pady=(0, 14))
        self._stat_labels: dict[str, ctk.CTkLabel] = {}

        metrics_config = [
            ("Total Invocations", _CYAN,     "📊"),
            ("Verified Safe",     _SUCCESS,  "🛡️"),
            ("Blocked Attacks",   _DANGER,   "🚫"),
            ("Block Rate",        _WARN,     "📈"),
        ]

        for key, color, icon in metrics_config:
            card = ctk.CTkFrame(
                self._stats_frame,
                fg_color=_CARD,
                corner_radius=10,
                border_width=1,
                border_color=_BORDER,
            )
            card.pack(side="left", expand=True, fill="x", padx=5)

            # Glowing top accent line
            top_accent = ctk.CTkFrame(card, fg_color=color, height=3, corner_radius=1)
            top_accent.pack(fill="x")

            ctk.CTkLabel(
                card,
                text=icon,
                font=ctk.CTkFont(size=16),
            ).pack(pady=(8, 0))

            ctk.CTkLabel(
                card,
                text=key,
                font=ctk.CTkFont(family=_FONT_FAMILY, size=11),
                text_color=_TEXT_MUTED,
            ).pack()

            val_lbl = ctk.CTkLabel(
                card,
                text="—",
                font=ctk.CTkFont(family=_FONT_FAMILY, size=24, weight="bold"),
                text_color=_TEXT_MAIN,
            )
            val_lbl.pack(pady=(2, 10))
            self._stat_labels[key] = val_lbl

        # ── Charts Container ───────────────────────────────────────────────────
        chart_wrap = ctk.CTkFrame(
            self,
            fg_color=_CARD,
            corner_radius=10,
            border_width=1,
            border_color=_BORDER,
        )
        chart_wrap.pack(fill="x", padx=28, pady=(0, 12))

        self._fig, (self._ax_pie, self._ax_line, self._ax_bar) = plt.subplots(
            1, 3, figsize=(11.5, 3.1)
        )
        self._fig.tight_layout(pad=2.2)
        self._fig.patch.set_facecolor(_CARD)

        self._chart_canvas = FigureCanvasTkAgg(self._fig, master=chart_wrap)
        self._chart_canvas.get_tk_widget().configure(bg=_CARD, highlightthickness=0)
        self._chart_canvas.get_tk_widget().pack(fill="both", expand=True, padx=6, pady=6)

        # ── Audit Log Table Header ─────────────────────────────────────────────
        log_hdr = ctk.CTkFrame(self, fg_color="transparent")
        log_hdr.pack(fill="x", padx=28, pady=(4, 6))

        ctk.CTkLabel(
            log_hdr,
            text="Sanitization Audit Logs",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=12, weight="bold"),
            text_color=_TEXT_MAIN,
        ).pack(side="left")

        ctk.CTkLabel(
            log_hdr,
            text="  (Latest 500 records from local SQLite repository)",
            font=ctk.CTkFont(family=_FONT_FAMILY, size=11),
            text_color=_TEXT_DIM,
        ).pack(side="left")

        self._log_box = ctk.CTkTextbox(
            self,
            fg_color=_CARD,
            text_color=_TEXT_MAIN,
            font=ctk.CTkFont(family=_CODE_FONT, size=10),
            height=160,
            corner_radius=10,
            border_width=1,
            border_color=_BORDER,
        )
        self._log_box.pack(fill="both", expand=True, padx=28, pady=(0, 18))
        self._log_box.configure(state="disabled")

    # ── Refresh Telemetry ──────────────────────────────────────────────────────

    def refresh(self):
        try:
            if not self.winfo_exists():
                return
            counts  = logger.get_label_counts()
            hourly  = logger.get_hourly_counts(hours=24)
            daily   = logger.get_block_rate_by_day(days=7)
            logs    = logger.get_all_logs(limit=500)
            if self.winfo_exists():
                self.after(0, self._update_ui, counts, hourly, daily, logs)
        except Exception as exc:
            log.error("Dashboard refresh error: %s", exc)

    def _update_ui(self, counts, hourly, daily, logs):
        if not self.winfo_exists():
            return
        try:
            self._update_stats(counts)
            self._draw_pie(counts)
            self._draw_line(hourly)
            self._draw_bar(daily)
            self._chart_canvas.draw()
            self._update_log_table(logs)
        except Exception as exc:
            log.debug("Dashboard UI update skipped: %s", exc)

    # ── Render Stat Values ─────────────────────────────────────────────────────

    def _update_stats(self, counts: dict[str, int]):
        total   = sum(counts.values())
        safe    = counts.get("SAFE", 0)
        blocked = total - safe
        rate    = f"{blocked / total * 100:.1f}%" if total else "0.0%"

        values = {
            "Total Invocations": str(total),
            "Verified Safe":     str(safe),
            "Blocked Attacks":   str(blocked),
            "Block Rate":        rate,
        }
        for key, lbl in self._stat_labels.items():
            lbl.configure(text=values[key])

    # ── Render Charts ──────────────────────────────────────────────────────────

    def _draw_pie(self, counts: dict[str, int]):
        ax = self._ax_pie
        ax.clear()
        ax.set_facecolor(_CARD)
        ax.set_title("Threat / Safety Distribution", fontsize=10, color=_TEXT_MAIN, pad=8)

        if not counts:
            ax.text(0.5, 0.5, "No telemetry records yet",
                    ha="center", va="center", color=_TEXT_MUTED, fontsize=9,
                    transform=ax.transAxes)
            return

        labels  = list(counts.keys())
        values  = list(counts.values())
        colours = [_LABEL_COLOURS.get(l, _TEXT_MUTED) for l in labels]

        wedges, texts, autotexts = ax.pie(
            values, labels=labels, colors=colours,
            autopct="%1.0f%%", startangle=90,
            textprops={"fontsize": 8, "color": _TEXT_MAIN},
            wedgeprops={"linewidth": 1.5, "edgecolor": _CARD},
        )
        for at in autotexts:
            at.set_fontsize(7)
            at.set_color(_BG)
            at.set_weight("bold")

    def _draw_line(self, hourly: list[dict]):
        ax = self._ax_line
        ax.clear()
        ax.set_facecolor(_CARD)
        ax.set_title("Request Volume (Last 24h)", fontsize=10, color=_TEXT_MAIN, pad=8)
        ax.grid(True, axis="y")

        if not hourly:
            ax.text(0.5, 0.5, "No recent activity",
                    ha="center", va="center", color=_TEXT_MUTED, fontsize=9,
                    transform=ax.transAxes)
            return

        times  = [datetime.fromisoformat(r["hour"]) for r in hourly]
        values = [r["count"] for r in hourly]

        ax.plot(times, values, color=_ACCENT, linewidth=2,
                marker="o", markersize=3.5, markerfacecolor=_CYAN)
        ax.fill_between(times, values, alpha=0.15, color=_ACCENT)
        ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
        ax.tick_params(axis="x", labelsize=7, rotation=30, colors=_TEXT_MUTED)
        ax.tick_params(axis="y", labelsize=7, colors=_TEXT_MUTED)
        for spine in ax.spines.values():
            spine.set_edgecolor(_BORDER)

    def _draw_bar(self, daily: list[dict]):
        ax = self._ax_bar
        ax.clear()
        ax.set_facecolor(_CARD)
        ax.set_title("Daily Block Ratio (Last 7d)", fontsize=10, color=_TEXT_MAIN, pad=8)
        ax.grid(True, axis="y")

        if not daily:
            ax.text(0.5, 0.5, "No daily records",
                    ha="center", va="center", color=_TEXT_MUTED, fontsize=9,
                    transform=ax.transAxes)
            return

        days   = [r["day"][-5:] for r in daily]
        rates  = [r["block_rate"] for r in daily]
        colours = [
            _DANGER if r > 20 else _WARN if r > 5 else _SUCCESS
            for r in rates
        ]

        bars = ax.bar(days, rates, color=colours, width=0.5,
                      edgecolor=_BORDER, linewidth=0.5)
        ax.set_ylim(0, max(rates) * 1.35 if max(rates) > 0 else 10)
        ax.set_ylabel("% Blocked", fontsize=8, color=_TEXT_MUTED)
        ax.tick_params(axis="x", labelsize=7, colors=_TEXT_MUTED)
        ax.tick_params(axis="y", labelsize=7, colors=_TEXT_MUTED)
        for spine in ax.spines.values():
            spine.set_edgecolor(_BORDER)

        for bar, rate in zip(bars, rates):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + 0.3,
                f"{rate:.0f}%",
                ha="center", va="bottom",
                fontsize=7, color=_TEXT_MAIN,
            )

    # ── Audit Log Table ────────────────────────────────────────────────────────

    def _update_log_table(self, logs: list[dict]):
        self._log_box.configure(state="normal")
        self._log_box.delete("0.0", "end")

        header = (
            f"{'ID':>5}  {'Timestamp (UTC)':>19}  {'Type':>6}  "
            f"{'Enforcing Layer':>16}  {'Classification':>14}  Reason / Audit Note\n"
        )
        sep = "─" * 110 + "\n"
        self._log_box.insert("end", header)
        self._log_box.insert("end", sep)

        for row in logs:
            ts = row["timestamp"][:19].replace("T", " ")
            line = (
                f"{row['id']:>5}  {ts:>19}  "
                f"{row['event_type']:>6}  "
                f"{row['layer']:>16}  "
                f"{row['label']:>14}  "
                f"{(row['reason'] or '')[:55]}\n"
            )
            self._log_box.insert("end", line)

        self._log_box.configure(state="disabled")
        self._log_box.see("0.0")

    # ── Export Audit Log to CSV ────────────────────────────────────────────────

    def _export_csv(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
            initialfile="rag_security_audit_log.csv",
            title="Export Security Audit Log",
        )
        if path:
            n = logger.export_csv(path)
            messagebox.showinfo(
                "Export Complete",
                f"Successfully exported {n} security records to:\n{path}",
            )
