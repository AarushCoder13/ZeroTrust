"""Native Windows Tkinter Desktop Monitor & Floating Mini-Dashboard for NEXUS.

Polished Figma-faithful frameless ocean-blue shell with crisp rounded cards,
hover-responsive pill navigation, flicker-free refresh, and honest zero-trust telemetry.
"""

from __future__ import annotations

import math
import sys
import tkinter as tk
from pathlib import Path
from tkinter import messagebox
from typing import Any, Callable

from nexus import __version__
from nexus.config import BROKER_HOST, BROKER_PORT, NexusPaths
from nexus.integrations.hooks import CodingAgentHookManager
from nexus.integrations.ollama import OllamaAdapter
from nexus.security.audit import AuditLog
from nexus.security.policy import PolicyEngine
from nexus.storage.sqlite_store import SQLiteStore

NAV_ITEMS = ("Overview", "Agents", "Threats", "Taint Guard", "Settings")

_SHELL_BG = "#1478c4"
_CARD_BG = "#093158"
_CARD_INNER = "#06223e"
_CARD_BORDER = "#1b5b90"
_PILL_BG = "#114672"
_PILL_HOVER = "#175a91"
_PILL_ACTIVE = "#0a2e50"
_PILL_BORDER_ACTIVE = "#38bdf8"
_FG = "#f8fafc"
_MUTED = "#94b8d7"
_ACCENT = "#38bdf8"
_OK = "#10b981"
_WARN = "#f59e0b"
_DANGER = "#ef4444"
_DANGER_BAR = "#991b1b"
_PURPLE = "#9333ea"


def _rounded_rect_points(x1: float, y1: float, x2: float, y2: float, r: float, steps: int = 6) -> list[float]:
    """Return crisp polygonal points for a symmetrical rounded rectangle."""
    r = max(2.0, min(r, (x2 - x1) / 2.0, (y2 - y1) / 2.0))
    pts: list[float] = []
    corners = (
        (x2 - r, y1 + r, -90, 0),
        (x2 - r, y2 - r, 0, 90),
        (x1 + r, y2 - r, 90, 180),
        (x1 + r, y1 + r, 180, 270),
    )
    for cx, cy, start_deg, end_deg in corners:
        for i in range(steps + 1):
            ang = math.radians(start_deg + (end_deg - start_deg) * (i / steps))
            pts.extend([cx + r * math.cos(ang), cy + r * math.sin(ang)])
    return pts


def _draw_rounded_rect(
    canvas: tk.Canvas,
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    r: float = 14,
    **kwargs: Any,
) -> int:
    pts = _rounded_rect_points(x1, y1, x2, y2, r)
    return canvas.create_polygon(pts, smooth=False, **kwargs)


class RoundedCard(tk.Canvas):
    """Canvas-backed dark-navy card with crisp rounded corners."""

    def __init__(
        self,
        parent: tk.Widget,
        *,
        radius: int = 14,
        bg_outer: str = _SHELL_BG,
        bg_inner: str = _CARD_BG,
        border_color: str = _CARD_BORDER,
        pad: int = 14,
        height: int | None = None,
    ) -> None:
        super().__init__(parent, bg=bg_outer, highlightthickness=0, bd=0)
        if height is not None:
            self.configure(height=height)
        self._radius = radius
        self._bg_inner = bg_inner
        self._border_color = border_color
        self._pad = pad

        self.inner = tk.Frame(self, bg=bg_inner)
        self._win_id = self.create_window(pad, pad, window=self.inner, anchor="nw")
        self.bind("<Configure>", self._on_resize)

    def _on_resize(self, event: tk.Event) -> None:
        w, h = max(40, event.width), max(40, event.height)
        self.delete("card_bg")
        _draw_rounded_rect(
            self, 1.5, 1.5, w - 1.5, h - 1.5, r=self._radius,
            fill=self._bg_inner, outline=self._border_color, width=1.5, tags="card_bg",
        )
        self.tag_lower("card_bg")
        self.coords(self._win_id, self._pad, self._pad)
        self.itemconfigure(self._win_id, width=max(10, w - 2 * self._pad), height=max(10, h - 2 * self._pad))


class RoundedPillButton(tk.Canvas):
    """Hover-responsive rounded pill navigation button."""

    def __init__(self, parent: tk.Widget, text: str, command: Callable[[], None]) -> None:
        super().__init__(parent, width=148, height=40, bg=_SHELL_BG, highlightthickness=0, cursor="hand2")
        self._text = text
        self._command = command
        self._active = False
        self._hovered = False
        self.bind("<Button-1>", lambda _e: self._command())
        self.bind("<Enter>", lambda _e: self._set_hover(True))
        self.bind("<Leave>", lambda _e: self._set_hover(False))
        self.bind("<Configure>", lambda _e: self._redraw())
        self._redraw()

    def _set_hover(self, hovered: bool) -> None:
        self._hovered = hovered
        self._redraw()

    def set_active(self, active: bool) -> None:
        self._active = active
        self._redraw()

    def _redraw(self) -> None:
        w = max(60, self.winfo_width() or 148)
        h = max(32, self.winfo_height() or 40)
        self.delete("all")
        if self._active:
            fill, outline, width, fg = _PILL_ACTIVE, _PILL_BORDER_ACTIVE, 2.0, _ACCENT
        elif self._hovered:
            fill, outline, width, fg = _PILL_HOVER, _ACCENT, 1.2, _FG
        else:
            fill, outline, width, fg = _PILL_BG, _CARD_BORDER, 1.2, _FG
        _draw_rounded_rect(self, 2, 2, w - 2, h - 2, r=14, fill=fill, outline=outline, width=width)
        self.create_text(w / 2, h / 2, text=self._text, fill=fg, font=("Segoe UI", 10, "bold"))


class FloatingMiniDashboard(tk.Toplevel):
    """Draggable, always-on-top floating mini-dashboard that expands on hover."""

    def __init__(self, master: tk.Tk, on_open: Callable[[], None] | None = None) -> None:
        super().__init__(master)
        self._on_open = on_open
        self.overrideredirect(True)
        self.attributes("-topmost", True)
        self.configure(bg=_CARD_BG, highlightbackground=_ACCENT, highlightthickness=1)
        self.geometry("+36+36")

        self._drag_x = 0
        self._drag_y = 0
        self._expanded = False

        self.header_frame = tk.Frame(self, bg=_CARD_BG, padx=12, pady=7)
        self.header_frame.pack(fill="x")

        self.pill_label = tk.Label(
            self.header_frame,
            text="● NEXUS · Starting...",
            bg=_CARD_BG,
            fg=_ACCENT,
            font=("Segoe UI", 9, "bold"),
        )
        self.pill_label.pack(side="left")

        self.details_frame = tk.Frame(self, bg=_CARD_INNER, padx=12, pady=8)
        self.details_label = tk.Label(
            self.details_frame,
            text="Broker: 127.0.0.1:8765\nAudit: Checking...\nAgents: 0 · Models: 0\nTokens: Unavailable",
            bg=_CARD_INNER,
            fg=_FG,
            justify="left",
            font=("Segoe UI", 8),
        )
        self.details_label.pack(anchor="w")

        for widget in (self, self.header_frame, self.pill_label, self.details_frame, self.details_label):
            widget.bind("<ButtonPress-1>", self._start_drag)
            widget.bind("<B1-Motion>", self._on_drag)
            widget.bind("<Double-Button-1>", self._handle_double_click)

        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)

    def _handle_double_click(self, _event: tk.Event) -> None:
        if self._on_open:
            self._on_open()

    def _start_drag(self, event: tk.Event) -> None:
        self._drag_x = event.x_root - self.winfo_x()
        self._drag_y = event.y_root - self.winfo_y()

    def _on_drag(self, event: tk.Event) -> None:
        self.geometry(f"+{event.x_root - self._drag_x}+{event.y_root - self._drag_y}")

    def _on_enter(self, _event: tk.Event | None = None) -> None:
        if not self._expanded:
            self._expanded = True
            self.details_frame.pack(fill="both", expand=True)

    def _on_leave(self, _event: tk.Event | None = None) -> None:
        x, y = self.winfo_pointerxy()
        wx, wy = self.winfo_rootx(), self.winfo_rooty()
        ww, wh = self.winfo_width(), self.winfo_height()
        if not (wx <= x <= wx + ww and wy <= y <= wy + wh):
            self._expanded = False
            self.details_frame.pack_forget()

    def update_summary(
        self,
        *,
        broker_online: bool,
        agents_count: int,
        models_count: int,
        threats_count: int,
        token_text: str,
    ) -> None:
        state = "Local Broker Active" if broker_online else "Broker Offline"
        self.pill_label.configure(
            text=f"● NEXUS · {state} · {agents_count}A/{models_count}M",
            fg=_OK if broker_online else _DANGER,
        )
        self.details_label.configure(
            text=(
                f"Broker: {BROKER_HOST}:{BROKER_PORT} ({'online' if broker_online else 'offline'})\n"
                f"Registered Agents: {agents_count} · Ollama Models: {models_count}\n"
                f"Recorded Threats/Blocks: {threats_count}\n"
                f"Token Meter: {token_text}"
            )
        )


class NexusDesktopApp:
    """Main Windows Desktop Application for NEXUS (Figma-faithful frameless UI)."""

    def __init__(
        self,
        root: tk.Tk,
        paths: NexusPaths | None = None,
        *,
        broker_online_fn: Callable[[], bool] | None = None,
        ollama_adapter: OllamaAdapter | None = None,
        hook_manager: CodingAgentHookManager | None = None,
        auto_refresh_ms: int = 3000,
    ) -> None:
        self.root = root
        self.paths = paths or NexusPaths.from_root()
        from nexus.storage.external_db import ExternalDatabaseManager

        self.store = SQLiteStore(self.paths.sqlite_path)
        self.audit = AuditLog(self.paths.audit_path)
        self.policy = PolicyEngine.from_yaml_file(self.paths.policy_path)
        self.external_db = ExternalDatabaseManager(self.paths.credentials_dir / "external_db.dpapi")
        self.ollama = ollama_adapter or OllamaAdapter()
        self.hook_manager = hook_manager or CodingAgentHookManager()
        self.broker_online_fn = broker_online_fn or (lambda: True)
        self.auto_refresh_ms = auto_refresh_ms

        self.current_tab = "Overview"
        self.ollama_enabled = tk.BooleanVar(value=True)
        self._after_id: str | None = None
        self._drag_x = 0
        self._drag_y = 0
        self._maximized = False
        self._last_render_sig: tuple[Any, ...] | None = None

        self.root.title(f"NEXUS Supervisor v{__version__}")
        self.root.overrideredirect(True)
        self.root.geometry("1080x680+100+70")
        self.root.configure(bg=_SHELL_BG)

        self._build_layout()
        self.mini_dashboard = FloatingMiniDashboard(self.root, on_open=self._bring_to_front)
        self.select_tab("Overview")

        if self.auto_refresh_ms > 0:
            self._schedule_refresh()

    def _bring_to_front(self) -> None:
        if self.root.state() == "iconic":
            self.root.overrideredirect(False)
            self.root.deiconify()
            self.root.overrideredirect(True)
        else:
            self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def _start_window_drag(self, event: tk.Event) -> None:
        self._drag_x = event.x_root - self.root.winfo_x()
        self._drag_y = event.y_root - self.root.winfo_y()

    def _on_window_drag(self, event: tk.Event) -> None:
        if not self._maximized:
            self.root.geometry(f"+{event.x_root - self._drag_x}+{event.y_root - self._drag_y}")

    def _toggle_maximize(self) -> None:
        if self._maximized:
            self._maximized = False
            self.root.geometry("1080x680+100+70")
        else:
            self._maximized = True
            sw = self.root.winfo_screenwidth()
            sh = self.root.winfo_screenheight()
            self.root.geometry(f"{sw}x{sh - 40}+0+0")

    def _minimize_window(self) -> None:
        self.root.overrideredirect(False)
        self.root.iconify()
        self.root.bind("<Map>", self._on_restore)

    def _on_restore(self, _event: tk.Event) -> None:
        if self.root.state() == "normal":
            self.root.overrideredirect(True)
            self.root.unbind("<Map>")

    def _build_layout(self) -> None:
        self.topbar = tk.Frame(self.root, bg=_SHELL_BG, height=64, padx=22)
        self.topbar.pack(side="top", fill="x")
        self.topbar.pack_propagate(False)

        logo_canvas = tk.Canvas(self.topbar, width=44, height=44, bg=_SHELL_BG, highlightthickness=0)
        logo_canvas.pack(side="left", pady=10)
        base_dir = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2]))
        logo_path = base_dir / "nexus" / "assets" / "nexus_logo_44.png"
        self._logo_img = None
        if logo_path.exists():
            self._logo_img = tk.PhotoImage(file=str(logo_path))
            logo_canvas.create_image(22, 22, image=self._logo_img)
        else:
            logo_canvas.create_polygon(
                22, 3, 39, 12, 39, 32, 22, 41, 5, 32, 5, 12,
                fill=_CARD_INNER, outline=_ACCENT, width=2,
            )
            logo_canvas.create_text(22, 22, text="N", fill=_ACCENT, font=("Segoe UI", 14, "bold"))

        title_lbl = tk.Label(self.topbar, text="NEXUS", bg=_SHELL_BG, fg="#ffffff", font=("Segoe UI", 21, "bold"))
        title_lbl.pack(side="left", padx=(10, 14))

        self.header_status = tk.Label(
            self.topbar,
            text="127.0.0.1:8765 · Zero-Trust Metadata Supervisor",
            bg=_CARD_BG,
            fg=_MUTED,
            font=("Segoe UI", 8, "bold"),
            padx=10,
            pady=4,
        )
        self.header_status.pack(side="left", pady=18)

        for w in (self.topbar, logo_canvas, title_lbl):
            w.bind("<ButtonPress-1>", self._start_window_drag)
            w.bind("<B1-Motion>", self._on_window_drag)

        ctrl_frame = tk.Frame(self.topbar, bg=_SHELL_BG)
        ctrl_frame.pack(side="right", pady=14)
        for sym, hover_col, cmd in (
            ("—", _PILL_BG, self._minimize_window),
            ("□", _PILL_BG, self._toggle_maximize),
            ("×", _DANGER, self.close),
        ):
            tk.Button(
                ctrl_frame,
                text=sym,
                bg=_SHELL_BG,
                fg="#ffffff",
                activebackground=hover_col,
                activeforeground="#ffffff",
                bd=0,
                font=("Segoe UI", 13, "bold"),
                padx=9,
                cursor="hand2",
                command=cmd,
            ).pack(side="left", padx=2)

        body = tk.Frame(self.root, bg=_SHELL_BG, padx=20, pady=8)
        body.pack(fill="both", expand=True)

        self.sidebar = tk.Frame(body, bg=_SHELL_BG, width=156)
        self.sidebar.pack(side="left", fill="y", padx=(0, 16))
        self.sidebar.pack_propagate(False)

        self.nav_buttons: dict[str, RoundedPillButton] = {}
        for item in NAV_ITEMS:
            btn = RoundedPillButton(self.sidebar, item, command=lambda name=item: self.select_tab(name))
            btn.pack(fill="x", pady=6)
            self.nav_buttons[item] = btn

        self.content_frame = tk.Frame(body, bg=_SHELL_BG)
        self.content_frame.pack(side="right", fill="both", expand=True)

    def select_tab(self, tab_name: str) -> None:
        self.current_tab = tab_name
        for name, btn in self.nav_buttons.items():
            btn.set_active(name == tab_name)
        self.refresh_data(force=True)

    def _clear_content(self) -> None:
        for child in self.content_frame.winfo_children():
            child.destroy()

    def _draw_shield(self, parent: tk.Widget, color: str, size: int = 44, bg: str = _CARD_BG) -> tk.Canvas:
        c = tk.Canvas(parent, width=size, height=size, bg=bg, highlightthickness=0)
        pad = 4
        w, h = size, size
        c.create_polygon(
            w / 2, pad,
            w - pad, h * 0.25,
            w - pad, h * 0.58,
            w / 2, h - pad,
            pad, h * 0.58,
            pad, h * 0.25,
            fill="", outline=color, width=3,
        )
        c.create_line(w * 0.32, h * 0.50, w * 0.46, h * 0.65, w * 0.70, h * 0.36, fill=color, width=3)
        return c

    def _draw_donut(
        self,
        parent: tk.Widget,
        size: int,
        segments: list[tuple[int, str]],
        center_text: str,
        center_color: str = _FG,
    ) -> tk.Canvas:
        c = tk.Canvas(parent, width=size, height=size, bg=_CARD_BG, highlightthickness=0)
        total = sum(v for v, _ in segments)
        box = (8, 8, size - 8, size - 8)
        if total <= 0:
            c.create_oval(*box, outline=_CARD_BORDER, width=10)
        else:
            start = 90.0
            for val, color in segments:
                if val <= 0:
                    continue
                extent = -(val / total) * 360.0
                if abs(extent) >= 359.9:
                    c.create_oval(*box, outline=color, width=10)
                else:
                    c.create_arc(*box, start=start, extent=extent, style="arc", outline=color, width=10)
                start += extent
        c.create_text(size / 2, size / 2, text=center_text, fill=center_color, font=("Segoe UI", 11, "bold"), justify="center")
        return c

    def refresh_data(self, *, force: bool = False) -> None:
        agents = self.store.list_agents()
        ollama_models = self.store.list_ollama_models()
        events = self.store.list_events(limit=50)
        token_summary = self.store.get_token_usage_summary()
        pending_pairings = self.store.list_pending_pairings()
        audit_res = self.audit.verify()
        broker_online = self.broker_online_fn()

        threats = [
            e for e in events
            if e.get("severity") in ("high", "critical") or e.get("metadata", {}).get("allowed") is False
        ]
        total_reported_tokens = sum(int(t["total_tokens"]) for t in token_summary) if token_summary else None
        token_text = f"{total_reported_tokens:,} tokens" if total_reported_tokens is not None else "Unavailable"

        self.header_status.configure(
            text=f"Broker: {'Online' if broker_online else 'Offline'} (127.0.0.1:8765) · Audit: {'Valid' if audit_res.valid else 'Invalid'} ({audit_res.count})",
            fg=_OK if broker_online else _DANGER,
        )

        self.mini_dashboard.update_summary(
            broker_online=broker_online,
            agents_count=len(agents),
            models_count=len(ollama_models),
            threats_count=len(threats),
            token_text=token_text,
        )

        hook_sig = tuple(sorted(self.hook_manager.status().items()))
        latest_evt_id = events[0]["id"] if events else 0
        sig = (
            self.current_tab,
            broker_online,
            len(agents),
            len(ollama_models),
            len(events),
            latest_evt_id,
            len(pending_pairings),
            total_reported_tokens,
            audit_res.valid,
            hook_sig,
        )
        if not force and sig == self._last_render_sig:
            return
        self._last_render_sig = sig

        self._clear_content()
        tab = self.current_tab

        if tab == "Overview":
            self._render_overview(broker_online, agents, ollama_models, events, threats, token_summary, token_text, audit_res.valid)
        elif tab == "Agents":
            self._render_agents_cards(agents, ollama_models, token_summary, events)
        elif tab == "Threats":
            self._render_threats(threats)
        elif tab == "Taint Guard":
            self._render_taint_guard(events)
        elif tab == "Settings":
            self._render_settings(pending_pairings, broker_online)

    def _render_overview(
        self,
        broker_online: bool,
        agents: list[dict[str, Any]],
        ollama_models: list[dict[str, Any]],
        events: list[dict[str, Any]],
        threats: list[dict[str, Any]],
        token_summary: list[dict[str, Any]],
        token_text: str,
        audit_valid: bool,
    ) -> None:
        top_row = tk.Frame(self.content_frame, bg=_SHELL_BG)
        top_row.pack(fill="x", pady=(0, 12))

        banner = RoundedCard(top_row, height=88)
        banner.pack(side="left", fill="both", expand=True, padx=(0, 10))
        shield_color = _OK if (broker_online and not threats) else (_WARN if broker_online else _DANGER)
        self._draw_shield(banner.inner, shield_color, 44).pack(side="left", padx=(0, 12))
        b_txt = tk.Frame(banner.inner, bg=_CARD_BG)
        b_txt.pack(side="left", fill="both", expand=True)
        tk.Label(
            b_txt,
            text="Local Broker Active" if broker_online else "Broker Offline",
            bg=_CARD_BG,
            fg="#ffffff",
            font=("Segoe UI", 12, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            b_txt,
            text="Metadata observation · Enforcement on registered SDK /inspect",
            bg=_CARD_BG,
            fg=_MUTED,
            font=("Segoe UI", 8),
            anchor="w",
        ).pack(fill="x")

        for title, val, col in (
            ("Active Agents", str(len(agents)), _ACCENT),
            ("Ollama Models", str(len(ollama_models)), _ACCENT),
            ("Threats Detected", str(len(threats)), _DANGER if threats else _OK),
        ):
            tile = RoundedCard(top_row, height=88)
            tile.configure(width=150)
            tile.pack(side="left", fill="y", padx=(0, 10) if title != "Threats Detected" else (0, 0))
            tk.Label(tile.inner, text=title.upper(), bg=_CARD_BG, fg=_MUTED, font=("Segoe UI", 8, "bold")).pack(anchor="w")
            tk.Label(tile.inner, text=val, bg=_CARD_BG, fg=col, font=("Segoe UI", 20, "bold")).pack(anchor="w", pady=(4, 0))

        mid_row = tk.Frame(self.content_frame, bg=_SHELL_BG)
        mid_row.pack(fill="both", expand=True, pady=(0, 12))

        act_card = RoundedCard(mid_row)
        act_card.pack(side="left", fill="both", expand=True, padx=(0, 10))
        tk.Label(act_card.inner, text="● LIVE ACTIVITY", bg=_CARD_BG, fg=_ACCENT, font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x", pady=(0, 8))
        if not events:
            tk.Label(
                act_card.inner,
                text="No metadata events recorded yet.\nPair a browser or invoke an integrated agent.",
                bg=_CARD_BG,
                fg=_MUTED,
                font=("Segoe UI", 9),
                justify="left",
            ).pack(anchor="w", pady=8)
        else:
            for e in events[:4]:
                row = tk.Frame(act_card.inner, bg=_CARD_INNER, padx=10, pady=6)
                row.pack(fill="x", pady=3)
                tk.Label(row, text=f"{e['subject']} · {e['category']}", bg=_CARD_INNER, fg=_FG, font=("Segoe UI", 9, "bold")).pack(side="left")
                tk.Label(row, text=e["capability_mode"], bg=_CARD_INNER, fg=_MUTED, font=("Segoe UI", 8)).pack(side="right")

        tok_card = RoundedCard(mid_row)
        tok_card.pack(side="left", fill="both", expand=True)
        tk.Label(tok_card.inner, text=f"TOKEN USAGE · {token_text.upper()}", bg=_CARD_BG, fg=_ACCENT, font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x")
        chart = tk.Canvas(tok_card.inner, height=130, bg=_CARD_INNER, highlightthickness=0)
        chart.pack(fill="both", expand=True, pady=8)
        if not token_summary:
            chart.create_text(170, 65, text="Unavailable (no usage reported)", fill=_MUTED, font=("Segoe UI", 10))
        else:
            max_tok = max(int(t["total_tokens"]) for t in token_summary) or 1
            for i, t in enumerate(token_summary[:8]):
                x0 = 18 + i * 38
                h = max(8, int((int(t["total_tokens"]) / max_tok) * 95))
                chart.create_rectangle(x0, 112 - h, x0 + 20, 112, fill=_ACCENT, outline="")

        bot_row = tk.Frame(self.content_frame, bg=_SHELL_BG)
        bot_row.pack(fill="x")

        sec_card = RoundedCard(bot_row, height=150)
        sec_card.pack(side="left", fill="both", expand=True, padx=(0, 10))
        tk.Label(sec_card.inner, text="SECURITY OVERVIEW", bg=_CARD_BG, fg=_ACCENT, font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x", pady=(0, 6))
        sec_body = tk.Frame(sec_card.inner, bg=_CARD_BG)
        sec_body.pack(fill="x")
        allowed_cnt = len([e for e in events if e.get("metadata", {}).get("allowed") is True])
        blocked_cnt = len(threats)
        warn_cnt = max(0, len(events) - allowed_cnt - blocked_cnt)
        total_insp = allowed_cnt + blocked_cnt
        pct_text = f"{int((allowed_cnt / total_insp) * 100)}%" if total_insp > 0 else "N/A"
        self._draw_donut(sec_body, 84, [(allowed_cnt, _OK), (warn_cnt, _WARN), (blocked_cnt, _DANGER)], pct_text).pack(side="left", padx=(0, 14))
        leg = tk.Frame(sec_body, bg=_CARD_BG)
        leg.pack(side="left", fill="y")
        tk.Label(leg, text=f"● ALLOWED ({allowed_cnt})", bg=_CARD_BG, fg=_OK, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        tk.Label(leg, text=f"● OBSERVED ({warn_cnt})", bg=_CARD_BG, fg=_WARN, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        tk.Label(leg, text=f"● BLOCKED ({blocked_cnt})", bg=_CARD_BG, fg=_DANGER, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        tk.Label(leg, text=f"Audit Chain: {'Valid' if audit_valid else 'Invalid'}", bg=_CARD_BG, fg=_MUTED, font=("Segoe UI", 8)).pack(anchor="w", pady=(2, 0))

        tg_card = RoundedCard(bot_row, height=150)
        tg_card.pack(side="left", fill="both", expand=True)
        tk.Label(tg_card.inner, text="TAINT GUARD", bg=_CARD_BG, fg=_ACCENT, font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x")
        taint_blocks = [e for e in events if e.get("metadata", {}).get("taint_blocked")]
        self._draw_shield(tg_card.inner, _DANGER if taint_blocks else _OK, 40).pack(pady=(6, 4))
        tg_msg = f"{len(taint_blocks)} Taint Violation(s) Blocked" if taint_blocks else "No Sensitive Data Detected"
        tk.Label(tg_card.inner, text=tg_msg, bg=_CARD_BG, fg=_FG, font=("Segoe UI", 9, "bold")).pack()

    def _render_agents_cards(
        self,
        agents: list[dict[str, Any]],
        ollama_models: list[dict[str, Any]],
        token_summary: list[dict[str, Any]],
        events: list[dict[str, Any]] | None = None,
    ) -> None:
        tok_by_agent: dict[str, int] = {}
        for row in token_summary:
            aid = row["agent_id"]
            tok_by_agent[aid] = tok_by_agent.get(aid, 0) + int(row["total_tokens"])

        grid = tk.Frame(self.content_frame, bg=_SHELL_BG)
        grid.pack(fill="both", expand=True)

        cards: list[tuple[str, str, str, str]] = []
        for a in agents:
            aid = a["agent_id"]
            tok_str = f"{tok_by_agent[aid]:,} tokens" if aid in tok_by_agent else "Unavailable"
            cards.append((
                (a["name"] or aid).upper(),
                "TRUSTED · ENFORCEMENT" if a["status"] == "active" else "REVOKED",
                f"ID: {aid}\nTOKEN USAGE: {tok_str}",
                _OK if a["status"] == "active" else _DANGER,
            ))
        for m in ollama_models:
            cards.append((
                str(m["model_name"]).upper(),
                "OLLAMA · METADATA ONLY",
                f"Params: {m.get('parameter_size') or 'Unknown'} · Quant: {m.get('quantization_level') or 'Unknown'}\nTOKEN USAGE: Unavailable",
                _ACCENT,
            ))
        seen_platforms: set[str] = set()
        for e in (events or []):
            if str(e.get("source", "")).startswith("browser:"):
                subj = str(e.get("subject") or "").strip()
                if subj and subj not in seen_platforms:
                    seen_platforms.add(subj)
                    origin = (e.get("metadata") or {}).get("origin", "web")
                    cards.append((
                        subj.upper(),
                        "BROWSER · PLATFORM DETECTION",
                        f"Origin: {origin}\nTOKEN USAGE: Unavailable",
                        _ACCENT,
                    ))

        if not cards:
            empty = RoundedCard(grid, height=130)
            empty.pack(fill="x")
            tk.Label(empty.inner, text="NO ACTIVE AGENTS OR LOCAL MODELS", bg=_CARD_BG, fg=_FG, font=("Segoe UI", 11, "bold"), anchor="w").pack(fill="x")
            tk.Label(
                empty.inner,
                text="Register an SDK agent via /api/v1/agents/register or start Ollama (127.0.0.1:11434).",
                bg=_CARD_BG,
                fg=_MUTED,
                font=("Segoe UI", 9),
                anchor="w",
            ).pack(fill="x", pady=(6, 0))
            return

        for idx, (title, badge, body, col) in enumerate(cards):
            c = RoundedCard(grid, height=155)
            c.grid(row=idx // 3, column=idx % 3, sticky="nsew", padx=8, pady=8)
            grid.columnconfigure(idx % 3, weight=1)
            tk.Label(c.inner, text=title, bg=_CARD_BG, fg="#ffffff", font=("Segoe UI", 12, "bold"), anchor="w").pack(fill="x")
            tk.Label(c.inner, text=f"● {badge}", bg=_CARD_BG, fg=col, font=("Segoe UI", 8, "bold"), anchor="w").pack(fill="x", pady=(2, 10))
            tk.Label(c.inner, text=body, bg=_CARD_BG, fg=_MUTED, font=("Segoe UI", 9), justify="left", anchor="w").pack(fill="x")

    def _render_threats(self, threats: list[dict[str, Any]]) -> None:
        card = RoundedCard(self.content_frame)
        card.pack(fill="both", expand=True)

        top = tk.Frame(card.inner, bg=_CARD_BG)
        top.pack(fill="x", pady=(6, 18))

        self._draw_donut(
            top,
            116,
            [(len(threats) or 1, _DANGER if threats else _CARD_BORDER)],
            f"{len(threats)}\nTHREATS",
            _DANGER if threats else _FG,
        ).pack(side="left", padx=(24, 40))

        policy_cnt = sum(1 for t in threats if not t.get("metadata", {}).get("taint_blocked"))
        taint_cnt = len(threats) - policy_cnt
        self._draw_donut(top, 116, [(policy_cnt, _WARN), (taint_cnt, _DANGER)], "THREATS\nBY TYPE", _MUTED).pack(side="left", padx=(0, 20))

        leg = tk.Frame(top, bg=_CARD_BG)
        leg.pack(side="left", fill="y", pady=24)
        tk.Label(leg, text=f"● POLICY DENIAL ({policy_cnt})", bg=_CARD_BG, fg=_WARN, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        tk.Label(leg, text=f"● TAINT / SECRET ({taint_cnt})", bg=_CARD_BG, fg=_DANGER, font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(6, 0))

        if not threats:
            tk.Label(card.inner, text="No threats or policy blocks recorded yet.", bg=_CARD_BG, fg=_MUTED, font=("Segoe UI", 10)).pack(anchor="w", padx=12)
            return

        for t in threats[:6]:
            meta = t.get("metadata", {})
            bar = tk.Frame(card.inner, bg=_DANGER_BAR, padx=14, pady=10)
            bar.pack(fill="x", pady=5, padx=8)
            tk.Label(
                bar,
                text=f"{t['subject'].upper()} — {meta.get('policy_reason', t['category']).upper()}",
                bg=_DANGER_BAR,
                fg="#ffffff",
                font=("Segoe UI", 10, "bold"),
            ).pack(side="left")
            tk.Label(bar, text=t["severity"].upper(), bg=_WARN, fg="#000000", font=("Segoe UI", 8, "bold"), padx=10, pady=2).pack(side="right")

    def _render_taint_guard(self, events: list[dict[str, Any]]) -> None:
        taint_events = [e for e in events if e.get("metadata", {}).get("taint_blocked")]
        row = tk.Frame(self.content_frame, bg=_SHELL_BG)
        row.pack(fill="both", expand=True)

        left = RoundedCard(row)
        left.pack(side="left", fill="both", expand=True, padx=(0, 10))
        self._draw_shield(left.inner, _DANGER if taint_events else _OK, 84).pack(pady=(56, 20))
        msg = (
            f"{len(taint_events)} Taint Violation(s) Blocked"
            if taint_events
            else "No Sensitive Data Detected\nin recent activity"
        )
        tk.Label(left.inner, text=msg, bg=_CARD_BG, fg="#ffffff", font=("Segoe UI", 14, "bold"), justify="center").pack()

        right = RoundedCard(row)
        right.pack(side="left", fill="both", expand=True)
        tk.Label(right.inner, text="Supported Patterns", bg=_CARD_BG, fg="#ffffff", font=("Segoe UI", 13, "bold"), anchor="w").pack(fill="x", pady=(6, 16))
        for pat in ("API Keys", "Passwords & Private Keys", "Email Addresses", "SSN / PII Patterns", "Internal Markers"):
            prow = tk.Frame(right.inner, bg=_CARD_BG)
            prow.pack(fill="x", pady=8)
            tk.Label(prow, text="✔", bg=_OK, fg="#000000", font=("Segoe UI", 9, "bold"), width=3).pack(side="left", padx=(0, 12))
            tk.Label(prow, text=pat, bg=_CARD_BG, fg=_FG, font=("Segoe UI", 11)).pack(side="left")

    def _render_token_meter(self, token_summary: list[dict[str, Any]]) -> None:
        row = tk.Frame(self.content_frame, bg=_SHELL_BG)
        row.pack(fill="both", expand=True)

        left = RoundedCard(row)
        left.pack(side="left", fill="both", expand=True, padx=(0, 10))
        total = sum(int(t["total_tokens"]) for t in token_summary) if token_summary else None
        tk.Label(
            left.inner,
            text=f"{total:,}" if total is not None else "Unavailable",
            bg=_CARD_BG,
            fg="#ffffff" if total is not None else _MUTED,
            font=("Segoe UI", 22, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(left.inner, text="TOTAL REPORTED TOKENS", bg=_CARD_BG, fg=_MUTED, font=("Segoe UI", 8, "bold"), anchor="w").pack(fill="x")
        canvas = tk.Canvas(left.inner, height=240, bg=_CARD_INNER, highlightthickness=0)
        canvas.pack(fill="both", expand=True, pady=(12, 0))
        if not token_summary:
            canvas.create_text(210, 120, text="Unavailable\nNo integrated agent has reported token usage.", fill=_MUTED, font=("Segoe UI", 10), justify="center")
        else:
            max_v = max(int(t["total_tokens"]) for t in token_summary) or 1
            items = token_summary[:10]
            if len(items) == 1:
                y = 210 - (int(items[0]["total_tokens"]) / max_v) * 170
                canvas.create_rectangle(24, y, 120, 210, fill=_PURPLE, outline=_ACCENT, width=2)
            else:
                pts: list[float] = [20, 210]
                for i, t in enumerate(items):
                    x = 20 + i * 44
                    y = 210 - (int(t["total_tokens"]) / max_v) * 170
                    pts.extend([x, y])
                pts.extend([20 + (len(items) - 1) * 44, 210])
                canvas.create_polygon(pts, fill=_PURPLE, outline=_ACCENT, width=2)

        right = RoundedCard(row)
        right.pack(side="left", fill="both", expand=True)
        tk.Label(right.inner, text="AGENT USAGE", bg=_CARD_BG, fg=_FG, font=("Segoe UI", 10, "bold"), anchor="w").pack(fill="x", pady=(0, 10))
        if not token_summary:
            tk.Label(right.inner, text="Unavailable", bg=_CARD_BG, fg=_MUTED, font=("Segoe UI", 10)).pack(anchor="w")
        else:
            max_v = max(int(t["total_tokens"]) for t in token_summary) or 1
            for t in token_summary[:6]:
                tk.Label(
                    right.inner,
                    text=f"{t['agent_id'].upper()} · {t['model']} ({t['total_tokens']:,})",
                    bg=_CARD_BG,
                    fg=_FG,
                    font=("Segoe UI", 9, "bold"),
                    anchor="w",
                ).pack(fill="x", pady=(8, 3))
                bar = tk.Canvas(right.inner, height=14, bg="#e2e8f0", highlightthickness=0)
                bar.pack(fill="x")
                ratio = min(1.0, int(t["total_tokens"]) / max_v)
                bar.create_rectangle(0, 0, int(260 * ratio), 14, fill="#1e3a8a", outline="")

    def _render_settings(self, pending_pairings: list[dict[str, Any]], broker_online: bool) -> None:
        card = RoundedCard(self.content_frame)
        card.pack(fill="both", expand=True)

        tk.Label(card.inner, text="GENERAL SETTINGS", bg=_CARD_BG, fg="#ffffff", font=("Segoe UI", 13, "bold"), anchor="w").pack(fill="x", pady=(0, 12))

        brow = tk.Frame(card.inner, bg=_CARD_BG)
        brow.pack(fill="x", pady=6)
        tk.Label(brow, text="BACKEND URL", bg=_CARD_BG, fg=_FG, font=("Segoe UI", 10, "bold")).pack(side="left")
        tk.Button(brow, text="TEST", bg=_PILL_BG, fg=_FG, font=("Segoe UI", 9, "bold"), padx=14, bd=0, cursor="hand2", command=lambda: self.refresh_data(force=True)).pack(side="right")
        tk.Label(
            brow,
            text=f"http://{BROKER_HOST}:{BROKER_PORT} ({'Online' if broker_online else 'Offline'})",
            bg=_CARD_INNER,
            fg=_ACCENT,
            padx=14,
            pady=5,
        ).pack(side="right", padx=10)

        tk.Label(
            card.inner,
            text=f"Data Dir: {self.paths.root} · Policy: {self.paths.policy_path.name}",
            bg=_CARD_BG,
            fg=_MUTED,
            font=("Segoe UI", 8),
            anchor="w",
        ).pack(fill="x", pady=(2, 12))

        tk.Label(card.inner, text="PENDING BROWSER / DEVICE PAIRINGS", bg=_CARD_BG, fg=_ACCENT, font=("Segoe UI", 10, "bold"), anchor="w").pack(fill="x")
        if not pending_pairings:
            tk.Label(card.inner, text="No pending pairing requests.", bg=_CARD_BG, fg=_MUTED, font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=(2, 12))
        else:
            for p in pending_pairings:
                prow = tk.Frame(card.inner, bg=_CARD_INNER, padx=10, pady=6)
                prow.pack(fill="x", pady=3)
                tk.Label(prow, text=f"{p['device_name']} ({p['device_type']} · {p['scope']})", bg=_CARD_INNER, fg=_FG).pack(side="left")
                pid = p["pairing_id"]
                tk.Button(prow, text="Approve", bg=_OK, fg="#000", bd=0, padx=10, cursor="hand2", command=lambda i=pid: self._decide_pairing(i, True)).pack(side="right", padx=4)
                tk.Button(prow, text="Deny", bg=_DANGER, fg="#fff", bd=0, padx=10, cursor="hand2", command=lambda i=pid: self._decide_pairing(i, False)).pack(side="right")

        tk.Label(card.inner, text="CODING AGENT HOOKS (OPT-IN, METADATA-ONLY)", bg=_CARD_BG, fg=_ACCENT, font=("Segoe UI", 10, "bold"), anchor="w").pack(fill="x", pady=(6, 4))
        statuses = self.hook_manager.status()
        for key, label in (
            ("claude", "Claude Code (~/.claude/settings.json)"),
            ("codex", "Codex (~/.codex/hooks.json)"),
            ("opencode", "OpenCode (~/.config/opencode/plugins/nexus-monitor.js)"),
        ):
            installed = statuses[key]
            hrow = tk.Frame(card.inner, bg=_CARD_INNER, padx=10, pady=6)
            hrow.pack(fill="x", pady=3)
            tk.Label(
                hrow,
                text=f"{label} — {'Installed' if installed else 'Not Installed'}",
                bg=_CARD_INNER,
                fg=_OK if installed else _MUTED,
            ).pack(side="left")
            if installed:
                tk.Button(hrow, text="Remove NEXUS Hook", bg=_DANGER, fg="#fff", bd=0, padx=10, cursor="hand2", command=lambda k=key: self._toggle_hook(k, False)).pack(side="right")
            else:
                tk.Button(hrow, text="Install Hook", bg=_ACCENT, fg="#000", bd=0, padx=10, cursor="hand2", command=lambda k=key: self._toggle_hook(k, True)).pack(side="right")

        # External Database (PostgreSQL / MySQL · DPAPI-Encrypted)
        tk.Label(
            card.inner,
            text="EXTERNAL DATABASE (POSTGRESQL / MYSQL · DPAPI-ENCRYPTED)",
            bg=_CARD_BG,
            fg=_ACCENT,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(10, 4))
        db_st = self.external_db.get_status()
        db_text = (
            f"Connected ({db_st['dialect']}): {db_st['masked_dsn']}"
            if db_st["configured"]
            else "Not Configured (using local SQLite WAL only)"
        )
        tk.Label(card.inner, text=db_text, bg=_CARD_BG, fg=_OK if db_st["configured"] else _MUTED, font=("Segoe UI", 8), anchor="w").pack(fill="x", pady=(0, 4))
        drow = tk.Frame(card.inner, bg=_CARD_INNER, padx=8, pady=6)
        drow.pack(fill="x")
        self._db_dsn_var = tk.StringVar()
        dsn_entry = tk.Entry(drow, textvariable=self._db_dsn_var, show="*", bg=_CARD_BG, fg=_FG, insertbackground=_FG, bd=0)
        dsn_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        tk.Button(drow, text="Test", bg=_PILL_BG, fg=_FG, bd=0, padx=10, cursor="hand2", command=self._test_external_db).pack(side="left", padx=2)
        tk.Button(drow, text="Connect & Sync", bg=_OK, fg="#000", bd=0, padx=10, cursor="hand2", command=self._connect_external_db).pack(side="left", padx=2)
        if db_st["configured"]:
            tk.Button(drow, text="Sync Now", bg=_ACCENT, fg="#000", bd=0, padx=10, cursor="hand2", command=self._sync_external_db).pack(side="left", padx=2)
            tk.Button(drow, text="Disconnect", bg=_DANGER, fg="#fff", bd=0, padx=10, cursor="hand2", command=self._disconnect_external_db).pack(side="left", padx=2)

        # Live SDK Agent & /inspect Runner (populates real Agents, Threats, Taint Guard, Token Meter)
        tk.Label(
            card.inner,
            text="SDK AGENT & LIVE /INSPECT RUNNER",
            bg=_CARD_BG,
            fg=_ACCENT,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(10, 4))
        arow = tk.Frame(card.inner, bg=_CARD_INNER, padx=8, pady=6)
        arow.pack(fill="x")
        self._ins_agent = tk.StringVar(value="local-sdk-agent")
        self._ins_tool = tk.StringVar(value="read_file")
        self._ins_payload = tk.StringVar(value="hello world")
        self._ins_tokens = tk.StringVar(value="250")
        for lbl, var, w in (
            ("Agent:", self._ins_agent, 14),
            ("Tool:", self._ins_tool, 11),
            ("Payload:", self._ins_payload, 18),
            ("Tokens:", self._ins_tokens, 6),
        ):
            tk.Label(arow, text=lbl, bg=_CARD_INNER, fg=_MUTED, font=("Segoe UI", 8)).pack(side="left", padx=(4, 2))
            tk.Entry(arow, textvariable=var, width=w, bg=_CARD_BG, fg=_FG, insertbackground=_FG, bd=0).pack(side="left", padx=(0, 6))
        tk.Button(arow, text="Run /inspect", bg=_OK, fg="#000", bd=0, padx=10, cursor="hand2", command=self._run_live_inspect).pack(side="right")

    def _run_live_inspect(self) -> None:
        import httpx
        agent_id = self._ins_agent.get().strip() or "local-sdk-agent"
        tool_name = self._ins_tool.get().strip() or "read_file"
        payload_text = self._ins_payload.get()
        try:
            tok = max(0, int(self._ins_tokens.get().strip() or "0"))
        except ValueError:
            tok = 0
        base = f"http://{BROKER_HOST}:{BROKER_PORT}"
        try:
            with httpx.Client(timeout=2.0) as client:
                reg = client.post(f"{base}/api/v1/agents/register", json={"agent_id": agent_id, "name": agent_id})
                reg.raise_for_status()
                token = reg.json()["token"]
                resp = client.post(
                    f"{base}/api/v1/inspect",
                    headers={"Authorization": f"Bearer {token}"},
                    json={
                        "tool_name": tool_name,
                        "sink": "external_http" if "http" in tool_name else "tool_call",
                        "payload_text": payload_text,
                        "model": "local-sdk",
                        "prompt_tokens": tok,
                        "completion_tokens": 0,
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                messagebox.showinfo(
                    "/inspect Result",
                    f"Allowed: {data['allowed']}\nReason: {data['decision']['policy_reason']}\n"
                    f"Classification: {data['classification']['level']}\n"
                    f"Tokens: {data['token_status']['total_tokens']}",
                )
        except Exception as exc:
            messagebox.showerror("/inspect Error", str(exc))
        self.refresh_data(force=True)

    def _test_external_db(self) -> None:
        dsn = self._db_dsn_var.get().strip()
        if not dsn:
            messagebox.showinfo("External DB", "Enter postgresql://... or mysql://... URL first.")
            return
        res = self.external_db.test_connection(dsn)
        if res.ok:
            messagebox.showinfo("Connection OK", f"Connected ({res.dialect}): {res.server_version}")
        else:
            messagebox.showerror("Connection Failed", res.error or "Unknown error")

    def _connect_external_db(self) -> None:
        dsn = self._db_dsn_var.get().strip()
        if not dsn:
            messagebox.showinfo("External DB", "Enter postgresql://... or mysql://... URL first.")
            return
        try:
            res = self.external_db.configure(dsn)
        except Exception as exc:
            messagebox.showerror("External DB Error", str(exc))
            return
        if not res.ok:
            messagebox.showerror("Connection Failed", res.error or "Unknown error")
            return
        sync_res = self.external_db.sync_from_sqlite(self.store)
        self.audit.append("database.configure", "desktop_user", {"dialect": res.dialect})
        self._db_dsn_var.set("")
        messagebox.showinfo("Connected & Synced", f"Synced {sync_res.get('agents', 0)} agents, {sync_res.get('events', 0)} events.")
        self.refresh_data(force=True)

    def _sync_external_db(self) -> None:
        res = self.external_db.sync_from_sqlite(self.store)
        if res.get("synced"):
            messagebox.showinfo("Synced", f"Synced {res.get('agents', 0)} agents, {res.get('events', 0)} events.")
        else:
            messagebox.showerror("Sync Failed", res.get("error") or res.get("reason") or "Unknown error")
        self.refresh_data(force=True)

    def _disconnect_external_db(self) -> None:
        self.external_db.disable()
        self.audit.append("database.disable", "desktop_user", {})
        self.refresh_data(force=True)

    def _decide_pairing(self, pairing_id: str, approved: bool) -> None:
        self.store.set_pairing_decision(pairing_id, approved=approved)
        self.audit.append("pair.approve" if approved else "pair.deny", "desktop_user", {"pairing_id": pairing_id})
        self.refresh_data(force=True)

    def _toggle_hook(self, target: str, install: bool) -> None:
        try:
            if target == "claude":
                self.hook_manager.install_claude() if install else self.hook_manager.remove_claude()
            elif target == "codex":
                self.hook_manager.install_codex() if install else self.hook_manager.remove_codex()
            elif target == "opencode":
                self.hook_manager.install_opencode() if install else self.hook_manager.remove_opencode()
            self.audit.append("hook.config", "desktop_user", {"target": target, "installed": install})
        except Exception as exc:
            messagebox.showerror("Hook Error", str(exc))
        self.refresh_data(force=True)

    def _schedule_refresh(self) -> None:
        self._after_id = self.root.after(self.auto_refresh_ms, self._on_timer)

    def _on_timer(self) -> None:
        if self.ollama_enabled.get():
            self.ollama.poll(self.store)
        if self.external_db.get_status().get("configured"):
            self.external_db.sync_from_sqlite(self.store)
        self.refresh_data(force=False)
        self._schedule_refresh()

    def close(self) -> None:
        if self._after_id is not None:
            try:
                self.root.after_cancel(self._after_id)
            except Exception:
                pass
        self.store.close()
        self.root.destroy()
