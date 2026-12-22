"""CryptoTool Suite v1.5.0 — Guided Cryptographic Workbench with Step-by-Step Playback."""

from __future__ import annotations

import math
import os
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable, Dict, Optional

import chacha20
import des
import rc4
import rsa
from main import (
    ALGORITHM_INFO,
    SUPPORTED_ALGORITHMS,
    CryptoWorkbench,
    OperationResult,
    decode_input,
    run_all_self_tests,
)
from tracer import build_trace

# --- Dark Charcoal + Emerald-to-Gold Theme ---
BG_ROOT = "#0B0F15"
BG_SIDEBAR = "#0E131B"
BG_TOPBAR = "#0E131B"
BG_CARD = "#141A24"
BG_CARD_ALT = "#101620"
BG_INPUT = "#0B1017"
BG_ACTIVE_CARD = "#13241F"
BG_TIP = "#18150F"

BORDER_SUBTLE = "#232D3F"
BORDER_ACTIVE_EMERALD = "#10B981"
BORDER_ACTIVE_GOLD = "#F59E0B"
BORDER_TIP = "#4A3A18"

TEXT_PRIMARY = "#F1F5F9"
TEXT_SECONDARY = "#94A3B8"
TEXT_MUTED = "#64748B"
TEXT_EMERALD = "#34D399"
TEXT_GOLD = "#FBBF24"
TEXT_CYAN = "#22D3EE"
TEXT_RED = "#F87171"

BTN_DARK_BG = "#1B2331"
BTN_DARK_HOVER = "#263247"
BTN_GOLD_BG = "#2A2212"
BTN_GOLD_BORDER = "#D99B26"

FONT_UI = "Segoe UI"
FONT_MONO = "Consolas"


def _hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    h = hex_color.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _rgb_to_hex(r: int, g: int, b: int) -> str:
    return f"#{max(0, min(255, r)):02x}{max(0, min(255, g)):02x}{max(0, min(255, b)):02x}"


def lerp_color(c1: str, c2: str, t: float) -> str:
    r1, g1, b1 = _hex_to_rgb(c1)
    r2, g2, b2 = _hex_to_rgb(c2)
    return _rgb_to_hex(
        int(r1 + (r2 - r1) * t),
        int(g1 + (g2 - g1) * t),
        int(b1 + (b2 - b1) * t),
    )


def draw_rounded_rect(
    canvas: tk.Canvas,
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    r: float = 10,
    fill: str = BG_CARD,
    outline: str = BORDER_SUBTLE,
    width: float = 1.2,
    tags: str = "",
) -> int:
    r = min(r, max(1.0, (x2 - x1) / 2), max(1.0, (y2 - y1) / 2))
    points = [
        x1 + r, y1,
        x2 - r, y1,
        x2, y1,
        x2, y1 + r,
        x2, y2 - r,
        x2, y2,
        x2 - r, y2,
        x1 + r, y2,
        x1, y2,
        x1, y2 - r,
        x1, y1 + r,
        x1, y1,
    ]
    return canvas.create_polygon(
        points,
        smooth=True,
        fill=fill,
        outline=outline,
        width=width,
        tags=tags,
    )


def draw_gradient_bar(
    canvas: tk.Canvas,
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    c1: str = BORDER_ACTIVE_EMERALD,
    c2: str = BORDER_ACTIVE_GOLD,
    steps: int = 32,
    tags: str = "",
) -> None:
    if x2 <= x1:
        return
    seg_w = (x2 - x1) / steps
    for i in range(steps):
        col = lerp_color(c1, c2, i / max(1, steps - 1))
        canvas.create_rectangle(x1 + i * seg_w, y1, x1 + (i + 1) * seg_w + 0.8, y2, fill=col, outline="", tags=tags)


class GradientButton(tk.Canvas):
    """Sleek Canvas button with Emerald-to-Gold gradient, Emerald, Gold outline, or Dark style."""

    def __init__(
        self,
        parent: tk.Widget,
        text: str,
        command: Callable[[], None],
        width: int = 180,
        height: int = 34,
        style: str = "gradient",  # "gradient" | "emerald" | "gold_outline" | "dark"
        font_size: int = 9,
    ) -> None:
        super().__init__(
            parent,
            width=width,
            height=height,
            bg=parent.cget("bg"),
            highlightthickness=0,
            bd=0,
            cursor="hand2",
        )
        self._text = text
        self._command = command
        self._btn_w = width
        self._btn_h = height
        self._style = style
        self._font_size = font_size
        self._hover = False
        self._enabled = True

        self.bind("<Enter>", lambda _e: self._set_hover(True))
        self.bind("<Leave>", lambda _e: self._set_hover(False))
        self.bind("<Button-1>", self._on_click)
        self._redraw()

    def _set_hover(self, state: bool) -> None:
        self._hover = state
        self._redraw()

    def configure_text(self, text: str) -> None:
        self._text = text
        self._redraw()

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = enabled
        self.configure(cursor="hand2" if enabled else "arrow")
        self._redraw()

    def _on_click(self, _e: tk.Event) -> None:
        if self._enabled and self._command:
            self._command()

    def _redraw(self) -> None:
        self.delete("all")
        w, h = self._btn_w, self._btn_h
        if not self._enabled:
            draw_rounded_rect(self, 1, 1, w - 1, h - 1, r=8, fill="#171E2A", outline=BORDER_SUBTLE, width=1)
            self.create_text(w / 2, h / 2, text=self._text, fill=TEXT_MUTED, font=(FONT_UI, self._font_size, "bold"))
            return

        if self._style == "gradient":
            c1 = "#14CC8F" if self._hover else BORDER_ACTIVE_EMERALD
            c2 = TEXT_GOLD if self._hover else "#D99B26"
            pad = 2
            self.create_oval(pad, pad, pad + 14, h - pad, fill=c1, outline="")
            self.create_oval(w - pad - 14, pad, w - pad, h - pad, fill=c2, outline="")
            draw_gradient_bar(self, pad + 7, pad, w - pad - 7, h - pad, c1, c2, steps=28)
            self.create_text(w / 2, h / 2, text=self._text, fill="#07130F", font=(FONT_UI, self._font_size, "bold"))
        elif self._style == "emerald":
            fill = "#169B6E" if self._hover else "#0F7452"
            draw_rounded_rect(self, 1, 1, w - 1, h - 1, r=8, fill=fill, outline=TEXT_EMERALD, width=1.2)
            self.create_text(w / 2, h / 2, text=self._text, fill=TEXT_PRIMARY, font=(FONT_UI, self._font_size, "bold"))
        elif self._style == "gold_outline":
            fill = "#3A2E14" if self._hover else BTN_GOLD_BG
            border = TEXT_GOLD if self._hover else BTN_GOLD_BORDER
            draw_rounded_rect(self, 1, 1, w - 1, h - 1, r=8, fill=fill, outline=border, width=1.4)
            self.create_text(w / 2, h / 2, text=self._text, fill=TEXT_GOLD, font=(FONT_UI, self._font_size, "bold"))
        else:
            fill = BTN_DARK_HOVER if self._hover else BTN_DARK_BG
            border = "#3E4E68" if self._hover else BORDER_SUBTLE
            draw_rounded_rect(self, 1, 1, w - 1, h - 1, r=8, fill=fill, outline=border, width=1.2)
            self.create_text(w / 2, h / 2, text=self._text, fill=TEXT_PRIMARY, font=(FONT_UI, self._font_size, "bold"))


class CryptoToolApp:
    """Guided Cryptographic Workbench combining the Emerald-Gold UI with Top Step-Playback Controls."""

    def __init__(self, root: tk.Tk, workbench: CryptoWorkbench) -> None:
        self.root = root
        self.workbench = workbench

        self.root.title("CryptoTool Suite v1.5.0 — Guided Cryptographic Workbench")
        self.root.geometry("1340x830")
        self.root.minsize(1120, 720)
        self.root.configure(bg=BG_ROOT)

        self._configure_ttk_styles()

        # --- Application State ---
        self.active_view = "wizard"  # "wizard" | "keygen" | "benchmarks" | "settings"
        self.active_alg = "RSA"
        self.step_by_alg: Dict[str, int] = {a: 2 if a == "RSA" else 1 for a in SUPPORTED_ALGORITHMS}

        self.alg_state: Dict[str, Dict[str, Any]] = {
            "DES": {
                "mode": "Encrypt",
                "key": "133457799BBCDFF1",
                "cipher_mode": "CBC",
                "padding": "PKCS7",
                "iv": "0102030405060708",
                "input_encoding": "UTF-8 Text",
                "output_encoding": "Hex",
                "input_text": "Hello CryptoTool DES!",
                "result": None,
            },
            "SHA-1": {
                "mode": "Hash",
                "output_encoding": "Hex",
                "expected_hash": "",
                "input_encoding": "UTF-8 Text",
                "input_text": "abc",
                "result": None,
            },
            "RSA": {
                "mode": "Encrypt",
                "key_size": 2048,
                "padding": "OAEP (SHA-256)",
                "key_format": "PEM",
                "public_key": "",
                "private_key": "",
                "input_encoding": "UTF-8 Text",
                "output_encoding": "Hex",
                "input_text": "Confidential message protected by RSA-OAEP!",
                "result": None,
            },
            "RC4": {
                "mode": "Encrypt",
                "key": "SecretKey123",
                "key_is_hex": False,
                "drop_n": 0,
                "input_encoding": "UTF-8 Text",
                "output_encoding": "Hex",
                "input_text": "Attack at dawn",
                "result": None,
            },
            "ChaCha20": {
                "mode": "Encrypt",
                "key": chacha20.generate_key().hex(),
                "nonce": chacha20.generate_nonce().hex(),
                "counter": 1,
                "input_encoding": "UTF-8 Text",
                "output_encoding": "Hex",
                "input_text": "RFC 8439 ChaCha20 Stream Cipher Demo",
                "result": None,
            },
        }

        self.settings: Dict[str, Any] = {
            "animations_enabled": True,
            "auto_advance_after_run": True,
        }

        # Playback & Animation State
        self.auto_running = False
        self.delay_ms = tk.IntVar(value=650)
        self._auto_after_id: Optional[str] = None

        self._rsa_generating = False
        self._benchmark_running = False
        self._closing = False
        self._benchmark_results: list[dict[str, Any]] = []
        self._status_message = ""
        self._status_is_error = False

        self._anim_phase = 0.0
        self._anim_pct = float(self.step_by_alg[self.active_alg] * 20)
        self._target_pct = self._anim_pct
        self._flow_boost_frames = 0
        self._bench_anim_progress = 1.0
        self._anim_after_id: Optional[str] = None

        self._pbar_canvas: Optional[tk.Canvas] = None
        self._pbar_pct_lbl: Optional[tk.Label] = None
        self._flow_canvas: Optional[tk.Canvas] = None
        self._stepper_anim_meta: Optional[tuple[list[float], float, int]] = None
        self._bench_bars: list[tuple[tk.Canvas, float]] = []

        self._build_layout()
        self._render_all()
        self._generate_rsa_keypair_async(initial_silent=True)
        self._start_animation_loop()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _configure_ttk_styles(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(
            "Dark.TCombobox",
            fieldbackground=BG_INPUT,
            background=BTN_DARK_BG,
            foreground=TEXT_PRIMARY,
            bordercolor=BORDER_SUBTLE,
            arrowcolor=TEXT_EMERALD,
            lightcolor=BORDER_SUBTLE,
            darkcolor=BORDER_SUBTLE,
            selectbackground=BG_ACTIVE_CARD,
            selectforeground=TEXT_PRIMARY,
        )
        style.map(
            "Dark.TCombobox",
            fieldbackground=[("readonly", BG_INPUT)],
            foreground=[("readonly", TEXT_PRIMARY)],
            background=[("readonly", BTN_DARK_BG)],
        )
        self.root.option_add("*TCombobox*Listbox.background", BG_CARD)
        self.root.option_add("*TCombobox*Listbox.foreground", TEXT_PRIMARY)
        self.root.option_add("*TCombobox*Listbox.selectBackground", BORDER_ACTIVE_EMERALD)
        self.root.option_add("*TCombobox*Listbox.selectForeground", "#07130F")

    # ------------------------------------------------------------------
    # Skeleton: Left Sidebar + Top Step-Playback Bar + Clean Workspace
    # ------------------------------------------------------------------
    def _build_layout(self) -> None:
        self.sidebar = tk.Frame(self.root, width=238, bg=BG_SIDEBAR, highlightthickness=1, highlightbackground=BORDER_SUBTLE)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        self.right_shell = tk.Frame(self.root, bg=BG_ROOT)
        self.right_shell.pack(side="right", fill="both", expand=True)

        # Top Step-by-Step Control Bar (inspired by the Tracer toolbar!)
        self.topbar = tk.Frame(self.right_shell, height=56, bg=BG_TOPBAR, highlightthickness=1, highlightbackground=BORDER_SUBTLE)
        self.topbar.pack(side="top", fill="x")
        self.topbar.pack_propagate(False)

        # Bottom Status Bar
        self.statusbar = tk.Frame(self.right_shell, height=30, bg=BG_TOPBAR, highlightthickness=1, highlightbackground=BORDER_SUBTLE)
        self.statusbar.pack(side="bottom", fill="x")
        self.statusbar.pack_propagate(False)

        # Workspace
        self.workspace = tk.Frame(self.right_shell, bg=BG_ROOT)
        self.workspace.pack(side="top", fill="both", expand=True)

        self._build_sidebar_skeleton()
        self._build_topbar_playback_controls()
        self._build_statusbar_skeleton()

    def _build_sidebar_skeleton(self) -> None:
        self.brand_canvas = tk.Canvas(self.sidebar, width=222, height=74, bg=BG_SIDEBAR, highlightthickness=0)
        self.brand_canvas.pack(fill="x", padx=8, pady=(12, 8))
        self._draw_brand_logo()

        tk.Label(self.sidebar, text="ALGORITHMS", bg=BG_SIDEBAR, fg=TEXT_MUTED, font=(FONT_UI, 8, "bold"), anchor="w").pack(fill="x", padx=18, pady=(4, 6))

        self.sidebar_alg_canvases: Dict[str, tk.Canvas] = {}
        for alg in SUPPORTED_ALGORITHMS:
            c = tk.Canvas(self.sidebar, width=214, height=56, bg=BG_SIDEBAR, highlightthickness=0, cursor="hand2")
            c.pack(fill="x", padx=12, pady=3)
            c.bind("<Button-1>", lambda _e, a=alg: self.select_algorithm(a))
            self.sidebar_alg_canvases[alg] = c

        tk.Frame(self.sidebar, height=1, bg=BORDER_SUBTLE).pack(fill="x", padx=14, pady=12)
        tk.Label(self.sidebar, text="UTILITIES", bg=BG_SIDEBAR, fg=TEXT_MUTED, font=(FONT_UI, 8, "bold"), anchor="w").pack(fill="x", padx=18, pady=(0, 6))

        self.util_buttons: Dict[str, tk.Canvas] = {}
        self._util_meta = {
            "keygen": ("🔑", "Key Generator"),
            "benchmarks": ("⚡", "Benchmarks"),
            "settings": ("⚙", "Settings"),
        }
        for key in ("keygen", "benchmarks", "settings"):
            c = tk.Canvas(self.sidebar, width=214, height=34, bg=BG_SIDEBAR, highlightthickness=0, cursor="hand2")
            c.pack(fill="x", padx=12, pady=2)
            c.bind("<Button-1>", lambda _e, v=key: self.switch_view(v))
            c.bind("<Enter>", lambda _e, k=key: self._draw_util_item(k, hover=True))
            c.bind("<Leave>", lambda _e, k=key: self._draw_util_item(k, hover=False))
            self.util_buttons[key] = c

        footer = tk.Frame(self.sidebar, bg=BG_SIDEBAR)
        footer.pack(side="bottom", fill="x", padx=16, pady=14)
        tk.Frame(footer, height=1, bg=BORDER_SUBTLE).pack(fill="x", pady=(0, 10))
        tk.Label(footer, text="STATUS", bg=BG_SIDEBAR, fg=TEXT_MUTED, font=(FONT_UI, 8, "bold"), anchor="w").pack(fill="x")
        self.sidebar_status_lbl = tk.Label(footer, text="● Connected | RSA Active", bg=BG_SIDEBAR, fg=TEXT_EMERALD, font=(FONT_UI, 9), anchor="w")
        self.sidebar_status_lbl.pack(fill="x", pady=(4, 0))

    def _draw_brand_logo(self) -> None:
        c = self.brand_canvas
        c.delete("all")
        shield_glow = [14, 17, 34, 7, 54, 17, 54, 37, 34, 57, 14, 37]
        c.create_polygon(shield_glow, fill="", outline="#153E31", width=2.0, tags="brand_glow")
        shield = [16, 18, 34, 10, 52, 18, 52, 36, 34, 54, 16, 36]
        c.create_polygon(shield, fill="#112A22", outline=BORDER_ACTIVE_EMERALD, width=2.2)
        c.create_oval(27, 22, 37, 32, outline=TEXT_GOLD, width=2.2)
        c.create_line(34, 32, 34, 43, fill=TEXT_GOLD, width=2.2)
        c.create_line(34, 39, 39, 39, fill=TEXT_GOLD, width=2.0)
        c.create_line(34, 43, 38, 43, fill=TEXT_GOLD, width=2.0)

        c.create_text(64, 24, text="CryptoTool", fill=TEXT_PRIMARY, font=(FONT_UI, 14, "bold"), anchor="w")
        c.create_text(64, 46, text="Suite", fill=TEXT_EMERALD, font=(FONT_UI, 13, "bold"), anchor="w")

    def _build_topbar_playback_controls(self) -> None:
        left = tk.Frame(self.topbar, bg=BG_TOPBAR)
        left.pack(side="left", padx=16, pady=10)

        self.btn_run_auto = GradientButton(left, "▶ Run Auto", self.toggle_run_auto, width=108, height=34, style="gradient", font_size=9)
        self.btn_run_auto.pack(side="left", padx=(0, 6))

        GradientButton(left, "◀ Prev Step", self.prev_step, width=96, height=34, style="dark", font_size=9).pack(side="left", padx=4)
        GradientButton(left, "Next Step ▶", self.next_step, width=102, height=34, style="emerald", font_size=9).pack(side="left", padx=4)
        GradientButton(left, "⚡ Run Instant", self.run_instant, width=110, height=34, style="gold_outline", font_size=9).pack(side="left", padx=4)
        GradientButton(left, "Reset", self.reset_wizard, width=72, height=34, style="dark", font_size=9).pack(side="left", padx=4)

        # Delay (ms) slider
        delay_box = tk.Frame(self.topbar, bg=BG_TOPBAR)
        delay_box.pack(side="left", padx=14)
        tk.Label(delay_box, text="Delay (ms):", bg=BG_TOPBAR, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold")).pack(side="left", padx=(0, 4))
        self.delay_val_lbl = tk.Label(delay_box, text=str(self.delay_ms.get()), bg=BG_TOPBAR, fg=TEXT_GOLD, font=(FONT_MONO, 9, "bold"), width=4)
        self.delay_val_lbl.pack(side="left")
        tk.Scale(
            delay_box,
            from_=200,
            to=1500,
            orient="horizontal",
            variable=self.delay_ms,
            showvalue=False,
            bg=BG_TOPBAR,
            fg=BORDER_ACTIVE_EMERALD,
            troughcolor=BG_INPUT,
            activebackground=BORDER_ACTIVE_GOLD,
            highlightthickness=0,
            bd=0,
            length=110,
            command=lambda v: self.delay_val_lbl.configure(text=str(int(float(v)))),
        ).pack(side="left", padx=(4, 0))

        # Right side utilities in topbar
        right = tk.Frame(self.topbar, bg=BG_TOPBAR)
        right.pack(side="right", padx=16)
        GradientButton(right, "🔍 Round Trace", self._open_round_trace_modal, width=116, height=32, style="dark", font_size=9).pack(side="right", padx=(6, 0))
        GradientButton(right, "Compare All", lambda: self.switch_view("benchmarks"), width=102, height=32, style="gold_outline", font_size=9).pack(side="right")

    def _build_statusbar_skeleton(self) -> None:
        self.status_left = tk.Label(
            self.statusbar,
            text="● Status: Ready",
            bg=BG_TOPBAR,
            fg=TEXT_SECONDARY,
            font=(FONT_UI, 9),
            anchor="w",
        )
        self.status_left.pack(side="left", padx=16)

        tk.Label(self.statusbar, text="v1.5.0 • Pure Python", bg=BG_TOPBAR, fg=TEXT_MUTED, font=(FONT_UI, 9, "bold"), anchor="e").pack(side="right", padx=16)

    # ------------------------------------------------------------------
    # Navigation & Step-by-Step Playback
    # ------------------------------------------------------------------
    def select_algorithm(self, alg: str) -> None:
        self.stop_auto()
        self.active_alg = alg
        self.active_view = "wizard"
        self._status_message = ""
        self._render_all()

    def switch_view(self, view: str) -> None:
        self.stop_auto()
        self.active_view = view
        self._status_message = ""
        self._render_all()

    def go_to_step(self, step: int) -> None:
        step = max(1, min(5, step))
        self.active_view = "wizard"
        self.step_by_alg[self.active_alg] = step
        self._status_message = ""
        self._render_all()

    def next_step(self) -> None:
        if self.active_view != "wizard":
            self.switch_view("wizard")
            return
        cur = self.step_by_alg[self.active_alg]
        if cur == 4:
            self._execute_current_operation(advance_to_5=True)
        elif cur < 5:
            self.go_to_step(cur + 1)
        else:
            self.stop_auto()

    def prev_step(self) -> None:
        self.stop_auto()
        if self.active_view != "wizard":
            self.switch_view("wizard")
            return
        cur = self.step_by_alg[self.active_alg]
        if cur > 1:
            self.go_to_step(cur - 1)

    def reset_wizard(self) -> None:
        self.stop_auto()
        self.alg_state[self.active_alg]["result"] = None
        self.go_to_step(1)

    def run_instant(self) -> None:
        self.stop_auto()
        self.active_view = "wizard"
        self._execute_current_operation(advance_to_5=True)

    def toggle_run_auto(self) -> None:
        if self.auto_running:
            self.stop_auto()
            return
        self.active_view = "wizard"
        self.step_by_alg[self.active_alg] = 1
        self.auto_running = True
        self.btn_run_auto.configure_text("⏸ Pause")
        self._render_all()
        self._schedule_auto_tick()

    def stop_auto(self) -> None:
        self.auto_running = False
        if self._auto_after_id is not None:
            try:
                self.root.after_cancel(self._auto_after_id)
            except tk.TclError:
                pass
            self._auto_after_id = None
        if hasattr(self, "btn_run_auto"):
            self.btn_run_auto.configure_text("▶ Run Auto")

    def _schedule_auto_tick(self) -> None:
        if not self.auto_running:
            return
        self._auto_after_id = self.root.after(max(180, self.delay_ms.get()), self._on_auto_step)

    def _on_auto_step(self) -> None:
        self._auto_after_id = None
        if not self.auto_running:
            return
        cur = self.step_by_alg[self.active_alg]
        if cur < 4:
            self.go_to_step(cur + 1)
            self._schedule_auto_tick()
        elif cur == 4:
            ok = self._execute_current_operation(advance_to_5=True)
            self.stop_auto()
            if not ok:
                self._render_all()
        else:
            self.stop_auto()

    # ------------------------------------------------------------------
    # Rendering
    # ------------------------------------------------------------------
    def _render_all(self) -> None:
        self._redraw_sidebar()
        self._update_statusbar()

        self._pbar_canvas = None
        self._pbar_pct_lbl = None
        self._flow_canvas = None
        self._stepper_anim_meta = None
        self._bench_bars = []
        self._target_pct = float(self.step_by_alg[self.active_alg] * 20)
        if not self.settings.get("animations_enabled", True):
            self._anim_pct = self._target_pct

        for child in self.workspace.winfo_children():
            child.destroy()

        if self.active_view == "wizard":
            self._render_wizard_workspace()
        elif self.active_view == "keygen":
            self._render_keygen_utility()
        elif self.active_view == "benchmarks":
            self._render_benchmarks_utility()
        elif self.active_view == "settings":
            self._render_settings_utility()

    def _redraw_sidebar(self) -> None:
        for alg, c in self.sidebar_alg_canvases.items():
            c.delete("all")
            w, h = 214, 56
            is_active = self.active_view == "wizard" and alg == self.active_alg
            info = ALGORITHM_INFO[alg]
            step = self.step_by_alg[alg]
            done = self.alg_state[alg]["result"] is not None

            if is_active:
                draw_rounded_rect(c, 2, 2, w - 2, h - 2, r=10, fill=BG_ACTIVE_CARD, outline=BORDER_ACTIVE_GOLD, width=1.8)
                draw_rounded_rect(c, 3, 3, w - 3, h - 3, r=9, fill="", outline=BORDER_ACTIVE_EMERALD, width=1.0)
                c.create_oval(14, 15, 24, 25, fill=TEXT_EMERALD, outline="")
                c.create_text(32, 19, text=alg, fill=TEXT_PRIMARY, font=(FONT_UI, 10, "bold"), anchor="w")
                c.create_text(32, 34, text=info["category"], fill=TEXT_SECONDARY, font=(FONT_UI, 8), anchor="w")
                c.create_text(32, 47, text=f"Step {step}/5" + (" • ✓" if done else ""), fill=TEXT_EMERALD, font=(FONT_UI, 8, "bold"), anchor="w")
            else:
                draw_rounded_rect(c, 2, 4, w - 2, h - 4, r=9, fill=BG_SIDEBAR, outline="", width=0)
                dot_col = TEXT_EMERALD if done else "#475569"
                c.create_oval(15, 19, 23, 27, fill=dot_col if done else "", outline=dot_col, width=1.4)
                c.create_text(32, 21, text=alg, fill=TEXT_PRIMARY, font=(FONT_UI, 10, "bold"), anchor="w")
                c.create_text(32, 38, text=info["category"], fill=TEXT_MUTED, font=(FONT_UI, 8), anchor="w")

        for k in self.util_buttons:
            self._draw_util_item(k, hover=False)

        self.sidebar_status_lbl.configure(
            text=f"● Connected | {self.active_alg} Wizard" if self.active_view == "wizard" else f"● Connected | {self.active_view.title()}"
        )

    def _draw_util_item(self, key: str, hover: bool = False) -> None:
        c = self.util_buttons[key]
        c.delete("all")
        icon, label = self._util_meta[key]
        is_active = self.active_view == key
        w, h = 214, 34
        if is_active:
            draw_rounded_rect(c, 2, 2, w - 2, h - 2, r=8, fill=BG_ACTIVE_CARD, outline=BORDER_ACTIVE_EMERALD, width=1.4)
        elif hover:
            draw_rounded_rect(c, 2, 2, w - 2, h - 2, r=8, fill=BG_CARD, outline=BORDER_SUBTLE, width=1)
        c.create_text(16, h / 2, text=icon, fill=TEXT_GOLD if is_active else TEXT_SECONDARY, font=(FONT_UI, 10), anchor="w")
        c.create_text(
            40,
            h / 2,
            text=label,
            fill=TEXT_PRIMARY if (is_active or hover) else TEXT_SECONDARY,
            font=(FONT_UI, 10, "bold" if is_active else "normal"),
            anchor="w",
        )

    def _update_statusbar(self) -> None:
        step = self.step_by_alg[self.active_alg]
        phases = {
            1: "Algorithm & Mode",
            2: "Key & Parameters",
            3: "Input Data",
            4: "Execution",
            5: "Output & Export",
        }
        auto_tag = "  |  ▶ AUTO-PLAYING" if self.auto_running else ""
        self.status_left.configure(
            text=(
                f"● Step {step} of 5 ({phases[step]})  |  Active: {self.active_alg} ({self.alg_state[self.active_alg]['mode']})"
                f"  |  Supported: DES, SHA-1, RSA, RC4, ChaCha20{auto_tag}"
            )
        )

    # ------------------------------------------------------------------
    # Wizard Workspace (Header + 5-Step Stepper + Spacious 2-Column Body)
    # ------------------------------------------------------------------
    def _wizard_titles(self) -> tuple[str, str, str]:
        alg = self.active_alg
        mode = self.alg_state[alg]["mode"]
        if alg == "SHA-1":
            op_noun = "Verification" if mode == "Verify" else "Hashing"
            return (
                f"SHA-1 {op_noun} Wizard",
                "Step through digest options, input data, and compute a verified 160-bit SHA-1 hash",
                "Hashing",
            )
        op_noun = "Encryption" if mode == "Encrypt" else "Decryption"
        return (
            f"{alg} {op_noun} Wizard",
            f"Configure keys, enter data, and step through {alg} {op_noun.lower()} — manually or with Run Auto",
            op_noun,
        )

    def _render_wizard_workspace(self) -> None:
        alg = self.active_alg
        step = self.step_by_alg[alg]
        title, subtitle, op_noun = self._wizard_titles()

        header_frame = tk.Frame(self.workspace, bg=BG_ROOT)
        header_frame.pack(fill="x", padx=24, pady=(14, 6))

        tk.Label(header_frame, text=title, bg=BG_ROOT, fg=TEXT_PRIMARY, font=(FONT_UI, 18, "bold"), anchor="w").pack(fill="x")
        tk.Label(header_frame, text=subtitle, bg=BG_ROOT, fg=TEXT_SECONDARY, font=(FONT_UI, 10), anchor="w").pack(fill="x", pady=(2, 10))

        self.stepper_canvas = tk.Canvas(header_frame, height=84, bg=BG_ROOT, highlightthickness=0)
        self.stepper_canvas.pack(fill="x")
        self.stepper_canvas.bind("<Configure>", lambda _e: self._draw_horizontal_stepper(step, op_noun))
        self.root.after(10, lambda: self._draw_horizontal_stepper(step, op_noun))

        # Clean, spacious 2-Column Body (Main Step Card | Live Status & Flow Preview)
        body = tk.Frame(self.workspace, bg=BG_ROOT)
        body.pack(fill="both", expand=True, padx=24, pady=(6, 16))
        body.grid_columnconfigure(0, weight=1)
        body.grid_columnconfigure(1, minsize=315, weight=0)
        body.grid_rowconfigure(0, weight=1)

        self._build_center_step_card(body, alg, step)
        self._build_right_preview_column(body, alg, step)

    def _draw_horizontal_stepper(self, current_step: int, op_noun: str) -> None:
        c = self.stepper_canvas
        if not c.winfo_exists():
            return
        c.delete("all")
        w = max(720, c.winfo_width())
        pad_x = 90
        xs = [pad_x + i * ((w - 2 * pad_x) / 4) for i in range(5)]
        cy = 24

        step2_sub = "Options & Encoding" if self.active_alg == "SHA-1" else "Key & Parameters"
        labels = [
            ("Step 1", "Algorithm & Mode"),
            ("Step 2", step2_sub),
            ("Step 3", "Input Data"),
            ("Step 4", f"Run {op_noun}"),
            ("Step 5", "Output & Export"),
        ]

        for i in range(4):
            x1, x2 = xs[i] + 20, xs[i + 1] - 20
            if i + 1 < current_step:
                c.create_line(x1, cy, x2, cy, fill=BORDER_ACTIVE_EMERALD, width=3)
                c.create_polygon(x2 - 8, cy - 5, x2, cy, x2 - 8, cy + 5, fill=BORDER_ACTIVE_EMERALD)
            elif i + 1 == current_step - 1:
                draw_gradient_bar(c, x1, cy - 1.5, x2 - 6, cy + 1.5, BORDER_ACTIVE_EMERALD, BORDER_ACTIVE_GOLD, steps=20)
                c.create_polygon(x2 - 8, cy - 5, x2, cy, x2 - 8, cy + 5, fill=BORDER_ACTIVE_GOLD)
            else:
                c.create_line(x1, cy, x2, cy, fill="#2A3446", width=2)

        for idx, (x, (s_title, s_sub)) in enumerate(zip(xs, labels), start=1):
            tag = f"step_node_{idx}"
            if idx < current_step:
                c.create_oval(x - 16, cy - 16, x + 16, cy + 16, fill="#10382B", outline=BORDER_ACTIVE_EMERALD, width=2, tags=tag)
                c.create_text(x, cy, text="✓", fill=TEXT_EMERALD, font=(FONT_UI, 12, "bold"), tags=tag)
            elif idx == current_step:
                c.create_oval(x - 22, cy - 22, x + 22, cy + 22, fill="", outline="#3B492A", width=2, tags=(tag, "anim_pulse_ring"))
                c.create_oval(x - 17, cy - 17, x + 17, cy + 17, fill="#172A22", outline=BORDER_ACTIVE_GOLD, width=2.2, tags=tag)
                c.create_text(x + 1, cy, text="▶", fill=TEXT_EMERALD, font=(FONT_UI, 10, "bold"), tags=tag)
            else:
                c.create_oval(x - 16, cy - 16, x + 16, cy + 16, fill=BG_CARD, outline="#344156", width=1.6, tags=tag)
                c.create_text(x, cy, text=str(idx), fill=TEXT_MUTED, font=(FONT_UI, 10, "bold"), tags=tag)

            c.create_text(x, cy + 32, text=s_title, fill=TEXT_PRIMARY if idx <= current_step else TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), tags=tag)
            c.create_text(
                x,
                cy + 48,
                text=s_sub,
                fill=TEXT_EMERALD if idx < current_step else (TEXT_GOLD if idx == current_step else TEXT_MUTED),
                font=(FONT_UI, 8),
                tags=tag,
            )
            c.tag_bind(tag, "<Button-1>", lambda _e, s=idx: self.go_to_step(s))

        if current_step > 1:
            c.create_oval(0, 0, 0, 0, fill=TEXT_GOLD, outline=TEXT_EMERALD, width=1.2, tags="anim_stepper_dot")
        self._stepper_anim_meta = (xs, float(cy), current_step)

    # ------------------------------------------------------------------
    # Main Step Card (Left/Center Spacious Column)
    # ------------------------------------------------------------------
    def _build_center_step_card(self, parent: tk.Frame, alg: str, step: int) -> None:
        card = tk.Frame(parent, bg=BG_CARD, highlightthickness=1, highlightbackground=BORDER_ACTIVE_EMERALD)
        card.grid(row=0, column=0, sticky="nsew", padx=(0, 14))

        step_titles = {
            1: f"STEP 1: Select {alg} Mode & Specifications",
            2: "STEP 2: Configure Hash Encoding & Verification" if alg == "SHA-1" else f"STEP 2: Configure {alg} Keys & Parameters",
            3: "STEP 3: Enter Message Data" if alg == "SHA-1" else ("STEP 3: Enter Plaintext Data" if self.alg_state[alg]["mode"] == "Encrypt" else "STEP 3: Enter Ciphertext Data"),
            4: f"STEP 4: Review & Run {alg}",
            5: "STEP 5: Output & Export",
        }

        tk.Label(card, text=step_titles[step], bg=BG_CARD, fg=TEXT_PRIMARY, font=(FONT_UI, 13, "bold"), anchor="w").pack(fill="x", padx=22, pady=(18, 12))

        inner = tk.Frame(card, bg=BG_CARD)
        inner.pack(fill="both", expand=True, padx=22)

        if step == 1:
            self._render_step1(inner, alg)
        elif step == 2:
            self._render_step2(inner, alg)
        elif step == 3:
            self._render_step3(inner, alg)
        elif step == 4:
            self._render_step4(inner, alg)
        elif step == 5:
            self._render_step5(inner, alg)

        if self._status_message:
            tk.Label(
                card,
                text=self._status_message,
                bg=BG_CARD,
                fg=TEXT_RED if self._status_is_error else TEXT_EMERALD,
                font=(FONT_UI, 9, "bold"),
                anchor="w",
                wraplength=640,
                justify="left",
            ).pack(fill="x", padx=22, pady=(6, 4))

        self._build_step_footer(card, alg, step)

    def _build_step_footer(self, card: tk.Frame, alg: str, step: int) -> None:
        footer = tk.Frame(card, bg=BG_CARD)
        footer.pack(side="bottom", fill="x", padx=22, pady=(8, 18))

        if step > 1:
            GradientButton(footer, f"← Back to Step {step - 1}", lambda: self.go_to_step(step - 1), width=155, height=38, style="dark").pack(side="left")

        if step < 5:
            next_labels = {
                1: "Continue to Step 2: Parameters →",
                2: "Continue to Step 3: Input Data →",
                3: "Continue to Step 4: Review & Run →",
            }
            if step == 4:
                btn_txt = f"Execute {alg} {self.alg_state[alg]['mode']} Now →"
                cmd = lambda: self._execute_current_operation(advance_to_5=True)
            else:
                btn_txt = next_labels[step]
                cmd = lambda: self.go_to_step(step + 1)

            GradientButton(footer, btn_txt, cmd, width=255, height=38, style="gradient").pack(side="right")
        else:
            GradientButton(footer, "Start New Operation", lambda: self.go_to_step(2), width=190, height=38, style="gradient").pack(side="right")

    def _render_mode_selector(self, parent: tk.Frame, alg: str) -> None:
        row = tk.Frame(parent, bg=BG_CARD)
        row.pack(fill="x", pady=(0, 12))
        tk.Label(row, text="Operation Mode", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 10, "bold")).pack(side="left", padx=(0, 14))

        options = ("Hash", "Verify") if alg == "SHA-1" else ("Encrypt", "Decrypt")
        current = self.alg_state[alg]["mode"]
        for opt in options:
            active = current == opt
            icon = "🔒" if opt == "Encrypt" else ("🔓" if opt == "Decrypt" else ("#" if opt == "Hash" else "✓"))
            tk.Button(
                row,
                text=f" {icon}  {opt} ",
                bg="#133A2C" if active else BTN_DARK_BG,
                fg=TEXT_EMERALD if active else TEXT_SECONDARY,
                activebackground="#174736",
                activeforeground=TEXT_PRIMARY,
                relief="flat",
                highlightthickness=1,
                highlightbackground=BORDER_ACTIVE_EMERALD if active else BORDER_SUBTLE,
                font=(FONT_UI, 10, "bold" if active else "normal"),
                cursor="hand2",
                padx=14,
                pady=5,
                command=lambda o=opt: self._set_mode(alg, o),
            ).pack(side="left", padx=4)

    def _set_mode(self, alg: str, mode: str) -> None:
        self.alg_state[alg]["mode"] = mode
        if mode == "Decrypt" and self.alg_state[alg].get("input_encoding") == "UTF-8 Text":
            self.alg_state[alg]["input_encoding"] = "Hex"
        elif mode == "Encrypt" and self.alg_state[alg].get("input_encoding") == "Hex":
            self.alg_state[alg]["input_encoding"] = "UTF-8 Text"
        self._status_message = ""
        self._render_all()

    # --- STEP 1 ---
    def _render_step1(self, parent: tk.Frame, alg: str) -> None:
        info = ALGORITHM_INFO[alg]
        self._render_mode_selector(parent, alg)

        spec_card = tk.Frame(parent, bg=BG_INPUT, highlightthickness=1, highlightbackground=BORDER_SUBTLE)
        spec_card.pack(fill="x", pady=(4, 14))
        tk.Label(spec_card, text=f"{alg} — {info['category']}", bg=BG_INPUT, fg=TEXT_EMERALD, font=(FONT_UI, 13, "bold"), anchor="w").pack(fill="x", padx=16, pady=(14, 4))
        tk.Label(spec_card, text=info["description"], bg=BG_INPUT, fg=TEXT_PRIMARY, font=(FONT_UI, 10), anchor="w", wraplength=620, justify="left").pack(fill="x", padx=16, pady=(0, 12))

        for label, val in (("Key / Digest Spec:", info["key_spec"]), ("Architecture:", info["block_spec"]), ("Implementation:", "100% Pure Python (Standard Library Only)")):
            r = tk.Frame(spec_card, bg=BG_INPUT)
            r.pack(fill="x", padx=16, pady=3)
            tk.Label(r, text=label, bg=BG_INPUT, fg=TEXT_MUTED, font=(FONT_UI, 9, "bold"), width=18, anchor="w").pack(side="left")
            tk.Label(r, text=val, bg=BG_INPUT, fg=TEXT_SECONDARY, font=(FONT_UI, 9), anchor="w").pack(side="left")
        tk.Frame(spec_card, height=10, bg=BG_INPUT).pack()

    # --- STEP 2 ---
    def _render_step2(self, parent: tk.Frame, alg: str) -> None:
        self._render_mode_selector(parent, alg)
        st = self.alg_state[alg]
        if alg == "RSA":
            self._render_step2_rsa(parent, st)
        elif alg == "DES":
            self._render_step2_des(parent, st)
        elif alg == "RC4":
            self._render_step2_rc4(parent, st)
        elif alg == "ChaCha20":
            self._render_step2_chacha20(parent, st)
        elif alg == "SHA-1":
            self._render_step2_sha1(parent, st)

    def _render_step2_rsa(self, parent: tk.Frame, st: Dict[str, Any]) -> None:
        tk.Label(parent, text="RSA Key Size", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", pady=(0, 4))
        seg = tk.Frame(parent, bg=BG_INPUT, highlightthickness=1, highlightbackground=BORDER_SUBTLE)
        seg.pack(fill="x", pady=(0, 12))
        for bits, lbl in ((1024, "1024-bit"), (2048, "2048-bit (Recommended)"), (4096, "4096-bit")):
            active = st["key_size"] == bits
            tk.Button(
                seg,
                text=lbl,
                bg="#133A2C" if active else BG_INPUT,
                fg=TEXT_EMERALD if active else TEXT_SECONDARY,
                relief="flat",
                highlightthickness=1 if active else 0,
                highlightbackground=BORDER_ACTIVE_EMERALD,
                font=(FONT_UI, 9, "bold" if active else "normal"),
                cursor="hand2",
                pady=6,
                command=lambda b=bits: self._set_state_and_render("RSA", "key_size", b),
            ).pack(side="left", fill="x", expand=True)

        row = tk.Frame(parent, bg=BG_CARD)
        row.pack(fill="x", pady=(0, 12))
        left_p = tk.Frame(row, bg=BG_CARD)
        left_p.pack(side="left", fill="x", expand=True, padx=(0, 10))
        tk.Label(left_p, text="Padding Scheme", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", pady=(0, 4))
        pad_var = tk.StringVar(value=st["padding"])
        pad_cb = ttk.Combobox(left_p, textvariable=pad_var, values=("OAEP (SHA-256)", "OAEP (SHA-1)", "PKCS#1 v1.5", "Raw (Textbook)"), state="readonly", style="Dark.TCombobox", font=(FONT_UI, 9))
        pad_cb.pack(fill="x")
        pad_cb.bind("<<ComboboxSelected>>", lambda _e: self._set_state_and_render("RSA", "padding", pad_var.get()))

        right_f = tk.Frame(row, bg=BG_CARD, width=160)
        right_f.pack(side="right")
        tk.Label(right_f, text="Key Display Format", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", pady=(0, 4))
        fmt_var = tk.StringVar(value=st["key_format"])
        fmt_cb = ttk.Combobox(right_f, textvariable=fmt_var, values=("PEM", "Hex"), state="readonly", style="Dark.TCombobox", font=(FONT_UI, 9), width=14)
        fmt_cb.pack(fill="x")
        fmt_cb.bind("<<ComboboxSelected>>", lambda _e: self._convert_rsa_key_display(fmt_var.get()))

        is_enc = st["mode"] == "Encrypt"
        key_field = "public_key" if is_enc else "private_key"
        key_title = "Public Key (PEM / Hex)" if is_enc else "Private Key (PEM / Hex)"
        tk.Label(parent, text=key_title, bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", pady=(0, 4))

        key_txt = tk.Text(parent, height=4, bg=BG_INPUT, fg=TEXT_PRIMARY, insertbackground=TEXT_EMERALD, relief="flat", highlightthickness=1, highlightbackground=BORDER_SUBTLE, font=(FONT_MONO, 9), wrap="char")
        key_txt.pack(fill="x", pady=(0, 10))
        key_txt.insert("1.0", st[key_field])
        key_txt.bind("<KeyRelease>", lambda _e: self._save_text_field("RSA", key_field, key_txt.get("1.0", "end-1c")))

        btn_row = tk.Frame(parent, bg=BG_CARD)
        btn_row.pack(fill="x", pady=(0, 8))
        gen_btn = GradientButton(
            btn_row,
            "⏳ Generating Keypair..." if self._rsa_generating else "🔑 Generate New RSA Keypair",
            self._generate_rsa_keypair_async,
            width=235,
            height=34,
            style="gold_outline",
            font_size=9,
        )
        gen_btn.set_enabled(not self._rsa_generating)
        gen_btn.pack(side="left")

        GradientButton(btn_row, "Inspect Both Keys", self._open_rsa_key_inspector, width=155, height=34, style="dark", font_size=9).pack(side="left", padx=(10, 0))

        loaded = bool(st[key_field].strip())
        tk.Label(
            parent,
            text=f"✓ {'Public' if is_enc else 'Private'} Key Loaded • Ready for {st['mode']}ion" if loaded else f"⚠ No {'Public' if is_enc else 'Private'} Key loaded",
            bg=BG_CARD,
            fg=TEXT_EMERALD if loaded else TEXT_GOLD,
            font=(FONT_UI, 9, "bold"),
            anchor="w",
        ).pack(fill="x")

    def _convert_rsa_key_display(self, fmt: str) -> None:
        st = self.alg_state["RSA"]
        st["key_format"] = fmt
        try:
            if st["public_key"].strip():
                pub = rsa.parse_public_key(st["public_key"])
                st["public_key"] = pub.to_pem() if fmt == "PEM" else pub.to_hex()
            if st["private_key"].strip():
                priv = rsa.parse_private_key(st["private_key"])
                st["private_key"] = priv.to_pem() if fmt == "PEM" else priv.to_hex()
        except Exception:
            pass
        self._render_all()

    def _generate_rsa_keypair_async(self, initial_silent: bool = False) -> None:
        if self._rsa_generating:
            return
        self._rsa_generating = True
        bits = self.alg_state["RSA"]["key_size"]
        fmt = self.alg_state["RSA"]["key_format"]
        if not initial_silent:
            self._status_message = f"Generating {bits}-bit RSA primes..."
            self._status_is_error = False
            self._render_all()

        def worker() -> None:
            try:
                pub, priv = rsa.generate_keypair(bits=bits)
                pub_str = pub.to_pem() if fmt == "PEM" else pub.to_hex()
                priv_str = priv.to_pem() if fmt == "PEM" else priv.to_hex()
                self._safe_after(lambda: self._on_rsa_keygen_done(pub_str, priv_str, bits, initial_silent, None))
            except Exception as exc:
                self._safe_after(lambda: self._on_rsa_keygen_done("", "", bits, initial_silent, str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_rsa_keygen_done(self, pub_str: str, priv_str: str, bits: int, initial_silent: bool, err: Optional[str]) -> None:
        self._rsa_generating = False
        if err:
            self._status_message = f"Key generation failed: {err}"
            self._status_is_error = True
        else:
            self.alg_state["RSA"]["public_key"] = pub_str
            self.alg_state["RSA"]["private_key"] = priv_str
            if not initial_silent:
                self._status_message = f"Generated fresh {bits}-bit RSA keypair."
                self._status_is_error = False
        if (self.active_view == "wizard" and self.active_alg == "RSA") or self.active_view == "keygen":
            self._render_all()

    def _open_rsa_key_inspector(self) -> None:
        st = self.alg_state["RSA"]
        win = tk.Toplevel(self.root)
        win.title("RSA Keypair Inspector")
        win.geometry("680x500")
        win.configure(bg=BG_ROOT)
        for title, field in (("Public Key", "public_key"), ("Private Key", "private_key")):
            tk.Label(win, text=title, bg=BG_ROOT, fg=TEXT_EMERALD, font=(FONT_UI, 10, "bold"), anchor="w").pack(fill="x", padx=16, pady=(12, 4))
            box = tk.Text(win, height=8, bg=BG_INPUT, fg=TEXT_PRIMARY, font=(FONT_MONO, 9), relief="flat", highlightthickness=1, highlightbackground=BORDER_SUBTLE)
            box.pack(fill="x", padx=16)
            box.insert("1.0", st[field])
            box.configure(state="disabled")
        GradientButton(win, "Close", win.destroy, width=120, height=34, style="dark").pack(pady=14)

    def _render_step2_des(self, parent: tk.Frame, st: Dict[str, Any]) -> None:
        row = tk.Frame(parent, bg=BG_CARD)
        row.pack(fill="x", pady=(0, 12))
        left = tk.Frame(row, bg=BG_CARD)
        left.pack(side="left", fill="x", expand=True, padx=(0, 10))
        tk.Label(left, text="Block Cipher Mode", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", pady=(0, 4))
        mode_var = tk.StringVar(value=st["cipher_mode"])
        mode_cb = ttk.Combobox(left, textvariable=mode_var, values=("ECB", "CBC"), state="readonly", style="Dark.TCombobox")
        mode_cb.pack(fill="x")
        mode_cb.bind("<<ComboboxSelected>>", lambda _e: self._set_state_and_render("DES", "cipher_mode", mode_var.get()))

        right = tk.Frame(row, bg=BG_CARD)
        right.pack(side="right", fill="x", expand=True)
        tk.Label(right, text="Padding Scheme", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", pady=(0, 4))
        pad_var = tk.StringVar(value=st["padding"])
        pad_cb = ttk.Combobox(right, textvariable=pad_var, values=("PKCS7", "Zero", "None"), state="readonly", style="Dark.TCombobox")
        pad_cb.pack(fill="x")
        pad_cb.bind("<<ComboboxSelected>>", lambda _e: self._set_state_and_render("DES", "padding", pad_var.get()))

        tk.Label(parent, text="DES Key (8 bytes / 16 Hex chars)", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", pady=(4, 4))
        k_row = tk.Frame(parent, bg=BG_CARD)
        k_row.pack(fill="x", pady=(0, 12))
        k_var = tk.StringVar(value=st["key"])
        tk.Entry(k_row, textvariable=k_var, bg=BG_INPUT, fg=TEXT_PRIMARY, insertbackground=TEXT_EMERALD, relief="flat", highlightthickness=1, highlightbackground=BORDER_SUBTLE, font=(FONT_MONO, 10)).pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        k_var.trace_add("write", lambda *_: self._save_text_field("DES", "key", k_var.get()))
        GradientButton(k_row, "Generate 64-bit Key", lambda: self._set_state_and_render("DES", "key", des.generate_key().hex().upper()), width=165, height=34, style="gold_outline", font_size=9).pack(side="right")

        if st["cipher_mode"] == "CBC":
            tk.Label(parent, text="Initialization Vector — IV (8 bytes / 16 Hex chars)", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", pady=(4, 4))
            iv_row = tk.Frame(parent, bg=BG_CARD)
            iv_row.pack(fill="x", pady=(0, 8))
            iv_var = tk.StringVar(value=st["iv"])
            tk.Entry(iv_row, textvariable=iv_var, bg=BG_INPUT, fg=TEXT_PRIMARY, insertbackground=TEXT_EMERALD, relief="flat", highlightthickness=1, highlightbackground=BORDER_SUBTLE, font=(FONT_MONO, 10)).pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
            iv_var.trace_add("write", lambda *_: self._save_text_field("DES", "iv", iv_var.get()))
            GradientButton(iv_row, "Generate IV", lambda: self._set_state_and_render("DES", "iv", des.generate_iv().hex().upper()), width=165, height=34, style="dark", font_size=9).pack(side="right")

    def _render_step2_rc4(self, parent: tk.Frame, st: Dict[str, Any]) -> None:
        tk.Label(parent, text="RC4 Key (1–256 bytes: UTF-8 text or Hex)", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", pady=(4, 4))
        k_row = tk.Frame(parent, bg=BG_CARD)
        k_row.pack(fill="x", pady=(0, 10))
        k_var = tk.StringVar(value=st["key"])
        tk.Entry(k_row, textvariable=k_var, bg=BG_INPUT, fg=TEXT_PRIMARY, insertbackground=TEXT_EMERALD, relief="flat", highlightthickness=1, highlightbackground=BORDER_SUBTLE, font=(FONT_MONO, 10)).pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        k_var.trace_add("write", lambda *_: self._save_text_field("RC4", "key", k_var.get()))
        GradientButton(k_row, "Generate 128-bit Key", self._gen_rc4_hex_key, width=165, height=34, style="gold_outline", font_size=9).pack(side="right")

        hex_var = tk.BooleanVar(value=st["key_is_hex"])
        tk.Checkbutton(
            parent,
            text="Interpret key strictly as Hexadecimal",
            variable=hex_var,
            bg=BG_CARD,
            fg=TEXT_SECONDARY,
            selectcolor=BG_INPUT,
            activebackground=BG_CARD,
            activeforeground=TEXT_PRIMARY,
            font=(FONT_UI, 9),
            command=lambda: self._set_state_and_render("RC4", "key_is_hex", hex_var.get()),
        ).pack(anchor="w", pady=(0, 12))

        tk.Label(parent, text="RC4-drop[N] Initial Keystream Discard", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", pady=(0, 4))
        drop_var = tk.StringVar(value=str(st["drop_n"]))
        drop_cb = ttk.Combobox(parent, textvariable=drop_var, values=("0", "256", "768", "3072"), state="readonly", style="Dark.TCombobox")
        drop_cb.pack(fill="x")
        drop_cb.bind("<<ComboboxSelected>>", lambda _e: self._set_state_and_render("RC4", "drop_n", int(drop_var.get())))

    def _gen_rc4_hex_key(self) -> None:
        self.alg_state["RC4"]["key"] = rc4.generate_key(16).hex()
        self.alg_state["RC4"]["key_is_hex"] = True
        self._render_all()

    def _render_step2_chacha20(self, parent: tk.Frame, st: Dict[str, Any]) -> None:
        tk.Label(parent, text="256-bit Key (32 bytes / 64 Hex chars)", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", pady=(2, 4))
        k_row = tk.Frame(parent, bg=BG_CARD)
        k_row.pack(fill="x", pady=(0, 10))
        k_var = tk.StringVar(value=st["key"])
        tk.Entry(k_row, textvariable=k_var, bg=BG_INPUT, fg=TEXT_PRIMARY, insertbackground=TEXT_EMERALD, relief="flat", highlightthickness=1, highlightbackground=BORDER_SUBTLE, font=(FONT_MONO, 9)).pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        k_var.trace_add("write", lambda *_: self._save_text_field("ChaCha20", "key", k_var.get()))
        GradientButton(k_row, "Generate 256-bit Key", lambda: self._set_state_and_render("ChaCha20", "key", chacha20.generate_key().hex()), width=165, height=34, style="gold_outline", font_size=9).pack(side="right")

        tk.Label(parent, text="96-bit Nonce (12 bytes / 24 Hex chars)", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", pady=(2, 4))
        n_row = tk.Frame(parent, bg=BG_CARD)
        n_row.pack(fill="x", pady=(0, 10))
        n_var = tk.StringVar(value=st["nonce"])
        tk.Entry(n_row, textvariable=n_var, bg=BG_INPUT, fg=TEXT_PRIMARY, insertbackground=TEXT_EMERALD, relief="flat", highlightthickness=1, highlightbackground=BORDER_SUBTLE, font=(FONT_MONO, 9)).pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        n_var.trace_add("write", lambda *_: self._save_text_field("ChaCha20", "nonce", n_var.get()))
        GradientButton(n_row, "Generate Nonce", lambda: self._set_state_and_render("ChaCha20", "nonce", chacha20.generate_nonce().hex()), width=165, height=34, style="dark", font_size=9).pack(side="right")

        tk.Label(parent, text="Initial 32-bit Counter (RFC 8439 default: 1)", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", pady=(2, 4))
        c_var = tk.StringVar(value=str(st["counter"]))
        tk.Entry(parent, textvariable=c_var, bg=BG_INPUT, fg=TEXT_PRIMARY, insertbackground=TEXT_EMERALD, relief="flat", highlightthickness=1, highlightbackground=BORDER_SUBTLE, font=(FONT_MONO, 10)).pack(fill="x", ipady=5)
        c_var.trace_add("write", lambda *_: self.alg_state["ChaCha20"].update({"counter": int(c_var.get())}) if c_var.get().isdigit() else None)

    def _render_step2_sha1(self, parent: tk.Frame, st: Dict[str, Any]) -> None:
        tk.Label(parent, text="Digest Output Encoding", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", pady=(4, 4))
        enc_var = tk.StringVar(value=st["output_encoding"])
        enc_cb = ttk.Combobox(parent, textvariable=enc_var, values=("Hex", "Hex (UPPER)", "Base64"), state="readonly", style="Dark.TCombobox")
        enc_cb.pack(fill="x", pady=(0, 12))
        enc_cb.bind("<<ComboboxSelected>>", lambda _e: self._set_state_and_render("SHA-1", "output_encoding", enc_var.get()))

        if st["mode"] == "Verify":
            tk.Label(parent, text="Expected SHA-1 Digest (40 Hex chars)", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", pady=(4, 4))
            exp_var = tk.StringVar(value=st["expected_hash"])
            tk.Entry(parent, textvariable=exp_var, bg=BG_INPUT, fg=TEXT_PRIMARY, insertbackground=TEXT_EMERALD, relief="flat", highlightthickness=1, highlightbackground=BORDER_SUBTLE, font=(FONT_MONO, 10)).pack(fill="x", ipady=6)
            exp_var.trace_add("write", lambda *_: self._save_text_field("SHA-1", "expected_hash", exp_var.get()))
        else:
            info_box = tk.Frame(parent, bg=BG_INPUT, highlightthickness=1, highlightbackground=BORDER_SUBTLE)
            info_box.pack(fill="x", pady=6)
            tk.Label(info_box, text="SHA-1 is a keyless 160-bit hash function. Proceed to Step 3 to enter text or load a file.", bg=BG_INPUT, fg=TEXT_SECONDARY, font=(FONT_UI, 9), wraplength=540, justify="left", anchor="w").pack(fill="x", padx=14, pady=14)

    def _set_state_and_render(self, alg: str, key: str, value: Any) -> None:
        self.alg_state[alg][key] = value
        self._render_all()

    def _save_text_field(self, alg: str, field: str, value: str) -> None:
        self.alg_state[alg][field] = value

    # --- STEP 3 ---
    def _render_step3(self, parent: tk.Frame, alg: str) -> None:
        st = self.alg_state[alg]
        top_row = tk.Frame(parent, bg=BG_CARD)
        top_row.pack(fill="x", pady=(0, 8))

        tk.Label(top_row, text="Input Encoding:", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold")).pack(side="left", padx=(0, 8))
        enc_var = tk.StringVar(value=st["input_encoding"])
        enc_cb = ttk.Combobox(top_row, textvariable=enc_var, values=("UTF-8 Text", "Hex", "Base64"), state="readonly", style="Dark.TCombobox", width=14)
        enc_cb.pack(side="left")
        enc_cb.bind("<<ComboboxSelected>>", lambda _e: self._set_state_and_render(alg, "input_encoding", enc_var.get()))

        GradientButton(top_row, "Load File...", lambda: self._load_input_file(alg), width=115, height=30, style="dark", font_size=9).pack(side="right")

        txt = tk.Text(parent, height=9, bg=BG_INPUT, fg=TEXT_PRIMARY, insertbackground=TEXT_EMERALD, relief="flat", highlightthickness=1, highlightbackground=BORDER_SUBTLE, font=(FONT_MONO, 10), wrap="word")
        txt.pack(fill="both", expand=True, pady=(0, 8))
        txt.insert("1.0", st["input_text"])

        count_lbl = tk.Label(parent, text="", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9), anchor="w")
        count_lbl.pack(fill="x")

        def refresh_counter(_e: Any = None) -> None:
            content = txt.get("1.0", "end-1c")
            st["input_text"] = content
            try:
                raw_len = len(decode_input(content, st["input_encoding"]))
                if alg == "RSA" and st["mode"] == "Encrypt":
                    max_b = rsa.max_plaintext_bytes(st["key_size"], st["padding"])
                    col = TEXT_EMERALD if raw_len <= max_b else TEXT_RED
                    count_lbl.configure(text=f"Payload size: {raw_len} / {max_b} max bytes ({st['padding']})", fg=col)
                else:
                    count_lbl.configure(text=f"Payload size: {raw_len} bytes ({st['input_encoding']})", fg=TEXT_EMERALD)
            except Exception as exc:
                count_lbl.configure(text=f"Encoding warning: {exc}", fg=TEXT_GOLD)

        txt.bind("<KeyRelease>", refresh_counter)
        refresh_counter()

    def _load_input_file(self, alg: str) -> None:
        path = filedialog.askopenfilename(title="Select Input File")
        if not path:
            return
        with open(path, "rb") as f:
            data = f.read()
        try:
            self.alg_state[alg]["input_text"] = data.decode("utf-8")
            self.alg_state[alg]["input_encoding"] = "UTF-8 Text"
        except UnicodeDecodeError:
            self.alg_state[alg]["input_text"] = data.hex()
            self.alg_state[alg]["input_encoding"] = "Hex"
        self._status_message = f"Loaded {len(data)} bytes from {os.path.basename(path)}."
        self._status_is_error = False
        self._render_all()

    # --- STEP 4 ---
    def _render_step4(self, parent: tk.Frame, alg: str) -> None:
        st = self.alg_state[alg]
        summary = tk.Frame(parent, bg=BG_INPUT, highlightthickness=1, highlightbackground=BORDER_SUBTLE)
        summary.pack(fill="x", pady=(4, 14))
        tk.Label(summary, text="Ready to Execute — Configuration Summary", bg=BG_INPUT, fg=TEXT_EMERALD, font=(FONT_UI, 11, "bold"), anchor="w").pack(fill="x", padx=16, pady=(12, 8))

        try:
            payload_len = len(decode_input(st["input_text"], st["input_encoding"]))
            payload_desc = f"{payload_len} bytes ({st['input_encoding']})"
        except Exception as exc:
            payload_desc = f"Invalid input ({exc})"

        rows = [("Algorithm:", alg), ("Operation:", st["mode"]), ("Input Payload:", payload_desc)]
        if alg == "RSA":
            rows.extend([("Padding Scheme:", st["padding"]), ("Key Size:", f"{st['key_size']}-bit")])
        elif alg == "DES":
            rows.append(("Cipher Mode:", f"DES-{st['cipher_mode']} ({st['padding']})"))
        elif alg == "RC4":
            rows.append(("Drop-N:", str(st["drop_n"])))
        elif alg == "ChaCha20":
            rows.append(("Counter:", str(st["counter"])))

        for k, v in rows:
            r = tk.Frame(summary, bg=BG_INPUT)
            r.pack(fill="x", padx=16, pady=3)
            tk.Label(r, text=k, bg=BG_INPUT, fg=TEXT_MUTED, font=(FONT_UI, 9, "bold"), width=18, anchor="w").pack(side="left")
            tk.Label(r, text=v, bg=BG_INPUT, fg=TEXT_PRIMARY, font=(FONT_UI, 9), anchor="w").pack(side="left")
        tk.Frame(summary, height=10, bg=BG_INPUT).pack()

    def _execute_current_operation(self, advance_to_5: bool = True) -> bool:
        alg = self.active_alg
        st = self.alg_state[alg]
        try:
            raw_data = decode_input(st["input_text"], st["input_encoding"])
            result = self.workbench.execute(alg, st["mode"], raw_data, st)
            st["result"] = result
            self._flow_boost_frames = 30
            self._status_message = f"{result.details} ({result.elapsed_ms:.3f} ms)"
            self._status_is_error = False
            if advance_to_5 and self.settings["auto_advance_after_run"]:
                self.go_to_step(5)
            else:
                self._render_all()
            return True
        except Exception as exc:
            self._status_message = f"Execution Error: {exc}"
            self._status_is_error = True
            self._render_all()
            return False

    # --- STEP 5 ---
    def _render_step5(self, parent: tk.Frame, alg: str) -> None:
        st = self.alg_state[alg]
        res: Optional[OperationResult] = st.get("result")
        if res is None:
            tk.Label(parent, text="No output yet — click '⚡ Run Instant' or 'Next Step ▶' to execute.", bg=BG_CARD, fg=TEXT_GOLD, font=(FONT_UI, 10, "bold")).pack(pady=40)
            return

        top_bar = tk.Frame(parent, bg=BG_CARD)
        top_bar.pack(fill="x", pady=(0, 8))

        out_opts = ("Hex", "Hex (UPPER)", "Base64") if alg == "SHA-1" else ("Hex", "Base64", "UTF-8 Text")
        if st.get("output_encoding") not in out_opts:
            st["output_encoding"] = out_opts[0]

        tk.Label(top_bar, text="Output Format:", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold")).pack(side="left", padx=(0, 8))
        out_var = tk.StringVar(value=st["output_encoding"])
        out_cb = ttk.Combobox(top_bar, textvariable=out_var, values=out_opts, state="readonly", style="Dark.TCombobox", width=14)
        out_cb.pack(side="left")
        out_cb.bind("<<ComboboxSelected>>", lambda _e: self._set_state_and_render(alg, "output_encoding", out_var.get()))

        if res.verified is not None:
            badge_col = TEXT_EMERALD if res.verified else TEXT_RED
            badge_txt = "✓ DIGEST VERIFIED MATCH" if res.verified else "✕ DIGEST MISMATCH"
            tk.Label(top_bar, text=badge_txt, bg=BG_CARD, fg=badge_col, font=(FONT_UI, 9, "bold")).pack(side="left", padx=14)

        formatted = res.format_output(st["output_encoding"])
        out_box = tk.Text(parent, height=8, bg=BG_INPUT, fg=TEXT_EMERALD, relief="flat", highlightthickness=1, highlightbackground=BORDER_ACTIVE_EMERALD, font=(FONT_MONO, 10), wrap="char")
        out_box.pack(fill="both", expand=True, pady=(0, 10))
        out_box.insert("1.0", formatted)
        out_box.configure(state="disabled")

        actions = tk.Frame(parent, bg=BG_CARD)
        actions.pack(fill="x")
        GradientButton(actions, "Copy Output", lambda: self._copy_to_clipboard(formatted), width=116, height=34, style="dark", font_size=9).pack(side="left", padx=(0, 8))
        GradientButton(actions, "Export File...", lambda: self._export_output(res), width=116, height=34, style="dark", font_size=9).pack(side="left", padx=(0, 8))
        GradientButton(actions, "🔍 Inspect Round Trace", self._open_round_trace_modal, width=165, height=34, style="dark", font_size=9).pack(side="left")

        if alg != "SHA-1" and res.mode == "Encrypt":
            GradientButton(actions, "⇄ Test Roundtrip Decrypt", lambda: self._use_output_for_decrypt(alg, res), width=190, height=34, style="gold_outline", font_size=9).pack(side="right")

    def _copy_to_clipboard(self, text: str) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self._status_message = "Copied output to clipboard."
        self._status_is_error = False
        self._render_all()

    def _export_output(self, res: OperationResult) -> None:
        path = filedialog.asksaveasfilename(title="Export Result", defaultextension=".bin")
        if not path:
            return
        with open(path, "wb") as f:
            f.write(res.output_bytes)
        self._status_message = f"Saved {len(res.output_bytes)} bytes to {os.path.basename(path)}."
        self._status_is_error = False
        self._render_all()

    def _use_output_for_decrypt(self, alg: str, res: OperationResult) -> None:
        st = self.alg_state[alg]
        st["mode"] = "Decrypt"
        st["input_encoding"] = "Hex"
        st["input_text"] = res.output_bytes.hex()
        st["output_encoding"] = "UTF-8 Text"
        self.go_to_step(3)

    # ------------------------------------------------------------------
    # Right Column: Animated Status, Flow Diagram & Contextual Tip
    # ------------------------------------------------------------------
    def _build_right_preview_column(self, parent: tk.Frame, alg: str, step: int) -> None:
        col = tk.Frame(parent, bg=BG_CARD, highlightthickness=1, highlightbackground=BORDER_SUBTLE)
        col.grid(row=0, column=1, sticky="nsew")
        col.grid_propagate(False)

        tk.Label(col, text="WIZARD STATUS & PREVIEW", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", padx=16, pady=(16, 6))

        pct = int(round(self._anim_pct))
        self._pbar_pct_lbl = tk.Label(col, text=f"{pct}% Complete", bg=BG_CARD, fg=TEXT_PRIMARY, font=(FONT_UI, 10, "bold"), anchor="w")
        self._pbar_pct_lbl.pack(fill="x", padx=16, pady=(0, 4))

        self._pbar_canvas = tk.Canvas(col, width=280, height=12, bg=BG_CARD, highlightthickness=0)
        self._pbar_canvas.pack(fill="x", padx=16, pady=(0, 12))
        self._draw_animated_pbar()

        # Summary Card
        info_card = tk.Frame(col, bg=BG_INPUT, highlightthickness=1, highlightbackground=BORDER_SUBTLE)
        info_card.pack(fill="x", padx=16, pady=(0, 12))
        st = self.alg_state[alg]
        for label, val in self._preview_bullets(alg, st, step):
            r = tk.Frame(info_card, bg=BG_INPUT)
            r.pack(fill="x", padx=12, pady=3)
            tk.Label(r, text=f"• {label}:", bg=BG_INPUT, fg=TEXT_MUTED, font=(FONT_UI, 8, "bold"), anchor="w").pack(side="left")
            tk.Label(r, text=val, bg=BG_INPUT, fg=TEXT_PRIMARY, font=(FONT_UI, 8), anchor="e").pack(side="right")

        # Animated Operation Flow Diagram
        flow_box = tk.Frame(col, bg=BG_INPUT, highlightthickness=1, highlightbackground=BORDER_SUBTLE)
        flow_box.pack(fill="x", padx=16, pady=(0, 10))
        flow_title = "SHA-1 HASHING FLOW" if alg == "SHA-1" else f"{alg} {st['mode'].upper()}ION FLOW"
        tk.Label(flow_box, text=flow_title, bg=BG_INPUT, fg=TEXT_SECONDARY, font=(FONT_UI, 9, "bold"), anchor="w").pack(fill="x", padx=12, pady=(8, 4))

        self._flow_canvas = tk.Canvas(flow_box, width=270, height=122, bg=BG_INPUT, highlightthickness=0)
        self._flow_canvas.pack(fill="x", padx=6, pady=(0, 8))
        self._draw_flow_diagram(self._flow_canvas, alg, st)

        res: Optional[OperationResult] = st.get("result")
        timing_txt = f"Measured execution: {res.elapsed_ms:.3f} ms" if res else "Estimated execution: ~1.2 ms"
        tk.Label(col, text=timing_txt, bg=BG_CARD, fg=TEXT_EMERALD if res else TEXT_SECONDARY, font=(FONT_UI, 9, "bold" if res else "normal"), anchor="w").pack(fill="x", padx=16, pady=(2, 8))

        # Amber-bordered Contextual Tip Box at bottom
        tip_box = tk.Frame(col, bg=BG_TIP, highlightthickness=1, highlightbackground=BORDER_TIP)
        tip_box.pack(side="bottom", fill="x", padx=16, pady=(0, 14))
        tk.Label(
            tip_box,
            text=self._get_contextual_tip(alg, st["mode"]),
            bg=BG_TIP,
            fg="#E4D4AF",
            font=(FONT_UI, 8),
            justify="left",
            wraplength=255,
            anchor="w",
        ).pack(fill="x", padx=10, pady=10)

    def _get_contextual_tip(self, alg: str, mode: str) -> str:
        if alg == "RSA":
            return (
                "RSA encryption uses your Public Key (PEM/Hex) and padding (OAEP recommended)."
                if mode == "Encrypt"
                else "RSA decryption requires the matching Private Key and the same padding scheme."
            )
        if alg == "DES":
            return "DES processes 64-bit blocks across 16 Feistel rounds. CBC mode requires an 8-byte IV."
        if alg == "SHA-1":
            return "SHA-1 is a keyless one-way hash producing a 160-bit (40 hex) digest."
        if alg == "RC4":
            return "RC4 mixes a 256-byte S-Box (KSA) and XORs PRGA keystream bytes with input."
        return "ChaCha20 (RFC 8439) runs 20 ARX rounds over a 4×4 matrix with a 256-bit key & 96-bit nonce."

    def _preview_bullets(self, alg: str, st: Dict[str, Any], step: int) -> list[tuple[str, str]]:
        next_map = {1: "Configure Parameters", 2: "Provide Input Data", 3: "Execute Operation", 4: "Inspect Output", 5: "Complete / Export"}
        if alg == "RSA":
            key_ok = bool(st["public_key"].strip()) if st["mode"] == "Encrypt" else bool(st["private_key"].strip())
            return [("Algorithm", f"RSA-{st['key_size']}"), ("Mode", f"{st['mode']}ion"), ("Padding", st["padding"]), ("Key Status", "Loaded" if key_ok else "Missing"), ("Next Action", next_map[step])]
        if alg == "DES":
            return [("Algorithm", f"DES-{st['cipher_mode']}"), ("Mode", f"{st['mode']}ion"), ("Padding", st["padding"]), ("Key Status", "Loaded" if st["key"].strip() else "Missing"), ("Next Action", next_map[step])]
        if alg == "SHA-1":
            return [("Algorithm", "SHA-1 (160-bit)"), ("Mode", st["mode"]), ("Output", st["output_encoding"]), ("Key Status", "Keyless Hash"), ("Next Action", next_map[step])]
        if alg == "RC4":
            return [("Algorithm", f"RC4 (drop {st['drop_n']})"), ("Mode", f"{st['mode']}ion"), ("Key Status", "Loaded" if st["key"].strip() else "Missing"), ("Next Action", next_map[step])]
        return [("Algorithm", "ChaCha20 (RFC 8439)"), ("Mode", f"{st['mode']}ion"), ("Counter", str(st["counter"])), ("Key/Nonce", "Loaded"), ("Next Action", next_map[step])]

    def _draw_flow_diagram(self, c: tk.Canvas, alg: str, st: Dict[str, Any]) -> None:
        c.delete("all")
        is_dec = st["mode"] == "Decrypt"
        if alg == "RSA":
            left_lbl = "Ciphertext (C)" if is_dec else "Plaintext (M)"
            right_lbl = "Plaintext (M)" if is_dec else "Ciphertext (C)"
            formula = "M = C^d mod n" if is_dec else ("C = M^e mod n" if "Raw" in st["padding"] else "C = Pad(M)^e mod n")
            core_lbl = "RSA Core\nEngine"
        elif alg == "SHA-1":
            left_lbl, right_lbl, formula, core_lbl = "Message (M)", "160-bit Digest", "80 Rounds (512b)", "SHA-1\nCompress"
        elif alg == "DES":
            left_lbl = "Ciphertext" if is_dec else "Plaintext"
            right_lbl = "Plaintext" if is_dec else "Ciphertext"
            formula, core_lbl = f"16 Feistel ({st['cipher_mode']})", "DES\n64-bit"
        elif alg == "RC4":
            left_lbl = "Ciphertext" if is_dec else "Plaintext"
            right_lbl = "Plaintext" if is_dec else "Ciphertext"
            formula, core_lbl = "Data XOR PRGA", "RC4\nKSA+PRGA"
        else:
            left_lbl = "Ciphertext" if is_dec else "Plaintext"
            right_lbl = "Plaintext" if is_dec else "Ciphertext"
            formula, core_lbl = "20 ARX Rounds", "ChaCha20\nCore"

        draw_rounded_rect(c, 10, 36, 86, 82, r=7, fill="#11241E", outline=BORDER_ACTIVE_EMERALD, width=1.4)
        c.create_text(48, 59, text=left_lbl, fill=TEXT_PRIMARY, font=(FONT_UI, 7, "bold"), justify="center")
        c.create_line(87, 59, 108, 59, fill=TEXT_EMERALD, width=2, arrow="last")

        draw_rounded_rect(c, 109, 30, 165, 88, r=8, fill="#1C221A", outline=BORDER_ACTIVE_GOLD, width=1.6, tags="anim_core_box")
        c.create_text(137, 59, text=core_lbl, fill=TEXT_GOLD, font=(FONT_UI, 8, "bold"), justify="center")
        c.create_line(166, 59, 187, 59, fill=TEXT_GOLD, width=2, arrow="last")

        draw_rounded_rect(c, 188, 36, 262, 82, r=7, fill="#221D12", outline=BORDER_ACTIVE_GOLD, width=1.4)
        c.create_text(225, 59, text=right_lbl, fill=TEXT_PRIMARY, font=(FONT_UI, 7, "bold"), justify="center")

        c.create_oval(88, 56, 94, 62, fill=TEXT_EMERALD, outline="#FFFFFF", width=0.6, tags="anim_pkt_1")
        c.create_oval(167, 56, 173, 62, fill=TEXT_GOLD, outline="#FFFFFF", width=0.6, tags="anim_pkt_2")
        c.create_text(137, 106, text=formula, fill=TEXT_SECONDARY, font=(FONT_MONO, 8, "bold"))

    def _draw_animated_pbar(self) -> None:
        c = self._pbar_canvas
        if c is None or not c.winfo_exists():
            return
        c.delete("all")
        draw_rounded_rect(c, 0, 1, 280, 11, r=5, fill="#1E2634", outline="")
        fill_w = max(14, int(280 * (self._anim_pct / 100.0)))
        draw_gradient_bar(c, 1, 2, fill_w, 10, BORDER_ACTIVE_EMERALD, BORDER_ACTIVE_GOLD, steps=28)
        if self.settings.get("animations_enabled", True) and fill_w > 28:
            shimmer_t = (self._anim_phase * 0.45) % 1.0
            sx = 4 + shimmer_t * (fill_w - 24)
            c.create_rectangle(sx, 2, sx + 18, 10, fill="#FFFBEB", stipple="gray50", outline="")

    # ------------------------------------------------------------------
    # Round-by-Round Trace Inspector Modal (uses tracer.py!)
    # ------------------------------------------------------------------
    def _open_round_trace_modal(self) -> None:
        alg = self.active_alg
        st = self.alg_state[alg]
        try:
            raw_data = decode_input(st["input_text"], st["input_encoding"])
            session = build_trace(alg, st["mode"], raw_data, st)
        except Exception as exc:
            messagebox.showerror("Round Trace Error", str(exc))
            return

        win = tk.Toplevel(self.root)
        win.title(f"{alg} ({st['mode']}) — Round-by-Round Execution Trace")
        win.geometry("1040x480")
        win.configure(bg=BG_ROOT)

        tk.Label(win, text=f"{alg} Internal Step Trace ({len(session.steps)} stages)", bg=BG_ROOT, fg=TEXT_EMERALD, font=(FONT_UI, 13, "bold"), anchor="w").pack(fill="x", padx=16, pady=(12, 8))

        cols = ("step", "stage", "registers", "key_param", "operation", "intermediate")
        tree = ttk.Treeview(win, columns=cols, show="headings", height=13)
        for c_id, title, w in (
            ("step", "Step", 55),
            ("stage", "Stage / Round", 125),
            ("registers", "Registers / State", 250),
            ("key_param", "Key / Param", 180),
            ("operation", "Operation", 260),
            ("intermediate", "Intermediate", 180),
        ):
            tree.heading(c_id, text=title)
            tree.column(c_id, width=w, anchor="center" if c_id == "step" else "w")
        for s in session.steps:
            tree.insert("", "end", values=(s.step_num, s.stage, s.registers, s.key_param, s.operation, s.intermediate))
        tree.pack(fill="both", expand=True, padx=16, pady=(0, 10))
        GradientButton(win, "Close", win.destroy, width=120, height=34, style="dark").pack(pady=(0, 12))

    # ------------------------------------------------------------------
    # Utility Views: Key Generator, Benchmarks, Settings
    # ------------------------------------------------------------------
    def _render_keygen_utility(self) -> None:
        wrap = tk.Frame(self.workspace, bg=BG_ROOT)
        wrap.pack(fill="both", expand=True, padx=24, pady=18)

        tk.Label(wrap, text="Cryptographic Key & Nonce Generator", bg=BG_ROOT, fg=TEXT_PRIMARY, font=(FONT_UI, 18, "bold"), anchor="w").pack(fill="x")
        tk.Label(wrap, text="Generate CSPRNG-backed keys/IVs/nonces and push them straight into any active wizard.", bg=BG_ROOT, fg=TEXT_SECONDARY, font=(FONT_UI, 10), anchor="w").pack(fill="x", pady=(2, 14))

        cards = [
            ("DES 64-bit Key (Odd Parity)", self.alg_state["DES"]["key"], lambda: self._gen_util_key("DES", "key", des.generate_key().hex().upper())),
            ("DES 64-bit CBC IV", self.alg_state["DES"]["iv"], lambda: self._gen_util_key("DES", "iv", des.generate_iv().hex().upper())),
            ("RC4 128-bit Key (Hex)", self.alg_state["RC4"]["key"], self._gen_rc4_hex_key),
            ("ChaCha20 256-bit Key", self.alg_state["ChaCha20"]["key"], lambda: self._gen_util_key("ChaCha20", "key", chacha20.generate_key().hex())),
            ("ChaCha20 96-bit Nonce", self.alg_state["ChaCha20"]["nonce"], lambda: self._gen_util_key("ChaCha20", "nonce", chacha20.generate_nonce().hex())),
        ]
        for title, val, gen_cmd in cards:
            card = tk.Frame(wrap, bg=BG_CARD, highlightthickness=1, highlightbackground=BORDER_SUBTLE)
            card.pack(fill="x", pady=5)
            tk.Label(card, text=title, bg=BG_CARD, fg=TEXT_EMERALD, font=(FONT_UI, 10, "bold"), width=26, anchor="w").pack(side="left", padx=14, pady=12)
            tk.Label(card, text=val, bg=BG_INPUT, fg=TEXT_PRIMARY, font=(FONT_MONO, 9), anchor="w", padx=10, pady=6).pack(side="left", fill="x", expand=True, padx=(0, 10))
            GradientButton(card, "Copy", lambda v=val: self._copy_to_clipboard(v), width=80, height=32, style="dark", font_size=9).pack(side="right", padx=(0, 12))
            GradientButton(card, "Regenerate", gen_cmd, width=110, height=32, style="gold_outline", font_size=9).pack(side="right", padx=(0, 8))

        rsa_card = tk.Frame(wrap, bg=BG_CARD, highlightthickness=1, highlightbackground=BORDER_ACTIVE_EMERALD)
        rsa_card.pack(fill="x", pady=(10, 0))
        tk.Label(rsa_card, text=f"RSA-{self.alg_state['RSA']['key_size']} Keypair", bg=BG_CARD, fg=TEXT_GOLD, font=(FONT_UI, 10, "bold")).pack(side="left", padx=14, pady=14)
        tk.Label(rsa_card, text="Public & Private PEM/Hex keys synced with RSA Wizard", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 9)).pack(side="left", padx=8)
        GradientButton(rsa_card, "Inspect Keys", self._open_rsa_key_inspector, width=120, height=32, style="dark", font_size=9).pack(side="right", padx=12)
        GradientButton(
            rsa_card,
            "⏳ Generating..." if self._rsa_generating else "Generate RSA Pair",
            self._generate_rsa_keypair_async,
            width=155,
            height=32,
            style="gradient",
            font_size=9,
        ).pack(side="right", padx=4)

    def _gen_util_key(self, alg: str, field: str, val: str) -> None:
        self.alg_state[alg][field] = val
        self._render_all()

    def _render_benchmarks_utility(self) -> None:
        wrap = tk.Frame(self.workspace, bg=BG_ROOT)
        wrap.pack(fill="both", expand=True, padx=24, pady=18)

        header = tk.Frame(wrap, bg=BG_ROOT)
        header.pack(fill="x", pady=(0, 12))
        left = tk.Frame(header, bg=BG_ROOT)
        left.pack(side="left")
        tk.Label(left, text="Pure-Python Algorithm Benchmarks", bg=BG_ROOT, fg=TEXT_PRIMARY, font=(FONT_UI, 18, "bold"), anchor="w").pack(fill="x")
        tk.Label(left, text="Live execution timing across DES, SHA-1, RSA-1024, RC4, and ChaCha20.", bg=BG_ROOT, fg=TEXT_SECONDARY, font=(FONT_UI, 10), anchor="w").pack(fill="x")

        btn = GradientButton(header, "⏳ Running..." if self._benchmark_running else "⚡ Run Benchmarks Now", self._run_benchmarks_async, width=195, height=38, style="gradient")
        btn.set_enabled(not self._benchmark_running)
        btn.pack(side="right")

        card = tk.Frame(wrap, bg=BG_CARD, highlightthickness=1, highlightbackground=BORDER_SUBTLE)
        card.pack(fill="both", expand=True)

        if not self._benchmark_results:
            tk.Label(card, text="Click 'Run Benchmarks Now' to measure all 5 pure-Python implementations.", bg=BG_CARD, fg=TEXT_SECONDARY, font=(FONT_UI, 11)).pack(pady=60)
            return

        max_ms = max(r["ms"] for r in self._benchmark_results) or 1.0
        self._bench_bars = []
        for row in self._benchmark_results:
            r_frame = tk.Frame(card, bg=BG_CARD)
            r_frame.pack(fill="x", padx=22, pady=12)
            tk.Label(r_frame, text=row["algorithm"], bg=BG_CARD, fg=TEXT_PRIMARY, font=(FONT_UI, 11, "bold"), width=12, anchor="w").pack(side="left")
            tk.Label(r_frame, text=row["detail"], bg=BG_CARD, fg=TEXT_MUTED, font=(FONT_UI, 9), width=16, anchor="w").pack(side="left")
            bar_c = tk.Canvas(r_frame, width=420, height=18, bg=BG_CARD, highlightthickness=0)
            bar_c.pack(side="left", fill="x", expand=True, padx=12)
            target_w = max(18, int(418 * (row["ms"] / max_ms)))
            self._bench_bars.append((bar_c, float(target_w)))
            self._draw_bench_bar(bar_c, target_w)
            tk.Label(r_frame, text=f"{row['ms']:.3f} ms", bg=BG_CARD, fg=TEXT_GOLD, font=(FONT_MONO, 10, "bold"), width=12, anchor="e").pack(side="right")

    def _draw_bench_bar(self, bar_c: tk.Canvas, target_w: float) -> None:
        if not bar_c.winfo_exists():
            return
        bar_c.delete("all")
        draw_rounded_rect(bar_c, 0, 2, 420, 16, r=6, fill=BG_INPUT, outline=BORDER_SUBTLE)
        eased = 1.0 - (1.0 - self._bench_anim_progress) ** 3
        cur_w = max(6, int(target_w * eased))
        draw_gradient_bar(bar_c, 2, 4, cur_w, 14, BORDER_ACTIVE_EMERALD, BORDER_ACTIVE_GOLD, steps=30)

    def _run_benchmarks_async(self) -> None:
        if self._benchmark_running:
            return
        self._benchmark_running = True
        self._render_all()

        def worker() -> None:
            res = self.workbench.run_benchmarks(1024)
            self._safe_after(lambda: self._on_benchmarks_done(res))

        threading.Thread(target=worker, daemon=True).start()

    def _on_benchmarks_done(self, res: list[dict[str, Any]]) -> None:
        self._benchmark_running = False
        self._benchmark_results = res
        self._bench_anim_progress = 0.0 if self.settings.get("animations_enabled", True) else 1.0
        if self.active_view == "benchmarks":
            self._render_all()

    def _render_settings_utility(self) -> None:
        wrap = tk.Frame(self.workspace, bg=BG_ROOT)
        wrap.pack(fill="both", expand=True, padx=24, pady=18)

        tk.Label(wrap, text="Workbench Settings", bg=BG_ROOT, fg=TEXT_PRIMARY, font=(FONT_UI, 18, "bold"), anchor="w").pack(fill="x")
        tk.Label(wrap, text="Configure animations, step behavior, and self-tests.", bg=BG_ROOT, fg=TEXT_SECONDARY, font=(FONT_UI, 10), anchor="w").pack(fill="x", pady=(2, 14))

        card = tk.Frame(wrap, bg=BG_CARD, highlightthickness=1, highlightbackground=BORDER_SUBTLE)
        card.pack(fill="x", pady=6)

        auto_var = tk.BooleanVar(value=self.settings["auto_advance_after_run"])
        tk.Checkbutton(
            card,
            text="Automatically advance from Step 4 to Step 5 after execution",
            variable=auto_var,
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            selectcolor=BG_INPUT,
            activebackground=BG_CARD,
            activeforeground=TEXT_PRIMARY,
            font=(FONT_UI, 10),
            command=lambda: self.settings.update({"auto_advance_after_run": auto_var.get()}),
        ).pack(anchor="w", padx=18, pady=(14, 6))

        anim_var = tk.BooleanVar(value=self.settings.get("animations_enabled", True))
        tk.Checkbutton(
            card,
            text="Enable UI animations (glows, data-flow packets & smooth transitions)",
            variable=anim_var,
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            selectcolor=BG_INPUT,
            activebackground=BG_CARD,
            activeforeground=TEXT_PRIMARY,
            font=(FONT_UI, 10),
            command=lambda: self._toggle_animations(anim_var.get()),
        ).pack(anchor="w", padx=18, pady=(0, 14))

        btn_row = tk.Frame(card, bg=BG_CARD)
        btn_row.pack(fill="x", padx=18, pady=(0, 16))
        GradientButton(btn_row, "Run All Vector Self-Tests", self._run_vector_selftests, width=210, height=36, style="gradient").pack(side="left")

    def _toggle_animations(self, enabled: bool) -> None:
        self.settings["animations_enabled"] = enabled
        if not enabled:
            self._anim_pct = self._target_pct
            self._bench_anim_progress = 1.0
        self._render_all()

    def _run_vector_selftests(self) -> None:
        try:
            run_all_self_tests()
            messagebox.showinfo("CryptoTool Self-Tests", "All 5 algorithm test vectors (DES, SHA-1, RSA, RC4, ChaCha20) passed!")
        except Exception as exc:
            messagebox.showerror("CryptoTool Self-Tests", f"Self-test failed: {exc}")

    # ------------------------------------------------------------------
    # Centralized 30 FPS Animation Loop
    # ------------------------------------------------------------------
    def _start_animation_loop(self) -> None:
        if self._anim_after_id is None:
            self._anim_after_id = self.root.after(33, self._tick_animations)

    def _safe_after(self, callback: Callable[[], None]) -> None:
        if self._closing:
            return
        try:
            self.root.after(0, callback)
        except (RuntimeError, tk.TclError):
            pass

    def _on_close(self) -> None:
        self._closing = True
        self.stop_auto()
        if self._anim_after_id is not None:
            try:
                self.root.after_cancel(self._anim_after_id)
            except tk.TclError:
                pass
            self._anim_after_id = None
        self.root.destroy()

    def _tick_animations(self) -> None:
        self._anim_after_id = None
        try:
            if not self.root.winfo_exists():
                return
        except tk.TclError:
            return

        if self.settings.get("animations_enabled", True):
            boost = 2.4 if (self._flow_boost_frames > 0 or self._rsa_generating or self._benchmark_running or self.auto_running) else 1.0
            if self._flow_boost_frames > 0:
                self._flow_boost_frames -= 1
            self._anim_phase = (self._anim_phase + 0.08 * boost) % (math.tau * 100)
            pulse = 0.5 + 0.5 * math.sin(self._anim_phase * 1.3)

            if self.brand_canvas.winfo_exists():
                self.brand_canvas.itemconfig("brand_glow", outline=lerp_color("#12392C", "#D99B26", pulse * 0.65), width=1.6 + pulse * 1.4)

            if hasattr(self, "stepper_canvas") and self.stepper_canvas.winfo_exists() and self._stepper_anim_meta:
                xs, cy, cur_step = self._stepper_anim_meta
                if 1 <= cur_step <= len(xs):
                    ax = xs[cur_step - 1]
                    r_pulse = 20.5 + pulse * 3.5
                    ring_col = lerp_color("#10B981", "#F59E0B", pulse)
                    self.stepper_canvas.coords("anim_pulse_ring", ax - r_pulse, cy - r_pulse, ax + r_pulse, cy + r_pulse)
                    self.stepper_canvas.itemconfig("anim_pulse_ring", outline=ring_col, width=1.6 + pulse * 0.8)

                if cur_step > 1:
                    span_start = xs[0] + 20
                    span_end = xs[cur_step - 1] - 20
                    t_dot = (self._anim_phase * 0.16) % 1.0
                    dx = span_start + t_dot * (span_end - span_start)
                    over_node = any(abs(dx - xs[i]) < 16 for i in range(1, cur_step - 1))
                    if over_node:
                        self.stepper_canvas.coords("anim_stepper_dot", -10, -10, -10, -10)
                    else:
                        self.stepper_canvas.coords("anim_stepper_dot", dx - 3.5, cy - 3.5, dx + 3.5, cy + 3.5)

            if self._pbar_canvas is not None and self._pbar_canvas.winfo_exists():
                if abs(self._anim_pct - self._target_pct) > 0.3:
                    self._anim_pct += (self._target_pct - self._anim_pct) * 0.22
                else:
                    self._anim_pct = self._target_pct
                if self._pbar_pct_lbl is not None and self._pbar_pct_lbl.winfo_exists():
                    self._pbar_pct_lbl.configure(text=f"{int(round(self._anim_pct))}% Complete")
                self._draw_animated_pbar()

            if self._flow_canvas is not None and self._flow_canvas.winfo_exists():
                t1 = (self._anim_phase * 0.38) % 1.0
                t2 = (self._anim_phase * 0.38 + 0.5) % 1.0
                x1 = 88 + t1 * 15
                x2 = 167 + t2 * 15
                self._flow_canvas.coords("anim_pkt_1", x1 - 3, 56, x1 + 3, 62)
                self._flow_canvas.coords("anim_pkt_2", x2 - 3, 56, x2 + 3, 62)
                core_col = lerp_color(BORDER_ACTIVE_EMERALD, BORDER_ACTIVE_GOLD, pulse)
                self._flow_canvas.itemconfig("anim_core_box", outline=core_col, width=1.5 + pulse * 0.9)

            if self._bench_bars and self._bench_anim_progress < 1.0:
                self._bench_anim_progress = min(1.0, self._bench_anim_progress + 0.08)
                for bar_c, target_w in self._bench_bars:
                    self._draw_bench_bar(bar_c, target_w)

        self._anim_after_id = self.root.after(33, self._tick_animations)


def launch_gui(workbench: CryptoWorkbench) -> None:
    root = tk.Tk()
    CryptoToolApp(root, workbench)
    root.mainloop()
