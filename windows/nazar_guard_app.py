"""Nazar Guard Desktop UI (tkinter) - Modern tabbed dashboard.

Permissions (enforced on the backend by NazarGuardService):
  - Standard User:
      * View protection status & filter lists
      * Add blocked websites & keywords (add-only)
      * Trigger manual update ("Update lists now")
      * Enable existing filter lists & add new https:// filter URLs (add/enable-only)
      * CANNOT disable filter lists, remove entries, pause protection, or uninstall
  - Administrator:
      * Full control over everything
"""

from __future__ import annotations

import subprocess
import sys
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, ttk

from service.ipc_client import send_ipc_request

# Modern dark slate-emerald palette
BG_ROOT       = "#0d1311"
BG_HEADER     = "#111b17"
BG_NAV        = "#111b17"
BG_CARD       = "#151f1b"
BG_CARD_ALT   = "#192520"
BG_INPUT      = "#0e1512"
BG_BTN        = "#1f352b"
BG_BTN_HOVER  = "#284638"
BG_PRIMARY    = "#34d399"
BG_PRIMARY_H  = "#5eead4"
BG_DANGER     = "#3b1d1d"
BG_DANGER_H   = "#522525"
BG_PILL_OK    = "#102d22"
BG_PILL_WARN  = "#2d2511"
BG_PILL_ERR   = "#311818"

BORDER        = "#263830"
BORDER_SUB    = "#1f2e27"
BORDER_INPUT  = "#2f473c"
BORDER_DANGER = "#6e3232"

FG_TEXT       = "#ecf5f0"
FG_MUTED      = "#92aba0"
FG_GOLD       = "#fbbf24"
FG_WARN       = "#fcd34d"
FG_MINT       = "#34d399"
FG_BLUE       = "#60a5fa"
FG_DARK       = "#071f16"
FG_DANGER     = "#f87171"

FONT_FAMILY   = "Segoe UI"


def _find_logo_path() -> Path | None:
    candidates: list[Path] = []
    if hasattr(sys, "_MEIPASS"):
        candidates.append(Path(sys._MEIPASS) / "nazar-guard-48.png")
    candidates.extend([
        Path(__file__).resolve().parent.parent / "extension" / "src" / "assets" / "nazar-guard-48.png",
        Path(r"C:\Program Files\NazarGuard\extension\src\assets\nazar-guard-48.png"),
        Path(__file__).resolve().parent / "nazar-guard-48.png",
    ])
    for path in candidates:
        if path.exists():
            return path
    return None


def _friendly_error(err: str) -> str:
    if not err:
        return ""
    low = err.lower()
    if "getaddrinfo failed" in low or "11001" in low or "could not resolve" in low:
        return "DNS lookup failed — check internet or click 'Update lists now' to retry via fallback DNS."
    if "timed out" in low:
        return "Download timed out — remote server took too long to respond."
    if "certificate" in low or "ssl" in low:
        return "Secure HTTPS verification failed for this mirror."
    return err if len(err) <= 160 else err[:157] + "..."


def _friendly_time(iso_val: str | None) -> str:
    if not iso_val or iso_val == "never":
        return "Never"
    try:
        dt = datetime.fromisoformat(iso_val.replace("Z", "+00:00"))
        return dt.astimezone().strftime("%Y-%m-%d %I:%M:%S %p")
    except Exception:
        return iso_val


def _make_button(
    parent: tk.Widget,
    text: str,
    command,
    bg: str = BG_BTN,
    fg: str = FG_TEXT,
    hover_bg: str = BG_BTN_HOVER,
    border: str = BORDER_INPUT,
    font_size: int = 9,
    bold: bool = False,
    padx: int = 12,
    pady: int = 6,
) -> tk.Button:
    weight = "bold" if bold else "normal"
    btn = tk.Button(
        parent,
        text=text,
        command=command,
        bg=bg,
        fg=fg,
        activebackground=hover_bg,
        activeforeground=fg,
        disabledforeground=FG_MUTED,
        relief="flat",
        bd=0,
        highlightthickness=1,
        highlightbackground=border,
        highlightcolor=FG_MINT,
        font=(FONT_FAMILY, font_size, weight),
        padx=padx,
        pady=pady,
        cursor="hand2",
    )
    btn.bind("<Enter>", lambda _e: btn.configure(bg=hover_bg) if str(btn["state"]) != "disabled" else None)
    btn.bind("<Leave>", lambda _e: btn.configure(bg=bg))
    return btn


class _PlaceholderEntry(tk.Entry):
    def __init__(self, parent: tk.Widget, placeholder: str = "", **kwargs) -> None:
        super().__init__(parent, **kwargs)
        self._placeholder = placeholder
        self._has_placeholder = False
        self._default_fg = kwargs.get("fg", FG_TEXT)
        self.bind("<FocusIn>", self._clear_placeholder)
        self.bind("<FocusOut>", self._restore_placeholder)
        self._restore_placeholder()

    def _clear_placeholder(self, _e=None) -> None:
        if self._has_placeholder:
            self.delete(0, tk.END)
            self.configure(fg=self._default_fg)
            self._has_placeholder = False

    def _restore_placeholder(self, _e=None) -> None:
        if not self.get() and self._placeholder:
            self.insert(0, self._placeholder)
            self.configure(fg=FG_MUTED)
            self._has_placeholder = True

    def get_value(self) -> str:
        return "" if self._has_placeholder else self.get().strip()

    def clear_value(self) -> None:
        self.delete(0, tk.END)
        self._has_placeholder = False
        if self.focus_get() != self:
            self._restore_placeholder()


class NazarGuardApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Nazar Guard")
        self.root.geometry("880x680")
        self.root.minsize(720, 540)
        self.root.configure(bg=BG_ROOT)

        self.is_admin = False
        self.service_online = False
        self.protection_enabled = True
        self.update_lists: dict[str, str] = {}
        self._polling_update = False
        self._last_progress_sig = None
        self.active_tab = "overview"
        self.logo_img: tk.PhotoImage | None = None
        self._filters_key = None
        self._tab_buttons: dict[str, tk.Button] = {}
        self._tab_frames: dict[str, tk.Frame] = {}

        self._load_logo()
        self._configure_ttk_styles()
        self._build_ui()
        self._switch_tab("overview")
        self.refresh()

    def _load_logo(self) -> None:
        logo_path = _find_logo_path()
        if not logo_path:
            return
        try:
            img = tk.PhotoImage(file=str(logo_path))
            self.logo_img = img
            self.root.iconphoto(True, img)
        except Exception:
            self.logo_img = None

    def _configure_ttk_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(
            "NG.Horizontal.TProgressbar",
            troughcolor=BG_INPUT,
            background=FG_MINT,
            bordercolor=BORDER_SUB,
            lightcolor=FG_MINT,
            darkcolor=FG_MINT,
            thickness=6,
        )

    def _make_card(self, parent: tk.Widget, pady: tuple[int, int] = (0, 12)) -> tk.Frame:
        card = tk.Frame(
            parent,
            bg=BG_CARD,
            highlightthickness=1,
            highlightbackground=BORDER,
            bd=0,
        )
        card.pack(fill="x", pady=pady)
        return card

    def _build_ui(self) -> None:
        # 1. Top Header Bar
        header = tk.Frame(self.root, bg=BG_HEADER, padx=22, pady=14)
        header.pack(fill="x")

        brand = tk.Frame(header, bg=BG_HEADER)
        brand.pack(side="left")

        if self.logo_img is not None:
            tk.Label(brand, image=self.logo_img, bg=BG_HEADER, bd=0).pack(side="left", padx=(0, 12))
        else:
            badge = tk.Label(
                brand,
                text="NG",
                bg=BG_PRIMARY,
                fg=FG_DARK,
                font=(FONT_FAMILY, 12, "bold"),
                width=3,
                pady=6,
            )
            badge.pack(side="left", padx=(0, 12))

        title_wrap = tk.Frame(brand, bg=BG_HEADER)
        title_wrap.pack(side="left")
        tk.Label(title_wrap, text="Nazar Guard", bg=BG_HEADER, fg=FG_TEXT, font=(FONT_FAMILY, 15, "bold")).pack(
            anchor="w"
        )
        self.role_var = tk.StringVar(value="Connecting to Windows service...")
        tk.Label(title_wrap, textvariable=self.role_var, bg=BG_HEADER, fg=FG_MUTED, font=(FONT_FAMILY, 9)).pack(
            anchor="w"
        )

        right_hdr = tk.Frame(header, bg=BG_HEADER)
        right_hdr.pack(side="right")

        self.role_badge_var = tk.StringVar(value="...")
        self.role_badge = tk.Label(
            right_hdr,
            textvariable=self.role_badge_var,
            bg=BG_CARD_ALT,
            fg=FG_GOLD,
            font=(FONT_FAMILY, 8, "bold"),
            padx=10,
            pady=4,
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        self.role_badge.pack(side="left", padx=(0, 8))

        self.pill_var = tk.StringVar(value="● Connecting")
        self.pill_lbl = tk.Label(
            right_hdr,
            textvariable=self.pill_var,
            bg=BG_PILL_WARN,
            fg=FG_WARN,
            font=(FONT_FAMILY, 9, "bold"),
            padx=12,
            pady=4,
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        self.pill_lbl.pack(side="left")

        # Hairline divider
        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x")

        # 2. Tab Navigation Bar
        nav = tk.Frame(self.root, bg=BG_NAV, padx=22, pady=0)
        nav.pack(fill="x")

        for tab_id, label in (
            ("overview", "Overview"),
            ("rules", "Manual Rules"),
            ("filters", "Filter Lists"),
        ):
            btn = tk.Button(
                nav,
                text=label,
                command=lambda t=tab_id: self._switch_tab(t),
                bg=BG_NAV,
                fg=FG_MUTED,
                activebackground=BG_CARD,
                activeforeground=FG_TEXT,
                relief="flat",
                bd=0,
                font=(FONT_FAMILY, 10, "bold"),
                padx=16,
                pady=10,
                cursor="hand2",
            )
            btn.pack(side="left", padx=(0, 4))
            self._tab_buttons[tab_id] = btn

        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x")

        # 3. Main Content Area
        self.content = tk.Frame(self.root, bg=BG_ROOT)
        self.content.pack(fill="both", expand=True)

        self._build_overview_tab()
        self._build_rules_tab()
        self._build_filters_tab()

        # 4. Clean Footer Bar
        tk.Frame(self.root, bg=BORDER_SUB, height=1).pack(fill="x")
        footer = tk.Frame(self.root, bg=BG_HEADER, padx=22, pady=8)
        footer.pack(fill="x")
        self.footer_var = tk.StringVar(
            value="Add-only protection for Standard Users · Enforced by NazarGuardService"
        )
        tk.Label(footer, textvariable=self.footer_var, bg=BG_HEADER, fg=FG_MUTED, font=(FONT_FAMILY, 8)).pack(
            side="left"
        )
        self.sync_var = tk.StringVar(value="Last sync: checking...")
        tk.Label(footer, textvariable=self.sync_var, bg=BG_HEADER, fg=FG_MUTED, font=(FONT_FAMILY, 8)).pack(
            side="right"
        )

    def _switch_tab(self, tab_id: str) -> None:
        self.active_tab = tab_id
        for tid, frame in self._tab_frames.items():
            if tid == tab_id:
                frame.pack(fill="both", expand=True)
            else:
                frame.pack_forget()
        for tid, btn in self._tab_buttons.items():
            if tid == tab_id:
                btn.configure(fg=FG_MINT, bg=BG_ROOT)
            else:
                btn.configure(fg=FG_MUTED, bg=BG_NAV)

    def _build_overview_tab(self) -> None:
        frame = tk.Frame(self.content, bg=BG_ROOT, padx=22, pady=18)
        self._tab_frames["overview"] = frame

        # Status & Action Card
        card = self._make_card(frame)
        inner = tk.Frame(card, bg=BG_CARD, padx=20, pady=18)
        inner.pack(fill="x")

        top = tk.Frame(inner, bg=BG_CARD)
        top.pack(fill="x")

        left = tk.Frame(top, bg=BG_CARD)
        left.pack(side="left", fill="x", expand=True)
        self.status_title_var = tk.StringVar(value="Windows Protection Service")
        tk.Label(
            left, textvariable=self.status_title_var, bg=BG_CARD, fg=FG_TEXT, font=(FONT_FAMILY, 13, "bold")
        ).pack(anchor="w")
        self.status_sub_var = tk.StringVar(value="Local DNS filter + browser DoH enforcement + window title guard")
        tk.Label(
            left, textvariable=self.status_sub_var, bg=BG_CARD, fg=FG_MUTED, font=(FONT_FAMILY, 9)
        ).pack(anchor="w", pady=(2, 0))

        btn_row = tk.Frame(top, bg=BG_CARD)
        btn_row.pack(side="right")

        self.refresh_btn = _make_button(
            btn_row,
            "Refresh",
            self.refresh,
            padx=12,
            pady=7,
        )
        self.refresh_btn.pack(side="left", padx=(0, 8))

        self.update_btn = _make_button(
            btn_row,
            "Update lists now",
            self.force_update,
            bg=BG_PRIMARY,
            fg=FG_DARK,
            hover_bg=BG_PRIMARY_H,
            border=BG_PRIMARY,
            bold=True,
            padx=14,
            pady=7,
        )
        self.update_btn.pack(side="left", padx=(0, 8))

        self.toggle_btn = _make_button(
            btn_row,
            "Pause",
            self.toggle_protection,
            bg=BG_DANGER,
            fg=FG_DANGER,
            hover_bg=BG_DANGER_H,
            border=BORDER_DANGER,
            padx=12,
            pady=7,
        )
        self.start_svc_btn = _make_button(
            btn_row,
            "Start Service",
            self.start_service,
            bg=BG_BTN,
            fg=FG_MINT,
            hover_bg=BG_BTN_HOVER,
            border=BORDER_INPUT,
            bold=True,
            padx=12,
            pady=7,
        )

        self.update_var = tk.StringVar(value="")
        tk.Label(
            inner,
            textvariable=self.update_var,
            bg=BG_CARD,
            fg=FG_BLUE,
            font=(FONT_FAMILY, 9),
            wraplength=760,
            justify="left",
        ).pack(anchor="w", pady=(10, 0))
        self.progress = ttk.Progressbar(inner, mode="indeterminate", style="NG.Horizontal.TProgressbar")

        # 3 KPI Stat Tiles
        tiles = tk.Frame(frame, bg=BG_ROOT)
        tiles.pack(fill="x", pady=(4, 14))
        for i in range(3):
            tiles.columnconfigure(i, weight=1, uniform="stat")

        self.dns_count_var = tk.StringVar(value="0")
        self.dom_count_var = tk.StringVar(value="0")
        self.kw_count_var = tk.StringVar(value="0")

        self._make_stat_tile(tiles, 0, "DNS blocked domains", self.dns_count_var, FG_MINT)
        self._make_stat_tile(tiles, 1, "Manual websites", self.dom_count_var, FG_GOLD)
        self._make_stat_tile(tiles, 2, "Blocked keywords", self.kw_count_var, FG_BLUE)

        # Health Summary Card
        health_card = self._make_card(frame)
        hc = tk.Frame(health_card, bg=BG_CARD, padx=20, pady=16)
        hc.pack(fill="x")

        tk.Label(hc, text="Protection layers", bg=BG_CARD, fg=FG_TEXT, font=(FONT_FAMILY, 11, "bold")).pack(
            anchor="w", pady=(0, 8)
        )

        layers = [
            ("Local DNS Filter", "127.0.0.1:53 with Cloudflare & AdGuard Family fallback + TCP retry"),
            ("Browser DoH Lock", "Disabled via policy on Edge, Chrome, Brave, and Firefox"),
            ("Hosts File Guard", "OS-level backup blocklist maintained by NazarGuardService"),
            ("Keyword Title Agent", "Monitors active browser tabs (English & Bangla whole-word match)"),
        ]
        for name, desc in layers:
            row = tk.Frame(hc, bg=BG_CARD)
            row.pack(fill="x", pady=3)
            tk.Label(row, text="●", bg=BG_CARD, fg=FG_MINT, font=(FONT_FAMILY, 9)).pack(side="left", padx=(0, 8))
            tk.Label(row, text=name, bg=BG_CARD, fg=FG_TEXT, font=(FONT_FAMILY, 9, "bold"), width=20, anchor="w").pack(
                side="left"
            )
            tk.Label(row, text=desc, bg=BG_CARD, fg=FG_MUTED, font=(FONT_FAMILY, 9)).pack(side="left")

        self.filter_health_var = tk.StringVar(value="")
        tk.Label(
            hc,
            textvariable=self.filter_health_var,
            bg=BG_CARD,
            fg=FG_WARN,
            font=(FONT_FAMILY, 9, "bold"),
        ).pack(anchor="w", pady=(10, 0))

    def _make_stat_tile(
        self, parent: tk.Frame, col: int, label: str, var: tk.StringVar, accent: str
    ) -> None:
        pad_r = 12 if col < 2 else 0
        outer = tk.Frame(parent, bg=BG_CARD, highlightthickness=1, highlightbackground=BORDER)
        outer.grid(row=0, column=col, sticky="ew", padx=(0, pad_r))
        # Colored top accent strip
        tk.Frame(outer, bg=accent, height=3).pack(fill="x")
        inner = tk.Frame(outer, bg=BG_CARD, padx=16, pady=14)
        inner.pack(fill="x")
        tk.Label(inner, textvariable=var, bg=BG_CARD, fg=FG_TEXT, font=(FONT_FAMILY, 22, "bold")).pack(anchor="w")
        tk.Label(inner, text=label, bg=BG_CARD, fg=FG_MUTED, font=(FONT_FAMILY, 9)).pack(anchor="w", pady=(2, 0))

    def _build_rules_tab(self) -> None:
        frame = tk.Frame(self.content, bg=BG_ROOT, padx=22, pady=18)
        self._tab_frames["rules"] = frame

        # Manual Domains Card
        dom_card = self._make_card(frame)
        dc = tk.Frame(dom_card, bg=BG_CARD, padx=20, pady=16)
        dc.pack(fill="x")

        tk.Label(dc, text="Manual website blocklist", bg=BG_CARD, fg=FG_TEXT, font=(FONT_FAMILY, 12, "bold")).pack(
            anchor="w"
        )
        tk.Label(
            dc,
            text="Enter a domain or URL (e.g. example.com). Blocks the domain and all subdomains system-wide.",
            bg=BG_CARD,
            fg=FG_MUTED,
            font=(FONT_FAMILY, 9),
        ).pack(anchor="w", pady=(2, 10))

        dom_row = tk.Frame(dc, bg=BG_CARD)
        dom_row.pack(fill="x")
        self.domain_entry = _PlaceholderEntry(
            dom_row,
            placeholder="example.com",
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_MINT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_INPUT,
            highlightcolor=FG_MINT,
            font=(FONT_FAMILY, 10),
        )
        self.domain_entry.pack(side="left", fill="x", expand=True, ipady=7, padx=(0, 8))
        self.domain_entry.bind("<Return>", lambda _e: self.add_domain())

        _make_button(
            dom_row,
            "Add domain",
            self.add_domain,
            bg=BG_PRIMARY,
            fg=FG_DARK,
            hover_bg=BG_PRIMARY_H,
            border=BG_PRIMARY,
            bold=True,
            padx=14,
            pady=7,
        ).pack(side="left")

        self.dom_notice_var = tk.StringVar(value="")
        tk.Label(dc, textvariable=self.dom_notice_var, bg=BG_CARD, fg=FG_WARN, font=(FONT_FAMILY, 9)).pack(
            anchor="w", pady=(6, 0)
        )

        self.dom_list_wrap = tk.Frame(dc, bg=BG_CARD)
        self.dom_list_wrap.pack(fill="x", pady=(6, 0))
        self.dom_hidden_lbl = tk.Label(
            self.dom_list_wrap,
            text="Blocked website list is hidden for Standard Users (add-only protection).",
            bg=BG_CARD,
            fg=FG_MUTED,
            font=(FONT_FAMILY, 9),
        )
        self.domain_list = tk.Listbox(
            self.dom_list_wrap,
            height=4,
            bg=BG_CARD_ALT,
            fg=FG_TEXT,
            selectbackground=BG_BTN_HOVER,
            selectforeground=FG_MINT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_SUB,
            font=("Consolas", 9),
        )
        self.rm_domain_btn = _make_button(
            self.dom_list_wrap,
            "Remove selected",
            self.remove_domain,
            bg=BG_DANGER,
            fg=FG_DANGER,
            hover_bg=BG_DANGER_H,
            border=BORDER_DANGER,
            padx=12,
            pady=4,
        )

        # Keywords Card
        kw_card = self._make_card(frame, pady=(0, 0))
        kc = tk.Frame(kw_card, bg=BG_CARD, padx=20, pady=16)
        kc.pack(fill="x")

        tk.Label(kc, text="Keyword blocklist", bg=BG_CARD, fg=FG_TEXT, font=(FONT_FAMILY, 12, "bold")).pack(
            anchor="w"
        )
        tk.Label(
            kc,
            text="Browser tabs whose title contains any blocked keyword (whole-word match) are closed automatically.",
            bg=BG_CARD,
            fg=FG_MUTED,
            font=(FONT_FAMILY, 9),
        ).pack(anchor="w", pady=(2, 10))

        kw_row = tk.Frame(kc, bg=BG_CARD)
        kw_row.pack(fill="x")
        self.keyword_entry = _PlaceholderEntry(
            kw_row,
            placeholder="e.g. adult content",
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_MINT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_INPUT,
            highlightcolor=FG_MINT,
            font=(FONT_FAMILY, 10),
        )
        self.keyword_entry.pack(side="left", fill="x", expand=True, ipady=7, padx=(0, 8))
        self.keyword_entry.bind("<Return>", lambda _e: self.add_keyword())

        _make_button(
            kw_row,
            "Add keyword",
            self.add_keyword,
            bg=BG_PRIMARY,
            fg=FG_DARK,
            hover_bg=BG_PRIMARY_H,
            border=BG_PRIMARY,
            bold=True,
            padx=14,
            pady=7,
        ).pack(side="left")

        self.kw_notice_var = tk.StringVar(value="")
        tk.Label(kc, textvariable=self.kw_notice_var, bg=BG_CARD, fg=FG_WARN, font=(FONT_FAMILY, 9)).pack(
            anchor="w", pady=(6, 0)
        )

        self.kw_list_wrap = tk.Frame(kc, bg=BG_CARD)
        self.kw_list_wrap.pack(fill="x", pady=(6, 0))
        self.kw_hidden_lbl = tk.Label(
            self.kw_list_wrap,
            text="Blocked keyword list is hidden for Standard Users (add-only protection).",
            bg=BG_CARD,
            fg=FG_MUTED,
            font=(FONT_FAMILY, 9),
        )
        self.keyword_list = tk.Listbox(
            self.kw_list_wrap,
            height=4,
            bg=BG_CARD_ALT,
            fg=FG_TEXT,
            selectbackground=BG_BTN_HOVER,
            selectforeground=FG_MINT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_SUB,
            font=("Consolas", 9),
        )
        self.rm_keyword_btn = _make_button(
            self.kw_list_wrap,
            "Remove selected",
            self.remove_keyword,
            bg=BG_DANGER,
            fg=FG_DANGER,
            hover_bg=BG_DANGER_H,
            border=BORDER_DANGER,
            padx=12,
            pady=4,
        )

    def _build_filters_tab(self) -> None:
        frame = tk.Frame(self.content, bg=BG_ROOT, padx=22, pady=16)
        self._tab_frames["filters"] = frame

        # Add Custom URL Top Card
        top_card = self._make_card(frame, pady=(0, 12))
        tc = tk.Frame(top_card, bg=BG_CARD, padx=18, pady=14)
        tc.pack(fill="x")

        hdr_row = tk.Frame(tc, bg=BG_CARD)
        hdr_row.pack(fill="x", pady=(0, 6))
        tk.Label(hdr_row, text="Online filter lists", bg=BG_CARD, fg=FG_TEXT, font=(FONT_FAMILY, 12, "bold")).pack(
            side="left"
        )
        self.filter_interval_var = tk.StringVar(value="Auto-updates every 8h")
        tk.Label(hdr_row, textvariable=self.filter_interval_var, bg=BG_CARD, fg=FG_MUTED, font=(FONT_FAMILY, 9)).pack(
            side="right"
        )

        add_row = tk.Frame(tc, bg=BG_CARD)
        add_row.pack(fill="x")
        self.filter_url_entry = _PlaceholderEntry(
            add_row,
            placeholder="https://example.com/blocklist.txt",
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_MINT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_INPUT,
            highlightcolor=FG_MINT,
            font=(FONT_FAMILY, 9),
        )
        self.filter_url_entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        self.filter_url_entry.bind("<Return>", lambda _e: self.add_filter_url())

        _make_button(
            add_row,
            "Add URL",
            self.add_filter_url,
            bg=BG_PRIMARY,
            fg=FG_DARK,
            hover_bg=BG_PRIMARY_H,
            border=BG_PRIMARY,
            bold=True,
            padx=12,
            pady=5,
        ).pack(side="left", padx=(0, 6))

        self.filter_retry_btn = _make_button(
            add_row,
            "Retry updates",
            self.force_update,
            padx=10,
            pady=5,
        )
        self.filter_retry_btn.pack(side="left")

        self.filter_notice_var = tk.StringVar(value="Supports hosts, domains, and adblock format over HTTPS.")
        tk.Label(tc, textvariable=self.filter_notice_var, bg=BG_CARD, fg=FG_MUTED, font=(FONT_FAMILY, 8)).pack(
            anchor="w", pady=(6, 0)
        )

        # Scrollable filter cards container
        list_outer = tk.Frame(frame, bg=BG_ROOT)
        list_outer.pack(fill="both", expand=True)

        self.filters_canvas = tk.Canvas(list_outer, bg=BG_ROOT, highlightthickness=0, bd=0)
        scrollbar = tk.Scrollbar(list_outer, orient="vertical", command=self.filters_canvas.yview)
        self.filters_container = tk.Frame(self.filters_canvas, bg=BG_ROOT)

        self.filters_container.bind(
            "<Configure>",
            lambda _e: self.filters_canvas.configure(scrollregion=self.filters_canvas.bbox("all")),
        )
        self._filters_win = self.filters_canvas.create_window((0, 0), window=self.filters_container, anchor="nw")
        self.filters_canvas.bind(
            "<Configure>",
            lambda e: self.filters_canvas.itemconfigure(self._filters_win, width=e.width),
        )
        self.filters_canvas.configure(yscrollcommand=scrollbar.set)

        self.filters_canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self.filters_canvas.bind_all(
            "<MouseWheel>",
            lambda e: self.filters_canvas.yview_scroll(int(-1 * (e.delta / 120)), "units")
            if self.active_tab == "filters"
            else None,
        )

    def _render_filters(self, filters_resp: dict) -> None:
        key = repr((filters_resp, self.update_lists, self.is_admin))
        if key == self._filters_key:
            return
        self._filters_key = key
        for child in self.filters_container.winfo_children():
            child.destroy()

        if not filters_resp.get("ok"):
            self.filter_health_var.set("")
            tk.Label(
                self.filters_container,
                text="Restart NazarGuardService to view online filter lists.",
                bg=BG_ROOT,
                fg=FG_MUTED,
                font=(FONT_FAMILY, 9),
            ).pack(anchor="w", pady=8)
            return

        hrs = filters_resp.get("update_interval_hours", 8)
        items = filters_resp.get("filters", [])
        enabled_count = sum(1 for i in items if i.get("enabled"))
        error_count = sum(1 for i in items if i.get("enabled") and i.get("last_error"))
        self.filter_interval_var.set(f"{enabled_count}/{len(items)} active · Auto-updates every {hrs}h")

        if error_count:
            self.filter_health_var.set(
                f"⚠ {error_count} filter list(s) reported a download error — check the Filter Lists tab and click 'Update lists now'."
            )
        else:
            self.filter_health_var.set("")

        for item in items:
            fid = item.get("id", "")
            name = item.get("name", fid)
            enabled = bool(item.get("enabled", False))
            is_custom = bool(item.get("custom", False))
            urls = item.get("urls", [])
            last_err = item.get("last_error", "")

            card = tk.Frame(
                self.filters_container,
                bg=BG_CARD,
                highlightthickness=1,
                highlightbackground=BORDER_DANGER if (enabled and last_err) else BORDER,
                padx=14,
                pady=11,
            )
            card.pack(fill="x", pady=(0, 8))

            left = tk.Frame(card, bg=BG_CARD)
            left.pack(side="left", fill="x", expand=True, padx=(0, 12))

            title_row = tk.Frame(left, bg=BG_CARD)
            title_row.pack(anchor="w")
            label_name = f"{name} (Custom)" if is_custom else name
            tk.Label(title_row, text=label_name, bg=BG_CARD, fg=FG_TEXT, font=(FONT_FAMILY, 10, "bold")).pack(
                side="left"
            )

            if urls:
                primary_url = urls[0]
                extra = f"  (+{len(urls) - 1} mirror{'s' if len(urls) > 2 else ''})" if len(urls) > 1 else ""
                tk.Label(
                    left,
                    text=f"{primary_url}{extra}",
                    bg=BG_CARD,
                    fg=FG_BLUE,
                    font=("Consolas", 8),
                    wraplength=580,
                    justify="left",
                ).pack(anchor="w", pady=(2, 0))

            if fid in self.update_lists:
                list_msg = self.update_lists[fid]
                msg_low = list_msg.lower()
                if "failed" in msg_low:
                    msg_fg = FG_WARN
                elif "downloading" in msg_low:
                    msg_fg = FG_BLUE
                else:
                    msg_fg = FG_MINT
                tk.Label(
                    left,
                    text=list_msg,
                    bg=BG_CARD,
                    fg=msg_fg,
                    font=(FONT_FAMILY, 8, "bold"),
                    wraplength=580,
                    justify="left",
                ).pack(anchor="w", pady=(3, 0))
            elif last_err:
                tk.Label(
                    left,
                    text=_friendly_error(last_err),
                    bg=BG_CARD,
                    fg=FG_WARN,
                    font=(FONT_FAMILY, 8),
                    wraplength=580,
                    justify="left",
                ).pack(anchor="w", pady=(3, 0))

            right = tk.Frame(card, bg=BG_CARD)
            right.pack(side="right")

            status_txt = "● On" if enabled else "○ Off"
            status_fg = FG_MINT if enabled else FG_MUTED
            tk.Label(right, text=status_txt, bg=BG_CARD, fg=status_fg, font=(FONT_FAMILY, 9, "bold")).pack(
                anchor="e", pady=(0, 5)
            )

            btns = tk.Frame(right, bg=BG_CARD)
            btns.pack(anchor="e")

            if not enabled:
                _make_button(
                    btns,
                    "Enable",
                    lambda f=fid: self.enable_filter(f),
                    bg=BG_BTN,
                    fg=FG_MINT,
                    hover_bg=BG_BTN_HOVER,
                    border=BORDER_INPUT,
                    font_size=8,
                    padx=10,
                    pady=3,
                ).pack(side="left")
            elif self.is_admin:
                _make_button(
                    btns,
                    "Disable",
                    lambda f=fid: self.disable_filter(f),
                    bg=BG_DANGER,
                    fg=FG_DANGER,
                    hover_bg=BG_DANGER_H,
                    border=BORDER_DANGER,
                    font_size=8,
                    padx=10,
                    pady=3,
                ).pack(side="left")

            if self.is_admin and is_custom:
                _make_button(
                    btns,
                    "Remove",
                    lambda f=fid: self.remove_filter(f),
                    bg=BG_DANGER,
                    fg=FG_DANGER,
                    hover_bg=BG_DANGER_H,
                    border=BORDER_DANGER,
                    font_size=8,
                    padx=8,
                    pady=3,
                ).pack(side="left", padx=(6, 0))

    def enable_filter(self, filter_id: str) -> None:
        if not self.is_admin:
            ok = messagebox.askyesno(
                "Confirm permanent enable",
                f"Enable filter '{filter_id}'?\nStandard Users cannot disable it once enabled.",
            )
            if not ok:
                return
        resp = send_ipc_request("enable_filter", id=filter_id)
        if resp.get("ok"):
            self.filter_notice_var.set(resp.get("message", "Filter enabled."))
            self.refresh()
        else:
            messagebox.showerror("Error", resp.get("error", "Request failed."))

    def disable_filter(self, filter_id: str) -> None:
        resp = send_ipc_request("set_filter_enabled", id=filter_id, enabled=False)
        if resp.get("ok"):
            self.filter_notice_var.set(resp.get("message", "Filter disabled."))
            self.refresh()
        else:
            messagebox.showerror("Denied", resp.get("error", "Request failed."))

    def remove_filter(self, filter_id: str) -> None:
        resp = send_ipc_request("remove_filter_list", id=filter_id)
        if resp.get("ok"):
            self.filter_notice_var.set(resp.get("message", "Filter removed."))
            self.refresh()
        else:
            messagebox.showerror("Denied", resp.get("error", "Request failed."))

    def add_filter_url(self) -> None:
        url = self.filter_url_entry.get_value()
        if not url:
            return
        if not self.is_admin:
            ok = messagebox.askyesno(
                "Confirm permanent filter URL",
                f"Add and enable this filter URL?\n{url}\n\nStandard Users cannot disable or remove it once added.",
            )
            if not ok:
                return
        resp = send_ipc_request("add_filter_url", url=url)
        if resp.get("ok"):
            self.filter_url_entry.clear_value()
            self.filter_notice_var.set(resp.get("message", "Filter URL added and download triggered."))
            self.refresh()
        else:
            self.filter_notice_var.set(resp.get("error", "Could not add filter URL."))

    def _tick(self) -> None:
        # Auto-refresh disabled by user preference; refresh is manual only.
        self.refresh()

    def _show_update_status(self) -> bool:
        resp = send_ipc_request("get_update_status")
        if not resp.get("ok"):
            return False
        running = bool(resp.get("running"))
        self.update_lists = resp.get("lists", {})
        total_lists = int(resp.get("total_lists", 0) or 0)
        completed_lists = int(resp.get("completed_lists", 0) or 0)
        new_domains_total = int(resp.get("new_domains_total", 0) or 0)
        msg = resp.get("message", "")
        if running and new_domains_total > 0 and "new" not in msg.lower():
            msg = f"{msg} · +{new_domains_total:,} new"
        self.update_var.set(msg)
        self.update_btn.configure(
            state="disabled" if running else "normal",
            text="Updating..." if running else "Update lists now",
        )
        self.filter_retry_btn.configure(state="disabled" if running else "normal")
        if running:
            if not self.progress.winfo_ismapped():
                self.progress.pack(fill="x", pady=(8, 0))
            if total_lists > 0:
                self.progress.stop()
                self.progress.configure(mode="determinate", maximum=total_lists, value=min(completed_lists, total_lists))
            else:
                self.progress.configure(mode="indeterminate")
                self.progress.start(12)
            if not self._polling_update:
                self._polling_update = True
                self.root.after(750, self._poll_update_progress)
        else:
            self.progress.stop()
            self.progress.pack_forget()
            self._polling_update = False
        return running

    def _poll_update_progress(self) -> None:
        resp = send_ipc_request("get_update_status")
        if not resp.get("ok"):
            self._polling_update = False
            return
        running = bool(resp.get("running"))
        self.update_lists = resp.get("lists", {})
        total_lists = int(resp.get("total_lists", 0) or 0)
        completed_lists = int(resp.get("completed_lists", 0) or 0)
        sig = (completed_lists, tuple(sorted(self.update_lists.items())))
        if sig != self._last_progress_sig:
            self._last_progress_sig = sig
            self._render_filters(send_ipc_request("get_filter_lists"))

        new_domains_total = int(resp.get("new_domains_total", 0) or 0)
        msg = resp.get("message", "")
        if running and new_domains_total > 0 and "new" not in msg.lower():
            msg = f"{msg} · +{new_domains_total:,} new"
        self.update_var.set(msg)

        if running:
            if not self.progress.winfo_ismapped():
                self.progress.pack(fill="x", pady=(8, 0))
            if total_lists > 0:
                self.progress.stop()
                self.progress.configure(mode="determinate", maximum=total_lists, value=min(completed_lists, total_lists))
            self.update_btn.configure(state="disabled", text="Updating...")
            self.filter_retry_btn.configure(state="disabled")
            self.root.after(750, self._poll_update_progress)
        else:
            self._polling_update = False
            self._last_progress_sig = None
            self.progress.stop()
            self.progress.pack_forget()
            self.refresh()

    @staticmethod
    def _sync_listbox(box: tk.Listbox, items: list) -> None:
        if list(box.get(0, tk.END)) != items:
            box.delete(0, tk.END)
            box.insert(tk.END, *items)

    def refresh(self) -> bool:
        st = send_ipc_request("get_status")
        if not st.get("ok"):
            err_raw = str(st.get("error", "Cannot connect to service"))
            if "cannot find the file specified" in err_raw.lower() or "createfile" in err_raw.lower():
                err_msg = "Service is stopped — start 'NazarGuardService' in Services or reinstall as Admin."
            else:
                err_msg = err_raw
            self.service_online = False
            self.pill_var.set("● Offline")
            self.pill_lbl.configure(fg=FG_DANGER, bg=BG_PILL_ERR)
            self.status_title_var.set("NazarGuardService is not running")
            self.role_var.set(err_msg)
            self.role_badge_var.set("OFFLINE")
            self.toggle_btn.pack_forget()
            self.start_svc_btn.pack(side="left")
            return False

        self.service_online = True
        self.is_admin = st.get("role") == "administrator"
        self.protection_enabled = bool(st.get("protection_enabled", True))

        if self.protection_enabled:
            self.pill_var.set("● Active")
            self.pill_lbl.configure(fg=FG_MINT, bg=BG_PILL_OK)
            self.status_title_var.set("Windows Protection Active")
        else:
            self.pill_var.set("● Paused")
            self.pill_lbl.configure(fg=FG_WARN, bg=BG_PILL_WARN)
            self.status_title_var.set("Protection Paused (Admin)")

        self.start_svc_btn.pack_forget()
        self.role_badge_var.set("ADMIN" if self.is_admin else "STANDARD")
        role_text = "Administrator (Full Control)" if self.is_admin else "Standard User (Add-Only)"
        self.role_var.set(f"{role_text} · {st.get('username', '')}")

        self.dns_count_var.set(f"{st.get('dns_blocked_domains', 0):,}")
        self.dom_count_var.set(f"{st.get('manual_domain_count', 0):,}")
        self.kw_count_var.set(f"{st.get('keyword_count', 0):,}")
        self.sync_var.set(f"Last sync: {_friendly_time(st.get('last_reconcile_utc'))}")

        if self.is_admin:
            self.toggle_btn.configure(text="Pause" if self.protection_enabled else "Resume")
            self.toggle_btn.pack(side="left")

            self.dom_hidden_lbl.pack_forget()
            self.kw_hidden_lbl.pack_forget()
            self.domain_list.pack(fill="x", pady=(0, 6))
            self.rm_domain_btn.pack(anchor="e")
            self.keyword_list.pack(fill="x", pady=(0, 6))
            self.rm_keyword_btn.pack(anchor="e")

            entries = send_ipc_request("list_entries")
            if entries.get("ok"):
                self._sync_listbox(self.domain_list, entries.get("domains", []))
                self._sync_listbox(self.keyword_list, entries.get("keywords", []))
        else:
            self.toggle_btn.pack_forget()
            self.domain_list.delete(0, tk.END)
            self.keyword_list.delete(0, tk.END)
            self.domain_list.pack_forget()
            self.keyword_list.pack_forget()
            self.rm_domain_btn.pack_forget()
            self.rm_keyword_btn.pack_forget()
            self.dom_hidden_lbl.pack(anchor="w")
            self.kw_hidden_lbl.pack(anchor="w")

        running = self._show_update_status()
        self._render_filters(send_ipc_request("get_filter_lists"))
        return running

    def add_domain(self) -> None:
        val = self.domain_entry.get_value()
        if not val:
            return
        if not self.is_admin:
            ok = messagebox.askyesno(
                "Confirm permanent block",
                f"Block {val} and all its subdomains?\nStandard Users cannot remove entries once added.",
            )
            if not ok:
                return
        resp = send_ipc_request("add_domain", value=val)
        if resp.get("ok"):
            self.domain_entry.clear_value()
            self.dom_notice_var.set(f"Blocked: {resp.get('value', val)}")
            self.refresh()
        else:
            self.dom_notice_var.set(resp.get("error", "Request failed."))

    def remove_domain(self) -> None:
        sel = self.domain_list.curselection()
        if not sel:
            return
        val = self.domain_list.get(sel[0])
        resp = send_ipc_request("remove_domain", value=val)
        if resp.get("ok"):
            self.dom_notice_var.set(f"Removed: {val}")
            self.refresh()
        else:
            messagebox.showerror("Denied", resp.get("error", "Request failed."))

    def add_keyword(self) -> None:
        val = self.keyword_entry.get_value()
        if not val:
            return
        if not self.is_admin:
            ok = messagebox.askyesno(
                "Confirm permanent block",
                f"Block keyword '{val}'?\nStandard Users cannot remove keywords once added.",
            )
            if not ok:
                return
        resp = send_ipc_request("add_keyword", value=val)
        if resp.get("ok"):
            self.keyword_entry.clear_value()
            self.kw_notice_var.set(f"Blocked keyword: {resp.get('value', val)}")
            self.refresh()
        else:
            self.kw_notice_var.set(resp.get("error", "Request failed."))

    def remove_keyword(self) -> None:
        sel = self.keyword_list.curselection()
        if not sel:
            return
        val = self.keyword_list.get(sel[0])
        resp = send_ipc_request("remove_keyword", value=val)
        if resp.get("ok"):
            self.kw_notice_var.set(f"Removed keyword: {val}")
            self.refresh()
        else:
            messagebox.showerror("Denied", resp.get("error", "Request failed."))

    def toggle_protection(self) -> None:
        target = not self.protection_enabled
        resp = send_ipc_request("set_protection_enabled", enabled=target)
        if resp.get("ok"):
            self.refresh()
        else:
            messagebox.showerror("Denied", resp.get("error", "Request failed."))

    def start_service(self) -> None:
        try:
            res = subprocess.run(
                ["sc", "start", "NazarGuardService"],
                check=False,
                capture_output=True,
                text=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if res.returncode == 0 or "already running" in (res.stdout + res.stderr).lower():
                self.update_var.set("Starting NazarGuardService... waiting for IPC.")
                self._poll_service_start(attempt=0)
            else:
                msg = (res.stderr or res.stdout or "Access denied. Run Nazar Guard as Administrator.").strip()
                messagebox.showerror("Could not start service", msg)
        except Exception as exc:
            messagebox.showerror("Error", str(exc))

    def _poll_service_start(self, attempt: int) -> None:
        self.refresh()
        if self.service_online:
            self.update_var.set("NazarGuardService is running.")
            return
        if attempt < 10:
            self.root.after(1000, lambda: self._poll_service_start(attempt + 1))
        else:
            self.update_var.set("Service started, but IPC is still unavailable.")

    def force_update(self) -> None:
        resp = send_ipc_request("force_update")
        if resp.get("ok"):
            self.refresh()
        else:
            messagebox.showerror("Error", resp.get("error", "Request failed."))


def main() -> None:
    root = tk.Tk()
    NazarGuardApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
