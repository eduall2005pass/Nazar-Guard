"""Nazar Guard Desktop UI (tkinter) - styled after the original Nazar Guard extension.

Permissions (enforced on the backend by NazarGuardService):
  - Standard User:
      * View protection status & filter lists
      * Add blocked websites & keywords (add-only)
      * Trigger manual update ("Update enabled lists now")
      * Enable existing filter lists & add new https:// filter URLs (add/enable-only)
      * CANNOT disable filter lists, remove entries, pause protection, or uninstall
  - Administrator:
      * Full control over everything
"""

from __future__ import annotations

import sys
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

from service.ipc_client import send_ipc_request

# Theme colors matched to original extension
BG_ROOT      = "#101b17"
BG_HEADER    = "#214533"
BG_CARD      = "#192a21"
BG_CARD_ALT  = "#1d2d24"
BG_INPUT     = "#101b17"
BG_BTN       = "#244936"
BG_BTN_HOVER = "#2d5b43"
BG_PRIMARY   = "#a5e7b8"
BG_PRIMARY_H = "#bff0cd"
BG_DANGER    = "#4a2323"
BG_DANGER_H  = "#632e2e"

BORDER       = "#42634d"
BORDER_SUB   = "#385444"
BORDER_INPUT = "#4e725b"

FG_TEXT      = "#e7f1eb"
FG_MUTED     = "#b0c4b7"
FG_GOLD      = "#f3d789"
FG_WARN      = "#f0ce82"
FG_MINT      = "#8de8b2"
FG_BLUE      = "#8dbaff"
FG_DARK      = "#10261a"
FG_DANGER    = "#ff9b9b"

FONT_FAMILY  = "Segoe UI"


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
    btn.bind("<Enter>", lambda _e: btn.configure(bg=hover_bg))
    btn.bind("<Leave>", lambda _e: btn.configure(bg=bg))
    return btn


class NazarGuardApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Nazar Guard")
        self.root.geometry("820x780")
        self.root.minsize(660, 600)
        self.root.configure(bg=BG_ROOT)

        self.is_admin = False
        self.protection_enabled = True
        self.logo_img: tk.PhotoImage | None = None
        self._load_logo()

        self._filters_key = None
        self._build_ui()
        self._tick()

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
        # 1. Header bar
        header = tk.Frame(self.root, bg=BG_HEADER, padx=18, pady=12)
        header.pack(fill="x")

        brand = tk.Frame(header, bg=BG_HEADER)
        brand.pack(side="left")

        if self.logo_img is not None:
            tk.Label(brand, image=self.logo_img, bg=BG_HEADER, bd=0).pack(side="left", padx=(0, 10))
        else:
            tk.Label(brand, text="◉", bg=BG_HEADER, fg=FG_GOLD, font=(FONT_FAMILY, 20, "bold")).pack(
                side="left", padx=(0, 8)
            )

        title_wrap = tk.Frame(brand, bg=BG_HEADER)
        title_wrap.pack(side="left")
        tk.Label(title_wrap, text="Nazar Guard", bg=BG_HEADER, fg=FG_GOLD, font=(FONT_FAMILY, 16, "bold")).pack(
            anchor="w"
        )
        self.role_var = tk.StringVar(value="Checking verified Windows role...")
        tk.Label(title_wrap, textvariable=self.role_var, bg=BG_HEADER, fg=FG_TEXT, font=(FONT_FAMILY, 9)).pack(
            anchor="w"
        )

        self.pill_var = tk.StringVar(value="● Connecting")
        self.pill_lbl = tk.Label(
            header,
            textvariable=self.pill_var,
            bg="#152f23",
            fg=FG_WARN,
            font=(FONT_FAMILY, 10, "bold"),
            padx=12,
            pady=5,
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        self.pill_lbl.pack(side="right")

        # Scrollable main body
        outer = tk.Frame(self.root, bg=BG_ROOT)
        outer.pack(fill="both", expand=True)

        canvas = tk.Canvas(outer, bg=BG_ROOT, highlightthickness=0, bd=0)
        scrollbar = tk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        self.body = tk.Frame(canvas, bg=BG_ROOT, padx=20, pady=16)

        self.body.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        self._body_win = canvas.create_window((0, 0), window=self.body, anchor="nw")
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(self._body_win, width=e.width))
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        canvas.bind_all("<MouseWheel>", lambda e: canvas.yview_scroll(int(-1 * (e.delta / 120)), "units"))

        # 2. Status Card
        status_card = self._make_card(self.body)
        sc_inner = tk.Frame(status_card, bg=BG_CARD, padx=18, pady=14)
        sc_inner.pack(fill="x")

        sc_top = tk.Frame(sc_inner, bg=BG_CARD)
        sc_top.pack(fill="x")

        self.status_title_var = tk.StringVar(value="Windows Protection Service")
        tk.Label(
            sc_top, textvariable=self.status_title_var, bg=BG_CARD, fg=FG_TEXT, font=(FONT_FAMILY, 12, "bold")
        ).pack(side="left")

        btn_row = tk.Frame(sc_top, bg=BG_CARD)
        btn_row.pack(side="right")
        # Available to BOTH Standard Users and Administrators!
        self.update_btn = _make_button(
            btn_row, "Update enabled lists now", self.force_update, padx=10, pady=4
        )
        self.update_btn.pack(side="left", padx=(0, 6))
        self.toggle_btn = _make_button(
            btn_row,
            "Disable",
            self.toggle_protection,
            bg=BG_DANGER,
            fg=FG_DANGER,
            hover_bg=BG_DANGER_H,
            border="#733939",
            padx=10,
            pady=4,
        )

        tiles = tk.Frame(sc_inner, bg=BG_CARD)
        tiles.pack(fill="x", pady=(12, 8))
        for i in range(3):
            tiles.columnconfigure(i, weight=1, uniform="stat")

        self.dns_count_var = tk.StringVar(value="0")
        self.dom_count_var = tk.StringVar(value="0")
        self.kw_count_var  = tk.StringVar(value="0")

        self._make_stat_tile(tiles, 0, "DNS blocked domains", self.dns_count_var, FG_MINT)
        self._make_stat_tile(tiles, 1, "Manual websites", self.dom_count_var, FG_GOLD)
        self._make_stat_tile(tiles, 2, "Blocked keywords", self.kw_count_var, FG_BLUE)

        self.sync_var = tk.StringVar(value="Last sync: checking...")
        tk.Label(sc_inner, textvariable=self.sync_var, bg=BG_CARD, fg=FG_MUTED, font=(FONT_FAMILY, 8)).pack(
            anchor="w"
        )

        self.update_var = tk.StringVar(value="")
        tk.Label(sc_inner, textvariable=self.update_var, bg=BG_CARD, fg=FG_BLUE, font=(FONT_FAMILY, 9),
                 wraplength=730, justify="left").pack(anchor="w", pady=(4, 0))
        self.progress = ttk.Progressbar(sc_inner, mode="indeterminate")

        # 3. Manual Blocklist Card
        dom_card = self._make_card(self.body)
        dc = tk.Frame(dom_card, bg=BG_CARD, padx=18, pady=14)
        dc.pack(fill="x")

        tk.Label(dc, text="Manual blocklist", bg=BG_CARD, fg=FG_TEXT, font=(FONT_FAMILY, 12, "bold")).pack(
            anchor="w"
        )
        tk.Label(
            dc,
            text="Add a website to lock it system-wide. The domain and its subdomains are blocked across all browsers.",
            bg=BG_CARD,
            fg=FG_MUTED,
            font=(FONT_FAMILY, 9),
            wraplength=730,
            justify="left",
        ).pack(anchor="w", pady=(2, 10))

        dom_row = tk.Frame(dc, bg=BG_CARD)
        dom_row.pack(fill="x")
        self.domain_entry = tk.Entry(
            dom_row,
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_MINT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_INPUT,
            highlightcolor=FG_MINT,
            font=(FONT_FAMILY, 10),
        )
        self.domain_entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        self.domain_entry.bind("<Return>", lambda _e: self.add_domain())

        _make_button(
            dom_row, "Add domain", self.add_domain, bg=BG_PRIMARY, fg=FG_DARK, hover_bg=BG_PRIMARY_H, border=BG_PRIMARY, bold=True, padx=14, pady=6
        ).pack(side="left")

        self.dom_notice_var = tk.StringVar(value="")
        tk.Label(dc, textvariable=self.dom_notice_var, bg=BG_CARD, fg=FG_WARN, font=(FONT_FAMILY, 9), wraplength=730, justify="left").pack(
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
            selectbackground=BG_HEADER,
            selectforeground=FG_GOLD,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_SUB,
            font=("Consolas", 9),
        )
        self.rm_domain_btn = _make_button(
            self.dom_list_wrap, "Remove selected (Admin)", self.remove_domain, bg=BG_DANGER, fg=FG_DANGER, hover_bg=BG_DANGER_H, border="#733939", padx=10, pady=4
        )

        # 4. Keyword Blocklist Card
        kw_card = self._make_card(self.body)
        kc = tk.Frame(kw_card, bg=BG_CARD, padx=18, pady=14)
        kc.pack(fill="x")

        tk.Label(kc, text="Keyword blocklist", bg=BG_CARD, fg=FG_TEXT, font=(FONT_FAMILY, 12, "bold")).pack(
            anchor="w"
        )
        tk.Label(
            kc,
            text="Add a word or phrase. Browser tabs whose title contains it are closed.",
            bg=BG_CARD,
            fg=FG_MUTED,
            font=(FONT_FAMILY, 9),
            wraplength=730,
            justify="left",
        ).pack(anchor="w", pady=(2, 10))

        kw_row = tk.Frame(kc, bg=BG_CARD)
        kw_row.pack(fill="x")
        self.keyword_entry = tk.Entry(
            kw_row,
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_MINT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_INPUT,
            highlightcolor=FG_MINT,
            font=(FONT_FAMILY, 10),
        )
        self.keyword_entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        self.keyword_entry.bind("<Return>", lambda _e: self.add_keyword())

        _make_button(
            kw_row, "Add keyword", self.add_keyword, bg=BG_PRIMARY, fg=FG_DARK, hover_bg=BG_PRIMARY_H, border=BG_PRIMARY, bold=True, padx=14, pady=6
        ).pack(side="left")

        self.kw_notice_var = tk.StringVar(value="")
        tk.Label(kc, textvariable=self.kw_notice_var, bg=BG_CARD, fg=FG_WARN, font=(FONT_FAMILY, 9), wraplength=730, justify="left").pack(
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
            selectbackground=BG_HEADER,
            selectforeground=FG_GOLD,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_SUB,
            font=("Consolas", 9),
        )
        self.rm_keyword_btn = _make_button(
            self.kw_list_wrap, "Remove selected (Admin)", self.remove_keyword, bg=BG_DANGER, fg=FG_DANGER, hover_bg=BG_DANGER_H, border="#733939", padx=10, pady=4
        )

        # 5. Online Filter Lists & Add-Only Filter URL Card
        filters_card = self._make_card(self.body)
        fc = tk.Frame(filters_card, bg=BG_CARD, padx=18, pady=14)
        fc.pack(fill="x")

        fc_top = tk.Frame(fc, bg=BG_CARD)
        fc_top.pack(fill="x")
        tk.Label(fc_top, text="Blocklist filters & update links", bg=BG_CARD, fg=FG_TEXT, font=(FONT_FAMILY, 12, "bold")).pack(
            side="left"
        )
        self.filter_interval_var = tk.StringVar(value="Auto-updates every 8 hours")
        tk.Label(fc_top, textvariable=self.filter_interval_var, bg=BG_CARD, fg=FG_MUTED, font=(FONT_FAMILY, 8)).pack(
            side="right"
        )

        tk.Label(
            fc,
            text="Anyone can add/enable filter URLs and trigger manual updates. Once enabled, Standard Users cannot disable or remove filter lists.",
            bg=BG_CARD,
            fg=FG_MUTED,
            font=(FONT_FAMILY, 9),
            wraplength=730,
            justify="left",
        ).pack(anchor="w", pady=(2, 10))

        # Add custom https:// filter URL row (Standard User + Admin)
        add_url_row = tk.Frame(fc, bg=BG_CARD)
        add_url_row.pack(fill="x", pady=(0, 6))
        self.filter_url_entry = tk.Entry(
            add_url_row,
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
            add_url_row,
            "Add & enable URL",
            self.add_filter_url,
            bg=BG_PRIMARY,
            fg=FG_DARK,
            hover_bg=BG_PRIMARY_H,
            border=BG_PRIMARY,
            bold=True,
            padx=12,
            pady=5,
        ).pack(side="left")

        self.filter_notice_var = tk.StringVar(value="Enter a valid https:// blocklist URL (hosts, domains, or adblock format).")
        tk.Label(
            fc, textvariable=self.filter_notice_var, bg=BG_CARD, fg=FG_WARN, font=(FONT_FAMILY, 8), wraplength=730, justify="left"
        ).pack(anchor="w", pady=(0, 10))

        self.filters_container = tk.Frame(fc, bg=BG_CARD)
        self.filters_container.pack(fill="x")

        # 6. Footer note
        tk.Label(
            self.body,
            text=(
                "Standard Users can add/enable protections and run manual updates, enforced by "
                "NazarGuardService via Windows token impersonation. Disabling, removing, or uninstalling requires an Administrator."
            ),
            bg=BG_ROOT,
            fg=FG_MUTED,
            font=(FONT_FAMILY, 8),
            wraplength=730,
            justify="left",
        ).pack(anchor="w", pady=(2, 8))

    def _make_stat_tile(
        self, parent: tk.Frame, col: int, label: str, var: tk.StringVar, accent: str
    ) -> None:
        tile = tk.Frame(
            parent, bg=BG_CARD_ALT, highlightthickness=1, highlightbackground=BORDER_SUB, padx=12, pady=10
        )
        pad_r = 8 if col < 2 else 0
        tile.grid(row=0, column=col, sticky="ew", padx=(0, pad_r))
        tk.Label(tile, textvariable=var, bg=BG_CARD_ALT, fg=accent, font=(FONT_FAMILY, 16, "bold")).pack(anchor="w")
        tk.Label(tile, text=label, bg=BG_CARD_ALT, fg=FG_MUTED, font=(FONT_FAMILY, 8)).pack(anchor="w")

    def _render_filters(self, filters_resp: dict) -> None:
        key = repr((filters_resp, self.update_lists, self.is_admin))
        if key == self._filters_key:
            return  # nothing changed; avoid flicker
        self._filters_key = key
        for child in self.filters_container.winfo_children():
            child.destroy()

        if not filters_resp.get("ok"):
            tk.Label(
                self.filters_container,
                text="Restart NazarGuardService to view online filter list URLs.",
                bg=BG_CARD,
                fg=FG_MUTED,
                font=(FONT_FAMILY, 9),
            ).pack(anchor="w")
            return

        hrs = filters_resp.get("update_interval_hours", 8)
        self.filter_interval_var.set(f"Auto-updates every {hrs} hours")

        for item in filters_resp.get("filters", []):
            fid = item.get("id", "")
            name = item.get("name", fid)
            enabled = bool(item.get("enabled", False))
            is_custom = bool(item.get("custom", False))
            urls = item.get("urls", [])
            last_err = item.get("last_error", "")

            row = tk.Frame(
                self.filters_container,
                bg=BG_CARD_ALT,
                highlightthickness=1,
                highlightbackground=BORDER_SUB,
                padx=12,
                pady=10,
            )
            row.pack(fill="x", pady=(0, 8))

            left = tk.Frame(row, bg=BG_CARD_ALT)
            left.pack(side="left", fill="x", expand=True, padx=(0, 12))

            label_name = f"{name} (Custom)" if is_custom else name
            tk.Label(left, text=label_name, bg=BG_CARD_ALT, fg=FG_TEXT, font=(FONT_FAMILY, 10, "bold")).pack(anchor="w")

            for u in urls:
                tk.Label(left, text=u, bg=BG_CARD_ALT, fg=FG_BLUE, font=("Consolas", 8), wraplength=540, justify="left").pack(anchor="w")

            if last_err:
                tk.Label(left, text=f"Last error: {last_err}", bg=BG_CARD_ALT, fg=FG_WARN, font=(FONT_FAMILY, 8), wraplength=540, justify="left").pack(anchor="w", pady=(2, 0))

            if fid in self.update_lists:
                tk.Label(left, text=self.update_lists[fid], bg=BG_CARD_ALT, fg=FG_MINT, font=(FONT_FAMILY, 8),
                         wraplength=540, justify="left").pack(anchor="w", pady=(2, 0))

            right = tk.Frame(row, bg=BG_CARD_ALT)
            right.pack(side="right")

            status_txt = "● On" if enabled else "Off"
            status_fg = FG_MINT if enabled else FG_MUTED
            tk.Label(right, text=status_txt, bg=BG_CARD_ALT, fg=status_fg, font=(FONT_FAMILY, 9, "bold")).pack(anchor="e", pady=(0, 4))

            btns = tk.Frame(right, bg=BG_CARD_ALT)
            btns.pack(anchor="e")

            if not enabled:
                # Both Standard User and Admin can ENABLE a filter list.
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
                # Only Admin can DISABLE an enabled filter list.
                _make_button(
                    btns,
                    "Disable",
                    lambda f=fid: self.disable_filter(f),
                    bg=BG_DANGER,
                    fg=FG_DANGER,
                    hover_bg=BG_DANGER_H,
                    border="#733939",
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
                    border="#733939",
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
        url = self.filter_url_entry.get().strip()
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
            self.filter_url_entry.delete(0, tk.END)
            self.filter_notice_var.set(resp.get("message", "Filter URL added and download triggered."))
            self.refresh()
        else:
            self.filter_notice_var.set(resp.get("error", "Could not add filter URL."))

    def _tick(self) -> None:
        """Refresh by itself: every second during an update, otherwise every 5 seconds."""
        delay = 5000
        try:
            if self.refresh():
                delay = 1000
        finally:
            self.root.after(delay, self._tick)

    def _show_update_status(self) -> bool:
        resp = send_ipc_request("get_update_status")
        running = bool(resp.get("running"))
        self.update_lists = resp.get("lists", {})
        self.update_var.set(resp.get("message", ""))
        self.update_btn.configure(state="disabled" if running else "normal",
                                  text="Updating..." if running else "Update enabled lists now")
        if running and not self.progress.winfo_ismapped():
            self.progress.pack(fill="x", pady=(4, 0))
            self.progress.start(12)
        elif not running:
            self.progress.stop()
            self.progress.pack_forget()
        return running

    @staticmethod
    def _sync_listbox(box: tk.Listbox, items: list) -> None:
        if list(box.get(0, tk.END)) != items:  # keep the Admin's selection otherwise
            box.delete(0, tk.END)
            box.insert(tk.END, *items)

    def refresh(self) -> bool:
        st = send_ipc_request("get_status")
        if not st.get("ok"):
            self.pill_var.set("● Offline")
            self.pill_lbl.configure(fg=FG_DANGER)
            self.status_title_var.set("NazarGuardService unreachable")
            self.role_var.set(st.get("error", "Cannot connect to service"))
            return False

        self.is_admin = st.get("role") == "administrator"
        self.protection_enabled = bool(st.get("protection_enabled", True))

        if self.protection_enabled:
            self.pill_var.set("● On")
            self.pill_lbl.configure(fg=FG_MINT)
            self.status_title_var.set("Windows Protection Active")
        else:
            self.pill_var.set("● Paused")
            self.pill_lbl.configure(fg=FG_WARN)
            self.status_title_var.set("Protection Paused (Admin)")

        role_text = "Administrator (Full Control)" if self.is_admin else "Standard User (Add-Only)"
        self.role_var.set(f"{role_text} · {st.get('username', '')}")

        self.dns_count_var.set(f"{st.get('dns_blocked_domains', 0):,}")
        self.dom_count_var.set(f"{st.get('manual_domain_count', 0):,}")
        self.kw_count_var.set(f"{st.get('keyword_count', 0):,}")
        self.sync_var.set(f"Last sync: {st.get('last_reconcile_utc', 'never')}")

        if self.is_admin:
            self.toggle_btn.configure(text="Disable" if self.protection_enabled else "Enable")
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
        val = self.domain_entry.get().strip()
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
            self.domain_entry.delete(0, tk.END)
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
        val = self.keyword_entry.get().strip()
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
            self.keyword_entry.delete(0, tk.END)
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
