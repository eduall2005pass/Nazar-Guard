"""Nazar Guard title agent: closes browser tabs whose window title has a blocked keyword.

Runs inside the signed-in user's session; started and watched by NazarGuardService.
Keywords come from the service's read-only snapshot (public/sync.json).
"""

from __future__ import annotations

import ctypes
import json
import re
import sys
import time
import unicodedata
from ctypes import wintypes
from pathlib import Path

SYNC_PATH = Path(r"C:\ProgramData\NazarGuard\public\sync.json")
BROWSERS = {"msedge.exe", "chrome.exe", "firefox.exe", "brave.exe", "opera.exe"}
# Browser names are removed so a keyword cannot match every window of a browser.
SUFFIX_RE = re.compile(
    r"\s*[-\u2013\u2014]\s*(microsoft edge|google chrome|mozilla firefox|brave|opera)"
    r"( \(?(inprivate|private browsing)\)?)?\s*$"
)


def clean(text: str) -> str:
    text = unicodedata.normalize("NFKC", text or "").lower()
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def compile_keywords(keywords) -> list:
    patterns = []
    for raw in keywords:
        parts = clean(raw).split() if isinstance(raw, str) else []
        if parts:
            body = r"[\s\-_+.]+".join(map(re.escape, parts))
            patterns.append(re.compile(f"(?=({body}))"))
    return patterns


def _is_word_char(char: str) -> bool:
    # Includes combining marks, so Bengali vowel signs count as part of a word.
    return unicodedata.category(char)[0] in "LMN"


def title_matches(title: str, patterns: list) -> bool:
    text = SUFFIX_RE.sub("", clean(title))
    for pattern in patterns:
        for match in pattern.finditer(text):
            start, end = match.start(1), match.end(1)
            if start and _is_word_char(text[start - 1]):
                continue
            if end < len(text) and _is_word_char(text[end]):
                continue
            return True
    return False


def load_keywords(path: Path = SYNC_PATH) -> list | None:
    """Return compiled patterns, or None if the snapshot cannot be read right now."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return compile_keywords(data.get("keywords", []))
    except (OSError, ValueError, AttributeError):
        return None


def run(beat_name: str) -> None:
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    user32.GetForegroundWindow.restype = wintypes.HWND
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.OpenEventW.restype = wintypes.HANDLE
    kernel32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.SetEvent.argtypes = [wintypes.HANDLE]

    def process_name(hwnd) -> str:
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        handle = kernel32.OpenProcess(0x1000, False, pid.value)  # QUERY_LIMITED_INFORMATION
        if not handle:
            return ""
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = wintypes.DWORD(len(buf))
            if not kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                return ""
            return buf.value.rsplit("\\", 1)[-1].lower()
        finally:
            kernel32.CloseHandle(handle)

    def window_title(hwnd) -> str:
        buf = ctypes.create_unicode_buffer(1024)
        user32.GetWindowTextW(hwnd, buf, len(buf))
        return buf.value

    def close_tab() -> None:
        for key, flags in ((0x11, 0), (0x57, 0), (0x57, 2), (0x11, 2)):  # Ctrl down, W, W up, Ctrl up
            user32.keybd_event(key, 0, flags, 0)

    beat = kernel32.OpenEventW(0x0002, False, beat_name) if beat_name else None
    patterns: list = []
    next_reload = 0.0
    last_hit, strikes = None, 0

    while True:
        if beat:
            kernel32.SetEvent(beat)
        if time.monotonic() >= next_reload:
            loaded = load_keywords()
            if loaded is not None:  # keep the previous list if a read fails
                patterns = loaded
            next_reload = time.monotonic() + 3

        hwnd = user32.GetForegroundWindow()
        hit = None
        if hwnd and patterns:
            title = window_title(hwnd)
            if process_name(hwnd) in BROWSERS and title_matches(title, patterns):
                hit = (hwnd, title)

        # Re-check right before sending keys so another window is never closed.
        if hit and user32.GetForegroundWindow() == hwnd and window_title(hwnd) == hit[1]:
            strikes = strikes + 1 if hit == last_hit else 1
            if strikes <= 3:
                close_tab()
            else:
                user32.ShowWindow(hwnd, 6)  # SW_MINIMIZE: the tab refused to close
            last_hit = hit
            time.sleep(0.8)
        else:
            last_hit, strikes = None, 0
            time.sleep(0.4)


if __name__ == "__main__":
    args = sys.argv[1:]
    run(args[args.index("--beat") + 1] if "--beat" in args else "")
