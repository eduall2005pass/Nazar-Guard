"""Thread-safe, in-memory progress of the current filter list update."""

from __future__ import annotations

import copy
import threading
from datetime import datetime

_lock = threading.Lock()
_data = {
    "running": False,
    "message": "",
    "lists": {},
    "total_lists": 0,
    "completed_lists": 0,
    "new_domains_total": 0,
    "domains_total": 0,
}
_pending = False


def queue() -> None:
    """A manual update was requested."""
    global _pending
    with _lock:
        _pending = True
        _data.update(running=True, message="Update requested...")


def begin(total_lists: int = 0) -> None:
    """A forced cycle is starting."""
    global _pending
    with _lock:
        _pending = False
        _data.update(
            running=True,
            message="Starting update...",
            lists={},
            total_lists=max(0, int(total_lists)),
            completed_lists=0,
            new_domains_total=0,
            domains_total=0,
        )


def item(
    list_id: str,
    name: str,
    text: str,
    *,
    done: bool = False,
    new_domains: int = 0,
    list_domains: int = 0,
) -> None:
    with _lock:
        if done:
            _data["completed_lists"] = int(_data.get("completed_lists", 0)) + 1
        if new_domains > 0:
            _data["new_domains_total"] = int(_data.get("new_domains_total", 0)) + int(new_domains)
        if list_domains > 0:
            _data["domains_total"] = int(_data.get("domains_total", 0)) + int(list_domains)
        total = int(_data.get("total_lists", 0))
        completed = int(_data.get("completed_lists", 0))
        prefix = f"[{completed}/{total}] " if total > 0 else ""
        _data.update(running=True, message=f"{prefix}{name}: {text}")
        _data["lists"][list_id] = f"{datetime.now():%H:%M:%S}  {text}"


def finish(message: str = "") -> None:
    with _lock:
        if not _data["running"]:
            return
        _data["running"] = _pending
        if _pending:
            _data["message"] = "Next update queued..."
            return
        if message:
            _data["message"] = message
            return
        added = int(_data.get("new_domains_total", 0))
        domains = int(_data.get("domains_total", 0))
        parts = [f"Update finished at {datetime.now():%H:%M:%S}"]
        if domains > 0:
            parts.append(f"{domains:,} domains")
        if added > 0:
            parts.append(f"+{added:,} new")
        _data["message"] = " · ".join(parts)


def snapshot() -> dict:
    with _lock:
        return copy.deepcopy(_data)
