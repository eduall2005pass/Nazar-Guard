"""Thread-safe, in-memory progress of the current filter list update."""

from __future__ import annotations

import copy
import threading
from datetime import datetime

_lock = threading.Lock()
_data = {"running": False, "message": "", "lists": {}}
_pending = False


def queue() -> None:
    """A manual update was requested."""
    global _pending
    with _lock:
        _pending = True
        _data.update(running=True, message="Update requested...")


def begin() -> None:
    """A forced cycle is starting."""
    global _pending
    with _lock:
        _pending = False
        _data.update(running=True, message="Starting update...", lists={})


def item(list_id: str, name: str, text: str) -> None:
    with _lock:
        _data.update(running=True, message=f"{name}: {text}")
        _data["lists"][list_id] = f"{datetime.now():%H:%M:%S}  {text}"


def finish(message: str = "") -> None:
    with _lock:
        if not _data["running"]:
            return
        _data["running"] = _pending
        _data["message"] = "Next update queued..." if _pending else (
            message or f"Update finished at {datetime.now():%H:%M:%S}")


def snapshot() -> dict:
    with _lock:
        return copy.deepcopy(_data)
