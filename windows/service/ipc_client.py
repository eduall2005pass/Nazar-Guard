"""Client helper for sending length-prefixed JSON requests to NazarGuardIPC."""

from __future__ import annotations

import json
import struct
from typing import Any, Dict

PIPE_NAME = r"\\.\pipe\NazarGuardIPC"
MAX_MSG_BYTES = 128 * 1024


def send_ipc_request(action: str, **kwargs: Any) -> Dict[str, Any]:
    """Send one IPC request to the running NazarGuardService Named Pipe."""
    payload = {"action": action, **kwargs}
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_MSG_BYTES:
        return {"ok": False, "code": 400, "error": "Request too large."}

    try:
        import win32file
    except ImportError:
        return {
            "ok": False,
            "code": 503,
            "error": "pywin32 is required to communicate with NazarGuardService.",
        }

    handle = None
    try:
        handle = win32file.CreateFile(
            PIPE_NAME,
            win32file.GENERIC_READ | win32file.GENERIC_WRITE,
            0,
            None,
            win32file.OPEN_EXISTING,
            0,
            None,
        )
        win32file.WriteFile(handle, struct.pack("<I", len(encoded)) + encoded)
        win32file.FlushFileBuffers(handle)

        _, raw_len = win32file.ReadFile(handle, 4)
        if len(raw_len) < 4:
            return {"ok": False, "code": 502, "error": "Incomplete response from service."}
        resp_len = struct.unpack("<I", raw_len)[0]
        chunks = []
        remaining = resp_len
        while remaining > 0:
            _, part = win32file.ReadFile(handle, remaining)
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        return json.loads(b"".join(chunks).decode("utf-8"))
    except Exception as exc:
        return {"ok": False, "code": 503, "error": f"Cannot reach NazarGuardService: {exc}"}
    finally:
        if handle is not None:
            try:
                win32file.CloseHandle(handle)
            except Exception:
                pass
