"""Client helper for sending length-prefixed JSON requests to NazarGuardIPC."""

from __future__ import annotations

import json
import struct
import time
from typing import Any, Dict

PIPE_NAME = r"\\.\pipe\NazarGuardIPC"
MAX_MSG_BYTES = 128 * 1024

# Transient Windows Named Pipe error codes caused by rapid back-to-back requests.
_ERROR_FILE_NOT_FOUND = 2
_ERROR_BROKEN_PIPE = 109
_ERROR_PIPE_BUSY = 231
_ERROR_NO_DATA = 232
_RETRYABLE_WINERRORS = {
    _ERROR_FILE_NOT_FOUND,
    _ERROR_BROKEN_PIPE,
    _ERROR_PIPE_BUSY,
    _ERROR_NO_DATA,
}


def _extract_winerror(exc: Exception) -> int | None:
    winerr = getattr(exc, "winerror", None)
    if isinstance(winerr, int):
        return winerr
    if exc.args and isinstance(exc.args[0], int):
        return exc.args[0]
    return None


def send_ipc_request(action: str, retries: int = 5, **kwargs: Any) -> Dict[str, Any]:
    """Send one IPC request to the running NazarGuardService Named Pipe with transient retry."""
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

    try:
        import win32pipe
    except ImportError:
        win32pipe = None

    last_exc: Exception | None = None
    attempts = max(1, int(retries))

    for attempt in range(attempts):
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
            last_exc = exc
            winerr = _extract_winerror(exc)
            if attempt + 1 < attempts and winerr in _RETRYABLE_WINERRORS:
                if winerr == _ERROR_PIPE_BUSY and win32pipe is not None:
                    try:
                        win32pipe.WaitNamedPipe(PIPE_NAME, 250)
                        continue
                    except Exception:
                        pass
                time.sleep(0.05 * (attempt + 1))
                continue
            break
        finally:
            if handle is not None:
                try:
                    win32file.CloseHandle(handle)
                except Exception:
                    pass

    return {"ok": False, "code": 503, "error": f"Cannot reach NazarGuardService: {last_exc}"}
