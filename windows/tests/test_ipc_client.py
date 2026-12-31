from __future__ import annotations

import json
import struct
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from service import ipc_client


class _FakePipeError(Exception):
    def __init__(self, code: int, msg: str = "pipe error") -> None:
        super().__init__(code, msg)
        self.winerror = code


def _pack_response(payload: dict) -> bytes:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return struct.pack("<I", len(raw)) + raw


class IpcClientRetryTests(unittest.TestCase):
    def _make_fake_modules(self, create_side_effects, response_payload: dict | None = None):
        packed = _pack_response(response_payload or {"ok": True, "protection_enabled": True})
        read_state = {"offset": 0}

        def fake_create_file(*_args, **_kwargs):
            effect = create_side_effects.pop(0)
            if isinstance(effect, Exception):
                raise effect
            return effect

        def fake_read_file(_handle, n):
            start = read_state["offset"]
            end = start + n
            read_state["offset"] = end
            return 0, packed[start:end]

        win32file = types.SimpleNamespace(
            GENERIC_READ=1,
            GENERIC_WRITE=2,
            OPEN_EXISTING=3,
            CreateFile=fake_create_file,
            WriteFile=lambda *_args, **_kwargs: (0, 0),
            FlushFileBuffers=lambda *_args, **_kwargs: None,
            ReadFile=fake_read_file,
            CloseHandle=lambda *_args, **_kwargs: None,
        )
        wait_calls = []
        win32pipe = types.SimpleNamespace(
            WaitNamedPipe=lambda name, timeout: wait_calls.append((name, timeout)),
        )
        return win32file, win32pipe, wait_calls

    def test_retries_on_pipe_busy_using_wait_named_pipe(self) -> None:
        effects = [_FakePipeError(231, "All pipe instances are busy"), "handle"]
        win32file, win32pipe, wait_calls = self._make_fake_modules(effects)
        with mock.patch.dict(sys.modules, {"win32file": win32file, "win32pipe": win32pipe}):
            resp = ipc_client.send_ipc_request("get_status")

        self.assertTrue(resp.get("ok"))
        self.assertEqual(wait_calls, [(ipc_client.PIPE_NAME, 250)])

    def test_retries_on_file_not_found_and_succeeds(self) -> None:
        effects = [_FakePipeError(2, "The system cannot find the file specified"), "handle"]
        win32file, win32pipe, _ = self._make_fake_modules(effects)
        with (
            mock.patch.dict(sys.modules, {"win32file": win32file, "win32pipe": win32pipe}),
            mock.patch("service.ipc_client.time.sleep") as m_sleep,
        ):
            resp = ipc_client.send_ipc_request("get_status")

        self.assertTrue(resp.get("ok"))
        m_sleep.assert_called_once()

    def test_stops_immediately_on_non_retryable_error(self) -> None:
        effects = [_FakePipeError(5, "Access denied"), "handle"]
        win32file, win32pipe, wait_calls = self._make_fake_modules(effects)
        with (
            mock.patch.dict(sys.modules, {"win32file": win32file, "win32pipe": win32pipe}),
            mock.patch("service.ipc_client.time.sleep") as m_sleep,
        ):
            resp = ipc_client.send_ipc_request("get_status")

        self.assertFalse(resp.get("ok"))
        self.assertEqual(resp.get("code"), 503)
        self.assertEqual(wait_calls, [])
        m_sleep.assert_not_called()


if __name__ == "__main__":
    unittest.main()
