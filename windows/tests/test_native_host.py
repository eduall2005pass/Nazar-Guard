"""Unit tests for the read-only Native Messaging Host."""

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from native_host.nazar_guard_host import (
    handle_request,
    read_native_message,
    write_native_message,
)


class NativeHostTests(unittest.TestCase):
    def test_framing_roundtrip(self):
        buf = io.BytesIO()
        msg = {"action": "get_status", "ok": True}
        write_native_message(buf, msg)
        buf.seek(0)
        decoded = read_native_message(buf)
        self.assertEqual(decoded, msg)

    def test_rejects_unauthorized_write_actions(self):
        for action in ["add_domain", "remove_domain", "stop_service", "set_config", "delete"]:
            resp = handle_request({"action": action})
            self.assertFalse(resp["ok"])
            self.assertIn("read-only", resp["error"].lower())

    def test_missing_snapshot_graceful(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "sync.json"
            resp = handle_request({"action": "get_status"}, sync_path=missing)
            self.assertTrue(resp["ok"])
            self.assertFalse(resp["available"])
            self.assertEqual(resp["managed_hosts_domains"], 0)

    def test_reads_public_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "sync.json"
            snap.write_text(
                json.dumps({
                    "service_version": "1.1.0",
                    "last_reconcile_utc": "2026-12-31T06:00:00+00:00",
                    "managed_hosts_domains": 1234,
                    "keywords": ["bad-term-one", "bad-term-two"],
                }),
                encoding="utf-8",
            )
            st = handle_request({"action": "get_status"}, sync_path=snap)
            self.assertTrue(st["ok"])
            self.assertTrue(st["available"])
            self.assertEqual(st["managed_hosts_domains"], 1234)
            self.assertEqual(st["keyword_count"], 2)

            kw = handle_request({"action": "get_keywords"}, sync_path=snap)
            self.assertEqual(kw["keywords"], ["bad-term-one", "bad-term-two"])


if __name__ == "__main__":
    unittest.main()
