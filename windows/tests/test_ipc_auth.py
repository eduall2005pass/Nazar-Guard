"""Unit tests for server-side RBAC & authenticated IPC dispatcher."""

import logging
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from service.blocklist_engine import save_json
from service.ipc_auth import CallerIdentity, ServicePaths, dispatch_request


class IpcAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.paths = ServicePaths(
            config_path=root / "config.json",
            manual_domains_path=root / "manual_domains.txt",
            keywords_path=root / "keywords.txt",
            allowlist_path=root / "allowlist.txt",
            state_path=root / "state.json",
        )
        save_json(
            self.paths.config_path,
            {
                "protection_enabled": True,
                "update_interval_hours": 8,
                "filter_lists": [
                    {
                        "id": "oisd_nsfw",
                        "name": "OISD NSFW",
                        "enabled": False,
                        "urls": ["https://nsfw.oisd.nl/domainswild"],
                    }
                ],
            },
        )
        save_json(self.paths.state_path, {"managed_hosts_domains": 42, "last_reconcile_utc": "2026-12-31T07:00:00Z"})
        self.logger = logging.getLogger("test_ipc_auth")
        self.logger.handlers.clear()
        self.logger.addHandler(logging.NullHandler())

        self.std_user = CallerIdentity(is_admin=False, sid="S-1-5-21-1000-1001", username="PC\\StandardUser")
        self.admin_user = CallerIdentity(is_admin=True, sid="S-1-5-21-1000-500", username="PC\\Administrator")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_standard_user_can_view_and_add_only(self) -> None:
        woke = []
        st = dispatch_request({"action": "get_status"}, self.std_user, self.paths, self.logger)
        self.assertTrue(st["ok"])
        self.assertEqual(st["role"], "standard_user")
        self.assertEqual(st["managed_hosts_domains"], 42)

        add_d = dispatch_request(
            {"action": "add_domain", "value": "https://www.BadSite.org/path"},
            self.std_user,
            self.paths,
            self.logger,
            on_change=lambda f: woke.append(f),
        )
        self.assertTrue(add_d["ok"])
        self.assertEqual(add_d["value"], "badsite.org")
        self.assertEqual(woke, [False])

        # Duplicate add rejected cleanly
        dup_d = dispatch_request({"action": "add_domain", "value": "badsite.org"}, self.std_user, self.paths, self.logger)
        self.assertFalse(dup_d["ok"])
        self.assertEqual(dup_d["code"], 409)

        add_k = dispatch_request(
            {"action": "add_keyword", "value": "Explicit Term"},
            self.std_user,
            self.paths,
            self.logger,
            on_change=lambda f: woke.append(f),
        )
        self.assertTrue(add_k["ok"])
        self.assertEqual(add_k["value"], "explicit term")

        # Standard User CAN trigger manual update
        upd = dispatch_request(
            {"action": "force_update"},
            self.std_user,
            self.paths,
            self.logger,
            on_change=lambda f: woke.append(f),
        )
        self.assertTrue(upd["ok"])

        # Standard User CAN view & enable filter lists and add custom https:// URLs
        fl = dispatch_request({"action": "get_filter_lists"}, self.std_user, self.paths, self.logger)
        self.assertTrue(fl["ok"])
        self.assertEqual(len(fl["filters"]), 1)

        en = dispatch_request({"action": "enable_filter", "id": "oisd_nsfw"}, self.std_user, self.paths, self.logger)
        self.assertTrue(en["ok"])
        self.assertTrue(en["enabled"])

        add_u = dispatch_request(
            {"action": "add_filter_url", "url": "https://example.org/blocklist.txt"},
            self.std_user,
            self.paths,
            self.logger,
        )
        self.assertTrue(add_u["ok"])

        # Non-https URLs rejected
        bad_u = dispatch_request(
            {"action": "add_filter_url", "url": "http://insecure.example/list.txt"},
            self.std_user,
            self.paths,
            self.logger,
        )
        self.assertFalse(bad_u["ok"])
        self.assertEqual(bad_u["code"], 400)

        # Standard User CANNOT list actual domain/keyword entries (server-side 403)
        entries_denied = dispatch_request({"action": "list_entries"}, self.std_user, self.paths, self.logger)
        self.assertFalse(entries_denied["ok"])
        self.assertEqual(entries_denied["code"], 403)

    def test_standard_user_denied_all_admin_actions_even_with_spoofed_flags(self) -> None:
        dispatch_request({"action": "add_domain", "value": "locked.com"}, self.admin_user, self.paths, self.logger)
        dispatch_request({"action": "add_keyword", "value": "locked phrase"}, self.admin_user, self.paths, self.logger)

        forbidden = [
            {"action": "remove_domain", "value": "locked.com", "is_admin": True, "role": "administrator"},
            {"action": "remove_keyword", "value": "locked phrase", "is_admin": True},
            {"action": "allow_domain", "value": "locked.com", "is_admin": True},
            {"action": "remove_allow_domain", "value": "locked.com"},
            {"action": "set_protection_enabled", "enabled": False, "is_admin": True},
            {"action": "set_filter_enabled", "id": "oisd_nsfw", "enabled": False, "is_admin": True},
            {"action": "remove_filter_list", "id": "oisd_nsfw", "is_admin": True},
            {"action": "uninstall"},
        ]
        for req in forbidden:
            resp = dispatch_request(req, self.std_user, self.paths, self.logger)
            self.assertFalse(resp["ok"], f"Expected denial for {req}")
            self.assertIn(resp["code"], (400, 403))

    def test_administrator_has_full_control(self) -> None:
        woke = []
        dispatch_request({"action": "add_domain", "value": "example-bad.com"}, self.admin_user, self.paths, self.logger)
        dispatch_request({"action": "add_keyword", "value": "bad phrase"}, self.admin_user, self.paths, self.logger)
        self.assertTrue(dispatch_request({"action": "remove_domain", "value": "example-bad.com"}, self.admin_user, self.paths, self.logger)["ok"])
        self.assertTrue(dispatch_request({"action": "remove_keyword", "value": "bad phrase"}, self.admin_user, self.paths, self.logger)["ok"])
        self.assertTrue(dispatch_request({"action": "allow_domain", "value": "safe-site.org"}, self.admin_user, self.paths, self.logger)["ok"])
        self.assertTrue(dispatch_request({"action": "set_filter_enabled", "id": "oisd_nsfw", "enabled": True}, self.admin_user, self.paths, self.logger)["ok"])
        self.assertTrue(dispatch_request({"action": "set_filter_enabled", "id": "oisd_nsfw", "enabled": False}, self.admin_user, self.paths, self.logger)["ok"])
        self.assertTrue(dispatch_request({"action": "remove_filter_list", "id": "oisd_nsfw"}, self.admin_user, self.paths, self.logger)["ok"])

        pause = dispatch_request(
            {"action": "set_protection_enabled", "enabled": False},
            self.admin_user,
            self.paths,
            self.logger,
            on_change=lambda f: woke.append(f),
        )
        self.assertTrue(pause["ok"])
        self.assertFalse(pause["protection_enabled"])

        upd = dispatch_request(
            {"action": "force_update"},
            self.admin_user,
            self.paths,
            self.logger,
            on_change=lambda f: woke.append(f),
        )
        self.assertTrue(upd["ok"])
        self.assertEqual(woke, [False, True])


if __name__ == "__main__":
    unittest.main()
