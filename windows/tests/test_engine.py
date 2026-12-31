"""Unit tests for Nazar Guard Windows blocklist & hosts engine."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from service.blocklist_engine import (
    HOSTS_END_MARKER,
    HOSTS_START_MARKER,
    PROTECTED_DOMAINS,
    build_managed_hosts_content,
    normalize_keyword,
    normalize_manual_domain,
    parse_filter_lines,
    strip_managed_hosts_section,
)


class BlocklistEngineTests(unittest.TestCase):
    def test_parse_multiple_formats_and_protected(self):
        lines = [
            "# comment",
            "! adblock comment",
            "0.0.0.0 bad-example.com",
            "127.0.0.1 another-bad.org # inline",
            "||adblock-bad.net^",
            "*.wild-bad.io",
            "plain-bad.co",
            "0.0.0.0 google.com",      # protected
            "||youtube.com^",          # protected
            "@@exception-site.com",
            "0.0.0.0 192.168.1.1",     # IPv4 skipped
            "invalid domain with space",
        ]
        res = parse_filter_lines(lines)
        self.assertEqual(
            res.blocks,
            {"bad-example.com", "another-bad.org", "adblock-bad.net", "wild-bad.io", "plain-bad.co"},
        )
        self.assertEqual(res.allows, {"exception-site.com"})
        self.assertFalse(res.blocks & PROTECTED_DOMAINS)

    def test_normalize_manual_domain(self):
        self.assertEqual(normalize_manual_domain("https://www.Example.COM/path?x=1"), "example.com")
        self.assertEqual(normalize_manual_domain("sub.site.org."), "sub.site.org")
        with self.assertRaises(ValueError):
            normalize_manual_domain("ftp://example.com")
        with self.assertRaises(ValueError):
            normalize_manual_domain("not a domain")
        with self.assertRaises(ValueError):
            normalize_manual_domain("*.wildcard.com")

    def test_normalize_keyword(self):
        self.assertEqual(normalize_keyword("  Bad   Phrase "), "bad phrase")
        with self.assertRaises(ValueError):
            normalize_keyword("ab")
        with self.assertRaises(ValueError):
            normalize_keyword("bad*word")

    def test_hosts_merge_preserves_existing_and_allowlist(self):
        existing = "127.0.0.1 localhost\n::1 localhost\n10.0.0.5 intranet.local\n"
        merged, count = build_managed_hosts_content(
            existing,
            ["bad-one.com", "allowed-one.com", "google.com", "bad-two.com"],
            allowlist={"allowed-one.com"},
            max_entries=10,
        )
        self.assertEqual(count, 2)
        self.assertIn("10.0.0.5 intranet.local", merged)
        self.assertIn(HOSTS_START_MARKER, merged)
        self.assertIn("0.0.0.0 bad-one.com", merged)
        self.assertIn("0.0.0.0 www.bad-one.com", merged)
        self.assertNotIn("allowed-one.com", merged)
        self.assertNotIn("0.0.0.0 google.com", merged)
        self.assertIn(HOSTS_END_MARKER, merged)

        # Updating again replaces only the managed section cleanly
        merged2, count2 = build_managed_hosts_content(
            merged, ["only-new.com"], allowlist=set(), max_entries=10
        )
        self.assertEqual(count2, 1)
        self.assertEqual(merged2.count(HOSTS_START_MARKER), 1)
        self.assertIn("0.0.0.0 only-new.com", merged2)
        self.assertNotIn("bad-one.com", merged2)
        self.assertIn("10.0.0.5 intranet.local", merged2)

        # Stripping removes only the managed section
        stripped = strip_managed_hosts_section(merged2)
        self.assertNotIn(HOSTS_START_MARKER, stripped)
        self.assertIn("10.0.0.5 intranet.local", stripped)


if __name__ == "__main__":
    unittest.main()
