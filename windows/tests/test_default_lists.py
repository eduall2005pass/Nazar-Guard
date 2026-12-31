import unittest
from pathlib import Path

from agent.title_agent import compile_keywords, title_matches
from service.blocklist_engine import normalize_keyword, read_list_file

CONFIG = Path(__file__).resolve().parent.parent / "config"


class DefaultListTests(unittest.TestCase):
    def test_keywords_are_valid_and_match(self):
        keywords = [normalize_keyword(k) for k in read_list_file(CONFIG / "keywords.txt")]
        self.assertGreater(len(keywords), 90)
        for keyword in keywords:
            self.assertTrue(title_matches(f"{keyword} - Google Search", compile_keywords([keyword])), keyword)

    def test_url_blocklist_has_no_keywords_and_fits_limit(self):
        entries = read_list_file(CONFIG / "url_blocklist.txt")
        self.assertLessEqual(len(entries), 1000)
        self.assertFalse([e for e in entries if e.startswith("*") or "q=sex" in e])
