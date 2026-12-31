import unittest

from agent.title_agent import compile_keywords, title_matches


class TitleMatchTests(unittest.TestCase):
    def check(self, keyword, title):
        return title_matches(title, compile_keywords([keyword]))

    def test_search_title_and_variants(self):
        self.assertTrue(self.check("bad phrase", "Bad Phrase - Google Search - Google Chrome"))
        self.assertTrue(self.check("bad phrase", "bad+phrase - Bing"))

    def test_whole_words_only(self):
        self.assertFalse(self.check("sex", "Essex County - Mozilla Firefox"))

    def test_bengali_vowel_sign_is_part_of_word(self):
        self.assertTrue(self.check("খারাপ", "খারাপ - Google Search"))
        self.assertFalse(self.check("খারাপ", "খারাপি নিয়ে লেখা"))

    def test_browser_name_is_ignored(self):
        self.assertFalse(self.check("edge", "News - Microsoft\u200b Edge"))


if __name__ == "__main__":
    unittest.main()
