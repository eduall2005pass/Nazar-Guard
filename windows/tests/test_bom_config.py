import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from service.blocklist_engine import load_json, read_list_file


class BomTests(unittest.TestCase):
    def test_files_with_bom_are_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "f"
            path.write_text('{"a": 1}', encoding="utf-8-sig")
            self.assertEqual(load_json(path, {}), {"a": 1})
            path.write_text("example.com\n", encoding="utf-8-sig")
            self.assertEqual(read_list_file(path), ["example.com"])


if __name__ == "__main__":
    unittest.main()
