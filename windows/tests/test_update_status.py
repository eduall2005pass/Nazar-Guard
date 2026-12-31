import unittest

from service import update_status


class UpdateStatusTests(unittest.TestCase):
    def test_lifecycle_with_second_request(self):
        update_status.queue()
        update_status.begin()
        update_status.item("a", "List A", "Downloading...")
        update_status.queue()
        update_status.finish()
        self.assertTrue(update_status.snapshot()["running"])
        update_status.begin()
        update_status.finish()
        self.assertFalse(update_status.snapshot()["running"])
