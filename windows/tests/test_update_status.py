import unittest

from service import update_status


class UpdateStatusTests(unittest.TestCase):
    def test_lifecycle_with_second_request(self):
        update_status.queue()
        update_status.begin(total_lists=2)
        update_status.item("a", "List A", "Downloading...")
        update_status.item("a", "List A", "Updated: 100 domains (+15 new)", done=True, new_domains=15, list_domains=100)
        snap = update_status.snapshot()
        self.assertEqual(snap["total_lists"], 2)
        self.assertEqual(snap["completed_lists"], 1)
        self.assertEqual(snap["new_domains_total"], 15)
        self.assertEqual(snap["domains_total"], 100)
        self.assertIn("[1/2]", snap["message"])
        update_status.queue()
        update_status.finish()
        self.assertTrue(update_status.snapshot()["running"])
        update_status.begin(total_lists=1)
        update_status.item("b", "List B", "Updated: 50 domains (+5 new)", done=True, new_domains=5, list_domains=50)
        update_status.finish()
        final = update_status.snapshot()
        self.assertFalse(final["running"])
        self.assertIn("+5 new", final["message"])
