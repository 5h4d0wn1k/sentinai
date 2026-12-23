import unittest

from sentinai.models import next_id


class NextIdTests(unittest.TestCase):
    def test_empty_used_starts_at_one(self):
        self.assertEqual(next_id("INS", []), "INS-1")

    def test_returns_max_plus_one(self):
        self.assertEqual(next_id("INS", ["INS-1", "INS-2"]), "INS-3")
        self.assertEqual(next_id("INS", ["INS-10", "INS-2"]), "INS-11")

    def test_ignores_items_without_trailing_number(self):
        self.assertEqual(next_id("INS", ["INS-alpha", "INS-4"]), "INS-5")
        self.assertEqual(next_id("INS", ["INS-alpha"]), "INS-1")


if __name__ == "__main__":
    unittest.main()
