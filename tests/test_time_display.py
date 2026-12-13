import unittest

from time_display import fmt_left


class TimeDisplayTest(unittest.TestCase):
    def test_boundaries(self):
        for seconds, expected in [
            (-1, "0 мин"), (0, "0 мин"), (0.1, "меньше минуты"),
            (59.9, "меньше минуты"), (60, "1 мин"),
            (3599, "59 мин"), (3600, "1 ч 0 мин"), (3660, "1 ч 1 мин"),
        ]:
            with self.subTest(seconds=seconds):
                self.assertEqual(fmt_left(seconds), expected)
