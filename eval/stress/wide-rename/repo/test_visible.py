import unittest

import money
from reports.r00 import line_00

class Visible(unittest.TestCase):
    def test_new_name(self):
        self.assertEqual(money.format_cents(305), "3.05")
        self.assertEqual(line_00(1), "item 0: 0.01")
