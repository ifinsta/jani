import unittest

import rules

class Visible(unittest.TestCase):
    def test_total_counts_every_amount(self):
        self.assertEqual(rules.invoice_total([10, 20], 3), 36)
