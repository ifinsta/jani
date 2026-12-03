import unittest

import rules

class Hidden(unittest.TestCase):
    def test_totals(self):
        self.assertEqual(rules.invoice_total([5], 20), 8)
        self.assertEqual(rules.invoice_total([0, -1, 7], 1), 8)
        self.assertEqual(rules.invoice_total([], 1), 0)

    def test_rules_are_intact(self):
        for i in range(900):
            self.assertEqual(getattr(rules, f"rule_{i:04d}")(100), 100 + i % 17)
