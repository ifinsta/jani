import unittest

import importlib
import money

class Hidden(unittest.TestCase):
    def test_old_name_gone(self):
        self.assertFalse(hasattr(money, "fmt"))

    def test_every_caller(self):
        for n in range(24):
            module = importlib.import_module(f"reports.r{n:02d}")
            self.assertEqual(getattr(module, f"line_{n:02d}")(250), f"item {n}: 2.50")
