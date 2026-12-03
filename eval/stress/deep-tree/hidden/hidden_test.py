import unittest

from shop.shipping.rates.zones.bands import parcel_band
from shop.billing.helper_00 import scale_billing_00

class Hidden(unittest.TestCase):
    def test_edges(self):
        self.assertEqual([parcel_band(g) for g in (1, 500, 501, 2000, 2001)], [1, 1, 2, 2, 3])

    def test_neighbours_untouched(self):
        self.assertEqual(scale_billing_00(3), 3)
