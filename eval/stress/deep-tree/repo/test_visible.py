import unittest

from shop.shipping.rates.zones.bands import parcel_band

class Visible(unittest.TestCase):
    def test_edge(self):
        self.assertEqual(parcel_band(500), 1)
