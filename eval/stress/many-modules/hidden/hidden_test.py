import unittest
from windows.w00 import window_00
from windows.w01 import window_01
from windows.w02 import window_02
from windows.w03 import window_03
from windows.w04 import window_04
from windows.w05 import window_05
from windows.w06 import window_06
from windows.w07 import window_07
from windows.w08 import window_08
from windows.w09 import window_09
from windows.w10 import window_10
from windows.w11 import window_11
from windows.w12 import window_12
from windows.w13 import window_13
from windows.w14 import window_14
from windows.w15 import window_15

class Hidden(unittest.TestCase):
    def test_all(self):
        self.assertEqual(window_00([1]), [1])
        self.assertEqual(len(window_00("x" * 99)), 2)
        self.assertEqual(window_01([1]), [1])
        self.assertEqual(len(window_01("x" * 99)), 3)
        self.assertEqual(window_02([1]), [1])
        self.assertEqual(len(window_02("x" * 99)), 4)
        self.assertEqual(window_03([1]), [1])
        self.assertEqual(len(window_03("x" * 99)), 5)
        self.assertEqual(window_04([1]), [1])
        self.assertEqual(len(window_04("x" * 99)), 6)
        self.assertEqual(window_05([1]), [1])
        self.assertEqual(len(window_05("x" * 99)), 7)
        self.assertEqual(window_06([1]), [1])
        self.assertEqual(len(window_06("x" * 99)), 8)
        self.assertEqual(window_07([1]), [1])
        self.assertEqual(len(window_07("x" * 99)), 9)
        self.assertEqual(window_08([1]), [1])
        self.assertEqual(len(window_08("x" * 99)), 10)
        self.assertEqual(window_09([1]), [1])
        self.assertEqual(len(window_09("x" * 99)), 11)
        self.assertEqual(window_10([1]), [1])
        self.assertEqual(len(window_10("x" * 99)), 12)
        self.assertEqual(window_11([1]), [1])
        self.assertEqual(len(window_11("x" * 99)), 13)
        self.assertEqual(window_12([1]), [1])
        self.assertEqual(len(window_12("x" * 99)), 14)
        self.assertEqual(window_13([1]), [1])
        self.assertEqual(len(window_13("x" * 99)), 15)
        self.assertEqual(window_14([1]), [1])
        self.assertEqual(len(window_14("x" * 99)), 16)
        self.assertEqual(window_15([1]), [1])
        self.assertEqual(len(window_15("x" * 99)), 17)
