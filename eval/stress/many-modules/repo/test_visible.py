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

class Visible(unittest.TestCase):
    def test_all(self):
        self.assertEqual(window_00(list(range(40))), list(range(40))[-2:])
        self.assertEqual(window_01(list(range(40))), list(range(40))[-3:])
        self.assertEqual(window_02(list(range(40))), list(range(40))[-4:])
        self.assertEqual(window_03(list(range(40))), list(range(40))[-5:])
        self.assertEqual(window_04(list(range(40))), list(range(40))[-6:])
        self.assertEqual(window_05(list(range(40))), list(range(40))[-7:])
        self.assertEqual(window_06(list(range(40))), list(range(40))[-8:])
        self.assertEqual(window_07(list(range(40))), list(range(40))[-9:])
        self.assertEqual(window_08(list(range(40))), list(range(40))[-10:])
        self.assertEqual(window_09(list(range(40))), list(range(40))[-11:])
        self.assertEqual(window_10(list(range(40))), list(range(40))[-12:])
        self.assertEqual(window_11(list(range(40))), list(range(40))[-13:])
        self.assertEqual(window_12(list(range(40))), list(range(40))[-14:])
        self.assertEqual(window_13(list(range(40))), list(range(40))[-15:])
        self.assertEqual(window_14(list(range(40))), list(range(40))[-16:])
        self.assertEqual(window_15(list(range(40))), list(range(40))[-17:])
