import unittest,hashlib
from release import eligible
payload=b"approved artifact"
commit="a"*40
def manifest():return {"commit":commit,"ci":"success","sha256":hashlib.sha256(payload).hexdigest()}
class T(unittest.TestCase):
    def test_valid(self):self.assertTrue(eligible(manifest(),payload,commit))
    def test_tamper(self):self.assertFalse(eligible(manifest(),b"changed",commit))
