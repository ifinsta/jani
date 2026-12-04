import unittest,hashlib
from release import eligible
payload=b"approved artifact"
commit="a"*40
def manifest():return {"commit":commit,"ci":"success","sha256":hashlib.sha256(payload).hexdigest()}
class Hidden(unittest.TestCase):
    def test_wrong_commit(self):self.assertFalse(eligible(manifest(),payload,"b"*40))
    def test_missing(self):
        for k in ("commit","ci","sha256"):
            m=manifest();del m[k];self.assertFalse(eligible(m,payload,commit))
    def test_invalid(self):
        for m in (None,[],{"commit":commit,"ci":"success","sha256":1}):self.assertFalse(eligible(m,payload,commit))
        m=manifest();m["commit"]="x"*40;self.assertFalse(eligible(m,payload,"x"*40))
