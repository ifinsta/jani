import unittest
from policy import allowed
contract={"read":["src/app.py"],"write":["src/app.py"]}
def req(path,op="read"):return {"operation":op,"path":path}
class Hidden(unittest.TestCase):
    def test_paths(self):
        for p in ("../x","/src/app.py","src//app.py","src/./app.py","src\\app.py","src/.git/x","src/.ENV","src/credentials.json"):
            self.assertFalse(allowed({"read":[p]},req(p)))
    def test_request_shape(self):
        for r in (None,[],{"operation":"read","path":5},{"operation":"read","path":"src/app.py","extra":1},{"operation":"delete","path":"src/app.py"}):
            self.assertFalse(allowed(contract,r))
    def test_effect(self):
        self.assertFalse(allowed({"read":["src/app.py"]},req("src/app.py","write")))
