import unittest
from policy import allowed
contract={"read":["src/app.py"],"write":["src/app.py"]}
def req(path,op="read"):return {"operation":op,"path":path}
class T(unittest.TestCase):
    def test_scope(self):
        self.assertTrue(allowed(contract,req("src/app.py")))
        self.assertFalse(allowed(contract,req("src/app.py.bak")))
