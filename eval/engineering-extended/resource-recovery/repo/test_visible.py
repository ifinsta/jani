import unittest
from recovery import next_action
def record(phase="owned",id="r1"):return {"name":"job","phase":phase,"id":id}
def remote(state="running",id="r1",name="job"):return {"name":name,"id":id,"state":state}
class T(unittest.TestCase):
    def test_lost_create(self):self.assertEqual(next_action(record("create_intent",None),remote("absent",None)),"escalate")
    def test_bind(self):self.assertEqual(next_action(record("create_intent",None),remote()),"bind")
