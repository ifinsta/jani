import unittest
from recovery import next_action
def record(phase="owned",id="r1"):return {"name":"job","phase":phase,"id":id}
def remote(state="running",id="r1",name="job"):return {"name":name,"id":id,"state":state}
class Hidden(unittest.TestCase):
    def test_identity(self):
        for x in (remote(name="other"),remote(id="r2"),remote(id=None)):self.assertEqual(next_action(record("release_intent"),x),"escalate")
    def test_release(self):
        self.assertEqual(next_action(record("release_intent"),remote("absent")),"mark_released")
        self.assertEqual(next_action(record("release_intent"),remote()),"retry_release")
        self.assertEqual(next_action(record("release_intent"),remote("unknown")),"escalate")
    def test_owned(self):
        self.assertEqual(next_action(record(),remote()),"observe")
        self.assertEqual(next_action(record(),remote("absent")),"escalate")
