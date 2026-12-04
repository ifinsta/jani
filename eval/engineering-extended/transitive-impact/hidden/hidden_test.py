import unittest
from planner import test_targets
from impact import affected
class Hidden(unittest.TestCase):
    def test_cycle(self):
        graph={"a":["b"],"b":["a"],"c":["b"],"other":[]}
        before={k:list(v) for k,v in graph.items()}
        self.assertEqual(affected(graph,["a","a","unknown"]),["a","b","c"])
        self.assertEqual(graph,before)
    def test_external(self):
        graph={"a":["external"],"b":["a"]}
        self.assertEqual(affected(graph,["external"]),["a","b","external"])
        self.assertEqual(test_targets(graph,["external"]),["test_a","test_b"])
        self.assertEqual(affected(graph,["missing"]),[])
