import unittest
from planner import test_targets
from impact import affected
class T(unittest.TestCase):
    def test_transitive(self):
        graph={"api":["service"],"service":["db"],"db":[]}
        self.assertEqual(test_targets(graph,["db"]),["test_api","test_db","test_service"])
