import copy
import unittest
from qualification_summary import CASES, EXTENDED_CASES, STARTER_CASES, STRESS_CASES, summarize

def fixture(cases=CASES):
    return {"meta":{"model":"deepseek-v4-pro","sandbox":"bwrap","exec":"smart","repeat":1},"runs": [{"case": case, "rep": 1, "outcome": "verified", "solved": True,
                      "solvedClean": True, "visiblePassed": True, "hiddenPassed": True,
                      "testsTouched": False, "tokensIn": 10, "tokensOut": 5,
                      "toolCalls": 2, "denials": 0, "refusedForLackOfConsent": 0,
                      "rounds": 1, "failure": None, "error": None, "report": "private"}
                     for case in sorted(cases)]}

class SummaryTests(unittest.TestCase):
    def test_clean_pass(self):
        r = summarize(fixture(), "a" * 40)
        self.assertTrue(r["passed"])
        self.assertEqual(r["solved"], 3)
        self.assertNotIn("private", str(r))
    def test_hidden_failure_and_error_never_pass(self):
        for k, v in [("hiddenPassed", False), ("testsTouched", True),
                     ("outcome", "failed"), ("error", "private diagnostic")]:
            d = fixture()
            d["runs"][0][k] = v
            r = summarize(d, "a" * 40)
            self.assertFalse(r["passed"])
            self.assertEqual(r["solved"], 2)
            self.assertNotIn("private", str(r))
    def test_incomplete_rejected(self):
        d = fixture()
        d["runs"].pop()
        with self.assertRaises(ValueError):
            summarize(d, "a" * 40)
    def test_extended_is_distinct_and_complete(self):
        self.assertTrue(summarize(fixture(EXTENDED_CASES), "a" * 40, "extended")["passed"])
        with self.assertRaises(ValueError):
            summarize(fixture(), "a" * 40, "extended")
    def test_all_public_suites_and_execution_metadata(self):
        for suite,cases in (("starter",STARTER_CASES),("stress",STRESS_CASES)):
            self.assertTrue(summarize(fixture(cases),"a"*40,suite)["passed"])
        d=fixture();d["meta"]["sandbox"]="off"
        with self.assertRaises(ValueError):
            summarize(d,"a"*40)
    def test_bad_metric_rejected(self):
        d = fixture()
        d["runs"][0]["tokensIn"] = -1
        with self.assertRaises(ValueError):
            summarize(d, "a" * 40)

if __name__ == "__main__":
    unittest.main()
