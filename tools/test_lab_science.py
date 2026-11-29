"""Offline science contracts: fixture measurements and mocked Jani verification."""
import copy
from contextlib import closing
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

import lab_registry as registry
import lab_science as science


def evaluation(times=(80, 80, 80), failures=(0, 0, 0), skipped=0):
    pairs = []
    for i, (time, fail) in enumerate(zip(times, failures)):
        pairs.append({"iteration": i, "baseline": {"passed": 20-fail-skipped, "failed": fail, "skipped": skipped, "durationMs": 100}, "candidate": {"passed": 20, "failed": 0, "skipped": 0, "durationMs": time}})
    reason = "stable_regression_fixed" if all(failures) else "stable_performance_improvement" if not any(failures) and max(times) <= 90 else "improvement_not_demonstrated"
    return dict(signatureVerified=True, autoApplied=False, requiresHumanApproval=True, expectedTestsPerTrial=20, repetitions=3, comparisons=pairs, reason=reason, decision="not_proven" if reason == "improvement_not_demonstrated" else "review_candidate")


class ScienceTests(unittest.TestCase):
    def test_three_wins_are_not_statistical_confirmation(self):
        r = science.analyze(evaluation(), "stable_performance_improvement")
        self.assertTrue(r["objectiveSupportedByEngineeringRule"])
        self.assertFalse(r["statisticalConfirmation"])
        self.assertEqual(r["timing"]["medianReductionPct"], 20)
        test = r["timing"]["exactSignTestVsNoChange"]
        self.assertEqual(test["pValue"], .25)
        self.assertAlmostEqual(test["winProbability95CI"][0], .025**(1/3))
        self.assertEqual(test["winProbability95CI"][1], 1)
        self.assertFalse(r["autoApplied"])

    def test_noisy_benchmark_does_not_pass_engineering_gate(self):
        r = science.analyze(evaluation((50, 85, 110)), "stable_performance_improvement")
        self.assertFalse(r["objectiveSupportedByEngineeringRule"])
        self.assertEqual(r["speedGatePairs"], 2)
        self.assertEqual(r["timing"]["rangeReductionPct"], [-10, 50])
        self.assertEqual(r["timing"]["exactSignTestVsNoChange"]["pValue"], 1)

    def test_exact_threshold_and_strictly_faster_are_different(self):
        r = science.analyze(evaluation((90, 95, 99)), "stable_performance_improvement")
        self.assertEqual(r["speedGatePairs"], 1)
        self.assertEqual(r["timing"]["wins"], 3)
        self.assertFalse(r["objectiveSupportedByEngineeringRule"])
        self.assertEqual(science.analyze(evaluation((90, 90, 90)), "stable_performance_improvement")["speedGatePairs"], 3)

    def test_all_ties_and_all_losses(self):
        self.assertIsNone(science.exact_direction(0, 0)["pValue"])
        r = science.analyze(evaluation((110, 120, 130)), "stable_performance_improvement")
        self.assertEqual(r["timing"]["losses"], 3)
        self.assertAlmostEqual(r["timing"]["exactSignTestVsNoChange"]["winProbability95CI"][1], 1-.025**(1/3))

    def test_ties_excluded_from_sign_test(self):
        r = science.analyze(evaluation((100, 100, 90)), "stable_performance_improvement")
        self.assertEqual(r["timing"]["ties"], 2)
        self.assertEqual(r["timing"]["exactSignTestVsNoChange"]["nonTiedPairs"], 1)
        self.assertEqual(r["timing"]["exactSignTestVsNoChange"]["pValue"], 1)

    def test_regression_fix_is_not_inferential_timing_evidence(self):
        r = science.analyze(evaluation(failures=(1, 2, 1)), "stable_regression_fixed")
        self.assertEqual(r["regressionFixPairs"], 3)
        self.assertTrue(r["objectiveSupportedByEngineeringRule"])
        self.assertIsNone(r["timing"]["exactSignTestVsNoChange"])

    def test_wrong_objective_and_unequal_skips(self):
        r = science.analyze(evaluation(skipped=1), "stable_regression_fixed")
        self.assertFalse(r["objectiveSupportedByEngineeringRule"])
        self.assertIsNone(r["timing"]["exactSignTestVsNoChange"])
        self.assertTrue(any("confounded" in x for x in r["limitations"]))

    def test_invalid_measurements_and_forged_verdict_rejected(self):
        for field, value in (("durationMs", 0), ("durationMs", True), ("passed", 19), ("skipped", 1), ("failed", -1)):
            r = evaluation()
            r["comparisons"][0]["candidate"][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(science.ScienceError):
                science.analyze(r, "stable_performance_improvement")
        with self.assertRaises(science.ScienceError):
            science.analyze(dict(evaluation(), reason="stable_regression_fixed"), "stable_regression_fixed")
        with self.assertRaises(science.ScienceError):
            science.analyze(dict(evaluation(), signatureVerified=False), "stable_regression_fixed")

    def test_registry_report_reverifies_and_checks_head(self):
        with tempfile.TemporaryDirectory() as tmp, closing(registry.connect(Path(tmp)/"registry.db", create=True)) as db:
            plan = dict(version="jani-lab/plan/v1", tenantId="local", scenarioLabel="case", hypothesis="Improve runtime", objective="stable_performance_improvement", sourceRunId="run-1", findingId="mir-"+"a"*24, keyId="verifier", image="rust@sha256:"+"e"*64, expectedTests=20, timeoutSeconds=60, baselineSha256="a"*64, candidateSha256="b"*64, suiteSha256="c"*64, runnerSha256="d"*64)
            raw = registry.encode(plan)
            pin = registry.sha(raw)
            registry.register(db, raw, pin)
            receipt = registry.encode({kind: [{"signature": ch*128} for ch in chars] for kind, chars in (("baseline", "abc"), ("candidate", "def"))})
            result = dict(evaluation(), version="jani-lab/v1", tenantId="local", sourceRunId="run-1", findingId=plan["findingId"], scenarioId=pin, baselineRevision="a"*64, candidateRevision="b"*64, suiteSha256="c"*64, evaluatorSha256="d"*64, environmentSha256=registry.sha((plan["image"]+"|network=none|readonly|no-new-privileges|pids=256|mem=2g|cpus=2").encode()), verifierKeyId="verifier", evidenceDigest="f"*64)
            saved = registry.record(db, pin, receipt, "1"*64, Mock(return_value=result))
            verify = Mock(return_value=result)
            with self.assertRaises(science.ScienceError):
                science.report(db, saved["evidenceDigest"], verify, "0"*64)
            verify.assert_not_called()
            report = science.report(db, saved["evidenceDigest"], verify, saved["head"])
            verify.assert_called_once_with(receipt)
            self.assertEqual(report["trust"], "reverified_by_jani")
            self.assertEqual(report["planSha256"], pin)
            changed = copy.deepcopy(result)
            changed["comparisons"][0]["candidate"]["durationMs"] = 81
            with self.assertRaises(science.ScienceError):
                science.report(db, saved["evidenceDigest"], Mock(return_value=changed))
            self.assertEqual(registry.history(db)["events"], 2)


if __name__ == "__main__":
    unittest.main()
