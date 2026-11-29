"""Registry contract tests; simulated Jani evaluator, never candidate execution."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import lab_registry as lab


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "registry.sqlite3"
        self.db = lab.connect(self.path, create=True)
        self.addCleanup(self.db.close)
        self.plan = dict(version="jani-lab/plan/v1", tenantId="local", scenarioLabel="case", hypothesis="Improve the baseline", objective="stable_regression_fixed", sourceRunId="run-1", findingId="mir-" + "a" * 24, keyId="verifier", image="rust@sha256:" + "e" * 64, expectedTests=20, timeoutSeconds=60, baselineSha256="a" * 64, candidateSha256="b" * 64, suiteSha256="c" * 64, runnerSha256="d" * 64)
        self.raw = lab.encode(self.plan)
        self.pin = lab.sha(self.raw)
        self.receipt = lab.encode({kind: [{"signature": ch * 128} for ch in chars] for kind, chars in (("baseline", "abc"), ("candidate", "def"))})
        self.result = dict(version="jani-lab/v1", tenantId="local", sourceRunId="run-1", findingId=self.plan["findingId"], scenarioId=self.pin, baselineRevision="a" * 64, candidateRevision="b" * 64, suiteSha256="c" * 64, evaluatorSha256="d" * 64, environmentSha256=lab.sha((self.plan["image"] + "|network=none|readonly|no-new-privileges|pids=256|mem=2g|cpus=2").encode()), verifierKeyId="verifier", expectedTestsPerTrial=20, repetitions=3, signatureVerified=True, requiresHumanApproval=True, autoApplied=False, decision="review_candidate", reason="stable_regression_fixed", evidenceDigest="f" * 64)

    def register(self):
        return lab.register(self.db, self.raw, self.pin)

    def record(self, result=None):
        return lab.record(self.db, self.pin, self.receipt, "1" * 64, Mock(return_value=self.result if result is None else result))

    def test_persists_across_reopen_and_requires_recheck(self):
        self.register()
        recorded = self.record()
        db = lab.connect(self.path)
        try:
            history = lab.history(db, recorded["head"])
            self.assertEqual(history["events"], 2)
            self.assertEqual(history["trust"], "historical_not_reverified")
            self.assertEqual(history["experiments"][0]["results"][0]["outcome"], "objective_supported")
            verifier = Mock(return_value=self.result)
            checked = lab.recheck(db, self.result["evidenceDigest"], verifier)
            verifier.assert_called_once_with(self.receipt)
            self.assertEqual(checked["trust"], "reverified_by_jani")
            self.assertFalse(checked["autoApplied"])
        finally:
            db.close()

    def test_unregistered_plan_never_invokes_verifier(self):
        verify = Mock()
        with self.assertRaises(lab.RegistryError):
            lab.record(self.db, self.pin, self.receipt, "1" * 64, verify)
        verify.assert_not_called()

    def test_unchanged_plan_pin_and_duplicate_rejected(self):
        with self.assertRaises(lab.RegistryError):
            lab.register(self.db, self.raw + b" ", self.pin)
        self.register()
        with self.assertRaises(lab.RegistryError):
            self.register()
        self.assertEqual(lab.history(self.db)["events"], 1)

    def test_retains_negative_and_different_objective_results(self):
        self.register()
        result = dict(self.result, reason="improvement_not_demonstrated", decision="not_proven")
        self.assertEqual(self.record(result)["outcome"], "objective_not_demonstrated")
        other = dict(self.result, reason="stable_performance_improvement", evidenceDigest="e" * 64)
        self.assertEqual(self.record(other)["outcome"], "objective_not_demonstrated")
        self.assertEqual(len(lab.history(self.db)["experiments"][0]["results"]), 2)

    def test_replay_rejected_even_if_receipt_whitespace_changes(self):
        self.register()
        self.record()
        with self.assertRaises(lab.RegistryError):
            lab.record(self.db, self.pin, self.receipt + b" ", "1" * 64, Mock(return_value=self.result))
        self.assertEqual(lab.history(self.db)["events"], 2)

    def test_mismatched_result_never_persisted(self):
        self.register()
        for key, value in (("scenarioId", "9" * 64), ("tenantId", "other"), ("autoApplied", True), ("signatureVerified", False), ("suiteSha256", "9" * 64), ("expectedTestsPerTrial", True)):
            with self.subTest(key=key), self.assertRaises(lab.RegistryError):
                self.record(dict(self.result, **{key: value}))
        self.assertEqual(lab.history(self.db)["events"], 1)

    def test_verifier_rejection_does_not_record(self):
        self.register()
        with self.assertRaises(lab.RegistryError):
            lab.record(self.db, self.pin, self.receipt, "1" * 64, Mock(side_effect=lab.RegistryError("bad signature")))
        self.assertEqual(lab.history(self.db)["events"], 1)

    def test_changed_fresh_evaluation_rejected(self):
        self.register()
        self.record()
        with self.assertRaises(lab.RegistryError):
            lab.recheck(self.db, self.result["evidenceDigest"], Mock(return_value=dict(self.result, reason="stable_performance_improvement")))

    def test_chain_tamper_and_external_head_truncation(self):
        self.register()
        head = self.record()["head"]
        self.db.execute("UPDATE events SET payload=? WHERE seq=2", (b"{}",))
        with self.assertRaises(lab.RegistryError):
            lab.history(self.db)
        self.db.execute("DELETE FROM events WHERE seq=2")
        with self.assertRaises(lab.RegistryError):
            lab.history(self.db, head)

    def test_init_refuses_existing_db_and_invalid_plan_types(self):
        with self.assertRaises(FileExistsError):
            lab.connect(self.path, create=True)
        for field, value in (("expectedTests", True), ("tenantId", "other"), ("objective", "auto_apply")):
            raw = lab.encode(dict(self.plan, **{field: value}))
            with self.assertRaises(lab.RegistryError):
                lab.register(self.db, raw, lab.sha(raw))

    def test_pinned_binary_invocation_and_failure(self):
        binary = Path(self.tmp.name) / "jani"
        binary.write_bytes(b"test binary")
        key = "verifier:" + "a" * 64
        with patch.object(lab.subprocess, "run") as run:
            with self.assertRaises(lab.RegistryError):
                lab.verifier(binary, "0" * 64, self.tmp.name, key, self.receipt)
            run.assert_not_called()
            run.return_value = Mock(returncode=0, stdout=lab.encode(self.result))
            self.assertEqual(lab.verifier(binary, lab.sha(binary.read_bytes()), self.tmp.name, key, self.receipt), self.result)
            args = run.call_args.args[0]
            self.assertEqual(args[1:3], ["lab", "evaluate"])
            self.assertEqual(args[-2:], ["--lab-key", key])
            self.assertEqual(run.call_args.kwargs["timeout"], 60)
            run.return_value = Mock(returncode=2, stdout=b"")
            with self.assertRaises(lab.RegistryError):
                lab.verifier(binary, lab.sha(binary.read_bytes()), self.tmp.name, key, self.receipt)

    def test_noncanonical_receipt_signatures_and_duplicate_json_rejected(self):
        self.register()
        verify = Mock()
        for raw in (self.receipt.replace(b"a" * 128, b"A" * 128), b'{"baseline":[],"baseline":[]}'):
            with self.assertRaises(lab.RegistryError):
                lab.record(self.db, self.pin, raw, "1" * 64, verify)
        verify.assert_not_called()


if __name__ == "__main__":
    unittest.main()
