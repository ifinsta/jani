"""Offline contract tests for tools/lab_runner.py; never start Docker."""
import hashlib
import json
import tempfile
from unittest.mock import patch
import unittest
from pathlib import Path

import lab_runner as lab


class LabRunnerTests(unittest.TestCase):
    def test_signing_contract_is_domain_separated_and_length_prefixed(self):
        proof = {
            "version": lab.VERSION, "tenantId": "t",
            "sourceRunId": "r", "findingId": "mir-" + "a" * 24,
            "scenarioId": "case", "iteration": 0,
            "revisionSha256": "a" * 64, "suiteSha256": "b" * 64,
            "evaluatorSha256": "c" * 64, "environmentSha256": "d" * 64,
            "passed": 20, "failed": 0, "skipped": 0,
            "durationMs": 100, "completed": True,
        }
        wire = lab.signature_bytes(proof)
        self.assertTrue(wire.startswith(b"jani-lab/independent-trial/v1\0"))
        self.assertEqual(wire[30:38], len(lab.VERSION).to_bytes(8, "big"))
        changed = dict(proof, passed=19)
        self.assertNotEqual(wire, lab.signature_bytes(changed))

    def test_snapshot_is_reproducible_and_does_not_mount_env(self):
        with tempfile.TemporaryDirectory() as base:
            root = Path(base)
            source = root / "input"
            source.mkdir()
            (source / "Cargo.toml").write_text("[package]\nname='x'\n")
            (source / ".env").write_text("SECRET=must_not_copy")
            (source / ".git").mkdir()
            (source / ".git" / "config").write_text("private")
            digest_a = lab.copy_and_digest(source, root / "a")
            digest_b = lab.copy_and_digest(source, root / "b")
            self.assertEqual(digest_a, digest_b)
            self.assertFalse((root / "a" / ".env").exists())
            self.assertFalse((root / "a" / ".git").exists())
            self.assertEqual((root / "a" / "Cargo.toml").stat().st_mode & 0o444, 0o444)

    def test_source_symlinks_are_denied(self):
        with tempfile.TemporaryDirectory() as base:
            root = Path(base)
            source = root / "input"
            source.mkdir()
            (source / "Cargo.toml").write_text("cargo")
            try:
                (source / "leak").symlink_to(source / "Cargo.toml")
            except OSError as error:
                self.skipTest(f"cannot create symlinks here: {error}")
            with self.assertRaises(lab.TrialError):
                lab.copy_and_digest(source, root / "output")

    def test_test_summary_contract(self):
        transcript = "test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
        self.assertEqual(lab.RESULT.findall(transcript), [("ok", "20", "0", "0")])


    def plan_fixture(self):
        expected = {
            "tenantId": "local", "sourceRunId": "run-1",
            "findingId": "mir-" + "a" * 24, "keyId": "verifier",
            "image": "rust@sha256:" + "e" * 64,
            "expectedTests": 20, "timeoutSeconds": 60,
            "baselineSha256": "a" * 64, "candidateSha256": "b" * 64,
            "suiteSha256": "c" * 64, "runnerSha256": "d" * 64,
        }
        plan = dict(expected, version=lab.PLAN_VERSION, scenarioLabel="regression",
                    hypothesis="Candidate fixes the independently reproduced regression.",
                    objective="stable_regression_fixed")
        return expected, plan

    def test_preregistered_plan_accepts_exact_pinned_inputs(self):
        expected, plan = self.plan_fixture()
        raw = json.dumps(plan).encode()
        self.assertEqual(lab.validate_plan(raw, lab.hex_digest(raw), expected), plan)

    def test_plan_rejects_changed_bytes_even_when_json_is_equivalent(self):
        expected, plan = self.plan_fixture()
        raw = json.dumps(plan).encode()
        with self.assertRaises(lab.TrialError):
            lab.validate_plan(raw + b" ", lab.hex_digest(raw), expected)

    def test_plan_rejects_changed_inputs_and_invalid_objective(self):
        expected, plan = self.plan_fixture()
        for field, value in (("candidateSha256", "f" * 64),
                             ("expectedTests", 21), ("timeoutSeconds", 61),
                             ("expectedTests", True), ("objective", "auto_apply"),
                             ("runnerSha256", "f" * 64), ("tenantId", "other")):
            with self.subTest(field=field, value=value):
                raw = json.dumps(dict(plan, **{field: value})).encode()
                with self.assertRaises(lab.TrialError):
                    lab.validate_plan(raw, lab.hex_digest(raw), expected)

    def test_plan_rejects_duplicates_unknown_fields_and_large_documents(self):
        expected, plan = self.plan_fixture()
        raw = json.dumps(plan).encode()
        for bad in (b'{"version":"duplicate",' + raw[1:],
                    json.dumps(dict(plan, autoApplied=True)).encode(),
                    raw + b" " * lab.MAX_PLAN_BYTES):
            with self.assertRaises(lab.TrialError):
                lab.validate_plan(bad, lab.hex_digest(bad), expected)

    def test_trial_order_alternates_and_contains_both_variants(self):
        for seed in ("0" * 64, "f" * 64):
            orders = [lab.trial_order(i, seed) for i in range(3)]
            self.assertEqual(orders[0], orders[2])
            self.assertEqual(orders[0], orders[1][::-1])
            self.assertEqual(set(orders[0]), {"baseline", "candidate"})

    def test_preregistered_runner_refuses_changed_snapshot_before_execution(self):
        with tempfile.TemporaryDirectory() as base:
            root = Path(base)
            for name in ("baseline", "candidate", "suite"):
                directory = root / name
                directory.mkdir()
                (directory / "Cargo.toml").write_text(name)
            key = root / "key.pem"
            key.write_text("not a real key; no signing should occur")
            expected, plan = self.plan_fixture()
            plan["runnerSha256"] = hashlib.sha256(Path(lab.__file__).read_bytes()).hexdigest()
            for name in ("baseline", "candidate", "suite"):
                plan[name + "Sha256"] = lab.copy_and_digest(root / name, root / (name + "-pin"))
            raw = json.dumps(plan).encode()
            plan_path = root / "plan.json"
            plan_path.write_bytes(raw)
            digest = lab.hex_digest(raw)
            argv = ["lab_runner.py", "--baseline", str(root / "baseline"),
                    "--candidate", str(root / "candidate"), "--suite", str(root / "suite"),
                    "--signing-key", str(key), "--output", str(root / "receipt.json"),
                    "--tenant", plan["tenantId"], "--source-run-id", plan["sourceRunId"],
                    "--finding-id", plan["findingId"], "--scenario", digest,
                    "--key-id", plan["keyId"], "--image", plan["image"],
                    "--expected-runner-sha256", plan["runnerSha256"],
                    "--expected-tests", str(plan["expectedTests"]),
                    "--timeout", str(plan["timeoutSeconds"]), "--plan", str(plan_path),
                    "--expected-plan-sha256", digest]
            (root / "candidate" / "Cargo.toml").write_text("changed after approval")
            with patch("sys.argv", argv), patch.object(lab, "run_trial") as trial:
                with self.assertRaisesRegex(lab.TrialError, "candidateSha256"):
                    lab.main()
                trial.assert_not_called()
            self.assertFalse((root / "receipt.json").exists())
            (root / "candidate" / "Cargo.toml").write_text("candidate")
            calls = []
            def fake_trial(directory, suite, image, expected_tests, timeout, iteration):
                calls.append((iteration, directory.name))
                return 20, 0, 0, 100
            with patch("sys.argv", argv), patch.object(lab, "run_trial", side_effect=fake_trial), patch.object(lab, "sign", return_value="a" * 128):
                self.assertEqual(lab.main(), 0)
            result = json.loads((root / "receipt.json").read_text())
            self.assertEqual(len(calls), 6)
            self.assertEqual(calls, [(i, name) for i in range(3) for name in lab.trial_order(i, digest)])
            self.assertTrue(all(r["proof"]["scenarioId"] == digest
                                for r in result["baseline"] + result["candidate"]))
            before = (root / "receipt.json").read_bytes()
            with patch("sys.argv", argv), patch.object(lab, "run_trial") as trial:
                with self.assertRaisesRegex(lab.TrialError, "already exist"):
                    lab.main()
                trial.assert_not_called()
            self.assertEqual((root / "receipt.json").read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
