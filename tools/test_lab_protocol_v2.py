"""Real Ed25519 verification over synthetic experiment bundles; no live trials."""
import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import lab_protocol_v2 as lab


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.private = self.root / "private.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(self.private)], check=True, capture_output=True)
        self.key = subprocess.check_output(["openssl", "pkey", "-in", str(self.private), "-pubout", "-outform", "DER"])
        self.plan = dict(version=lab.VERSION, experimentId="1"*64, discoveryEvidenceSha256="2"*64, discoverySuiteSha256="3"*64, suiteSha256="4"*64, baselineSha256="5"*64, candidateSha256="6"*64, evaluatorSha256="7"*64, environmentSha256="8"*64, verifierKeySha256=lab.sha(self.key), seed="9"*64, pairs=8, timeoutMs=1000, budgetMs=16000, familySize=2, objective="performance", thresholdBps=1000, targetTest=None, testIds=[f"test{i:02}" for i in range(10)])

    def bundle(self):
        p = self.plan
        result = {k: p[k] for k in ("version", "experimentId", "evaluatorSha256", "environmentSha256", "suiteSha256")}
        result["planSha256"] = lab.sha(encode(p))
        result["trials"] = [dict(pair=i, variant=kind, trialId=lab.sha(f"{i}:{kind}".encode()), revisionSha256=p[kind+"Sha256"], durationMs=100 if kind == "baseline" else 80, tests=dict.fromkeys(p["testIds"], "pass")) for i, kind in lab.schedule(p)]
        return result

    def sign(self, raw):
        message = self.root / "message"
        message.write_bytes(lab.DOMAIN + raw)
        return subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(self.private), "-in", str(message)])

    def evaluate(self, bundle=None):
        raw = encode(self.bundle() if bundle is None else bundle)
        plan = encode(self.plan)
        return lab.evaluate(plan, lab.sha(plan), raw, self.sign(raw), self.key)

    def test_real_signature_and_conditional_threshold(self):
        r = self.evaluate()
        self.assertEqual(r["wins"], 8)
        self.assertEqual(r["pValue"], 1/256)
        self.assertEqual(r["bonferroniPValue"], 2/256)
        self.assertTrue(r["conditionalThresholdEvidence"])
        self.assertFalse(r["statisticalConfirmation"])
        self.assertFalse(r["autoApplied"])

    def test_balanced_deterministic_schedule(self):
        for n in (6, 7, 40):
            self.plan["pairs"] = n
            order = lab.schedule(self.plan)
            self.assertEqual(order, lab.schedule(self.plan))
            self.assertEqual(sum(kind == "baseline" for _, kind in order[::2]), n//2)
            self.assertEqual(len(set(order)), 2*n)

    def test_signature_and_plan_tampering(self):
        raw = encode(self.bundle())
        plan = encode(self.plan)
        signature = self.sign(raw)
        for changed, sig, key in ((raw+b" ", signature, self.key), (raw, bytes(64), self.key), (raw, signature, self.key[:-1]+bytes([self.key[-1]^1]))):
            with self.assertRaises(lab.ProtocolError):
                lab.evaluate(plan, lab.sha(plan), changed, sig, key)
        with self.assertRaises(lab.ProtocolError):
            lab.evaluate(plan+b" ", lab.sha(plan), raw, signature, self.key)

    def test_missing_reordered_duplicate_trials(self):
        for operation in ("missing", "reorder", "replay"):
            b = self.bundle()
            t = b["trials"]
            if operation == "missing":
                t.pop()
            elif operation == "reorder":
                t[0], t[1] = t[1], t[0]
            else:
                t[1]["trialId"] = t[0]["trialId"]
            with self.subTest(operation=operation), self.assertRaises(lab.ProtocolError):
                self.evaluate(b)

    def test_equal_count_substituted_test_rejected(self):
        b = self.bundle()
        t = b["trials"][0]["tests"]
        t.pop("test00")
        t["replacement"] = "pass"
        with self.assertRaises(lab.ProtocolError):
            self.evaluate(b)

    def test_bad_plan_bounds_and_holdout(self):
        original = copy.deepcopy(self.plan)
        for key, value in (("pairs", 3), ("familySize", 0), ("thresholdBps", True), ("suiteSha256", original["discoverySuiteSha256"]), ("testIds", ["repeat"]*10)):
            self.plan = dict(original, **{key: value})
            raw = encode(self.plan)
            with self.subTest(key=key), self.assertRaises(lab.ProtocolError):
                lab.plan_from(raw, lab.sha(raw))

    def test_budget_and_timeout(self):
        self.plan["budgetMs"] = 1000
        with self.assertRaises(lab.ProtocolError):
            self.evaluate()
        self.plan["budgetMs"] = 16000
        b = self.bundle()
        b["trials"][0]["durationMs"] = 1001
        with self.assertRaises(lab.ProtocolError):
            self.evaluate(b)

    def test_multiplicity_and_nonwins(self):
        self.plan["familySize"] = 100
        self.assertFalse(self.evaluate()["conditionalThresholdEvidence"])
        self.plan["familySize"] = 2
        b = self.bundle()
        for t in b["trials"]:
            if t["variant"] == "candidate" and t["pair"] < 3:
                t["durationMs"] = 100
        r = self.evaluate(b)
        self.assertEqual(r["wins"], 5)
        self.assertFalse(r["conditionalThresholdEvidence"])

    def test_candidate_failure_or_skip_blocks_favorable_conclusion(self):
        for status in ("fail", "skip"):
            b = self.bundle()
            next(t for t in b["trials"] if t["variant"] == "candidate")["tests"]["test00"] = status
            self.assertFalse(self.evaluate(b)["conditionalThresholdEvidence"])

    def test_targeted_regression(self):
        self.plan.update(objective="regression", thresholdBps=0, targetTest="test00")
        b = self.bundle()
        for t in b["trials"]:
            if t["variant"] == "baseline":
                t["tests"]["test00"] = "fail"
        self.assertTrue(self.evaluate(b)["conditionalThresholdEvidence"])
        next(t for t in b["trials"] if t["variant"] == "baseline")["tests"]["test01"] = "fail"
        self.assertFalse(self.evaluate(b)["conditionalThresholdEvidence"])

    def test_signed_wrong_experiment_or_environment(self):
        for field in ("experimentId", "suiteSha256", "environmentSha256", "planSha256"):
            b = self.bundle()
            b[field] = "a"*64
            with self.assertRaises(lab.ProtocolError):
                self.evaluate(b)

    def test_duplicate_json_fields_refused_even_if_signed(self):
        raw = b'{"version":"duplicate",'+encode(self.bundle())[1:]
        plan = encode(self.plan)
        with self.assertRaises(lab.ProtocolError):
            lab.evaluate(plan, lab.sha(plan), raw, self.sign(raw), self.key)


if __name__ == "__main__":
    unittest.main()
