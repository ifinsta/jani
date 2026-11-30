"""Real subprocess trials and Ed25519 signing on a trusted data-only fixture."""
import json
from pathlib import Path
from contextlib import closing
import tempfile
import unittest
from unittest.mock import Mock
import subprocess
import os
import secrets
import signal
import sys
import time

import lab_execution as lab
import lab_protocol_v2 as protocol
import lab_registry as registry
import lab_runner as runner

MAX_INPUT = 16 * 1024 * 1024
MAX_OUTPUT = 65536

def child(adapter, variant, suite, timeout):
    if os.name != "posix":
        raise lab.ExecutionError("trusted adapter execution currently requires POSIX")
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        process = subprocess.Popen([sys.executable, "-I", "-S", str(adapter), str(variant), str(suite)], cwd=adapter.parent, env={"PATH": os.defpath, "LANG": "C.UTF-8"}, stdin=subprocess.DEVNULL, stdout=output, stderr=errors, start_new_session=True)
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired as error:
            raise lab.ExecutionError("trial wall-clock timeout") from error
        finally:
            # Also terminate descendants left in the same process group after a normal exit.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        if process.returncode or output.tell() > MAX_OUTPUT:
            raise lab.ExecutionError("adapter failed or output exceeded limit")
        output.seek(0)
        return protocol.parse(output.read(MAX_OUTPUT+1))


def trusted_fixture_run(db, raw, pin, inputs, private_key, public_key, verify_discovery, execute):
    """Legacy data-only test fixture; never use with untrusted candidate code."""
    p = protocol.plan_from(raw, pin)
    key = Path(private_key).resolve(strict=True)
    if protocol.sha(public_key) != p["verifierKeySha256"]:
        raise lab.ExecutionError("public key does not match plan")
    actual_public = subprocess.check_output(["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"], timeout=10, stderr=subprocess.DEVNULL)
    if actual_public != public_key:
        raise lab.ExecutionError("private key does not match pinned public key")
    trees = {name: Path(inputs[name]).resolve(strict=True) for name in ("baseline", "candidate", "suite")}
    for tree in trees.values():
        if not tree.is_dir() or key == tree or tree in key.parents:
            raise lab.ExecutionError("source trees must be directories outside signing key storage")
    for name, tree in trees.items():
        for other, path in trees.items():
            if name != other and (tree == path or tree in path.parents or path in tree.parents):
                raise lab.ExecutionError("experiment trees must be disjoint")
    blobs = {}
    for name, field in (("adapter", "evaluatorSha256"), ("environment", "environmentSha256")):
        path = Path(inputs[name]).resolve(strict=True)
        if path == key or any(tree in path.parents for tree in trees.values()):
            raise lab.ExecutionError("adapter, environment and signing key must be external to inputs")
        blobs[name] = protocol.read(path, MAX_INPUT)
        if protocol.sha(blobs[name]) != p[field]:
            raise lab.ExecutionError("pinned experiment input changed: " + name)
    verify_discovery(p)
    with tempfile.TemporaryDirectory(prefix="jani-exec-v2-") as temp:
        root = Path(temp)
        for name, tree in trees.items():
            if runner.copy_and_digest(tree, root/name) != p[name+"Sha256"]:
                raise lab.ExecutionError("pinned experiment input changed: " + name)
        for name, data in blobs.items():
            (root/name).write_bytes(data)
        def check_snapshots():
            with tempfile.TemporaryDirectory(prefix="jani-exec-check-") as check:
                for name in trees:
                    if runner.copy_and_digest(root/name, Path(check)/name) != p[name+"Sha256"]:
                        raise lab.ExecutionError("trusted adapter modified pinned tree")
            for name, data in blobs.items():
                if protocol.sha(protocol.read(root/name, MAX_INPUT)) != protocol.sha(data):
                    raise lab.ExecutionError("trusted adapter modified pinned input")
        lab.claim(db, p, raw, pin)
        try:
            b = {k: p[k] for k in ("version", "experimentId", "evaluatorSha256", "environmentSha256", "suiteSha256")}
            b.update(planSha256=pin, trials=[])
            started = time.monotonic_ns()
            deadline = started + p["budgetMs"] * 1000000
            for i, kind in protocol.schedule(p):
                remaining = deadline - time.monotonic_ns()
                if remaining <= 0:
                    raise lab.ExecutionError("experiment wall-clock budget exhausted")
                # Detect modifications of the snapshots before each launch.
                check_snapshots()
                before = time.monotonic_ns()
                remaining = deadline-before
                if remaining <= 0:
                    raise lab.ExecutionError("experiment wall-clock budget exhausted")
                tests = execute(root/"adapter", root/kind, root/"suite", min(p["timeoutMs"]/1000, remaining/1e9))
                after = time.monotonic_ns()
                ms = max(1, (after-before+999999)//1000000)
                if after > deadline or ms > p["timeoutMs"]:
                    raise lab.ExecutionError("trial or experiment wall-clock budget exceeded")
                if not isinstance(tests, dict) or set(tests) != set(p["testIds"]) or any(v not in ("pass", "fail", "skip") for v in tests.values()):
                    raise lab.ExecutionError("adapter test inventory mismatch")
                b["trials"].append(dict(pair=i, variant=kind, trialId=secrets.token_hex(32), revisionSha256=p[kind+"Sha256"], durationMs=ms, tests=tests))
            check_snapshots()
            if time.monotonic_ns() > deadline:
                raise lab.ExecutionError("experiment wall-clock budget exhausted")
            bundle = json.dumps(b, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
            if len(bundle) > protocol.MAX_BUNDLE:
                raise lab.ExecutionError("bundle exceeds protocol limit")
            message = root/"message"
            message.write_bytes(protocol.DOMAIN+bundle)
            signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(message)], timeout=10, stderr=subprocess.DEVNULL)
            result = protocol.evaluate(raw, pin, bundle, signature, public_key)
            db.execute("BEGIN IMMEDIATE")
            try:
                db.executemany("INSERT INTO trials VALUES(?,?)", [(t["trialId"], p["experimentId"]) for t in b["trials"]])
                changed = db.execute("UPDATE experiments SET status='completed',bundle=?,signature=?,public_key=? WHERE id=? AND status='running'", (bundle, signature, public_key, p["experimentId"]))
                if changed.rowcount != 1:
                    raise lab.ExecutionError("experiment claim lost")
                db.commit()
            except BaseException:
                db.rollback()
                raise
            return result
        except BaseException:
            db.execute("UPDATE experiments SET status='aborted',error='execution_failed' WHERE id=? AND status='running'", (p["experimentId"],))
            raise


ADAPTER = '''import json,sys
from pathlib import Path
actual=json.loads((Path(sys.argv[1])/"data.json").read_text())
expected=json.loads((Path(sys.argv[2])/"data.json").read_text())
print(json.dumps({k: "pass" if actual[k]==v else "fail" for k,v in expected.items()}))
'''


@unittest.skipUnless(os.name == "posix", "POSIX trusted adapter")
class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = lab.connect(self.root/"execution.db", True)
        self.addCleanup(self.db.close)
        self.discovery = registry.connect(self.root/"discovery.db", True)
        self.addCleanup(self.discovery.close)
        self.key = self.root/"private.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(self.key)], check=True, capture_output=True)
        self.pub = subprocess.check_output(["openssl", "pkey", "-in", str(self.key), "-pubout", "-outform", "DER"])
        self.ids = [f"test{i:02}" for i in range(10)]
        expected = dict.fromkeys(self.ids, 1)
        values = {"baseline": json.dumps(dict(expected, test00=0)), "candidate": json.dumps(expected), "suite": json.dumps(expected), "adapter": ADAPTER, "environment": "trusted local fixture; no isolation attestation"}
        self.inputs = {}
        for name, value in values.items():
            self.inputs[name] = self.root/name
            if name in ("baseline", "candidate", "suite"):
                self.inputs[name].mkdir()
                (self.inputs[name]/"data.json").write_text(value)
            else:
                self.inputs[name].write_text(value)
        self.plan = dict(version=protocol.VERSION, experimentId="1"*64, discoveryEvidenceSha256="2"*64, discoverySuiteSha256="3"*64, verifierKeySha256=protocol.sha(self.pub), seed="9"*64, pairs=6, timeoutMs=2000, budgetMs=24000, familySize=1, objective="regression", thresholdBps=0, targetTest="test00", testIds=self.ids)
        for name, field in (("baseline", "baselineSha256"), ("candidate", "candidateSha256"), ("suite", "suiteSha256"), ("adapter", "evaluatorSha256"), ("environment", "environmentSha256")):
            self.plan[field] = runner.copy_and_digest(self.inputs[name], self.root/(name+"-pin")) if self.inputs[name].is_dir() else protocol.sha(self.inputs[name].read_bytes())
        p = self.plan
        original = dict(version="jani-lab/plan/v1", tenantId="local", scenarioLabel="discovery", hypothesis="fix test00", objective="stable_regression_fixed", sourceRunId="run-1", findingId="mir-"+"a"*24, keyId="verifier", image="rust@sha256:"+"e"*64, expectedTests=10, timeoutSeconds=60, baselineSha256=p["baselineSha256"], candidateSha256=p["candidateSha256"], suiteSha256=p["discoverySuiteSha256"], runnerSha256="d"*64)
        raw = registry.encode(original)
        pin = registry.sha(raw)
        registry.register(self.discovery, raw, pin)
        receipt = registry.encode({kind: [{"signature": ch*128} for ch in chars] for kind, chars in (("baseline", "abc"), ("candidate", "def"))})
        self.discovery_result = dict(version="jani-lab/v1", tenantId="local", sourceRunId="run-1", findingId=original["findingId"], scenarioId=pin, baselineRevision=p["baselineSha256"], candidateRevision=p["candidateSha256"], suiteSha256=p["discoverySuiteSha256"], evaluatorSha256="d"*64, environmentSha256=registry.sha((original["image"]+"|network=none|readonly|no-new-privileges|pids=256|mem=2g|cpus=2").encode()), verifierKeyId="verifier", expectedTestsPerTrial=10, repetitions=3, signatureVerified=True, requiresHumanApproval=True, autoApplied=False, decision="review_candidate", reason="stable_regression_fixed", evidenceDigest=p["discoveryEvidenceSha256"])
        registry.record(self.discovery, pin, receipt, "f"*64, Mock(return_value=self.discovery_result))

    def check(self, plan):
        lab.discovery_check(self.discovery, plan, Mock(return_value=self.discovery_result))

    def launch(self, execute=child, check=None):
        raw = registry.encode(self.plan)
        return trusted_fixture_run(self.db, raw, protocol.sha(raw), self.inputs, self.key, self.pub, check or self.check, execute)

    def test_real_trials_sign_persist_reopen_and_generate(self):
        result = self.launch()
        self.assertEqual(result["wins"], 6)
        self.assertTrue(result["conditionalThresholdEvidence"])
        self.assertFalse(result["statisticalConfirmation"])
        self.assertEqual(self.db.execute("SELECT count(*) FROM trials").fetchone()[0], 12)
        with closing(lab.connect(self.root/"execution.db")) as reopened:
            rows = lab.history(reopened)
            self.assertEqual(rows[0]["result"], result)
            proposals = lab.hypotheses(rows)
            self.assertEqual(proposals, lab.hypotheses(rows))
            self.assertEqual(proposals[0]["code"], "independent_replication")
            self.assertFalse(proposals[0]["autoApplied"])
        with self.assertRaisesRegex(lab.ExecutionError, "already claimed"):
            self.launch()

    def signed_external_bundle(self):
        raw = registry.encode(self.plan)
        pin = protocol.sha(raw)
        p = self.plan
        bundle = {k: p[k] for k in ("version", "experimentId", "evaluatorSha256", "environmentSha256", "suiteSha256")}
        bundle.update(planSha256=pin, trials=[
            dict(pair=i, variant=kind, trialId=protocol.sha(f"{i}:{kind}".encode()),
                 revisionSha256=p[kind+"Sha256"], durationMs=100,
                 tests=dict.fromkeys(p["testIds"], "pass"))
            for i, kind in protocol.schedule(p)
        ])
        body = registry.encode(bundle)
        msg = self.root/"external-message"
        msg.write_bytes(protocol.DOMAIN+body)
        signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(self.key), "-in", str(msg)])
        return raw, pin, body, signature, self.pub

    def test_external_import_requires_reservation_and_rejects_replay(self):
        args = self.signed_external_bundle()
        with self.assertRaises(lab.ExecutionError):
            lab.import_external(self.db, *args, self.check)
        self.assertEqual(lab.history(self.db), [])
        result = lab.reserve_external(self.db, *args[:2], self.check)
        self.assertFalse(result["executionStarted"])
        with self.assertRaises(lab.ExecutionError):
            lab.reserve_external(self.db, *args[:2], self.check)
        with self.assertRaises(protocol.ProtocolError):
            lab.import_external(self.db, *args[:3], bytes(64), args[4], self.check)
        self.assertEqual(lab.history(self.db)[0]["status"], "running")
        with closing(lab.connect(self.root/"execution.db")) as reopened:
            result = lab.import_external(reopened, *args, self.check)
            self.assertFalse(result["promotionAuthorized"])
            self.assertFalse(result["artifactEvidenceVerified"])
            self.assertEqual(reopened.execute("SELECT count(*) FROM trials").fetchone()[0], 12)
            with self.assertRaises(lab.ExecutionError):
                lab.import_external(reopened, *args, self.check)

    def test_local_run_cli_refuses_before_opening_state(self):
        absent = self.root/"absent.db"
        out = subprocess.run([sys.executable, str(Path(lab.__file__)), "--registry", str(absent), "run"], capture_output=True)
        self.assertNotEqual(out.returncode, 0)
        self.assertIn(b"retired", out.stderr)
        self.assertFalse(absent.exists())

    def test_changed_input_refused_before_claim(self):
        (self.inputs["candidate"]/"data.json").write_text("changed")
        with self.assertRaisesRegex(lab.ExecutionError, "pinned"):
            self.launch()
        self.assertEqual(lab.history(self.db), [])

    def test_discovery_mismatch_refused_before_claim(self):
        self.plan["discoverySuiteSha256"] = "8"*64
        with self.assertRaisesRegex(lab.ExecutionError, "does not match"):
            self.launch()
        self.assertEqual(lab.history(self.db), [])

    def test_abort_is_retained_and_no_automatic_retry(self):
        execute = Mock(side_effect=lab.ExecutionError("trial failure"))
        with self.assertRaises(lab.ExecutionError):
            self.launch(execute)
        self.assertEqual(lab.history(self.db)[0]["status"], "aborted")
        self.assertEqual(lab.hypotheses(lab.history(self.db))[0]["code"], "investigate_interruption")
        with self.assertRaisesRegex(lab.ExecutionError, "already claimed"):
            self.launch(execute)
        execute.assert_called_once()

    def test_actual_subprocess_timeout(self):
        adapter = self.root/"slow.py"
        adapter.write_text("import time; time.sleep(10)")
        with self.assertRaisesRegex(lab.ExecutionError, "timeout"):
            child(adapter, self.inputs["baseline"], self.inputs["suite"], .05)

    def test_cumulative_budget_refused(self):
        self.plan["budgetMs"] = 12
        with self.assertRaises(lab.ExecutionError):
            self.launch()
        self.assertEqual(lab.history(self.db)[0]["status"], "aborted")

    def test_corrupted_bundle_refused_on_history(self):
        self.launch()
        self.db.execute("UPDATE experiments SET signature=?", (bytes(64),))
        with self.assertRaises(protocol.ProtocolError):
            lab.history(self.db)

    def test_hypothesis_rules_distinguish_inconclusive_and_regressions(self):
        row = dict(id="a"*64, planSha256="b"*64, objective="performance", status="completed", result={"bundleSha256":"c"*64,"conditionalThresholdEvidence":False,"comparisons":[{"comparable":True}]})
        self.assertEqual(lab.hypotheses([row])[0]["code"], "investigate_variation")
        row["result"]["comparisons"][0]["comparable"] = False
        self.assertEqual(lab.hypotheses([row])[0]["code"], "restore_comparability")


if __name__ == "__main__":
    unittest.main()
