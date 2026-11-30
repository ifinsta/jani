"""Synthetic signed experiment records; no actual Jani improvement claim."""
from contextlib import closing
from pathlib import Path
import subprocess
import tempfile
import unittest

import lab_execution as execution
import lab_lineage as lab
import lab_protocol_v2 as protocol


class LineageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.keys = []
        for i in range(3):
            private = self.root/f"key-{i}.pem"
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private)], check=True, capture_output=True)
            self.keys.append((private, subprocess.check_output(["openssl", "pkey", "-in", str(private), "-pubout", "-outform", "DER"])))
        self.ids = [f"test{i:02}" for i in range(10)]
        self.c = dict(version=lab.VERSION, campaignId="1"*64, initialBaseline="a"*64, benchmarkSuite="2"*64, benchmarkInventory=protocol.sha(lab.encode(self.ids)), benchmarkEvaluator="3"*64, benchmarkEnvironment="4"*64, primaryKey=protocol.sha(self.keys[0][1]), replicaKey=protocol.sha(self.keys[1][1]), reviewKey=protocol.sha(self.keys[2][1]), thresholdBps=1000, minPairs=8, maxCycles=3, maxRecordedPairs=48)
        self.pin = protocol.sha(lab.encode(self.c))
        lab.config(lab.encode(self.c), self.pin)
        self.db = lab.connect(self.root/"lineage.db", self.pin, True)
        self.addCleanup(self.db.close)
        self.experiments = execution.connect(self.root/"execution.db", True)
        self.addCleanup(self.experiments.close)
        self.counter = 0

    def sign(self, data, key):
        path = self.root/"message"
        path.write_bytes(protocol.DOMAIN+data)
        return subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(self.keys[key][0]), "-in", str(path)])

    def add(self, baseline, candidate, key, duration=80, **changes):
        self.counter += 1
        eid = protocol.sha(str(self.counter).encode())
        p = dict(version=protocol.VERSION, experimentId=eid, discoveryEvidenceSha256="5"*64, discoverySuiteSha256="6"*64, suiteSha256=self.c["benchmarkSuite"] if key == 0 else protocol.sha(("suite"+eid).encode()), baselineSha256=baseline, candidateSha256=candidate, evaluatorSha256=self.c["benchmarkEvaluator"] if key == 0 else "7"*64, environmentSha256=self.c["benchmarkEnvironment"] if key == 0 else "8"*64, verifierKeySha256=protocol.sha(self.keys[key][1]), seed="9"*64, pairs=8, timeoutMs=1000, budgetMs=16000, familySize=6, objective="performance", thresholdBps=1000, targetTest=None, testIds=self.ids)
        p.update(changes)
        raw = lab.encode(p)
        pin = protocol.sha(raw)
        b = {k:p[k] for k in ("version", "experimentId", "suiteSha256", "evaluatorSha256", "environmentSha256")}
        b.update(planSha256=pin, trials=[dict(pair=i, variant=kind, trialId=protocol.sha(f"{eid}:{i}:{kind}".encode()), revisionSha256=p[kind+"Sha256"], durationMs=100 if kind=="baseline" else duration, tests=dict.fromkeys(p["testIds"], "pass")) for i,kind in protocol.schedule(p)])
        bundle = lab.encode(b)
        self.experiments.execute("INSERT INTO experiments(id,pin,plan,status,bundle,signature,public_key) VALUES(?,?,?,'completed',?,?,?)", (eid,pin,raw,bundle,self.sign(bundle,key),self.keys[key][1]))
        self.experiments.executemany("INSERT INTO trials VALUES(?,?)", [(t["trialId"],eid) for t in b["trials"]])
        self.experiments.execute("INSERT INTO external_reservation VALUES (?,?)", (eid,pin))
        return eid

    def state(self):
        return lab.scan(self.db,self.c,self.pin,self.keys[2][1])

    def prepare(self, action, a=None,b=None):
        return lab.prepare(self.c,self.pin,self.state(),action,self.experiments,a,b)

    def record(self, draft, signer=2, head=None):
        raw=lab.encode(draft)
        return lab.record(self.db,self.c,self.pin,self.keys[2][1],raw,self.sign(lab.REVIEW_DOMAIN+raw,signer),head or self.state()["head"],self.experiments)

    def pair(self, baseline="a"*64, candidate="b"*64, duration=80):
        return self.add(baseline,candidate,0,duration),self.add(baseline,candidate,1,duration)

    def test_two_generations_and_signed_rollback(self):
        first=self.record(self.prepare("accept",*self.pair()))
        self.assertEqual(first["researchBaseline"],"b"*64)
        second=self.record(self.prepare("accept",*self.pair("b"*64,"c"*64)))
        self.assertEqual(second["reviewedLineage"],["a"*64,"b"*64,"c"*64])
        self.assertEqual(second["recordedPairs"],32)
        rollback=self.record(self.prepare("rollback"))
        self.assertEqual(rollback["researchBaseline"],"b"*64)
        self.assertFalse(rollback["autoApplied"])
        self.assertEqual(rollback["authority"],"none")
        with closing(lab.connect(self.root/"lineage.db",self.pin)) as reopened:
            self.assertEqual(lab.status(lab.scan(reopened,self.c,self.pin,self.keys[2][1])),rollback)
        with self.assertRaises(lab.LineageError):
            self.prepare("accept",*self.pair("b"*64,"c"*64))

    def test_reject_negative_evidence_never_advances(self):
        a,b=self.pair(duration=100)
        with self.assertRaises(lab.LineageError):
            self.prepare("accept",a,b)
        result=self.record(self.prepare("reject",a,b))
        self.assertEqual(result["researchBaseline"],"a"*64)
        self.assertEqual(result["cycles"],1)
        self.assertEqual(result["recordedPairs"],16)

    def test_stale_review_and_wrong_key(self):
        draft=self.prepare("accept",*self.pair())
        with self.assertRaises(protocol.ProtocolError):
            self.record(draft,signer=0)
        old=self.state()["head"]
        self.record(draft)
        with self.assertRaises(lab.LineageError):
            self.record(draft,head=old)
        self.assertEqual(self.state()["events"],1)

    def test_fixed_benchmark_and_family_size(self):
        for changes in ({"testIds":[f"other{i:02}" for i in range(10)]},{"thresholdBps":999},{"environmentSha256":"f"*64},{"evaluatorSha256":"f"*64},{"familySize":1}):
            a=self.add("a"*64,"b"*64,0,**changes)
            b=self.add("a"*64,"b"*64,1)
            with self.subTest(changes=changes),self.assertRaises(lab.LineageError):
                self.prepare("accept",a,b)

    def test_replica_key_revision_and_independence(self):
        a,b=self.pair()
        for wrong in (a,self.add("a"*64,"c"*64,1),self.add("a"*64,"b"*64,1,environmentSha256=self.c["benchmarkEnvironment"]),self.add("a"*64,"b"*64,1,evaluatorSha256=self.c["benchmarkEvaluator"])):
            with self.assertRaises(lab.LineageError):
                self.prepare("accept",a,wrong)

    def test_signature_corruption_between_prepare_and_record(self):
        a,b=self.pair()
        draft=self.prepare("accept",a,b)
        self.experiments.execute("UPDATE experiments SET signature=? WHERE id=?",(bytes(64),b))
        with self.assertRaises(protocol.ProtocolError):
            self.record(draft)
        self.assertEqual(self.state()["events"],0)

    def test_ledger_tampering(self):
        a,b=self.pair()
        self.record(self.prepare("accept",a,b))
        self.db.execute("UPDATE reviews SET payload=? WHERE seq=1",(b"{}",))
        with self.assertRaises(lab.LineageError):
            self.state()

    def test_legacy_completed_record_cannot_advance_research_baseline(self):
        a,b=self.pair()
        self.experiments.execute("DELETE FROM external_reservation WHERE experiment=?", (a,))
        with self.assertRaisesRegex(lab.LineageError, "external reservation"):
            self.prepare("accept",a,b)
        self.assertEqual(self.state()["events"],0)

    def test_trial_index_tamper_blocks_evidence(self):
        a,b=self.pair()
        self.experiments.execute("DELETE FROM trials WHERE experiment=?",(b,))
        with self.assertRaises(lab.LineageError):
            self.prepare("accept",a,b)

    def test_truncation_detected_using_retained_head(self):
        accepted=self.record(self.prepare("accept",*self.pair()))
        rollback=self.prepare("rollback")
        self.db.execute("DELETE FROM reviews WHERE seq=1")
        with self.assertRaisesRegex(lab.LineageError,"retained head"):
            self.record(rollback,head=accepted["head"])

    def test_distinct_keys_and_bounds(self):
        for changes in ({"reviewKey":self.c["primaryKey"]},{"maxCycles":21},{"thresholdBps":0}):
            raw=lab.encode(dict(self.c,**changes))
            with self.assertRaises((lab.LineageError,protocol.ProtocolError)):
                lab.config(raw,protocol.sha(raw))

    def test_budget_counts_rejections_and_cannot_be_reset_by_rollback(self):
        self.record(self.prepare("reject",*self.pair(candidate="d"*64,duration=100)))
        self.record(self.prepare("accept",*self.pair()))
        self.record(self.prepare("rollback"))
        self.record(self.prepare("accept",*self.pair(candidate="e"*64)))
        self.assertEqual(self.state()["pairs"],48)
        with self.assertRaises(lab.LineageError):
            self.prepare("accept",*self.pair("e"*64,"f"*64))


if __name__ == "__main__":
    unittest.main()
