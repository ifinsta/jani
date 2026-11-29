"""Research planning and source-aligned adapter contracts; no live external calls."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import lab_research as lab


def row(ch, status="completed", favorable=True, comparable=True):
    result = {"bundleSha256": ch*64, "conditionalThresholdEvidence": favorable, "comparisons": [{"comparable": comparable}]} if status == "completed" else None
    return dict(id=ch*64, planSha256="f"*64, objective="performance", status=status, result=result)


class ResearchTests(unittest.TestCase):
    def setUp(self):
        self.rows = [row("a"), row("b", favorable=False), row("c", status="aborted"), row("d", comparable=False)]
        self.now = datetime.now(timezone.utc)
        self.snapshot = dict(protocol_version=2, ok=True, exit_code=0, command="dispatch-snapshot", result=dict(version=1, authority="none", task="T1", owner="jani", epoch=2, state="claimed", baseCommit="a"*40, headCommit="b"*40, hivewireConfigSha256="c"*64, hivewireTermsSha256="d"*64, observedAt=self.now.isoformat(), deadline=(self.now+timedelta(minutes=5)).isoformat()))

    def test_draft_competing_alternatives_and_bounded_diagnostics_first(self):
        d = lab.draft(self.rows, 4, 6)
        self.assertEqual(len(d["alternatives"]), 8)
        self.assertEqual(len(d["selected"]), 3)
        self.assertEqual(d["reservedPairs"], 6)
        self.assertEqual(d["reservedTrials"], 12)
        self.assertEqual(len({i["experimentId"] for i in d["selected"]}), 3)
        self.assertEqual(d["selected"][0]["pairs"], 0)
        self.assertEqual(d["authority"], "none")
        self.assertFalse(d["autoApplied"])

    def test_model_cannot_override_priority_or_budget(self):
        n = len(lab.candidates(self.rows))
        d = lab.draft(self.rows, 2, 0, list(reversed(range(n))))
        self.assertEqual(d["reservedPairs"], 0)
        self.assertEqual(len(d["selected"]), 2)
        self.assertTrue(all(i["priority"] < 2 for i in d["selected"]))

    def test_review_is_bound_to_exact_bytes_and_current_history(self):
        raw = lab.encode(lab.draft(self.rows, 3, 12))
        pin = lab.protocol.sha(raw)
        self.assertEqual(lab.review(self.rows, raw, pin)["status"], "reviewed_handoff_only")
        for data, history in ((raw+b" ", self.rows), (raw, self.rows[:-1])):
            with self.assertRaises(lab.ResearchError):
                lab.review(history, data, pin)
        altered = json.loads(raw)
        altered["authority"] = "execute"
        data = lab.encode(altered)
        with self.assertRaises(lab.ResearchError):
            lab.review(self.rows, data, lab.protocol.sha(data))

    def test_empty_and_capacity_limits(self):
        self.assertEqual(lab.draft([], 2, 0)["selected"], [])
        with self.assertRaises(lab.protocol.ProtocolError):
            lab.draft(self.rows, 9, 80)
        with self.assertRaises(lab.protocol.ProtocolError):
            lab.draft(self.rows, 2, 81)

    def test_model_prompt_is_minimized_and_ranking_strict(self):
        items = lab.candidates(self.rows)
        p = lab.ranking_request(items, "reviewed-model")
        self.assertEqual(p["max_tokens"], 128)
        self.assertLess(len(p["prompt"]), 4096)
        for item in items:
            self.assertNotIn(item["experimentId"], p["prompt"])
            self.assertNotIn(item["planSha256"], p["prompt"])
        self.assertEqual(lab.parse_ranking({"choices": [{"text": "[1,0]"}]}, 2), [1,0])
        for text in ("[0,0]", "[true,0]", "[0,1,2]", '"run command"'):
            with self.assertRaises(lab.ResearchError):
                lab.parse_ranking({"choices": [{"text": text}]}, 2)

    def test_webops_adapter_payload_and_origin(self):
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = b'{"choices":[{"text":"[0,1]"}]}'
        with patch.object(lab.urllib.request, "build_opener") as build:
            build.return_value.open.return_value = response
            items = lab.candidates(self.rows)[:2]
            self.assertEqual(lab.webops_rank("https://panel.example", "wops_llm_testtest", "model", items), [0,1])
            req = build.return_value.open.call_args.args[0]
            self.assertEqual(req.full_url, "https://panel.example/api/llm/v1/completions")
            self.assertEqual(req.get_method(), "POST")
            self.assertEqual(json.loads(req.data)["max_tokens"], 128)
            for origin in ("http://panel.example", "https://user@panel.example", "https://panel.example/path"):
                with self.assertRaises(lab.ResearchError):
                    lab.webops_rank(origin, "wops_llm_testtest", "model", items)
        with self.assertRaises(lab.ResearchError):
            lab.NoRedirect().redirect_request(None, None, 302, "", {}, "https://other.example")

    def test_hivewire_observation_refuses_stale_or_wrong_epoch(self):
        self.assertEqual(lab.hivewire_observation(self.snapshot, "T1", "jani", 2, self.now)["authority"], "none")
        for key, value in (("epoch", 3), ("authority", "execute"), ("observedAt", (self.now-timedelta(seconds=61)).isoformat()), ("deadline", self.now.isoformat())):
            bad = dict(self.snapshot, result=dict(self.snapshot["result"], **{key: value}))
            with self.assertRaises(lab.ResearchError):
                lab.hivewire_observation(bad, "T1", "jani", 2, self.now)

    def test_hivewire_command_pinned_and_typed(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp)/"hivewire"
            binary.write_bytes(b"trusted fixture")
            pin = lab.protocol.sha(binary.read_bytes())
            with patch.object(lab.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, lab.encode(self.snapshot), b"")) as run:
                result = lab.snapshot_live(str(binary), pin, tmp, "T1", "jani", 2)
                self.assertEqual(result["status"], "observed_only")
                self.assertEqual(run.call_args.args[0][1:], ["dispatch-snapshot", "T1", "--owner", "jani", "--expected-epoch", "2", "--as", "human", "--json"])
                with self.assertRaises(lab.ResearchError):
                    lab.snapshot_live(str(binary), "0"*64, tmp, "T1", "jani", 2)
                run.assert_called_once()

    def test_ifincyber_approval_never_transfers_authority(self):
        artifact = "a"*64
        report = dict(status="APPROVED_FOR_SCOPED_RELEASE", promotion_authorized=True, artifact_sha256=artifact, environment="sandbox", errors=[])
        observed = lab.cyber_observation(report, artifact, "sandbox")
        self.assertFalse(observed["promotionAuthorized"])
        self.assertEqual(observed["status"], "unverified_report_observation")
        with self.assertRaises(lab.ResearchError):
            lab.cyber_observation(report, "b"*64, "sandbox")
        for status in ("BLOCK", "REVIEW_REQUIRED"):
            self.assertEqual(lab.cyber_observation(dict(status=status, promotion_authorized=False), artifact, "sandbox")["sourceStatus"], status)

    def test_ifincyber_cli_contract_and_exit_consistency(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"python"
            path.write_bytes(b"trusted fixture")
            pin = lab.protocol.sha(path.read_bytes())
            def fake(args, **kwargs):
                self.assertEqual(args[1:5], ["-I", "-m", "ifincyber.assurance", "verify"])
                self.assertEqual(args[args.index("--environment")+1], "sandbox")
                Path(args[-1]).write_text('{"status":"BLOCK","promotion_authorized":false}')
                return subprocess.CompletedProcess(args, 2, b"", b"")
            with patch.object(lab.subprocess, "run", side_effect=fake):
                result = lab.verify_cyber(str(path), pin, path, path, path, "a"*64, "sha256:"+"b"*64, "c"*64, tmp)
                self.assertEqual(result["status"], "local_verifier_invoked_advisory_only")
                self.assertFalse(result["promotionAuthorized"])


if __name__ == "__main__":
    unittest.main()
