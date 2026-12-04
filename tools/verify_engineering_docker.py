#!/usr/bin/env python3
"""Positive P4 Docker qualification, exclusively on a disposable Docker host."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from jani_engineering_common import digest
from jani_remote_targets import Targets
from p58_fixture_driver import run, config

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--jani", type=Path, required=True)
    p.add_argument("--image", required=True, help="Already installed immutable image ID")
    p.add_argument("--socket", default="/var/run/docker.sock")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--disposable", action="store_true")
    a = p.parse_args()
    if not a.disposable or not __debug__:
        p.error("disposable host and enabled assertions required")
    jani = a.jani.resolve(strict=True)
    tools = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="jani-docker-qual-") as tmp:
        outer = Path(tmp)
        root = outer / "work"
        root.mkdir()
        state = outer / "ledger"
        state.mkdir(mode=0o700)
        source = outer / "input"
        source.write_bytes(b"docker qualification fixture\n")
        job = (
            "import os,socket,json\n"
            "from pathlib import Path\n"
            "assert os.geteuid()==65534\n"
            "assert os.statvfs('/').f_flag & os.ST_RDONLY\n"
            "assert {name for _,name in socket.if_nameindex()}=={'lo'}\n"
            "Path('result').write_bytes(Path('input').read_bytes().upper())\n"
        )
        cfg = {"version": 1, "workspace": str(root), "state": str(state),
               "targets": {"docker": {"kind": "docker", "leaseSeconds": 600,
                   "transport": {"socket": str(Path(a.socket).resolve(strict=True)),
                                 "image": a.image, "python": "/usr/local/bin/python3",
                                 "memoryMiB": 128, "cpus": 1, "pids": 32},
                   "inputs": {"input": {"path": str(source), "sha256": digest(source.read_bytes())}},
                   "jobs": {"check": {"argv": ["/usr/local/bin/python3", "-c", job], "seconds": 10}},
                   "outputs": {"result": "result"}}}}
        mcp = config(outer, "docker", tools / "jani_remote_targets.py", cfg,
                     ["catalog", "status"], ["open", "upload", "run_job", "job_result", "download", "release"])
        steps = [("catalog", {}), ("open", {"alias": "docker"}),
                 ("upload", {"alias": "docker", "label": "input"}),
                 ("run_job", {"alias": "docker", "label": "check"}),
                 ("job_result", {"alias": "docker", "label": "check"}),
                 ("run_job", {"alias": "docker", "label": "check"}),
                 ("download", {"alias": "docker", "label": "result"}),
                 ("release", {"alias": "docker"})]
        sequence = [("mcp__docker__" + n, args) for n, args in steps]
        def validate(i, event):
            if i == 5:
                assert event["status"] != "ok", "duplicate execution accepted"
                return
            assert event["status"] == "ok", event
            d = event["data"]
            if i == 1:
                assert d["ready"]
            if i in (3, 4):
                assert d["exitCode"] == 0 and not d["timedOut"], d
            if i == 7:
                assert d["released"] and d["containerAbsent"], d
        try:
            result = run(jani, root, outer, sequence, mcp, validate=validate, timeout=240)
            actual = (state / "docker-result.artifact").read_bytes()
            assert actual == source.read_bytes().upper()
            ledger = json.loads((state / "remote-ledger.json").read_text())
            entry = ledger["entries"]["docker"]
            assert entry["phase"] == "released"
            remaining = subprocess.check_output(
                ["/usr/bin/docker", "-H", "unix://" + cfg["targets"]["docker"]["transport"]["socket"],
                 "container", "ls", "-a", "--filter", "label=jani.scope=" + entry["name"], "--format", "{{.ID}}"],
                text=True).strip()
            assert not remaining
            evidence = {"passed": True, "actualDocker": True, "scriptedDriver": True,
                        "image": a.image, "toolCalls": len(result["events"]),
                        "nonRoot": True, "readOnlyRoot": True, "networkOnlyLoopback": True,
                        "duplicateDenied": True, "artifactSha256": digest(actual),
                        "independentContainerAbsent": True}
            a.out.write_text(json.dumps(evidence, indent=2) + "\n")
            print(json.dumps(evidence))
        finally:
            path = state / "remote-ledger.json"
            if path.exists():
                entries = json.loads(path.read_text())["entries"]
                if "docker" in entries and entries["docker"]["phase"] != "released":
                    Targets(cfg, root).call("release", {"alias": "docker"})

if __name__ == "__main__":
    main()
