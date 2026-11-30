"""Compile and test the exact cloud boundary modules without mocking SIWI.

This is a component gate, not a substitute for the full jani-cloud integration.
Use --cross-uid on a disposable Linux runner with root or passwordless sudo.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MODULES = ("workspace", "egress", "cgroup", "secure_fs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cross-uid", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="jani-boundary-") as tmp:
        root = Path(tmp)
        (root / "src").mkdir()
        for module in MODULES:
            shutil.copyfile(ROOT / "cloud/src" / f"{module}.rs", root / "src" / f"{module}.rs")
        (root / "src/lib.rs").write_text(
            "#![allow(dead_code)]\n" + "\n".join(f"mod {m};" for m in MODULES) + "\n"
        )
        (root / "Cargo.toml").write_text(
            '[package]\nname="jani-cloud-boundary"\nversion="0.1.0"\nedition="2021"\n'
            '[dependencies]\nanyhow="1"\nlibc="0.2"\nsha2="0.10"\n'
            'tokio={version="1",features=["full"]}\ntracing="0.1"\n'
            'serde={version="1",features=["derive"]}\nserde_json="1"\n'
        )
        subprocess.run(["cargo", "test", "--", "--test-threads=1"], cwd=root, check=True)
        if args.cross_uid:
            candidates = [p for p in (root / "target/debug/deps").glob("jani_cloud_boundary-*")
                          if p.is_file() and os.access(p, os.X_OK)]
            if len(candidates) != 1:
                raise RuntimeError("could not identify exact compiled test binary")
            prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
            subprocess.run(prefix + [str(candidates[0]), "cross_workspace_socket_isolation_is_enforced",
                                      "--ignored", "--nocapture"], check=True)


if __name__ == "__main__":
    main()
