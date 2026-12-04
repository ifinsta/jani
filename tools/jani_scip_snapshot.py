#!/usr/bin/env python3
"""Capture a real SCIP index plus before/after source digest snapshot.

This is an operator-authorized command, not a native read adapter. Indexers may
load project configuration or execute build machinery: use a trusted, scoped
execution environment and installed indexers. Explicit paths must cover all
indexed source files plus relevant build configuration. A digest manifest is
not a signed compiler attestation.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from jani_semantic_embed import checked_path, read_bounded, sha, write_new

MAX_FILES = 4096
MAX_SOURCE = 1_000_000
MAX_TOTAL = 128 * 1024 * 1024
MAX_INDEX = 24 * 1024 * 1024


def snapshot(root, paths):
    files = {}
    size = 0
    for relative in paths:
        data = read_bounded(checked_path(root, relative), MAX_SOURCE)
        size += len(data)
        if size > MAX_TOTAL:
            raise ValueError("source snapshot byte limit")
        files[relative] = sha(data)
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("language", choices=["rust", "typescript", "python"])
    parser.add_argument("--out", required=True)
    parser.add_argument("--snapshot", required=True)
    parser.add_argument("--project-name")
    parser.add_argument("--project-version")
    parser.add_argument("paths", nargs="+")
    args = parser.parse_args()
    if not 1 <= len(args.paths) <= MAX_FILES or len(set(args.paths)) != len(args.paths):
        raise ValueError("provide 1..4096 distinct source/config paths")
    if args.language == "python" and not (args.project_name and args.project_version):
        parser.error("Python requires explicit --project-name and --project-version")
    root = Path.cwd().resolve()
    out = checked_path(root, args.out, output=True)
    receipt = checked_path(root, args.snapshot, output=True)
    if out == receipt:
        raise ValueError("index and snapshot must be different files")
    before = snapshot(root, args.paths)
    with tempfile.TemporaryDirectory(prefix="jani-scip-") as directory:
        temp = Path(directory)
        index = temp / "index.scip"
        env = dict(os.environ, CARGO_NET_OFFLINE="true")
        if args.language == "rust":
            config = temp / "config.json"
            config.write_text(json.dumps({"cargo":{"buildScripts":{"enable":False}},
                                          "procMacro":{"enable":False}}), encoding="utf-8")
            command = ["rust-analyzer", "scip", ".", "--output", str(index),
                       "--config-path", str(config)]
        elif args.language == "typescript":
            command = ["scip-typescript", "index", "--no-progress-bar", "--output", str(index)]
        else:
            command = ["scip-python", "index", "--quiet", "--project-name", args.project_name,
                       "--project-version", args.project_version, "--output", str(index)]
        subprocess.run(command, cwd=root, env=env, timeout=240, check=True,
                       stdout=sys.stderr, stderr=sys.stderr)
        raw = read_bounded(index, MAX_INDEX)
        if not raw:
            raise ValueError("indexer produced no artifact")
        if snapshot(root, args.paths) != before:
            raise ValueError("source/config changed during indexing")
        # The importer independently checks that every authorized indexed
        # source was included and that its digest still matches.
        with out.open("xb") as f:
            f.write(raw)
        manifest = {"format":"jani.scip-snapshot/v1","indexSha256":sha(raw),
                    "producerLanguage":args.language,"files":before,
                    "sourceSet":"explicit_operator_paths","externalAttestation":False}
        receipt_sha = write_new(receipt, manifest)
    print(json.dumps({"index":args.out,"snapshot":args.snapshot,"files":len(before),
                      "indexSha256":sha(raw),"snapshotSha256":receipt_sha}))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"jani-scip-snapshot: {exc}", file=sys.stderr)
        sys.exit(1)
