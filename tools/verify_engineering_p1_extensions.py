#!/usr/bin/env python3
"""Real indexer and offline embedding smoke test for Phase 1.

Run in a disposable environment with the documented operator-installed
language servers/indexers, trusted encoder files and built Jani binaries.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("jani", "lsp", "python", "model"):
        p.add_argument("--" + key, type=Path, required=True)
    p.add_argument("--disposable-trusted-fixture", action="store_true")
    args = p.parse_args()
    if not args.disposable_trusted_fixture or not __debug__:
        p.error("requires disposable trusted fixture and enabled assertions")
    jani, lsp, model = [str(getattr(args, k).resolve(strict=True)) for k in ("jani", "lsp", "model")]
    python = str(args.python.absolute())
    if not Path(python).is_file():
        p.error("Python interpreter missing")
    tools = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="jani-p1-extensions-") as tmp:
        root = Path(tmp)
        env = {k:v for k,v in os.environ.items() if not k.startswith(("JANI_", "OPENAI_", "ANTHROPIC_"))}
        env["JANI_USER_SETTINGS"] = str(root / ".jani-test-settings.json")
        env["CARGO_NET_OFFLINE"] = "true"
        (root / "src").mkdir()
        files = {
            "Cargo.toml": '[package]\nname="p1-extensions"\nversion="0.1.0"\nedition="2021"\n',
            "src/lib.rs": "mod pricing;\npub fn total(n:u32)->u32 {pricing::subtotal(n)+5}\n",
            "src/pricing.rs": "pub fn subtotal(n:u32)->u32 {n*2}\n",
            "package.json": '{"name":"p1-ts","version":"1.0.0","private":true}',
            "tsconfig.json": '{"compilerOptions":{"target":"ES2020","strict":true},"include":["*.ts"]}',
            "pricing.ts": "export function subtotal(n:number):number {return n*2;}\n",
            "order.ts": 'import {subtotal} from "./pricing";\nexport function total(n:number){return subtotal(n)+5;}\n',
            "pricing.py": "def subtotal(n:int)->int:\n    return n*2\n",
            "order.py": "from pricing import subtotal\ndef total(n:int)->int:\n    return subtotal(n)+5\n",
        }
        for name, content in files.items():
            (root / name).write_text(content, encoding="utf-8")

        def run(argv, expected=True):
            result = subprocess.run(argv, cwd=root, env=env, text=True, capture_output=True, timeout=240)
            if (result.returncode == 0) != expected:
                raise RuntimeError(f"{argv[0]}: {result.returncode}: {result.stderr}")
            return result.stdout

        def native(*argv, expected=True):
            raw = run([jani, "native", "index", *argv, "--repo", str(root),
                       "--state-dir", str(root / ".jani"), "--task", "p1-smoke"], expected)
            return json.loads(raw) if expected else None

        run(["cargo", "generate-lockfile", "--offline"])
        graph = {}
        configs = [
            ("rust", "src/pricing.rs", "src/lib.rs", ["Cargo.toml", "Cargo.lock", "src/lib.rs", "src/pricing.rs"], []),
            ("typescript", "pricing.ts", "order.ts", ["package.json", "tsconfig.json", "pricing.ts", "order.ts"], []),
            ("python", "pricing.py", "order.py", ["pricing.py", "order.py"],
             ["--project-name", "p1-py", "--project-version", "0.1.0"]),
        ]
        for lang, target, client, paths, extra in configs:
            artifact, receipt = f"{lang}.scip", f"{lang}-snapshot.json"
            run([python, str(tools / "jani_scip_snapshot.py"), lang, "--out", artifact,
                 "--snapshot", receipt, *extra, *paths])
            result = native("scip-graph", artifact, target, receipt)
            assert client in result["transitiveDependents"], result
            assert result["sourceFreshness"] == "visible_source_digests_match_snapshot"
            assert len(native("scip-edges", artifact, "0", receipt)["edges"]) == result["crossFileEdges"]
            old = (root / target).read_bytes()
            (root / target).write_bytes(old + b"\n")
            native("scip-graph", artifact, target, receipt, expected=False)
            (root / target).write_bytes(old)
            graph[lang] = {"indexer": result["claimedIndexer"], "edges": result["crossFileEdges"],
                           "staleRefused": True}
        queries = [[method, path] for path in ("src/lib.rs", "pricing.ts", "pricing.py")
                   for method in ("symbols", "symbols")]
        batch = json.loads(run([lsp, "batch", json.dumps(queries)]))
        assert batch["serverStarts"] == 3, batch
        for i, item in enumerate(batch["results"]):
            assert item["status"] == "ok" and item["data"]["observations"], item
            assert item["data"]["sessionReused"] == bool(i % 2)
        (root / "auth.py").write_text('def verify_credentials():\n    """Authenticate identity and establish a session."""\n', encoding="utf-8")
        (root / "render.py").write_text('def draw_plot():\n    """Render a bar chart and choose pixels."""\n', encoding="utf-8")
        (root / "billing.py").write_text('def create_invoice():\n    """Compute price and issue a receipt."""\n', encoding="utf-8")
        run([python, str(tools / "jani_semantic_embed.py"), "--model", model, "build",
             "--out", "vectors.json", "auth.py", "render.py", "billing.py"])
        run([python, str(tools / "jani_semantic_embed.py"), "--model", model, "query",
             "--out", "query.json", "Where can a user sign in?"])
        dense = native("dense", "vectors.json", "query.json", "3")
        assert dense["results"][0]["path"] == "auth.py", dense
        print(json.dumps({"graphs": graph, "batchServerStarts": batch["serverStarts"],
                          "denseDimensions": dense["dimensions"], "denseTop": dense["results"][0]},
                         indent=2))


if __name__ == "__main__":
    main()
