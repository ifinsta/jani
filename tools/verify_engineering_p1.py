#!/usr/bin/env python3
"""Qualify P1 against a real rust-analyzer and a disposable Cargo fixture.

The loopback provider issues a scripted command; it is not a live model.
Only run the unconfined broker test in an isolated disposable qualification
environment. No real repository or credentials are passed to the fixture.
"""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading


def qualify(jani: str, lsp: str) -> dict:
    with tempfile.TemporaryDirectory(prefix="jani-p1-live-") as tmp:
        root = Path(tmp)
        (root / "src").mkdir()
        (root / "Cargo.toml").write_text(
            '[package]\nname="p1_live"\nversion="0.1.0"\nedition="2021"\n',
            encoding="utf-8",
        )
        source = """mod pricing;
pub fn total(n: u32) -> u32 {
    let quote = pricing::Quote { amount: pricing::subtotal(n) };
    quote.amount + 5
}
#[cfg(test)]
mod tests {
    #[test]
    fn total_is_correct() {
        assert_eq!(super::total(3), 14);
    }
}
"""
        (root / "src/lib.rs").write_text(source, encoding="utf-8")
        (root / "src/pricing.rs").write_text(
            "pub struct Quote { pub amount: u32 }\n"
            "pub fn subtotal(n: u32) -> u32 { n * 2 }\n",
            encoding="utf-8",
        )
        env = {
            k: v for k, v in os.environ.items()
            if not k.startswith(("JANI_", "OPENAI_", "ANTHROPIC_"))
        }
        env["JANI_USER_SETTINGS"] = str(root / "no-user-settings.json")
        env["CARGO_NET_OFFLINE"] = "true"

        def run(argv):
            p = subprocess.run(
                argv, cwd=root, env=env, text=True, capture_output=True, timeout=50
            )
            if p.returncode != 0:
                raise RuntimeError(f"{argv[0]}: {p.returncode}: {p.stderr}")
            return p.stdout

        run(["cargo", "generate-lockfile", "--offline"])
        baseline = subprocess.run(
            ["cargo", "test", "--locked", "--offline"],
            cwd=root, env=env, text=True, capture_output=True, timeout=50,
        )
        assert baseline.returncode != 0 and "total_is_correct" in baseline.stdout

        def query(method, path, *pos):
            data = json.loads(run([lsp, method, path, *map(str, pos)]))
            assert data["server"] == "rust-analyzer" and data["complete"] is False
            return data

        column = source.splitlines()[2].index("subtotal") + 1
        symbols = query("symbols", "src/lib.rs")
        definition = query("definition", "src/lib.rs", 2, column)
        references = query("references", "src/pricing.rs", 1, 8)
        type_definition = query(
            "type-definition", "src/lib.rs", 3,
            source.splitlines()[3].index("quote") + 1,
        )
        assert any(x.get("name") == "total" for x in symbols["observations"])
        assert any(x["path"] == "src/pricing.rs" for x in definition["observations"])
        assert {"src/lib.rs", "src/pricing.rs"} <= {
            x["path"] for x in references["observations"]
        }
        assert any(
            x["path"] == "src/pricing.rs" and x["range"]["start"]["line"] == 0
            for x in type_definition["observations"]
        )
        negatives = [
            ["symbols", "../outside.rs"],
            ["definition", "src/lib.rs", "999", "0"],
            ["apply-edit", "src/lib.rs"],
        ]
        for args in negatives:
            p = subprocess.run([lsp, *args], cwd=root, env=env, capture_output=True, timeout=10)
            assert p.returncode != 0, args

        argv = [lsp, "definition", "src/lib.rs", "2", str(column)]
        common = ["--repo", str(root), "--state-dir", str(root / ".jani")]

        def broker_call():
            received = []

            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *_args):
                    pass

                def do_POST(self):
                    request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    received.append(request)
                    if len(received) == 1:
                        message = {
                            "role": "assistant", "content": None,
                            "tool_calls": [{
                                "id": "lsp-test", "type": "function",
                                "function": {
                                    "name": "command",
                                    "arguments": json.dumps({"argv": argv, "timeout_secs": 40}),
                                },
                            }],
                        }
                    else:
                        message = {"role": "assistant", "content": "Observed tool result."}
                    body = json.dumps({
                        "choices": [{"message": message}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                    }).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            model_env = dict(
                env, JANI_API_KEY="test-key", JANI_MODEL="scripted",
                JANI_API_BASE=f"http://127.0.0.1:{server.server_port}/v1",
            )
            try:
                output = subprocess.run(
                    [jani, "run", "Inspect the pricing definition.", *common,
                     "--exec", "smart", "--sandbox", "off"],
                    cwd=root, env=model_env, text=True, capture_output=True, timeout=55,
                )
                assert output.returncode == 0, (output.stdout, output.stderr)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)
            assert len(received) >= 2
            return [
                json.loads(m["content"])
                for m in received[-1]["messages"] if m.get("role") == "tool"
            ][-1]

        assert broker_call()["status"] == "denied"
        run([jani, "exec", "allow", *common, "--", *argv])
        permitted = broker_call()
        assert permitted["status"] == "ok"
        data = json.loads(permitted["data"]["stdout"])
        assert any(x["path"] == "src/pricing.rs" for x in data["observations"])

        # The repair is operator-driven; the separate Rust integration test
        # exercises a scripted Jani delivery with host-controlled acceptance.
        (root / "src/lib.rs").write_text(
            source.replace("quote.amount + 5", "quote.amount + 8"), encoding="utf-8"
        )
        assert "1 passed" in run(["cargo", "test", "--locked", "--offline"])
        audit = json.loads(run([jani, "audit", "verify", *common]))
        assert audit["ok"]
        return {
            "rustAnalyzer": run(["rust-analyzer", "--version"]).strip(),
            "symbols": len(symbols["observations"]),
            "definition": definition["observations"],
            "references": references["observations"],
            "typeDefinition": type_definition["observations"],
            "negativeRequests": len(negatives),
            "broker": {
                "deniedBeforeApproval": True,
                "executedAfterExactApproval": True,
                "sandbox": "off; dedicated disposable fixture only",
                "auditEvents": audit["events"],
            },
            "hostCargoTest": {"baselineFailed": True, "operatorScopedRepairPassed": True},
            "modelProvider": "scripted fixture; not live inference",
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jani", type=Path, required=True)
    parser.add_argument("--lsp", type=Path, required=True)
    parser.add_argument("--disposable-trusted-fixture", action="store_true",
                        help="explicitly authorize the unconfined fixture broker test")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if not args.disposable_trusted_fixture:
        parser.error("requires --disposable-trusted-fixture in an isolated qualification environment")
    if not __debug__:
        parser.error("do not run with Python assertions disabled")
    result = qualify(str(args.jani.resolve(strict=True)), str(args.lsp.resolve(strict=True)))
    report = json.dumps(result, indent=2) + "\n"
    if args.out:
        args.out.write_text(report, encoding="utf-8")
    print(report, end="")


if __name__ == "__main__":
    main()
