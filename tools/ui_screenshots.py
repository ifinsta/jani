#!/usr/bin/env python3
"""Regenerate the web workspace screenshots used by README.md and docs/WEB_WORKSPACE.md.

    python tools/ui_screenshots.py [--out docs/images] [--jani target/debug/jani] [--browser PATH]

It starts the real `jani ui` against a throw-away git repository and a scripted, offline model
(cloud/e2e/fake_provider.py), drives three tasks through the page the way a person would, captures each
screen, and stops everything. Nothing in your own repositories, state or credentials is touched, and no
network is used. The pictures are of seeded, fictional work, not of a live model.

Needs `python -m pip install -r tools/requirements-browser.txt` and a built binary (`cargo build -p jani`).
Playwright's own Chromium is used unless --browser points at Chrome, Edge or Chromium.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FAKE = ROOT / "cloud" / "e2e" / "fake_provider.py"

AUTH_RS = """pub fn verify(given: &str, expected: &str) -> bool {
    given == expected
}
"""

AUTH_FIXED = AUTH_RS.replace("given == expected", "constant_time_eq(given.as_bytes(), expected.as_bytes())") + """
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
"""

CARGO_TOML = """[package]
name = "service"
version = "0.1.0"
edition = "2021"
"""

# One scripted model turn per message a person sends.
def plan(first: str, second: str, third: str) -> dict:
    titles = ("Find how the token is checked", "Make the check safe against timing", "Run the tests")
    steps = [{"title": title, "state": state} for title, state in zip(titles, (first, second, third))]
    return {"tool": "checklist", "args": {"steps": steps}}


TURNS = [
    # 1. Map this project
    [
        {"tool": "read", "args": {"path": "README.md"}},
        {"tool": "list", "args": {"directory": "."}},
        {"final": "This is a small service with a login check in `src/auth.rs` and one test.\n\n"
                  "- **Entry point:** `src/main.rs` starts the server.\n"
                  "- **Auth:** `src/auth.rs` compares the admin token.\n"
                  "- **Tests:** `tests/auth.rs` covers the happy path only.\n\n"
                  "I did not change anything."},
    ],
    # 2. Look for security and quality risks and cite the files
    [
        {"tool": "read", "args": {"path": "src/auth.rs"}},
        {"final": "I found **one risk worth fixing now**.\n\n"
                  "`verify` in `src/auth.rs` compares the admin credential with `==`, so how long it takes can leak how many "
                  "characters matched.\n\n"
                  "```rust\ngiven == expected\n```\n\n"
                  "Nothing was changed."},
    ],
    # 3. Fix it and run the tests: the command stops for a person's decision.
    [
        plan("active", "pending", "pending"),
        {"tool": "list", "args": {"directory": "."}},
        {"tool": "read", "args": {"path": "src/auth.rs"}},
        {"tool": "command", "args": {"argv": ["grep", "-rn", "verify", "src", "tests"], "timeout_secs": 30}},
        plan("done", "active", "pending"),
        {"tool": "write", "args": {"path": "src/auth.rs", "content": AUTH_FIXED}},
        plan("done", "done", "active"),
        {"tool": "command", "args": {"argv": ["cargo", "test"], "timeout_secs": 60}},
        plan("done", "done", "done"),
        {"final": "I replaced the comparison in `src/auth.rs` with a constant-time check and ran the tests."},
    ],
    # 4. A follow-up in the same task, so the Work screens show a longer answer with a code block.
    [
        {"final": "I made one change, in `src/auth.rs`.\n\n"
                  "```diff\n- given == expected\n+ constant_time_eq(given.as_bytes(), expected.as_bytes())\n```\n\n"
                  "- **Why:** a plain `==` stops at the first wrong character, so timing can leak the token.\n"
                  "- **Checked:** `cargo test` ran and you approved it first.\n"
                  "- **Not changed:** `src/main.rs` and `tests/auth.rs`."},
    ],
]
PROMPTS = [
    "Map this project",
    "Look for security and quality risks and cite the files",
    "Fix the token check and run the tests",
    "What did you change?",
]

# (file name, route, width, height, colour scheme)
SHOTS = (
    ("ui-today.png", "home", 1440, 900, "light"),
    ("ui-approval.png", "work", 1440, 900, "light"),
    ("ui-work.png", "work", 1440, 900, "light"),
    ("ui-explore.png", "work", 1440, 900, "light"),
    ("ui-tasks.png", "tasks", 1440, 900, "light"),
    ("ui-proof.png", "proof", 1440, 900, "light"),
    ("ui-work-dark.png", "work", 1440, 900, "dark"),
    ("ui-phone.png", "work", 390, 844, "light"),
)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def post(url: str, body: dict) -> None:
    req = urllib.request.Request(url, method="POST", data=json.dumps(body).encode())
    urllib.request.urlopen(req, timeout=10).read()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(ROOT / "docs" / "images"))
    ap.add_argument("--jani", default=str(ROOT / "target" / "debug" / "jani"))
    ap.add_argument("--browser", default=None, help="path to Chrome, Edge or Chromium (default: Playwright's Chromium)")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    if not Path(args.jani).exists():
        raise SystemExit(f"{args.jani} not found. Run `cargo build -p jani` first, or pass --jani PATH.")
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise SystemExit("Playwright is missing: python -m pip install -r tools/requirements-browser.txt")

    work = Path(tempfile.mkdtemp(prefix="jani-shots-"))
    repo = work / "service"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "README.md").write_text("# service\n\nA small API with an admin token.\n", encoding="utf-8")
    (repo / "src" / "auth.rs").write_text(AUTH_RS, encoding="utf-8")
    (repo / "src" / "main.rs").write_text("mod auth;\n\nfn main() {}\n", encoding="utf-8")
    (repo / "Cargo.toml").write_text(CARGO_TOML, encoding="utf-8")
    (repo / ".gitignore").write_text("target/\nCargo.lock\n", encoding="utf-8")
    (repo / "tests" / "auth.rs").write_text("#[test]\nfn accepts_the_token() {}\n", encoding="utf-8")
    env = dict(os.environ, JANI_API_KEY="demo-key", GIT_AUTHOR_NAME="Demo", GIT_AUTHOR_EMAIL="demo@example.test",
               GIT_COMMITTER_NAME="Demo", GIT_COMMITTER_EMAIL="demo@example.test", HOME=str(work))
    # The demo project's tests really run, so the toolchain must stay findable with HOME moved.
    for name, folder in (("RUSTUP_HOME", ".rustup"), ("CARGO_HOME", ".cargo")):
        env.setdefault(name, str(Path.home() / folder))
    subprocess.run("git init -q && git add -A && git commit -qm 'Initial commit'", shell=True, cwd=repo, env=env,
                   check=True)

    model_port = free_port()
    model = subprocess.Popen([sys.executable, str(FAKE), str(model_port)])
    ui = None

    def start_ui():
        """One `jani ui` process is one task; the state directory is shared so earlier tasks stay listed."""
        proc = subprocess.Popen(
            [args.jani, "ui", "--port", str(free_port()), "--api-base", f"http://127.0.0.1:{model_port}/v1",
             "--model", "demo-model", "--state-dir", str(work / "state"), "--allow-write", "--write-path", "src",
             "--exec", "smart"],
            cwd=repo, env=env, stdout=subprocess.PIPE, text=True)
        return proc, re.search(r"http://\S+", proc.stdout.readline()).group(0)

    def stop(proc):
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    try:
        for _ in range(50):
            try:
                post(f"http://127.0.0.1:{model_port}/__script", {"turns": TURNS})
                break
            except OSError:
                time.sleep(0.1)

        with sync_playwright() as pw:
            kw = {"executable_path": args.browser} if args.browser else {}
            browser = pw.chromium.launch(args=["--no-sandbox"], **kw)

            def page(url, width, height, scheme):
                ctx = browser.new_context(viewport={"width": width, "height": height}, color_scheme=scheme,
                                          device_scale_factor=1)
                pg = ctx.new_page()
                pg.goto(url)
                pg.wait_for_selector("#rail .nav", state="attached", timeout=15000)
                return pg

            def go(pg, route):
                pg.evaluate("h=>location.hash=h", route)
                pg.wait_for_timeout(700)

            def ask(pg, prompt):
                go(pg, "work")
                pg.fill("#tIn", prompt)
                pg.keyboard.press("Enter")

            # Tasks 1 and 2 run to the end, each in its own process so each is its own task.
            for prompt in PROMPTS[:2]:
                ui, url = start_ui()
                pg = page(url, 1440, 900, "light")
                ask(pg, prompt)
                pg.wait_for_selector(".k-jani .t-txt", timeout=30000)
                pg.wait_for_timeout(800)
                pg.context.close()
                stop(ui)

            # Task 3 stops for a person's decisions.
            ui, url = start_ui()
            pg = page(url, 1440, 900, "light")
            ask(pg, PROMPTS[2])
            # Manual mode asks about the edit first; allow it so the picture shows the command decision.
            pg.wait_for_selector(".card.gate .chg", timeout=30000)
            pg.wait_for_timeout(900)
            pg.screenshot(path=str(out / "ui-change.png"))
            print("wrote", out / "ui-change.png")
            pg.click('[data-consent="once"]')
            pg.locator(".card.gate .what", has_text="run this command").wait_for(timeout=30000)
            pg.wait_for_timeout(600)

            shots = {name: (route, w, h, scheme) for name, route, w, h, scheme in SHOTS}

            def snap(name):
                route, w, h, scheme = shots[name]
                p = pg if (w, h, scheme) == (1440, 900, "light") else page(url, w, h, scheme)
                go(p, route)
                p.screenshot(path=str(out / name))
                print("wrote", out / name)
                if p is not pg:
                    p.context.close()

            snap("ui-today.png")
            snap("ui-approval.png")
            pg.click('[data-consent="once"]')
            # The page's CSP forbids string evaluation, so poll instead of using wait_for_function.
            for _ in range(200):
                if not pg.query_selector("[data-consent]") and pg.query_selector_all(".k-jani .t-txt"):
                    break
                pg.wait_for_timeout(300)
            pg.wait_for_timeout(800)
            ask(pg, PROMPTS[3])
            for _ in range(100):
                if len(pg.query_selector_all(".k-jani .t-txt")) >= 2:
                    break
                pg.wait_for_timeout(300)
            pg.wait_for_timeout(800)
            for name in ("ui-work.png", "ui-tasks.png", "ui-proof.png", "ui-work-dark.png", "ui-phone.png"):
                snap(name)
            # The line of thought, opened up on the file that was read.
            go(pg, "work")
            pg.locator("#rs [data-explore]").last.click()
            pg.locator("#xp [data-go]", has_text="Read auth.rs").last.click()
            pg.wait_for_timeout(900)
            pg.screenshot(path=str(out / "ui-explore.png"))
            print("wrote", out / "ui-explore.png")
            browser.close()
    finally:
        stop(ui)
        stop(model)
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
