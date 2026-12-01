"""Live Chromium regression gate against the real Jani UI server.

Requires playwright (see requirements-browser.txt) and Chromium.
JANI_UI_BIN selects the compiled binary; JANI_CHROMIUM selects system Chromium.
Synthetic response bodies model untrusted tool/model content at the browser boundary;
authentication and HTTP security checks use the real server, not a mock.
"""
import time
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from urllib.parse import urlsplit, parse_qs
from urllib.request import Request, urlopen
from urllib.error import HTTPError

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get("JANI_UI_BIN", ROOT / "target/debug/jani"))



def wait_for(page, expression, timeout=10.0):
    """Poll from Python. Playwright's wait_for_function evaluates its string in the page, which the
    UI's nonce CSP (no unsafe-eval) forbids whenever the condition is not already true."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if page.evaluate(expression):
            return
        time.sleep(0.05)
    raise AssertionError("timed out waiting for: " + expression)


class BrowserSecurity(unittest.TestCase):
    def test_live_browser_and_origin_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            child = subprocess.Popen(
                [str(BINARY), "ui", "--port", "0", "--repo", str(repo),
                 "--state-dir", str(Path(tmp) / "state")],
                env={**os.environ, "JANI_API_KEY": "synthetic-ui-test"},
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            )
            try:
                line = child.stdout.readline().strip()
                self.assertTrue(line.startswith("Jani workspace: http://127.0.0.1:"), line)
                url = line.split("Jani workspace: ", 1)[1]
                origin, token = url.split("/#token=", 1)

                def status(path, headers=None, body=None):
                    req = Request(origin + path, headers=headers or {}, data=body)
                    try:
                        with urlopen(req, timeout=5) as response:
                            return response.status
                    except HTTPError as error:
                        return error.code

                self.assertEqual(status("/api/overview"), 401)
                self.assertEqual(status("/api/overview", {"X-Jani-Token": token}), 200)
                self.assertEqual(status("/api/overview", {
                    "X-Jani-Token": token, "Sec-Fetch-Site": "cross-site",
                }), 403)
                self.assertEqual(status("/api/session/cancel", {
                    "X-Jani-Token": token, "Content-Type": "application/json",
                    "Origin": "https://invalid.example",
                }, b"{}"), 403)
                with urlopen(origin + "/", timeout=5) as response:
                    csp = response.headers["Content-Security-Policy"]
                    self.assertIn("frame-ancestors 'none'", csp)
                    self.assertIn("script-src 'nonce-", csp)
                    self.assertNotIn(token, response.read().decode())

                vectors = [
                    '<script>window.__janiXss=1</script>',
                    '<img src=x onerror="window.__janiXss=1">',
                    '<svg onload="window.__janiXss=1">',
                    '[click](javascript:window.__janiXss=1)',
                    '[click](data:text/html,<script>window.__janiXss=1</script>)',
                    '[click](JaVaScRiPt:window.__janiXss=1)',
                    '[click](https://example.invalid "x" onmouseover="window.__janiXss=1")',
                    '![image](https://external.invalid/image.png)',
                    '![image](data:image/svg+xml;base64,PHN2Zz4=)',
                    '[constructor] [__proto__] [toString]',
                    '[^constructor] [^__proto__]',
                    'Raw marker: \x010\x02 and **valid bold**',
                    '[safe](https://example.invalid)',
                ]
                # Distinct entries exercise the actual chat renderer and DOM sinks.
                entries = [{"n": index, "kind": "jani", "text": payload}
                           for index, payload in enumerate(vectors, start=1)]
                with sync_playwright() as playwright:
                    executable = os.environ.get("JANI_CHROMIUM")
                    launch = {"headless": True}
                    if executable:
                        launch["executable_path"] = executable
                    browser = playwright.chromium.launch(**launch)
                    try:
                        page = browser.new_page()
                        errors = []
                        page.on("pageerror", lambda error: errors.append(str(error)))
                        external = []

                        def session(route):
                            after = int(parse_qs(urlsplit(route.request.url).query)
                                        .get("after", ["-1"])[0])
                            route.fulfill(json={
                                "entries": [e for e in entries if e["n"] > after],
                                "busy": False, "step": "", "ended": False,
                                "turns": 1, "model": "synthetic", "taskId": "test",
                                "fault": None, "question": None, "consent": None,
                            })

                        def external_request(route):
                            external.append(route.request.url)
                            route.abort()

                        page.route("https://external.invalid/**", external_request)
                        page.route("**/api/session?*", session)
                        page.goto(url, wait_until="domcontentloaded")
                        wait_for(page, "!location.hash.includes('token=')")
                        page.evaluate("location.hash = '#work'")
                        wait_for(
                            page,
                            "document.querySelectorAll('#rs .md').length === " + str(len(entries)),
                            timeout=15.0,
                        )
                        self.assertEqual(page.locator("#rs .md").count(), len(entries))
                        self.assertEqual(page.locator("#rs script, #rs iframe, #rs object, "
                                                      "#rs [onerror], #rs [onload], "
                                                      "#rs [onmouseover]").count(), 0)
                        self.assertEqual(page.locator('#rs a[href^="javascript:" i], '
                                                      '#rs a[href^="data:" i]').count(), 0)
                        self.assertEqual(page.locator('#rs img[src^="http" i]').count(), 0)
                        self.assertEqual(page.locator('#rs a[href="https://example.invalid"]',
                                                      has_text="safe").count(), 1)
                        self.assertTrue(all(link.startswith(("https://", "http://", "mailto:", "tel:"))
                                            for link in page.locator("#rs a[href]").evaluate_all(
                                                "links => links.map(a => a.getAttribute('href'))")))
                        self.assertIsNone(page.evaluate("window.__janiXss"))
                        self.assertFalse(external, external)
                        self.assertFalse(errors, errors)
                        self.assertNotIn("token=", page.url)
                    finally:
                        browser.close()
                print(f"live Chromium: {len(vectors)} untrusted rendering vectors and real API security checks passed")
            finally:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                child.stdout.close()


if __name__ == "__main__":
    unittest.main()
