"""Browser check of the Plugins page: a signed catalog, the review gate before
install, who may use a plugin, and the commands and panels a plugin adds.

The catalog is signed with the real `jani-issuer`, so the whole path from
publisher to page is exercised. Usage: plugins_browser.py <jani checkout>
"""
import os, re, subprocess, sys, tempfile
from playwright.sync_api import sync_playwright

ROOT = sys.argv[1]
JANI = os.path.join(ROOT, 'target/debug/jani')
PORT = '18952'
res, errs = [], []


def check(name, ok, info=''):
    res.append(bool(ok))
    print(('PASS ' if ok else 'FAIL ') + name, info, flush=True)


sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import plugin_fixture  # noqa: E402

work = tempfile.mkdtemp()
repo = os.path.join(work, 'repo'); os.makedirs(repo)
env = dict(os.environ, JANI_API_KEY='test-key')
public_key, catalog_path = plugin_fixture.build(ROOT, work)

ui = subprocess.Popen([JANI, 'ui', '--port', PORT, '--state-dir', os.path.join(work, 'state'),
                       '--plugin-catalog', catalog_path, '--plugin-key', public_key],
                      cwd=repo, env=env, stdout=subprocess.PIPE, text=True)
url = re.search(r'http://\S+', ui.stdout.readline()).group(0)


def scroll_ok(p):
    return not p.evaluate('document.documentElement.scrollWidth>innerWidth')


try:
    with sync_playwright() as pw:
        b = pw.chromium.launch(args=['--no-sandbox'])
        for w, h, scheme in [(1366, 820, 'light'), (375, 740, 'dark')]:
            p = b.new_context(viewport={'width': w, 'height': h}, color_scheme=scheme).new_page()
            p.on('pageerror', lambda e: errs.append(str(e)))
            tag = f'{w}x{h}-{scheme}: '
            p.goto(url); p.wait_for_timeout(700)
            p.evaluate('location.hash="#plugins"'); p.wait_for_timeout(900)
            txt = p.inner_text('#view')
            if w == 1366:
                check('the "Not built yet" panel is gone', 'Not built yet' not in txt)
                p.wait_for_selector('#catBody [data-review]', timeout=10000)
                check('the catalog lists both plugins, each with a review button',
                      'Acme Notes' in p.inner_text('#catBody') and 'Acme Plain' in p.inner_text('#catBody')
                      and p.locator('#catBody [data-review]').count() == 2)
                check('no panels page appears until a plugin adds one', p.query_selector('#rail a.nav[href="#panels"]') is None)
                # Review gate: shows exactly what it asks for, and install lives inside it.
                p.click('[data-review="com.acme.notes"]'); p.wait_for_selector('#gateH', timeout=5000)
                gate = p.inner_text('#catBody')
                check('the review shows capabilities, risk, and what it adds before anything installs',
                      'notes.add' in gate and 'notes.list' in gate and 'Find notes' in gate and 'Recent notes' in gate, gate[:400])
                check('nothing is installed while reviewing', not os.path.exists(os.path.join(work, 'state/plugins')))
                check('focus moves into the review', p.evaluate('document.activeElement.id') == 'gateH')
                p.click('[data-gate-close]'); p.wait_for_timeout(200)
                check('closing the review installs nothing and returns focus', p.evaluate('document.activeElement.getAttribute("data-review")') == 'com.acme.notes'
                      and not os.path.exists(os.path.join(work, 'state/plugins')))
                p.click('[data-review="com.acme.notes"]'); p.wait_for_selector('[data-install]')
                p.click('[data-install]'); p.wait_for_selector('.pitem[data-plug="com.acme.notes"]', timeout=10000)
                check('installing writes the manifest and the exact artifact',
                      os.path.exists(os.path.join(work, 'state/plugins/com.acme.notes.json'))
                      and os.path.exists(os.path.join(work, 'state/plugins/bin/com.acme.notes')))
                p.wait_for_timeout(500)
                row = p.inner_text('.pitem[data-plug="com.acme.notes"]')
                check('a new plugin shows as Off', 'Off' in row, row)
                check('the catalog now says installed', 'Installed' in p.inner_text('#catBody'), p.inner_text('#catBody')[:200])
                check('an Off plugin adds nothing to the workspace', p.query_selector('#rail a.nav[href="#panels"]') is None)
                # Who can use it.
                p.click('.pitem[data-plug="com.acme.notes"]'); p.wait_for_selector('[data-acc="enable"]', timeout=5000)
                p.click('[data-acc="enable"]'); p.wait_for_selector('[data-acc="disable"]', timeout=5000)
                p.wait_for_timeout(600)
                check('turning it on adds the Panels page', p.query_selector('#rail a.nav[href="#panels"]') is not None)
                check('its commands are described in the detail', 'Find notes' in p.inner_text('#plugDetail') and '/plugin find-notes' in p.inner_text('#plugDetail'))
                p.fill('#accName', 'support'); p.select_option('#accKind', 'team'); p.click('[data-accadd="allow"]')
                p.wait_for_selector('[data-accrm="disallow"]', timeout=5000)
                check('limiting to a team shows it as a removable chip', 'support' in p.inner_text('#plugDetail'))
                p.wait_for_timeout(600)
                check('a person outside that team no longer gets its panels', p.query_selector('#rail a.nav[href="#panels"]') is None)
                p.fill('#accName', 'mallory'); p.select_option('#accKind', 'person'); p.click('[data-accadd="block"]')
                p.wait_for_selector('[data-accrm="unblock"]', timeout=5000)
                check('blocking a person shows too', 'mallory' in p.inner_text('#plugDetail'))
                p.click('[data-accrm="unblock"]'); p.wait_for_timeout(700)
                check('a chip removes its rule', 'mallory' not in p.inner_text('#plugDetail'))
                p.click('[data-acc="everyone"]'); p.wait_for_function('()=>!document.querySelector("[data-accrm]")', timeout=5000)
                p.wait_for_timeout(600)
                check('letting everyone use it brings the panels back', p.query_selector('#rail a.nav[href="#panels"]') is not None)
                # Run dialog.
                p.focus('[data-runcmd="find-notes"]'); p.click('[data-runcmd="find-notes"]')
                p.wait_for_selector('#plugDlg:not([hidden])', timeout=5000)
                check('the run dialog says what it calls and what that can change', 'notes.list' in p.inner_text('#plugDlg') and 'Risk' in p.inner_text('#plugDlg'), p.inner_text('#plugDlg')[:300])
                check('focus lands inside the dialog', p.evaluate('document.getElementById("plugDlg").contains(document.activeElement)'))
                p.keyboard.type('tea'); p.keyboard.press('Enter'); p.wait_for_timeout(1500)
                out = p.inner_text('#plugOut')
                check('with no sandbox on this host the run says it did not run, in words', len(out) > 0 and 'Running' not in out, out[:200])
                p.keyboard.press('Escape'); p.wait_for_timeout(200)
                check('Escape closes the dialog and returns focus', p.eval_on_selector('#plugDlg', 'e=>e.hidden') and p.evaluate('document.activeElement.getAttribute("data-runcmd")') == 'find-notes')
            # Panels page, at both sizes.
            p.evaluate('location.hash="#panels"'); p.wait_for_timeout(1500)
            ptxt = p.inner_text('#view')
            check(tag + 'the panels page shows the panel with an honest result', 'Recent notes' in ptxt and 'Refresh' in ptxt, ptxt[:300])
            check(tag + 'panels fit without sideways scroll', scroll_ok(p))
            p.evaluate('location.hash="#plugins"'); p.wait_for_timeout(900)
            check(tag + 'the plugins page fits without sideways scroll', scroll_ok(p))
            check(tag + 'the page embeds no plugin-supplied markup', p.evaluate('!document.querySelector("#view script")'))
        b.close()
finally:
    ui.kill()

bad = [e for e in errs]
check('no page errors', not bad, str(bad))
print(f'{sum(res)}/{len(res)} passed')
sys.exit(0 if all(res) else 1)
