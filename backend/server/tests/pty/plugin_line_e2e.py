"""Drives the real `jani repl` in a pseudo-terminal to check `/plugin`. Not part of
`cargo test` (needs python3 and a built jani and jani-issuer): run `cargo build`, then
`python3 backend/server/tests/pty/plugin_line_e2e.py`. JANI_BIN overrides the binary."""
import json, os, pty, select, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '../../../..'))
JANI = os.environ.get('JANI_BIN') or os.path.join(ROOT, 'target/debug/jani')
sys.path.insert(0, os.path.join(HERE, '..'))
import plugin_fixture  # noqa: E402

ok = True


def check(name, cond, info=''):
    global ok
    ok &= bool(cond)
    print(('PASS ' if cond else 'FAIL ') + name, info)


work = tempfile.mkdtemp(prefix='jani-plugline-')
os.makedirs(work + '/repo')
key, catalog = plugin_fixture.build(ROOT, work)
flags = ['--repo', work + '/repo', '--state-dir', work + '/state', '--plugin-catalog', catalog, '--plugin-key', key]
env = dict(os.environ, JANI_API_KEY='k', JANI_API_BASE='http://127.0.0.1:9/v1', JANI_MODEL='scripted', TERM='dumb')


def cli(*args):
    return subprocess.run([JANI, 'plugins', *args, *flags], capture_output=True, text=True, env=env)


digest = next(e['digest'] for e in json.loads(cli('catalog').stdout)['entries'] if e['id'] == 'com.acme.notes')
check('the plugin installs from the catalog', cli('install', 'com.acme.notes', digest).returncode == 0)

master, slave = pty.openpty()
p = subprocess.Popen([JANI, 'repl', *flags], stdin=slave, stderr=slave, stdout=subprocess.PIPE, env=env, close_fds=True)
buf = [b'']


def pump(t=0.4):
    # Answers go to stdout (a pipe here) and prompts and errors to the terminal.
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([master, p.stdout], [], [], 0.05)
        for fd in r:
            try:
                buf[0] += os.read(fd if isinstance(fd, int) else fd.fileno(), 65536)
            except OSError:
                return


def say(line, wait=1.2):
    buf[0] = b''
    os.write(master, line.encode() + b'\n')
    time.sleep(0.3)
    pump(wait)
    return buf[0].decode(errors='replace')


pump(1.0)
out = say('/plugin')
check('/plugin lists the plugin and says it is off', 'com.acme.notes' in out and 'off' in out.lower(), out[-300:])
out = say('/plugin on com.acme.notes')
check('/plugin on switches it on for everyone', 'com.acme.notes' in out and 'on' in out.lower(), out[-300:])
out = say('/plugin')
check('/plugin now shows its command', 'find-notes' in out, out[-300:])
out = say('/plugin find-notes tea', 2.0)
check('running its command says in words what stops it on a host without a sandbox, with no made-up result', '--sandbox auto' in out and 'task epoch' not in out, out[-300:])
out = say('/plugin panel com.acme.notes:nope')
check('an unknown panel is refused in words', 'nope' in out or 'panel' in out.lower(), out[-300:])
out = say('/plugin off com.acme.notes')
check('/plugin off switches it off', 'off' in out.lower(), out[-300:])
out = say('/plugin find-notes tea')
check('an off plugin has no commands to run', 'no plugin command named' in out, out[-300:])
journal = open(work + '/state/journal.jsonl').read()
check('every change is in the journal', journal.count('plugin_access_changed') >= 2 and 'plugin_installed' in journal)
os.write(master, b'/exit\n'); pump(0.5)
try:
    p.wait(timeout=10)
except Exception:
    p.kill()
print('ALL OK' if ok else 'SOME FAILED')
sys.exit(0 if ok else 1)
