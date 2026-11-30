#!/usr/bin/env python3
"""Install an existing locally committed Jani macOS/Linux release with signed-manifest and SHA-256 verification."""
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from release_signing import verify_manifest

CONTRACT_PATH = Path(__file__).resolve().parents[1] / 'contract' / 'releases.json'
CONTRACT = json.loads(CONTRACT_PATH.read_text('utf-8'))
if CONTRACT.get('schemaVersion') != 'jani.release-contract/v1':
    raise SystemExit(f'unsupported release contract: {CONTRACT_PATH}')
TYPES = CONTRACT['types']
SCHEMAS = CONTRACT['schemas']
TARGETS = CONTRACT['targets']
SEMVER = re.compile(r'^v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][a-zA-Z0-9.+-]+)?$')
SUPPORTED = ('macos', 'linux')  # Windows hosts use install.ps1.


def native_target():
    system = platform.system().lower()
    machine = platform.machine().lower()
    cpu = {'x86_64': 'x86_64', 'amd64': 'x86_64', 'aarch64': 'aarch64', 'arm64': 'aarch64'}.get(machine)
    if not cpu:
        raise ValueError('unsupported CPU; provide --target explicitly')
    if system == 'darwin':
        kind = 'macos'
    elif system == 'linux':
        if not platform.libc_ver()[0]:
            raise ValueError('cannot identify libc; pass --target for a verified target')
        kind = 'linux'
    else:
        raise ValueError('this installer only supports macOS and Linux; use install.ps1 on Windows')
    target = TARGETS.get(f'{kind}-{cpu}')
    if not target:
        raise ValueError('no verified release target for this host; pass --target explicitly')
    return kind, target


def target_platform(target):
    return next((p for p, pattern in CONTRACT['platforms'].items() if re.search(pattern, target)), None)


def verify(root: Path, kind: str, target: str, version: str | None, trusted_keys):
    system = target_platform(target)
    if system not in SUPPORTED or kind not in TYPES:
        raise ValueError('unsupported component or host target')
    directory = root / 'releases' / kind / system
    if version is None:
        pointer = json.loads((directory / 'latest.json').read_text())
        if pointer != {'schemaVersion':SCHEMAS['channel'],'type':kind,'platform':system,'latest':pointer.get('latest')}:
            raise ValueError('release channel mismatch')
        version = pointer['latest']
    if not version.startswith('v'):
        version = 'v' + version
    if not SEMVER.fullmatch(version):
        raise ValueError('invalid version')
    folder = directory / version
    m = json.loads((folder / 'manifest.json').read_text())
    if m['schemaVersion'] != SCHEMAS['manifest'] or m['type'] != kind or m['platform'] != system or m['tag'] != version or m['package'] != TYPES[kind]:
        raise ValueError('manifest identity mismatch')
    verify_manifest(m, trusted_keys)
    artifact = next((a for a in m['artifacts'] if a['target'] == target), None)
    if not artifact:
        raise ValueError(f'no verified {kind}/{system}/{version} artifact for {target}')
    name = artifact['binary']
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9._+-]+', name) or '..' in name:
        raise ValueError('unsafe binary filename')
    source = folder / name
    if source.is_symlink() or not source.is_file():
        raise ValueError('missing or symlinked release binary')
    with source.open('rb') as stream:
        h = hashlib.file_digest(stream, 'sha256').hexdigest()
    if h != artifact['sha256'] or source.stat().st_size != artifact['sizeBytes']:
        raise ValueError('artifact checksum/size mismatch')
    sidecar = folder / (name + '.sha256')
    if sidecar.is_symlink() or sidecar.read_text() != f'{h}  {name}\n':
        raise ValueError('checksum sidecar mismatch')
    return source, TYPES[kind], h


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--type', choices=tuple(TYPES), default='agent')
    parser.add_argument('--version')
    parser.add_argument('--target')
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--update-key', action='append', required=True, help='trusted release signer ID:HEX or HEX; repeatable')
    parser.add_argument('--install-dir', type=Path, default=Path.home() / '.local/bin')
    args = parser.parse_args()
    try:
        _, target = native_target() if not args.target else (None, args.target)
        source, name, h = verify(args.root, args.type, target, args.version, args.update_key)
        dest_dir = args.install_dir.expanduser().resolve()
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / name
        owner = os.geteuid()
        for directory in (dest_dir, *dest_dir.parents):
            info = directory.stat()
            if info.st_uid not in (0, owner) or info.st_mode & 0o022:
                raise ValueError(f'untrusted installation directory: {directory}')
        if dest.exists() or dest.is_symlink():
            info = dest.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
                raise ValueError('refusing untrusted existing destination')
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(dir=dest_dir, prefix=f'.{name}.', delete=False) as f:
                tmp = Path(f.name)
                with source.open('rb') as src:
                    shutil.copyfileobj(src, f)
                f.flush()
                os.fsync(f.fileno())
            with tmp.open('rb') as stream:
                if hashlib.file_digest(stream, 'sha256').hexdigest() != h:
                    raise ValueError('staged binary checksum mismatch')
            tmp.chmod(0o755)
            # Do not execute the payload during installation.
            os.replace(tmp, dest)
        finally:
            if tmp is not None:
                tmp.unlink(missing_ok=True)
        print(f'installed {dest} from {source} (SHA-256 {h}); signed release manifest verified, binary is not code-signed')
        return 0
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as e:
        print(f'install-unix: {e}', file=sys.stderr)
        return 1

if __name__ == '__main__':
    sys.exit(main())
