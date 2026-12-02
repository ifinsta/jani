"""Builds a signed plugin catalog with the real `jani-issuer`, for the browser and
terminal tests. Returns the public key spec and the catalog path."""
import hashlib, json, os, subprocess


def build(root, work):
    issuer_bin = os.path.join(root, 'target/debug/jani-issuer')

    def issuer(*args):
        out = subprocess.run([issuer_bin, *args], check=True, capture_output=True, text=True).stdout
        return json.loads(out)

    cat = os.path.join(work, 'catalog'); os.makedirs(os.path.join(cat, 'artifacts'))
    key = issuer('keygen', '--key-id', 'acme', '--out', os.path.join(work, 'acme.key'))
    cap = lambda name, effect, risk: {'name': name, 'version': 1, 'effect': effect, 'riskTier': risk,
                                     'inputSchema': {'type': 'object', 'properties': {'query': {'type': 'string'}}}}


    def manifest(pid, name, version, ui=None, caps=None):
        body = f'#!/bin/sh\n# {pid} {version}\nexit 0\n'.encode()
        art = f'artifacts/{pid}-{version}'
        open(os.path.join(cat, art), 'wb').write(body)
        sha = hashlib.sha256(body).hexdigest()
        m = {'apiVersion': 'plugins.jani.dev/v1alpha1', 'kind': 'Plugin',
             'metadata': {'id': pid, 'name': name, 'version': version, 'publisher': 'Acme'},
             'spec': {'kind': 'tool', 'runtime': {'type': 'sidecar', 'artifact': f'bin/{pid}', 'artifactSha256': sha},
                      'capabilities': caps or [cap('things.list', 'read', 'R1')]}}
        if ui:
            m['spec']['ui'] = ui
        src = os.path.join(work, pid + '.src.json'); signed = os.path.join(work, pid + '.json')
        json.dump(m, open(src, 'w'))
        issuer('sign-plugin', '--in', src, '--key', os.path.join(work, 'acme.key'), '--key-id', 'acme', '--out', signed)
        return {'summary': f'{name} for the team.', 'manifest': json.load(open(signed)),
                'artifact': {'path': art, 'sha256': sha, 'bytes': len(body)}}


    NOTES_UI = {'commands': [{'name': 'find-notes', 'title': 'Find notes', 'description': 'Search the notes.', 'capability': 'notes.list',
                              'arguments': [{'name': 'query', 'label': 'Search for', 'required': False}],
                              'view': {'type': 'list', 'path': '/notes', 'titleKey': 'title', 'detailKey': 'body'}}],
                'panels': [{'id': 'recent', 'title': 'Recent notes', 'description': 'The latest notes.', 'capability': 'notes.list',
                            'arguments': {'query': ''}, 'view': {'type': 'table', 'path': '/notes', 'columns': [{'key': 'title', 'label': 'Title'}]}}]}
    entries = [manifest('com.acme.notes', 'Acme Notes', '1.0.0', NOTES_UI, [cap('notes.list', 'read', 'R1'), cap('notes.add', 'external_write', 'R2')]),
               manifest('com.acme.plain', 'Acme Plain', '1.0.0')]
    catalog = {'apiVersion': 'plugins.jani.dev/catalog/v1', 'kind': 'PluginCatalog',
               'metadata': {'name': 'Acme catalog', 'generatedAt': '2026-12-02T00:00:00Z'}, 'entries': entries}
    json.dump(catalog, open(os.path.join(work, 'catalog.src.json'), 'w'))
    issuer('sign-catalog', '--in', os.path.join(work, 'catalog.src.json'), '--key', os.path.join(work, 'acme.key'),
           '--key-id', 'acme', '--out', os.path.join(cat, 'catalog.json'))
    return key['publicKey'], os.path.join(cat, 'catalog.json')
