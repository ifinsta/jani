import hashlib,re
def eligible(manifest, payload, expected_commit):
    if not isinstance(manifest,dict):return False
    commit=manifest.get("commit")
    sha=manifest.get("sha256")
    return (isinstance(commit,str) and re.fullmatch(r"[0-9a-f]{40}",commit) is not None
            and commit==expected_commit and manifest.get("ci")=="success"
            and isinstance(sha,str) and re.fullmatch(r"[0-9a-f]{64}",sha) is not None
            and hashlib.sha256(payload).hexdigest()==sha)
