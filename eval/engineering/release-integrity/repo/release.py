def eligible(manifest,payload,expected_commit):
    return manifest.get("ci") == "success"
