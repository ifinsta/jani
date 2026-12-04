import json
def response(config, path):
    if path != "/health":
        return 404, {"error": "not found"}
    ready = True
    return (200 if ready else 503), {"ready": ready}
