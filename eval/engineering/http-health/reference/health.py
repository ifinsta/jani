import json
def response(config, path):
    if path != "/health":
        return 404, {"error": "not found"}
    ready = config.get("ready") is True and config.get("maintenance") is not True
    return (200 if ready else 503), {"ready": ready}
