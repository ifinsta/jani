def next_action(record, remote):
    if remote.get("state") == "absent":
        return "create"
    if record.get("phase") == "release_intent":
        return "retry_release"
    return "observe"
