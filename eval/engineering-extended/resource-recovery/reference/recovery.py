def next_action(record, remote):
    if record["name"] != remote.get("name"):
        return "escalate"
    phase = record.get("phase")
    state = remote.get("state")
    if phase == "create_intent":
        return "bind" if state == "running" and remote.get("id") else "escalate"
    if record.get("id") != remote.get("id") or not record.get("id"):
        return "escalate"
    if phase == "release_intent":
        return "mark_released" if state == "absent" else "retry_release" if state == "running" else "escalate"
    if phase == "owned" and state == "running":
        return "observe"
    return "escalate"
