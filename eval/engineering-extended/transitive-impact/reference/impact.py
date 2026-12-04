def affected(graph, changed):
    # graph maps each module to the modules it imports.
    known=set(graph)
    for deps in graph.values():known.update(deps)
    pending=[name for name in changed if name in known]
    seen=set(pending)
    while pending:
        node=pending.pop()
        for name,deps in graph.items():
            if node in deps and name not in seen:
                seen.add(name)
                pending.append(name)
    return sorted(seen)
