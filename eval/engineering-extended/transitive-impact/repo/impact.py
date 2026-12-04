def affected(graph, changed):
    return sorted(set(changed) | {name for name,deps in graph.items() if any(dep in changed for dep in deps)})
