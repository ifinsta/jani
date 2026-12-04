from impact import affected
def test_targets(graph, changed):
    return ["test_"+name for name in affected(graph,changed) if name in graph]
