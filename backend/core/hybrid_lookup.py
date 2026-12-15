from typing import Any
import networkx as nx


def _all_upstream_paths(graph: nx.DiGraph, target_node: str, max_depth: int = 4) -> list[list[str]]:
    """Trace backward from target_node to root causes/commits via predecessors."""
    paths: list[list[str]] = []

    def dfs(current: str, current_path: list[str], depth: int):
        preds = list(graph.predecessors(current))
        if not preds or depth >= max_depth:
            if len(current_path) > 1:
                paths.append(list(reversed(current_path)))
            return
        for pred in preds:
            if pred not in current_path:
                dfs(pred, current_path + [pred], depth + 1)

    dfs(target_node, [target_node], 0)
    return paths


def _all_downstream_paths(graph: nx.DiGraph, start_node: str, max_depth: int = 4) -> list[list[str]]:
    """Trace forward from start_node to impacted services/APIs via successors."""
    paths: list[list[str]] = []

    def dfs(current: str, current_path: list[str], depth: int):
        succs = list(graph.successors(current))
        if not succs or depth >= max_depth:
            if len(current_path) > 1:
                paths.append(list(current_path))
            return
        for succ in succs:
            if succ not in current_path:
                dfs(succ, current_path + [succ], depth + 1)

    dfs(start_node, [start_node], 0)
    return paths


def hybrid_lookup(
    query: str,
    graph: nx.DiGraph,
    collection: Any,
    distance_threshold: float = 1.25,
) -> dict[str, Any]:
    results = collection.query(query_texts=[query], n_results=1)

    ids = results.get("ids", [[]])[0]
    distances = results.get("distances", [[]])[0]
    metadatas = results.get("metadatas", [[]])[0]

    if not ids:
        return {
            "query": query,
            "anchor_node": None,
            "distance": None,
            "is_weak": True,
            "reason": "No matching node found in vector store.",
            "node_details": {},
            "upstream_paths": [],
            "downstream_paths": [],
        }

    anchor_node = ids[0]
    distance = float(distances[0]) if distances else 999.0
    metadata = metadatas[0] if metadatas else {}
    is_weak = distance > distance_threshold

    node_attrs = dict(graph.nodes[anchor_node]) if graph.has_node(anchor_node) else {}

    if is_weak:
        return {
            "query": query,
            "anchor_node": anchor_node,
            "distance": round(distance, 4),
            "is_weak": True,
            "reason": f"Match distance ({round(distance, 4)}) exceeded threshold ({distance_threshold}).",
            "node_details": {
                "id": anchor_node,
                **metadata,
                **node_attrs,
            },
            "upstream_paths": [],
            "downstream_paths": [],
        }

    upstream_paths = _all_upstream_paths(graph, anchor_node) if graph.has_node(anchor_node) else []
    downstream_paths = _all_downstream_paths(graph, anchor_node) if graph.has_node(anchor_node) else []

    return {
        "query": query,
        "anchor_node": anchor_node,
        "distance": round(distance, 4),
        "is_weak": False,
        "reason": "Strong semantic match found.",
        "node_details": {
            "id": anchor_node,
            **metadata,
            **node_attrs,
        },
        "upstream_paths": upstream_paths,
        "downstream_paths": downstream_paths,
    }