from typing import Any
import networkx as nx


def get_node_context(node_id: str, graph: nx.DiGraph) -> dict[str, Any]:
    """Return node metadata along with incoming and outgoing causal neighbors."""
    if not graph.has_node(node_id):
        return {"found": False, "node_id": node_id, "error": "Node not found in graph."}

    node_data = dict(graph.nodes[node_id])

    incoming = []
    for pred in graph.predecessors(node_id):
        edge_data = graph.get_edge_data(pred, node_id, default={})
        incoming.append({
            "source": pred,
            "relation": edge_data.get("relation", "RELATED_TO"),
            "source_type": graph.nodes[pred].get("type", ""),
            "source_title": graph.nodes[pred].get("title", ""),
        })

    outgoing = []
    for succ in graph.successors(node_id):
        edge_data = graph.get_edge_data(node_id, succ, default={})
        outgoing.append({
            "target": succ,
            "relation": edge_data.get("relation", "RELATED_TO"),
            "target_type": graph.nodes[succ].get("type", ""),
            "target_title": graph.nodes[succ].get("title", ""),
        })

    return {
        "found": True,
        "node_id": node_id,
        "details": node_data,
        "incoming_dependencies": incoming,
        "outgoing_dependencies": outgoing,
    }


def get_blast_radius(start_node: str, graph: nx.DiGraph) -> dict[str, Any]:
    """Compute reachable downstream nodes and impacted teams from start_node."""
    if not graph.has_node(start_node):
        return {
            "start_node": start_node,
            "impacted_nodes": [],
            "impacted_teams": [],
            "impact_count": 0,
        }

    descendants = sorted(nx.descendants(graph, start_node))
    impacted_teams = sorted({
        graph.nodes[n].get("owner")
        for n in descendants
        if graph.nodes[n].get("owner")
    })

    return {
        "start_node": start_node,
        "impacted_nodes": descendants,
        "impacted_teams": impacted_teams,
        "impact_count": len(descendants),
    }