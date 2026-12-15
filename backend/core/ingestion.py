from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any
import networkx as nx

DEFAULT_OVERLAY_PATH = Path(__file__).resolve().parent.parent / "data" / "ingested_overlay.json"


def compute_content_hash(text: str) -> str:
    """Compute SHA-256 fingerprint for deduplication and provenance."""
    normalized = re.sub(r"\s+", " ", (text or "").strip().lower())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def chunk_text_for_ingestion(
    text: str,
    chunk_size: int = 700,
    overlap: int = 120,
) -> list[str]:
    """Split long postmortems/PDFs into overlapping clean chunks while keeping short text intact."""
    cleaned = (text or "").strip()
    if not cleaned:
        return []
    if len(cleaned) <= chunk_size:
        return [cleaned]

    chunks: list[str] = []
    step = max(1, chunk_size - overlap)
    start = 0
    while start < len(cleaned):
        end = min(len(cleaned), start + chunk_size)
        window = cleaned[start:end].strip()
        if window:
            chunks.append(window)
        if end >= len(cleaned):
            break
        start += step
    return chunks


def extract_text_from_pdf(pdf_path: str) -> str:
    """Extract text from a PDF file if pypdf/PyPDF2 is available, else raise a clear error."""
    if not os.path.exists(pdf_path):
        raise FileNotFoundError(f"PDF file not found: {pdf_path}")

    try:
        from pypdf import PdfReader  # type: ignore

        reader = PdfReader(pdf_path)
        pages_text = [(page.extract_text() or "").strip() for page in reader.pages]
        return "\n\n".join([t for t in pages_text if t])
    except ImportError:
        pass

    try:
        from PyPDF2 import PdfReader as LegacyPdfReader  # type: ignore

        reader = LegacyPdfReader(pdf_path)
        pages_text = [(page.extract_text() or "").strip() for page in reader.pages]
        return "\n\n".join([t for t in pages_text if t])
    except ImportError as exc:
        raise RuntimeError(
            "PDF ingestion requires 'pypdf'. Install it with: pip install pypdf"
        ) from exc


def _sanitize_node_id(raw_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_./:-]+", "_", raw_id.strip())
    return cleaned.strip("_") or "UnknownNode"


def validate_and_normalize_records(
    raw_text_or_json: str,
    default_owner: str = "Platform Engineering",
    default_type: str = "incident_doc",
    source_doc: str = "inline_input",
) -> dict[str, list[dict[str, Any]]]:
    """
    Convert raw JSON, postmortem text, or PDF-extracted text into validated
    graph nodes and directed edges without breaking existing graph invariants.
    """
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_node_ids: set[str] = set()
    ingested_at = datetime.now(timezone.utc).isoformat()
    content_hash = compute_content_hash(raw_text_or_json)

    stripped = raw_text_or_json.strip()
    if not stripped:
        return {"nodes": nodes, "edges": edges}

    # Case 1: Structured JSON payload with nodes/edges or incidents
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
            items = parsed if isinstance(parsed, list) else [parsed]
            for obj in items:
                if not isinstance(obj, dict):
                    continue
                for n in obj.get("nodes", []) or []:
                    if isinstance(n, dict) and n.get("id"):
                        nid = _sanitize_node_id(str(n["id"]))
                        if nid and nid not in seen_node_ids:
                            seen_node_ids.add(nid)
                            nodes.append({
                                "id": nid,
                                "type": str(n.get("type") or default_type),
                                "owner": str(n.get("owner") or default_owner),
                                "title": str(n.get("title") or nid),
                                "description": str(n.get("description") or ""),
                                "incident_queries": list(n.get("incident_queries") or []),
                                "source_doc": str(n.get("source_doc") or source_doc),
                                "content_hash": content_hash,
                                "ingested_at": ingested_at,
                            })
                for e in obj.get("edges", []) or []:
                    if isinstance(e, dict) and e.get("source") and e.get("target"):
                        src = _sanitize_node_id(str(e["source"]))
                        tgt = _sanitize_node_id(str(e["target"]))
                        if src and tgt and src != tgt:
                            edges.append({
                                "source": src,
                                "target": tgt,
                                "relation": str(e.get("relation") or "CAUSES"),
                                "source_doc": source_doc,
                                "content_hash": content_hash,
                                "ingested_at": ingested_at,
                            })
            if nodes or edges:
                return {"nodes": nodes, "edges": edges}
        except json.JSONDecodeError:
            pass

    # Case 2: Unstructured postmortem / runbook / PDF text -> extract entities & causal chain
    lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
    summary_text = " ".join(lines)[:800]

    # Look for explicit chain like A -> B -> C or Commit_xxx / Service / .py mentions
    arrow_matches = re.findall(r"([A-Za-z0-9_./-]+\s*(?:->|→)\s*[A-Za-z0-9_./-]+(?:\s*(?:->|→)\s*[A-Za-z0-9_./-]+)*)", stripped)
    chain_nodes: list[str] = []
    for chain_str in arrow_matches:
        parts = [_sanitize_node_id(p) for p in re.split(r"\s*(?:->|→)\s*", chain_str) if p.strip()]
        for idx, part in enumerate(parts):
            if part not in seen_node_ids:
                seen_node_ids.add(part)
                nodes.append({
                    "id": part,
                    "type": "service" if not part.endswith(".py") and not part.startswith("Commit_") else ("file" if part.endswith(".py") else "commit"),
                    "owner": default_owner,
                    "title": part,
                    "description": summary_text,
                    "incident_queries": lines[:3],
                    "source_doc": source_doc,
                    "content_hash": content_hash,
                    "ingested_at": ingested_at,
                })
            if idx > 0 and parts[idx - 1] != part:
                edges.append({
                    "source": parts[idx - 1],
                    "target": part,
                    "relation": "CAUSES",
                    "source_doc": source_doc,
                    "content_hash": content_hash,
                    "ingested_at": ingested_at,
                })
        chain_nodes.extend(parts)

    if not nodes:
        doc_id = _sanitize_node_id(lines[0][:40] if lines else "IngestedIncidentDoc")
        seen_node_ids.add(doc_id)
        nodes.append({
            "id": doc_id,
            "type": default_type,
            "owner": default_owner,
            "title": lines[0][:80] if lines else doc_id,
            "description": summary_text,
            "incident_queries": lines[:4],
            "source_doc": source_doc,
            "content_hash": content_hash,
            "ingested_at": ingested_at,
        })

    return {"nodes": nodes, "edges": edges}


def save_ingested_overlay(
    added_or_updated_nodes: list[dict[str, Any]],
    added_edges: list[dict[str, Any]],
    ingested_hashes: list[str] | None = None,
    overlay_path: Path = DEFAULT_OVERLAY_PATH,
) -> Path:
    """Persist ingested nodes, edges, and content hashes to disk across restarts."""
    overlay_path.parent.mkdir(parents=True, exist_ok=True)
    existing: dict[str, Any] = {
        "nodes": {},
        "edges": [],
        "ingested_hashes": [],
        "updated_at": None,
    }

    if overlay_path.exists():
        try:
            loaded = json.loads(overlay_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing["nodes"] = loaded.get("nodes") if isinstance(loaded.get("nodes"), dict) else {}
                existing["edges"] = loaded.get("edges") if isinstance(loaded.get("edges"), list) else []
                existing["ingested_hashes"] = (
                    loaded.get("ingested_hashes")
                    if isinstance(loaded.get("ingested_hashes"), list)
                    else []
                )
        except Exception as exc:
            print("OVERLAY READ WARNING:", exc)

    nodes_map: dict[str, dict[str, Any]] = dict(existing["nodes"])
    for n in added_or_updated_nodes:
        nid = str(n.get("id") or "").strip()
        if not nid:
            continue
        prev = dict(nodes_map.get(nid) or {})
        merged_queries = list(prev.get("incident_queries") or [])
        for q in n.get("incident_queries") or []:
            if q not in merged_queries:
                merged_queries.append(q)
        prev.update({k: v for k, v in n.items() if v is not None and v != ""})
        prev["id"] = nid
        prev["incident_queries"] = merged_queries
        nodes_map[nid] = prev

    edges_list: list[dict[str, Any]] = list(existing["edges"])
    seen_edges = {
        (str(e.get("source")), str(e.get("target")), str(e.get("relation", "CAUSES")))
        for e in edges_list
        if isinstance(e, dict)
    }
    for e in added_edges:
        src = str(e.get("source") or "").strip()
        tgt = str(e.get("target") or "").strip()
        rel = str(e.get("relation") or "CAUSES")
        key = (src, tgt, rel)
        if src and tgt and src != tgt and key not in seen_edges:
            seen_edges.add(key)
            edges_list.append({
                "source": src,
                "target": tgt,
                "relation": rel,
                "source_doc": e.get("source_doc", ""),
                "content_hash": e.get("content_hash", ""),
                "ingested_at": e.get("ingested_at", ""),
            })

    hashes_list: list[str] = list(existing["ingested_hashes"])
    for h in ingested_hashes or []:
        if h and h not in hashes_list:
            hashes_list.append(h)

    payload = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "nodes": nodes_map,
        "edges": edges_list,
        "ingested_hashes": hashes_list,
    }
    overlay_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return overlay_path


def _load_known_hashes(overlay_path: Path = DEFAULT_OVERLAY_PATH) -> set[str]:
    if not overlay_path.exists():
        return set()
    try:
        data = json.loads(overlay_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("ingested_hashes"), list):
            return {str(x) for x in data["ingested_hashes"] if x}
    except Exception:
        pass
    return set()


def load_ingested_overlay(
    graph: nx.DiGraph,
    collection: Any,
    overlay_path: Path = DEFAULT_OVERLAY_PATH,
) -> dict[str, Any]:
    """Re-hydrate persisted ingested nodes/edges into graph and vector collection on startup."""
    if not overlay_path.exists():
        return {"loaded_nodes": 0, "loaded_edges": 0, "overlay_present": False}

    try:
        data = json.loads(overlay_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print("OVERLAY PARSE WARNING:", exc)
        return {"loaded_nodes": 0, "loaded_edges": 0, "overlay_present": True, "error": str(exc)}

    nodes_map = data.get("nodes") if isinstance(data, dict) else {}
    edges_list = data.get("edges") if isinstance(data, dict) else []

    loaded_nodes = 0
    if isinstance(nodes_map, dict):
        for nid, attrs in nodes_map.items():
            if not isinstance(attrs, dict):
                continue
            clean_attrs = {k: v for k, v in attrs.items() if k != "id"}
            if not graph.has_node(nid):
                graph.add_node(nid, **clean_attrs)
            else:
                merged = dict(graph.nodes[nid])
                merged.update({k: v for k, v in clean_attrs.items() if v})
                graph.nodes[nid].clear()
                graph.nodes[nid].update(merged)
            loaded_nodes += 1

            if collection is not None:
                doc_text = "\n".join([
                    f"ID: {nid}",
                    f"Type: {clean_attrs.get('type', '')}",
                    f"Owner: {clean_attrs.get('owner', '')}",
                    f"Title: {clean_attrs.get('title', '')}",
                    f"Description: {clean_attrs.get('description', '')}",
                    f"SourceDoc: {clean_attrs.get('source_doc', '')}",
                    "Queries: " + " | ".join(clean_attrs.get("incident_queries") or []),
                ]).strip()
                try:
                    collection.upsert(
                        ids=[nid],
                        documents=[doc_text],
                        metadatas=[{
                            "node_id": nid,
                            "type": str(clean_attrs.get("type", "")),
                            "owner": str(clean_attrs.get("owner", "")),
                            "source_doc": str(clean_attrs.get("source_doc", "")),
                            "content_hash": str(clean_attrs.get("content_hash", "")),
                        }],
                    )
                except Exception as exc:
                    print("OVERLAY VECTOR UPSERT WARNING:", exc)

    loaded_edges = 0
    if isinstance(edges_list, list):
        for e in edges_list:
            if not isinstance(e, dict):
                continue
            src = str(e.get("source") or "").strip()
            tgt = str(e.get("target") or "").strip()
            rel = str(e.get("relation") or "CAUSES")
            if src and tgt and src != tgt and graph.has_node(src) and graph.has_node(tgt):
                if not graph.has_edge(src, tgt):
                    graph.add_edge(src, tgt, relation=rel)
                    loaded_edges += 1

    return {
        "loaded_nodes": loaded_nodes,
        "loaded_edges": loaded_edges,
        "overlay_present": True,
    }


def ingest_into_graph_and_collection(
    raw_content: str,
    graph: nx.DiGraph,
    collection: Any,
    default_owner: str = "Platform Engineering",
    default_type: str = "incident_doc",
    source_doc: str = "inline_input",
) -> dict[str, Any]:
    """
    Validate incoming records, chunk long documents, deduplicate via content_hash,
    attach provenance metadata, merge safely into NetworkX graph, and index into
    the vector collection without deleting existing data.
    """
    doc_hash = compute_content_hash(raw_content)
    known_hashes = _load_known_hashes()
    if doc_hash and doc_hash in known_hashes:
        return {
            "deduplicated": True,
            "content_hash": doc_hash,
            "source_doc": source_doc,
            "added_nodes": [],
            "added_edges": [],
            "rejected_edges": [],
            "indexed_vectors_updated": [],
            "total_graph_nodes": graph.number_of_nodes(),
            "total_graph_edges": graph.number_of_edges(),
        }

    chunks = chunk_text_for_ingestion(raw_content)
    merged_records: dict[str, list[dict[str, Any]]] = {"nodes": [], "edges": []}
    seen_ids: set[str] = set()

    for idx, chunk in enumerate(chunks or [raw_content]):
        part_source = source_doc if len(chunks) <= 1 else f"{source_doc}#chunk-{idx + 1}"
        part = validate_and_normalize_records(
            chunk,
            default_owner=default_owner,
            default_type=default_type,
            source_doc=part_source,
        )
        for n in part["nodes"]:
            if n["id"] not in seen_ids:
                seen_ids.add(n["id"])
                merged_records["nodes"].append(n)
        merged_records["edges"].extend(part["edges"])

    added_nodes: list[str] = []
    added_edges: list[tuple[str, str]] = []
    valid_added_edge_dicts: list[dict[str, Any]] = []
    rejected_edges: list[dict[str, str]] = []

    for node in merged_records["nodes"]:
        nid = node["id"]
        attrs = {k: v for k, v in node.items() if k != "id"}
        if not graph.has_node(nid):
            graph.add_node(nid, **attrs)
            added_nodes.append(nid)
        else:
            existing_attrs = dict(graph.nodes[nid])
            existing_queries = list(existing_attrs.get("incident_queries") or [])
            for q in attrs.get("incident_queries") or []:
                if q not in existing_queries:
                    existing_queries.append(q)
            attrs["incident_queries"] = existing_queries
            existing_attrs.update({k: v for k, v in attrs.items() if v})
            graph.nodes[nid].clear()
            graph.nodes[nid].update(existing_attrs)

    for edge in merged_records["edges"]:
        src = edge["source"]
        tgt = edge["target"]
        if not graph.has_node(src) or not graph.has_node(tgt):
            rejected_edges.append({"source": src, "target": tgt, "reason": "Missing endpoint node"})
            continue
        if src == tgt:
            rejected_edges.append({"source": src, "target": tgt, "reason": "Self-loop not allowed"})
            continue
        rel = edge.get("relation", "CAUSES")
        if not graph.has_edge(src, tgt):
            graph.add_edge(src, tgt, relation=rel)
            added_edges.append((src, tgt))
        valid_added_edge_dicts.append({
            "source": src,
            "target": tgt,
            "relation": rel,
            "source_doc": edge.get("source_doc", source_doc),
            "content_hash": edge.get("content_hash", doc_hash),
            "ingested_at": edge.get("ingested_at", ""),
        })

    indexed_ids: list[str] = []
    if collection is not None and merged_records["nodes"]:
        for node in merged_records["nodes"]:
            nid = node["id"]
            doc_parts = [
                f"ID: {nid}",
                f"Type: {node.get('type', '')}",
                f"Owner: {node.get('owner', '')}",
                f"Title: {node.get('title', '')}",
                f"Description: {node.get('description', '')}",
                f"SourceDoc: {node.get('source_doc', source_doc)}",
                "Queries: " + " | ".join(node.get("incident_queries") or []),
            ]
            doc_text = "\n".join([p for p in doc_parts if p.strip()])
            try:
                collection.upsert(
                    ids=[nid],
                    documents=[doc_text],
                    metadatas=[{
                        "node_id": nid,
                        "type": str(node.get("type", "")),
                        "owner": str(node.get("owner", "")),
                        "source_doc": str(node.get("source_doc", source_doc)),
                        "content_hash": str(node.get("content_hash", doc_hash)),
                    }],
                )
                indexed_ids.append(nid)
            except Exception as e:
                print("INGEST VECTOR UPSERT WARNING:", e)

    if merged_records["nodes"] or valid_added_edge_dicts:
        save_ingested_overlay(
            merged_records["nodes"],
            valid_added_edge_dicts,
            ingested_hashes=[doc_hash] if doc_hash else [],
        )

    return {
        "deduplicated": False,
        "content_hash": doc_hash,
        "source_doc": source_doc,
        "chunks_processed": len(chunks) if chunks else 1,
        "added_nodes": added_nodes,
        "added_edges": added_edges,
        "rejected_edges": rejected_edges,
        "indexed_vectors_updated": indexed_ids,
        "total_graph_nodes": graph.number_of_nodes(),
        "total_graph_edges": graph.number_of_edges(),
    }