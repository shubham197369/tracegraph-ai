import json
import math
from pathlib import Path
import re
from typing import Any
import networkx as nx

try:
    import chromadb  # type: ignore

    _CHROMADB_AVAILABLE = True
except Exception as _chroma_err:
    chromadb = None  # type: ignore
    _CHROMADB_AVAILABLE = False
    _CHROMADB_IMPORT_ERROR = str(_chroma_err)


class _FallbackCollection:
    """Lightweight in-memory collection fallback when ChromaDB/gRPC is blocked."""

    def __init__(self, name: str = "incident_nodes"):
        self.name = name
        self._records: dict[str, dict[str, Any]] = {}

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        return re.findall(r"[a-z0-9_./:-]+", (text or "").lower())

    def count(self) -> int:
        return len(self._records)

    def get(self, ids: list[str] | None = None) -> dict[str, Any]:
        target_ids = ids if ids is not None else list(self._records.keys())
        found_ids = [i for i in target_ids if i in self._records]
        return {
            "ids": found_ids,
            "documents": [self._records[i]["document"] for i in found_ids],
            "metadatas": [self._records[i]["metadata"] for i in found_ids],
        }

    def delete(self, ids: list[str]) -> None:
        for i in ids or []:
            self._records.pop(i, None)

    def upsert(
        self,
        ids: list[str],
        documents: list[str],
        metadatas: list[dict[str, Any]] | None = None,
    ) -> None:
        metas = metadatas or [{} for _ in ids]
        for idx, nid in enumerate(ids):
            doc = documents[idx] if idx < len(documents) else ""
            meta = metas[idx] if idx < len(metas) else {}
            tokens = self._tokenize(doc)
            tf: dict[str, float] = {}
            for tok in tokens:
                tf[tok] = tf.get(tok, 0.0) + 1.0
            norm = math.sqrt(sum(v * v for v in tf.values())) or 1.0
            vec = {k: v / norm for k, v in tf.items()}
            self._records[nid] = {
                "id": nid,
                "document": doc,
                "metadata": meta,
                "vec": vec,
            }

    def query(
        self,
        query_texts: list[str],
        n_results: int = 5,
    ) -> dict[str, Any]:
        q_text = query_texts[0] if query_texts else ""
        q_tokens = self._tokenize(q_text)
        q_tf: dict[str, float] = {}
        for tok in q_tokens:
            q_tf[tok] = q_tf.get(tok, 0.0) + 1.0
        q_norm = math.sqrt(sum(v * v for v in q_tf.values())) or 1.0
        q_vec = {k: v / q_norm for k, v in q_tf.items()}

        scored: list[tuple[float, str, dict[str, Any]]] = []
        for nid, rec in self._records.items():
            d_vec = rec["vec"]
            dot = sum(val * d_vec.get(tok, 0.0) for tok, val in q_vec.items())
            # Convert cosine similarity [0..1] to distance-like score [0.15..1.8]
            dist = round(max(0.15, 1.35 - dot * 1.15), 4)
            scored.append((dist, nid, rec))

        scored.sort(key=lambda x: x[0])
        top = scored[: max(1, n_results)]

        return {
            "ids": [[item[1] for item in top]],
            "distances": [[item[0] for item in top]],
            "documents": [[item[2]["document"] for item in top]],
            "metadatas": [[item[2]["metadata"] for item in top]],
        }


def load_incident_graph_and_index(data_path: str | None = None):
    if data_path is None:
        base_dir = Path(__file__).resolve().parent.parent
        data_path = base_dir / "data" / "incident_data.json"

    with open(data_path, "r", encoding="utf-8") as f:
        payload = json.load(f)

    # 1. Build Directed Graph in NetworkX
    graph = nx.DiGraph()
    for node in payload.get("nodes", []):
        node_id = node["id"]
        attrs = {k: v for k, v in node.items() if k != "id"}
        graph.add_node(node_id, **attrs)

    for edge in payload.get("edges", []):
        graph.add_edge(
            edge["source"],
            edge["target"],
            relation=edge.get("relation", "RELATED_TO"),
        )

    # 2. Build ChromaDB Vector Collection (with safe fallback if blocked by system policy)
    if _CHROMADB_AVAILABLE and chromadb is not None:
        try:
            client = chromadb.Client()
            collection = client.get_or_create_collection(name="incident_nodes")
        except Exception as exc:
            print("CHROMADB INIT FALLBACK:", exc)
            collection = _FallbackCollection(name="incident_nodes")
    else:
        print("CHROMADB IMPORT FALLBACK ACTIVE:", _CHROMADB_IMPORT_ERROR)
        collection = _FallbackCollection(name="incident_nodes")

    ids = []
    documents = []
    metadatas = []

    for node_id, data in graph.nodes(data=True):
        queries = data.get("incident_queries") or []
        queries_str = " | ".join(str(q) for q in queries) if isinstance(queries, list) else str(queries)

        doc_text = (
            f"ID: {node_id} | Type: {data.get('type', '')} | "
            f"Title: {data.get('title', '')} | Description: {data.get('description', '')}"
        )
        if queries_str:
            doc_text += f" | Sample Incidents: {queries_str}"

        node_type = data.get("type", "")
        node_owner = data.get("owner", "")

        ids.append(node_id)
        documents.append(doc_text)
        metadatas.append({
            "type": str(node_type) if node_type is not None else "",
            "owner": str(node_owner) if node_owner is not None else "",
        })

    # Remove stale IDs if any existed from a previous load
    existing = collection.get()
    existing_ids = existing.get("ids") or []
    stale_ids = [eid for eid in existing_ids if eid not in set(ids)]
    if stale_ids:
        collection.delete(ids=stale_ids)

    if ids:
        collection.upsert(ids=ids, documents=documents, metadatas=metadatas)

    return graph, collection