from contextlib import asynccontextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any
import uuid

from fastapi import Body, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
import networkx as nx
from pydantic import BaseModel, Field

from backend.agents.agentic_engine import AgentState, verify_and_critique_finding
from backend.agents.orchestrator import run_incident_pipeline
from backend.connectors.live_connectors import (
    GitHubLiveConnector,
    ObservabilityLogsConnector,
    normalize_pushed_event,
)
from backend.core.graph_loader import load_incident_graph_and_index
from backend.core.ingestion import extract_text_from_pdf, ingest_into_graph_and_collection
from backend.mcp.mcp_bridge import MCPClientBridge, build_default_mcp_registry
from backend.resilience.circuit_breaker_dlq import (
    CircuitBreaker,
    DeadLetterQueue,
    build_degraded_status,
    execute_with_retry,
)
from backend.storage.crash_safe_store import CrashSafePersistenceEngine

APP_STATE: dict[str, Any] = {}

persistence_engine = CrashSafePersistenceEngine()
dlq_store = DeadLetterQueue()
github_connector = GitHubLiveConnector()
obs_connector = ObservabilityLogsConnector()

breakers: dict[str, CircuitBreaker] = {
    "github": CircuitBreaker("github", failure_threshold=3, recovery_timeout_sec=30.0),
    "observability": CircuitBreaker("observability", failure_threshold=3, recovery_timeout_sec=30.0),
    "mcp": CircuitBreaker("mcp", failure_threshold=3, recovery_timeout_sec=30.0),
}

mcp_registry = build_default_mcp_registry(
    github_fetcher=lambda args: execute_with_retry(
        lambda: github_connector.fetch_recent_commits(
            repo=str(args.get("repo") or ""),
            path_prefix=str(args.get("path_prefix") or ""),
            limit=int(args.get("limit") or 10),
        ).__dict__,
        breaker=breakers["github"],
    ),
    observability_fetcher=lambda args: execute_with_retry(
        lambda: obs_connector.query_error_spikes(
            service=str(args.get("service") or ""),
            window_minutes=int(args.get("window_minutes") or 30),
        ).__dict__,
        breaker=breakers["observability"],
    ),
)
mcp_bridge = MCPClientBridge(mcp_registry)


# --- History + Same-Query Cache Helpers ---
def _build_query_cache_key(
    tenant_id: str,
    query: str,
    distance_threshold: float,
) -> str:
    normalized_query = " ".join(query.strip().lower().split())
    raw = f"{tenant_id.strip()}::{normalized_query}::{round(float(distance_threshold), 4)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _fallback_history_file() -> Path:
    status_info = persistence_engine.status() if hasattr(persistence_engine, "status") else {}
    state_dir = status_info.get("durable_state_dir")
    base_dir = Path(state_dir) if state_dir else Path("backend/storage/durable_state")
    base_dir.mkdir(parents=True, exist_ok=True)
    return base_dir / "analysis_history.json"


def _load_fallback_history() -> list[dict[str, Any]]:
    path = _fallback_history_file()
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _save_fallback_history(records: list[dict[str, Any]]) -> None:
    path = _fallback_history_file()
    tmp_path = path.with_suffix(".tmp")
    tmp_path.write_text(json.dumps(records, indent=2, default=str), encoding="utf-8")
    os.replace(tmp_path, path)


def _get_cached_analysis_entry(
    tenant_id: str,
    query: str,
    distance_threshold: float,
) -> dict[str, Any] | None:
    cache_key = _build_query_cache_key(tenant_id, query, distance_threshold)
    if hasattr(persistence_engine, "get_cached_analysis"):
        try:
            hit = persistence_engine.get_cached_analysis(
                tenant_id=tenant_id,
                cache_key=cache_key,
            )
            if isinstance(hit, dict) and hit:
                return hit
        except Exception:
            pass

    for item in _load_fallback_history():
        if (
            item.get("tenant_id") == tenant_id
            and item.get("cache_key") == cache_key
            and isinstance(item.get("result"), dict)
        ):
            return item
    return None


def _record_analysis_history_entry(
    tenant_id: str,
    trace_id: str,
    query: str,
    distance_threshold: float,
    result_payload: dict[str, Any],
) -> None:
    cache_key = _build_query_cache_key(tenant_id, query, distance_threshold)
    created_at = datetime.now(timezone.utc).isoformat()
    entry = {
        "trace_id": trace_id,
        "tenant_id": tenant_id,
        "cache_key": cache_key,
        "query": query,
        "distance_threshold": distance_threshold,
        "anchor_node": result_payload.get("anchor_node"),
        "culprit_node": result_payload.get("culprit_node"),
        "verification_status": result_payload.get("verification_status"),
        "created_at": created_at,
        "result": result_payload,
    }

    if hasattr(persistence_engine, "record_analysis_history"):
        try:
            persistence_engine.record_analysis_history(
                tenant_id=tenant_id,
                trace_id=trace_id,
                cache_key=cache_key,
                query=query,
                result_payload=result_payload,
            )
        except Exception:
            pass

    records = [r for r in _load_fallback_history() if r.get("trace_id") != trace_id]
    records.insert(0, entry)
    _save_fallback_history(records[:200])


def _list_analysis_history_entries(
    tenant_id: str = "default",
    limit: int = 50,
    q: str = "",
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    if hasattr(persistence_engine, "list_analysis_history"):
        try:
            pg_items = persistence_engine.list_analysis_history(tenant_id=tenant_id, limit=limit)
            if isinstance(pg_items, list) and pg_items:
                items = pg_items
        except Exception:
            items = []

    if not items:
        items = [
            r for r in _load_fallback_history()
            if not tenant_id or r.get("tenant_id", "default") == tenant_id
        ]

    search_term = q.strip().lower()
    if search_term:
        items = [
            r for r in items
            if search_term in str(r.get("query") or "").lower()
            or search_term in str(r.get("culprit_node") or "").lower()
            or search_term in str(r.get("anchor_node") or "").lower()
            or search_term in str(r.get("trace_id") or "").lower()
        ]

    summaries: list[dict[str, Any]] = []
    for r in items[:limit]:
        res = r.get("result") if isinstance(r.get("result"), dict) else {}
        summaries.append({
            "trace_id": r.get("trace_id") or res.get("trace_id"),
            "tenant_id": r.get("tenant_id", tenant_id),
            "cache_key": r.get("cache_key"),
            "query": r.get("query") or res.get("query") or "",
            "anchor_node": r.get("anchor_node") or res.get("anchor_node"),
            "culprit_node": r.get("culprit_node") or res.get("culprit_node"),
            "verification_status": r.get("verification_status") or res.get("verification_status"),
            "created_at": r.get("created_at") or res.get("created_at"),
        })
    return summaries


def _get_history_detail_entry(trace_id: str) -> dict[str, Any] | None:
    if hasattr(persistence_engine, "get_analysis_by_trace_id"):
        try:
            row = persistence_engine.get_analysis_by_trace_id(trace_id=trace_id)
            if isinstance(row, dict) and row:
                return row
        except Exception:
            pass

    for r in _load_fallback_history():
        if r.get("trace_id") == trace_id:
            return r
    return None


def _sync_nodes_edges_into_graph(
    graph: nx.DiGraph,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
) -> None:
    for n in nodes:
        nid = str(n.get("id") or "").strip()
        if not nid:
            continue
        if graph.has_node(nid):
            graph.nodes[nid].update({k: v for k, v in n.items() if k != "id" and v is not None})
        else:
            graph.add_node(nid, **{k: v for k, v in n.items() if k != "id"})

    for e in edges:
        src = str(e.get("source") or "").strip()
        dst = str(e.get("target") or "").strip()
        rel = str(e.get("relation") or "RELATED_TO").strip()
        if src and dst:
            if not graph.has_node(src):
                graph.add_node(src, id=src, type="component", title=src)
            if not graph.has_node(dst):
                graph.add_node(dst, id=dst, type="component", title=dst)
            graph.add_edge(src, dst, relation=rel)


def _finalize_analysis_response(
    graph: nx.DiGraph,
    query: str,
    result_payload: dict[str, Any],
    source_results: list[dict[str, Any]] | None = None,
    tenant_id: str = "default",
    distance_threshold: float = 1.25,
    from_cache: bool = False,
) -> dict[str, Any]:
    trace_id = str(result_payload.get("trace_id") or f"tr-{uuid.uuid4().hex[:12]}")
    anchor_node = result_payload.get("anchor_node")
    state = AgentState(
        trace_id=trace_id,
        query=query,
        anchor_node=str(anchor_node) if anchor_node else None,
    )
    for item in result_payload.get("tools_invoked") or []:
        if isinstance(item, dict) and item.get("tool"):
            state.record_tool_call(
                str(item.get("tool")),
                item.get("arguments") or {},
                item.get("result") or {},
            )

    critique = verify_and_critique_finding(
        graph=graph,
        state=state,
        culprit_node=result_payload.get("culprit_node"),
        causal_chain=result_payload.get("causal_chain") or [],
    )
    degraded_meta = build_degraded_status(source_results or [])

    enriched = dict(result_payload)
    enriched["trace_id"] = trace_id
    enriched["query"] = query
    enriched["cache_hit"] = from_cache
    enriched["tokens_saved"] = from_cache
    enriched["verification_status"] = critique["verification_status"]
    enriched["evidence_nodes"] = critique["evidence_nodes"]
    enriched["confirmed_edges"] = critique["confirmed_edges"]
    enriched["agent_state"] = state.to_summary()
    enriched["source_health"] = degraded_meta

    persistence_engine.save_trace_checkpoint(
        tenant_id=tenant_id,
        trace_id=trace_id,
        checkpoint_payload={
            "query": query,
            "anchor_node": anchor_node,
            "verification_status": enriched["verification_status"],
            "culprit_node": enriched.get("culprit_node"),
            "causal_chain": enriched.get("causal_chain") or [],
            "source_health": degraded_meta,
            "cache_hit": from_cache,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        },
    )

    if not from_cache:
        _record_analysis_history_entry(
            tenant_id=tenant_id,
            trace_id=trace_id,
            query=query,
            distance_threshold=distance_threshold,
            result_payload=enriched,
        )

    return enriched


@asynccontextmanager
async def lifespan(app: FastAPI):
    graph, collection = load_incident_graph_and_index()
    APP_STATE["graph"] = graph
    APP_STATE["collection"] = collection
    try:
        persistence_engine.replay_outbox()
    except Exception as exc:
        print("OUTBOX REPLAY WARNING:", exc)
    yield
    try:
        persistence_engine.close()
    except Exception:
        pass
    APP_STATE.clear()


app = FastAPI(
    title="TraceGraph AI Backend",
    description="Multi-Agent Incident Root-Cause Analysis API powered by Hybrid GraphRAG",
    version="0.2.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AnalyzeRequest(BaseModel):
    query: str = Field(..., min_length=2, description="Incident log or error symptom")
    distance_threshold: float = Field(default=1.25, gt=0.0, le=5.0)
    tenant_id: str = Field(default="default")
    force_refresh: bool = Field(
        default=False,
        description="Bypass same-query cache and re-run LLM/Graph pipeline",
    )


class IngestTextRequest(BaseModel):
    content: str = Field(..., min_length=2, description="Postmortem text, causal chain, or JSON")
    default_owner: str = Field(default="Platform Engineering")
    default_type: str = Field(default="incident_doc")
    tenant_id: str = Field(default="default")


class ConnectorPullRequest(BaseModel):
    connector: str = Field(..., description="'github' or 'observability'")
    repo: str = Field(default="", description="Required for github connector, e.g. 'owner/repo'")
    path_prefix: str = Field(default="")
    limit: int = Field(default=10, ge=1, le=30)
    service: str = Field(default="", description="Required for observability connector")
    window_minutes: int = Field(default=30, ge=1, le=1440)
    tenant_id: str = Field(default="default")


def _ensure_state() -> tuple[Any, Any]:
    graph = APP_STATE.get("graph")
    collection = APP_STATE.get("collection")
    if graph is None or collection is None:
        graph, collection = load_incident_graph_and_index()
        APP_STATE["graph"] = graph
        APP_STATE["collection"] = collection
    return graph, collection


@app.get("/health")
def health_check():
    graph = APP_STATE.get("graph")
    collection = APP_STATE.get("collection")
    return {
        "status": "ok",
        "graph_nodes": graph.number_of_nodes() if graph else 0,
        "graph_edges": graph.number_of_edges() if graph else 0,
        "indexed_vectors": collection.count() if collection else 0,
        "persistence": persistence_engine.status(),
    }


@app.get("/api/system/resilience")
def system_resilience_status():
    return {
        "persistence": persistence_engine.status(),
        "circuit_breakers": {k: v.snapshot() for k, v in breakers.items()},
        "dlq_recent": dlq_store.list_entries(limit=25),
        "mcp_tools": [t.name for t in mcp_registry.list_tools()],
    }


@app.get("/api/history")
def get_analysis_history(
    tenant_id: str = "default",
    limit: int = 50,
    q: str = "",
):
    safe_limit = max(1, min(int(limit), 200))
    items = _list_analysis_history_entries(tenant_id=tenant_id, limit=safe_limit, q=q)
    return {
        "count": len(items),
        "items": items,
    }


@app.get("/api/history/{trace_id}")
def get_analysis_history_detail(trace_id: str):
    record = _get_history_detail_entry(trace_id)
    if not record:
        raise HTTPException(status_code=404, detail="History record not found")
    result_data = record.get("result") if isinstance(record.get("result"), dict) else record
    return {
        "trace_id": trace_id,
        "created_at": record.get("created_at"),
        "result": result_data,
    }


@app.post("/analyze")
def analyze_incident(payload: AnalyzeRequest):
    graph, collection = _ensure_state()

    if not payload.force_refresh:
        cached_entry = _get_cached_analysis_entry(
            tenant_id=payload.tenant_id,
            query=payload.query,
            distance_threshold=payload.distance_threshold,
        )
        if cached_entry and isinstance(cached_entry.get("result"), dict):
            cached_result = dict(cached_entry["result"])
            cached_result["cache_hit"] = True
            cached_result["tokens_saved"] = True
            cached_result["cached_at"] = cached_entry.get("created_at")
            return cached_result

    raw_result = run_incident_pipeline(
        query=payload.query,
        graph=graph,
        collection=collection,
        distance_threshold=payload.distance_threshold,
    )
    if not isinstance(raw_result, dict):
        raw_result = {"result": raw_result}
    return _finalize_analysis_response(
        graph=graph,
        query=payload.query,
        result_payload=raw_result,
        source_results=[],
        tenant_id=payload.tenant_id,
        distance_threshold=payload.distance_threshold,
        from_cache=False,
    )


@app.post("/ingest")
def ingest_text_or_json(payload: IngestTextRequest):
    graph, collection = _ensure_state()
    summary = ingest_into_graph_and_collection(
        raw_content=payload.content,
        graph=graph,
        collection=collection,
        default_owner=payload.default_owner,
        default_type=payload.default_type,
    )
    return {
        "status": "ingested",
        "source": "text_or_json",
        **summary,
    }


@app.post("/api/ingest/event")
def ingest_push_event(
    payload: dict[str, Any] = Body(...),
    source: str = "webhook",
    tenant_id: str = "default",
):
    graph, _ = _ensure_state()
    normalized = normalize_pushed_event(source=source, payload=payload)
    dedup_key = normalized["dedup_key"]
    is_new = persistence_engine.check_and_record_dedup(
        tenant_id=tenant_id,
        dedup_key=dedup_key,
        metadata={"source": source, "service": normalized["service"]},
    )
    if not is_new:
        return {
            "status": "duplicate_ignored",
            "deduplicated": True,
            "dedup_key": dedup_key,
        }

    try:
        _sync_nodes_edges_into_graph(graph, normalized["nodes"], normalized["edges"])
        sync_res = persistence_engine.sync_graph_to_neo4j(
            tenant_id=tenant_id,
            nodes=normalized["nodes"],
            edges=normalized["edges"],
        )
        return {
            "status": "ingested_event",
            "deduplicated": False,
            "dedup_key": dedup_key,
            "nodes_count": len(normalized["nodes"]),
            "edges_count": len(normalized["edges"]),
            "persistence": sync_res,
        }
    except Exception as exc:
        dlq_entry = dlq_store.enqueue(
            source=source,
            reason=str(exc),
            payload=normalized,
            tenant_id=tenant_id,
        )
        raise HTTPException(
            status_code=503,
            detail={
                "error": str(exc),
                "queued_in_dlq": True,
                "dlq_id": dlq_entry["dlq_id"],
            },
        ) from exc


@app.post("/api/connectors/pull")
def pull_from_connector(req: ConnectorPullRequest):
    graph, _ = _ensure_state()
    conn_name = req.connector.strip().lower()

    if conn_name == "github":
        try:
            res = execute_with_retry(
                lambda: github_connector.fetch_recent_commits(
                    repo=req.repo,
                    path_prefix=req.path_prefix,
                    limit=req.limit,
                ),
                breaker=breakers["github"],
            )
            if not res.ok:
                dlq_store.enqueue(
                    source="github",
                    reason=res.error or "GitHub connector returned not-ok",
                    payload=req.model_dump(),
                    tenant_id=req.tenant_id,
                )
                return {
                    "status": "degraded",
                    "connector": "github",
                    "error": res.error,
                    "circuit_breaker": breakers["github"].snapshot(),
                }

            _sync_nodes_edges_into_graph(graph, res.nodes, res.edges)
            neo4j_sync = persistence_engine.sync_graph_to_neo4j(req.tenant_id, res.nodes, res.edges)
            return {
                "status": "synced",
                "connector": "github",
                "nodes_added": len(res.nodes),
                "edges_added": len(res.edges),
                "records": res.records,
                "persistence": neo4j_sync,
                "circuit_breaker": breakers["github"].snapshot(),
            }
        except Exception as exc:
            dlq_store.enqueue(
                source="github",
                reason=str(exc),
                payload=req.model_dump(),
                tenant_id=req.tenant_id,
            )
            return {
                "status": "degraded",
                "connector": "github",
                "error": str(exc),
                "circuit_breaker": breakers["github"].snapshot(),
            }

    if conn_name == "observability":
        try:
            res = execute_with_retry(
                lambda: obs_connector.query_error_spikes(
                    service=req.service,
                    window_minutes=req.window_minutes,
                ),
                breaker=breakers["observability"],
            )
            if not res.ok:
                dlq_store.enqueue(
                    source="observability",
                    reason=res.error or "Observability connector returned not-ok",
                    payload=req.model_dump(),
                    tenant_id=req.tenant_id,
                )
                return {
                    "status": "degraded",
                    "connector": "observability",
                    "error": res.error,
                    "circuit_breaker": breakers["observability"].snapshot(),
                }

            _sync_nodes_edges_into_graph(graph, res.nodes, res.edges)
            neo4j_sync = persistence_engine.sync_graph_to_neo4j(req.tenant_id, res.nodes, res.edges)
            return {
                "status": "synced",
                "connector": "observability",
                "nodes_added": len(res.nodes),
                "edges_added": len(res.edges),
                "records": res.records,
                "persistence": neo4j_sync,
                "circuit_breaker": breakers["observability"].snapshot(),
            }
        except Exception as exc:
            dlq_store.enqueue(
                source="observability",
                reason=str(exc),
                payload=req.model_dump(),
                tenant_id=req.tenant_id,
            )
            return {
                "status": "degraded",
                "connector": "observability",
                "error": str(exc),
                "circuit_breaker": breakers["observability"].snapshot(),
            }

    raise HTTPException(status_code=400, detail="Unsupported connector. Use 'github' or 'observability'.")


@app.post("/ingest-pdf")
async def ingest_pdf_document(
    file: UploadFile = File(...),
    default_owner: str = Form(default="Platform Engineering"),
    default_type: str = Form(default="incident_pdf"),
):
    filename = file.filename or "uploaded.pdf"
    if not filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Only .pdf files are supported on /ingest-pdf")

    graph, collection = _ensure_state()
    tmp_path = None
    try:
        raw_bytes = await file.read()
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="Uploaded PDF is empty")

        with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as tmp:
            tmp.write(raw_bytes)
            tmp_path = tmp.name

        extracted_text = extract_text_from_pdf(tmp_path)
        if not extracted_text.strip():
            raise HTTPException(status_code=422, detail="No extractable text found in PDF")

        summary = ingest_into_graph_and_collection(
            raw_content=extracted_text,
            graph=graph,
            collection=collection,
            default_owner=default_owner,
            default_type=default_type,
        )
        return {
            "status": "ingested",
            "source": "pdf",
            "filename": filename,
            **summary,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass