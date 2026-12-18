from contextlib import asynccontextmanager
import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from typing import Any
import uuid

from fastapi import Body, Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
import networkx as nx
from pydantic import BaseModel, Field

try:
    from dotenv import load_dotenv  # type: ignore

    load_dotenv()
except Exception:  # pragma: no cover
    pass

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

try:
    import bcrypt  # type: ignore
except Exception:  # pragma: no cover
    bcrypt = None

try:
    import psycopg  # type: ignore
except Exception:  # pragma: no cover
    psycopg = None

try:
    import psycopg2  # type: ignore
except Exception:  # pragma: no cover
    psycopg2 = None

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

# --- Auth, Approval Gate & 90-120s CTO Demo Config ---
DATABASE_URL = (os.getenv("DATABASE_URL") or "").strip()
AUTH_SECRET = (
    os.getenv("TRACEGRAPH_AUTH_SECRET")
    or os.getenv("JWT_SECRET")
    or "tracegraph-dev-secret-change-in-env-2026"
)
OWNER_EMAIL = (os.getenv("TRACEGRAPH_OWNER_EMAIL") or "").strip().lower()
OWNER_PASSWORD = os.getenv("TRACEGRAPH_OWNER_PASSWORD") or ""
CTO_DEMO_PASS = (os.getenv("TRACEGRAPH_CTO_DEMO_PASS") or "CTO-DEMO-2026").strip()

DEMO_MIN_SECONDS = 90
DEMO_MAX_SECONDS = 120
DEMO_DEFAULT_SECONDS = 90
DEMO_USER_COOLDOWN_SECONDS = 24 * 3600
DEMO_MAX_PER_IP_24H = 12
DEMO_MAX_GLOBAL_PER_DAY = 40


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _create_jwt(payload: dict[str, Any]) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(AUTH_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def _verify_jwt(token: str) -> dict[str, Any]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="Invalid token format")
    h_b64, p_b64, s_b64 = parts
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    expected_sig = hmac.new(AUTH_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(s_b64)
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Malformed token signature") from exc

    if not hmac.compare_digest(expected_sig, actual_sig):
        raise HTTPException(status_code=401, detail="Invalid token signature")

    try:
        payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Malformed token claims") from exc

    exp = payload.get("exp")
    now_ts = int(datetime.now(timezone.utc).timestamp())
    if exp is None or int(exp) <= now_ts:
        raise HTTPException(
            status_code=401,
            detail={
                "code": "session_or_demo_expired",
                "message": "Session or CTO demo window expired. Continue with Staff access or wait for Owner approval.",
            },
        )
    return payload


def _hash_password(password: str) -> str:
    if bcrypt is not None:
        hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
        return f"bcrypt${hashed.decode('utf-8')}"
    salt = uuid.uuid4().hex
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return f"pbkdf2${salt}${digest}"


def _verify_password(password: str, stored_hash: str) -> bool:
    if not password or not stored_hash:
        return False
    if stored_hash.startswith("bcrypt$") and bcrypt is not None:
        raw_hash = stored_hash[len("bcrypt$"):].encode("utf-8")
        try:
            return bool(bcrypt.checkpw(password.encode("utf-8"), raw_hash))
        except Exception:
            return False
    if stored_hash.startswith("pbkdf2$"):
        parts = stored_hash.split("$", 2)
        if len(parts) == 3:
            _, salt, expected_hex = parts
            calc_hex = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000
            ).hex()
            return hmac.compare_digest(calc_hex, expected_hex)
    return False


def _auth_state_file() -> Path:
    status_info = persistence_engine.status() if hasattr(persistence_engine, "status") else {}
    state_dir = status_info.get("durable_state_dir")
    base_dir = Path(state_dir) if state_dir else Path("backend/storage/durable_state")
    base_dir.mkdir(parents=True, exist_ok=True)
    return base_dir / "auth_state.db"


def _default_auth_store() -> dict[str, Any]:
    return {
        "users": {},       # key: normalized email -> user record
        "demo_runs": [],   # list of demo run timestamps/email/ip/fp
    }


def _open_pg_auth_conn():
    if not DATABASE_URL.startswith(("postgres://", "postgresql://")):
        return None, None
    try:
        if psycopg is not None:
            conn = psycopg.connect(DATABASE_URL)
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        CREATE TABLE IF NOT EXISTS auth_users (
                            email TEXT PRIMARY KEY,
                            user_json TEXT NOT NULL
                        )
                        """
                    )
                    cur.execute(
                        """
                        CREATE TABLE IF NOT EXISTS auth_demo_runs (
                            id SERIAL PRIMARY KEY,
                            run_json TEXT NOT NULL
                        )
                        """
                    )
            return conn, "psycopg3"
    except Exception as exc:
        print("PG PSYCOPG3 AUTH CONNECT WARNING:", exc)

    try:
        if psycopg2 is not None:
            conn = psycopg2.connect(DATABASE_URL)
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        CREATE TABLE IF NOT EXISTS auth_users (
                            email TEXT PRIMARY KEY,
                            user_json TEXT NOT NULL
                        )
                        """
                    )
                    cur.execute(
                        """
                        CREATE TABLE IF NOT EXISTS auth_demo_runs (
                            id SERIAL PRIMARY KEY,
                            run_json TEXT NOT NULL
                        )
                        """
                    )
            return conn, "psycopg2"
    except Exception as exc:
        print("PG PSYCOPG2 AUTH CONNECT WARNING:", exc)

    return None, None


def _open_sqlite_auth_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(_auth_state_file()), check_same_thread=False)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS auth_users (
            email TEXT PRIMARY KEY,
            user_json TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS auth_demo_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_json TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def _load_auth_store() -> dict[str, Any]:
    users: dict[str, Any] = {}
    demo_runs: list[dict[str, Any]] = []

    pg_conn, _ = _open_pg_auth_conn()
    if pg_conn is not None:
        try:
            with pg_conn:
                with pg_conn.cursor() as cur:
                    cur.execute("SELECT email, user_json FROM auth_users")
                    for email, raw_json in cur.fetchall():
                        try:
                            users[str(email)] = json.loads(raw_json)
                        except Exception:
                            pass
                    cur.execute("SELECT run_json FROM auth_demo_runs ORDER BY id ASC")
                    for (raw_json,) in cur.fetchall():
                        try:
                            demo_runs.append(json.loads(raw_json))
                        except Exception:
                            pass
            return {"users": users, "demo_runs": demo_runs}
        except Exception as exc:
            print("PG LOAD AUTH STORE WARNING:", exc)
        finally:
            try:
                pg_conn.close()
            except Exception:
                pass

    sq_conn = _open_sqlite_auth_conn()
    try:
        for email, raw_json in sq_conn.execute("SELECT email, user_json FROM auth_users").fetchall():
            try:
                users[str(email)] = json.loads(raw_json)
            except Exception:
                pass
        for (raw_json,) in sq_conn.execute("SELECT run_json FROM auth_demo_runs ORDER BY id ASC").fetchall():
            try:
                demo_runs.append(json.loads(raw_json))
            except Exception:
                pass
        return {"users": users, "demo_runs": demo_runs}
    finally:
        sq_conn.close()


def _save_auth_store(store: dict[str, Any]) -> None:
    users: dict[str, Any] = store.get("users") or {}
    demo_runs: list[dict[str, Any]] = (store.get("demo_runs") or [])[-1000:]

    pg_conn, _ = _open_pg_auth_conn()
    if pg_conn is not None:
        try:
            with pg_conn:
                with pg_conn.cursor() as cur:
                    cur.execute("DELETE FROM auth_users")
                    for email, record in users.items():
                        cur.execute(
                            "INSERT INTO auth_users (email, user_json) VALUES (%s, %s)",
                            (str(email).strip().lower(), json.dumps(record, default=str)),
                        )
                    cur.execute("DELETE FROM auth_demo_runs")
                    for run in demo_runs:
                        cur.execute(
                            "INSERT INTO auth_demo_runs (run_json) VALUES (%s)",
                            (json.dumps(run, default=str),),
                        )
            return
        except Exception as exc:
            print("PG SAVE AUTH STORE WARNING:", exc)
        finally:
            try:
                pg_conn.close()
            except Exception:
                pass

    sq_conn = _open_sqlite_auth_conn()
    try:
        with sq_conn:
            sq_conn.execute("DELETE FROM auth_users")
            for email, record in users.items():
                sq_conn.execute(
                    "INSERT INTO auth_users (email, user_json) VALUES (?, ?)",
                    (str(email).strip().lower(), json.dumps(record, default=str)),
                )
            sq_conn.execute("DELETE FROM auth_demo_runs")
            for run in demo_runs:
                sq_conn.execute(
                    "INSERT INTO auth_demo_runs (run_json) VALUES (?)",
                    (json.dumps(run, default=str),),
                )
    finally:
        sq_conn.close()


def _seed_owner_if_configured() -> None:
    if not OWNER_EMAIL or not OWNER_PASSWORD:
        return
    store = _load_auth_store()
    users: dict[str, Any] = store["users"]
    if OWNER_EMAIL not in users:
        users[OWNER_EMAIL] = {
            "user_id": f"usr-{uuid.uuid4().hex[:10]}",
            "email": OWNER_EMAIL,
            "name": "TraceGraph Owner",
            "password_hash": _hash_password(OWNER_PASSWORD),
            "role": "owner",
            "requested_role": "owner",
            "approval_status": "approved",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "approved_at": datetime.now(timezone.utc).isoformat(),
        }
        _save_auth_store(store)


def _extract_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for") or ""
    if xff:
        first_ip = xff.split(",")[0].strip()
        if first_ip:
            return first_ip
    return request.client.host if request.client else "unknown-ip"


def _build_device_fingerprint(request: Request, email: str = "") -> str:
    ua = request.headers.get("user-agent") or ""
    accept_lang = request.headers.get("accept-language") or ""
    raw = f"{email.strip().lower()}|{ua.strip()}|{accept_lang.strip()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _get_current_user(
    authorization: str | None = Header(default=None),
) -> dict[str, Any] | None:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(status_code=401, detail="Missing or malformed Bearer token")
    claims = _verify_jwt(parts[1].strip())
    now_ts = int(datetime.now(timezone.utc).timestamp())
    exp_ts = int(claims.get("exp") or 0)
    return {
        "user_id": claims.get("sub"),
        "email": claims.get("email"),
        "name": claims.get("name"),
        "role": claims.get("role", "staff"),
        "approval_status": claims.get("approval_status", "approved"),
        "is_demo": bool(claims.get("is_demo", False)),
        "expires_at": exp_ts,
        "remaining_seconds": max(0, exp_ts - now_ts),
    }


def require_authenticated_user(
    current_user: dict[str, Any] | None = Depends(_get_current_user),
) -> dict[str, Any]:
    if not current_user:
        raise HTTPException(
            status_code=401,
            detail={
                "code": "login_required",
                "message": "Please sign in or start a 90-120s CTO Demo from the Login gate.",
            },
        )
    return current_user


def require_write_or_demo_access(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    role = str(current_user.get("role") or "staff").lower()
    is_demo = bool(current_user.get("is_demo", False))
    remaining = int(current_user.get("remaining_seconds") or 0)

    if role in {"owner", "management"}:
        return current_user
    if is_demo and role == "demo_management" and remaining > 0:
        return current_user

    raise HTTPException(
        status_code=403,
        detail={
            "code": "management_or_demo_required",
            "message": (
                "Staff role has read/analyze access only. Start a 90-120s CTO Demo or wait for "
                "Owner approval for Management/Owner write & connector actions."
            ),
        },
    )


def require_owner_role(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    if str(current_user.get("role") or "").lower() != "owner" or bool(current_user.get("is_demo", False)):
        raise HTTPException(status_code=403, detail="Owner privileges required")
    return current_user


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
    _seed_owner_if_configured()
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


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=4)
    password: str = Field(..., min_length=6)
    name: str = Field(default="")
    requested_role: str = Field(default="staff")


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=4)
    password: str = Field(..., min_length=1)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=6, max_length=128)


class ApproveUserRequest(BaseModel):
    email: str = Field(..., min_length=4)
    role: str = Field(default="staff", description="'staff', 'management', or 'owner'")
    approve: bool = Field(default=True)


class CtoDemoRequest(BaseModel):
    email: str = Field(default="")
    demo_pass: str = Field(default="")
    duration_seconds: int = Field(default=DEMO_DEFAULT_SECONDS, ge=DEMO_MIN_SECONDS, le=DEMO_MAX_SECONDS)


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


@app.post("/auth/register")
def register_user(req: RegisterRequest):
    _seed_owner_if_configured()
    email = req.email.strip().lower()
    if "@" not in email:
        raise HTTPException(status_code=400, detail="Valid email is required")

    store = _load_auth_store()
    users: dict[str, Any] = store["users"]

    if email in users:
        existing = users[email]
        return {
            "status": "waiting_for_admin_approval" if existing.get("approval_status") != "approved" else "already_registered",
            "message": (
                "Waiting for admin approval"
                if existing.get("approval_status") != "approved"
                else "Account already approved. Please sign in."
            ),
            "email": email,
            "role": existing.get("role", "staff"),
            "approval_status": existing.get("approval_status", "pending_approval"),
        }

    is_configured_owner = bool(OWNER_EMAIL and email == OWNER_EMAIL)
    user_record = {
        "user_id": f"usr-{uuid.uuid4().hex[:10]}",
        "email": email,
        "name": (req.name or email.split("@")[0]).strip(),
        "password_hash": _hash_password(req.password),
        "role": "owner" if is_configured_owner else "staff",
        "requested_role": (req.requested_role or "staff").strip().lower(),
        "approval_status": "approved" if is_configured_owner else "pending_approval",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "approved_at": datetime.now(timezone.utc).isoformat() if is_configured_owner else None,
    }
    users[email] = user_record
    _save_auth_store(store)

    return {
        "status": "approved" if is_configured_owner else "waiting_for_admin_approval",
        "message": (
            "Owner account ready. You can sign in now."
            if is_configured_owner
            else "Registered. Waiting for admin approval before accessing the console."
        ),
        "user_id": user_record["user_id"],
        "email": email,
        "role": user_record["role"],
        "approval_status": user_record["approval_status"],
    }


@app.post("/auth/login")
def login_user(req: LoginRequest):
    _seed_owner_if_configured()
    email = req.email.strip().lower()
    store = _load_auth_store()
    user = store["users"].get(email)

    if not user or not _verify_password(req.password, str(user.get("password_hash") or "")):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    approval_status = str(user.get("approval_status") or "pending_approval")
    if approval_status != "approved":
        raise HTTPException(
            status_code=403,
            detail={
                "code": "waiting_for_admin_approval",
                "status": "waiting_for_admin_approval",
                "message": "Waiting for admin approval",
                "email": email,
                "role": user.get("role", "staff"),
            },
        )

    now_ts = int(datetime.now(timezone.utc).timestamp())
    ttl_seconds = 12 * 3600
    role = str(user.get("role") or "staff")
    token = _create_jwt({
        "sub": user["user_id"],
        "email": user["email"],
        "name": user.get("name") or email.split("@")[0],
        "role": role,
        "approval_status": "approved",
        "is_demo": False,
        "iat": now_ts,
        "exp": now_ts + ttl_seconds,
    })

    return {
        "status": "authenticated",
        "access_token": token,
        "token_type": "bearer",
        "expires_in": ttl_seconds,
        "user": {
            "user_id": user["user_id"],
            "email": user["email"],
            "name": user.get("name") or email.split("@")[0],
            "role": role,
            "approval_status": "approved",
            "is_demo": False,
        },
    }


@app.post("/auth/change-password")
def change_user_password(
    req: ChangePasswordRequest,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
):
    if bool(current_user.get("is_demo", False)):
        raise HTTPException(status_code=403, detail="Password change is disabled during CTO demo mode")

    email = str(current_user.get("email") or "").strip().lower()
    store = _load_auth_store()
    user = store["users"].get(email)
    if not user:
        raise HTTPException(status_code=404, detail="User account not found")

    if not _verify_password(req.current_password, str(user.get("password_hash") or "")):
        raise HTTPException(status_code=400, detail="Current password is incorrect")

    user["password_hash"] = _hash_password(req.new_password)
    user["password_updated_at"] = datetime.now(timezone.utc).isoformat()
    _save_auth_store(store)

    return {
        "status": "password_updated",
        "email": email,
        "message": "Password updated successfully.",
    }


@app.get("/auth/session")
def get_session_status(current_user: dict[str, Any] = Depends(require_authenticated_user)):
    return {
        "authenticated": True,
        "user": current_user,
    }


@app.post("/auth/cto-demo")
def start_cto_demo(req: CtoDemoRequest, request: Request):
    now_ts = int(datetime.now(timezone.utc).timestamp())
    client_ip = _extract_client_ip(request)
    email_norm = (req.email or "").strip().lower()
    fp = _build_device_fingerprint(request, email=email_norm)
    has_valid_pass = bool(req.demo_pass and hmac.compare_digest(req.demo_pass.strip(), CTO_DEMO_PASS))

    store = _load_auth_store()
    runs: list[dict[str, Any]] = store.get("demo_runs") or []
    active_48h_runs = [r for r in runs if int(r.get("ts") or 0) >= now_ts - (48 * 3600)]
    runs_24h = [r for r in active_48h_runs if int(r.get("ts") or 0) >= now_ts - DEMO_USER_COOLDOWN_SECONDS]

    if len(runs_24h) >= DEMO_MAX_PER_IP_24H * 4 and len(runs_24h) >= DEMO_MAX_GLOBAL_PER_DAY:
        raise HTTPException(
            status_code=429,
            detail={
                "code": "daily_demo_cap_reached",
                "message": "Daily CTO demo quota reached for today. Come back after 24 hours or wait for Owner approval.",
                "retry_after_seconds": DEMO_USER_COOLDOWN_SECONDS,
            },
        )

    ip_runs_24h = [r for r in runs_24h if r.get("ip") == client_ip]
    if len(ip_runs_24h) >= DEMO_MAX_PER_IP_24H and not has_valid_pass:
        raise HTTPException(
            status_code=429,
            detail={
                "code": "ip_demo_limit_reached",
                "message": "Demo limit reached for this network in the last 24 hours. Come back after 24 hours.",
                "retry_after_seconds": DEMO_USER_COOLDOWN_SECONDS,
            },
        )

    user_recent = [
        r for r in runs_24h
        if (email_norm and r.get("email") == email_norm) or (r.get("fp") == fp)
    ]
    if user_recent:
        last_ts = max(int(r.get("ts") or 0) for r in user_recent)
        wait_sec = max(1, DEMO_USER_COOLDOWN_SECONDS - (now_ts - last_ts))
        raise HTTPException(
            status_code=429,
            detail={
                "code": "demo_cooldown_24h",
                "message": "You have already used your 90-120s CTO demo in the last 24 hours. Come back after 24 hours.",
                "retry_after_seconds": wait_sec,
            },
        )

    duration = max(DEMO_MIN_SECONDS, min(int(req.duration_seconds or DEMO_DEFAULT_SECONDS), DEMO_MAX_SECONDS))
    demo_id = f"demo-{uuid.uuid4().hex[:10]}"
    demo_email = email_norm or f"{demo_id}@cto-demo.local"

    active_48h_runs.append({
        "demo_id": demo_id,
        "ts": now_ts,
        "ip": client_ip,
        "email": demo_email,
        "fp": fp,
        "duration_seconds": duration,
        "via_pass": has_valid_pass,
    })
    store["demo_runs"] = active_48h_runs[-1000:]
    _save_auth_store(store)

    exp_ts = now_ts + duration
    token = _create_jwt({
        "sub": demo_id,
        "email": demo_email,
        "name": "CTO Demo Reviewer",
        "role": "demo_management",
        "approval_status": "demo",
        "is_demo": True,
        "iat": now_ts,
        "exp": exp_ts,
    })

    return {
        "status": "demo_started",
        "access_token": token,
        "token_type": "bearer",
        "duration_seconds": duration,
        "expires_at": exp_ts,
        "post_expiry_message": "Demo window ended. Now you can continue with Staff access or wait for Owner approval.",
        "user": {
            "user_id": demo_id,
            "email": demo_email,
            "name": "CTO Demo Reviewer",
            "role": "demo_management",
            "approval_status": "demo",
            "is_demo": True,
            "remaining_seconds": duration,
        },
    }


@app.get("/admin/users")
def list_users_for_owner(_owner: dict[str, Any] = Depends(require_owner_role)):
    store = _load_auth_store()
    users = []
    for u in (store.get("users") or {}).values():
        users.append({
            "user_id": u.get("user_id"),
            "email": u.get("email"),
            "name": u.get("name"),
            "role": u.get("role"),
            "requested_role": u.get("requested_role"),
            "approval_status": u.get("approval_status"),
            "created_at": u.get("created_at"),
            "approved_at": u.get("approved_at"),
        })
    return {"count": len(users), "users": users}


@app.post("/admin/approve")
def approve_user_access(
    req: ApproveUserRequest,
    _owner: dict[str, Any] = Depends(require_owner_role),
):
    email = req.email.strip().lower()
    target_role = req.role.strip().lower()
    if target_role not in {"staff", "management", "owner"}:
        raise HTTPException(status_code=400, detail="Role must be 'staff', 'management', or 'owner'")

    store = _load_auth_store()
    user = store["users"].get(email)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if req.approve:
        user["role"] = target_role
        user["approval_status"] = "approved"
        user["approved_at"] = datetime.now(timezone.utc).isoformat()
    else:
        user["role"] = "staff"
        user["approval_status"] = "pending_approval"
        user["approved_at"] = None

    _save_auth_store(store)
    return {
        "status": "updated",
        "email": email,
        "role": user["role"],
        "approval_status": user["approval_status"],
    }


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
def system_resilience_status(_user: dict[str, Any] = Depends(require_authenticated_user)):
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
    _user: dict[str, Any] = Depends(require_authenticated_user),
):
    safe_limit = max(1, min(int(limit), 200))
    items = _list_analysis_history_entries(tenant_id=tenant_id, limit=safe_limit, q=q)
    return {
        "count": len(items),
        "items": items,
    }


@app.get("/api/history/{trace_id}")
def get_analysis_history_detail(
    trace_id: str,
    _user: dict[str, Any] = Depends(require_authenticated_user),
):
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
def analyze_incident(
    payload: AnalyzeRequest,
    _user: dict[str, Any] = Depends(require_authenticated_user),
):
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
def ingest_text_or_json(
    payload: IngestTextRequest,
    _user: dict[str, Any] = Depends(require_write_or_demo_access),
):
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
    _user: dict[str, Any] = Depends(require_write_or_demo_access),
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
def pull_from_connector(
    req: ConnectorPullRequest,
    _user: dict[str, Any] = Depends(require_write_or_demo_access),
):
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
    _user: dict[str, Any] = Depends(require_write_or_demo_access),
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