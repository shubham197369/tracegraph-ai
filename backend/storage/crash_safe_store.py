from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
from typing import Any
import uuid

try:
    import psycopg  # type: ignore

    _PSYCOPG3 = True
except Exception:
    psycopg = None  # type: ignore
    _PSYCOPG3 = False

try:
    import psycopg2  # type: ignore

    _PSYCOPG2 = True
except Exception:
    psycopg2 = None  # type: ignore
    _PSYCOPG2 = False

try:
    from neo4j import GraphDatabase  # type: ignore

    _NEO4J_AVAILABLE = True
except Exception:
    GraphDatabase = None  # type: ignore
    _NEO4J_AVAILABLE = False


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class CrashSafePersistenceEngine:
    """
    Production-grade persistence & crash-recovery engine:
    - Uses PostgreSQL when DATABASE_URL + driver are available.
    - Uses Neo4j when NEO4J_URI/USER/PASSWORD + driver are available.
    - Always maintains an atomic disk WAL + outbox replay queue so crashes or
      external DB outages never silently lose checkpoints, dedup keys, or writes.
    """

    def __init__(self, state_dir: str | None = None) -> None:
        base_dir = Path(__file__).resolve().parent
        configured_dir = state_dir or os.getenv("TRACEGRAPH_STATE_DIR") or str(base_dir / "durable_state")
        self.state_dir = Path(configured_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()
        self._local_state_path = self.state_dir / "state_snapshot.json"
        self._outbox_path = self.state_dir / "outbox_queue.jsonl"
        self._local_state = self._load_local_snapshot()

        self.database_url = os.getenv("DATABASE_URL", "").strip()
        self.neo4j_uri = os.getenv("NEO4J_URI", "").strip()
        self.neo4j_user = os.getenv("NEO4J_USER", "").strip()
        self.neo4j_password = os.getenv("NEO4J_PASSWORD", "").strip()
        self.neo4j_database = os.getenv("NEO4J_DATABASE", "neo4j").strip() or "neo4j"

        self._neo4j_driver = None
        if _NEO4J_AVAILABLE and self.neo4j_uri and self.neo4j_user and self.neo4j_password:
            try:
                self._neo4j_driver = GraphDatabase.driver(
                    self.neo4j_uri,
                    auth=(self.neo4j_user, self.neo4j_password),
                )
            except Exception as exc:
                print("NEO4J DRIVER INIT WARNING:", exc)
                self._neo4j_driver = None

        self._pg_ready = False
        if self.database_url and (_PSYCOPG3 or _PSYCOPG2):
            self._pg_ready = self._init_postgres_schema()

    def _load_local_snapshot(self) -> dict[str, Any]:
        default_data: dict[str, Any] = {
            "dedup_keys": {},
            "trace_checkpoints": {},
            "sync_cursors": {},
        }
        if not self._local_state_path.exists():
            return default_data
        try:
            with open(self._local_state_path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                default_data["dedup_keys"] = loaded.get("dedup_keys") or {}
                default_data["trace_checkpoints"] = loaded.get("trace_checkpoints") or {}
                default_data["sync_cursors"] = loaded.get("sync_cursors") or {}
        except Exception:
            tmp_path = self._local_state_path.with_suffix(".tmp")
            if tmp_path.exists():
                try:
                    with open(tmp_path, "r", encoding="utf-8") as tf:
                        loaded = json.load(tf)
                    if isinstance(loaded, dict):
                        default_data.update(loaded)
                except Exception:
                    pass
        return default_data

    def _save_local_snapshot_atomic(self) -> None:
        tmp_path = self._local_state_path.with_suffix(".tmp")
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(self._local_state, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, self._local_state_path)

    def _append_outbox(self, item: dict[str, Any]) -> None:
        record = {
            "id": str(uuid.uuid4()),
            "enqueued_at": _utc_now(),
            "attempts": 0,
            **item,
        }
        with open(self._outbox_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def _pg_connect(self):
        if _PSYCOPG3 and psycopg is not None:
            return psycopg.connect(self.database_url)
        if _PSYCOPG2 and psycopg2 is not None:
            return psycopg2.connect(self.database_url)
        raise RuntimeError("No PostgreSQL driver (psycopg / psycopg2) installed.")

    def _init_postgres_schema(self) -> bool:
        ddl = """
        CREATE TABLE IF NOT EXISTS tracegraph_dedup_keys (
            tenant_id TEXT NOT NULL,
            dedup_key TEXT NOT NULL,
            metadata_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (tenant_id, dedup_key)
        );
        CREATE TABLE IF NOT EXISTS tracegraph_checkpoints (
            tenant_id TEXT NOT NULL,
            trace_id TEXT NOT NULL,
            state_json TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (tenant_id, trace_id)
        );
        CREATE TABLE IF NOT EXISTS tracegraph_sync_cursors (
            tenant_id TEXT NOT NULL,
            connector_name TEXT NOT NULL,
            cursor_value TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (tenant_id, connector_name)
        );
        CREATE TABLE IF NOT EXISTS tracegraph_graphs (
            tenant_id TEXT PRIMARY KEY,
            nodes_json TEXT NOT NULL,
            edges_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """
        try:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(ddl)
                conn.commit()
            return True
        except Exception as exc:
            print("POSTGRES INIT WARNING (falling back to durable WAL):", exc)
            return False

    def status(self) -> dict[str, Any]:
        outbox_count = 0
        if self._outbox_path.exists():
            with open(self._outbox_path, "r", encoding="utf-8") as f:
                outbox_count = sum(1 for line in f if line.strip())
        return {
            "postgres_connected": self._pg_ready,
            "neo4j_connected": self._neo4j_driver is not None,
            "durable_state_dir": str(self.state_dir),
            "pending_outbox_items": outbox_count,
        }

    def check_and_record_dedup(self, tenant_id: str, dedup_key: str, metadata: dict[str, Any] | None = None) -> bool:
        """Returns True if new; False if duplicate already seen."""
        with self._lock:
            composite = f"{tenant_id}::{dedup_key}"
            if composite in self._local_state["dedup_keys"]:
                return False

            now = _utc_now()
            meta_str = json.dumps(metadata or {})
            self._local_state["dedup_keys"][composite] = {"metadata": metadata or {}, "created_at": now}
            self._save_local_snapshot_atomic()

            if self._pg_ready:
                try:
                    with self._pg_connect() as conn:
                        with conn.cursor() as cur:
                            cur.execute(
                                """
                                INSERT INTO tracegraph_dedup_keys (tenant_id, dedup_key, metadata_json, created_at)
                                VALUES (%s, %s, %s, %s)
                                ON CONFLICT (tenant_id, dedup_key) DO NOTHING
                                """,
                                (tenant_id, dedup_key, meta_str, now),
                            )
                        conn.commit()
                except Exception as exc:
                    self._append_outbox({
                        "op": "dedup_insert",
                        "tenant_id": tenant_id,
                        "dedup_key": dedup_key,
                        "metadata": metadata or {},
                        "error": str(exc),
                    })
            return True

    def save_trace_checkpoint(self, tenant_id: str, trace_id: str, checkpoint_payload: dict[str, Any]) -> None:
        with self._lock:
            now = _utc_now()
            composite = f"{tenant_id}::{trace_id}"
            self._local_state["trace_checkpoints"][composite] = {
                "payload": checkpoint_payload,
                "updated_at": now,
            }
            self._save_local_snapshot_atomic()

            if self._pg_ready:
                try:
                    with self._pg_connect() as conn:
                        with conn.cursor() as cur:
                            cur.execute(
                                """
                                INSERT INTO tracegraph_checkpoints (tenant_id, trace_id, state_json, updated_at)
                                VALUES (%s, %s, %s, %s)
                                ON CONFLICT (tenant_id, trace_id)
                                DO UPDATE SET state_json = EXCLUDED.state_json, updated_at = EXCLUDED.updated_at
                                """,
                                (tenant_id, trace_id, json.dumps(checkpoint_payload), now),
                            )
                        conn.commit()
                except Exception as exc:
                    self._append_outbox({
                        "op": "checkpoint_upsert",
                        "tenant_id": tenant_id,
                        "trace_id": trace_id,
                        "payload": checkpoint_payload,
                        "error": str(exc),
                    })

    def sync_graph_to_postgres(self, tenant_id: str, nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> dict[str, Any]:
        if not self._pg_ready:
            with self._lock:
                self._append_outbox({
                    "op": "pg_graph_sync",
                    "tenant_id": tenant_id,
                    "nodes": nodes,
                    "edges": edges,
                })
            return {"synced_to_postgres": False, "queued_in_outbox": True, "nodes": len(nodes), "edges": len(edges)}

        try:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO tracegraph_graphs (tenant_id, nodes_json, edges_json, updated_at)
                        VALUES (%s, %s, %s, %s)
                        ON CONFLICT (tenant_id)
                        DO UPDATE SET nodes_json = EXCLUDED.nodes_json,
                                      edges_json = EXCLUDED.edges_json,
                                      updated_at = EXCLUDED.updated_at
                        """,
                        (tenant_id, json.dumps(nodes), json.dumps(edges), _utc_now()),
                    )
                conn.commit()
            return {"synced_to_postgres": True, "queued_in_outbox": False, "nodes": len(nodes), "edges": len(edges)}
        except Exception as exc:
            with self._lock:
                self._append_outbox({
                    "op": "pg_graph_sync",
                    "tenant_id": tenant_id,
                    "nodes": nodes,
                    "edges": edges,
                    "error": str(exc),
                })
            return {"synced_to_postgres": False, "queued_in_outbox": True, "error": str(exc)}

    def _run_neo4j_graph_write(self, tenant_id: str, nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> None:
        node_cypher = """
        UNWIND $nodes AS n
        MERGE (node:Entity {id: n.id, tenant_id: $tenant_id})
        SET node.type = coalesce(n.type, 'component'),
            node.title = coalesce(n.title, n.id),
            node.description = coalesce(n.description, ''),
            node.owner = coalesce(n.owner, 'unknown'),
            node.updated_at = $updated_at
        """
        edge_cypher = """
        UNWIND $edges AS e
        MERGE (src:Entity {id: e.source, tenant_id: $tenant_id})
        MERGE (dst:Entity {id: e.target, tenant_id: $tenant_id})
        MERGE (src)-[r:RELATES_TO {relation: coalesce(e.relation, 'RELATED_TO')}]->(dst)
        SET r.updated_at = $updated_at
        """
        if self._neo4j_driver is None:
            raise RuntimeError("Neo4j driver is not initialized.")
        with self._neo4j_driver.session(database=self.neo4j_database) as session:
            if nodes:
                session.run(node_cypher, nodes=nodes, tenant_id=tenant_id, updated_at=_utc_now())
            if edges:
                session.run(edge_cypher, edges=edges, tenant_id=tenant_id, updated_at=_utc_now())

    def sync_graph_to_neo4j(self, tenant_id: str, nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> dict[str, Any]:
        pg_result = self.sync_graph_to_postgres(tenant_id, nodes, edges)

        if self._neo4j_driver is None:
            with self._lock:
                self._append_outbox({
                    "op": "neo4j_graph_sync",
                    "tenant_id": tenant_id,
                    "nodes": nodes,
                    "edges": edges,
                })
            return {
                "synced_to_neo4j": False,
                "queued_in_outbox": True,
                "postgres": pg_result,
                "nodes": len(nodes),
                "edges": len(edges),
            }

        try:
            self._run_neo4j_graph_write(tenant_id, nodes, edges)
            return {
                "synced_to_neo4j": True,
                "queued_in_outbox": False,
                "postgres": pg_result,
                "nodes": len(nodes),
                "edges": len(edges),
            }
        except Exception as exc:
            with self._lock:
                self._append_outbox({
                    "op": "neo4j_graph_sync",
                    "tenant_id": tenant_id,
                    "nodes": nodes,
                    "edges": edges,
                    "error": str(exc),
                })
            return {
                "synced_to_neo4j": False,
                "queued_in_outbox": True,
                "postgres": pg_result,
                "error": str(exc),
            }

    def replay_outbox(self) -> dict[str, int]:
        """Replays queued items after DB/network recovery."""
        with self._lock:
            if not self._outbox_path.exists():
                return {"replayed": 0, "remaining": 0}

            with open(self._outbox_path, "r", encoding="utf-8") as f:
                lines = [ln.strip() for ln in f if ln.strip()]

            replayed = 0
            remaining_lines: list[str] = []

            for ln in lines:
                try:
                    item = json.loads(ln)
                except Exception:
                    continue

                op = item.get("op")
                ok = False
                if op == "dedup_insert" and self._pg_ready:
                    try:
                        with self._pg_connect() as conn:
                            with conn.cursor() as cur:
                                cur.execute(
                                    """
                                    INSERT INTO tracegraph_dedup_keys (tenant_id, dedup_key, metadata_json, created_at)
                                    VALUES (%s, %s, %s, %s)
                                    ON CONFLICT (tenant_id, dedup_key) DO NOTHING
                                    """,
                                    (
                                        item["tenant_id"],
                                        item["dedup_key"],
                                        json.dumps(item.get("metadata") or {}),
                                        item.get("enqueued_at") or _utc_now(),
                                    ),
                                )
                            conn.commit()
                        ok = True
                    except Exception:
                        ok = False
                elif op == "checkpoint_upsert" and self._pg_ready:
                    try:
                        with self._pg_connect() as conn:
                            with conn.cursor() as cur:
                                cur.execute(
                                    """
                                    INSERT INTO tracegraph_checkpoints (tenant_id, trace_id, state_json, updated_at)
                                    VALUES (%s, %s, %s, %s)
                                    ON CONFLICT (tenant_id, trace_id)
                                    DO UPDATE SET state_json = EXCLUDED.state_json, updated_at = EXCLUDED.updated_at
                                    """,
                                    (
                                        item["tenant_id"],
                                        item["trace_id"],
                                        json.dumps(item.get("payload") or {}),
                                        _utc_now(),
                                    ),
                                )
                            conn.commit()
                        ok = True
                    except Exception:
                        ok = False
                elif op == "pg_graph_sync" and self._pg_ready:
                    res = self.sync_graph_to_postgres(
                        item.get("tenant_id") or "default",
                        item.get("nodes") or [],
                        item.get("edges") or [],
                    )
                    ok = bool(res.get("synced_to_postgres"))
                elif op == "neo4j_graph_sync" and self._neo4j_driver is not None:
                    try:
                        self._run_neo4j_graph_write(
                            item.get("tenant_id") or "default",
                            item.get("nodes") or [],
                            item.get("edges") or [],
                        )
                        ok = True
                    except Exception:
                        ok = False

                if ok:
                    replayed += 1
                else:
                    item["attempts"] = int(item.get("attempts", 0)) + 1
                    remaining_lines.append(json.dumps(item))

            tmp_outbox = self._outbox_path.with_suffix(".tmp")
            with open(tmp_outbox, "w", encoding="utf-8") as f:
                f.write("\n".join(remaining_lines) + ("\n" if remaining_lines else ""))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_outbox, self._outbox_path)

            return {"replayed": replayed, "remaining": len(remaining_lines)}

    def close(self) -> None:
        if self._neo4j_driver is not None:
            try:
                self._neo4j_driver.close()
            except Exception:
                pass