from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class StorageRecordRef:
    """Pointer to raw or structured data across storage tiers."""

    tier: str
    tenant_id: str
    record_id: str
    uri: str | None = None
    content_hash: str | None = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: dict[str, Any] = field(default_factory=dict)


class GraphStoreAdapter(ABC):
    """Abstraction for high-scale causal & dependency graphs (e.g., Neo4j, Neptune)."""

    @abstractmethod
    def upsert_nodes(self, tenant_id: str, nodes: list[dict[str, Any]]) -> int:
        raise NotImplementedError

    @abstractmethod
    def upsert_edges(self, tenant_id: str, edges: list[dict[str, Any]]) -> int:
        raise NotImplementedError

    @abstractmethod
    def get_neighbors(
        self,
        tenant_id: str,
        node_id: str,
        direction: str = "both",
        max_hops: int = 2,
    ) -> dict[str, Any]:
        raise NotImplementedError


class VectorStoreAdapter(ABC):
    """Abstraction for filtered semantic search (e.g., Qdrant, Pinecone, pgvector)."""

    @abstractmethod
    def upsert_chunks(
        self,
        tenant_id: str,
        items: list[dict[str, Any]],
    ) -> int:
        raise NotImplementedError

    @abstractmethod
    def search(
        self,
        tenant_id: str,
        query: str,
        top_k: int = 5,
        filters: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        raise NotImplementedError


class ArtifactStoreAdapter(ABC):
    """Abstraction for raw PDFs, diffs, logs dumps & payloads (e.g., S3, GCS)."""

    @abstractmethod
    def put_artifact(
        self,
        tenant_id: str,
        source: str,
        artifact_id: str,
        payload_bytes: bytes,
        content_type: str = "application/octet-stream",
    ) -> StorageRecordRef:
        raise NotImplementedError

    @abstractmethod
    def get_artifact(self, uri: str) -> bytes | None:
        raise NotImplementedError


class AuditStateStoreAdapter(ABC):
    """Abstraction for trace checkpoints, dedup keys & sync cursors (e.g., PostgreSQL)."""

    @abstractmethod
    def record_dedup_key(self, tenant_id: str, dedup_key: str, metadata: dict[str, Any] | None = None) -> bool:
        """Returns True if newly recorded, False if duplicate already exists."""
        raise NotImplementedError

    @abstractmethod
    def save_trace_checkpoint(self, tenant_id: str, trace_id: str, state_payload: dict[str, Any]) -> None:
        raise NotImplementedError

    @abstractmethod
    def get_sync_cursor(self, tenant_id: str, connector_name: str) -> str | None:
        raise NotImplementedError

    @abstractmethod
    def set_sync_cursor(self, tenant_id: str, connector_name: str, cursor: str) -> None:
        raise NotImplementedError


class InMemoryAuditStateStore(AuditStateStoreAdapter):
    """Safe default/dev implementation for idempotency keys, cursors, and checkpoints."""

    def __init__(self) -> None:
        self._dedup: set[tuple[str, str]] = set()
        self._checkpoints: dict[tuple[str, str], dict[str, Any]] = {}
        self._cursors: dict[tuple[str, str], str] = {}

    def record_dedup_key(self, tenant_id: str, dedup_key: str, metadata: dict[str, Any] | None = None) -> bool:
        key = (tenant_id, dedup_key)
        if key in self._dedup:
            return False
        self._dedup.add(key)
        return True

    def save_trace_checkpoint(self, tenant_id: str, trace_id: str, state_payload: dict[str, Any]) -> None:
        self._checkpoints[(tenant_id, trace_id)] = {
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "state": state_payload,
        }

    def get_sync_cursor(self, tenant_id: str, connector_name: str) -> str | None:
        return self._cursors.get((tenant_id, connector_name))

    def set_sync_cursor(self, tenant_id: str, connector_name: str, cursor: str) -> None:
        self._cursors[(tenant_id, connector_name)] = cursor


class StorageFabric:
    """Unified entry point across Graph, Vector, Artifact, and Audit/State stores."""

    def __init__(
        self,
        graph_store: GraphStoreAdapter | None = None,
        vector_store: VectorStoreAdapter | None = None,
        artifact_store: ArtifactStoreAdapter | None = None,
        audit_store: AuditStateStoreAdapter | None = None,
    ) -> None:
        self.graph_store = graph_store
        self.vector_store = vector_store
        self.artifact_store = artifact_store
        self.audit_store = audit_store or InMemoryAuditStateStore()

    def tier_health(self) -> dict[str, str]:
        return {
            "graph_store": "configured" if self.graph_store else "unconfigured",
            "vector_store": "configured" if self.vector_store else "unconfigured",
            "artifact_store": "configured" if self.artifact_store else "unconfigured",
            "audit_store": "configured" if self.audit_store else "unconfigured",
        }