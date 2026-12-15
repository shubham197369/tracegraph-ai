from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import os
from typing import Any
import requests


@dataclass
class ConnectorResult:
    source: str
    ok: bool
    nodes: list[dict[str, Any]]
    edges: list[dict[str, Any]]
    records: list[dict[str, Any]]
    error: str | None = None


class GitHubLiveConnector:
    """Pulls recent commits & file changes from GitHub REST API and maps to causal graph items."""

    def __init__(self, token: str | None = None, timeout_sec: float = 8.0) -> None:
        self.token = (token if token is not None else os.getenv("GITHUB_TOKEN", "")).strip()
        self.timeout_sec = timeout_sec

    def fetch_recent_commits(self, repo: str, path_prefix: str = "", limit: int = 10) -> ConnectorResult:
        repo_clean = repo.strip().strip("/")
        if not repo_clean or "/" not in repo_clean:
            return ConnectorResult(
                source="github",
                ok=False,
                nodes=[],
                edges=[],
                records=[],
                error="Invalid repo format. Expected 'owner/repo'.",
            )

        url = f"https://api.github.com/repos/{repo_clean}/commits"
        params: dict[str, Any] = {"per_page": max(1, min(int(limit), 30))}
        if path_prefix.strip():
            params["path"] = path_prefix.strip()

        headers = {"Accept": "application/vnd.github+json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        try:
            resp = requests.get(url, headers=headers, params=params, timeout=self.timeout_sec)
            resp.raise_for_status()
            items = resp.json()
            if not isinstance(items, list):
                return ConnectorResult(
                    source="github",
                    ok=False,
                    nodes=[],
                    edges=[],
                    records=[],
                    error="Unexpected GitHub API response format.",
                )

            nodes: list[dict[str, Any]] = []
            edges: list[dict[str, Any]] = []
            records: list[dict[str, Any]] = []
            service_node_id = f"service:{repo_clean.split('/')[-1]}"
            nodes.append({
                "id": service_node_id,
                "type": "service",
                "title": repo_clean.split("/")[-1],
                "description": f"Repository {repo_clean}",
                "owner": repo_clean.split("/")[0],
            })

            for entry in items:
                sha = str(entry.get("sha") or "")[:12]
                commit_obj = entry.get("commit") or {}
                author_obj = commit_obj.get("author") or {}
                message = str(commit_obj.get("message") or "").splitlines()[0][:160]
                author_name = str(author_obj.get("name") or "unknown")
                committed_at = str(author_obj.get("date") or datetime.now(timezone.utc).isoformat())

                if not sha:
                    continue

                commit_node_id = f"commit:{sha}"
                nodes.append({
                    "id": commit_node_id,
                    "type": "commit",
                    "title": f"{sha}: {message}",
                    "description": f"Author: {author_name} | At: {committed_at}",
                    "owner": author_name,
                })
                edges.append({
                    "source": commit_node_id,
                    "target": service_node_id,
                    "relation": "MODIFIES",
                })
                records.append({
                    "sha": sha,
                    "message": message,
                    "author": author_name,
                    "committed_at": committed_at,
                    "node_id": commit_node_id,
                })

            return ConnectorResult(
                source="github",
                ok=True,
                nodes=nodes,
                edges=edges,
                records=records,
            )
        except Exception as exc:
            return ConnectorResult(
                source="github",
                ok=False,
                nodes=[],
                edges=[],
                records=[],
                error=str(exc),
            )


class ObservabilityLogsConnector:
    """
    Pulls error spikes / recent logs from a configurable HTTP log/metrics endpoint
    (e.g., Loki/OpenSearch/custom internal telemetry proxy) within a time window.
    """

    def __init__(self, endpoint_url: str | None = None, api_key: str | None = None, timeout_sec: float = 8.0) -> None:
        self.endpoint_url = (
            endpoint_url if endpoint_url is not None else os.getenv("OBSERVABILITY_QUERY_URL", "")
        ).strip()
        self.api_key = (api_key if api_key is not None else os.getenv("OBSERVABILITY_API_KEY", "")).strip()
        self.timeout_sec = timeout_sec

    def query_error_spikes(self, service: str, window_minutes: int = 30) -> ConnectorResult:
        svc = service.strip()
        if not svc:
            return ConnectorResult(
                source="observability",
                ok=False,
                nodes=[],
                edges=[],
                records=[],
                error="Missing target service name.",
            )

        if not self.endpoint_url:
            return ConnectorResult(
                source="observability",
                ok=False,
                nodes=[],
                edges=[],
                records=[],
                error="OBSERVABILITY_QUERY_URL not configured.",
            )

        now = datetime.now(timezone.utc)
        start_time = (now - timedelta(minutes=max(1, int(window_minutes)))).isoformat()
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload = {
            "service": svc,
            "start": start_time,
            "end": now.isoformat(),
            "severity": ["ERROR", "CRITICAL", "5xx"],
        }

        try:
            resp = requests.post(self.endpoint_url, headers=headers, json=payload, timeout=self.timeout_sec)
            resp.raise_for_status()
            data = resp.json() if resp.content else {}
            raw_events = data.get("events") or data.get("logs") or []

            service_id = f"service:{svc}"
            nodes: list[dict[str, Any]] = [{
                "id": service_id,
                "type": "service",
                "title": svc,
                "description": f"Observed over last {window_minutes}m",
                "owner": "observability",
            }]
            edges: list[dict[str, Any]] = []
            records: list[dict[str, Any]] = []

            for idx, ev in enumerate(raw_events[:25]):
                if not isinstance(ev, dict):
                    continue
                msg = str(ev.get("message") or ev.get("error") or "Error spike event")[:180]
                sig_hash = hashlib.sha256(f"{svc}:{msg}:{idx}".encode("utf-8")).hexdigest()[:10]
                err_node_id = f"error:{sig_hash}"
                nodes.append({
                    "id": err_node_id,
                    "type": "error_signature",
                    "title": msg[:80],
                    "description": msg,
                    "owner": svc,
                })
                edges.append({
                    "source": service_id,
                    "target": err_node_id,
                    "relation": "TRIGGERS",
                })
                records.append({
                    "error_node_id": err_node_id,
                    "message": msg,
                    "timestamp": ev.get("timestamp") or now.isoformat(),
                })

            return ConnectorResult(
                source="observability",
                ok=True,
                nodes=nodes,
                edges=edges,
                records=records,
            )
        except Exception as exc:
            return ConnectorResult(
                source="observability",
                ok=False,
                nodes=[],
                edges=[],
                records=[],
                error=str(exc),
            )


def normalize_pushed_event(source: str, payload: dict[str, Any]) -> dict[str, Any]:
    """
    Normalizes push/webhook payloads (GitHub push/deploy, CI/CD, alert webhooks, JSON logs)
    into idempotent graph nodes/edges + dedup_key.
    """
    src = (source or "webhook").strip().lower()
    event_id = str(
        payload.get("event_id")
        or payload.get("delivery_id")
        or payload.get("id")
        or hashlib.sha256(str(payload).encode("utf-8")).hexdigest()[:16]
    )
    dedup_key = f"{src}:{event_id}"

    service_name = str(
        payload.get("service")
        or (payload.get("repository") or {}).get("name")
        or payload.get("component")
        or "unknown-service"
    ).strip()
    service_id = f"service:{service_name}"

    nodes: list[dict[str, Any]] = [{
        "id": service_id,
        "type": "service",
        "title": service_name,
        "description": f"Event source: {src}",
        "owner": str(payload.get("owner") or payload.get("sender", {}).get("login") if isinstance(payload.get("sender"), dict) else "system"),
    }]
    edges: list[dict[str, Any]] = []

    if payload.get("commit_sha") or payload.get("after"):
        sha = str(payload.get("commit_sha") or payload.get("after"))[:12]
        commit_id = f"commit:{sha}"
        nodes.append({
            "id": commit_id,
            "type": "commit",
            "title": f"Commit {sha}",
            "description": str(payload.get("message") or payload.get("head_commit", {}).get("message") if isinstance(payload.get("head_commit"), dict) else "Pushed commit")[:160],
            "owner": service_name,
        })
        edges.append({"source": commit_id, "target": service_id, "relation": "MODIFIES"})

    if payload.get("error") or payload.get("alert_name") or payload.get("status") in {"failed", "error", "firing"}:
        err_title = str(payload.get("alert_name") or payload.get("error") or f"Alert ({src})")[:100]
        err_id = f"incident:{hashlib.sha256(f'{dedup_key}:{err_title}'.encode('utf-8')).hexdigest()[:10]}"
        nodes.append({
            "id": err_id,
            "type": "incident",
            "title": err_title,
            "description": str(payload.get("description") or payload.get("error") or err_title)[:220],
            "owner": service_name,
        })
        edges.append({"source": service_id, "target": err_id, "relation": "CAUSES"})

    return {
        "dedup_key": dedup_key,
        "source": src,
        "service": service_name,
        "nodes": nodes,
        "edges": edges,
        "raw_event": payload,
    }