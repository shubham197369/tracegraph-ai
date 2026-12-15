from datetime import datetime, timezone
import json
import os
from pathlib import Path
import random
import threading
import time
from typing import Any, Callable
import uuid


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class CircuitBreakerOpenError(RuntimeError):
    """Raised when a target circuit breaker is in OPEN state."""


class CircuitBreaker:
    """Thread-safe circuit breaker supporting CLOSED, OPEN, and HALF_OPEN states."""

    def __init__(
        self,
        name: str,
        failure_threshold: int = 3,
        recovery_timeout_sec: float = 30.0,
    ) -> None:
        self.name = name
        self.failure_threshold = max(1, failure_threshold)
        self.recovery_timeout_sec = max(1.0, recovery_timeout_sec)

        self._lock = threading.Lock()
        self._state = "CLOSED"
        self._failures = 0
        self._opened_at: float | None = None
        self._last_error: str | None = None

    @property
    def state(self) -> str:
        with self._lock:
            if self._state == "OPEN" and self._opened_at is not None:
                if (time.monotonic() - self._opened_at) >= self.recovery_timeout_sec:
                    self._state = "HALF_OPEN"
            return self._state

    def allow_request(self) -> bool:
        current = self.state
        return current in ("CLOSED", "HALF_OPEN")

    def record_success(self) -> None:
        with self._lock:
            self._failures = 0
            self._opened_at = None
            self._last_error = None
            self._state = "CLOSED"

    def record_failure(self, error: str) -> None:
        with self._lock:
            self._failures += 1
            self._last_error = error
            if self._state == "HALF_OPEN" or self._failures >= self._failures_threshold_locked():
                self._state = "OPEN"
                self._opened_at = time.monotonic()

    def _failures_threshold_locked(self) -> int:
        return self.failure_threshold

    def call(self, fn: Callable[[], Any]) -> Any:
        if not self.allow_request():
            raise CircuitBreakerOpenError(
                f"Circuit breaker '{self.name}' is OPEN (last_error={self._last_error})"
            )
        try:
            result = fn()
            self.record_success()
            return result
        except Exception as exc:
            self.record_failure(str(exc))
            raise

    def snapshot(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "state": self.state,
            "consecutive_failures": self._failures,
            "last_error": self._last_error,
        }


def execute_with_retry(
    fn: Callable[[], Any],
    breaker: CircuitBreaker | None = None,
    max_retries: int = 2,
    base_delay_sec: float = 0.25,
) -> Any:
    """Executes a callable with bounded exponential backoff + jitter and optional circuit breaker."""
    last_exc: Exception | None = None
    attempts = max(1, max_retries + 1)

    for attempt in range(attempts):
        if breaker is not None and not breaker.allow_request():
            raise CircuitBreakerOpenError(f"Circuit '{breaker.name}' is OPEN")
        try:
            val = fn()
            if breaker is not None:
                breaker.record_success()
            return val
        except Exception as exc:
            last_exc = exc
            if breaker is not None:
                breaker.record_failure(str(exc))
            if attempt < attempts - 1:
                sleep_for = (base_delay_sec * (2**attempt)) + random.uniform(0.02, 0.12)
                time.sleep(sleep_for)

    assert last_exc is not None
    raise last_exc


class DeadLetterQueue:
    """Durable JSONL Dead-Letter Queue for failed ingestion events or connector payloads."""

    def __init__(self, dlq_path: str | None = None) -> None:
        default_path = Path(__file__).resolve().parent / "dead_letter_queue.jsonl"
        target = dlq_path or os.getenv("TRACEGRAPH_DLQ_PATH") or str(default_path)
        self.path = Path(target)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def enqueue(
        self,
        source: str,
        reason: str,
        payload: dict[str, Any],
        tenant_id: str = "default",
    ) -> dict[str, Any]:
        entry = {
            "dlq_id": str(uuid.uuid4()),
            "tenant_id": tenant_id,
            "source": source,
            "reason": reason,
            "failed_at": _utc_now(),
            "payload": payload,
        }
        with self._lock:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
                f.flush()
                os.fsync(f.fileno())
        return entry

    def list_entries(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            if not self.path.exists():
                return []
            items: list[dict[str, Any]] = []
            with open(self.path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        items.append(json.loads(line))
                    except Exception:
                        continue
            return items[-max(1, limit) :]

    def drain_for_replay(self, replay_fn: Callable[[dict[str, Any]], bool]) -> dict[str, int]:
        """Attempts to replay DLQ entries using replay_fn; keeps only still-failing items."""
        with self._lock:
            if not self.path.exists():
                return {"replayed": 0, "remaining": 0}
            with open(self.path, "r", encoding="utf-8") as f:
                lines = [ln.strip() for ln in f if ln.strip()]

            replayed = 0
            remaining: list[str] = []
            for ln in lines:
                try:
                    entry = json.loads(ln)
                except Exception:
                    continue
                ok = False
                try:
                    ok = bool(replay_fn(entry))
                except Exception:
                    ok = False
                if ok:
                    replayed += 1
                else:
                    remaining.append(json.dumps(entry))

            tmp_path = self.path.with_suffix(".tmp")
            with open(tmp_path, "w", encoding="utf-8") as f:
                f.write("\n".join(remaining) + ("\n" if remaining else ""))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self.path)
            return {"replayed": replayed, "remaining": len(remaining)}


def build_degraded_status(source_results: list[dict[str, Any]]) -> dict[str, Any]:
    """
    Summarizes source health for RCA outputs so partial/degraded evidence is explicit.
    Each item in source_results should have: {'source': str, 'ok': bool, 'error': str | None}
    """
    healthy: list[str] = []
    degraded: list[dict[str, Any]] = []
    for item in source_results:
        src = str(item.get("source") or "unknown")
        if item.get("ok"):
            healthy.append(src)
        else:
            degraded.append({
                "source": src,
                "status": "DEGRADED_OR_UNREACHABLE",
                "error": item.get("error") or "Unknown failure",
            })

    return {
        "is_degraded": len(degraded) > 0,
        "healthy_sources": healthy,
        "degraded_sources": degraded,
    }