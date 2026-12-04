"""Concurrency and idempotency verification probe for HTTP endpoints.

Synchronizes a bounded burst of concurrent requests using a threading barrier
and inspects the resulting status-code distribution and response-body hashes
for concurrency anomalies such as multiple concurrent successes on a
single-use operation, divergent 2xx payloads, or mixed 5xx/409/2xx errors.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass, field
import hashlib
import re
import threading
import time
from typing import Any
from urllib.parse import urlsplit

MAX_RACE_CONCURRENCY = 20
DEFAULT_RACE_CONCURRENCY = 6

_NO_DESTRUCTIVE_REASON = "no_destructive_actions blocks concurrent state-changing requests"
_OUT_OF_SCOPE_REASON = "target URL is outside engagement scope"
_SAFE_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_CONTENTION_STATUSES = frozenset({400, 404, 409, 410, 412, 422, 429})
_SINGLE_USE_TOKENS = frozenset(
    {
        "activate",
        "apply",
        "balance",
        "checkout",
        "claim",
        "confirm",
        "consume",
        "coupon",
        "credit",
        "debit",
        "discount",
        "gift",
        "invite",
        "mint",
        "nonce",
        "once",
        "order",
        "otp",
        "pay",
        "payment",
        "promo",
        "purchase",
        "redeem",
        "refund",
        "reset",
        "reward",
        "token",
        "transfer",
        "verify",
        "vote",
        "voucher",
        "withdraw",
        "withdrawal",
    }
)
_IDEMPOTENCY_HEADERS = frozenset({"idempotency-key", "x-idempotency-key", "x-request-id"})
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


@dataclass(frozen=True)
class RaceConditionConfig:
    """Configuration for a synchronized concurrent request burst."""

    url: str
    method: str = "POST"
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes | str | None = None
    concurrency: int = DEFAULT_RACE_CONCURRENCY
    expected_max_successes: int | None = 1
    timeout_seconds: float = 10.0
    barrier_timeout_seconds: float = 5.0
    no_destructive_actions: bool = False
    single_use: bool | None = None


@dataclass(frozen=True)
class RaceAttemptResult:
    """Outcome of a single worker request inside a synchronized burst."""

    worker_id: int
    status: int | None
    elapsed_ms: int
    body_hash: str
    body_length: int
    error: str = ""

    def to_json(self) -> dict[str, object]:
        return {
            "worker_id": self.worker_id,
            "status": self.status,
            "elapsed_ms": self.elapsed_ms,
            "body_hash": self.body_hash,
            "body_length": self.body_length,
            "error": self.error,
        }


@dataclass(frozen=True)
class RaceConditionResult:
    """Aggregated outcome and anomaly analysis for a concurrent request burst."""

    ok: bool
    blocked: bool
    blocked_reason: str
    anomaly_detected: bool
    anomaly_reasons: tuple[str, ...]
    concurrency_used: int
    success_count: int
    status_counts: dict[int | None, int]
    unique_body_hashes: int
    attempts: tuple[RaceAttemptResult, ...]
    summary: str

    def to_json(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "blocked": self.blocked,
            "blocked_reason": self.blocked_reason,
            "anomaly_detected": self.anomaly_detected,
            "anomaly_reasons": list(self.anomaly_reasons),
            "concurrency_used": self.concurrency_used,
            "success_count": self.success_count,
            "status_counts": {
                ("null" if status is None else str(status)): count
                for status, count in self.status_counts.items()
            },
            "unique_body_hashes": self.unique_body_hashes,
            "attempts": [attempt.to_json() for attempt in self.attempts],
            "summary": self.summary,
        }


def _blocked_result(reason: str) -> RaceConditionResult:
    return RaceConditionResult(
        ok=False,
        blocked=True,
        blocked_reason=reason,
        anomaly_detected=False,
        anomaly_reasons=(),
        concurrency_used=0,
        success_count=0,
        status_counts={},
        unique_body_hashes=0,
        attempts=(),
        summary=f"Blocked: {reason}",
    )


def _coerce_body_bytes(raw_body: Any) -> bytes:
    if raw_body is None:
        return b""
    if isinstance(raw_body, bytes):
        return raw_body
    if isinstance(raw_body, (bytearray, memoryview)):
        return bytes(raw_body)
    if isinstance(raw_body, str):
        return raw_body.encode("utf-8", errors="replace")
    return str(raw_body).encode("utf-8", errors="replace")


def _coerce_status(raw_status: Any) -> int | None:
    if raw_status is None or isinstance(raw_status, bool):
        return None
    try:
        return int(raw_status)
    except (TypeError, ValueError):
        return None


def _extract_response(raw: Any) -> tuple[int | None, bytes, str]:
    """Normalize a ProbeResponse-like object, tuple, or mapping into (status, body_bytes, error)."""
    if raw is None:
        return None, b"", "empty response"

    if isinstance(raw, Mapping):
        raw_status = raw.get("status")
        if raw_status is None:
            raw_status = raw.get("status_code")
        raw_body: Any = None
        for key in ("body_bytes", "body", "content", "text"):
            if key in raw and raw[key] is not None:
                raw_body = raw[key]
                break
        error = str(raw.get("error") or "")
        return _coerce_status(raw_status), _coerce_body_bytes(raw_body), error

    if isinstance(raw, (tuple, list)):
        if len(raw) == 0:
            return None, b"", "empty response"
        status = _coerce_status(raw[0])
        body_bytes = _coerce_body_bytes(raw[1]) if len(raw) >= 2 else b""
        error = str(raw[2] or "") if len(raw) >= 3 else ""
        return status, body_bytes, error

    raw_status = None
    for attr in ("status", "status_code", "code"):
        val = getattr(raw, attr, None)
        if val is not None:
            raw_status = val
            break

    raw_body = None
    for attr in ("body_bytes", "body", "content", "text"):
        val = getattr(raw, attr, None)
        if val is not None:
            raw_body = val
            break

    error_val = getattr(raw, "error", "")
    error = str(error_val or "")
    return _coerce_status(raw_status), _coerce_body_bytes(raw_body), error


def _has_single_use_indicators(config: RaceConditionConfig) -> bool:
    if any(str(name).strip().casefold() in _IDEMPOTENCY_HEADERS for name in config.headers):
        return True
    parsed = urlsplit(config.url)
    path_tokens = {
        tok for tok in _TOKEN_SPLIT_RE.split((parsed.path or "").casefold()) if tok
    }
    if path_tokens & _SINGLE_USE_TOKENS:
        return True
    if config.body is not None:
        raw = (
            config.body.decode("utf-8", errors="ignore")
            if isinstance(config.body, (bytes, bytearray, memoryview))
            else str(config.body)
        )
        body_tokens = {
            tok for tok in _TOKEN_SPLIT_RE.split(raw[:2048].casefold()) if tok
        }
        if body_tokens & _SINGLE_USE_TOKENS:
            return True
    return False


def _normalize_request_body(body: bytes | str | None) -> bytes | None:
    if body is None:
        return None
    if isinstance(body, bytes):
        return body
    return str(body).encode("utf-8")


def run_race_condition_probe(
    config: RaceConditionConfig,
    *,
    session: Any = None,
    request_fn: Callable[[int], Any] | None = None,
) -> RaceConditionResult:
    """Execute a barrier-synchronized concurrent request burst and evaluate anomalies.

    Safety gates are evaluated before any worker threads are spawned or any
    requests are dispatched.
    """
    if config.no_destructive_actions:
        return _blocked_result(_NO_DESTRUCTIVE_REASON)

    if session is not None:
        if bool(getattr(session, "no_destructive_actions", False)):
            return _blocked_result(_NO_DESTRUCTIVE_REASON)
        in_scope_fn = getattr(session, "in_scope", None)
        if callable(in_scope_fn) and not in_scope_fn(config.url):
            return _blocked_result(_OUT_OF_SCOPE_REASON)

    if request_fn is None and session is None:
        raise ValueError("Either request_fn or session must be provided")

    concurrency_used = max(1, min(int(config.concurrency), MAX_RACE_CONCURRENCY))
    barrier = threading.Barrier(concurrency_used)
    request_body = _normalize_request_body(config.body)
    request_headers = dict(config.headers)

    def _run_worker(worker_id: int) -> RaceAttemptResult:
        wait_start = time.monotonic()
        try:
            barrier.wait(timeout=config.barrier_timeout_seconds)
        except threading.BrokenBarrierError as exc:
            elapsed_ms = max(0, int(round((time.monotonic() - wait_start) * 1000)))
            return RaceAttemptResult(
                worker_id=worker_id,
                status=None,
                elapsed_ms=elapsed_ms,
                body_hash="",
                body_length=0,
                error=f"BrokenBarrierError: {exc}",
            )

        req_start = time.monotonic()
        try:
            if request_fn is not None:
                raw_response = request_fn(worker_id)
            else:
                raw_response = session.request(
                    config.method,
                    config.url,
                    data=request_body,
                    headers=dict(request_headers),
                    timeout_seconds=config.timeout_seconds,
                )
        except Exception as exc:  # noqa: BLE001 - capture per-worker transport failures
            elapsed_ms = max(0, int(round((time.monotonic() - req_start) * 1000)))
            return RaceAttemptResult(
                worker_id=worker_id,
                status=None,
                elapsed_ms=elapsed_ms,
                body_hash="",
                body_length=0,
                error=f"{type(exc).__name__}: {exc}",
            )

        elapsed_ms = max(0, int(round((time.monotonic() - req_start) * 1000)))
        status, body_bytes, error = _extract_response(raw_response)
        if status is not None or body_bytes:
            body_hash = hashlib.sha256(body_bytes).hexdigest()
        else:
            body_hash = ""
        return RaceAttemptResult(
            worker_id=worker_id,
            status=status,
            elapsed_ms=elapsed_ms,
            body_hash=body_hash,
            body_length=len(body_bytes),
            error=error,
        )

    attempts_list: list[RaceAttemptResult] = []
    executor = ThreadPoolExecutor(max_workers=concurrency_used)
    timed_out = False
    try:
        futures = [executor.submit(_run_worker, wid) for wid in range(concurrency_used)]
        deadline = time.monotonic() + max(0.0, float(config.timeout_seconds))
        for worker_id, future in enumerate(futures):
            remaining = max(0.0, deadline - time.monotonic())
            try:
                attempts_list.append(future.result(timeout=remaining))
            except FuturesTimeoutError:
                timed_out = True
                attempts_list.append(
                    RaceAttemptResult(
                        worker_id=worker_id,
                        status=None,
                        elapsed_ms=max(0, int(round(float(config.timeout_seconds) * 1000))),
                        body_hash="",
                        body_length=0,
                        error="TimeoutError: worker timed out",
                    )
                )
    finally:
        if timed_out:
            barrier.abort()
        executor.shutdown(wait=not timed_out, cancel_futures=True)

    attempts_list.sort(key=lambda item: item.worker_id)
    attempts = tuple(attempts_list)

    status_counts: dict[int | None, int] = {}
    for attempt in attempts:
        status_counts[attempt.status] = status_counts.get(attempt.status, 0) + 1

    success_attempts = [
        attempt
        for attempt in attempts
        if attempt.status is not None and 200 <= attempt.status < 300
    ]
    success_count = len(success_attempts)
    distinct_body_hashes = {attempt.body_hash for attempt in attempts if attempt.body_hash}
    distinct_2xx_body_hashes = {
        attempt.body_hash for attempt in success_attempts if attempt.body_hash
    }

    has_5xx = any(
        attempt.status is not None and 500 <= attempt.status < 600
        for attempt in attempts
    )
    has_2xx_or_409 = any(
        attempt.status is not None
        and ((200 <= attempt.status < 300) or attempt.status == 409)
        for attempt in attempts
    )
    has_client_contention = any(
        attempt.status is not None and attempt.status in _CONTENTION_STATUSES
        for attempt in attempts
    )

    normalized_method = str(config.method or "POST").strip().upper()
    is_safe_method = normalized_method in _SAFE_IDEMPOTENT_METHODS
    if config.single_use is not None:
        enforce_single_use = config.single_use
    else:
        enforce_single_use = (not is_safe_method) and (
            _has_single_use_indicators(config)
            or has_client_contention
            or len(distinct_2xx_body_hashes) > 1
        )

    reasons: list[str] = []
    if (
        config.expected_max_successes is not None
        and success_count > config.expected_max_successes
        and enforce_single_use
    ):
        reasons.append("multiple_concurrent_successes")
    if len(distinct_2xx_body_hashes) > 1 and (not is_safe_method or config.single_use is True):
        reasons.append("divergent_concurrent_responses")
    if has_5xx and has_2xx_or_409:
        reasons.append("concurrency_error_mix")

    anomaly_reasons = tuple(reasons)
    anomaly_detected = bool(anomaly_reasons)
    ok = any(attempt.status is not None for attempt in attempts)

    if anomaly_detected:
        summary = (
            f"Concurrency anomaly detected across {concurrency_used} requests "
            f"(2xx={success_count}, reasons={','.join(anomaly_reasons)})"
        )
    elif ok:
        summary = (
            f"No concurrency anomaly detected across {concurrency_used} requests "
            f"(2xx={success_count})"
        )
    else:
        summary = f"All {concurrency_used} concurrent requests failed without an HTTP response"

    return RaceConditionResult(
        ok=ok,
        blocked=False,
        blocked_reason="",
        anomaly_detected=anomaly_detected,
        anomaly_reasons=anomaly_reasons,
        concurrency_used=concurrency_used,
        success_count=success_count,
        status_counts=status_counts,
        unique_body_hashes=len(distinct_body_hashes),
        attempts=attempts,
        summary=summary,
    )


__all__ = [
    "DEFAULT_RACE_CONCURRENCY",
    "MAX_RACE_CONCURRENCY",
    "RaceAttemptResult",
    "RaceConditionConfig",
    "RaceConditionResult",
    "run_race_condition_probe",
]
