from __future__ import annotations

from dataclasses import dataclass, field
import threading
from typing import Any

import pytest

from ravage.agent_core.agent_state import AgentState
import ravage.probe_suite as probe_suite
from ravage.probe_suite import available_probes, probe_is_passive, run_builtin_probe
from ravage.probes.race_condition import (
    DEFAULT_RACE_CONCURRENCY,
    MAX_RACE_CONCURRENCY,
    RaceConditionConfig,
    run_race_condition_probe,
)
from ravage.web_core.http_probe import ProbeSession
from ravage.web_core.protocol_client import (
    GrpcWebProbeResult,
    Http2SupportReport,
    WebSocketProtocolError,
)


@dataclass
class _StubResponse:
    status: int | None
    body_bytes: bytes = b""
    error: str = ""


@dataclass
class _StubSession:
    target_url: str = "http://127.0.0.1:8080/api/redeem"
    no_destructive_actions: bool = False
    in_scope_result: bool = True
    calls: list[tuple[str, str, bytes | None, dict[str, str]]] = field(default_factory=list)
    timeouts: list[float | None] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    response_factory: Any = None

    def in_scope(self, url: str) -> bool:
        _ = url
        return self.in_scope_result

    def request(
        self,
        method: str,
        url: str,
        *,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout_seconds: float | None = None,
    ) -> _StubResponse:
        with self._lock:
            idx = len(self.calls)
            self.calls.append((method, url, data, dict(headers or {})))
            self.timeouts.append(timeout_seconds)
        if callable(self.response_factory):
            return self.response_factory(idx)
        return _StubResponse(status=200, body_bytes=b'{"ok": true}')


def test_barrier_burst_detects_multiple_concurrent_successes() -> None:
    concurrency = 6
    active_lock = threading.Lock()
    active_workers = 0
    max_simultaneous = 0
    release_event = threading.Event()
    arrived = 0

    def _request_fn(worker_id: int) -> tuple[int, bytes]:
        nonlocal active_workers, max_simultaneous, arrived
        with active_lock:
            active_workers += 1
            arrived += 1
            if active_workers > max_simultaneous:
                max_simultaneous = active_workers
            if arrived == concurrency:
                release_event.set()
        release_event.wait(timeout=2.0)
        with active_lock:
            active_workers -= 1
        return 200, b'{"status":"redeemed"}'

    config = RaceConditionConfig(
        url="http://127.0.0.1:8080/api/redeem",
        method="POST",
        concurrency=concurrency,
        expected_max_successes=1,
    )
    result = run_race_condition_probe(config, request_fn=_request_fn)

    assert result.ok is True
    assert result.blocked is False
    assert result.blocked_reason == ""
    assert result.anomaly_detected is True
    assert "multiple_concurrent_successes" in result.anomaly_reasons
    assert result.concurrency_used == concurrency
    assert result.success_count == concurrency
    assert result.status_counts == {200: concurrency}
    assert result.unique_body_hashes == 1
    assert len(result.attempts) == concurrency
    assert max_simultaneous == concurrency

    payload = result.to_json()
    assert payload["anomaly_detected"] is True
    assert payload["status_counts"] == {"200": concurrency}


def test_single_winner_control_has_no_anomaly() -> None:
    concurrency = DEFAULT_RACE_CONCURRENCY
    winner_lock = threading.Lock()
    claimed = False

    def _request_fn(_worker_id: int) -> dict[str, object]:
        nonlocal claimed
        with winner_lock:
            if not claimed:
                claimed = True
                return {"status": 200, "body": b'{"redeemed":true}'}
        return {"status": 409, "body": b'{"error":"already_redeemed"}'}

    config = RaceConditionConfig(
        url="http://127.0.0.1:8080/api/redeem",
        concurrency=concurrency,
        expected_max_successes=1,
    )
    result = run_race_condition_probe(config, request_fn=_request_fn)

    assert result.ok is True
    assert result.blocked is False
    assert result.anomaly_detected is False
    assert result.anomaly_reasons == ()
    assert result.success_count == 1
    assert result.status_counts == {200: 1, 409: concurrency - 1}
    assert result.unique_body_hashes == 2


def test_divergent_2xx_bodies_trigger_anomaly() -> None:
    def _request_fn(worker_id: int) -> _StubResponse:
        return _StubResponse(
            status=200,
            body_bytes=f'{{"receipt":"r-{worker_id}"}}'.encode("utf-8"),
        )

    config = RaceConditionConfig(
        url="http://127.0.0.1:8080/api/checkout",
        concurrency=4,
        expected_max_successes=4,
    )
    result = run_race_condition_probe(config, request_fn=_request_fn)

    assert result.ok is True
    assert result.anomaly_detected is True
    assert result.anomaly_reasons == ("divergent_concurrent_responses",)
    assert result.unique_body_hashes == 4


def test_500_and_409_error_mix_triggers_concurrency_error_mix() -> None:
    def _request_fn(worker_id: int) -> tuple[int, bytes]:
        if worker_id % 2 == 0:
            return 500, b'{"error":"deadlock"}'
        return 409, b'{"error":"conflict"}'

    config = RaceConditionConfig(
        url="http://127.0.0.1:8080/api/transfer",
        concurrency=4,
        expected_max_successes=1,
    )
    result = run_race_condition_probe(config, request_fn=_request_fn)

    assert result.ok is True
    assert result.anomaly_detected is True
    assert result.anomaly_reasons == ("concurrency_error_mix",)
    assert result.success_count == 0
    assert result.status_counts == {500: 2, 409: 2}


def test_no_destructive_actions_blocks_via_config() -> None:
    called = 0

    def _request_fn(_worker_id: int) -> tuple[int, bytes]:
        nonlocal called
        called += 1
        return 200, b"ok"

    config = RaceConditionConfig(
        url="http://127.0.0.1:8080/api/redeem",
        concurrency=4,
        no_destructive_actions=True,
    )
    result = run_race_condition_probe(config, request_fn=_request_fn)

    assert result.ok is False
    assert result.blocked is True
    assert "no_destructive_actions" in result.blocked_reason
    assert result.anomaly_detected is False
    assert result.concurrency_used == 0
    assert result.attempts == ()
    assert called == 0


def test_no_destructive_actions_blocks_via_session() -> None:
    session = _StubSession(no_destructive_actions=True)
    called = 0

    def _request_fn(_worker_id: int) -> tuple[int, bytes]:
        nonlocal called
        called += 1
        return 200, b"ok"

    config = RaceConditionConfig(url=session.target_url, concurrency=4)
    result = run_race_condition_probe(config, session=session, request_fn=_request_fn)

    assert result.ok is False
    assert result.blocked is True
    assert "no_destructive_actions" in result.blocked_reason
    assert result.concurrency_used == 0
    assert called == 0
    assert session.calls == []


def test_out_of_scope_url_is_blocked_without_sending_requests() -> None:
    session = _StubSession(in_scope_result=False)
    called = 0

    def _request_fn(_worker_id: int) -> tuple[int, bytes]:
        nonlocal called
        called += 1
        return 200, b"ok"

    config = RaceConditionConfig(url="http://example.invalid/api/redeem", concurrency=4)
    result = run_race_condition_probe(config, session=session, request_fn=_request_fn)

    assert result.ok is False
    assert result.blocked is True
    assert "scope" in result.blocked_reason.lower()
    assert result.concurrency_used == 0
    assert result.attempts == ()
    assert called == 0
    assert session.calls == []


def test_concurrency_clamped_to_max_race_concurrency() -> None:
    counter_lock = threading.Lock()
    call_count = 0

    def _request_fn(worker_id: int) -> tuple[int, bytes]:
        nonlocal call_count
        with counter_lock:
            call_count += 1
        return (200, b"winner") if worker_id == 0 else (409, b"conflict")

    config = RaceConditionConfig(
        url="http://127.0.0.1:8080/api/redeem",
        concurrency=MAX_RACE_CONCURRENCY + 25,
        expected_max_successes=1,
    )
    result = run_race_condition_probe(config, request_fn=_request_fn)

    assert result.ok is True
    assert result.blocked is False
    assert result.concurrency_used == MAX_RACE_CONCURRENCY
    assert len(result.attempts) == MAX_RACE_CONCURRENCY
    assert call_count == MAX_RACE_CONCURRENCY
    assert result.anomaly_detected is False


def test_race_condition_probe_dispatches_via_session_request() -> None:
    session = _StubSession(
        response_factory=lambda idx: _StubResponse(
            status=200 if idx < 2 else 409,
            body_bytes=b'{"ok":true}' if idx < 2 else b'{"err":"dup"}',
        )
    )
    config = RaceConditionConfig(
        url=session.target_url,
        method="POST",
        headers={"X-Idempotency-Key": "token-1"},
        body='{"code":"SAVE10"}',
        concurrency=4,
    )
    result = run_race_condition_probe(config, session=session)

    assert result.ok is True
    assert result.anomaly_detected is True
    assert "multiple_concurrent_successes" in result.anomaly_reasons
    assert len(session.calls) == 4
    assert all(method == "POST" for method, _url, _body, _hdrs in session.calls)
    assert all(body == b'{"code":"SAVE10"}' for _m, _u, body, _h in session.calls)


def test_probe_suite_registration_and_passivity_flags() -> None:
    names = {item["name"] for item in available_probes()}
    expected_new = {"http2_framing", "grpc_surface", "websocket_frames", "race_condition"}
    assert expected_new.issubset(names)

    assert probe_is_passive("http2_framing") is False
    assert probe_is_passive("race_condition") is False
    assert probe_is_passive("grpc_surface") is False
    assert probe_is_passive("websocket_frames") is False


def test_run_builtin_probe_dispatches_http2_framing(monkeypatch: pytest.MonkeyPatch) -> None:
    target_url = "https://127.0.0.1:8443/"
    seen_calls: list[tuple[str, object, object]] = []

    def _fake_inspect(
        url: str,
        *,
        ca_bundle: object = None,
        session: object = None,
    ) -> Http2SupportReport:
        seen_calls.append((url, ca_bundle, session))
        return Http2SupportReport(
            url=url,
            scheme="https",
            host="127.0.0.1",
            port=8443,
            alpn_protocol="h2",
            supports_h2=True,
            tls_version="TLSv1.3",
        )

    monkeypatch.setattr(probe_suite, "inspect_http2_support", _fake_inspect)
    session = ProbeSession(target_url, no_destructive_actions=False)

    result = run_builtin_probe(
        "http2_framing",
        target_url=target_url,
        state=AgentState(),
        session=session,
    )

    assert result.ok is True
    assert result.probe == "http2_framing"
    assert "HTTP/2" in result.summary
    assert len(result.findings) == 1
    assert result.findings[0]["alpn_protocol"] == "h2"
    assert seen_calls == [(target_url, session.ca_bundle, session)]


def test_run_builtin_probe_dispatches_grpc_surface(monkeypatch: pytest.MonkeyPatch) -> None:
    target_url = "http://127.0.0.1:8080/"
    seen_calls: list[tuple[str, str]] = []

    def _fake_grpc(
        session: ProbeSession,
        url: str,
        service_method: str,
    ) -> GrpcWebProbeResult:
        _ = session
        seen_calls.append((url, service_method))
        return GrpcWebProbeResult(
            url=f"{url.rstrip('/')}{service_method}",
            service_method=service_method,
            http_status=200,
            content_type="application/grpc-web+proto",
            grpc_status=0,
            grpc_message="",
        )

    monkeypatch.setattr(probe_suite, "probe_grpc_web_service", _fake_grpc)
    session = ProbeSession(target_url)

    result = run_builtin_probe(
        "grpc_surface",
        target_url=target_url,
        state=AgentState(),
        session=session,
    )

    assert result.ok is True
    assert result.probe == "grpc_surface"
    assert len(result.findings) == 1
    assert result.findings[0]["grpc_status"] == 0
    assert seen_calls == [(target_url, "/grpc.health.v1.Health/Check")]


def test_run_builtin_probe_dispatches_websocket_frames(monkeypatch: pytest.MonkeyPatch) -> None:
    target_url = "http://127.0.0.1:8080/"
    captured_urls: list[str] = []
    closed_count = 0

    class _FakeWebSocketClient:
        def __init__(self, url: str, *, session: ProbeSession | None = None) -> None:
            _ = session
            captured_urls.append(url)
            self.ws_url = url.replace("http://", "ws://", 1)
            self.handshake_status: int | None = 101

        def connect(self) -> dict[str, object]:
            return {
                "url": self.ws_url,
                "status": 101,
                "headers": {"upgrade": "websocket", "connection": "Upgrade"},
                "subprotocol": "chat",
            }

        def send_close(self, code: int = 1000, reason: str = "") -> None:
            _ = code, reason

        def close(self) -> None:
            nonlocal closed_count
            closed_count += 1

    monkeypatch.setattr(probe_suite, "ScopedWebSocketClient", _FakeWebSocketClient)
    state = AgentState(surface={"endpoints": [{"url": "ws://127.0.0.1:8080/ws/live"}]})
    session = ProbeSession(target_url)

    result = run_builtin_probe(
        "websocket_frames",
        target_url=target_url,
        state=state,
        session=session,
    )

    assert result.ok is True
    assert result.probe == "websocket_frames"
    assert captured_urls == ["ws://127.0.0.1:8080/ws/live"]
    assert len(result.findings) == 1
    assert result.findings[0]["subprotocol"] == "chat"
    assert closed_count == 1

    class _RejectingWebSocketClient(_FakeWebSocketClient):
        def connect(self) -> dict[str, object]:
            self.handshake_status = 404
            raise WebSocketProtocolError("WebSocket upgrade rejected with HTTP status 404")

    monkeypatch.setattr(probe_suite, "ScopedWebSocketClient", _RejectingWebSocketClient)
    rejected = run_builtin_probe(
        "websocket_frames",
        target_url=target_url,
        state=AgentState(),
        session=session,
    )

    assert rejected.ok is True
    assert rejected.probe == "websocket_frames"
    assert rejected.findings == []
    assert "404" in rejected.summary


def test_run_builtin_probe_dispatches_race_condition_and_respects_no_destructive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target_url = "http://127.0.0.1:8080/"
    session = ProbeSession(target_url)
    seen_requests: list[tuple[str, str]] = []

    def _fake_request(
        method: str,
        url: str,
        *,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout_seconds: float | None = None,
    ) -> _StubResponse:
        _ = data, headers, timeout_seconds
        seen_requests.append((method, url))
        return _StubResponse(status=200, body_bytes=b'{"redeemed":true}')

    monkeypatch.setattr(session, "request", _fake_request)
    state = AgentState(
        surface={
            "request_templates": [
                {
                    "url": "/api/voucher/redeem",
                    "method": "POST",
                    "body": '{"voucher":"ONCE"}',
                }
            ]
        }
    )

    result = run_builtin_probe(
        "race_condition",
        target_url=target_url,
        state=state,
        session=session,
    )

    assert result.ok is True
    assert result.probe == "race_condition"
    assert len(result.findings) == 1
    assert result.findings[0]["kind"] == "race_condition_anomaly"
    assert "multiple_concurrent_successes" in result.findings[0]["anomaly_reasons"]
    assert len(seen_requests) == DEFAULT_RACE_CONCURRENCY
    assert all(
        method == "POST" and url == "http://127.0.0.1:8080/api/voucher/redeem"
        for method, url in seen_requests
    )

    passive_session = ProbeSession(target_url, no_destructive_actions=True)
    blocked = run_builtin_probe(
        "race_condition",
        target_url=target_url,
        state=state,
        session=passive_session,
    )
    assert blocked.ok is False
    assert "no_destructive_actions" in blocked.summary


def test_race_condition_timeout_does_not_hang_and_passes_timeout_to_session() -> None:
    import time

    release = threading.Event()

    def _hanging_request(_worker_id: int) -> tuple[int, bytes]:
        release.wait(timeout=30.0)
        return 200, b"late"

    started = time.monotonic()
    try:
        result = run_race_condition_probe(
            RaceConditionConfig(
                url="http://127.0.0.1:8080/api/redeem",
                concurrency=3,
                timeout_seconds=0.15,
                barrier_timeout_seconds=1.0,
            ),
            request_fn=_hanging_request,
        )
        elapsed = time.monotonic() - started
    finally:
        release.set()

    assert elapsed < 2.0
    assert result.ok is False
    assert all("TimeoutError" in attempt.error for attempt in result.attempts)

    # Verify session.request receives timeout_seconds
    session = _StubSession(
        response_factory=lambda _idx: _StubResponse(status=200, body_bytes=b'{"ok":true}')
    )
    run_race_condition_probe(
        RaceConditionConfig(url=session.target_url, concurrency=2, timeout_seconds=4.5),
        session=session,
    )
    assert session.timeouts == [4.5, 4.5]


def test_race_condition_no_false_positive_on_idempotent_endpoints_and_field_extraction() -> None:
    # Ordinary GET returning 200 across all workers must NOT trigger anomaly
    get_res = run_race_condition_probe(
        RaceConditionConfig(
            url="http://127.0.0.1:8080/api/status",
            method="GET",
            concurrency=4,
        ),
        request_fn=lambda _wid: (200, b'{"status":"healthy"}'),
    )
    assert get_res.ok is True
    assert get_res.anomaly_detected is False

    # Ordinary non-single-use POST returning identical 200 must NOT falsely flag
    post_res = run_race_condition_probe(
        RaceConditionConfig(
            url="http://127.0.0.1:8080/api/search",
            method="POST",
            body='{"q":"shoes"}',
            concurrency=4,
        ),
        request_fn=lambda _wid: (200, b'{"results":[]}'),
    )
    assert post_res.ok is True
    assert post_res.anomaly_detected is False

    # _select_race_target extracts fields/inputs and skips blind POST <target_url> when surface is empty
    session = ProbeSession("http://127.0.0.1:8080/")
    assert probe_suite._select_race_target(session, AgentState()) is None
    empty_probe = run_builtin_probe(
        "race_condition",
        target_url="http://127.0.0.1:8080/",
        state=AgentState(),
        session=session,
    )
    assert empty_probe.ok is True
    assert empty_probe.findings == []
    assert empty_probe.requests == []

    # Prefers mutation template with fields over bare POST endpoint
    state_with_fields = AgentState(
        surface={
            "endpoints": [{"url": "/api/ping", "method": "POST"}],
            "forms": [
                {
                    "action": "/coupons/apply",
                    "method": "POST",
                    "fields": {"code": "SAVE20"},
                }
            ],
        }
    )
    selected = probe_suite._select_race_target(session, state_with_fields)
    assert selected is not None
    sel_url, sel_method, sel_headers, sel_body = selected
    assert sel_url == "http://127.0.0.1:8080/coupons/apply"
    assert sel_method == "POST"
    assert sel_headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert sel_body == "code=SAVE20"
