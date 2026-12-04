from __future__ import annotations

import copy
import io
import json
import socket
import urllib.error
import urllib.request
from dataclasses import replace
from email.message import Message
from typing import TYPE_CHECKING, Self

import pytest
from ravage.model_core.client import (
    MAX_RETRY_AFTER_SECONDS,
    PAID_ROUTE_TRANSIENT_HTTP_MAX_ATTEMPTS,
    ChatMessage,
    ModelClient,
)
from ravage.model_core.providers import (
    ANTHROPIC_EPHEMERAL_CACHE_WRITE_MULTIPLIER,
    ResolvedModelRoute,
    load_model_registry,
    resolve_model_routes,
)

if TYPE_CHECKING:
    from collections.abc import Mapping


class _StubHTTPResponse:
    def __init__(self, payload: Mapping[str, object]) -> None:
        self._body = json.dumps(payload).encode("utf-8")

    def __enter__(self) -> Self:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _traceback: object) -> None:
        return None

    def read(self) -> bytes:
        return self._body


def _anthropic_route(
    *,
    model: str = "claude-sonnet-4-6",
    input_cost: float = 3.0,
    cached_input_cost: float = 0.3,
    output_cost: float = 15.0,
    cache_creation_cost: float | None = None,
) -> ResolvedModelRoute:
    return ResolvedModelRoute(
        requested_tier="mid",
        selected_tier="mid",
        ordinal=1,
        provider="anthropic",
        model=model,
        base_url="https://api.anthropic.com",
        api_key_env="ANTHROPIC_API_KEY",
        missing_env=(),
        reasoning_effort=None,
        max_output_tokens=1024,
        output_token_limit_parameter="max_tokens",  # noqa: S106
        input_cost_per_1m_tokens=input_cost,
        output_cost_per_1m_tokens=output_cost,
        timeout_seconds=10.0,
        max_retries=2,
        cached_input_cost_per_1m_tokens=cached_input_cost,
        api_key_required=True,
        cache_creation_input_cost_per_1m_tokens=cache_creation_cost,
    )


def _http_error(
    status_code: int,
    *,
    body: str = '{"error":{"message":"overloaded"}}',
    retry_after: str | None = None,
    url: str = "https://api.anthropic.com/v1/messages",
) -> urllib.error.HTTPError:
    headers = Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return urllib.error.HTTPError(
        url=url,
        code=status_code,
        msg=f"HTTP {status_code}",
        hdrs=headers,
        fp=io.BytesIO(body.encode("utf-8")),
    )


# ---------------------------------------------------------------------------
# 1. Anthropic prompt caching payload emission & caller non-mutation
# ---------------------------------------------------------------------------


def test_anthropic_emits_ephemeral_cache_control_on_system_and_last_tool_without_mutating_caller(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    captured: list[dict[str, object]] = []

    def fake_urlopen(request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        assert timeout > 0
        assert request.data is not None
        captured.append(json.loads(request.data.decode("utf-8")))
        return _StubHTTPResponse(
            {
                "id": "msg_cache_1",
                "model": "claude-sonnet-4-6",
                "content": [{"type": "text", "text": '{"action":"final"}'}],
                "usage": {
                    "input_tokens": 200,
                    "cache_creation_input_tokens": 1500,
                    "cache_read_input_tokens": 0,
                    "output_tokens": 50,
                },
            }
        )

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)

    caller_tools = [
        {
            "name": "http_request",
            "description": "Send HTTP request",
            "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
        },
        {
            "name": "final",
            "description": "Finish loop",
            "parameters": {"type": "object", "properties": {"summary": {"type": "string"}}},
        },
    ]
    caller_tools_snapshot = copy.deepcopy(caller_tools)

    reply = ModelClient(_anthropic_route()).complete(
        messages=[
            ChatMessage(role="system", content="You are a careful auditor."),
            ChatMessage(role="user", content="Inspect /health"),
        ],
        tools=caller_tools,
        tool_choice="auto",
    )

    # Caller dicts must never be mutated.
    assert caller_tools == caller_tools_snapshot
    assert all("cache_control" not in tool for tool in caller_tools)

    assert len(captured) == 1
    payload = captured[0]
    assert payload["system"] == [
        {
            "type": "text",
            "text": "You are a careful auditor.",
            "cache_control": {"type": "ephemeral"},
        }
    ]
    sent_tools = payload["tools"]
    assert isinstance(sent_tools, list)
    assert len(sent_tools) == 2
    assert "cache_control" not in sent_tools[0]
    assert sent_tools[1]["cache_control"] == {"type": "ephemeral"}

    assert reply.input_tokens == 200
    assert reply.cache_creation_input_tokens == 1500
    assert reply.cached_input_tokens == 0
    assert reply.output_tokens == 50
    assert reply.cost_known is True


def test_anthropic_omits_system_field_when_system_message_is_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    captured: list[dict[str, object]] = []

    def fake_urlopen(request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        del timeout
        assert request.data is not None
        captured.append(json.loads(request.data.decode("utf-8")))
        return _StubHTTPResponse(
            {
                "id": "msg_no_sys",
                "model": "claude-sonnet-4-6",
                "content": [{"type": "text", "text": "ok"}],
                "usage": {"input_tokens": 10, "output_tokens": 5},
            }
        )

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)

    ModelClient(_anthropic_route()).chat([{"role": "user", "content": "hello"}])

    assert "system" not in captured[0]


# ---------------------------------------------------------------------------
# 2. Exact, honest cache-creation & cache-read cost accounting
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tier", "model", "expected_input", "expected_cache_write", "expected_cache_read", "expected_output"),
    [
        ("high", "claude-opus-4-7", 5.0, 6.25, 0.5, 25.0),
        ("mid", "claude-sonnet-4-6", 3.0, 3.75, 0.3, 15.0),
        ("low", "claude-haiku-4-5-20251001", 1.0, 1.25, 0.1, 5.0),
    ],
)
def test_hosted_anthropic_routes_resolve_exact_ephemeral_cache_write_rates(
    tier: str,
    model: str,
    expected_input: float,
    expected_cache_write: float,
    expected_cache_read: float,
    expected_output: float,
) -> None:
    env = {"ANTHROPIC_API_KEY": "sk-ant-test"}
    registry = load_model_registry(env=env)
    route = resolve_model_routes(
        registry,
        profile_name="hosted-anthropic",
        tier=tier,  # type: ignore[arg-type]
        env=env,
    )[0]

    assert route.ready is True
    assert route.model == model
    assert route.input_cost_per_1m_tokens == expected_input
    assert route.cache_creation_input_cost_per_1m_tokens == pytest.approx(expected_cache_write)
    assert route.cache_creation_input_cost_per_1m_tokens == pytest.approx(
        expected_input * ANTHROPIC_EPHEMERAL_CACHE_WRITE_MULTIPLIER
    )
    assert route.cached_input_cost_per_1m_tokens == expected_cache_read
    assert route.output_cost_per_1m_tokens == expected_output


def test_anthropic_exact_cost_accounting_for_input_cache_create_cache_read_and_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")

    def fake_urlopen(_request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        del timeout
        return _StubHTTPResponse(
            {
                "id": "msg_cost_exact",
                "model": "claude-sonnet-4-6",
                "content": [{"type": "text", "text": "done"}],
                "usage": {
                    "input_tokens": 1_000,
                    "cache_creation_input_tokens": 2_000,
                    "cache_creation": {
                        "ephemeral_5m_input_tokens": 2_000,
                        "ephemeral_1h_input_tokens": 0,
                    },
                    "cache_read_input_tokens": 4_000,
                    "output_tokens": 500,
                },
            }
        )

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)

    reply = ModelClient(_anthropic_route(model="claude-sonnet-4-6")).chat(
        [{"role": "user", "content": "price check"}]
    )

    # Sonnet 4.6:
    #   input:        1,000 * $3.00 / 1M = $0.0030
    #   cache_create: 2,000 * $3.75 / 1M = $0.0075 (1.25x base input)
    #   cache_read:   4,000 * $0.30 / 1M = $0.0012 (0.10x base input)
    #   output:         500 * $15.0 / 1M = $0.0075
    #   total:                             $0.0192
    assert reply.input_tokens == 1_000
    assert reply.cache_creation_input_tokens == 2_000
    assert reply.cached_input_tokens == 4_000
    assert reply.output_tokens == 500
    assert reply.cost_known is True
    assert reply.cost_usd == pytest.approx(0.0192)


@pytest.mark.parametrize(
    "usage_override",
    [
        {
            "input_tokens": 100,
            "cache_creation_input_tokens": 500,
            "cache_creation": {
                "ephemeral_5m_input_tokens": 200,
                "ephemeral_1h_input_tokens": 300,
            },
            "output_tokens": 50,
        },
        {
            "input_tokens": 100,
            "cache_creation_input_tokens": 300,
            "cache_creation": {"ephemeral_24h_input_tokens": 300},
            "output_tokens": 50,
        },
        {
            "input_tokens": 100,
            "cache_creation_input_tokens": 500,
            "cache_creation": {"ephemeral_5m_input_tokens": 400},
            "output_tokens": 50,
        },
        {
            "input_tokens": 100,
            "cache_creation_input_tokens": 500,
            "cache_creation": {},
            "output_tokens": 50,
        },
        {
            "input_tokens": 100,
            "cache_creation_input_tokens": 500,
            "cache_creation": {"ephemeral_1h_input_tokens": 0},
            "output_tokens": 50,
        },
        {
            "input_tokens": 100,
            "cache_creation_input_tokens": 500,
            "cache_creation": "unexpected-shape",
            "output_tokens": 50,
        },
    ],
)
def test_anthropic_fails_closed_for_long_ttl_or_unrecognized_cache_creation_tiers(
    monkeypatch: pytest.MonkeyPatch,
    usage_override: dict[str, object],
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")

    def fake_urlopen(_request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        del timeout
        return _StubHTTPResponse(
            {
                "id": "msg_long_ttl",
                "model": "claude-sonnet-4-6",
                "content": [{"type": "text", "text": "done"}],
                "usage": usage_override,
            }
        )

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)

    reply = ModelClient(_anthropic_route(model="claude-sonnet-4-6")).chat(
        [{"role": "user", "content": "long ttl"}]
    )

    assert reply.cost_known is False
    assert reply.cost_usd == 0.0


def test_anthropic_fails_closed_for_unknown_model_without_explicit_cache_creation_rate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")

    def fake_urlopen(_request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        del timeout
        return _StubHTTPResponse(
            {
                "id": "msg_unknown",
                "model": "claude-future-custom",
                "content": [{"type": "text", "text": "done"}],
                "usage": {
                    "input_tokens": 100,
                    "cache_creation_input_tokens": 500,
                    "output_tokens": 50,
                },
            }
        )

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)

    unpriced_route = _anthropic_route(
        model="claude-future-custom",
        input_cost=2.0,
        cached_input_cost=0.2,
        output_cost=10.0,
        cache_creation_cost=None,
    )
    reply_unpriced = ModelClient(unpriced_route).chat([{"role": "user", "content": "test"}])
    assert reply_unpriced.cost_known is False
    assert reply_unpriced.cost_usd == 0.0

    explicit_route = replace(unpriced_route, cache_creation_input_cost_per_1m_tokens=2.5)
    reply_priced = ModelClient(explicit_route).chat([{"role": "user", "content": "test"}])
    # 100*2.0 + 500*2.5 + 50*10.0 = 200 + 1250 + 500 = 1950 / 1M = 0.00195
    assert reply_priced.cost_known is True
    assert reply_priced.cost_usd == pytest.approx(0.00195)


# ---------------------------------------------------------------------------
# 3. Safe bounded retries on paid routes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status_code", [429, 502, 503, 529])
def test_paid_route_retries_safe_pre_generation_http_errors_up_to_three_attempts(
    monkeypatch: pytest.MonkeyPatch,
    status_code: int,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    sleeps: list[float] = []
    monkeypatch.setattr("ravage.model_core.client.time.sleep", sleeps.append)

    attempts = 0

    def fake_urlopen(_request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        nonlocal attempts
        del timeout
        attempts += 1
        if attempts < PAID_ROUTE_TRANSIENT_HTTP_MAX_ATTEMPTS:
            raise _http_error(status_code)
        return _StubHTTPResponse(
            {
                "id": "msg_recovered",
                "model": "claude-sonnet-4-6",
                "content": [{"type": "text", "text": "recovered"}],
                "usage": {"input_tokens": 10, "output_tokens": 5},
            }
        )

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)

    reply = ModelClient(_anthropic_route()).chat([{"role": "user", "content": "retry me"}])

    assert reply.content == "recovered"
    assert attempts == 3
    assert sleeps == [1.0, 2.0]


def test_paid_route_honors_and_caps_retry_after_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    sleeps: list[float] = []
    monkeypatch.setattr("ravage.model_core.client.time.sleep", sleeps.append)

    errors = [
        _http_error(429, retry_after="2.5"),
        _http_error(529, retry_after="120"),
    ]
    attempts = 0

    def fake_urlopen(_request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        nonlocal attempts
        del timeout
        attempts += 1
        if errors:
            raise errors.pop(0)
        return _StubHTTPResponse(
            {
                "id": "msg_retry_after",
                "model": "claude-sonnet-4-6",
                "content": [{"type": "text", "text": "ok"}],
                "usage": {"input_tokens": 10, "output_tokens": 5},
            }
        )

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)

    reply = ModelClient(_anthropic_route()).chat([{"role": "user", "content": "retry after"}])

    assert reply.content == "ok"
    assert attempts == 3
    assert sleeps == [2.5, MAX_RETRY_AFTER_SECONDS]


def test_paid_route_negative_numeric_retry_after_falls_back_to_backoff_and_past_http_date_clamps_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    sleeps: list[float] = []
    monkeypatch.setattr("ravage.model_core.client.time.sleep", sleeps.append)

    errors = [
        _http_error(429, retry_after="-5"),
        _http_error(503, retry_after="Wed, 21 Oct 2015 07:28:00 GMT"),
    ]
    attempts = 0

    def fake_urlopen(_request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        nonlocal attempts
        del timeout
        attempts += 1
        if errors:
            raise errors.pop(0)
        return _StubHTTPResponse(
            {
                "id": "msg_retry_after_edge",
                "model": "claude-sonnet-4-6",
                "content": [{"type": "text", "text": "ok"}],
                "usage": {"input_tokens": 10, "output_tokens": 5},
            }
        )

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)

    reply = ModelClient(_anthropic_route()).chat([{"role": "user", "content": "retry edge"}])

    assert reply.content == "ok"
    assert attempts == 3
    # Attempt 1 negative numeric "-5" -> fallback exponential backoff (1.0s).
    # Attempt 2 past HTTP-date -> clamped to 0.0s.
    assert sleeps == [1.0, 0.0]


def test_paid_route_exhausts_at_three_attempts_for_persistent_503(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    sleeps: list[float] = []
    monkeypatch.setattr("ravage.model_core.client.time.sleep", sleeps.append)

    attempts = 0

    def fake_urlopen(_request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        nonlocal attempts
        del timeout
        attempts += 1
        raise _http_error(503)

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)

    with pytest.raises(RuntimeError, match="model route failed: model HTTP 503"):
        ModelClient(_anthropic_route()).chat([{"role": "user", "content": "always 503"}])

    assert attempts == 3
    assert sleeps == [1.0, 2.0]


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: TimeoutError("read timed out"),
        lambda: socket.timeout("socket read timed out"),
        lambda: urllib.error.URLError("connection reset mid-stream"),
        lambda: _http_error(500, body='{"error":"internal"}'),
        lambda: _http_error(504, body='{"error":"gateway timeout"}'),
        lambda: _http_error(400, body='{"error":"bad request"}'),
    ],
)
def test_paid_route_never_retries_ambiguous_timeouts_or_non_retryable_errors(
    monkeypatch: pytest.MonkeyPatch,
    exc_factory,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    sleeps: list[float] = []
    monkeypatch.setattr("ravage.model_core.client.time.sleep", sleeps.append)

    attempts = 0

    def fake_urlopen(_request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        nonlocal attempts
        del timeout
        attempts += 1
        raise exc_factory()

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)

    with pytest.raises(RuntimeError, match="model route failed"):
        ModelClient(_anthropic_route()).chat([{"role": "user", "content": "fail closed"}])

    assert attempts == 1
    assert sleeps == []


def test_paid_route_stops_immediately_if_timeout_occurs_after_earlier_429_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    sleeps: list[float] = []
    monkeypatch.setattr("ravage.model_core.client.time.sleep", sleeps.append)

    attempts = 0

    def fake_urlopen(_request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        nonlocal attempts
        del timeout
        attempts += 1
        if attempts == 1:
            raise _http_error(429)
        raise TimeoutError("ambiguous read timeout on retry")

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)

    with pytest.raises(RuntimeError, match="ambiguous read timeout on retry"):
        ModelClient(_anthropic_route()).chat([{"role": "user", "content": "429 then timeout"}])

    assert attempts == 2
    assert sleeps == [1.0]
