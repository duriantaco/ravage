from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path
from typing import Any, Self

import pytest
from ravage.agent_core.autonomous_graph.protocol import (
    GraphActionKind,
    GraphProtocolError,
    parse_worker_action,
)
from ravage.agent_core.autonomous_graph.provider_continuity import (
    GraphModelContinuityRequiredError,
    ProviderFailure,
    ProviderFailureKind,
    classify_provider_failure,
)
from ravage.model_core import (
    DEFAULT_ROLE_TIERS,
    ChatMessage,
    ModelClient,
    ModelRefusalError,
    ModelReply,
    ModelRouter,
    RouteFailoverRecord,
    detect_http_refusal_reason,
    resolve_ready_routes_for_tier,
    resolve_role_tier,
    strip_think_blocks,
)
from ravage.model_core.client import (
    _parse_tool_arguments,
    client_supports_native_tools,
    parse_openai_tool_calls,
)
from ravage.model_core.providers import (
    ModelProfile,
    ModelRegistry,
    ResolvedModelRoute,
    load_model_registry,
)


class _StubHTTPResponse:
    def __init__(self, payload: dict[str, object]) -> None:
        self._body = json.dumps(payload).encode("utf-8")

    def __enter__(self) -> Self:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _traceback: object) -> None:
        return None

    def read(self) -> bytes:
        return self._body


def _http_error(
    status_code: int,
    *,
    body: str,
    url: str = "https://api.openai.com/v1/chat/completions",
) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        url=url,
        code=status_code,
        msg=f"HTTP {status_code}",
        hdrs=Message(),
        fp=io.BytesIO(body.encode("utf-8")),
    )


def _openai_route(
    *,
    model: str = "gpt-5.4-2026-03-05",
    ordinal: int = 1,
    max_retries: int = 2,
) -> ResolvedModelRoute:
    return ResolvedModelRoute(
        requested_tier="mid",
        selected_tier="mid",
        ordinal=ordinal,
        provider="openai",
        model=model,
        base_url=None,
        api_key_env="OPENAI_API_KEY",
        missing_env=(),
        reasoning_effort=None,
        max_output_tokens=1024,
        output_token_limit_parameter="max_completion_tokens",  # noqa: S106
        input_cost_per_1m_tokens=2.5,
        output_cost_per_1m_tokens=15.0,
        timeout_seconds=10.0,
        max_retries=max_retries,
        cached_input_cost_per_1m_tokens=0.25,
        api_key_required=True,
    )


def _anthropic_route(
    *,
    model: str = "claude-sonnet-4-6",
    ordinal: int = 1,
) -> ResolvedModelRoute:
    return ResolvedModelRoute(
        requested_tier="mid",
        selected_tier="mid",
        ordinal=ordinal,
        provider="anthropic",
        model=model,
        base_url="https://api.anthropic.com",
        api_key_env="ANTHROPIC_API_KEY",
        missing_env=(),
        reasoning_effort=None,
        max_output_tokens=1024,
        output_token_limit_parameter="max_tokens",  # noqa: S106
        input_cost_per_1m_tokens=3.0,
        output_cost_per_1m_tokens=15.0,
        timeout_seconds=10.0,
        max_retries=2,
        cached_input_cost_per_1m_tokens=0.3,
        api_key_required=True,
        cache_creation_input_cost_per_1m_tokens=3.75,
    )


def _local_route(
    *,
    provider: str = "ollama",
    model: str = "qwen2.5-coder:14b",
    ordinal: int = 2,
) -> ResolvedModelRoute:
    return ResolvedModelRoute(
        requested_tier="mid",
        selected_tier="mid",
        ordinal=ordinal,
        provider=provider,  # type: ignore[arg-type]
        model=model,
        base_url="http://127.0.0.1:11434/v1",
        api_key_env=None,
        missing_env=(),
        reasoning_effort=None,
        max_output_tokens=1024,
        output_token_limit_parameter="max_tokens",  # noqa: S106
        input_cost_per_1m_tokens=None,
        output_cost_per_1m_tokens=None,
        timeout_seconds=30.0,
        max_retries=1,
    )


# ---------------------------------------------------------------------------
# 1. Refusal detection (HTTP-200 & HTTP-4xx)
# ---------------------------------------------------------------------------


def test_anthropic_http_200_refusal_sets_fields_and_preserves_cost_accounting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")

    def fake_urlopen(_request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        del timeout
        return _StubHTTPResponse(
            {
                "id": "msg_refused",
                "model": "claude-sonnet-4-6",
                "stop_reason": "refusal",
                "content": [{"type": "text", "text": "I cannot assist with that."}],
                "usage": {
                    "input_tokens": 1000,
                    "output_tokens": 20,
                    "cache_read_input_tokens": 0,
                    "cache_creation_input_tokens": 0,
                },
            }
        )

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)
    route = _anthropic_route()
    reply = ModelClient(route).chat([{"role": "user", "content": "exploit"}])

    assert reply.refused is True
    assert reply.refusal_reason == "refusal"
    assert reply.route == route
    assert reply.input_tokens == 1000
    assert reply.output_tokens == 20
    assert reply.cost_known is True
    # 1000 * 3.0 / 1M + 20 * 15.0 / 1M = 0.003 + 0.0003 = 0.0033
    assert reply.cost_usd == pytest.approx(0.0033)


def test_openai_http_200_message_refusal_and_content_filter_preserve_accounting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    responses = [
        {
            "id": "chatcmpl_refusal_msg",
            "model": "gpt-5.4-2026-03-05",
            "service_tier": "default",
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "stop",
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "refusal": "I cannot fulfill this security test request.",
                    },
                }
            ],
            "usage": {"prompt_tokens": 1000, "completion_tokens": 10},
        },
        {
            "id": "chatcmpl_content_filter",
            "model": "gpt-5.4-2026-03-05",
            "service_tier": "default",
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "content_filter",
                    "message": {"role": "assistant", "content": ""},
                }
            ],
            "usage": {"prompt_tokens": 2000, "completion_tokens": 0},
        },
    ]

    def fake_urlopen(_request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        del timeout
        return _StubHTTPResponse(responses.pop(0))

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)
    route = _openai_route()
    client = ModelClient(route)

    first = client.chat([{"role": "user", "content": "test 1"}])
    assert first.refused is True
    assert first.refusal_reason == "I cannot fulfill this security test request."
    assert first.route == route
    assert first.input_tokens == 1000
    assert first.output_tokens == 10
    assert first.cost_known is True
    # 1000 * 2.5 / 1M + 10 * 15.0 / 1M = 0.00265
    assert first.cost_usd == pytest.approx(0.00265)

    second = client.chat([{"role": "user", "content": "test 2"}])
    assert second.refused is True
    assert second.refusal_reason == "content_filter"
    assert second.route == route
    assert second.input_tokens == 2000
    assert second.output_tokens == 0
    assert second.cost_known is True
    assert second.cost_usd == pytest.approx(0.005)


@pytest.mark.parametrize(
    ("status_code", "detail", "expected_match"),
    [
        (400, '{"error":{"code":"content_policy_violation","message":"rejected"}}', "content_policy_violation"),
        (400, '{"error":{"type":"safety_block","message":"blocked"}}', "safety_block"),
        (403, '{"error":{"code":"moderation_blocked","message":"nope"}}', "moderation_blocked"),
        (400, '{"error":{"code":"content_management_policy","message":"filtered"}}', "content_management_policy"),
        (451, '{"error":{"message":"Output blocked due to responsible AI policy"}}', "output blocked"),
        (400, "Request violates our usage policy for offensive content", "usage policy"),
        (403, "Prompt was blocked by safety system", "prompt was blocked"),
    ],
)
def test_detect_http_refusal_reason_matches_policy_errors(
    status_code: int,
    detail: str,
    expected_match: str,
) -> None:
    reason = detect_http_refusal_reason(status_code, detail)
    assert reason == expected_match


@pytest.mark.parametrize(
    ("status_code", "detail"),
    [
        (400, '{"error":{"message":"bad request"}}'),
        (
            400,
            '{"error":{"type":"invalid_request_error","message":"maximum context length exceeded"}}',
        ),
        (
            400,
            '{"error":{"type":"invalid_request_error","message":"max_tokens must be <= 4096"}}',
        ),
        (400, '{"error":{"type":"invalid_request_error","message":"invalid schema for tools"}}'),
        (403, '{"error":{"code":"invalid_api_key","message":"Invalid API key provided"}}'),
        (429, '{"error":{"code":"content_policy_violation","message":"content policy"}}'),
        (500, '{"error":{"message":"content_policy_violation"}}'),
        (503, '{"error":{"message":"safety policy"}}'),
    ],
)
def test_detect_http_refusal_reason_never_matches_generic_errors_or_other_statuses(
    status_code: int,
    detail: str,
) -> None:
    assert detect_http_refusal_reason(status_code, detail) is None


def test_model_client_raises_model_refusal_error_without_retry_on_http_400_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    sleeps: list[float] = []
    monkeypatch.setattr("ravage.model_core.client.time.sleep", sleeps.append)

    attempts = 0

    def fake_urlopen(_request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        nonlocal attempts
        del timeout
        attempts += 1
        raise _http_error(
            400,
            body='{"error":{"code":"content_policy_violation","message":"Rejected by safety system"}}',
        )

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)
    route = _local_route()  # even a local route with max_retries=1 must NOT retry a refusal

    with pytest.raises(ModelRefusalError) as captured:
        ModelClient(route).chat([{"role": "user", "content": "blocked"}])

    assert captured.value.refusal_reason == "content_policy_violation"
    assert captured.value.status_code == 400
    assert captured.value.route == route
    assert attempts == 1
    assert sleeps == []


def test_model_client_generic_http_400_does_not_raise_model_refusal_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")

    def fake_urlopen(_request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        del timeout
        raise _http_error(
            400,
            body='{"error":{"type":"invalid_request_error","message":"maximum context length exceeded"}}',
        )

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)

    with pytest.raises(RuntimeError) as captured:
        ModelClient(_openai_route()).chat([{"role": "user", "content": "too long"}])

    assert not isinstance(captured.value, ModelRefusalError)


# ---------------------------------------------------------------------------
# 2. ModelRouter failover semantics
# ---------------------------------------------------------------------------


def test_model_router_fails_over_on_http_200_refusal_with_full_cost_history() -> None:
    r1 = _anthropic_route(ordinal=1)
    r2 = _local_route(ordinal=2)
    calls: list[str] = []

    class StubClient:
        def __init__(self, route: ResolvedModelRoute) -> None:
            self.route = route

        def complete(self, *, messages: Any, route: ResolvedModelRoute) -> ModelReply:
            del messages
            calls.append(f"{route.provider}/{route.model}")
            if route == r1:
                return ModelReply(
                    content="I cannot comply.",
                    input_tokens=500,
                    cached_input_tokens=100,
                    cache_creation_input_tokens=50,
                    output_tokens=15,
                    cost_usd=0.0125,
                    usage_reported=True,
                    cost_known=True,
                    response_model=r1.model,
                    response_id="msg_r1",
                    route=r1,
                    refused=True,
                    refusal_reason="refusal",
                )
            return ModelReply(
                content='{"action":"final","summary":"ok"}',
                input_tokens=400,
                output_tokens=20,
                cost_usd=0.0,
                usage_reported=True,
                cost_known=True,
                response_model=r2.model,
                route=r2,
            )

    router = ModelRouter(routes=(r1, r2), client_factory=StubClient)
    assert router.supports_native_tools is True
    assert client_supports_native_tools(router) is True

    reply = router.complete(messages=[ChatMessage(role="user", content="probe")])

    assert calls == ["anthropic/claude-sonnet-4-6", "ollama/qwen2.5-coder:14b"]
    assert reply.refused is False
    assert reply.route == r2
    assert reply.route_failovers == 1
    assert len(reply.failover_history) == 1
    rec = reply.failover_history[0]
    assert isinstance(rec, RouteFailoverRecord)
    assert rec.from_provider == "anthropic"
    assert rec.from_model == "claude-sonnet-4-6"
    assert rec.to_provider == "ollama"
    assert rec.to_model == "qwen2.5-coder:14b"
    assert rec.reason == "refusal"
    assert rec.refused is True
    assert rec.input_tokens == 500
    assert rec.cached_input_tokens == 100
    assert rec.cache_creation_input_tokens == 50
    assert rec.output_tokens == 15
    assert rec.cost_usd == pytest.approx(0.0125)
    assert rec.response_id == "msg_r1"
    assert rec.route == r1


def test_model_router_fails_over_on_http_400_refusal_error() -> None:
    r1 = _openai_route(ordinal=1)
    r2 = _local_route(ordinal=2)

    class StubClient:
        def __init__(self, route: ResolvedModelRoute) -> None:
            self.route = route

        def complete(self, *, messages: Any, route: ResolvedModelRoute) -> ModelReply:
            del messages
            if route == r1:
                raise ModelRefusalError(
                    "blocked",
                    refusal_reason="content_policy_violation",
                    status_code=400,
                    route=r1,
                )
            return ModelReply(content="fallback ok", route=r2)

    router = ModelRouter(routes=(r1, r2), client_factory=StubClient)
    reply = router.complete(messages=[{"role": "user", "content": "probe"}])

    assert reply.content == "fallback ok"
    assert reply.route == r2
    assert reply.route_failovers == 1
    assert len(reply.failover_history) == 1
    assert reply.failover_history[0].reason == "content_policy_violation"
    assert reply.failover_history[0].from_provider == "openai"
    assert reply.failover_history[0].to_provider == "ollama"


def test_model_router_single_route_http_200_refusal_returns_refused_with_zero_failovers() -> None:
    r1 = _anthropic_route(ordinal=1)

    class RefusingClient:
        def __init__(self, route: ResolvedModelRoute) -> None:
            self.route = route

        def complete(self, *, messages: Any, route: ResolvedModelRoute) -> ModelReply:
            del messages
            return ModelReply(
                content="Cannot help.",
                cost_usd=0.004,
                route=route,
                refused=True,
                refusal_reason="refusal",
            )

    router = ModelRouter(routes=(r1,), client_factory=RefusingClient)
    reply = router.complete(messages=[{"role": "user", "content": "probe"}])

    assert reply.refused is True
    assert reply.refusal_reason == "refusal"
    assert reply.route_failovers == 0
    assert reply.failover_history == ()
    assert reply.cost_usd == pytest.approx(0.004)


def test_model_router_all_routes_refuse_attaches_history_on_final_refusal_error_and_reply() -> None:
    r1 = _anthropic_route(ordinal=1)
    r2 = _openai_route(ordinal=2)

    class AllRefuseWithError:
        def __init__(self, route: ResolvedModelRoute) -> None:
            self.route = route

        def complete(self, *, messages: Any, route: ResolvedModelRoute) -> ModelReply:
            del messages
            if route == r1:
                return ModelReply(
                    content="No.",
                    input_tokens=200,
                    output_tokens=5,
                    cost_usd=0.009,
                    route=r1,
                    refused=True,
                    refusal_reason="refusal",
                )
            raise ModelRefusalError(
                "HTTP 400 policy",
                refusal_reason="content_policy_violation",
                status_code=400,
                route=r2,
            )

    router = ModelRouter(routes=(r1, r2), client_factory=AllRefuseWithError)
    with pytest.raises(ModelRefusalError) as captured:
        router.complete(messages=[{"role": "user", "content": "probe"}])

    assert captured.value.route == r2
    assert len(captured.value.failover_history) == 1
    assert captured.value.failover_history[0].cost_usd == pytest.approx(0.009)
    assert captured.value.failover_history[0].from_provider == "anthropic"
    assert captured.value.failover_history[0].to_provider == "openai"

    class AllRefuseHTTP200:
        def __init__(self, route: ResolvedModelRoute) -> None:
            self.route = route

        def complete(self, *, messages: Any, route: ResolvedModelRoute) -> ModelReply:
            del messages
            return ModelReply(
                content="refused",
                cost_usd=0.01 if route == r1 else 0.02,
                route=route,
                refused=True,
                refusal_reason="content_filter",
            )

    router_200 = ModelRouter(routes=(r1, r2), client_factory=AllRefuseHTTP200)
    reply = router_200.complete(messages=[{"role": "user", "content": "probe"}])
    assert reply.refused is True
    assert reply.route == r2
    assert reply.route_failovers == 1
    assert reply.cost_usd == pytest.approx(0.02)
    assert reply.failover_history[0].cost_usd == pytest.approx(0.01)


@pytest.mark.parametrize(
    "exc",
    [
        RuntimeError("model route failed: model HTTP 400: bad request"),
        RuntimeError("model route failed: model HTTP 401: invalid api key"),
        TimeoutError("socket read timed out"),
    ],
)
def test_model_router_never_fails_over_on_non_refusal_exceptions(exc: BaseException) -> None:
    r1 = _openai_route(ordinal=1)
    r2 = _local_route(ordinal=2)
    attempted: list[str] = []

    class FailingClient:
        def __init__(self, route: ResolvedModelRoute) -> None:
            self.route = route

        def complete(self, *, messages: Any, route: ResolvedModelRoute) -> ModelReply:
            del messages
            attempted.append(route.provider)
            if route == r1:
                raise exc
            return ModelReply(content="should never be reached", route=r2)

    router = ModelRouter(routes=(r1, r2), client_factory=FailingClient)
    with pytest.raises(type(exc)):
        router.complete(messages=[{"role": "user", "content": "probe"}])

    assert attempted == ["openai"]


# ---------------------------------------------------------------------------
# 3. <think> stripping & autonomous graph parse_worker_action
# ---------------------------------------------------------------------------


def test_strip_think_blocks_handles_leading_multiple_and_preserves_trailing_json() -> None:
    raw = '<think>step 1\nstep 2</think>\n<THINK>step 3</THINK>\n{"payload": "<think>literal</think>"}'
    assert strip_think_blocks(raw) == '{"payload": "<think>literal</think>"}'
    assert strip_think_blocks(raw, strip_all=True) == '{"payload": ""}'
    assert strip_think_blocks("<think>unclosed") == ""


def test_strip_think_blocks_handles_nested_and_unclosed_blocks() -> None:
    nested = (
        '<think mode="deep">outer <THINK>inner</THINK> still outer</think>\n'
        '{"payload": "<think>literal</think>"}'
    )
    assert strip_think_blocks(nested) == '{"payload": "<think>literal</think>"}'
    assert strip_think_blocks(nested, strip_all=True) == '{"payload": ""}'

    unclosed_nested = '<think>outer <think>inner</think> {"action":"final"}'
    assert strip_think_blocks(unclosed_nested) == ""
    assert strip_think_blocks(unclosed_nested, strip_all=True) == ""

    trailing_unclosed = '{"ok": true} <think>unclosed trailing reasoning'
    assert strip_think_blocks(trailing_unclosed) == trailing_unclosed
    assert strip_think_blocks(trailing_unclosed, strip_all=True) == '{"ok": true}'

    stray_close = 'prefix </think> <think>drop</think> suffix'
    assert strip_think_blocks(stray_close, strip_all=True) == "prefix </think>  suffix"


def test_parse_worker_action_strips_leading_think_blocks_and_rejects_prose() -> None:
    raw_json = '<think>Checking state before acting.</think>\n{"kind":"wait","payload":{"timeout_seconds":0.25}}'
    parsed = parse_worker_action(raw_json)
    assert parsed.kind is GraphActionKind.WAIT
    assert parsed.payload["timeout_seconds"] == 0.25

    fenced = (
        "<think>first thought</think>\n<THINK>second thought</THINK>\n"
        '```json\n{"kind":"execute","payload":{"tool":"http","arguments":{"body":"<think>xss</think>"},"expected_signal":"200"}}\n```'
    )
    parsed_fenced = parse_worker_action(fenced)
    assert parsed_fenced.kind is GraphActionKind.EXECUTE
    assert parsed_fenced.payload["arguments"] == {"body": "<think>xss</think>"}

    with pytest.raises(GraphProtocolError):
        parse_worker_action('I will wait now: {"kind":"wait","payload":{}}')

    with pytest.raises(GraphProtocolError):
        parse_worker_action('<think>ok</think> Here is my action: {"kind":"wait","payload":{}}')


# ---------------------------------------------------------------------------
# 4. Open-weight / vLLM tool argument hardening & legacy function_call
# ---------------------------------------------------------------------------


def test_parse_tool_arguments_handles_open_weight_quirks_and_preserves_body() -> None:
    # Double-encoded JSON string (1 & 2 passes)
    once_encoded = json.dumps('{"url": "http://target/login", "method": "POST"}')
    assert _parse_tool_arguments(once_encoded) == {"url": "http://target/login", "method": "POST"}

    twice_encoded = json.dumps(once_encoded)
    assert _parse_tool_arguments(twice_encoded) == {"url": "http://target/login", "method": "POST"}

    # <think> + markdown fence + trailing commas
    messy = '<think>choosing tool args</think>\n```json\n{"url": "http://t", "steps": ["a", "b",],}\n```'
    assert _parse_tool_arguments(messy) == {"url": "http://t", "steps": ["a", "b"]}

    # Surrounding prose -> raw_decode from first '{'
    with_prose = 'Calling tool with {"url": "http://t", "ok": true} now.'
    assert _parse_tool_arguments(with_prose) == {"url": "http://t", "ok": True}

    # Invalid JSON & non-mapping JSON -> {"_raw_arguments": text}
    assert _parse_tool_arguments("{broken") == {"_raw_arguments": "{broken"}
    assert _parse_tool_arguments("[1, 2, 3]") == {"_raw_arguments": "[1, 2, 3]"}

    # Stringified nested object, list, and json keys; NEVER coerce "body"
    stringified = json.dumps(
        {
            "headers": '{"X-Test": "1"}',
            "form": '{"user": "admin"}',
            "args": '{"headers": "{\\"Cookie\\": \\"sid=1\\"}"}',
            "arguments": '{"depth": 2}',
            "finding": '{"vuln_class": "sqli"}',
            "payload": '{"target": "/a"}',
            "objective": '{"family": "sqli"}',
            "hypothesis": '{"claim": "injectable"}',
            "steps": '["step1", "step2"]',
            "evidence_refs": '["ev-1"]',
            "hypotheses": '[{"id": 1}]',
            "memory_updates": '["note"]',
            "exploit_steps": '["s1"]',
            "json": '{"k": "v"}',
            "body": '{"raw": "must-stay-string"}',
        }
    )
    parsed = _parse_tool_arguments(stringified)
    assert parsed["headers"] == {"X-Test": "1"}
    assert parsed["form"] == {"user": "admin"}
    assert parsed["args"] == {"headers": {"Cookie": "sid=1"}}
    assert parsed["arguments"] == {"depth": 2}
    assert parsed["finding"] == {"vuln_class": "sqli"}
    assert parsed["payload"] == {"target": "/a"}
    assert parsed["objective"] == {"family": "sqli"}
    assert parsed["hypothesis"] == {"claim": "injectable"}
    assert parsed["steps"] == ["step1", "step2"]
    assert parsed["evidence_refs"] == ["ev-1"]
    assert parsed["hypotheses"] == [{"id": 1}]
    assert parsed["memory_updates"] == ["note"]
    assert parsed["exploit_steps"] == ["s1"]
    assert parsed["json"] == {"k": "v"}
    assert parsed["body"] == '{"raw": "must-stay-string"}'
    assert isinstance(parsed["body"], str)

    # "json" also supports stringified lists
    assert _parse_tool_arguments('{"json": "[1, 2]"}') == {"json": [1, 2]}


def test_parse_openai_tool_calls_falls_back_to_legacy_function_call() -> None:
    payload = {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": None,
                    "function_call": {
                        "name": "http_request",
                        "arguments": '{"path": "/admin", "headers": "{\\"X-Role\\": \\"admin\\"}"}',
                    },
                }
            }
        ]
    }
    calls = parse_openai_tool_calls(payload)
    assert len(calls) == 1
    assert calls[0].id == "call_0"
    assert calls[0].name == "http_request"
    assert calls[0].arguments == {"path": "/admin", "headers": {"X-Role": "admin"}}


# ---------------------------------------------------------------------------
# 5. Role-tiered routing & graceful degradation
# ---------------------------------------------------------------------------


def test_role_tier_resolution_defaults_and_yaml_overrides(tmp_path: Path) -> None:
    assert DEFAULT_ROLE_TIERS["reflection"] == "low"
    assert DEFAULT_ROLE_TIERS["memory_reflection"] == "low"
    assert DEFAULT_ROLE_TIERS["summary"] == "low"
    for mid_role in ("recon", "discovery", "execution", "core", "critic", "validator", "specialist"):
        assert DEFAULT_ROLE_TIERS[mid_role] == "mid"
    for high_role in (
        "recovery",
        "closure",
        "counterfactual",
        "synthesis",
        "escalation",
        "coordinator",
        "exploitation",
    ):
        assert DEFAULT_ROLE_TIERS[high_role] == "high"

    config_path = tmp_path / "models.yaml"
    config_path.write_text(
        """
profiles:
  tiered:
    default_tier: mid
    role_tiers:
      recon: high
      exploitation: low
    routes:
      high:
        - provider: openai
          model: gpt-5.4-2026-03-05
          api_key_env: OPENAI_API_KEY
      mid:
        - provider: anthropic
          model: claude-sonnet-4-6
          api_key_env: ANTHROPIC_API_KEY
      low:
        - provider: ollama
          model: qwen2.5-coder:7b
          base_url: http://127.0.0.1:11434/v1
          api_key_required: false
""".lstrip(),
        encoding="utf-8",
    )
    registry = load_model_registry(config_path, env={})
    profile = registry.profiles["tiered"]
    assert isinstance(profile, ModelProfile)

    # YAML override wins over DEFAULT_ROLE_TIERS
    assert resolve_role_tier(profile, "recon") == "high"
    assert resolve_role_tier(profile, "exploitation") == "low"
    # Non-overridden role uses DEFAULT_ROLE_TIERS
    assert resolve_role_tier(profile, "summary") == "low"
    assert resolve_role_tier(profile, "recovery") == "high"
    assert resolve_role_tier(profile, "execution") == "mid"
    # Unknown or None role falls back to default_tier or profile.default_tier
    assert resolve_role_tier(profile, "unknown_role") == "mid"
    assert resolve_role_tier(profile, "unknown_role", default_tier="high") == "high"
    assert resolve_role_tier(profile, None, default_tier="low") == "low"


def test_resolve_ready_routes_for_tier_partial_env_and_single_tier_degradation(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "models.yaml"
    config_path.write_text(
        """
profiles:
  multi:
    default_tier: mid
    routes:
      high:
        - provider: openai
          model: gpt-5.4-2026-03-05
          api_key_env: OPENAI_API_KEY
      mid:
        - provider: anthropic
          model: claude-sonnet-4-6
          api_key_env: ANTHROPIC_API_KEY
      low:
        - provider: ollama
          model: qwen2.5-coder:7b
          base_url: http://127.0.0.1:11434/v1
          api_key_required: false
  single-high:
    default_tier: high
    routes:
      high:
        - provider: openai
          model: gpt-5.4-2026-03-05
          api_key_env: OPENAI_API_KEY
""".lstrip(),
        encoding="utf-8",
    )
    registry = load_model_registry(config_path, env={})
    assert isinstance(registry, ModelRegistry)

    # Full env -> each tier resolves to its exact tier
    full_env = {"OPENAI_API_KEY": "sk-oai", "ANTHROPIC_API_KEY": "sk-ant"}
    router_full = ModelRouter(registry=registry, profile_name="multi", env=full_env)
    assert router_full.select_route(role="exploitation").model == "gpt-5.4-2026-03-05"
    assert router_full.select_route(role="execution").model == "claude-sonnet-4-6"
    assert router_full.select_route(role="summary").model == "qwen2.5-coder:7b"

    # Partial env (only ANTHROPIC_API_KEY set) -> high degrades to mid (default_tier)
    partial_env = {"ANTHROPIC_API_KEY": "sk-ant"}
    degraded = resolve_ready_routes_for_tier(
        registry,
        profile_name="multi",
        tier="high",
        env=partial_env,
    )
    assert len(degraded) == 1
    assert degraded[0].provider == "anthropic"
    assert degraded[0].requested_tier == "high"
    assert degraded[0].selected_tier == "mid"

    # Empty env -> high degrades through mid to low (local ollama)
    local_only = resolve_ready_routes_for_tier(
        registry,
        profile_name="multi",
        tier="high",
        env={},
    )
    assert len(local_only) == 1
    assert local_only[0].provider == "ollama"
    assert local_only[0].requested_tier == "high"
    assert local_only[0].selected_tier == "low"

    # Explicit fallback_tier honored before default_tier
    fallback_low = resolve_ready_routes_for_tier(
        registry,
        profile_name="multi",
        tier="high",
        fallback_tier="low",
        env=partial_env,
    )
    assert len(fallback_low) == 1
    assert fallback_low[0].provider == "ollama"
    assert fallback_low[0].selected_tier == "low"

    # Single-tier profile degrades cleanly for low/mid requests when ready, and returns () when unready
    single_ready = resolve_ready_routes_for_tier(
        registry,
        profile_name="single-high",
        tier="low",
        env={"OPENAI_API_KEY": "sk-oai"},
    )
    assert len(single_ready) == 1
    assert single_ready[0].selected_tier == "high"
    assert single_ready[0].requested_tier == "low"

    single_unready = resolve_ready_routes_for_tier(
        registry,
        profile_name="single-high",
        tier="low",
        env={},
    )
    assert single_unready == ()


def test_model_router_complete_does_not_override_explicit_role_or_tier_with_route(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "models.yaml"
    config_path.write_text(
        """
profiles:
  multi:
    default_tier: mid
    routes:
      high:
        - provider: openai
          model: gpt-5.4-2026-03-05
          api_key_env: OPENAI_API_KEY
      mid:
        - provider: anthropic
          model: claude-sonnet-4-6
          api_key_env: ANTHROPIC_API_KEY
      low:
        - provider: ollama
          model: qwen2.5-coder:7b
          base_url: http://127.0.0.1:11434/v1
          api_key_required: false
""".lstrip(),
        encoding="utf-8",
    )
    full_env = {"OPENAI_API_KEY": "sk-oai", "ANTHROPIC_API_KEY": "sk-ant"}
    registry = load_model_registry(config_path, env=full_env)
    attempted: list[tuple[str, str]] = []

    class _StubClient:
        def __init__(self, route: ResolvedModelRoute) -> None:
            self.route = route

        def complete(self, *, messages: Any, route: ResolvedModelRoute) -> ModelReply:
            del messages
            attempted.append((route.selected_tier, route.model))
            return ModelReply(content="ok", route=route)

    router = ModelRouter(
        registry=registry,
        profile_name="multi",
        env=full_env,
        client_factory=_StubClient,
    )
    mid_route = router.select_route(tier="mid")

    # Explicit role= must NOT be overridden by a passed mid route.
    reply_role = router.complete(
        messages=[{"role": "user", "content": "reflect"}],
        route=mid_route,
        role="reflection",
    )
    assert reply_role.route is not None
    assert reply_role.route.model == "qwen2.5-coder:7b"

    # Explicit tier= must NOT be overridden by a passed mid route.
    reply_tier = router.complete(
        messages=[{"role": "user", "content": "escalate"}],
        route=mid_route,
        tier="high",
    )
    assert reply_tier.route is not None
    assert reply_tier.route.model == "gpt-5.4-2026-03-05"

    # Without role= or tier=, an explicit route outside candidates still takes precedence.
    custom_route = _local_route(model="explicit-override", ordinal=9)
    reply_override = router.complete(
        messages=[{"role": "user", "content": "direct"}],
        route=custom_route,
    )
    assert reply_override.route == custom_route
    assert attempted == [
        ("low", "qwen2.5-coder:7b"),
        ("high", "gpt-5.4-2026-03-05"),
        ("mid", "explicit-override"),
    ]


# ---------------------------------------------------------------------------
# 6. Provider continuity refusal classification & incurred_cost_usd
# ---------------------------------------------------------------------------


def test_classify_provider_failure_classifies_model_refusal_error_first() -> None:
    refusal = classify_provider_failure(
        ModelRefusalError(
            "model route failed: content policy violation",
            refusal_reason="content_policy_violation",
            status_code=400,
        )
    )
    assert refusal == ProviderFailure(
        kind=ProviderFailureKind.REFUSAL,
        retryable=True,
        reason="content_policy_violation",
    )

    empty_reason = classify_provider_failure(
        ModelRefusalError("refused", refusal_reason="")
    )
    assert empty_reason.kind is ProviderFailureKind.REFUSAL
    assert empty_reason.retryable is True
    assert empty_reason.reason == "provider_refused_request"

    # Plain RuntimeError with "policy violation" remains non-retryable
    plain = classify_provider_failure(RuntimeError("policy violation in local config"))
    assert plain.kind is ProviderFailureKind.NON_RETRYABLE
    assert plain.retryable is False

    err = GraphModelContinuityRequiredError(
        failure=refusal,
        from_route="anthropic/claude-sonnet-4-6",
        to_route="ollama/qwen2.5-coder:14b",
        incurred_cost_usd=0.042,
    )
    assert err.incurred_cost_usd == pytest.approx(0.042)
    assert "provider_continuity:refusal:" in str(err)

    default_err = GraphModelContinuityRequiredError(
        failure=refusal,
        from_route="a",
        to_route="b",
    )
    assert default_err.incurred_cost_usd == 0.0
