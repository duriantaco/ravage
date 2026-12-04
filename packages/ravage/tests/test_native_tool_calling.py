from __future__ import annotations

import json
import urllib.request
from io import StringIO
from typing import TYPE_CHECKING, Any, Self
from uuid import UUID

import pytest
from ai_agent_fixtures import BRIEF_YAML, VulnerableOpenApiHttpClient
from ravage.agent_core import ai_agent
from ravage.agent_core.action_parser import (
    VALID_ACTIONS,
    parse_action_reply,
    parse_tool_call_action,
)
from ravage.agent_core.agent_state import AgentState, save_agent_state
from ravage.agent_core.ai_agent import (
    AIWebAgentSettings,
    ChatClient,
    ChatMessage,
    ModelReply,
    ProviderChatClient,
    ToolCall,
    _agent_tools_for_turn,
    _complete_model,
    _initial_state,
    _reply_text_for_transcript,
    run_ai_web_agent,
)
from ravage.agent_core.autonomous_graph.model_bridge import (
    AccountedGraphModel,
    AccountedGraphModelPortfolio,
    GraphModelEndpoint,
    accounted_graph_role_model_policies,
)
from ravage.agent_core.autonomous_graph.protocol import (
    GraphActionKind,
    GraphProtocolError,
    parse_worker_action,
)
from ravage.agent_core.source_context import SOURCE_CONTEXT_ACTION
from ravage.run_data.workspace import AgentWorkspace
from ravage.agent_core.tool_schemas import (
    CORE_TOOL_SCHEMAS,
    GRAPH_PROCESS_TOOL_SCHEMAS,
    GRAPH_TOOL_SCHEMAS,
    build_agent_tool_schemas,
    graph_worker_tool_schemas,
    tool_call_to_action_dict,
    tool_call_to_graph_action_dict,
)
from ravage.model_core import (
    ModelClient,
    ModelResponse,
)
from ravage.model_core.client import (
    callable_accepts_kwarg,
    client_supports_native_tools,
    format_anthropic_tool_choice,
    format_anthropic_tools,
    format_openai_tool_choice,
    format_openai_tools,
    parse_anthropic_tool_calls,
    parse_openai_tool_calls,
)
from ravage.model_core.providers import ProviderKind, ResolvedModelRoute
from ravage.run_data.brief import load_engagement_brief
from ravage.runtime import FakeToolRuntime

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path

ENGAGEMENT_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
ACTIVE_BRIEF_YAML = BRIEF_YAML.replace(
    "no_destructive_actions: true",
    "no_destructive_actions: false",
)


class _StubHTTPResponse:
    def __init__(self, payload: Mapping[str, object]) -> None:
        self._body = json.dumps(payload).encode("utf-8")

    def __enter__(self) -> Self:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _traceback: object) -> None:
        return None

    def read(self) -> bytes:
        return self._body


class _RecordingAudit:
    def __init__(self) -> None:
        self.records: list[dict[str, object]] = []

    def record(
        self,
        *,
        engagement_id: UUID,
        actor: str,
        action: str,
        payload: Mapping[str, Any],
        cost_usd: float = 0.0,
    ) -> None:
        self.records.append(
            {
                "engagement_id": engagement_id,
                "actor": actor,
                "action": action,
                "payload": dict(payload),
                "cost_usd": cost_usd,
            }
        )


def _route(
    *,
    provider: ProviderKind = "ollama",
    model: str = "stub-model",
    base_url: str | None = "http://127.0.0.1:11434/v1",
    api_key_env: str | None = None,
    input_cost_per_1m_tokens: float | None = None,
    output_cost_per_1m_tokens: float | None = None,
    cached_input_cost_per_1m_tokens: float | None = None,
) -> ResolvedModelRoute:
    return ResolvedModelRoute(
        requested_tier="mid",
        selected_tier="mid",
        ordinal=0,
        provider=provider,
        model=model,
        base_url=base_url,
        api_key_env=api_key_env,
        missing_env=(),
        reasoning_effort=None,
        max_output_tokens=256,
        output_token_limit_parameter="max_tokens",  # noqa: S106 - field name, not a secret.
        input_cost_per_1m_tokens=input_cost_per_1m_tokens,
        output_cost_per_1m_tokens=output_cost_per_1m_tokens,
        timeout_seconds=5.0,
        max_retries=0,
        cached_input_cost_per_1m_tokens=cached_input_cost_per_1m_tokens,
    )


# ---------------------------------------------------------------------------
# 1. OpenAI payload formatting & tool_calls response parsing
# ---------------------------------------------------------------------------


def test_format_openai_tools_normalizes_canonical_openai_and_anthropic_shapes() -> None:
    canonical = {
        "name": "http_request",
        "description": "Send HTTP request",
        "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
    }
    already_openai = {
        "type": "function",
        "function": {
            "name": "run_probe",
            "description": "Run builtin probe",
            "parameters": {"type": "object", "properties": {"probe": {"type": "string"}}},
        },
    }
    anthropic_shape = {
        "name": "final",
        "description": "Finish loop",
        "input_schema": {"type": "object", "properties": {"summary": {"type": "string"}}},
    }
    unnamed = {"description": "should be ignored"}

    formatted = format_openai_tools([canonical, already_openai, anthropic_shape, unnamed])

    assert [item["function"]["name"] for item in formatted] == [
        "http_request",
        "run_probe",
        "final",
    ]
    assert all(item["type"] == "function" for item in formatted)
    assert formatted[0]["function"]["parameters"]["properties"]["path"] == {"type": "string"}
    assert formatted[2]["function"]["parameters"]["properties"]["summary"] == {"type": "string"}


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("auto", "auto"),
        ("required", "required"),
        ("any", "required"),
        ("none", "none"),
        ("", "auto"),
        ({"type": "any"}, "required"),
        ({"type": "auto"}, "auto"),
        ({"type": "none"}, "none"),
        (
            {"type": "tool", "name": "http_request"},
            {"type": "function", "function": {"name": "http_request"}},
        ),
        (
            {"type": "function", "function": {"name": "run_probe"}},
            {"type": "function", "function": {"name": "run_probe"}},
        ),
    ],
)
def test_format_openai_tool_choice_normalizes_strings_and_provider_dicts(
    raw: str | Mapping[str, Any],
    expected: str | dict[str, Any],
) -> None:
    assert format_openai_tool_choice(raw) == expected


def test_parse_openai_tool_calls_handles_json_dict_malformed_and_empty() -> None:
    data = {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_abc",
                            "type": "function",
                            "function": {
                                "name": "http_request",
                                "arguments": '{"method": "GET", "path": "/health"}',
                            },
                        },
                        {
                            "type": "function",
                            "function": {
                                "name": "run_probe",
                                "arguments": {"probe": "http2_framing"},
                            },
                        },
                        {
                            "id": "call_bad",
                            "type": "function",
                            "function": {
                                "name": "final",
                                "arguments": "{not-valid-json",
                            },
                        },
                    ],
                }
            }
        ]
    }

    parsed = parse_openai_tool_calls(data)

    assert parsed == (
        ToolCall(id="call_abc", name="http_request", arguments={"method": "GET", "path": "/health"}),
        ToolCall(id="call_1", name="run_probe", arguments={"probe": "http2_framing"}),
        ToolCall(id="call_bad", name="final", arguments={"_raw_arguments": "{not-valid-json"}),
    )
    assert parse_openai_tool_calls({}) == ()
    assert parse_openai_tool_calls({"choices": [{"message": {"content": "hello"}}]}) == ()


def test_openai_client_sends_tools_and_parses_native_tool_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[dict[str, object]] = []

    def fake_urlopen(request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        assert timeout > 0
        assert request.data is not None
        captured.append(json.loads(request.data.decode("utf-8")))
        return _StubHTTPResponse(
            {
                "id": "chatcmpl_native",
                "model": "stub-model",
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "http_request",
                                        "arguments": json.dumps(
                                            {
                                                "method": "GET",
                                                "path": "/status",
                                                "rationale": "probe status",
                                            }
                                        ),
                                    },
                                }
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            }
        )

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)

    tools = build_agent_tool_schemas(passive_only=True, probe_names=["surface_map", "http2_framing"])
    reply = ModelClient(_route()).complete(
        messages=[ChatMessage(role="user", content="inspect target")],
        tools=tools,
        tool_choice="any",
    )

    assert isinstance(reply, ModelResponse)
    assert reply.content == ""
    assert reply.text == ""
    assert reply.tool_calls == (
        ToolCall(
            id="call_1",
            name="http_request",
            arguments={"method": "GET", "path": "/status", "rationale": "probe status"},
        ),
    )
    payload = captured[0]
    assert "response_format" not in payload
    assert payload["tool_choice"] == "required"
    sent_tools = payload["tools"]
    assert isinstance(sent_tools, list)
    assert all(entry["type"] == "function" for entry in sent_tools)
    assert [entry["function"]["name"] for entry in sent_tools] == [
        "http_request",
        "run_probe",
        "final",
    ]


def test_openai_client_preserves_json_object_mode_without_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[dict[str, object]] = []

    def fake_urlopen(request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        del timeout
        assert request.data is not None
        captured.append(json.loads(request.data.decode("utf-8")))
        return _StubHTTPResponse(
            {
                "id": "chatcmpl_text",
                "model": "stub-model",
                "choices": [{"message": {"content": '{"action":"final","summary":"ok"}'}}],
                "usage": {"prompt_tokens": 8, "completion_tokens": 4},
            }
        )

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)

    reply = ChatClient(_route()).chat([{"role": "user", "content": "finish"}])

    assert ChatClient is ModelClient
    assert reply.tool_calls == ()
    assert reply.content == '{"action":"final","summary":"ok"}'
    assert captured[0]["response_format"] == {"type": "json_object"}
    assert "tools" not in captured[0]
    assert "tool_choice" not in captured[0]


# ---------------------------------------------------------------------------
# 2. Anthropic payload formatting & tool_use response parsing
# ---------------------------------------------------------------------------


def test_format_anthropic_tools_and_tool_choice() -> None:
    canonical = {
        "name": "run_probe",
        "description": "Execute builtin probe",
        "parameters": {
            "type": "object",
            "required": ["probe"],
            "properties": {"probe": {"type": "string"}},
        },
    }
    openai_wrapped = {
        "type": "function",
        "function": {
            "name": "final",
            "description": "Finish loop",
            "parameters": {"type": "object", "properties": {"summary": {"type": "string"}}},
        },
    }

    formatted = format_anthropic_tools([canonical, openai_wrapped])

    assert formatted == [
        {
            "name": "run_probe",
            "description": "Execute builtin probe",
            "input_schema": {
                "type": "object",
                "required": ["probe"],
                "properties": {"probe": {"type": "string"}},
            },
        },
        {
            "name": "final",
            "description": "Finish loop",
            "input_schema": {"type": "object", "properties": {"summary": {"type": "string"}}},
        },
    ]
    assert format_anthropic_tool_choice("auto") == {"type": "auto"}
    assert format_anthropic_tool_choice("required") == {"type": "any"}
    assert format_anthropic_tool_choice("any") == {"type": "any"}
    assert format_anthropic_tool_choice("none") == {"type": "none"}
    assert format_anthropic_tool_choice(
        {"type": "function", "function": {"name": "run_probe"}}
    ) == {"type": "tool", "name": "run_probe"}
    assert format_anthropic_tool_choice({"type": "tool", "name": "final"}) == {
        "type": "tool",
        "name": "final",
    }


def test_parse_anthropic_tool_calls_and_end_to_end_client_dispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-anthropic-key")
    captured: list[dict[str, object]] = []

    def fake_urlopen(request: urllib.request.Request, *, timeout: float) -> _StubHTTPResponse:
        assert timeout > 0
        assert request.full_url == "https://api.anthropic.com/v1/messages"
        assert request.data is not None
        captured.append(json.loads(request.data.decode("utf-8")))
        return _StubHTTPResponse(
            {
                "id": "msg_native_1",
                "type": "message",
                "role": "assistant",
                "model": "claude-haiku-4-5-20251001",
                "content": [
                    {"type": "text", "text": "Inspecting target framing."},
                    {
                        "type": "tool_use",
                        "id": "toolu_01",
                        "name": "run_probe",
                        "input": {"probe": "http2_framing", "rationale": "check h2 framing"},
                    },
                ],
                "usage": {"input_tokens": 12, "output_tokens": 6},
            }
        )

    monkeypatch.setattr("ravage.model_core.client.urllib.request.urlopen", fake_urlopen)

    route = _route(
        provider="anthropic",
        model="claude-haiku-4-5-20251001",
        base_url="https://api.anthropic.com",
        api_key_env="ANTHROPIC_API_KEY",
        input_cost_per_1m_tokens=1.0,
        output_cost_per_1m_tokens=5.0,
        cached_input_cost_per_1m_tokens=0.1,
    )
    tools = build_agent_tool_schemas(probe_names=["http2_framing", "grpc_surface"])

    reply = ProviderChatClient().complete(
        messages=[
            ChatMessage(role="system", content="Be precise."),
            ChatMessage(role="user", content="Run framing probe."),
        ],
        route=route,
        tools=tools,
        tool_choice="required",
    )

    assert reply.content == "Inspecting target framing."
    assert reply.tool_calls == (
        ToolCall(
            id="toolu_01",
            name="run_probe",
            arguments={"probe": "http2_framing", "rationale": "check h2 framing"},
        ),
    )
    assert reply.cost_known is True
    payload = captured[0]
    assert payload["tool_choice"] == {"type": "any"}
    sent_tools = payload["tools"]
    assert isinstance(sent_tools, list)
    assert all("input_schema" in entry and "parameters" not in entry for entry in sent_tools)
    run_probe_schema = next(entry for entry in sent_tools if entry["name"] == "run_probe")
    probe_desc = run_probe_schema["input_schema"]["properties"]["probe"]["description"]
    assert "http2_framing" in probe_desc
    assert "grpc_surface" in probe_desc

    assert parse_anthropic_tool_calls({"content": [{"type": "text", "text": "only text"}]}) == ()


# ---------------------------------------------------------------------------
# 3. tool_schemas.py definitions & normalization
# ---------------------------------------------------------------------------


def test_tool_schemas_core_and_mode_filtering() -> None:
    expected_core = {
        "http_request",
        "run_probe",
        "run_command",
        "run_python",
        "validate_poc",
        "capture_flag",
        "source_context",
        "final",
    }
    assert set(CORE_TOOL_SCHEMAS) == expected_core
    # Every advertised core tool schema must map to an action accepted by action_parser.
    assert set(CORE_TOOL_SCHEMAS) <= (VALID_ACTIONS | {SOURCE_CONTEXT_ACTION})
    assert "report_finding" not in CORE_TOOL_SCHEMAS
    # http_request.json must carry an explicit OpenAI/Gemini-compatible schema type.
    json_schema = CORE_TOOL_SCHEMAS["http_request"]["parameters"]["properties"]["json"]
    assert json_schema["anyOf"] == [{"type": "object"}, {"type": "array", "items": {}}]
    assert set(GRAPH_TOOL_SCHEMAS) == {
        "execute",
        "spawn",
        "message",
        "wait",
        "handoff",
        "finish",
        "submit_proof",
    }
    # message and handoff schemas must align with parse_worker_action's Mapping body & handoff summary.
    assert GRAPH_TOOL_SCHEMAS["message"]["parameters"]["properties"]["body"]["type"] == "object"
    assert GRAPH_TOOL_SCHEMAS["handoff"]["parameters"]["properties"]["body"]["type"] == "object"
    assert "summary" in GRAPH_TOOL_SCHEMAS["handoff"]["parameters"]["required"]
    assert GRAPH_TOOL_SCHEMAS["handoff"]["parameters"]["properties"]["summary"]["type"] == "string"

    default_names = [s["name"] for s in build_agent_tool_schemas()]
    assert default_names == [
        "http_request",
        "run_probe",
        "run_command",
        "run_python",
        "validate_poc",
        "capture_flag",
        "final",
    ]

    passive_schemas = build_agent_tool_schemas(passive_only=True)
    assert [s["name"] for s in passive_schemas] == ["http_request", "run_probe", "final"]

    low_noise_names = [s["name"] for s in build_agent_tool_schemas(low_noise=True)]
    assert "run_command" not in low_noise_names
    assert "run_python" not in low_noise_names
    assert "validate_poc" in low_noise_names

    full_names = [
        s["name"]
        for s in build_agent_tool_schemas(
            allow_source_context=True,
            flag_objective=False,
            allow_external_exec=False,
        )
    ]
    assert full_names == [
        "http_request",
        "run_probe",
        "validate_poc",
        "source_context",
        "final",
    ]

    protocol_probes = ["http2_framing", "grpc_surface", "websocket_frames", "race_condition"]
    custom_schemas = build_agent_tool_schemas(probe_names=protocol_probes)
    probe_schema = next(s for s in custom_schemas if s["name"] == "run_probe")
    desc = probe_schema["parameters"]["properties"]["probe"]["description"]
    for probe_name in protocol_probes:
        assert probe_name in desc

    auth_graph = graph_worker_tool_schemas(flag_objective=False, authenticated=True)
    assert [s["name"] for s in auth_graph] == [
        "execute",
        "spawn",
        "message",
        "wait",
        "handoff",
        "finish",
    ]
    assert auth_graph[0]["parameters"]["properties"]["tool"]["enum"] == ["http_request"]

    restricted_graph = graph_worker_tool_schemas(
        flag_objective=False,
        allowed_tools=["http_request", "run_probe", "capture_flag"],
    )
    assert [s["name"] for s in restricted_graph] == [
        "execute",
        "spawn",
        "message",
        "wait",
        "handoff",
        "finish",
    ]
    assert restricted_graph[0]["parameters"]["properties"]["tool"]["enum"] == [
        "http_request",
        "run_probe",
    ]


def test_tool_schema_descriptions_use_neutral_appsec_wording() -> None:
    descriptions: list[str] = []

    def _collect_descriptions(node: object) -> None:
        if isinstance(node, dict):
            desc = node.get("description")
            if isinstance(desc, str):
                descriptions.append(desc)
            for value in node.values():
                _collect_descriptions(value)
        elif isinstance(node, list):
            for item in node:
                _collect_descriptions(item)

    _collect_descriptions(list(CORE_TOOL_SCHEMAS.values()))
    _collect_descriptions(list(GRAPH_TOOL_SCHEMAS.values()))
    _collect_descriptions(
        build_agent_tool_schemas(
            allow_source_context=True,
            probe_names=["surface_map", "sqli_differential"],
        )
    )
    _collect_descriptions(graph_worker_tool_schemas(flag_objective=True, authenticated=False))

    assert descriptions
    disallowed = ("exploit", "attack", "pwn", "hack", "payload", "proof-of-concept")
    for text in descriptions:
        lowered = text.lower()
        for word in disallowed:
            assert word not in lowered, f"unexpected {word!r} in schema description: {text!r}"

    # Verify wire-level schema field names and enums remain backwards-compatible.
    validate_poc = CORE_TOOL_SCHEMAS["validate_poc"]
    finding_props = validate_poc["parameters"]["properties"]["finding"]["properties"]
    assert "exploit_steps" in finding_props
    step_props = validate_poc["parameters"]["properties"]["steps"]["items"]["properties"]
    assert step_props["evidence_role"]["enum"] == ["control", "exploit"]


def test_tool_call_to_action_dict_and_graph_action_dict_normalization() -> None:
    http_call = ToolCall(
        id="c1",
        name="http_request",
        arguments={
            "method": "post",
            "path": "/login",
            "form": {"user": "guest"},
            "rationale": "test form",
            "source_informed": True,
        },
    )
    normalized = tool_call_to_action_dict(http_call)
    assert normalized == {
        "action": "http_request",
        "args": {"method": "post", "path": "/login", "form": {"user": "guest"}},
        "rationale": "test form",
    }

    wrapped_call = ToolCall(
        id="c2",
        name="run_probe",
        arguments={"action": "run_probe", "args": {"probe": "race_condition", "source_informed": 1}},
    )
    assert tool_call_to_action_dict(wrapped_call) == {
        "action": "run_probe",
        "args": {"probe": "race_condition"},
        "rationale": "",
    }

    src_call = ToolCall(
        id="c3",
        name="source_context",
        arguments={
            "operation": "search",
            "args": {"query": "router", "max_matches": 5},
            "task_id": "t-1",
            "rationale": "locate routes",
        },
    )
    assert tool_call_to_action_dict(src_call) == {
        "action": "source_context",
        "operation": "search",
        "args": {"query": "router", "max_matches": 5},
        "task_id": "t-1",
        "rationale": "locate routes",
    }

    graph_exec = tool_call_to_graph_action_dict(
        ToolCall(
            id="g1",
            name="execute",
            arguments={
                "tool": "run_probe",
                "arguments": {"probe": "websocket_frames"},
                "expected_signal": "ws frame echo",
                "rationale": "probe ws",
            },
        )
    )
    assert graph_exec == {
        "kind": "execute",
        "payload": {
            "tool": "run_probe",
            "arguments": {"probe": "websocket_frames"},
            "expected_signal": "ws frame echo",
        },
        "rationale": "probe ws",
    }

    graph_direct = tool_call_to_graph_action_dict(
        ToolCall(
            id="g2",
            name="http_request",
            arguments={
                "method": "GET",
                "path": "/api",
                "expected_signal": "json index",
                "rationale": "direct call",
            },
        )
    )
    assert graph_direct == {
        "kind": "execute",
        "payload": {
            "tool": "http_request",
            "arguments": {"method": "GET", "path": "/api"},
            "expected_signal": "json index",
        },
        "rationale": "direct call",
    }

    graph_final = tool_call_to_graph_action_dict(
        ToolCall(id="g3", name="final", arguments={"summary": "all done"})
    )
    assert graph_final == {
        "kind": "finish",
        "payload": {"summary": "all done", "evidence_refs": []},
        "rationale": "",
    }


# ---------------------------------------------------------------------------
# 4. action_parser.py native-first + plain-text JSON fallback
# ---------------------------------------------------------------------------


def test_action_parser_prefers_native_tool_call_and_falls_back_to_text() -> None:
    native_reply = ModelReply(
        content='{"action":"final","summary":"should be ignored in favor of tool_calls"}',
        tool_calls=(
            ToolCall(
                id="call_1",
                name="http_request",
                arguments={
                    "method": " get ",
                    "path": "/health",
                    "rationale": "native wins",
                    "source_informed": True,
                },
            ),
        ),
    )

    parsed_native = parse_action_reply(native_reply)
    assert parsed_native["action"] == "http_request"
    assert parsed_native["method"] == "GET"
    assert parsed_native["path"] == "/health"
    assert parsed_native["rationale"] == "native wins"
    assert "source_informed" not in parsed_native

    text_reply = ModelReply(
        content='```json\n{"action":"run_probe","probe":"grpc_surface"}\n```',
        tool_calls=(),
    )
    parsed_text = parse_action_reply(text_reply)
    assert parsed_text == {"action": "run_probe", "probe": "grpc_surface"}

    assert parse_action_reply('{"action":"final","summary":"raw str"}') == {
        "action": "final",
        "summary": "raw str",
    }

    class _DuckTextReply:
        text = '{"action":"final","summary":"duck"}'

    assert parse_action_reply(_DuckTextReply()) == {"action": "final", "summary": "duck"}


def test_action_parser_tool_call_enforces_source_context_and_rejects_malformed_args() -> None:
    src_call = ToolCall(
        id="c_src",
        name="source_context",
        arguments={"operation": "list_files", "args": {"prefix": "", "limit": 10}},
    )
    blocked = parse_tool_call_action(src_call, allow_source_context=False)
    allowed = parse_tool_call_action(src_call, allow_source_context=True)
    assert blocked["action"] == "invalid"
    assert blocked["raw"] == ""
    assert allowed["action"] == "source_context"
    assert allowed["operation"] == "list_files"

    malformed = ToolCall(
        id="c_bad",
        name="final",
        arguments={"_raw_arguments": "{broken"},
    )
    invalid = parse_tool_call_action(malformed)
    assert invalid["action"] == "invalid"
    assert "valid JSON object" in str(invalid["error"])

    poc_call = ToolCall(
        id="c_poc",
        name="validate_poc",
        arguments={
            "source_informed": True,
            "steps": [{"method": " post ", "path": "/items", "body": "a=1", "source_informed": 1}],
        },
    )
    parsed_poc = parse_tool_call_action(poc_call)
    assert parsed_poc["action"] == "validate_poc"
    assert "source_informed" not in parsed_poc
    assert parsed_poc["steps"] == [{"method": "POST", "path": "/items", "body": "a=1"}]


# ---------------------------------------------------------------------------
# 5. model_bridge.py & ai_agent.py native tool-call consumption + compatibility
# ---------------------------------------------------------------------------


def test_client_supports_native_tools_detection() -> None:
    class _LegacyCompleteClient:
        def complete(
            self,
            *,
            messages: list[ChatMessage],
            route: ResolvedModelRoute,
        ) -> ModelReply:
            del messages, route
            return ModelReply(content='{"action":"final"}')

    class _LegacyChatClient:
        def chat(self, messages: list[dict[str, str]]) -> ModelReply:
            del messages
            return ModelReply(content='{"action":"final"}')

    class _NativeStubClient:
        def complete(
            self,
            *,
            messages: list[ChatMessage],
            route: ResolvedModelRoute,
            tools: Sequence[Mapping[str, Any]] | None = None,
            tool_choice: str | Mapping[str, Any] | None = None,
        ) -> ModelReply:
            del messages, route, tools, tool_choice
            return ModelReply(content="")

    class _OptOutKwargsClient:
        supports_native_tools = False

        def complete(self, **kwargs: Any) -> ModelReply:
            del kwargs
            return ModelReply(content='{"action":"final"}')

    assert client_supports_native_tools(ModelClient(_route())) is True
    assert client_supports_native_tools(ProviderChatClient()) is True
    assert client_supports_native_tools(_NativeStubClient()) is True
    assert client_supports_native_tools(_LegacyCompleteClient()) is False
    assert client_supports_native_tools(_LegacyChatClient()) is False
    assert client_supports_native_tools(_OptOutKwargsClient()) is False
    assert callable_accepts_kwarg(_NativeStubClient().complete, "tool_choice") is True
    assert callable_accepts_kwarg(_LegacyCompleteClient().complete, "tools") is False


@pytest.mark.asyncio
async def test_graph_model_bridge_consumes_native_tool_calls_and_preserves_legacy_stubs() -> None:
    native_calls: list[dict[str, Any]] = []

    class _NativeGraphClient:
        def complete(
            self,
            *,
            messages: list[ChatMessage],
            route: ResolvedModelRoute,
            tools: Sequence[Mapping[str, Any]] | None = None,
            tool_choice: str | Mapping[str, Any] | None = None,
        ) -> ModelReply:
            native_calls.append(
                {
                    "messages": messages,
                    "route": route,
                    "tools": tools,
                    "tool_choice": tool_choice,
                }
            )
            return ModelReply(
                content="",
                tool_calls=(
                    ToolCall(
                        id="call_graph_1",
                        name="execute",
                        arguments={
                            "tool": "http_request",
                            "arguments": {"method": "GET", "path": "/health"},
                            "expected_signal": "200 ok",
                            "rationale": "check target health",
                        },
                    ),
                ),
            )

    audit = _RecordingAudit()
    model = AccountedGraphModel(
        client=_NativeGraphClient(),
        route=_route(),
        audit=audit,
        engagement_id=ENGAGEMENT_ID,
    )
    reply = await model("node-1", [{"role": "user", "content": "start"}])

    assert len(native_calls) == 1
    assert native_calls[0]["tool_choice"] == "auto"
    assert isinstance(native_calls[0]["tools"], list)
    assert any(tool["name"] == "execute" for tool in native_calls[0]["tools"])
    parsed = parse_worker_action(reply.content)
    assert parsed.kind is GraphActionKind.EXECUTE
    assert parsed.payload["tool"] == "http_request"
    assert parsed.payload["arguments"] == {"method": "GET", "path": "/health"}

    # Plain-text legacy stub without `tools` parameter stays 100% compatible.
    legacy_calls = 0

    class _LegacyStubClient:
        def complete(
            self,
            *,
            messages: list[ChatMessage],
            route: ResolvedModelRoute,
        ) -> ModelReply:
            nonlocal legacy_calls
            del messages, route
            legacy_calls += 1
            return ModelReply(
                content='{"kind":"finish","payload":{"summary":"done","evidence_refs":[]},"rationale":"ok"}'
            )

    legacy_model = AccountedGraphModel(
        client=_LegacyStubClient(),
        route=_route(),
        audit=audit,
        engagement_id=ENGAGEMENT_ID,
    )
    legacy_reply = await legacy_model("node-2", [{"role": "user", "content": "finish"}])

    assert legacy_calls == 1
    assert parse_worker_action(legacy_reply.content).kind is GraphActionKind.FINISH

    # Disabling native tools suppresses tool schemas even on native-capable clients.
    native_calls.clear()
    disabled_model = AccountedGraphModel(
        client=_NativeGraphClient(),
        route=_route(),
        audit=audit,
        engagement_id=ENGAGEMENT_ID,
        enable_native_tools=False,
    )
    await disabled_model("node-3", [{"role": "user", "content": "no tools"}])
    assert native_calls[0]["tools"] is None
    assert native_calls[0]["tool_choice"] is None


def test_ai_agent_complete_model_and_turn_tools_and_transcript_helper(tmp_path: Path) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    brief = load_engagement_brief(brief_path)

    active_tools = _agent_tools_for_turn(
        brief=brief,
        settings=AIWebAgentSettings(),
        passive_only=False,
        allow_source_context=True,
    )
    assert "source_context" in [t["name"] for t in active_tools]
    assert "run_command" in [t["name"] for t in active_tools]

    passive_tools = _agent_tools_for_turn(
        brief=brief,
        settings=AIWebAgentSettings(),
        passive_only=True,
        allow_source_context=False,
    )
    assert [t["name"] for t in passive_tools] == ["http_request", "run_probe", "final"]

    seen_chat_kwargs: list[dict[str, Any]] = []

    class _NativeChatStub:
        def chat(
            self,
            messages: list[dict[str, str]],
            *,
            tools: Sequence[Mapping[str, Any]] | None = None,
            tool_choice: str | Mapping[str, Any] | None = None,
        ) -> ModelReply:
            seen_chat_kwargs.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
            return ModelReply(
                content="",
                tool_calls=(ToolCall(id="c1", name="final", arguments={"summary": "ok"}),),
            )

    reply = _complete_model(
        _NativeChatStub(),
        messages=[{"role": "user", "content": "hi"}],
        route=_route(),
        tools=passive_tools,
        tool_choice="auto",
    )
    assert seen_chat_kwargs[0]["tools"] == passive_tools
    assert seen_chat_kwargs[0]["tool_choice"] == "auto"
    assert json.loads(_reply_text_for_transcript(reply)) == {
        "action": "final",
        "args": {"summary": "ok"},
        "rationale": "",
    }
    assert _reply_text_for_transcript(ModelReply(content='{"action":"final"}')) == '{"action":"final"}'


def test_run_ai_web_agent_consumes_native_tool_calls_and_supports_legacy_stubs(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)

    native_calls: list[dict[str, Any]] = []

    class _NativeAgentModelClient:
        def complete(
            self,
            *,
            messages: Sequence[ChatMessage],
            route: ResolvedModelRoute,
            tools: Sequence[Mapping[str, Any]] | None = None,
            tool_choice: str | Mapping[str, Any] | None = None,
        ) -> ModelReply:
            native_calls.append({"messages": list(messages), "tools": tools, "tool_choice": tool_choice})
            del route
            return ModelReply(
                content="",
                tool_calls=(
                    ToolCall(
                        id="call_final",
                        name="final",
                        arguments={
                            "summary": "verified via native tool call",
                            "rationale": "assessment complete",
                        },
                    ),
                ),
            )

    native_workspace = tmp_path / "ws_native"
    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "native.db",
            workspace_dir=native_workspace,
            model_client=_NativeAgentModelClient(),
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=2,
            use_native_tools=True,
        ),
    )
    native_events = [
        json.loads(line)
        for line in native_workspace.joinpath("events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    selection_events = [e for e in native_events if e["kind"] == "harness_selection"]
    assert selection_events
    assert selection_events[0]["payload"]["proposed_action"]["action"] == "final"
    assert len(native_calls) >= 1
    assert native_calls[0]["tool_choice"] == "auto"
    assert isinstance(native_calls[0]["tools"], list)
    assert any(tool["name"] == "final" for tool in native_calls[0]["tools"])
    transcript_entries = [
        json.loads(line)
        for line in native_workspace.joinpath("transcript.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    assistant_entries = [entry for entry in transcript_entries if entry.get("role") == "assistant"]
    assert assistant_entries
    assert "verified via native tool call" in str(assistant_entries[0]["content"])

    # Opting out via settings.use_native_tools=False omits tools even for native clients.
    native_calls.clear()
    optout_workspace = tmp_path / "ws_optout"
    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "optout.db",
            workspace_dir=optout_workspace,
            model_client=_NativeAgentModelClient(),
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=2,
            use_native_tools=False,
        ),
    )
    assert native_calls[0]["tools"] is None
    assert native_calls[0]["tool_choice"] is None

    # Legacy plain-text stub client without `tools` kwarg continues to work unchanged.
    class _LegacyPlainTextClient:
        def __init__(self) -> None:
            self.calls = 0

        def chat(self, messages: list[dict[str, str]]) -> ModelReply:
            del messages
            self.calls += 1
            return ModelReply(content='{"action":"final","summary":"legacy text json"}')

    legacy_client = _LegacyPlainTextClient()
    legacy_workspace = tmp_path / "ws_legacy"
    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "legacy.db",
            workspace_dir=legacy_workspace,
            model_client=legacy_client,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=2,
        ),
    )
    legacy_events = [
        json.loads(line)
        for line in legacy_workspace.joinpath("events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    legacy_selections = [e for e in legacy_events if e["kind"] == "harness_selection"]
    assert legacy_selections
    assert legacy_selections[0]["payload"]["proposed_action"]["action"] == "final"
    assert legacy_client.calls >= 1


def test_all_graph_tool_schemas_roundtrip_through_parse_worker_action_and_reject_raw_args() -> None:
    samples: list[tuple[ToolCall, GraphActionKind]] = [
        (
            ToolCall(
                id="rt-exec",
                name="execute",
                arguments={
                    "tool": "http_request",
                    "arguments": {"method": "GET", "path": "/health"},
                    "expected_signal": "200 ok",
                    "rationale": "probe health",
                },
            ),
            GraphActionKind.EXECUTE,
        ),
        (
            ToolCall(
                id="rt-spawn",
                name="spawn",
                arguments={
                    "name": "sqli-worker",
                    "objective": {
                        "family": "sql_injection",
                        "instruction": "verify error differential on /search",
                        "endpoint": "/search",
                        "inputs": ["q"],
                        "strategy": "error_differential",
                        "expected_signal": "sql syntax error",
                        "evidence_refs": ["ev-1"],
                    },
                    "hypothesis": {
                        "claim": "q parameter reaches SQL query",
                        "support_signal": "sql syntax error on quote",
                        "falsification_signal": "consistent 200 empty list",
                        "next_discriminating_test": "submit paired quote/control",
                        "required_capabilities": ["http_request"],
                        "basis_evidence_refs": ["ev-1"],
                    },
                    "lease_limit": 2,
                    "rationale": "delegate sqli check",
                },
            ),
            GraphActionKind.SPAWN,
        ),
        (
            ToolCall(
                id="rt-message",
                name="message",
                arguments={
                    "target_id": "node-1",
                    "message_kind": "evidence",
                    "body": {"note": "observed 500 on /search", "endpoint": "/search"},
                    "evidence_refs": ["ev-2"],
                    "rationale": "share finding context",
                },
            ),
            GraphActionKind.MESSAGE,
        ),
        (
            ToolCall(
                id="rt-wait",
                name="wait",
                arguments={"timeout_seconds": 5, "rationale": "await specialist"},
            ),
            GraphActionKind.WAIT,
        ),
        (
            ToolCall(
                id="rt-handoff",
                name="handoff",
                arguments={
                    "target_id": "node-2",
                    "message_kind": "instruction",
                    "body": {"endpoint": "/search", "param": "q"},
                    "summary": "handing off /search differential to validator",
                    "evidence_refs": ["ev-3"],
                    "rationale": "validator owns confirmation",
                },
            ),
            GraphActionKind.HANDOFF,
        ),
        (
            ToolCall(
                id="rt-finish",
                name="finish",
                arguments={
                    "summary": "bounded coverage complete",
                    "evidence_refs": ["ev-4"],
                    "rationale": "done",
                },
            ),
            GraphActionKind.FINISH,
        ),
        (
            ToolCall(
                id="rt-proof",
                name="submit_proof",
                arguments={
                    "evidence_refs": ["ev-proof-1"],
                    "summary": "verified target proof",
                    "rationale": "submit proof",
                },
            ),
            GraphActionKind.SUBMIT_PROOF,
        ),
    ]
    assert {call.name for call, _ in samples} == set(GRAPH_TOOL_SCHEMAS)

    for call, expected_kind in samples:
        normalized = tool_call_to_graph_action_dict(call)
        parsed = parse_worker_action(json.dumps(normalized, sort_keys=True))
        assert parsed.kind is expected_kind

    malformed_wait = ToolCall(
        id="rt-bad-wait",
        name="wait",
        arguments={"_raw_arguments": "{broken-json"},
    )
    malformed_normalized = tool_call_to_graph_action_dict(malformed_wait)
    assert malformed_normalized["kind"] == "invalid"
    with pytest.raises(GraphProtocolError):
        parse_worker_action(json.dumps(malformed_normalized, sort_keys=True))


@pytest.mark.asyncio
async def test_graph_portfolio_and_role_policies_propagate_flag_native_and_allowed_tools() -> None:
    seen_calls: list[dict[str, Any]] = []

    class _CapturingClient:
        def complete(
            self,
            *,
            messages: list[ChatMessage],
            route: ResolvedModelRoute,
            tools: Sequence[Mapping[str, Any]] | None = None,
            tool_choice: str | Mapping[str, Any] | None = None,
        ) -> ModelReply:
            seen_calls.append({"tools": tools, "tool_choice": tool_choice})
            del messages, route
            return ModelReply(
                content="",
                tool_calls=(
                    ToolCall(
                        id="c1",
                        name="finish",
                        arguments={"summary": "done", "evidence_refs": []},
                    ),
                ),
            )

    endpoint = GraphModelEndpoint(client=_CapturingClient(), route=_route())
    audit = _RecordingAudit()
    policies = accounted_graph_role_model_policies(
        endpoints=(endpoint,),
        audit=audit,
        engagement_id=ENGAGEMENT_ID,
        enable_native_tools=True,
        flag_objective=False,
        allowed_tools=("http_request", "capture_flag"),
    )
    coordinator_portfolio = policies["role-model:coordinator"]
    assert isinstance(coordinator_portfolio, AccountedGraphModelPortfolio)
    await coordinator_portfolio("node-1", [{"role": "user", "content": "go"}])

    sent_tools = seen_calls[0]["tools"]
    assert isinstance(sent_tools, list)
    assert "submit_proof" not in [t["name"] for t in sent_tools]
    execute_tool = next(t for t in sent_tools if t["name"] == "execute")
    assert execute_tool["parameters"]["properties"]["tool"]["enum"] == ["http_request"]

    seen_calls.clear()
    disabled_policies = accounted_graph_role_model_policies(
        endpoints=(endpoint,),
        audit=audit,
        engagement_id=ENGAGEMENT_ID,
        enable_native_tools=False,
        flag_objective=False,
        allowed_tools=("http_request",),
    )
    await disabled_policies["role-model:coordinator"]("node-2", [{"role": "user", "content": "go"}])
    assert seen_calls[0]["tools"] is None
    assert seen_calls[0]["tool_choice"] is None


def test_reply_text_for_transcript_preserves_tool_call_when_content_is_non_empty() -> None:
    reply = ModelReply(
        content="Checking /status endpoint for health.",
        tool_calls=(
            ToolCall(
                id="toolu_mixed",
                name="http_request",
                arguments={"method": "GET", "path": "/status", "rationale": "probe status"},
            ),
        ),
    )
    transcript_payload = json.loads(_reply_text_for_transcript(reply))
    assert transcript_payload == {
        "action": "http_request",
        "args": {"method": "GET", "path": "/status"},
        "assistant_text": "Checking /status endpoint for health.",
        "rationale": "probe status",
    }


def test_initial_state_loads_seed_state_without_marking_resumed(tmp_path: Path) -> None:
    seed_path = tmp_path / "seed_state.json"
    seeded = AgentState(facts=["seeded from openapi spec"])
    save_agent_state(seed_path, target_url="http://127.0.0.1:8765", state=seeded)

    workspace = AgentWorkspace.open(tmp_path / "fresh_ws")
    loaded, resumed_state = _initial_state(
        AIWebAgentSettings(seed_state_path=seed_path),
        workspace,
    )
    assert resumed_state is False
    assert "seeded from openapi spec" in loaded.facts


def test_typed_graph_tool_schemas_tightened_spawn_process_and_direct_exposure() -> None:
    # 1. Tightened spawn schema: objective required/closed + explicit hypothesis properties/closed.
    spawn_props = GRAPH_TOOL_SCHEMAS["spawn"]["parameters"]["properties"]
    objective_schema = spawn_props["objective"]
    assert objective_schema["required"] == ["family", "instruction"]
    assert objective_schema["additionalProperties"] is False

    hypothesis_schema = spawn_props["hypothesis"]
    assert hypothesis_schema["additionalProperties"] is False
    assert set(hypothesis_schema["properties"]) == {
        "claim",
        "support_signal",
        "falsification_signal",
        "next_discriminating_test",
        "required_capabilities",
        "basis_evidence_refs",
    }

    # 2. Process tool schemas match runtime_tools.py and round-trip cleanly.
    assert set(GRAPH_PROCESS_TOOL_SCHEMAS) == {
        "process_start",
        "process_read",
        "process_write",
        "process_stop",
    }
    for proc_name, proc_schema in GRAPH_PROCESS_TOOL_SCHEMAS.items():
        props = proc_schema["parameters"]["properties"]
        assert "name" in props
        assert "expected_signal" in props
        assert "rationale" in props
        assert proc_schema["parameters"]["additionalProperties"] is False
        assert proc_schema["name"] == proc_name

    assert set(GRAPH_PROCESS_TOOL_SCHEMAS["process_start"]["parameters"]["required"]) == {
        "name",
        "command",
    }
    assert "timeout_seconds" in GRAPH_PROCESS_TOOL_SCHEMAS["process_start"]["parameters"]["properties"]
    assert "max_bytes" in GRAPH_PROCESS_TOOL_SCHEMAS["process_read"]["parameters"]["properties"]
    assert set(GRAPH_PROCESS_TOOL_SCHEMAS["process_write"]["parameters"]["required"]) == {
        "name",
        "data",
    }
    assert "reason" in GRAPH_PROCESS_TOOL_SCHEMAS["process_stop"]["parameters"]["properties"]

    proc_call = ToolCall(
        id="p1",
        name="process_start",
        arguments={
            "name": "listener",
            "command": "python3 -m http.server 8000",
            "timeout_seconds": 30,
            "expected_signal": "server listening on port 8000",
            "rationale": "start diagnostic listener",
        },
    )
    parsed_proc = parse_worker_action(
        json.dumps(tool_call_to_graph_action_dict(proc_call), sort_keys=True)
    )
    assert parsed_proc.kind is GraphActionKind.EXECUTE
    assert parsed_proc.payload["tool"] == "process_start"
    assert parsed_proc.payload["arguments"] == {
        "name": "listener",
        "command": "python3 -m http.server 8000",
        "timeout_seconds": 30,
    }

    # 3. expose_direct_tools=False preserves 100% legacy behavior.
    legacy = graph_worker_tool_schemas(
        flag_objective=True,
        allowed_tools=["http_request", "run_probe"],
        expose_direct_tools=False,
    )
    assert [s["name"] for s in legacy] == [
        "execute",
        "spawn",
        "message",
        "wait",
        "handoff",
        "finish",
        "submit_proof",
    ]

    # 4. expose_direct_tools=True appends typed direct schemas for permitted tools.
    direct = graph_worker_tool_schemas(
        flag_objective=True,
        allowed_tools=[
            "http_request",
            "run_probe",
            "oast_callback",
            "process_start",
            "capture_flag",
        ],
        expose_direct_tools=True,
        allow_oast=True,
        probe_names=["sqli_differential", "http2_framing"],
    )
    direct_names = [s["name"] for s in direct]
    assert direct_names == [
        "execute",
        "spawn",
        "message",
        "wait",
        "handoff",
        "finish",
        "submit_proof",
        "http_request",
        "run_probe",
        "capture_flag",
        "oast_callback",
        "process_start",
    ]
    for tool_name in ("http_request", "run_probe", "capture_flag", "oast_callback", "process_start"):
        tool_schema = next(s for s in direct if s["name"] == tool_name)
        assert "expected_signal" in tool_schema["parameters"]["properties"]
        assert "rationale" in tool_schema["parameters"]["properties"]
    probe_desc = next(s for s in direct if s["name"] == "run_probe")["parameters"]["properties"][
        "probe"
    ]["description"]
    assert "sqli_differential" in probe_desc
    assert "http2_framing" in probe_desc

    # allow_oast=False omits oast_callback even if present in allowed_tools.
    no_oast = graph_worker_tool_schemas(
        flag_objective=False,
        allowed_tools=["http_request", "oast_callback"],
        expose_direct_tools=True,
        allow_oast=False,
    )
    assert "oast_callback" not in [s["name"] for s in no_oast]
    assert "capture_flag" not in [s["name"] for s in no_oast]
    assert "submit_proof" not in [s["name"] for s in no_oast]

    # 5. authenticated=True restricts direct http_request keys and omits non-HTTP/process tools.
    auth_direct = graph_worker_tool_schemas(
        flag_objective=False,
        authenticated=True,
        allowed_tools=["http_request", "run_probe", "run_command", "process_start", "oast_callback"],
        expose_direct_tools=True,
        allow_oast=True,
    )
    auth_names = [s["name"] for s in auth_direct]
    assert auth_names == [
        "execute",
        "spawn",
        "message",
        "wait",
        "handoff",
        "finish",
        "http_request",
    ]
    auth_http_props = set(
        next(s for s in auth_direct if s["name"] == "http_request")["parameters"]["properties"]
    )
    assert auth_http_props == {
        "method",
        "url",
        "path",
        "headers",
        "form",
        "json",
        "body",
        "timeout_seconds",
        "expected_signal",
        "rationale",
    }

    # 6. Coordinator (allowed_tools=()) omits execute and all execution tools.
    coordinator_schemas = graph_worker_tool_schemas(
        flag_objective=True,
        allowed_tools=(),
        expose_direct_tools=True,
        allow_oast=True,
    )
    assert [s["name"] for s in coordinator_schemas] == [
        "spawn",
        "message",
        "wait",
        "handoff",
        "finish",
        "submit_proof",
    ]

    # 7. All schemas stay flat (no $ref, $defs, oneOf, allOf) and use neutral AppSec wording.
    forbidden_schema_keys = {"$ref", "$defs", "oneOf", "allOf"}
    disallowed_words = ("exploit", "attack", "pwn", "hack", "payload", "proof-of-concept")

    def _audit_schema(node: object) -> None:
        if isinstance(node, dict):
            assert not (forbidden_schema_keys & set(node)), f"non-flat schema key in {node!r}"
            desc = node.get("description")
            if isinstance(desc, str):
                lowered = desc.lower()
                for word in disallowed_words:
                    assert word not in lowered, f"unexpected {word!r} in description: {desc!r}"
            for value in node.values():
                _audit_schema(value)
        elif isinstance(node, list):
            for item in node:
                _audit_schema(item)

    _audit_schema(list(GRAPH_TOOL_SCHEMAS.values()))
    _audit_schema(list(GRAPH_PROCESS_TOOL_SCHEMAS.values()))
    _audit_schema(direct)
    _audit_schema(auth_direct)
    _audit_schema(
        graph_worker_tool_schemas(
            flag_objective=True,
            expose_direct_tools=True,
            allow_oast=True,
        )
    )
