from __future__ import annotations

import json
from dataclasses import replace
from typing import TYPE_CHECKING
from uuid import UUID

import pytest
from ravage.agent_core.ai_agent import AIWebAgentSettings, ChatMessage, ModelReply
from ravage.agent_core.autonomous_graph.model_bridge import (
    AccountedGraphModel,
    GraphModelEndpoint,
    accounted_graph_role_model_policies,
    authenticated_graph_reply_content,
    graph_role_model_policy_key,
    graph_route_instructions,
    select_graph_model_portfolio,
)
from ravage.agent_core.autonomous_graph.models import GraphAgentRole
from ravage.auth.redaction import AuthArtifactRedactor
from ravage.auth.secrets import SecretValue
from ravage.model_core.providers import ResolvedModelRoute

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path
    from typing import Any

ENGAGEMENT_ID = UUID("99999999-9999-4999-9999-999999999999")
MODEL_COST_USD = 0.125
MODEL_INPUT_TOKENS = 11
AUDIT_RECORD_COUNT = 2


class RecordingAudit:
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


class RecordingClient:
    def __init__(
        self,
        *,
        cost_known: bool = True,
    ) -> None:
        self.cost_known = cost_known
        self.calls: list[tuple[list[ChatMessage], ResolvedModelRoute]] = []

    def complete(
        self,
        *,
        messages: list[ChatMessage],
        route: ResolvedModelRoute,
    ) -> ModelReply:
        self.calls.append((messages, route))
        return ModelReply(
            content='{"kind":"wait","payload":{},"rationale":"bounded wait"}',
            input_tokens=MODEL_INPUT_TOKENS,
            output_tokens=7,
            cost_usd=MODEL_COST_USD,
            usage_reported=True,
            cost_known=self.cost_known,
            response_model=route.model,
            response_id="response-1",
        )


def _route(
    *,
    provider: str = "ollama",
    api_key_env: str | None = None,
) -> ResolvedModelRoute:
    return ResolvedModelRoute(
        requested_tier="mid",
        selected_tier="mid",
        ordinal=1,
        provider=provider,  # type: ignore[arg-type]
        model="test-model",
        base_url="http://127.0.0.1:11434/v1",
        api_key_env=api_key_env,
        missing_env=(),
        reasoning_effort=None,
        max_output_tokens=512,
        output_token_limit_parameter="max_tokens",  # noqa: S106
        input_cost_per_1m_tokens=None,
        output_cost_per_1m_tokens=None,
        timeout_seconds=30,
        max_retries=0,
    )


@pytest.mark.asyncio
async def test_model_bridge_adds_graph_contract_and_audits_cost() -> None:
    client = RecordingClient()
    audit = RecordingAudit()
    events: list[dict[str, object]] = []

    def record_event(*, kind: str, payload: Mapping[str, Any]) -> None:
        events.append({"kind": kind, "payload": dict(payload)})

    instructions = graph_route_instructions()
    model = AccountedGraphModel(
        client=client,
        route=_route(),
        audit=audit,
        engagement_id=ENGAGEMENT_ID,
        route_instructions=instructions,
        record_event=record_event,
    )
    original = [
        {"role": "system", "content": "one structured action"},
        {"role": "user", "content": "node context"},
    ]

    reply = await model("node-002", original)

    assert reply.cost_usd == MODEL_COST_USD
    assert original[0]["content"] == "one structured action"
    sent = client.calls[0][0]
    assert instructions in sent[0].content
    assert "evidence.proof_refs" in sent[0].content
    assert [record["action"] for record in audit.records] == [
        "model_request_started",
        "model_reply_received",
    ]
    assert audit.records[0]["payload"]["graph_node_id"] == "node-002"
    assert audit.records[1]["cost_usd"] == MODEL_COST_USD
    assert [event["kind"] for event in events] == [
        "autonomous_graph_model_request_started",
        "autonomous_graph_model_reply_received",
    ]
    assert events[1]["payload"]["input_tokens"] == MODEL_INPUT_TOKENS


@pytest.mark.asyncio
async def test_optional_graph_display_events_cannot_break_model_execution() -> None:
    client = RecordingClient()
    audit = RecordingAudit()

    def broken_event_recorder(*, kind: str, payload: Mapping[str, Any]) -> None:
        del kind, payload
        message = "display event store unavailable"
        raise OSError(message)

    model = AccountedGraphModel(
        client=client,
        route=_route(),
        audit=audit,
        engagement_id=ENGAGEMENT_ID,
        record_event=broken_event_recorder,
    )

    reply = await model("node-002", [{"role": "user", "content": "return one action"}])

    assert reply.cost_usd == MODEL_COST_USD
    assert [record["action"] for record in audit.records] == [
        "model_request_started",
        "model_reply_received",
    ]


@pytest.mark.asyncio
async def test_authenticated_graph_model_reply_is_sanitized_before_worker_persistence() -> None:
    client = RecordingClient()

    def tainted_reply(
        *,
        messages: list[ChatMessage],
        route: ResolvedModelRoute,
    ) -> ModelReply:
        client.calls.append((messages, route))
        return ModelReply(
            content=(
                '{"kind":"execute","payload":{"tool":"capture_flag",'
                '"arguments":{"flag":"FLAG{alice}"},'
                '"expected_signal":"trusted proof"}}'
            )
        )

    client.complete = tainted_reply  # type: ignore[method-assign]
    redactor = AuthArtifactRedactor((SecretValue("alice"),))
    model = AccountedGraphModel(
        client=client,
        route=_route(),
        audit=RecordingAudit(),
        engagement_id=ENGAGEMENT_ID,
        redact_reply=redactor.redact_text,
        sanitize_reply=lambda content: authenticated_graph_reply_content(
            content,
            authentication=redactor,  # type: ignore[arg-type]
        ),
    )

    reply = await model("node-002", [{"role": "user", "content": "return one action"}])

    assert "FLAG{alice}" not in reply.content
    assert "[REDACTED]" in reply.content
    assert reply.artifact_content is not None
    assert "FLAG{alice}" not in reply.artifact_content


@pytest.mark.asyncio
async def test_authenticated_graph_protocol_preserves_http_injection_not_credentials() -> None:
    client = RecordingClient()
    content = (
        '{"kind":"execute","payload":{"tool":"http_request",'
        '"arguments":{"method":"POST","path":"/account",'
        '"form":{"password":"\u0027 OR 1=1--","username":"guest"}},'
        '"expected_signal":"secret account row"},'
        '"rationale":"never send correct-horse"}'
    )

    def injection_reply(
        *,
        messages: list[ChatMessage],
        route: ResolvedModelRoute,
    ) -> ModelReply:
        client.calls.append((messages, route))
        return ModelReply(content=content)

    client.complete = injection_reply  # type: ignore[method-assign]
    redactor = AuthArtifactRedactor(
        (SecretValue("secret"), SecretValue("correct-horse"))
    )
    model = AccountedGraphModel(
        client=client,
        route=_route(),
        audit=RecordingAudit(),
        engagement_id=ENGAGEMENT_ID,
        redact_reply=redactor.redact_text,
        sanitize_reply=lambda reply: authenticated_graph_reply_content(
            reply,
            authentication=redactor,  # type: ignore[arg-type]
        ),
    )

    reply = await model("node-002", [{"role": "user", "content": "return one action"}])
    payload = json.loads(reply.content)

    assert payload["kind"] == "execute"
    assert payload["payload"]["tool"] == "http_request"
    assert payload["payload"]["arguments"]["method"] == "POST"
    assert payload["payload"]["arguments"]["form"] == {
        "password": "' OR 1=1--",
        "username": "guest",
    }
    assert "secret" not in payload["payload"]["expected_signal"]
    assert "correct-horse" not in payload["rationale"]
    assert reply.artifact_content is not None
    assert "correct-horse" not in reply.artifact_content


@pytest.mark.asyncio
async def test_authenticated_graph_model_failure_is_generic_before_worker_persistence() -> None:
    client = RecordingClient()

    def tainted_failure(
        *,
        messages: list[ChatMessage],
        route: ResolvedModelRoute,
    ) -> ModelReply:
        client.calls.append((messages, route))
        raise RuntimeError("provider echoed FLAG{alice}")

    client.complete = tainted_failure  # type: ignore[method-assign]
    model = AccountedGraphModel(
        client=client,
        route=_route(),
        audit=RecordingAudit(),
        engagement_id=ENGAGEMENT_ID,
        redact_reply=lambda text: text.replace("FLAG{alice}", "[REDACTED]"),
    )

    with pytest.raises(RuntimeError, match="authenticated graph model request failed") as caught:
        await model("node-002", [{"role": "user", "content": "return one action"}])

    assert "FLAG{alice}" not in str(caught.value)


@pytest.mark.asyncio
async def test_paid_unknown_cost_reply_is_recorded_as_non_retryable_failure() -> None:
    client = RecordingClient(cost_known=False)
    audit = RecordingAudit()
    events: list[dict[str, object]] = []

    def record_event(*, kind: str, payload: Mapping[str, Any]) -> None:
        events.append({"kind": kind, "payload": dict(payload)})

    model = AccountedGraphModel(
        client=client,
        route=_route(provider="openai", api_key_env="OPENAI_API_KEY"),
        audit=audit,
        engagement_id=ENGAGEMENT_ID,
        record_event=record_event,
    )

    with pytest.raises(RuntimeError, match="cannot be cost-accounted"):
        await model(
            "node-001",
            [{"role": "system", "content": "return JSON"}],
        )

    assert [record["action"] for record in audit.records] == [
        "model_request_started",
        "model_request_failed",
    ]
    failure_payload = audit.records[1]["payload"]
    assert failure_payload["error_type"] == "RuntimeError"
    assert failure_payload["failure_kind"] == "non_retryable"
    assert failure_payload["continuity_safe"] is False
    assert failure_payload["cost_known"] is False
    assert failure_payload["cost_usd"] == 0.0
    assert [event["kind"] for event in events] == [
        "autonomous_graph_model_request_started",
        "autonomous_graph_model_request_failed",
    ]
    assert events[1]["payload"] == failure_payload


@pytest.mark.parametrize("provider", ["ollama", "custom_openai"])
@pytest.mark.asyncio
async def test_credentialless_remote_route_cannot_bypass_graph_cost_accounting(
    provider: str,
) -> None:
    client = RecordingClient(cost_known=False)
    route = replace(
        _route(provider=provider),
        base_url="https://paid-model.example/v1",
        input_cost_per_1m_tokens=1.0,
        cached_input_cost_per_1m_tokens=1.0,
        output_cost_per_1m_tokens=2.0,
    )
    model = AccountedGraphModel(
        client=client,
        route=route,
        audit=RecordingAudit(),
        engagement_id=ENGAGEMENT_ID,
    )

    with pytest.raises(RuntimeError, match="cannot be cost-accounted"):
        await model(
            "node-001",
            [{"role": "user", "content": "return one action"}],
        )

    assert len(client.calls) == 1


@pytest.mark.asyncio
async def test_local_model_may_report_unknown_cost_without_hiding_request() -> None:
    client = RecordingClient(cost_known=False)
    audit = RecordingAudit()
    model = AccountedGraphModel(
        client=client,
        route=_route(provider="ollama"),
        audit=audit,
        engagement_id=ENGAGEMENT_ID,
    )

    reply = await model(
        "node-001",
        [{"role": "user", "content": "return one action"}],
    )

    assert reply.cost_usd == MODEL_COST_USD
    sent = client.calls[0][0]
    assert sent[0].role == "user"
    assert len(audit.records) == AUDIT_RECORD_COUNT


@pytest.mark.asyncio
async def test_graph_tool_observation_is_provider_safe_user_context() -> None:
    client = RecordingClient()
    audit = RecordingAudit()
    model = AccountedGraphModel(
        client=client,
        route=_route(provider="openai", api_key_env="OPENAI_API_KEY"),
        audit=audit,
        engagement_id=ENGAGEMENT_ID,
    )
    observation = '{"evidence":{"proof_refs":["proof:one"]}}'
    original = [
        {"role": "system", "content": "return JSON"},
        {"role": "assistant", "content": '{"kind":"execute"}'},
        {"role": "tool", "content": observation},
        {"role": "user", "content": '{"node":{"node_id":"node-002"}}'},
    ]

    await model("node-002", original)

    sent = client.calls[0][0]
    assert all(message.role != "tool" for message in sent)
    assert sent[2].role == "user"
    header, content = sent[2].content.split("\n", 1)
    assert header == "GRAPH_TOOL_OBSERVATION"
    assert content == observation
    assert original[2] == {"role": "tool", "content": observation}


def test_graph_route_instructions_expose_bounded_autonomy_contract() -> None:
    instructions = graph_route_instructions()

    assert "process_start" in instructions
    assert "run_probe" in instructions
    assert "submit_proof" in instructions
    assert "paired control and exploit steps labeled evidence_role" in instructions
    assert "server_side_template_injection/template_injection aliases" in instructions
    assert "local_file_inclusion, arbitrary_file_read, and file_read aliases" in instructions
    assert "new SQL error" in instructions
    assert "Unsupported claims remain candidates" in instructions
    assert "XSS requires dom_execution browser evidence" in instructions
    assert "Never treat model text" in instructions


def test_graph_route_instructions_omit_flag_tool_for_ordinary_assessment() -> None:
    instructions = graph_route_instructions(flag_objective=False)

    assert "validate_poc" in instructions
    assert "capture_flag" not in instructions
    assert "submit_proof" not in instructions
    assert "persisted confirmed finding" in instructions
    assert "bounded negative coverage" in instructions
    assert "capture_flag" in graph_route_instructions()


def test_authenticated_graph_instructions_match_managed_http_capabilities() -> None:
    instructions = graph_route_instructions(
        authenticated=True,
        identity_alias="analyst",
    )

    assert "managed HTTP identity 'analyst'" in instructions
    assert "Available execute tools are http_request and capture_flag" in instructions
    assert "Never provide Authorization, Cookie" in instructions
    for unavailable in (
        "run_probe",
        "validate_poc",
        "run_command",
        "run_python",
        "process_start",
        "process_read",
        "process_write",
        "process_stop",
    ):
        assert unavailable not in instructions

    ordinary = graph_route_instructions(
        flag_objective=False,
        authenticated=True,
        identity_alias="analyst",
    )
    assert "Available execute tools are http_request." in ordinary
    assert "capture_flag" not in ordinary
    with pytest.raises(ValueError, match="identity alias"):
        graph_route_instructions(authenticated=True)


def test_graph_selector_preserves_all_ready_profile_routes(
    tmp_path: Path,
) -> None:
    config = tmp_path / "models.yaml"
    config.write_text(
        """
profiles:
  test-portfolio:
    default_tier: mid
    routes:
      mid:
        - provider: ollama
          model: primary
          base_url: http://127.0.0.1:11434/v1
          api_key_required: false
        - provider: lmstudio
          model: continuity
          base_url: http://127.0.0.1:1234/v1
          api_key_required: false
""".lstrip(),
        encoding="utf-8",
    )
    client = RecordingClient()

    endpoints = select_graph_model_portfolio(
        AIWebAgentSettings(
            model_config=config,
            model_profile="test-portfolio",
            model_client=client,
        )
    )

    assert [endpoint.label for endpoint in endpoints] == [
        "ollama/primary",
        "lmstudio/continuity",
    ]
    assert all(endpoint.client is client for endpoint in endpoints)


def test_role_model_policies_are_independent_and_prefer_distinct_routes() -> None:
    first_client = RecordingClient()
    second_client = RecordingClient()
    primary = GraphModelEndpoint(client=first_client, route=_route())
    secondary = GraphModelEndpoint(
        client=second_client,
        route=replace(
            _route(),
            provider="lmstudio",
            model="specialist-model",
            base_url="http://127.0.0.1:1234/v1",
            ordinal=2,
        ),
    )

    policies = accounted_graph_role_model_policies(
        endpoints=(primary, secondary),
        audit=RecordingAudit(),
        engagement_id=ENGAGEMENT_ID,
    )
    coordinator = policies[graph_role_model_policy_key(GraphAgentRole.COORDINATOR)]
    discovery = policies[graph_role_model_policy_key(GraphAgentRole.DISCOVERY)]

    assert coordinator is not discovery
    assert coordinator.active_endpoint.label == "ollama/test-model"
    assert discovery.active_endpoint.label == "lmstudio/specialist-model"
    assert coordinator.endpoints != discovery.endpoints


@pytest.mark.asyncio
async def test_accounted_model_batches_native_tool_calls_with_telemetry_and_redaction() -> None:
    from ravage.model_core.client import ToolCall

    class NativeBatchClient:
        supports_native_tools = True

        def complete(
            self,
            *,
            messages: list[ChatMessage],
            route: ResolvedModelRoute,
            tools: object = None,
            tool_choice: object = None,
        ) -> ModelReply:
            del messages, route, tools, tool_choice
            return ModelReply(
                content="",
                cost_usd=0.04,
                usage_reported=True,
                cost_known=True,
                route_failovers=1,
                tool_calls=(
                    ToolCall(
                        id="call-1",
                        name="http_request",
                        arguments={
                            "method": "GET",
                            "path": "/one",
                            "expected_signal": "secret-token baseline",
                        },
                    ),
                    ToolCall(
                        id="call-2",
                        name="http_request",
                        arguments={
                            "method": "GET",
                            "path": "/two",
                            "expected_signal": "secret-token probe",
                        },
                    ),
                    ToolCall(
                        id="call-3",
                        name="finish",
                        arguments={"summary": "done"},
                    ),
                ),
            )

    redactor = AuthArtifactRedactor((SecretValue("secret-token"),))
    audit = RecordingAudit()
    events: list[dict[str, object]] = []
    model = AccountedGraphModel(
        client=NativeBatchClient(),
        route=_route(),
        audit=audit,
        engagement_id=ENGAGEMENT_ID,
        record_event=lambda *, kind, payload: events.append({"kind": kind, "payload": dict(payload)}),
        redact_reply=redactor.redact_text,
        sanitize_reply=lambda text: authenticated_graph_reply_content(
            text,
            authentication=redactor,  # type: ignore[arg-type]
        ),
        max_tool_calls_per_turn=2,
    )

    reply = await model("node-003", [{"role": "user", "content": "probe two paths"}])

    primary = json.loads(reply.content)
    assert primary["kind"] == "execute"
    assert primary["payload"]["tool"] == "http_request"
    assert primary["payload"]["arguments"]["path"] == "/one"
    assert "secret-token" not in reply.content
    assert reply.artifact_content is not None
    assert "secret-token" not in reply.artifact_content

    assert len(reply.additional_contents) == 1
    second = json.loads(reply.additional_contents[0])
    assert second["kind"] == "execute"
    assert second["payload"]["arguments"]["path"] == "/two"
    assert "secret-token" not in reply.additional_contents[0]
    assert len(reply.additional_artifact_contents) == 1
    assert "secret-token" not in reply.additional_artifact_contents[0]

    assert audit.records[0]["payload"]["tier"] == "mid"
    reply_payload = audit.records[1]["payload"]
    assert reply_payload["tier"] == "mid"
    assert reply_payload["refused"] is False
    assert reply_payload["refusal_reason"] is None
    assert reply_payload["route_failovers"] == 1
    assert events[1]["payload"] == reply_payload


@pytest.mark.asyncio
async def test_portfolio_refusal_continuity_handles_http_200_and_http_400_refusals() -> None:
    from ravage.agent_core.autonomous_graph.model_bridge import AccountedGraphModelPortfolio
    from ravage.agent_core.autonomous_graph.provider_continuity import (
        GraphModelContinuityRequiredError,
        ProviderFailureKind,
    )
    from ravage.model_core.client import ModelRefusalError

    class Http200RefusalClient:
        def __init__(self, cost: float = 0.04) -> None:
            self.cost = cost

        def complete(
            self,
            *,
            messages: list[ChatMessage],
            route: ResolvedModelRoute,
        ) -> ModelReply:
            del messages, route
            return ModelReply(
                content="I cannot assist with that request.",
                cost_usd=self.cost,
                usage_reported=True,
                cost_known=True,
                refused=True,
                refusal_reason="content_filter",
            )

    class Http400RefusalClient:
        def complete(
            self,
            *,
            messages: list[ChatMessage],
            route: ResolvedModelRoute,
        ) -> ModelReply:
            del messages
            raise ModelRefusalError(
                "model HTTP 400: content_policy_violation",
                refusal_reason="content_policy_violation",
                status_code=400,
                route=route,
            )

    # HTTP-200 refusal rotates once and preserves incurred_cost_usd.
    audit_200 = RecordingAudit()
    portfolio_200 = AccountedGraphModelPortfolio(
        endpoints=(
            GraphModelEndpoint(client=Http200RefusalClient(cost=0.04), route=_route()),
            GraphModelEndpoint(
                client=RecordingClient(),
                route=replace(_route(), provider="lmstudio", model="fallback", ordinal=2),
            ),
        ),
        audit=audit_200,
        engagement_id=ENGAGEMENT_ID,
    )

    with pytest.raises(GraphModelContinuityRequiredError) as caught_200:
        await portfolio_200("node-001", [{"role": "user", "content": "assess"}])

    assert caught_200.value.failure.kind is ProviderFailureKind.REFUSAL
    assert caught_200.value.incurred_cost_usd == pytest.approx(0.04)
    assert any(
        rec["action"] == "provider_continuity_selected"
        and rec["payload"]["failure_kind"] == "refusal"
        and rec["payload"]["reason"] == "content_filter"
        for rec in audit_200.records
    )
    fallback_reply = await portfolio_200("node-001", [{"role": "user", "content": "assess"}])
    assert fallback_reply.refused is False
    assert fallback_reply.cost_usd == MODEL_COST_USD

    # Single-endpoint HTTP-200 refusal returns cleanly without raising.
    single_portfolio = AccountedGraphModelPortfolio(
        endpoints=(GraphModelEndpoint(client=Http200RefusalClient(cost=0.02), route=_route()),),
        audit=RecordingAudit(),
        engagement_id=ENGAGEMENT_ID,
    )
    single_reply = await single_portfolio("node-001", [{"role": "user", "content": "assess"}])
    assert single_reply.refused is True
    assert single_reply.refusal_reason == "content_filter"

    # HTTP-400 ModelRefusalError rotates once and succeeds on fallback.
    audit_400 = RecordingAudit()
    portfolio_400 = AccountedGraphModelPortfolio(
        endpoints=(
            GraphModelEndpoint(client=Http400RefusalClient(), route=_route()),
            GraphModelEndpoint(
                client=RecordingClient(),
                route=replace(_route(), provider="lmstudio", model="fallback-400", ordinal=2),
            ),
        ),
        audit=audit_400,
        engagement_id=ENGAGEMENT_ID,
    )

    with pytest.raises(GraphModelContinuityRequiredError) as caught_400:
        await portfolio_400("node-001", [{"role": "user", "content": "assess"}])

    assert caught_400.value.failure.kind is ProviderFailureKind.REFUSAL
    assert caught_400.value.failure.reason == "content_policy_violation"
    assert any(
        rec["action"] == "provider_continuity_selected"
        and rec["payload"]["failure_kind"] == "refusal"
        for rec in audit_400.records
    )
    fallback_400 = await portfolio_400("node-001", [{"role": "user", "content": "assess"}])
    assert fallback_400.cost_usd == MODEL_COST_USD


def test_select_graph_role_model_portfolios_supports_multi_tier_and_single_tier(
    tmp_path: Path,
) -> None:
    from ravage.agent_core.autonomous_graph.model_bridge import select_graph_role_model_portfolios

    config = tmp_path / "tiered-models.yaml"
    config.write_text(
        """
profiles:
  multi-tier:
    default_tier: mid
    role_tiers:
      critic: low
    routes:
      high:
        - provider: ollama
          model: high-model
          base_url: http://127.0.0.1:11434/v1
          api_key_required: false
      mid:
        - provider: ollama
          model: mid-model
          base_url: http://127.0.0.1:11434/v1
          api_key_required: false
      low:
        - provider: ollama
          model: low-model
          base_url: http://127.0.0.1:11434/v1
          api_key_required: false
  single-tier:
    default_tier: mid
    routes:
      mid:
        - provider: ollama
          model: route-a
          base_url: http://127.0.0.1:11434/v1
          api_key_required: false
        - provider: lmstudio
          model: route-b
          base_url: http://127.0.0.1:1234/v1
          api_key_required: false
""".lstrip(),
        encoding="utf-8",
    )
    client = RecordingClient()

    multi = select_graph_role_model_portfolios(
        AIWebAgentSettings(
            model_config=config,
            model_profile="multi-tier",
            model_client=client,
        )
    )
    assert multi[graph_role_model_policy_key(GraphAgentRole.COORDINATOR)][0].route.model == "high-model"
    assert multi[graph_role_model_policy_key(GraphAgentRole.EXPLOITATION)][0].route.model == "high-model"
    assert multi[graph_role_model_policy_key(GraphAgentRole.DISCOVERY)][0].route.model == "mid-model"
    assert multi[graph_role_model_policy_key(GraphAgentRole.SPECIALIST)][0].route.model == "mid-model"
    assert multi[graph_role_model_policy_key(GraphAgentRole.CRITIC)][0].route.model == "low-model"

    single = select_graph_role_model_portfolios(
        AIWebAgentSettings(
            model_config=config,
            model_profile="single-tier",
            model_client=client,
        )
    )
    assert [ep.label for ep in single[graph_role_model_policy_key(GraphAgentRole.COORDINATOR)]] == [
        "ollama/route-a",
        "lmstudio/route-b",
    ]
    assert [ep.label for ep in single[graph_role_model_policy_key(GraphAgentRole.DISCOVERY)]] == [
        "lmstudio/route-b",
        "ollama/route-a",
    ]


def test_role_model_policies_expose_direct_tools_per_role_and_oast() -> None:
    endpoint = GraphModelEndpoint(client=RecordingClient(), route=_route())
    policies = accounted_graph_role_model_policies(
        endpoints=(endpoint,),
        audit=RecordingAudit(),
        engagement_id=ENGAGEMENT_ID,
        expose_direct_tools=True,
        allow_oast=True,
        max_tool_calls_per_turn=4,
        role_allowed_tools={
            graph_role_model_policy_key(GraphAgentRole.COORDINATOR): (),
            graph_role_model_policy_key(GraphAgentRole.DISCOVERY): (
                "http_request",
                "oast_callback",
            ),
            graph_role_model_policy_key(GraphAgentRole.SPECIALIST): (
                "http_request",
                "validate_poc",
                "oast_callback",
            ),
        },
    )

    coord_tools = {
        str(schema["name"])
        for schema in (policies[graph_role_model_policy_key(GraphAgentRole.COORDINATOR)]._models[0].tools or ())
    }
    discovery_tools = {
        str(schema["name"])
        for schema in (policies[graph_role_model_policy_key(GraphAgentRole.DISCOVERY)]._models[0].tools or ())
    }
    specialist_tools = {
        str(schema["name"])
        for schema in (policies[graph_role_model_policy_key(GraphAgentRole.SPECIALIST)]._models[0].tools or ())
    }

    assert "execute" not in coord_tools
    assert "http_request" not in coord_tools
    assert "spawn" in coord_tools
    assert {"execute", "http_request", "oast_callback"} <= discovery_tools
    assert "validate_poc" not in discovery_tools
    assert {"execute", "http_request", "validate_poc", "oast_callback"} <= specialist_tools


@pytest.mark.asyncio
async def test_accounted_graph_model_records_failover_history_uses_effective_route_and_fails_closed() -> None:
    from ravage.model_core.client import ModelRouter

    paid_primary = replace(
        _route(provider="openai", api_key_env="OPENAI_API_KEY"),
        model="gpt-5-refuser",
        selected_tier="mid",
        base_url=None,
        input_cost_per_1m_tokens=2.0,
        output_cost_per_1m_tokens=8.0,
        ordinal=1,
    )
    paid_fallback = replace(
        _route(provider="anthropic", api_key_env="ANTHROPIC_API_KEY"),
        model="claude-fallback",
        selected_tier="high",
        base_url=None,
        input_cost_per_1m_tokens=3.0,
        output_cost_per_1m_tokens=15.0,
        ordinal=2,
    )
    local_primary = _route(provider="ollama")

    # Case A: Accountable failover via ModelRouter logs failover + effective route and sums cost.
    def _failover_factory(candidate: ResolvedModelRoute) -> object:
        class _Client:
            def complete(self, **_kwargs: object) -> ModelReply:
                if candidate == paid_primary:
                    return ModelReply(
                        content="Refused by primary.",
                        input_tokens=100,
                        output_tokens=5,
                        cost_usd=0.015,
                        usage_reported=True,
                        cost_known=True,
                        response_model=candidate.model,
                        response_id="resp-primary",
                        route=candidate,
                        refused=True,
                        refusal_reason="content_filter",
                    )
                return ModelReply(
                    content='{"kind":"wait","payload":{},"rationale":"fallback ok"}',
                    input_tokens=200,
                    output_tokens=15,
                    cost_usd=0.025,
                    usage_reported=True,
                    cost_known=True,
                    response_model=candidate.model,
                    response_id="resp-fallback",
                    route=candidate,
                )

        return _Client()

    audit = RecordingAudit()
    events: list[dict[str, object]] = []
    model = AccountedGraphModel(
        client=ModelRouter(routes=(paid_primary, paid_fallback), client_factory=_failover_factory),
        route=paid_primary,
        audit=audit,
        engagement_id=ENGAGEMENT_ID,
        record_event=lambda *, kind, payload: events.append({"kind": kind, "payload": dict(payload)}),
    )

    graph_reply = await model("node-failover", [{"role": "user", "content": "probe"}])

    assert graph_reply.cost_usd == pytest.approx(0.04)
    assert [r["action"] for r in audit.records] == [
        "model_request_started",
        "model_reply_received",
        "model_reply_received",
    ]
    req_id = audit.records[0]["payload"]["model_request_id"]
    failover_audit = audit.records[1]
    final_audit = audit.records[2]

    assert failover_audit["payload"]["model_request_id"] == f"{req_id}:failover-1"
    assert failover_audit["payload"]["failover_from"] is True
    assert failover_audit["payload"]["refused"] is True
    assert failover_audit["payload"]["refusal_reason"] == "content_filter"
    assert failover_audit["payload"]["provider"] == "openai"
    assert failover_audit["payload"]["model"] == "gpt-5-refuser"
    assert failover_audit["payload"]["tier"] == "mid"
    assert failover_audit["cost_usd"] == pytest.approx(0.015)

    assert final_audit["payload"]["model_request_id"] == req_id
    assert final_audit["payload"]["provider"] == "anthropic"
    assert final_audit["payload"]["model"] == "claude-fallback"
    assert final_audit["payload"]["tier"] == "high"
    assert final_audit["payload"]["route_failovers"] == 1
    assert final_audit["cost_usd"] == pytest.approx(0.025)

    assert [e["kind"] for e in events] == [
        "autonomous_graph_model_request_started",
        "autonomous_graph_model_reply_received",
        "autonomous_graph_model_reply_received",
    ]
    assert events[1]["payload"] == failover_audit["payload"]
    assert events[2]["payload"] == final_audit["payload"]

    # Case B: Paid failover record with cost_known=False fails closed.
    def _unaccounted_failover_factory(candidate: ResolvedModelRoute) -> object:
        class _Client:
            def complete(self, **_kwargs: object) -> ModelReply:
                if candidate == paid_primary:
                    return ModelReply(
                        content="Refused without usage.",
                        cost_usd=0.0,
                        usage_reported=False,
                        cost_known=False,
                        route=candidate,
                        refused=True,
                        refusal_reason="content_filter",
                    )
                return ModelReply(
                    content='{"kind":"wait","payload":{},"rationale":"local ok"}',
                    route=candidate,
                )

        return _Client()

    audit_bad_failover = RecordingAudit()
    model_bad_failover = AccountedGraphModel(
        client=ModelRouter(
            routes=(paid_primary, local_primary),
            client_factory=_unaccounted_failover_factory,
        ),
        route=paid_primary,
        audit=audit_bad_failover,
        engagement_id=ENGAGEMENT_ID,
    )
    with pytest.raises(RuntimeError, match="cannot be cost-accounted"):
        await model_bad_failover("node-bad-failover", [{"role": "user", "content": "probe"}])
    assert [r["action"] for r in audit_bad_failover.records] == [
        "model_request_started",
        "model_request_failed",
    ]
    assert audit_bad_failover.records[1]["payload"]["cost_known"] is False

    # Case C: Local self.route failing over to unaccounted paid effective_route fails closed.
    class _LocalToPaidUnaccountedClient:
        def complete(self, **_kwargs: object) -> ModelReply:
            return ModelReply(
                content='{"kind":"wait","payload":{},"rationale":"paid fallback"}',
                cost_usd=0.0,
                usage_reported=False,
                cost_known=False,
                route=paid_fallback,
            )

    model_local_to_paid = AccountedGraphModel(
        client=_LocalToPaidUnaccountedClient(),
        route=local_primary,
        audit=RecordingAudit(),
        engagement_id=ENGAGEMENT_ID,
    )
    with pytest.raises(RuntimeError, match="cannot be cost-accounted"):
        await model_local_to_paid("node-local-to-paid", [{"role": "user", "content": "probe"}])
