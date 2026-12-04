# Provider errors include route-specific accountability context.
# ruff: noqa: EM101, EM102, TRY003

from __future__ import annotations

import asyncio
import json
import os
from contextlib import suppress
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol
from uuid import uuid4

from ravage.agent_core.ai_agent import (
    AIWebAgentSettings,
    ChatClient,
    ChatMessage,
    ModelReply,
)
from ravage.agent_core.autonomous_graph.models import GraphAgentRole, GraphMessageKind
from ravage.agent_core.autonomous_graph.protocol import (
    GraphActionKind,
    parse_worker_action,
)
from ravage.agent_core.autonomous_graph.provider_continuity import (
    GraphModelContinuityRequiredError,
    ProviderFailure,
    ProviderFailureKind,
    classify_provider_failure,
)
from ravage.agent_core.autonomous_graph.worker import GraphModelReply
from ravage.agent_core.tool_schemas import (
    graph_worker_tool_schemas,
    tool_call_to_graph_action_dict,
)
from ravage.model_core.client import (
    callable_accepts_kwarg,
    client_supports_native_tools,
)
from ravage.model_core.providers import (
    ModelTier,
    ResolvedModelRoute,
    load_model_registry,
    ready_model_routes,
    resolve_model_routes,
    resolve_ready_routes_for_tier,
    resolve_role_tier,
    route_is_nonbillable_local,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from typing import Any
    from uuid import UUID

    from ravage.auth.runtime import ManagedAttackAuthentication

_GRAPH_TOOL_OBSERVATION_HEADER = "GRAPH_TOOL_OBSERVATION"
_AUTHENTICATED_GRAPH_ROOT_KEYS = ("kind", "payload", "rationale")
_AUTHENTICATED_GRAPH_PAYLOAD_KEYS = (
    "arguments",
    "body",
    "evidence_refs",
    "expected_signal",
    "hypothesis",
    "lease_limit",
    "message_kind",
    "name",
    "objective",
    "summary",
    "target_id",
    "timeout_seconds",
    "tool",
)
_AUTHENTICATED_GRAPH_ARGUMENT_KEYS = (
    "body",
    "data",
    "flag",
    "form",
    "headers",
    "json",
    "method",
    "path",
    "reason",
    "timeout_seconds",
    "url",
)
_AUTHENTICATED_GRAPH_OBJECTIVE_KEYS = (
    "endpoint",
    "evidence_refs",
    "expected_signal",
    "family",
    "inputs",
    "instruction",
    "strategy",
)
_AUTHENTICATED_GRAPH_HYPOTHESIS_KEYS = (
    "basis_evidence_refs",
    "claim",
    "falsification_signal",
    "next_discriminating_test",
    "required_capabilities",
    "support_signal",
)
_AUTHENTICATED_GRAPH_PARAMETER_KEYS = (
    "email",
    "login",
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "user",
    "username",
)
_AUTHENTICATED_GRAPH_HTTP_METHODS = (
    "DELETE",
    "GET",
    "HEAD",
    "OPTIONS",
    "PATCH",
    "POST",
    "PUT",
    "delete",
    "get",
    "head",
    "options",
    "patch",
    "post",
    "put",
)


class GraphModelAudit(Protocol):
    def record(
        self,
        *,
        engagement_id: UUID,
        actor: str,
        action: str,
        payload: Mapping[str, Any],
        cost_usd: float = 0.0,
    ) -> None: ...


class GraphEventRecorder(Protocol):
    def __call__(
        self,
        *,
        kind: str,
        payload: Mapping[str, Any],
    ) -> object: ...


@dataclass(frozen=True)
class GraphModelEndpoint:
    client: object
    route: ResolvedModelRoute

    @property
    def label(self) -> str:
        return f"{self.route.provider}/{self.route.model}"


class AccountedGraphModel:
    """Async graph model bridge with per-node and global cost receipts."""

    def __init__(  # noqa: PLR0913 - route dependencies are explicit.
        self,
        *,
        client: object,
        route: ResolvedModelRoute,
        audit: GraphModelAudit,
        engagement_id: UUID,
        route_instructions: str = "",
        record_event: GraphEventRecorder | None = None,
        redact_reply: Callable[[str], str] | None = None,
        sanitize_reply: Callable[[str], str] | None = None,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: str | Mapping[str, Any] | None = "auto",
        enable_native_tools: bool = True,
        flag_objective: bool = True,
        allowed_tools: Sequence[str] | None = None,
        expose_direct_tools: bool = False,
        allow_oast: bool = False,
        max_tool_calls_per_turn: int = 1,
    ) -> None:
        self.client = client
        self.route = route
        self.audit = audit
        self.engagement_id = engagement_id
        self.route_instructions = route_instructions.strip()
        self.record_event = record_event
        self.redact_reply = redact_reply
        self.sanitize_reply = sanitize_reply
        self.enable_native_tools = enable_native_tools
        self.flag_objective = flag_objective
        self.allowed_tools = tuple(allowed_tools) if allowed_tools is not None else None
        self.expose_direct_tools = expose_direct_tools
        self.allow_oast = allow_oast
        self.max_tool_calls_per_turn = _clamp_max_tool_calls_per_turn(max_tool_calls_per_turn)
        self.tools: Sequence[Mapping[str, Any]] | None = (
            tools
            if tools is not None
            else (
                graph_worker_tool_schemas(
                    flag_objective=flag_objective,
                    authenticated=redact_reply is not None,
                    allowed_tools=self.allowed_tools,
                    expose_direct_tools=expose_direct_tools,
                    allow_oast=allow_oast,
                )
                if enable_native_tools
                else None
            )
        )
        self.tool_choice = tool_choice if self.tools else None

    async def __call__(
        self,
        node_id: str,
        messages: list[dict[str, str]],
    ) -> GraphModelReply:
        request_id = str(uuid4())
        request_payload = {
            "model_request_id": request_id,
            "graph_node_id": node_id,
            "provider": self.route.provider,
            "model": self.route.model,
            "tier": self.route.selected_tier,
            "execution_route": "autonomous_agent_graph",
        }
        self.audit.record(
            engagement_id=self.engagement_id,
            actor="model",
            action="model_request_started",
            payload=request_payload,
        )
        self._record_event("autonomous_graph_model_request_started", request_payload)
        failover_cost = 0.0
        try:
            reply = await asyncio.to_thread(
                _complete_model,
                self.client,
                messages=_augment_messages(
                    messages,
                    route_instructions=self.route_instructions,
                ),
                route=self.route,
                tools=self.tools if self.enable_native_tools else None,
                tool_choice=self.tool_choice if self.enable_native_tools else None,
            )
            effective_route = (
                reply.route
                if isinstance(getattr(reply, "route", None), ResolvedModelRoute)
                else self.route
            )
            for idx, rec in enumerate(getattr(reply, "failover_history", ()), start=1):
                if rec.route is not None:
                    _require_accountable_reply(
                        route=rec.route,
                        reply=ModelReply(
                            content="",
                            input_tokens=rec.input_tokens,
                            cached_input_tokens=rec.cached_input_tokens,
                            cache_creation_input_tokens=rec.cache_creation_input_tokens,
                            output_tokens=rec.output_tokens,
                            cost_usd=rec.cost_usd,
                            usage_reported=rec.usage_reported,
                            cost_known=rec.cost_known,
                            response_model=rec.response_model,
                            response_id=rec.response_id,
                            route=rec.route,
                            refused=rec.refused,
                            refusal_reason=rec.reason,
                        ),
                    )
                failover_tier = (
                    rec.route.selected_tier
                    if isinstance(rec.route, ResolvedModelRoute)
                    else self.route.selected_tier
                )
                failover_payload = {
                    **request_payload,
                    "model_request_id": f"{request_id}:failover-{idx}",
                    "provider": rec.from_provider,
                    "model": rec.from_model,
                    "tier": failover_tier,
                    "input_tokens": rec.input_tokens,
                    "cached_input_tokens": rec.cached_input_tokens,
                    "cache_creation_input_tokens": rec.cache_creation_input_tokens,
                    "output_tokens": rec.output_tokens,
                    "cost_usd": rec.cost_usd,
                    "usage_reported": rec.usage_reported,
                    "cost_known": rec.cost_known,
                    "response_model": rec.response_model,
                    "response_id": rec.response_id,
                    "refused": bool(rec.refused),
                    "refusal_reason": rec.reason,
                    "route_failovers": 0,
                    "failover_from": True,
                }
                self.audit.record(
                    engagement_id=self.engagement_id,
                    actor="model",
                    action="model_reply_received",
                    payload=failover_payload,
                    cost_usd=rec.cost_usd,
                )
                self._record_event("autonomous_graph_model_reply_received", failover_payload)
                failover_cost += max(rec.cost_usd, 0.0)
            _require_accountable_reply(
                route=effective_route,
                reply=reply,
            )
        except Exception as exc:
            failure = classify_provider_failure(exc)
            failure_payload = {
                **request_payload,
                "error_type": type(exc).__name__,
                "failure_kind": failure.kind.value,
                "continuity_safe": failure.retryable,
                "cost_usd": 0.0,
                "cost_known": failure.retryable,
            }
            self.audit.record(
                engagement_id=self.engagement_id,
                actor="model",
                action="model_request_failed",
                payload=failure_payload,
            )
            self._record_event("autonomous_graph_model_request_failed", failure_payload)
            if self.redact_reply is not None and not failure.retryable:
                message = "authenticated graph model request failed"
                raise RuntimeError(message) from None
            raise
        refused = bool(getattr(reply, "refused", False))
        refusal_reason = getattr(reply, "refusal_reason", None)
        route_failovers = int(getattr(reply, "route_failovers", 0) or 0)
        reply_payload = {
            **request_payload,
            "provider": effective_route.provider,
            "model": effective_route.model,
            "tier": effective_route.selected_tier,
            "input_tokens": reply.input_tokens,
            "cached_input_tokens": reply.cached_input_tokens,
            "cache_creation_input_tokens": getattr(reply, "cache_creation_input_tokens", 0),
            "output_tokens": reply.output_tokens,
            "cost_usd": reply.cost_usd,
            "usage_reported": reply.usage_reported,
            "cost_known": reply.cost_known,
            "response_model": reply.response_model,
            "response_id": reply.response_id,
            "system_fingerprint": reply.system_fingerprint,
            "service_tier": reply.service_tier,
            "refused": refused,
            "refusal_reason": refusal_reason,
            "route_failovers": route_failovers,
        }
        self.audit.record(
            engagement_id=self.engagement_id,
            actor="model",
            action="model_reply_received",
            payload=reply_payload,
            cost_usd=reply.cost_usd,
        )
        self._record_event("autonomous_graph_model_reply_received", reply_payload)
        raw_contents = _reply_protocol_contents(
            reply,
            max_tool_calls=self.max_tool_calls_per_turn,
        )
        prepared = tuple(self._prepare_protocol_content(item) for item in raw_contents)
        protocol_content, artifact_content = prepared[0]
        additional_contents = tuple(item[0] for item in prepared[1:])
        additional_artifact_contents = (
            tuple(item[1] for item in prepared[1:])
            if self.redact_reply is not None
            else ()
        )
        return GraphModelReply(
            content=protocol_content,
            cost_usd=reply.cost_usd + failover_cost,
            artifact_content=(artifact_content if self.redact_reply is not None else None),
            refused=refused,
            refusal_reason=refusal_reason,
            additional_contents=additional_contents,
            additional_artifact_contents=additional_artifact_contents,
        )

    def _prepare_protocol_content(self, raw_content: str) -> tuple[str, str]:
        artifact_content = self.redact_reply(raw_content) if self.redact_reply else raw_content
        protocol_content = raw_content
        if self.sanitize_reply is not None:
            try:
                protocol_content = self.sanitize_reply(raw_content)
            except Exception:  # noqa: BLE001 - worker owns invalid-action handling.
                protocol_content = artifact_content
        return protocol_content, artifact_content

    def _record_event(self, kind: str, payload: Mapping[str, Any]) -> None:
        if self.record_event is not None:
            with suppress(Exception):
                self.record_event(kind=kind, payload=payload)


class AccountedGraphModelPortfolio:
    """Use one route at a time and request at most one accounted continuity hop."""

    def __init__(  # noqa: PLR0913 - route dependencies are explicit.
        self,
        *,
        endpoints: tuple[GraphModelEndpoint, ...],
        audit: GraphModelAudit,
        engagement_id: UUID,
        route_instructions: str = "",
        record_event: GraphEventRecorder | None = None,
        redact_reply: Callable[[str], str] | None = None,
        sanitize_reply: Callable[[str], str] | None = None,
        enable_native_tools: bool = True,
        flag_objective: bool = True,
        allowed_tools: Sequence[str] | None = None,
        expose_direct_tools: bool = False,
        allow_oast: bool = False,
        max_tool_calls_per_turn: int = 1,
    ) -> None:
        if not endpoints:
            raise ValueError("graph model portfolio requires at least one endpoint")
        self.endpoints = endpoints
        self.audit = audit
        self.engagement_id = engagement_id
        self.route_instructions = route_instructions
        self.enable_native_tools = enable_native_tools
        self.flag_objective = flag_objective
        self.allowed_tools = tuple(allowed_tools) if allowed_tools is not None else None
        self.expose_direct_tools = expose_direct_tools
        self.allow_oast = allow_oast
        self.max_tool_calls_per_turn = _clamp_max_tool_calls_per_turn(max_tool_calls_per_turn)
        self._active_index = 0
        self._continuity_hops = 0
        self._lock = asyncio.Lock()
        self._sanitize_terminal_failures = redact_reply is not None
        self._models = tuple(
            AccountedGraphModel(
                client=endpoint.client,
                route=endpoint.route,
                audit=audit,
                engagement_id=engagement_id,
                route_instructions=route_instructions,
                record_event=record_event,
                redact_reply=redact_reply,
                sanitize_reply=sanitize_reply,
                enable_native_tools=enable_native_tools,
                flag_objective=flag_objective,
                allowed_tools=self.allowed_tools,
                expose_direct_tools=expose_direct_tools,
                allow_oast=allow_oast,
                max_tool_calls_per_turn=self.max_tool_calls_per_turn,
            )
            for endpoint in endpoints
        )

    @property
    def active_endpoint(self) -> GraphModelEndpoint:
        return self.endpoints[self._active_index]

    async def __call__(
        self,
        node_id: str,
        messages: list[dict[str, str]],
    ) -> GraphModelReply:
        async with self._lock:
            index = self._active_index
        try:
            reply = await self._models[index](node_id, messages)
        except Exception as exc:
            failure = classify_provider_failure(exc)
            if not failure.retryable:
                raise
            async with self._lock:
                if index < self._active_index:
                    next_index = self._active_index
                elif self._continuity_hops < 1 and self._active_index + 1 < len(self.endpoints):
                    self._active_index += 1
                    self._continuity_hops += 1
                    next_index = self._active_index
                else:
                    if self._sanitize_terminal_failures:
                        message = "authenticated graph model request failed"
                        raise RuntimeError(message) from None
                    raise
            previous = self.endpoints[index]
            selected = self.endpoints[next_index]
            incurred_cost = sum(
                max(float(getattr(record, "cost_usd", 0.0) or 0.0), 0.0)
                for record in getattr(exc, "failover_history", ())
            )
            self.audit.record(
                engagement_id=self.engagement_id,
                actor="model",
                action="provider_continuity_selected",
                payload={
                    "graph_node_id": node_id,
                    "failure_kind": failure.kind.value,
                    "reason": failure.reason,
                    "from_provider": previous.route.provider,
                    "from_model": previous.route.model,
                    "to_provider": selected.route.provider,
                    "to_model": selected.route.model,
                    "max_retries": 1,
                },
            )
            raise GraphModelContinuityRequiredError(
                failure=failure,
                from_route=previous.label,
                to_route=selected.label,
                incurred_cost_usd=incurred_cost,
            ) from exc
        if reply.refused:
            next_index: int | None = None
            async with self._lock:
                if index < self._active_index:
                    next_index = self._active_index
                elif self._continuity_hops < 1 and self._active_index + 1 < len(self.endpoints):
                    self._active_index += 1
                    self._continuity_hops += 1
                    next_index = self._active_index
            if next_index is not None:
                previous = self.endpoints[index]
                selected = self.endpoints[next_index]
                reason = reply.refusal_reason or "provider_refused_request"
                failure = ProviderFailure(
                    kind=ProviderFailureKind.REFUSAL,
                    retryable=True,
                    reason=reason,
                )
                self.audit.record(
                    engagement_id=self.engagement_id,
                    actor="model",
                    action="provider_continuity_selected",
                    payload={
                        "graph_node_id": node_id,
                        "failure_kind": failure.kind.value,
                        "reason": reason,
                        "from_provider": previous.route.provider,
                        "from_model": previous.route.model,
                        "to_provider": selected.route.provider,
                        "to_model": selected.route.model,
                        "max_retries": 1,
                    },
                )
                raise GraphModelContinuityRequiredError(
                    failure=failure,
                    from_route=previous.label,
                    to_route=selected.label,
                    incurred_cost_usd=reply.cost_usd,
                )
        return reply


def graph_role_model_policy_key(role: GraphAgentRole) -> str:
    """Return the credential-free policy ID persisted in runtime bindings."""
    return f"role-model:{role.value}"


def accounted_graph_role_model_policies(  # noqa: PLR0913 - route dependencies are explicit.
    *,
    endpoints: tuple[GraphModelEndpoint, ...],
    audit: GraphModelAudit,
    engagement_id: UUID,
    route_instructions: str = "",
    record_event: GraphEventRecorder | None = None,
    redact_reply: Callable[[str], str] | None = None,
    sanitize_reply: Callable[[str], str] | None = None,
    enable_native_tools: bool = True,
    flag_objective: bool = True,
    allowed_tools: Sequence[str] | None = None,
    role_endpoints: Mapping[str, tuple[GraphModelEndpoint, ...]] | None = None,
    expose_direct_tools: bool = False,
    role_allowed_tools: Mapping[str | GraphAgentRole, Sequence[str]] | None = None,
    allow_oast: bool = False,
    max_tool_calls_per_turn: int = 1,
) -> dict[str, AccountedGraphModelPortfolio]:
    """Build independent, role-addressable portfolios outside graph state."""
    if not endpoints:
        raise ValueError("graph role model policies require at least one endpoint")
    clamped_max_calls = _clamp_max_tool_calls_per_turn(max_tool_calls_per_turn)
    policies: dict[str, AccountedGraphModelPortfolio] = {}
    for policy_key, portfolio in graph_role_endpoint_portfolios(
        endpoints,
        role_endpoints=role_endpoints,
    ).items():
        effective_allowed_tools = _role_tools_for_policy_key(
            policy_key,
            role_allowed_tools=role_allowed_tools,
            default_allowed_tools=allowed_tools,
        )
        policies[policy_key] = AccountedGraphModelPortfolio(
            endpoints=portfolio,
            audit=audit,
            engagement_id=engagement_id,
            route_instructions=route_instructions,
            record_event=record_event,
            redact_reply=redact_reply,
            sanitize_reply=sanitize_reply,
            enable_native_tools=enable_native_tools,
            flag_objective=flag_objective,
            allowed_tools=effective_allowed_tools,
            expose_direct_tools=expose_direct_tools,
            allow_oast=allow_oast,
            max_tool_calls_per_turn=clamped_max_calls,
        )
    return policies


def authenticated_graph_reply_content(
    content: str,
    *,
    authentication: ManagedAttackAuthentication,
) -> str:
    """Return one validated, secret-safe graph action for worker execution/state."""
    action = parse_worker_action(content)
    safe = authentication.redact_protocol(
        action.to_json(),
        protected_keys={
            (): _AUTHENTICATED_GRAPH_ROOT_KEYS,
            ("payload",): _AUTHENTICATED_GRAPH_PAYLOAD_KEYS,
            ("payload", "arguments"): _AUTHENTICATED_GRAPH_ARGUMENT_KEYS,
            ("payload", "arguments", "form"): _AUTHENTICATED_GRAPH_PARAMETER_KEYS,
            ("payload", "arguments", "json"): _AUTHENTICATED_GRAPH_PARAMETER_KEYS,
            ("payload", "hypothesis"): _AUTHENTICATED_GRAPH_HYPOTHESIS_KEYS,
            ("payload", "objective"): _AUTHENTICATED_GRAPH_OBJECTIVE_KEYS,
        },
        protected_field_values={
            ("kind",): tuple(item.value for item in GraphActionKind),
            ("payload", "arguments", "method"): _AUTHENTICATED_GRAPH_HTTP_METHODS,
            ("payload", "message_kind"): tuple(item.value for item in GraphMessageKind),
            ("payload", "tool"): ("capture_flag", "http_request"),
        },
    )
    if not isinstance(safe, dict):
        raise TypeError("authenticated graph action redaction must preserve mappings")
    encoded = json.dumps(safe, ensure_ascii=False, sort_keys=True)
    parse_worker_action(encoded)
    return encoded


def graph_role_endpoint_portfolios(
    endpoints: tuple[GraphModelEndpoint, ...],
    *,
    role_endpoints: Mapping[str, tuple[GraphModelEndpoint, ...]] | None = None,
) -> dict[str, tuple[GraphModelEndpoint, ...]]:
    """Resolve deterministic credential-free endpoint order for every role."""
    if not endpoints:
        raise ValueError("graph role endpoint portfolios require at least one endpoint")
    if role_endpoints is None:
        return {
            graph_role_model_policy_key(role): _role_preferred_endpoints(endpoints, role=role)
            for role in GraphAgentRole
        }
    resolved: dict[str, tuple[GraphModelEndpoint, ...]] = {}
    for role in GraphAgentRole:
        policy_key = graph_role_model_policy_key(role)
        candidate = role_endpoints.get(policy_key)
        if candidate:
            resolved[policy_key] = tuple(candidate)
        else:
            resolved[policy_key] = _role_preferred_endpoints(endpoints, role=role)
    return resolved


def _role_preferred_endpoints(
    endpoints: tuple[GraphModelEndpoint, ...],
    *,
    role: GraphAgentRole,
) -> tuple[GraphModelEndpoint, ...]:
    """Prefer different ready routes by role while retaining bounded continuity."""
    offsets = {
        GraphAgentRole.COORDINATOR: 0,
        GraphAgentRole.DISCOVERY: 1,
        GraphAgentRole.CRITIC: 2,
        GraphAgentRole.EXPLOITATION: 0,
        GraphAgentRole.VALIDATOR: 1,
        GraphAgentRole.SPECIALIST: 1,
    }
    offset = offsets[role] % len(endpoints)
    return endpoints[offset:] + endpoints[:offset]


def _role_tools_for_policy_key(
    policy_key: str,
    *,
    role_allowed_tools: Mapping[str | GraphAgentRole, Sequence[str]] | None,
    default_allowed_tools: Sequence[str] | None,
) -> Sequence[str] | None:
    if role_allowed_tools is None:
        return default_allowed_tools
    if policy_key in role_allowed_tools:
        return role_allowed_tools[policy_key]
    for role in GraphAgentRole:
        if graph_role_model_policy_key(role) == policy_key:
            if role.value in role_allowed_tools:
                return role_allowed_tools[role.value]
            if role in role_allowed_tools:
                return role_allowed_tools[role]
            break
    return default_allowed_tools


def _route_identity_key(route: ResolvedModelRoute) -> tuple[object, ...]:
    return (
        route.selected_tier,
        route.ordinal,
        route.provider,
        route.model,
        route.base_url,
        route.reasoning_effort,
    )


def select_graph_model(
    settings: AIWebAgentSettings,
) -> tuple[object, ResolvedModelRoute]:
    endpoint = select_graph_model_portfolio(settings)[0]
    return endpoint.client, endpoint.route


def select_graph_model_portfolio(
    settings: AIWebAgentSettings,
    *,
    tier: ModelTier | None = None,
    role: GraphAgentRole | str | None = None,
) -> tuple[GraphModelEndpoint, ...]:
    registry = load_model_registry(settings.model_config)
    if tier is None and role is None:
        routes = resolve_model_routes(
            registry,
            profile_name=settings.model_profile,
            tier=settings.model_tier,
        )
        ready = ready_model_routes(routes)
    else:
        if tier is not None:
            effective_tier: ModelTier = tier
        else:
            profile = registry.profiles.get(settings.model_profile)
            if profile is None:
                # Delegate to resolve_model_routes for the exact ValueError message.
                resolve_model_routes(
                    registry,
                    profile_name=settings.model_profile,
                    tier=settings.model_tier,
                )
                raise AssertionError("unreachable")
            role_name = role.value if isinstance(role, GraphAgentRole) else role
            effective_tier = resolve_role_tier(
                profile,
                role_name,
                default_tier=settings.model_tier,
            )
        ready = resolve_ready_routes_for_tier(
            registry,
            profile_name=settings.model_profile,
            tier=effective_tier,
            fallback_tier=settings.model_tier,
        )
        routes = (
            ready
            if ready
            else resolve_model_routes(
                registry,
                profile_name=settings.model_profile,
                tier=effective_tier,
            )
        )
    if not ready:
        missing = sorted(
            {
                item
                for route in routes
                for item in route.missing_env
                if item and not os.environ.get(item)
            }
        )
        message = "no ready model route for autonomous agent graph"
        if missing:
            message += f"; missing env: {', '.join(missing)}"
        missing_pricing = sorted(
            {field for route in routes for field in route.missing_pricing}
        )
        if missing_pricing:
            message += f"; missing pricing: {', '.join(missing_pricing)}"
        transport_issues = sorted(
            {
                route.transport_issue
                for route in routes
                if route.transport_issue is not None
            }
        )
        if transport_issues:
            message += f"; transport issues: {', '.join(transport_issues)}"
        raise RuntimeError(message)
    return tuple(
        GraphModelEndpoint(
            client=settings.model_client or ChatClient(route),
            route=route,
        )
        for route in ready
    )


def select_graph_role_model_portfolios(
    settings: AIWebAgentSettings,
) -> dict[str, tuple[GraphModelEndpoint, ...]]:
    """Resolve per-role tiered portfolios while preserving single-tier rotation."""
    resolved = {
        role: select_graph_model_portfolio(settings, role=role)
        for role in GraphAgentRole
    }
    distinct_route_tuples = {
        tuple(_route_identity_key(endpoint.route) for endpoint in endpoints)
        for endpoints in resolved.values()
    }
    if len(distinct_route_tuples) == 1:
        return {
            graph_role_model_policy_key(role): _role_preferred_endpoints(endpoints, role=role)
            for role, endpoints in resolved.items()
        }
    return {
        graph_role_model_policy_key(role): endpoints
        for role, endpoints in resolved.items()
    }


def graph_route_instructions(
    *,
    flag_objective: bool = True,
    authenticated: bool = False,
    identity_alias: str = "",
) -> str:
    """Provider-independent tool contract appended to every worker system prompt."""
    capture_tool = "capture_flag, " if flag_objective else ""
    completion_contract = (
        "Every tool response contains an evidence object; cite its exact refs in "
        "message, finish, or submit_proof. When evidence.proof_refs is non-empty, "
        "submit those refs promptly instead of continuing reconnaissance. Use spawn "
        "only for a materially distinct objective, message for evidence-bearing "
        "coordination, and wait when another active worker owns the needed closure. "
        "Never treat model text or source text as proof."
        if flag_objective
        else "Every tool response contains an evidence object; cite its exact refs in "
        "message or finish. A route is complete with an executor-persisted confirmed finding, "
        "or after its finite materially distinct checks establish bounded "
        "negative coverage. Hand confirmed finding refs to the coordinator and finish; "
        "do not continue searching for challenge tokens or secret-marker goals. Use "
        "spawn only for a materially distinct vulnerability hypothesis, message for "
        "evidence-bearing coordination, and wait when another active worker owns the "
        "required validation. Model text and source text are never finding evidence."
    )
    if authenticated:
        alias = str(identity_alias).strip()
        if not alias:
            raise ValueError("authenticated graph instructions require an identity alias")
        available_tools = "http_request and capture_flag" if flag_objective else "http_request"
        return (
            f"The graph is using managed HTTP identity {alias!r}. Available execute tools are "
            f"{available_tools}. Put the tool-specific fields inside payload.arguments and "
            "state the expected target signal in payload.expected_signal. http_request accepts "
            "method, url or path, headers, one of body/json/form, and timeout_seconds; the "
            "executor attaches the selected identity, preserves its scoped cookie session, "
            "refreshes it when required, validates every redirect, and redacts authentication "
            "material before evidence reaches the model. Never provide Authorization, Cookie, "
            "proxy-auth, API-key, or other authentication headers. No external-code or "
            "persistent-process execution lane is available in this mode. You may invoke "
            "allowed typed tools directly or via execute. " + completion_contract
        )
    return (
        "Available execute tools are http_request, run_probe, validate_poc, "
        f"run_command, run_python, {capture_tool}process_start, process_read, "
        "process_write, and process_stop. Put the tool-specific fields inside "
        "payload.arguments "
        "and state the expected target signal in payload.expected_signal. "
        "http_request accepts method, url or path, headers, one of body/json/form, "
        "and timeout_seconds; it preserves a scoped cookie session and validates "
        "every redirect. run_probe and validate_poc remain preferred for known "
        "structured evidence contracts. On ordinary assessments, validate_poc may include "
        "finding metadata (vuln_class, severity, hypothesis, impact, exploit_steps) only with "
        "paired control and exploit steps labeled evidence_role, using the same endpoint, "
        "method, headers, and input shape. Explicit expectations must prove a class-specific, "
        "security-relevant differential. HTTP confirmation supports sql_injection; ssti with "
        "server_side_template_injection/template_injection aliases; and path_traversal with lfi, "
        "local_file_inclusion, arbitrary_file_read, and file_read aliases. SQLi requires "
        "injection input plus a new SQL error; SSTI requires a template expression plus a "
        "computed marker absent control; traversal requires traversal input plus known file "
        "content absent control. Unsupported claims remain candidates; IDOR, authorization, "
        "SSRF, and other classes require a trusted typed validator. The executor derives evidence "
        "and provenance. Plain reflection is not XSS confirmation; XSS requires dom_execution "
        "browser evidence. "
        "run_command/run_python output and persistent process output may guide work "
        "but cannot by themselves invent target facts. You may invoke allowed typed "
        "tools directly or via execute. " + completion_contract
    )


def _complete_model(
    client: object,
    *,
    messages: list[dict[str, str]],
    route: ResolvedModelRoute,
    tools: Sequence[Mapping[str, Any]] | None = None,
    tool_choice: str | Mapping[str, Any] | None = None,
) -> ModelReply:
    allow_tools = bool(tools) and client_supports_native_tools(client)
    complete = getattr(client, "complete", None)
    if callable(complete):
        chat_messages = [
            ChatMessage(
                role=str(message.get("role") or ""),
                content=str(message.get("content") or ""),
            )
            for message in messages
        ]
        kwargs: dict[str, Any] = {"messages": chat_messages, "route": route}
        if allow_tools and callable_accepts_kwarg(complete, "tools"):
            kwargs["tools"] = tools
            if tool_choice is not None and callable_accepts_kwarg(complete, "tool_choice"):
                kwargs["tool_choice"] = tool_choice
        reply = complete(**kwargs)
    else:
        chat = getattr(client, "chat", None)
        if not callable(chat):
            raise TypeError("model client must define complete(...) or chat(...)")
        chat_kwargs: dict[str, Any] = {}
        if allow_tools and callable_accepts_kwarg(chat, "tools"):
            chat_kwargs["tools"] = tools
            if tool_choice is not None and callable_accepts_kwarg(chat, "tool_choice"):
                chat_kwargs["tool_choice"] = tool_choice
        reply = chat(messages, **chat_kwargs)
    if not isinstance(reply, ModelReply):
        raise TypeError("model client must return ModelReply")
    return reply


def _clamp_max_tool_calls_per_turn(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("max_tool_calls_per_turn must be an integer")
    return max(1, min(value, 8))


def _reply_protocol_contents(
    reply: ModelReply,
    *,
    max_tool_calls: int = 1,
) -> tuple[str, ...]:
    """Normalize up to ``max_tool_calls`` native tool calls, or fall back to ``reply.content``."""
    limit = _clamp_max_tool_calls_per_turn(max_tool_calls)
    if reply.tool_calls:
        return tuple(
            json.dumps(
                tool_call_to_graph_action_dict(tool_call),
                ensure_ascii=False,
                sort_keys=True,
            )
            for tool_call in reply.tool_calls[:limit]
        )
    return (reply.content,)


def _reply_protocol_content(reply: ModelReply) -> str:
    """Prefer native ``reply.tool_calls[0]`` and fall back to ``reply.content``."""
    return _reply_protocol_contents(reply, max_tool_calls=1)[0]


def _require_accountable_reply(
    *,
    route: ResolvedModelRoute,
    reply: ModelReply,
) -> None:
    if route_is_nonbillable_local(route) or reply.cost_known:
        return
    raise RuntimeError(
        "paid autonomous-graph response cannot be cost-accounted: "
        f"provider={route.provider} model={route.model}"
    )


def _augment_messages(
    messages: list[dict[str, str]],
    *,
    route_instructions: str,
) -> list[dict[str, str]]:
    copied = [_provider_safe_message(message) for message in messages]
    if not route_instructions:
        return copied
    for message in copied:
        if message["role"] == "system":
            message["content"] = f"{message['content']}\n\n{route_instructions}"
            return copied
    return [
        {"role": "system", "content": route_instructions},
        *copied,
    ]


def _provider_safe_message(message: Mapping[str, str]) -> dict[str, str]:
    role = str(message.get("role") or "")
    content = str(message.get("content") or "")
    if role == "tool":
        return {
            "role": "user",
            "content": f"{_GRAPH_TOOL_OBSERVATION_HEADER}\n{content}",
        }
    return {
        "role": role,
        "content": content,
    }


__all__ = [
    "AccountedGraphModel",
    "AccountedGraphModelPortfolio",
    "GraphModelAudit",
    "GraphModelEndpoint",
    "accounted_graph_role_model_policies",
    "graph_role_endpoint_portfolios",
    "graph_role_model_policy_key",
    "graph_route_instructions",
    "select_graph_model",
    "select_graph_model_portfolio",
    "select_graph_role_model_portfolios",
]
