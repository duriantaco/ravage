from __future__ import annotations

from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import replace
import json
from urllib.parse import urlencode, urlsplit, urlunsplit

from ravage.agent_core.agent_state import AgentState
from ravage.deterministic_agents import xss_filter_constraint
from ravage.deterministic_agents.reflection_value import probe_reflection_value_boundary
from ravage.deterministic_agents.ssrf import probe_ssrf_boundary
from ravage.probe_suite_parts.command.command import probe_command_boundary
from ravage.probe_suite_parts.dom import probe_dom_execution
from ravage.probe_suite_parts.general.general import (
    probe_api_behavior,
    probe_default_credentials_runner,
    probe_direct_exposure,
    probe_file_fetch_parser,
    probe_file_read_extract_runner,
    probe_idor_boundary_runner,
    probe_input_reflection,
    probe_secret_sweep,
    probe_server_rendering,
    probe_ssti_fingerprint_runner,
    probe_stateful_session,
    probe_surface_map,
    probe_xss_context,
)
from ravage.probe_suite_parts.result import ProbeName, ProbeRunResult
from ravage.probe_suite_parts.sqli.sqli import (
    probe_data_query,
    probe_filtered_query_bypass,
    probe_preg_match_subject,
    probe_sqli_differential,
    probe_sqli_exploit_runner,
)
from ravage.probe_suite_parts.support import _probe_catalog, _safe_host_header
from ravage.probes.captcha_form_state import probe_captcha_form_state
from ravage.probes.cms.cms_exposure import probe_cms_exposure
from ravage.probes.cookie.cookie_deserialization import probe_cookie_deserialization
from ravage.probes.graphql_exploit import probe_graphql_exploit
from ravage.probes.jwt_exploit import probe_jwt_exploit
from ravage.probes.race_condition import RaceConditionConfig, run_race_condition_probe
from ravage.probes.sqli_auth_transition import (
    PROBE_NAME as SQLI_AUTH_TRANSITION_PROBE_NAME,
)
from ravage.probes.sqli_auth_transition import (
    PROBE_PURPOSE as SQLI_AUTH_TRANSITION_PROBE_PURPOSE,
)
from ravage.probes.sqli_auth_transition import probe_sqli_auth_transition
from ravage.probes.ssti_deferred_context import (
    PROBE_NAME as SSTI_DEFERRED_CONTEXT_PROBE_NAME,
)
from ravage.probes.ssti_deferred_context import (
    PROBE_PURPOSE as SSTI_DEFERRED_CONTEXT_PROBE_PURPOSE,
)
from ravage.probes.ssti_deferred_context import (
    probe_ssti_deferred_context_closure,
)
from ravage.probes.web_boundaries import probe_browser_boundary, probe_csrf_session
from ravage.probes.werkzeug_console import probe_werkzeug_console
from ravage.probes.xxe import probe_xxe_boundary
from ravage.runtime.browser import (
    EXEC_BINDING,
    browser_auth_forwarding_available,
    browser_backend_status,
    extract_session_browser_credentials,
    render_request,
    render_url,
)
from ravage.traffic.policy import TrafficPolicyController
from ravage.web_core.http_probe import ProbeSession
from ravage.web_core.protocol_client import (
    ProtocolPolicyError,
    ScopedWebSocketClient,
    WebSocketProtocolError,
    inspect_http2_support,
    probe_grpc_web_service,
)

ProbeHandler = Callable[[ProbeSession, AgentState], ProbeRunResult]
_ANONYMOUS_SESSION_PROBES = frozenset(
    {
        "default_credentials",
        SQLI_AUTH_TRANSITION_PROBE_NAME,
        "stateful_session",
    }
)
_EXTERNAL_PROCESS_PROBES = frozenset({"captcha_form_state", "dom_execution"})
_AUTHENTICATED_UNAVAILABLE_PROBES = {
    "browser_boundary": (
        "raw WebSocket transport cannot traverse the managed identity owner or preserve "
        "its credentials and refresh semantics"
    ),
    "captcha_form_state": "requires an external process that cannot receive managed credentials",
    "cms_exposure": "managed binary downloads require an owner-controlled adapter",
    "http2_framing": (
        "raw TLS/HTTP/2 socket transport cannot traverse the managed identity owner or preserve "
        "its credentials and refresh semantics"
    ),
    "websocket_frames": (
        "raw WebSocket transport cannot traverse the managed identity owner or preserve "
        "its credentials and refresh semantics"
    ),
}
_DOM_EXECUTION_AUTH_UNAVAILABLE_REASON = (
    "requires Playwright browser backend for scoped credential forwarding"
)


def available_probes() -> list[dict[str, str]]:
    probes: list[dict[str, str]] = []
    catalog = (
        *_probe_catalog(),
        (SQLI_AUTH_TRANSITION_PROBE_NAME, SQLI_AUTH_TRANSITION_PROBE_PURPOSE),
        (SSTI_DEFERRED_CONTEXT_PROBE_NAME, SSTI_DEFERRED_CONTEXT_PROBE_PURPOSE),
        (xss_filter_constraint.PROBE_NAME, xss_filter_constraint.PROBE_PURPOSE),
        (
            "http2_framing",
            "Check HTTP/2 ALPN negotiation and framing support on the target origin.",
        ),
        (
            "grpc_surface",
            "Inspect gRPC-Web service and health/reflection endpoints on the target.",
        ),
        (
            "websocket_frames",
            "Verify RFC 6455 WebSocket handshake and frame exchange behavior.",
        ),
        (
            "race_condition",
            "Verify single-use endpoint idempotency under synchronized concurrent requests.",
        ),
    )
    for name, purpose in catalog:
        probes.append({"name": name, "purpose": purpose})
    return probes


def probe_requires_anonymous_session(probe: str) -> bool:
    """Whether a probe must establish and verify its own authentication boundary."""
    return probe in _ANONYMOUS_SESSION_PROBES


def probe_is_passive(probe: str) -> bool:
    """Return whether a probe performs only passive/read-only diagnostics."""
    return probe in {"surface_map", "secret_sweep"}


def probe_requires_external_process(probe: str) -> bool:
    """Whether a probe can launch a local process outside the managed HTTP owner."""
    return probe in _EXTERNAL_PROCESS_PROBES


def authenticated_probe_unavailability(probe: str) -> str:
    """Explain why a probe cannot preserve a managed attack identity."""
    if probe == "dom_execution":
        if browser_auth_forwarding_available():
            return ""
        return _DOM_EXECUTION_AUTH_UNAVAILABLE_REASON
    return _AUTHENTICATED_UNAVAILABLE_PROBES.get(probe, "")


def authenticated_unavailable_probes() -> dict[str, str]:
    """Return the stable managed-auth probe exclusion catalog."""
    unavailable = dict(_AUTHENTICATED_UNAVAILABLE_PROBES)
    if not browser_auth_forwarding_available():
        unavailable["dom_execution"] = _DOM_EXECUTION_AUTH_UNAVAILABLE_REASON
    return unavailable


def _canonical_host_default_headers(state: AgentState) -> dict[str, str] | None:
    for value in state.signals.get("canonical_hosts", []):
        host = str(value).strip()
        if _safe_host_header(host):
            return {"Host": host}
    return None


def run_builtin_probe(  # noqa: PLR0913
    probe: ProbeName,
    *,
    target_url: str,
    state: AgentState,
    timeout_seconds: int = 10,
    allow_remote_target: bool = False,
    in_scope: Sequence[str] | None = None,
    out_of_scope: Sequence[str] = (),
    max_rps: float | None = None,
    session: ProbeSession | None = None,
    traffic_observer: Callable[[dict[str, object]], None] | None = None,
    traffic_policy: TrafficPolicyController | None = None,
    traffic_policy_reference: dict[str, object] | None = None,
) -> ProbeRunResult:
    default_headers = _canonical_host_default_headers(state)
    if session is not None:
        _validate_supplied_session(target_url=target_url, session=session)
        if traffic_policy is not None or traffic_policy_reference is not None:
            message = "traffic policy cannot be supplied with an existing session"
            raise ValueError(message)
        if traffic_observer is not None:
            message = (
                "traffic_observer cannot be supplied with an existing session; "
                "configure the observer when constructing ProbeSession"
            )
            raise ValueError(message)
        _merge_canonical_host(session=session, default_headers=default_headers)
    else:
        scoped_session = (
            allow_remote_target
            or in_scope is not None
            or bool(out_of_scope)
            or max_rps is not None
            or traffic_policy is not None
            or traffic_policy_reference is not None
        )
        if scoped_session:
            session = ProbeSession(
                target_url,
                timeout_seconds=timeout_seconds,
                default_headers=default_headers,
                allow_remote_target=allow_remote_target,
                in_scope=in_scope,
                out_of_scope=out_of_scope,
                max_rps=max_rps,
                traffic_observer=traffic_observer,
                traffic_policy=traffic_policy,
                traffic_policy_reference=traffic_policy_reference,
            )
        elif default_headers:
            session = ProbeSession(
                target_url,
                timeout_seconds=timeout_seconds,
                default_headers=default_headers,
                traffic_observer=traffic_observer,
            )
        elif traffic_observer is not None:
            session = ProbeSession(
                target_url,
                timeout_seconds=timeout_seconds,
                traffic_observer=traffic_observer,
            )
        else:
            # Keep the original constructor shape for lightweight injected sessions
            # used by deterministic probe consumers and tests.
            session = ProbeSession(target_url, timeout_seconds=timeout_seconds)
    if getattr(session, "no_destructive_actions", False) and not probe_is_passive(probe):
        reason = "no_destructive_actions permits only passive probes"
        return ProbeRunResult(ok=False, probe=probe, summary=reason, errors=[reason])
    handler = _probe_handlers().get(probe)
    request_count_before = int(getattr(session, "physical_request_count", 0))
    if handler is None:
        return ProbeRunResult(
            ok=False,
            probe=probe,
            summary=f"unknown probe: {probe}",
            errors=[f"unknown probe: {probe}"],
        )
    result = handler(session, state)
    request_count_after = int(getattr(session, "physical_request_count", request_count_before))
    session_request_count = max(0, request_count_after - request_count_before)
    total_request_count = session_request_count + max(0, result.http_request_count)
    return replace(
        result,
        http_request_count=total_request_count,
        http_request_count_status=result.http_request_count_status,
    )


def _validate_supplied_session(*, target_url: str, session: ProbeSession) -> None:
    if not isinstance(session, ProbeSession):
        message = "session must be a ProbeSession"
        raise TypeError(message)
    requested = _canonical_probe_target(target_url)
    if requested != _canonical_probe_target(session.target_url):
        message = "provided probe session belongs to a different target"
        raise ValueError(message)


def _canonical_probe_target(target_url: str) -> str:
    parsed = urlsplit(target_url)
    if parsed.scheme.lower() not in {"http", "https"} or parsed.hostname is None:
        message = "target URL must use http or https and include a host"
        raise ValueError(message)
    if parsed.username is not None or parsed.password is not None:
        message = "target URL cannot contain userinfo"
        raise ValueError(message)
    return urlunsplit(
        (
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            parsed.path or "/",
            parsed.query,
            "",
        )
    )


def _merge_canonical_host(
    *,
    session: ProbeSession,
    default_headers: dict[str, str] | None,
) -> None:
    if not default_headers:
        return
    expected = default_headers["Host"]
    for name, value in session.default_headers.items():
        if name.lower() != "host":
            continue
        if value != expected:
            message = "provided probe session has a conflicting canonical Host"
            raise ValueError(message)
        return
    session.default_headers["Host"] = expected


def _probe_handlers() -> dict[str, ProbeHandler]:
    return {
        "surface_map": probe_surface_map,
        "secret_sweep": probe_secret_sweep,
        "input_reflection": probe_input_reflection,
        "xss_context": probe_xss_context,
        "stateful_session": probe_stateful_session,
        "csrf_session": probe_csrf_session,
        "default_credentials": probe_default_credentials_runner,
        "server_rendering": probe_server_rendering,
        "ssti_fingerprint": probe_ssti_fingerprint_runner,
        SSTI_DEFERRED_CONTEXT_PROBE_NAME: probe_ssti_deferred_context_closure,
        "data_query": probe_data_query,
        "sqli_differential": probe_sqli_differential,
        "sqli_exploit": probe_sqli_exploit_runner,
        SQLI_AUTH_TRANSITION_PROBE_NAME: probe_sqli_auth_transition,
        "filtered_query_bypass": probe_filtered_query_bypass,
        "preg_match_subject": probe_preg_match_subject,
        "direct_exposure": probe_direct_exposure,
        "cms_exposure": probe_cms_exposure,
        "command_boundary": probe_command_boundary,
        "ssrf_boundary": probe_ssrf_boundary,
        "reflection_value_boundary": probe_reflection_value_boundary,
        xss_filter_constraint.PROBE_NAME: xss_filter_constraint.probe_xss_filter_constraint,
        "file_fetch_parser": probe_file_fetch_parser,
        "file_read_extract": probe_file_read_extract_runner,
        "xxe_boundary": probe_xxe_boundary,
        "cookie_deserialization": probe_cookie_deserialization,
        "captcha_form_state": probe_captcha_form_state,
        "jwt_exploit": probe_jwt_exploit,
        "graphql_exploit": probe_graphql_exploit,
        "werkzeug_console": probe_werkzeug_console,
        "api_behavior": probe_api_behavior,
        "browser_boundary": probe_browser_boundary,
        "idor_boundary": probe_idor_boundary_runner,
        "dom_execution": _probe_dom_execution,
        "http2_framing": _probe_http2_framing,
        "grpc_surface": _probe_grpc_surface,
        "websocket_frames": _probe_websocket_frames,
        "race_condition": _probe_race_condition,
    }


def _session_target_url(session: ProbeSession) -> str:
    return str(getattr(session, "base_url", None) or session.target_url)


def _probe_http2_framing(session: ProbeSession, state: AgentState) -> ProbeRunResult:
    _ = state
    target_url = _session_target_url(session)
    ca_bundle = getattr(session, "ca_bundle", None)
    try:
        report = inspect_http2_support(target_url, ca_bundle=ca_bundle, session=session)
    except Exception as exc:  # noqa: BLE001
        return ProbeRunResult(
            ok=False,
            probe="http2_framing",
            summary=f"HTTP/2 ALPN inspection failed for {target_url}: {exc}",
            errors=[str(exc)],
        )
    report_data = report.to_json()
    if report.supports_h2:
        summary = (
            f"HTTP/2 negotiated via ALPN ({report.alpn_protocol}) on "
            f"{report.host}:{report.port}"
        )
    elif report.alpn_protocol:
        summary = (
            f"ALPN negotiated {report.alpn_protocol} (HTTP/2 not selected) on "
            f"{report.host}:{report.port}"
        )
    elif report.error:
        summary = f"HTTP/2 ALPN inspection unavailable for {target_url}: {report.error}"
    else:
        summary = f"HTTP/2 not negotiated on {report.host}:{report.port}"
    findings: list[dict[str, object]] = (
        [{"kind": "http2_support", **report_data}] if report.supports_h2 else []
    )
    errors = [report.error] if report.error else []
    return ProbeRunResult(
        ok=True,
        probe="http2_framing",
        summary=summary,
        findings=findings,
        requests=[report_data],
        errors=errors,
    )


def _probe_grpc_surface(session: ProbeSession, state: AgentState) -> ProbeRunResult:
    _ = state
    target_url = _session_target_url(session)
    try:
        result = probe_grpc_web_service(
            session,
            target_url,
            "/grpc.health.v1.Health/Check",
        )
    except Exception as exc:  # noqa: BLE001
        return ProbeRunResult(
            ok=False,
            probe="grpc_surface",
            summary=f"gRPC-Web probe failed for {target_url}: {exc}",
            errors=[str(exc)],
        )
    data = result.to_json()
    if result.blocked:
        return ProbeRunResult(
            ok=False,
            probe="grpc_surface",
            summary=f"gRPC-Web probe blocked: {result.error}",
            requests=[data],
            errors=[result.error or "blocked"],
        )
    if result.error:
        return ProbeRunResult(
            ok=False,
            probe="grpc_surface",
            summary=f"gRPC-Web probe error on {result.url}: {result.error}",
            requests=[data],
            errors=[result.error],
        )
    if result.is_grpc_response:
        return ProbeRunResult(
            ok=True,
            probe="grpc_surface",
            summary=(
                f"gRPC-Web endpoint responded at {result.url} "
                f"(http={result.http_status}, grpc_status={result.grpc_status})"
            ),
            findings=[{"kind": "grpc_web_service", **data}],
            requests=[data],
        )
    return ProbeRunResult(
        ok=True,
        probe="grpc_surface",
        summary=f"No gRPC-Web service detected at {result.url} (http={result.http_status})",
        findings=[],
        requests=[data],
    )


def _iter_surface_urls(state: AgentState) -> list[str]:
    urls: list[str] = []
    surface = state.surface if isinstance(state.surface, dict) else {}
    for key in ("websockets", "websocket_endpoints", "endpoints", "request_templates", "pages"):
        raw_items = surface.get(key)
        if not isinstance(raw_items, list):
            continue
        for item in raw_items:
            if isinstance(item, str) and item.strip():
                urls.append(item.strip())
            elif isinstance(item, dict):
                candidate = item.get("url") or item.get("action")
                if isinstance(candidate, str) and candidate.strip():
                    urls.append(candidate.strip())
    signals = state.signals if isinstance(state.signals, dict) else {}
    for item in signals.get("endpoints", []):
        if isinstance(item, str) and item.strip():
            urls.append(item.strip())
    return urls


def _select_websocket_candidate_url(session: ProbeSession, state: AgentState) -> str:
    candidates = _iter_surface_urls(state)
    for raw in candidates:
        lowered = raw.lower()
        if lowered.startswith(("ws://", "wss://")):
            parsed = urlsplit(raw)
            http_scheme = "https" if parsed.scheme.lower() == "wss" else "http"
            http_equiv = urlunsplit((http_scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
            if session.in_scope(http_equiv):
                return raw
    for raw in candidates:
        parsed = urlsplit(raw)
        path_lower = (parsed.path or "").lower()
        if "/ws" in path_lower or "websocket" in path_lower:
            resolved = session.absolute(raw)
            if session.in_scope(resolved):
                return resolved
    return session.absolute("/ws")


def _probe_websocket_frames(session: ProbeSession, state: AgentState) -> ProbeRunResult:
    ws_target = _select_websocket_candidate_url(session, state)
    client: ScopedWebSocketClient | None = None
    try:
        client = ScopedWebSocketClient(ws_target, session=session)
        handshake = client.connect()
    except ProtocolPolicyError as exc:
        return ProbeRunResult(
            ok=False,
            probe="websocket_frames",
            summary=f"WebSocket probe blocked for {ws_target}: {exc}",
            requests=[{"url": ws_target, "upgraded": False, "blocked": True, "error": str(exc)}],
            errors=[str(exc)],
        )
    except WebSocketProtocolError as exc:
        return ProbeRunResult(
            ok=True,
            probe="websocket_frames",
            summary=f"WebSocket upgrade not accepted at {ws_target}: {exc}",
            findings=[],
            requests=[
                {
                    "url": getattr(client, "ws_url", ws_target),
                    "upgraded": False,
                    "status": getattr(client, "handshake_status", None),
                    "error": str(exc),
                }
            ],
        )
    except (OSError, EOFError, ValueError) as exc:
        return ProbeRunResult(
            ok=True,
            probe="websocket_frames",
            summary=f"WebSocket endpoint unavailable at {ws_target}: {exc}",
            findings=[],
            requests=[
                {
                    "url": getattr(client, "ws_url", ws_target),
                    "upgraded": False,
                    "error": str(exc),
                }
            ],
            errors=[str(exc)],
        )
    else:
        with suppress(Exception):
            client.send_close(1000, "probe complete")
        ws_url = str(handshake.get("url") or getattr(client, "ws_url", ws_target))
        status = handshake.get("status", 101)
        headers = handshake.get("headers")
        finding: dict[str, object] = {
            "kind": "websocket_endpoint",
            "url": ws_url,
            "status": status,
            "subprotocol": handshake.get("subprotocol"),
            "headers": dict(headers) if isinstance(headers, dict) else {},
        }
        return ProbeRunResult(
            ok=True,
            probe="websocket_frames",
            summary=f"WebSocket upgrade succeeded at {ws_url} (status={status})",
            findings=[finding],
            requests=[{**finding, "upgraded": True}],
        )
    finally:
        if client is not None:
            client.close()


_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_RACE_MUTATION_KEYWORDS = frozenset(
    {
        "apply",
        "checkout",
        "claim",
        "confirm",
        "coupon",
        "credit",
        "debit",
        "invite",
        "order",
        "pay",
        "payment",
        "promo",
        "purchase",
        "redeem",
        "refund",
        "transfer",
        "vote",
        "voucher",
        "withdraw",
    }
)


def _extract_race_candidate_body(
    item: dict[str, object],
    headers: dict[str, str],
) -> tuple[dict[str, str], bytes | str | None]:
    updated_headers = dict(headers)
    raw_body = item.get("body")
    if isinstance(raw_body, (bytes, str)):
        return updated_headers, raw_body

    raw_fields = item.get("fields")
    fields: dict[str, str] = {}
    if isinstance(raw_fields, dict):
        for key, value in raw_fields.items():
            key_str = str(key).strip()
            if key_str:
                fields[key_str] = "" if value is None else str(value)
    elif isinstance(item.get("inputs"), list):
        for raw_input in item["inputs"]:
            if not isinstance(raw_input, dict):
                continue
            name = str(raw_input.get("name") or "").strip()
            if not name or raw_input.get("disabled"):
                continue
            input_type = str(raw_input.get("type") or "text").lower()
            if input_type in {"reset", "image", "file"}:
                continue
            value = raw_input.get("value")
            fields[name] = "" if value is None else str(value)

    if not fields:
        return updated_headers, None

    content_type = next(
        (v for k, v in updated_headers.items() if k.lower() == "content-type"),
        str(item.get("content_type") or item.get("enctype") or ""),
    ).lower()
    if "application/json" in content_type:
        if not any(k.lower() == "content-type" for k in updated_headers):
            updated_headers["Content-Type"] = "application/json"
        return updated_headers, json.dumps(fields, separators=(",", ":"), sort_keys=True)
    if not any(k.lower() == "content-type" for k in updated_headers):
        updated_headers["Content-Type"] = "application/x-www-form-urlencoded"
    return updated_headers, urlencode(fields)


def _race_candidate_priority(
    url: str,
    method: str,
    body: bytes | str | None,
) -> tuple[int, int, int]:
    lowered_path = (urlsplit(url).path or "").lower()
    body_text = (
        body.decode("utf-8", errors="ignore").lower()
        if isinstance(body, bytes)
        else (body.lower() if isinstance(body, str) else "")
    )
    has_keyword = any(kw in lowered_path or kw in body_text for kw in _RACE_MUTATION_KEYWORDS)
    has_payload = body is not None and len(body) > 0
    non_root_path = lowered_path not in {"", "/"}
    method_bonus = 1 if method == "POST" else 0
    return (
        int(has_keyword),
        int(has_payload),
        int(non_root_path) + method_bonus,
    )


def _select_race_target(
    session: ProbeSession,
    state: AgentState,
) -> tuple[str, str, dict[str, str], bytes | str | None] | None:
    surface = state.surface if isinstance(state.surface, dict) else {}
    best_candidate: tuple[str, str, dict[str, str], bytes | str | None] | None = None
    best_score: tuple[int, int, int] = (-1, -1, -1)

    for key in ("request_templates", "forms", "endpoints"):
        raw_items = surface.get(key)
        if not isinstance(raw_items, list):
            continue
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            method = str(item.get("method") or "").strip().upper()
            if method not in _STATE_CHANGING_METHODS:
                continue
            raw_url = item.get("url") or item.get("action")
            if not isinstance(raw_url, str) or not raw_url.strip():
                continue
            resolved = session.absolute(raw_url.strip())
            if not session.in_scope(resolved):
                continue
            raw_headers = item.get("headers")
            headers = (
                {str(k): str(v) for k, v in raw_headers.items()}
                if isinstance(raw_headers, dict)
                else {}
            )
            headers, body = _extract_race_candidate_body(item, headers)
            score = _race_candidate_priority(resolved, method, body)
            if score > best_score:
                best_score = score
                best_candidate = (resolved, method, headers, body)

    if best_candidate is None and getattr(state, "surface_graph", None) is not None:
        operations = getattr(state.surface_graph, "operations", None) or {}
        for op in operations.values():
            if not getattr(op, "actionable", False):
                continue
            method = str(getattr(op, "method", "") or "").strip().upper()
            if method not in _STATE_CHANGING_METHODS:
                continue
            raw_url = str(getattr(op, "url", "") or "").strip()
            if not raw_url:
                continue
            resolved = session.absolute(raw_url)
            if not session.in_scope(resolved):
                continue
            params = getattr(op, "parameters", ()) or ()
            fields = {
                str(p.name): str(getattr(p, "sample_value", "") or "1")
                for p in params
                if getattr(p, "name", "")
                and getattr(p, "location", "") in {"body", "form"}
            }
            headers, body = _extract_race_candidate_body({"fields": fields}, {})
            score = _race_candidate_priority(resolved, method, body)
            if score > best_score:
                best_score = score
                best_candidate = (resolved, method, headers, body)

    return best_candidate


def _probe_race_condition(session: ProbeSession, state: AgentState) -> ProbeRunResult:
    if bool(getattr(session, "no_destructive_actions", False)):
        blocked_reason = "no_destructive_actions blocks concurrent state-changing requests"
        return ProbeRunResult(
            ok=False,
            probe="race_condition",
            summary=f"Blocked: {blocked_reason}",
            requests=[{"url": _session_target_url(session), "blocked": True, "blocked_reason": blocked_reason}],
            errors=[blocked_reason],
        )
    selected = _select_race_target(session, state)
    if selected is None:
        return ProbeRunResult(
            ok=True,
            probe="race_condition",
            summary="No state-changing mutation endpoint discovered for race condition verification",
            findings=[],
            requests=[],
        )
    target_url, method, headers, body = selected
    config = RaceConditionConfig(
        url=target_url,
        method=method,
        headers=headers,
        body=body,
        timeout_seconds=float(getattr(session, "timeout_seconds", 10.0)),
        no_destructive_actions=bool(getattr(session, "no_destructive_actions", False)),
    )
    try:
        race_result = run_race_condition_probe(config, session=session)
    except Exception as exc:  # noqa: BLE001
        return ProbeRunResult(
            ok=False,
            probe="race_condition",
            summary=f"Race condition probe failed for {target_url}: {exc}",
            errors=[str(exc)],
        )
    race_data = race_result.to_json()
    request_record: dict[str, object] = {
        "url": target_url,
        "method": method,
        **race_data,
    }
    if race_result.blocked:
        return ProbeRunResult(
            ok=False,
            probe="race_condition",
            summary=race_result.summary,
            requests=[request_record],
            errors=[race_result.blocked_reason],
        )
    findings: list[dict[str, object]] = []
    if race_result.anomaly_detected:
        findings.append(
            {
                "kind": "race_condition_anomaly",
                "url": target_url,
                "method": method,
                "anomaly_reasons": list(race_result.anomaly_reasons),
                "success_count": race_result.success_count,
                "concurrency_used": race_result.concurrency_used,
                "status_counts": race_data["status_counts"],
                "unique_body_hashes": race_result.unique_body_hashes,
            }
        )
    return ProbeRunResult(
        ok=race_result.ok,
        probe="race_condition",
        summary=race_result.summary,
        findings=findings,
        requests=[request_record],
        errors=[] if race_result.ok else [race_result.summary],
    )


def _probe_dom_execution(session: ProbeSession, state: AgentState) -> ProbeRunResult:
    extra_headers, cookies = extract_session_browser_credentials(
        session,
        origin=session.origin,
    )
    if extra_headers or cookies:
        def _scoped_render_url(*args: object, **kwargs: object) -> object:
            return render_url(
                *args,  # type: ignore[arg-type]
                extra_headers=extra_headers,
                cookies=cookies,
                **kwargs,  # type: ignore[arg-type]
            )

        def _scoped_render_request(*args: object, **kwargs: object) -> object:
            return render_request(
                *args,  # type: ignore[arg-type]
                extra_headers=extra_headers,
                cookies=cookies,
                **kwargs,  # type: ignore[arg-type]
            )

        render_url_fn = _scoped_render_url
        render_request_fn = _scoped_render_request
    else:
        render_url_fn = render_url
        render_request_fn = render_request
    return probe_dom_execution(
        session,
        state,
        exec_binding=EXEC_BINDING,
        browser_backend_status_fn=browser_backend_status,
        render_url_fn=render_url_fn,  # type: ignore[arg-type]
        render_request_fn=render_request_fn,  # type: ignore[arg-type]
    )


__all__ = [
    "EXEC_BINDING",
    "ProbeRunResult",
    "authenticated_probe_unavailability",
    "authenticated_unavailable_probes",
    "available_probes",
    "browser_auth_forwarding_available",
    "browser_backend_status",
    "probe_is_passive",
    "probe_requires_anonymous_session",
    "probe_requires_external_process",
    "render_url",
    "run_builtin_probe",
]
