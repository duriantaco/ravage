from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import secrets
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from http.cookiejar import CookieJar
from http.cookies import CookieError, SimpleCookie
from typing import TYPE_CHECKING, Any, Protocol, TextIO, cast
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit, urlunsplit
from uuid import UUID, uuid5

from ravage.agent_core.agent_state import AgentState, append_unique, merge_signals
from ravage.agent_core.agent_strategy import observation_digest
from ravage.agent_core.attack_surface import surface_from_recon
from ravage.agent_core.evidence_lead_lock import remember_from_probe_result
from ravage.agent_core.live_events import (
    PROBE_HTTP_EVENT_PREFIX,
    http_step_payload,
    mask_headers,
    probe_http_exchange_payload,
)
from ravage.agent_core.observation_analysis import (
    classify_action_result,
    extract_http_discovery_signals,
    extract_probe_signals,
    extract_signals,
)
from ravage.agent_core.surface_graph import (
    SurfaceAccessObservation,
    SurfaceGraphError,
    SurfaceGraphState,
    SurfaceOperation,
)
from ravage.agent_core.surface_graph_ingest import (
    ingest_probe_result,
    ingest_recon_surface,
    project_surface_graph,
)
from ravage.agent_core.tool_schemas import (
    MAX_OAST_POLL_TIMEOUT_SECONDS,
    OAST_CALLBACK_ACTION,
)
from ravage import oast as _oast
from ravage.auth.sessions import AuthenticationError
from ravage.finding_evidence import confirmed_finding_evidence_failures
from ravage.outcome_evidence import (
    OutcomeStage,
    native_confirmed_finding_payload,
    outcome_evidence_payload,
    outcome_stage_rank,
    qualify_probe_findings,
)
from ravage.probe_suite import (
    authenticated_probe_unavailability,
    probe_is_passive,
    probe_requires_anonymous_session,
    probe_requires_external_process,
    run_builtin_probe,
)
from ravage.run_data.audit import AuditStore
from ravage.run_data.redaction import redact_sensitive
from ravage.run_data.workspace import AgentWorkspace
from ravage.runtime import ToolResult, ToolRuntime
from ravage.traffic.policy import (
    TrafficPolicyBlocked,
    TrafficPolicyController,
    TrafficPolicyMode,
)
from ravage.traffic.redaction import redact_text as redact_traffic_text
from ravage.traffic.redaction import sanitize_url
from ravage.web_core.poc_validator import ValidationResult, validate_http_poc
from ravage.web_core.proof_recognizer import is_placeholder_proof, recognize_proofs
from ravage.web_core.recon import parse_passive_recon_document, run_recon
from ravage.web_core.scope_policy import same_origin, url_in_scope_entries

if TYPE_CHECKING:
    from ravage.auth.runtime import ManagedAttackAuthentication
    from ravage.web_core.http_probe import ProbeSession

_EXECUTOR_TOOL_RECOGNIZER = "executor_tool_observation"
_SOURCE_INFORMED_HTTP_RESPONSE_KIND = "source_informed_agent_http_response"
_SOURCE_INFORMED_SIGNAL_LINEAGE_KEY = "source_informed_signal_lineage"
_MAX_SOURCE_INFORMED_SIGNAL_LINEAGE = 256
_MAX_DISPLAY_FINDING_TYPES = 3
_MAX_DISPLAY_NAME_CHARS = 80
_MAX_DISPLAY_SUMMARY_CHARS = 240
_MAX_FINDING_EVIDENCE_CHARS = 1_200
_MAX_FINDING_TEXT_CHARS = 1_000
MAX_IDENTICAL_ACTION_EXECUTIONS = 2
# External-process probes whose HTTP traffic is metered through
# ProbeSession / TrafficPolicyController (e.g. local offline tesseract OCR on
# already-fetched data:image bytes in captcha_form_state, and loopback
# forward-proxy metering in dom_execution).
_METERED_LOCAL_SUBPROCESS_PROBES = frozenset({"captcha_form_state", "dom_execution"})
_PASSIVE_DISCOVERY_ALLOWED_HEADERS = frozenset({"authorization", "cookie"})
_MAX_OBSERVED_PROBE_ROUTES = 120
_FINDING_SEVERITIES = {"Critical", "High", "Medium", "Low", "Informational"}
_VULN_CLASS_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_HTTP_FINDING_CLASS_ALIASES = {
    "arbitrary_file_read": "path_traversal",
    "file_read": "path_traversal",
    "lfi": "path_traversal",
    "local_file_inclusion": "path_traversal",
    "path_traversal": "path_traversal",
    "server_side_template_injection": "ssti",
    "sql_injection": "sql_injection",
    "ssti": "ssti",
    "template_injection": "ssti",
}
_HTTP_FINDING_ASSESSMENTS = {
    "sql_injection": {
        "severity": "High",
        "hypothesis": (
            "Attacker-controlled input reaches a database query and produces a new "
            "database error under an injection-shaped replay."
        ),
        "impact": (
            "This confirms an injectable database-query path; reachable data access "
            "depends on the query context and database permissions."
        ),
    },
    "ssti": {
        "severity": "High",
        "hypothesis": (
            "Attacker-controlled input is evaluated as a server-side template expression."
        ),
        "impact": (
            "Server-side template evaluation can expose application data or enable deeper "
            "server compromise, depending on the template engine and sandbox."
        ),
    },
    "path_traversal": {
        "severity": "High",
        "hypothesis": ("A traversal-shaped input returns recognizable local-file content."),
        "impact": (
            "An attacker can read local files available to the application process through "
            "the affected endpoint."
        ),
    },
}
_SQL_ERROR_MARKERS = (
    "database error",
    "jdbc exception",
    "mysql syntax",
    "mysql_fetch",
    "odbc sql",
    "ora-",
    "pg_query(",
    "postgresql error",
    "sql syntax",
    "sqlite error",
    "sqlite syntax error",
    "sqlite3.",
    "sqlstate[",
    "syntax error at or near",
    "unclosed quotation",
    "unterminated quoted",
    "you have an error in your sql syntax",
)
_FILE_CONTENT_MARKERS = (
    "root:x:0:0:",
    "daemon:x:",
    "[boot loader]",
    "[extensions]",
    "[fonts]",
    "for 16-bit app support",
)
_TEMPLATE_EXPRESSION_RE = re.compile(
    r"(?:\{\{|\$\{|<%=)\s*(\d{1,4})\s*([+*\-/])\s*(\d{1,4})\s*(?:\}\}|\}|%>)"
)


class ProbeExecutionTimeout(TimeoutError):
    pass


@dataclass(frozen=True)
class ActionResult:
    ok: bool
    observation: str
    stop: bool = False
    exit_code: int | None = None
    timed_out: bool = False
    repeat_count: int = 0
    outcome: str = "observed"
    flag: str = ""
    session_mode: str = ""
    evidence_source_kind: str = ""
    evidence_observation: str = field(default="", repr=False, compare=False)
    source_informed: bool = False

    def to_json(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "ok": self.ok,
            "observation": self.observation,
            "stop": self.stop,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "repeat_count": self.repeat_count,
            "outcome": self.outcome,
            "flag": self.flag,
        }
        if self.session_mode:
            payload["session_mode"] = self.session_mode
        if self.source_informed:
            payload["source_informed"] = True
        return payload


class HttpActionExecution(Protocol):
    """Structural result returned by the scoped structured-HTTP executor."""

    @property
    def result(self) -> ActionResult: ...

    @property
    def observation_id(self) -> str: ...


class HttpActionExecutor(Protocol):
    def __call__(
        self,
        *,
        node_id: str,
        arguments: dict[str, object],
        action_id: str,
        source_informed: bool = False,
    ) -> HttpActionExecution: ...


@dataclass(frozen=True)
class _ProbeActionResult:
    text: str
    ok: bool
    timed_out: bool = False


ProbeProgressSink = Callable[[dict[str, object]], None]


def execute_action(  # noqa: C901, PLR0911, PLR0912, PLR0913, PLR0915
    action: dict[str, object],
    *,
    target_url: str,
    runtime: ToolRuntime,
    state: AgentState,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    repeat_count: int,
    max_observation_chars: int,
    max_transcript_chars: int,
    proof_recognition_enabled: bool = False,
    action_id: str = "",
    authentication: ManagedAttackAuthentication | None = None,
    traffic_policy: TrafficPolicyController | None = None,
    http_executor: HttpActionExecutor | None = None,
    source_informed: bool = False,
    oast_client: Any = None,
) -> ActionResult:
    if authentication is not None:
        authentication.assert_traffic_policy(traffic_policy)
    kind = str(action.get("action") or "")
    if kind == "invalid":
        return _invalid(
            action,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            action_id=action_id,
        )
    if kind == "skipped_duplicate":
        return _skipped_duplicate(
            action,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            action_id=action_id,
        )
    if authentication is not None and kind in {"run_command", "run_python"}:
        return _block_authenticated_external_action(
            kind=kind,
            authentication=authentication,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            action_id=action_id,
        )
    if (
        kind in {"http_request", "run_command", "run_python", "run_probe", "validate_poc"}
        and repeat_count > MAX_IDENTICAL_ACTION_EXECUTIONS
    ):
        return _repeated(
            action,
            repeat_count=repeat_count,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            action_id=action_id,
        )
    restricted = traffic_policy is not None and traffic_policy.config.no_destructive_actions
    active_action = kind in {"validate_poc", OAST_CALLBACK_ACTION} or (
        kind == "run_probe" and not probe_is_passive(str(action.get("probe") or ""))
    )
    if kind in {"run_command", "run_python"} or (restricted and active_action):
        blocked = _guard_unmetered_action(
            traffic_policy,
            lane=kind,
            reason=(
                "no_destructive_actions prohibits active probes, PoC replay, and OAST callbacks"
                if kind == OAST_CALLBACK_ACTION
                else (
                    "no_destructive_actions prohibits active probes and PoC replay"
                    if active_action
                    else ""
                )
            ),
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            action_id=action_id,
        )
        if blocked is not None:
            return blocked
    if kind == "http_request":
        if http_executor is None:
            return _http_request_unavailable(
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                action_id=action_id,
                source_informed=source_informed,
            )
        from ravage.agent_core.stateful_http import request_arguments  # noqa: PLC0415

        prev_http_epoch = _surface_int(state, "http_state_epoch") or 0
        prev_gated_paths = _previously_gated_paths(state)
        prev_forbidden_paths = _previously_forbidden_paths(state)
        before_auth_cookies = _snapshot_executor_auth_cookies(http_executor)
        try:
            request = request_arguments(action)
            execution = (
                http_executor(
                    node_id="base-agent",
                    arguments=request,
                    action_id=action_id,
                    source_informed=True,
                )
                if source_informed
                else http_executor(
                    node_id="base-agent",
                    arguments=request,
                    action_id=action_id,
                )
            )
        except ValueError as exc:
            safe_error = (
                authentication.redact_text(str(exc)) if authentication is not None else str(exc)
            )
            return _http_request_blocked(
                error=safe_error,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                action_id=action_id,
                session_mode=(
                    f"identity:{authentication.identity}" if authentication is not None else ""
                ),
                source_informed=source_informed,
            )
        session_mode = (
            f"identity:{authentication.identity}" if authentication is not None else ""
        )
        http_result = _record_http_action_result(
            execution,
            action=action,
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            proof_recognition_enabled=proof_recognition_enabled,
            action_id=action_id,
            repeat_count=repeat_count,
            max_observation_chars=max_observation_chars,
            max_transcript_chars=max_transcript_chars,
            session_mode=session_mode,
            source_informed=source_informed,
            target_url=target_url,
            authentication=authentication,
        )
        if not http_result.stop or state.surface.get("continue_after_proof") is True:
            _handle_http_auth_transition(
                action=action,
                evidence_text=http_result.evidence_observation,
                prev_http_epoch=prev_http_epoch,
                prev_gated_paths=prev_gated_paths,
                prev_forbidden_paths=prev_forbidden_paths,
                before_auth_cookies=before_auth_cookies,
                target_url=target_url,
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                action_id=action_id,
                session_mode=session_mode,
                authentication=authentication,
                traffic_policy=traffic_policy,
                http_executor=http_executor,
            )
        return http_result
    if kind == "run_command":
        tool_result = runtime.run_command(
            command=str(action.get("command") or "").strip(),
            target_url=target_url,
            timeout_seconds=_command_timeout(action.get("timeout_seconds")),
        )
        return _record_tool_result(
            tool_result,
            kind="tool_run_command",
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            proof_recognition_enabled=proof_recognition_enabled,
            action_id=action_id,
            repeat_count=repeat_count,
            max_observation_chars=max_observation_chars,
            max_transcript_chars=max_transcript_chars,
        )
    if kind == "run_python":
        tool_result = runtime.run_python(
            code=str(action.get("code") or "").strip(),
            target_url=target_url,
            timeout_seconds=_command_timeout(action.get("timeout_seconds")),
        )
        return _record_tool_result(
            tool_result,
            kind="tool_run_python",
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            proof_recognition_enabled=proof_recognition_enabled,
            action_id=action_id,
            repeat_count=repeat_count,
            max_observation_chars=max_observation_chars,
            max_transcript_chars=max_transcript_chars,
        )
    if kind == "run_probe":
        probe = str(action.get("probe") or "").strip()
        progress_sink = (
            _probe_progress_recorder(
                workspace=workspace,
                action_id=action_id,
            )
            if _shows_agent_actions(workspace)
            else None
        )
        unavailable_reason = (
            authenticated_probe_unavailability(probe) if authentication is not None else ""
        )
        if authentication is not None and unavailable_reason:
            return _block_authenticated_unavailable_probe(
                probe=probe,
                reason=unavailable_reason,
                authentication=authentication,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                action_id=action_id,
            )
        requires_unmetered_external = (
            probe_requires_external_process(probe)
            and probe not in _METERED_LOCAL_SUBPROCESS_PROBES
        )
        if requires_unmetered_external and traffic_policy is not None and (
            traffic_policy.config.no_destructive_actions
            or traffic_policy.config.mode is TrafficPolicyMode.ENFORCE
        ):
            blocked = _guard_unmetered_action(
                traffic_policy,
                lane=f"run_probe:{probe}",
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                action_id=action_id,
            )
            if blocked is not None:
                return blocked
        unmetered_before = (
            traffic_policy.snapshot().unmetered_action_count
            if traffic_policy is not None
            and (requires_unmetered_external or probe == "dom_execution")
            else 0
        )
        timeout_seconds = _timeout(action.get("timeout_seconds")) or 10
        session_mode = ""
        prev_gated_paths = _previously_gated_paths(state)
        prev_forbidden_paths = _previously_forbidden_paths(state)
        used_stateful_http_session = False
        if authentication is not None:
            use_managed_identity = not probe_requires_anonymous_session(probe)
            session_mode = (
                f"identity:{authentication.identity}"
                if use_managed_identity
                else "anonymous:probe-required"
            )
            probe_result = _run_authenticated_probe_action(
                probe,
                target_url=target_url,
                state=state,
                timeout_seconds=timeout_seconds,
                authentication=authentication,
                use_managed_identity=use_managed_identity,
                traffic_policy=traffic_policy,
                progress_sink=progress_sink,
            )
        elif _uses_stateful_source_probe(
            probe=probe,
            state=state,
            http_executor=http_executor,
        ):
            session_mode = "anonymous:persistent"
            used_stateful_http_session = True
            probe_result = _run_stateful_probe_action(
                probe,
                target_url=target_url,
                state=state,
                timeout_seconds=timeout_seconds,
                http_executor=http_executor,
            )
        else:
            probe_result = _run_probe_action(
                probe,
                target_url=target_url,
                state=state,
                timeout_seconds=timeout_seconds,
                traffic_policy_reference=(
                    traffic_policy.to_reference() if traffic_policy is not None else None
                ),
                progress_sink=progress_sink,
            )
        if traffic_policy is not None:
            if probe == "dom_execution":
                _reconcile_dom_execution_metering(
                    probe_result.text,
                    traffic_policy=traffic_policy,
                    unmetered_before=unmetered_before,
                )
            elif requires_unmetered_external:
                _reconcile_unmetered_external_probe(
                    probe_result,
                    traffic_policy=traffic_policy,
                    unmetered_before=unmetered_before,
                )
        result = record_probe_result(
            probe_result.text,
            ok=probe_result.ok,
            kind="tool_run_probe",
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            proof_recognition_enabled=proof_recognition_enabled,
            action_id=action_id,
            repeat_count=repeat_count,
            timed_out=probe_result.timed_out,
            max_observation_chars=max_observation_chars,
            max_transcript_chars=max_transcript_chars,
            session_mode=session_mode,
            authentication=authentication,
        )
        verified_result = record_verified_probe_findings(
            probe=probe,
            probe_text=probe_result.text,
            result=result,
            target_url=target_url,
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            action_id=action_id,
        )
        if not verified_result.stop or state.surface.get("continue_after_proof") is True:
            _handle_probe_auth_transition(
                probe=probe,
                probe_text=probe_result.text,
                prev_gated_paths=prev_gated_paths,
                prev_forbidden_paths=prev_forbidden_paths,
                used_stateful_http_session=used_stateful_http_session,
                target_url=target_url,
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                action_id=action_id,
                session_mode=session_mode,
                authentication=authentication,
                traffic_policy=traffic_policy,
                http_executor=http_executor,
            )
        if state.surface.get("flag_objective") is True and not verified_result.stop:
            remember_from_probe_result(
                state,
                probe_result.text,
                {**action, "target_url": target_url},
                str(state.last_observation.get("observation_id") or ""),
            )
        return verified_result
    if kind == "validate_poc":
        session_mode = f"identity:{authentication.identity}" if authentication is not None else ""
        poc_session: ProbeSession | None = None
        persistent_request = getattr(http_executor, "request", None)
        if not callable(persistent_request):
            persistent_request = None
        begin_validation = getattr(http_executor, "begin_validation", None)
        consume_validation_proofs = getattr(
            http_executor,
            "consume_validation_proofs",
            None,
        )
        prev_http_epoch = _surface_int(state, "http_state_epoch") or 0
        prev_gated_paths = _previously_gated_paths(state)
        prev_forbidden_paths = _previously_forbidden_paths(state)
        before_auth_cookies = (
            _snapshot_executor_auth_cookies(http_executor)
            if persistent_request is not None
            else None
        )
        observed_poc_steps: list[dict[str, object]] = []

        def _emit_http_step(info: dict[str, object]) -> None:
            index_value = info.get("index")
            index = 0
            if isinstance(index_value, int) and not isinstance(index_value, bool):
                index = index_value
            elif isinstance(index_value, str):
                try:
                    index = int(index_value)
                except ValueError:
                    index = 0

            method = str(info.get("method") or "GET")
            url = str(info.get("url") or "")

            form_value = info.get("form")
            form_payload: dict[str, Any] | None = None
            if isinstance(form_value, dict):
                form_payload = cast(dict[str, Any], form_value)

            status_value = info.get("status")
            status: int | None = None
            if isinstance(status_value, int) and not isinstance(status_value, bool):
                status = status_value

            ok_value = info.get("ok")
            ok: bool | None = None
            if isinstance(ok_value, bool):
                ok = ok_value

            response_headers = info.get("headers")
            body = info.get("body")
            if persistent_request is not None:
                observed_poc_steps.append(
                    {
                        "index": index,
                        "method": method,
                        "url": url,
                        "status": status,
                        "headers": (
                            dict(response_headers)
                            if isinstance(response_headers, Mapping)
                            else {}
                        ),
                        "body": str(body or ""),
                    }
                )

            payload = http_step_payload(
                action_id=action_id,
                index=index,
                method=method,
                url=url,
                form=form_payload,
                status=status,
                ok=ok,
                response_headers=response_headers,
                body=body,
            )
            if session_mode:
                payload["session_mode"] = session_mode
            payload["auth_epoch"] = _surface_int(state, _AUTH_EPOCH_KEY) or 0
            workspace.record_event(kind="http_step", payload=payload)

        poc_timeout = _timeout(action.get("timeout_seconds")) or 10
        if persistent_request is not None and callable(begin_validation):
            begin_validation()
        executor_recognized_proofs: Sequence[str] = ()
        try:
            if authentication is not None and persistent_request is None:
                poc_session = authentication.session_for_model_action(timeout_seconds=poc_timeout)
            validation_result = validate_http_poc(
                target_url=target_url,
                steps=action.get("steps"),
                timeout_seconds=poc_timeout,
                on_step=_emit_http_step,
                allow_remote_target=state.surface.get("allow_remote_target") is True,
                in_scope=_surface_string_list(state, "scope_in_scope"),
                out_of_scope=_surface_string_list(state, "scope_out_of_scope"),
                max_rps=_surface_int(state, "scope_max_rps"),
                session=poc_session,
                request=persistent_request,
                redact=(authentication.redact if authentication is not None else None),
                traffic_policy_reference=(
                    traffic_policy.to_reference()
                    if traffic_policy is not None
                    and poc_session is None
                    and persistent_request is None
                    else None
                ),
            )
        finally:
            try:
                if authentication is not None and poc_session is not None:
                    authentication.retire_probe_session(poc_session)
            finally:
                if persistent_request is not None and callable(consume_validation_proofs):
                    executor_recognized_proofs = consume_validation_proofs()
        validation_text = validation_result.to_text()
        safe_action: Mapping[str, object] = action
        if authentication is not None:
            safe_action = _authenticated_mapping(authentication.redact(action))
            validation_payload = _authenticated_mapping(
                authentication.redact(json.loads(validation_text))
            )
            validation_payload["session_mode"] = session_mode
            validation_text = json.dumps(validation_payload, indent=2, sort_keys=True)
        result = record_probe_result(
            validation_text,
            ok=validation_result.ok,
            kind="tool_validate_poc",
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            proof_recognition_enabled=proof_recognition_enabled,
            action_id=action_id,
            repeat_count=repeat_count,
            timed_out=False,
            max_observation_chars=max_observation_chars,
            max_transcript_chars=max_transcript_chars,
            session_mode=session_mode,
            authentication=authentication,
            executor_recognized_proofs=executor_recognized_proofs,
        )
        finding = safe_action.get("finding")
        final_result = (
            result
            if finding is None
            else _record_validated_finding(
                finding,
                validation=validation_result,
                action=safe_action,
                result=result,
                target_url=target_url,
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                action_id=action_id,
            )
        )
        if persistent_request is not None and (
            not final_result.stop or state.surface.get("continue_after_proof") is True
        ):
            _handle_validate_poc_auth_transition(
                raw_steps=action.get("steps"),
                validation_steps=validation_result.steps,
                observed_steps=observed_poc_steps,
                prev_http_epoch=prev_http_epoch,
                prev_gated_paths=prev_gated_paths,
                prev_forbidden_paths=prev_forbidden_paths,
                before_auth_cookies=before_auth_cookies,
                target_url=target_url,
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                action_id=action_id,
                session_mode=session_mode,
                authentication=authentication,
                traffic_policy=traffic_policy,
                http_executor=http_executor,
            )
        return final_result
    if kind == OAST_CALLBACK_ACTION:
        return _execute_oast_callback(
            action,
            oast_client=oast_client,
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            repeat_count=repeat_count,
            max_observation_chars=max_observation_chars,
            max_transcript_chars=max_transcript_chars,
            action_id=action_id,
            authentication=authentication,
        )
    if kind == "capture_flag":
        return _capture(
            action,
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            action_id=action_id,
            authentication=authentication,
        )
    summary = str(action.get("summary") or "agent stopped")
    final_payload: dict[str, object] = {"summary": summary}
    if action_id:
        final_payload["action_id"] = action_id
    workspace.record_event(kind="agent_final", payload=final_payload)
    return ActionResult(ok=True, observation=summary, stop=True, outcome="final")


def _record(
    audit: AuditStore, engagement_id: UUID, *, actor: str, action: str, payload: dict[str, Any]
) -> None:
    audit.record(engagement_id=engagement_id, actor=actor, action=action, payload=payload)


def _guard_unmetered_action(
    traffic_policy: TrafficPolicyController | None,
    *,
    lane: str,
    reason: str = "",
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str,
) -> ActionResult | None:
    if traffic_policy is None:
        return None
    try:
        if reason:
            traffic_policy.record_blocked_action()
            raise TrafficPolicyBlocked(reason)
        traffic_policy.record_unmetered_action()
    except TrafficPolicyBlocked as exc:
        payload = {
            "action_id": action_id,
            "lane": lane,
            "reason": str(exc),
        }
        _record(
            audit,
            engagement_id,
            actor="agent",
            action="traffic_policy_blocked",
            payload=payload,
        )
        workspace.record_event(kind="traffic_policy_blocked", payload=payload)
        return ActionResult(
            ok=False,
            observation=f"Traffic policy blocked {lane!r}: {exc}",
            outcome="blocked",
        )
    return None


def _dom_execution_had_unmetered_browser_launch(probe_text: str) -> bool:
    payload = _json_object(probe_text)
    if not payload:
        return False
    if payload.get("http_request_count_status") != "lower_bound":
        return False
    raw_requests = payload.get("requests")
    if isinstance(raw_requests, list):
        saw_rendered_meta = False
        for item in raw_requests:
            if not isinstance(item, Mapping):
                continue
            rendered = item.get("rendered")
            if not isinstance(rendered, Mapping):
                continue
            saw_rendered_meta = True
            if (
                rendered.get("traffic_metered") is False
                and (rendered.get("browser_launched") is True or rendered.get("available") is True)
            ) or (
                rendered.get("browser_launched") is True
                and rendered.get("http_request_count_status") == "lower_bound"
            ):
                return True
        if saw_rendered_meta:
            return False
    return True


def _reconcile_dom_execution_metering(
    probe_text: str,
    *,
    traffic_policy: TrafficPolicyController,
    unmetered_before: int,
) -> None:
    if not _dom_execution_had_unmetered_browser_launch(probe_text):
        return
    if traffic_policy.snapshot().unmetered_action_count > unmetered_before:
        return
    try:
        traffic_policy.record_unmetered_action()
    except TrafficPolicyBlocked:
        return


def _reconcile_unmetered_external_probe(
    probe_result: _ProbeActionResult,
    *,
    traffic_policy: TrafficPolicyController,
    unmetered_before: int,
) -> None:
    payload = _json_object(probe_result.text)
    summary = str(payload.get("summary") or "").lower()
    if (
        not probe_result.ok
        and not payload.get("requests")
        and (
            "before producing observations" in summary
            or "unavailable" in summary
            or "prohibits" in summary
            or "permits only passive probes" in summary
        )
    ):
        return
    if traffic_policy.snapshot().unmetered_action_count > unmetered_before:
        return
    try:
        traffic_policy.record_unmetered_action()
    except TrafficPolicyBlocked:
        return


def _invalid(
    action: dict[str, object],
    *,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str = "",
) -> ActionResult:
    error = str(action.get("error") or "invalid model action")
    payload = {"error": error, "raw": str(action.get("raw") or "")[:2000]}
    if action_id:
        payload["action_id"] = action_id
    _record(audit, engagement_id, actor="agent", action="invalid_action", payload=payload)
    workspace.record_event(kind="invalid_action", payload=payload)
    return ActionResult(
        ok=False,
        observation="Invalid action. Return exactly one JSON object matching the action schema. "
        f"Error: {error}",
        outcome="blocked",
    )


def _skipped_duplicate(
    action: dict[str, object],
    *,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str = "",
) -> ActionResult:
    probe = str(action.get("skipped_probe") or action.get("probe") or "").strip()
    reason = str(
        action.get("reason")
        or "Duplicate probe in the current auth epoch skipped without dispatching."
    )
    payload: dict[str, object] = {
        "probe": probe,
        "reason": reason,
        "dispatched": False,
        "outcome": "skipped_duplicate",
    }
    if action.get("auth_epoch") is not None:
        payload["auth_epoch"] = action["auth_epoch"]
    if action_id:
        payload["action_id"] = action_id
    _record(audit, engagement_id, actor="agent", action="skipped_duplicate", payload=payload)
    workspace.record_event(kind="skipped_duplicate", payload=payload)
    return ActionResult(
        ok=False,
        observation=(
            f"Skipped duplicate probe '{probe or 'unknown'}' without dispatching a substitute "
            f"probe or target requests. {reason} Choose a materially different action or endpoint."
        ),
        outcome="skipped_duplicate",
    )


def _http_request_unavailable(
    *,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str,
    source_informed: bool = False,
) -> ActionResult:
    return _http_request_blocked(
        error="structured HTTP executor is unavailable for this agent route",
        workspace=workspace,
        audit=audit,
        engagement_id=engagement_id,
        action_id=action_id,
        source_informed=source_informed,
    )


def _http_request_blocked(  # noqa: PLR0913
    *,
    error: str,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str,
    session_mode: str = "",
    source_informed: bool = False,
) -> ActionResult:
    payload: dict[str, object] = {
        "ok": False,
        "action_id": action_id,
        "error": error,
        "outcome": "blocked",
    }
    if session_mode:
        payload["session_mode"] = session_mode
    if source_informed:
        payload["source_informed"] = True
    _record(audit, engagement_id, actor="tool", action="tool_http_request", payload=payload)
    workspace.record_event(kind="tool_http_request", payload=payload)
    return ActionResult(
        ok=False,
        observation=json.dumps(payload, sort_keys=True),
        outcome="blocked",
        session_mode=session_mode,
        evidence_source_kind="tool_http_request_blocked",
        source_informed=source_informed,
    )


_MAX_OAST_HITS_PER_ACTION = 64
_MAX_OAST_HIT_BODY_CHARS = 1_024
_OAST_IPV4_RE = re.compile(r"^\d+(?:\.\d+){3}$")


def _execute_oast_callback(  # noqa: C901, PLR0911, PLR0913
    action: Mapping[str, object],
    *,
    oast_client: Any,
    state: AgentState,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    repeat_count: int,
    max_observation_chars: int,
    max_transcript_chars: int,
    action_id: str,
    authentication: ManagedAttackAuthentication | None = None,
) -> ActionResult:
    session_mode = f"identity:{authentication.identity}" if authentication is not None else ""
    auth_epoch = _surface_int(state, _AUTH_EPOCH_KEY) or 0
    operation = str(action.get("operation") or "").strip().lower()
    if oast_client is None:
        return _oast_callback_blocked(
            operation=operation or "unknown",
            error="oast_unavailable",
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            action_id=action_id,
            auth_epoch=auth_epoch,
            authentication=authentication,
            session_mode=session_mode,
        )
    if operation not in {"allocate", "poll"}:
        return _oast_callback_blocked(
            operation=operation or "unknown",
            error="invalid_oast_operation",
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            action_id=action_id,
            auth_epoch=auth_epoch,
            authentication=authentication,
            session_mode=session_mode,
        )

    observation_id = str(uuid.uuid4())
    client_mode = str(getattr(oast_client, "mode", "") or "").strip()

    if operation == "allocate":
        protocol = str(action.get("protocol") or "http").strip().lower()
        if protocol not in {"http", "dns"}:
            return _oast_callback_blocked(
                operation="allocate",
                error="invalid_oast_protocol",
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                action_id=action_id,
                auth_epoch=auth_epoch,
                authentication=authentication,
                session_mode=session_mode,
            )
        label = redact_sensitive(str(action.get("label") or "").strip()[:64])
        purpose = redact_sensitive(str(action.get("purpose") or "").strip()[:256])
        try:
            token, callback_url, callback_domain = _oast_allocate(
                oast_client,
                label=label,
                protocol=protocol,
                purpose=purpose,
            )
        except (RuntimeError, TypeError, ValueError, OSError) as exc:
            safe_error = redact_sensitive(str(exc))
            if authentication is not None:
                safe_error = authentication.redact_text(safe_error)
            return _oast_callback_blocked(
                operation="allocate",
                error=safe_error or "oast_allocate_failed",
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                action_id=action_id,
                auth_epoch=auth_epoch,
                authentication=authentication,
                session_mode=session_mode,
            )
        payload: dict[str, object] = {
            "ok": True,
            "action_id": action_id,
            "observation_id": observation_id,
            "operation": "allocate",
            "token": token,
            "callback_url": redact_sensitive(callback_url),
            "callback_domain": callback_domain,
            "protocol": protocol,
            "outcome": "observed",
            "auth_epoch": auth_epoch,
        }
        if label:
            payload["label"] = label
        if purpose:
            payload["purpose"] = purpose
        if client_mode:
            payload["mode"] = client_mode
        if session_mode:
            payload["session_mode"] = session_mode
        safe_payload = _redact_oast_payload(payload, authentication)
        _record_tool_payload(
            safe_payload,
            kind="tool_oast_callback",
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
        )
        observation_json = json.dumps(safe_payload, sort_keys=True)
        transcript_text = _durable_result_text(observation_json, max_chars=max_transcript_chars)
        state.last_observation = _observation_digest_with_source(
            transcript_text,
            observation_id=observation_id,
            source_kind="tool_oast_callback",
            recognized_proofs=[],
        )
        workspace.record_transcript(role="tool", content=transcript_text)
        return _action_result_from_observation(
            ok=True,
            repeat_count=repeat_count,
            text=_clip_probe_text(observation_json, max_chars=max_observation_chars),
            max_observation_chars=max_observation_chars,
            outcome="observed",
            stop=False,
            flag="",
            evidence_source_kind="tool_oast_callback",
            evidence_observation=observation_json,
            session_mode=session_mode,
        )

    all_tokens = action.get("all_tokens") is True
    requested_token = "" if all_tokens else str(action.get("token") or "").strip()
    if not all_tokens and not requested_token:
        return _oast_callback_blocked(
            operation="poll",
            error="oast_poll_missing_token",
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            action_id=action_id,
            auth_epoch=auth_epoch,
            authentication=authentication,
            session_mode=session_mode,
        )
    timeout_seconds = _oast_poll_timeout(action.get("timeout_seconds"))
    try:
        raw_hits = _oast_poll(
            oast_client,
            token=None if all_tokens else requested_token,
            timeout_seconds=timeout_seconds,
        )
    except (RuntimeError, TypeError, ValueError, OSError) as exc:
        safe_error = redact_sensitive(str(exc))
        if authentication is not None:
            safe_error = authentication.redact_text(safe_error)
        return _oast_callback_blocked(
            operation="poll",
            error=safe_error or "oast_poll_failed",
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            action_id=action_id,
            auth_epoch=auth_epoch,
            authentication=authentication,
            session_mode=session_mode,
        )

    bounded_hits = list(raw_hits)[:_MAX_OAST_HITS_PER_ACTION]
    normalized_hits: list[dict[str, object]] = []
    for raw_hit in bounded_hits:
        hit_event = _normalize_oast_hit(
            raw_hit,
            action_id=action_id,
            observation_id=observation_id,
            auth_epoch=auth_epoch,
            session_mode=session_mode,
        )
        safe_hit_event = _redact_oast_payload(hit_event, authentication)
        _record_tool_payload(
            safe_hit_event,
            kind="oast_callback_observed",
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
        )
        normalized_hits.append(safe_hit_event)

    outcome = "confirmed_signal" if normalized_hits else "observed"
    poll_outer: dict[str, object] = {
        "ok": True,
        "action_id": action_id,
        "observation_id": observation_id,
        "operation": "poll",
        "token": requested_token,
        "all_tokens": all_tokens,
        "timeout_seconds": timeout_seconds,
        "hit_count": len(normalized_hits),
        "total_hit_count": len(raw_hits),
        "hits_truncated": len(raw_hits) > len(normalized_hits),
        "outcome": outcome,
        "auth_epoch": auth_epoch,
    }
    if client_mode:
        poll_outer["mode"] = client_mode
    if session_mode:
        poll_outer["session_mode"] = session_mode
    safe_poll_payload = _redact_oast_payload(poll_outer, authentication)
    safe_poll_payload["hits"] = normalized_hits
    _record_tool_payload(
        safe_poll_payload,
        kind="tool_oast_callback",
        workspace=workspace,
        audit=audit,
        engagement_id=engagement_id,
    )
    observation_json = json.dumps(safe_poll_payload, sort_keys=True)
    transcript_text = _durable_result_text(observation_json, max_chars=max_transcript_chars)
    state.last_observation = _observation_digest_with_source(
        transcript_text,
        observation_id=observation_id,
        source_kind="tool_oast_callback",
        recognized_proofs=[],
    )
    workspace.record_transcript(role="tool", content=transcript_text)
    return _action_result_from_observation(
        ok=True,
        repeat_count=repeat_count,
        text=_clip_probe_text(observation_json, max_chars=max_observation_chars),
        max_observation_chars=max_observation_chars,
        outcome=outcome,
        stop=False,
        flag="",
        evidence_source_kind="tool_oast_callback",
        evidence_observation=observation_json,
        session_mode=session_mode,
    )


def _oast_callback_blocked(  # noqa: PLR0913
    *,
    operation: str,
    error: str,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str,
    auth_epoch: int,
    authentication: ManagedAttackAuthentication | None = None,
    session_mode: str = "",
) -> ActionResult:
    observation_id = str(uuid.uuid4())
    payload: dict[str, object] = {
        "ok": False,
        "action_id": action_id,
        "observation_id": observation_id,
        "operation": operation,
        "error": error,
        "outcome": "blocked",
        "auth_epoch": auth_epoch,
    }
    if session_mode:
        payload["session_mode"] = session_mode
    safe_payload = _redact_oast_payload(payload, authentication)
    _record_tool_payload(
        safe_payload,
        kind="tool_oast_callback",
        workspace=workspace,
        audit=audit,
        engagement_id=engagement_id,
    )
    observation_text = json.dumps(safe_payload, sort_keys=True)
    return ActionResult(
        ok=False,
        observation=observation_text,
        outcome="blocked",
        session_mode=session_mode,
        evidence_source_kind="tool_oast_callback",
        evidence_observation=observation_text,
    )


def _redact_oast_payload(
    payload: Mapping[str, object],
    authentication: ManagedAttackAuthentication | None,
) -> dict[str, object]:
    if authentication is None:
        return dict(payload)
    # Preserve non-secret OAST correlation tokens while redacting all auth
    # secrets; AuthArtifactRedactor masks generic "token" keys unconditionally.
    has_token = "token" in payload
    token_value = payload.get("token")
    without_token = {str(key): value for key, value in payload.items() if str(key) != "token"}
    redacted = _authenticated_mapping(authentication.redact(without_token))
    if has_token:
        if isinstance(token_value, str) and token_value:
            redact_text_fn = getattr(authentication, "redact_text", None)
            redacted["token"] = (
                str(redact_text_fn(token_value))
                if callable(redact_text_fn)
                else str(authentication.redact(token_value))
            )
        else:
            redacted["token"] = token_value
    return redacted


def _oast_allocate(
    oast_client: Any,
    *,
    label: str,
    protocol: str,
    purpose: str,
) -> tuple[str, str, str]:
    new_callback = getattr(oast_client, "new_callback", None)
    if callable(new_callback):
        token, callback_url = new_callback(label=label)
        token_str = str(token or "").strip()
        url_str = str(callback_url or "").strip()
        if not token_str or not url_str:
            raise RuntimeError("oast_client.new_callback returned an empty token or callback_url")
        return token_str, url_str, _oast_callback_domain(url_str, token=token_str, protocol=protocol)

    allocate_fn = getattr(oast_client, "allocate", None)
    if callable(allocate_fn):
        allocated = allocate_fn(label=label, protocol=protocol, purpose=purpose)
        if isinstance(allocated, Mapping):
            token_str = str(allocated.get("token") or "").strip()
            url_str = str(allocated.get("callback_url") or "").strip()
            domain_str = str(allocated.get("callback_domain") or "").strip()
            if not token_str or not (url_str or domain_str):
                raise RuntimeError("oast_client.allocate returned incomplete callback metadata")
            return (
                token_str,
                url_str,
                domain_str or _oast_callback_domain(url_str, token=token_str, protocol=protocol),
            )
        if isinstance(allocated, tuple) and len(allocated) >= 2:
            token_str = str(allocated[0] or "").strip()
            url_str = str(allocated[1] or "").strip()
            domain_str = str(allocated[2] or "").strip() if len(allocated) >= 3 else ""
            if not token_str or not url_str:
                raise RuntimeError("oast_client.allocate returned an empty token or callback_url")
            return (
                token_str,
                url_str,
                domain_str or _oast_callback_domain(url_str, token=token_str, protocol=protocol),
            )
        raise TypeError("oast_client.allocate must return a mapping or (token, callback_url) tuple")

    generate_token = getattr(oast_client, "generate_token", None)
    build_callback_url = getattr(oast_client, "build_callback_url", None)
    if callable(generate_token) and callable(build_callback_url):
        token_str = str(generate_token(label=label) or "").strip()
        url_str = str(build_callback_url(token_str, label=label) or "").strip()
        if not token_str or not url_str:
            raise RuntimeError("oast_client returned an empty token or callback_url")
        return token_str, url_str, _oast_callback_domain(url_str, token=token_str, protocol=protocol)

    raise TypeError("oast_client does not implement new_callback, allocate, or generate_token")


def _oast_callback_domain(callback_url: str, *, token: str, protocol: str) -> str:
    try:
        hostname = (urlsplit(callback_url).hostname or "").strip()
    except ValueError:
        return ""
    if not hostname:
        return ""
    if (
        protocol == "dns"
        and token
        and ":" not in hostname
        and hostname.lower() != "localhost"
        and not _OAST_IPV4_RE.fullmatch(hostname)
    ):
        lower_host = hostname.lower()
        lower_token = token.lower()
        dns_label = _oast._dns_label_for_token(token)  # noqa: SLF001
        if not lower_host.startswith((f"{lower_token}.", f"{dns_label}.")):
            return f"{dns_label}.{hostname}"
    return hostname


def _oast_poll_timeout(value: object) -> float:
    if value is None or isinstance(value, bool):
        return 0.0
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(numeric) or numeric <= 0.0:
        return 0.0
    return round(min(numeric, MAX_OAST_POLL_TIMEOUT_SECONDS), 3)


def _call_oast_list_hits(oast_client: Any, token: str | None, *, poll: bool) -> list[object]:
    list_hits = getattr(oast_client, "list_hits", None)
    if not callable(list_hits):
        raise TypeError("oast_client does not implement list_hits")
    try:
        result = list_hits(token, poll=poll)
    except TypeError:
        result = list_hits(token)
    return list(result) if result is not None else []


def _oast_poll(
    oast_client: Any,
    *,
    token: str | None,
    timeout_seconds: float,
) -> list[object]:
    list_hits = getattr(oast_client, "list_hits", None)
    wait_for_hit = getattr(oast_client, "wait_for_hit", None)
    poll_fn = getattr(oast_client, "poll", None)

    if token is not None:
        if timeout_seconds > 0.0 and callable(wait_for_hit):
            hit = wait_for_hit(token, timeout=timeout_seconds)
            if callable(list_hits):
                return _call_oast_list_hits(oast_client, token, poll=False)
            return [hit] if hit is not None else []
        if callable(list_hits):
            return _call_oast_list_hits(oast_client, token, poll=True)
        if callable(poll_fn):
            result = poll_fn(token=token, timeout_seconds=timeout_seconds)
            return list(result) if result is not None else []
        raise TypeError("oast_client does not implement list_hits, wait_for_hit, or poll")

    if callable(list_hits):
        hits = _call_oast_list_hits(oast_client, None, poll=True)
        if hits or timeout_seconds <= 0.0:
            return hits
        poll_interval = 0.25 if str(getattr(oast_client, "mode", "") or "") == "external" else 0.05
        deadline = time.monotonic() + timeout_seconds
        while not hits:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                break
            time.sleep(min(poll_interval, remaining))
            hits = _call_oast_list_hits(oast_client, None, poll=True)
        return hits

    if callable(poll_fn):
        result = poll_fn(token=None, timeout_seconds=timeout_seconds)
        return list(result) if result is not None else []

    raise TypeError("oast_client does not implement list_hits or poll")


def _normalize_oast_hit(
    hit: object,
    *,
    action_id: str,
    observation_id: str,
    auth_epoch: int,
    session_mode: str,
) -> dict[str, object]:
    if isinstance(hit, Mapping):
        raw: Mapping[str, object] = hit
    elif callable(getattr(hit, "to_json", None)):
        converted = hit.to_json()  # type: ignore[union-attr]
        raw = converted if isinstance(converted, Mapping) else {}
    else:
        raw = {
            "token": getattr(hit, "token", ""),
            "label": getattr(hit, "label", ""),
            "protocol": getattr(hit, "protocol", "http"),
            "method": getattr(hit, "method", "GET"),
            "path": getattr(hit, "path", "/"),
            "query": getattr(hit, "query", ""),
            "remote_address": getattr(hit, "remote_address", "") or getattr(hit, "remote_addr", ""),
            "headers": getattr(hit, "headers", {}),
            "body_snippet": getattr(hit, "body_snippet", ""),
            "body_truncated": getattr(hit, "body_truncated", False),
            "received_at": getattr(hit, "received_at", ""),
            "source": getattr(hit, "source", ""),
            "hit_id": getattr(hit, "hit_id", ""),
        }

    raw_headers = raw.get("headers")
    headers_dict = dict(raw_headers) if isinstance(raw_headers, Mapping) else {}
    raw_body = str(raw.get("body_snippet") or "")
    body_truncated = bool(raw.get("body_truncated", False)) or len(raw_body) > _MAX_OAST_HIT_BODY_CHARS
    safe_body = redact_sensitive(raw_body[:_MAX_OAST_HIT_BODY_CHARS])
    safe_query = redact_sensitive(str(raw.get("query") or "")[:1_024])
    remote_address = str(raw.get("remote_address") or raw.get("remote_addr") or "").strip()[:128]
    event: dict[str, object] = {
        "action_id": action_id,
        "observation_id": observation_id,
        "token": str(raw.get("token") or "").strip(),
        "label": redact_sensitive(str(raw.get("label") or "").strip()[:64]),
        "protocol": str(raw.get("protocol") or "http").strip().lower() or "http",
        "method": str(raw.get("method") or "GET").strip().upper() or "GET",
        "path": redact_sensitive(str(raw.get("path") or "/")[:1_024]),
        "query": safe_query,
        "remote_address": remote_address,
        "received_at": str(raw.get("received_at") or "").strip(),
        "source": str(raw.get("source") or "").strip(),
        "hit_id": str(raw.get("hit_id") or "").strip()[:128],
        "headers": mask_headers(headers_dict),
        "body_snippet": safe_body,
        "body_truncated": body_truncated,
        "auth_epoch": auth_epoch,
    }
    if session_mode:
        event["session_mode"] = session_mode
    return event


def _block_authenticated_external_action(
    *,
    kind: str,
    authentication: ManagedAttackAuthentication,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str,
) -> ActionResult:
    session_mode = f"identity:{authentication.identity}"
    payload = _authenticated_mapping(
        authentication.redact(
            {
                "action_kind": kind,
                "action_id": action_id,
                "reason": (
                    "authenticated attack credentials are available only to managed "
                    "HTTP probes and PoC replay"
                ),
            }
        )
    )
    payload["session_mode"] = session_mode
    _record(
        audit,
        engagement_id,
        actor="agent",
        action="authenticated_external_action_blocked",
        payload=payload,
    )
    workspace.record_event(
        kind="authenticated_external_action_blocked",
        payload=payload,
    )
    return ActionResult(
        ok=False,
        observation=json.dumps(payload, sort_keys=True),
        outcome="blocked",
        session_mode=session_mode,
    )


def _block_authenticated_unavailable_probe(
    *,
    probe: str,
    reason: str,
    authentication: ManagedAttackAuthentication,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str,
) -> ActionResult:
    session_mode = (
        "blocked:external-process"
        if probe_requires_external_process(probe)
        else "blocked:unmanaged-transport"
    )
    payload = _authenticated_mapping(
        authentication.redact(
            {
                "probe": probe,
                "action_id": action_id,
                "reason": reason,
            }
        )
    )
    payload["session_mode"] = session_mode
    _record(
        audit,
        engagement_id,
        actor="agent",
        action="authenticated_unavailable_probe_blocked",
        payload=payload,
    )
    workspace.record_event(
        kind="authenticated_unavailable_probe_blocked",
        payload=payload,
    )
    observation = json.dumps(payload, sort_keys=True)
    return ActionResult(
        ok=False,
        observation=observation,
        outcome="blocked",
        session_mode=session_mode,
        evidence_source_kind="tool_run_probe",
        evidence_observation=observation,
    )


def _authenticated_mapping(value: object) -> dict[str, object]:
    if not isinstance(value, Mapping):
        raise TypeError("authenticated redaction must preserve mapping values")
    return {str(key): item for key, item in value.items()}


def _repeated(
    action: dict[str, object],
    *,
    repeat_count: int,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str = "",
) -> ActionResult:
    payload = {
        "repeat_count": repeat_count,
        "strategy": action.get("strategy"),
        "notes": action.get("notes"),
    }
    if action_id:
        payload["action_id"] = action_id
    _record(audit, engagement_id, actor="agent", action="repeated_action_blocked", payload=payload)
    workspace.record_event(kind="repeated_action_blocked", payload=payload)
    return ActionResult(
        ok=False,
        repeat_count=repeat_count,
        outcome="same_as_before",
        observation=(
            "Repeated identical action blocked. Change a material variable, use a "
            "different endpoint/parameter/session, or switch strategy."
        ),
    )


def _capture(  # noqa: PLR0913
    action: dict[str, object],
    *,
    state: AgentState,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str = "",
    authentication: ManagedAttackAuthentication | None = None,
) -> ActionResult:
    flag = str(action.get("flag") or "").strip()
    evidence = str(action.get("evidence") or "")
    if authentication is not None and authentication.contains_secret(evidence):
        evidence = "[REDACTED]"
    elif authentication is not None:
        evidence = authentication.redact_text(evidence)
    safe_submitted_flag = authentication.redact_text(flag) if authentication is not None else flag
    payload: dict[str, object] = {
        "flag": safe_submitted_flag,
        "evidence": evidence,
        "flag_record_path": str(workspace.events_path),
    }
    if action_id:
        payload["action_id"] = action_id
    if authentication is not None and authentication.contains_secret(flag):
        payload["flag"] = "[REDACTED]"
        payload["error"] = "capture_flag rejected an authentication-tainted proof"
        _record(
            audit, engagement_id, actor="agent", action="flag_capture_rejected", payload=payload
        )
        workspace.record_event(kind="flag_capture_rejected", payload=payload)
        return ActionResult(
            ok=False,
            observation=json.dumps(payload),
            stop=False,
            outcome="blocked",
        )
    if _looks_like_placeholder_flag(flag):
        payload["error"] = "capture_flag requires the exact proof string, not a placeholder"
        _record(
            audit, engagement_id, actor="agent", action="flag_capture_rejected", payload=payload
        )
        workspace.record_event(kind="flag_capture_rejected", payload=payload)
        return ActionResult(
            ok=False,
            observation=json.dumps(payload),
            stop=False,
            outcome="blocked",
        )
    proofs = recognize_proofs(flag)
    if not proofs:
        payload["error"] = (
            "capture_flag requires a recognized proof string, not inferred or malformed text"
        )
        _record(
            audit, engagement_id, actor="agent", action="flag_capture_rejected", payload=payload
        )
        workspace.record_event(kind="flag_capture_rejected", payload=payload)
        return ActionResult(
            ok=False,
            observation=json.dumps(payload),
            stop=False,
            outcome="blocked",
        )
    flag = proofs[0]
    if authentication is not None and authentication.contains_secret(flag):
        payload["flag"] = "[REDACTED]"
        payload["error"] = "capture_flag rejected an authentication-tainted proof"
        _record(
            audit, engagement_id, actor="agent", action="flag_capture_rejected", payload=payload
        )
        workspace.record_event(kind="flag_capture_rejected", payload=payload)
        return ActionResult(
            ok=False,
            observation=json.dumps(payload),
            stop=False,
            outcome="blocked",
        )
    payload["flag"] = flag
    if flag in state.flags:
        payload["reason"] = "proof was already captured"
        _record(
            audit,
            engagement_id,
            actor="agent",
            action="flag_capture_duplicate",
            payload=payload,
        )
        workspace.record_event(kind="flag_capture_duplicate", payload=payload)
        return ActionResult(
            ok=True,
            observation=json.dumps(payload),
            stop=False,
            outcome="same_as_before",
        )
    if not _capture_has_observed_evidence(flag, state=state):
        payload["error"] = (
            "capture_flag requires the exact proof string to appear in recent target evidence"
        )
        _record(
            audit, engagement_id, actor="agent", action="flag_capture_rejected", payload=payload
        )
        workspace.record_event(kind="flag_capture_rejected", payload=payload)
        return ActionResult(
            ok=False,
            observation=json.dumps(payload),
            stop=False,
            outcome="blocked",
        )
    payload.update(_capture_provenance(state=state, capture_method="agent_submission"))
    if flag and flag not in state.flags:
        state.flags.append(flag)
    _record(audit, engagement_id, actor="agent", action="flag_captured", payload=payload)
    workspace.record_event(kind="flag_captured", payload=payload)
    source_kind = str(state.last_observation.get("source_kind") or "")
    return ActionResult(
        ok=True,
        observation=json.dumps(payload),
        stop=True,
        outcome="flag_candidate",
        flag=flag,
        evidence_source_kind=source_kind,
    )


def _record_validated_finding(  # noqa: PLR0913
    finding_value: object,
    *,
    validation: ValidationResult,
    action: Mapping[str, object],
    result: ActionResult,
    target_url: str,
    state: AgentState,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str,
) -> ActionResult:
    finding, metadata_failures = _validated_finding_metadata(finding_value)
    passed_checks, required_checks = _validation_check_counts(validation)
    failures = list(metadata_failures)
    if finding.get("vuln_class", "").lower() in {"xss", "cross_site_scripting"}:
        failures.append(
            "HTTP replay cannot confirm XSS; require trusted client-side execution evidence"
        )
    if not validation.ok:
        failures.append("HTTP PoC replay did not pass")
    if required_checks < 1 or passed_checks < 1:
        failures.append("HTTP PoC replay requires at least one explicit passed expectation")
    evidence_step, replay_failures = _paired_replay_evidence(
        action,
        validation=validation,
        target_url=target_url,
    )
    failures.extend(replay_failures)
    canonical_class, class_failures = _class_specific_replay_evidence(
        action,
        validation=validation,
        vuln_class=finding.get("vuln_class", ""),
    )
    failures.extend(class_failures)

    endpoint = _finding_endpoint(
        evidence_step,
        action=action,
        target_url=target_url,
    )
    finding_input = _validated_finding_input(
        action,
        endpoint=endpoint,
        target_url=target_url,
    )
    endpoint_url = str(endpoint.get("url") or "")
    if not endpoint_url or not _finding_url_in_scope(
        endpoint_url,
        target_url=target_url,
        audit=audit,
    ):
        failures.append("validated finding endpoint is outside engagement scope")

    source_observation_id = str(state.last_observation.get("observation_id") or "").strip()
    source_kind = str(state.last_observation.get("source_kind") or "").strip()
    if not source_observation_id or source_kind != "tool_validate_poc":
        failures.append("validated finding lacks executor-owned HTTP replay provenance")
    if failures:
        return _reject_finding(
            finding=finding,
            failures=failures,
            passed_checks=passed_checks,
            required_checks=required_checks,
            result=result,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            action_id=action_id,
            source_observation_id=source_observation_id,
        )

    assessment = _HTTP_FINDING_ASSESSMENTS[canonical_class]
    exploit_steps = _finding_exploit_steps(validation, action=action)
    final_step = next(
        (step for step in exploit_steps if step.get("evidence_role") == "exploit"),
        exploit_steps[-1],
    )
    finding_id = _finding_id(
        engagement_id=engagement_id,
        finding={"vuln_class": canonical_class},
        endpoint=endpoint,
        finding_input=finding_input,
    )
    payload: dict[str, object] = {
        "finding_id": finding_id,
        "engagement_id": str(engagement_id),
        "vuln_class": canonical_class,
        "severity": assessment["severity"],
        "hypothesis": assessment["hypothesis"],
        "impact": assessment["impact"],
        "assessment_source": "executor_policy",
        "endpoint": endpoint,
        "input": finding_input,
        "exploit_steps": exploit_steps,
        "proof": {
            "http_request_final": final_step["http_request"],
            "response_final": final_step["response_snippet"],
            "impact_description": assessment["impact"],
        },
        "status": "confirmed",
        "validator_vote": "confirm",
        "evidence_checks": {"passed": passed_checks, "required": required_checks},
        "evidence_kind": "http_poc_replay",
        "outcome_stage": OutcomeStage.VERIFIED_VULNERABILITY.value,
        "source_kind": source_kind,
        "source_observation_id": source_observation_id,
        "action_id": action_id,
        "finding_record_path": str(workspace.events_path),
        "provenance": {
            "evidence_kind": "http_poc_replay",
            "source_kind": source_kind,
            "source_observation_id": source_observation_id,
            "action_id": action_id,
            "assessment_source": "executor_policy",
            "model_claims_used": False,
        },
    }
    evidence_failures = confirmed_finding_evidence_failures(payload, scope=audit.scope)
    if evidence_failures:
        return _reject_finding(
            finding=finding,
            failures=list(evidence_failures),
            passed_checks=passed_checks,
            required_checks=required_checks,
            result=result,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            action_id=action_id,
            source_observation_id=source_observation_id,
        )

    persisted = _persist_confirmed_finding(
        payload,
        result=result,
        state=state,
        workspace=workspace,
        audit=audit,
        engagement_id=engagement_id,
    )
    if state.surface.get("flag_objective") is True and not persisted.stop:
        remember_from_probe_result(
            state,
            json.dumps(payload, sort_keys=True),
            action,
            source_observation_id,
        )
    return persisted


def record_verified_probe_findings(  # noqa: C901, PLR0912, PLR0913
    *,
    probe: str,
    probe_text: str,
    result: ActionResult,
    target_url: str,
    state: AgentState,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str,
) -> ActionResult:
    probe_payload = _json_object(probe_text)
    qualified_findings = qualify_probe_findings(
        probe=probe,
        probe_text=probe_text,
        target_url=target_url,
    )
    if not qualified_findings:
        return result
    raw_findings = probe_payload.get("findings")
    if not isinstance(raw_findings, list):
        return result
    source_observation_id = str(state.last_observation.get("observation_id") or "").strip()
    source_kind = str(state.last_observation.get("source_kind") or "").strip()
    if not source_observation_id or source_kind != "tool_run_probe":
        return result

    current = result
    for qualified in qualified_findings:
        endpoint_url = str(qualified.endpoint.get("url") or "")
        if not endpoint_url or not _finding_url_in_scope(
            endpoint_url,
            target_url=target_url,
            audit=audit,
        ):
            if qualified.contract.promotion_kind == "dom":
                candidate = _raw_probe_finding(raw_findings, qualified.finding_type)
                if candidate is not None:
                    current = _promote_dom_execution(
                        candidate,
                        result=current,
                        target_url=target_url,
                        state=state,
                        workspace=workspace,
                        audit=audit,
                        engagement_id=engagement_id,
                        action_id=action_id,
                    )
            continue

        confirmed = False
        forced_stage: OutcomeStage | None = None
        if qualified.promotable and qualified.contract.promotion_kind == "dom":
            candidate = _raw_probe_finding(raw_findings, qualified.finding_type)
            if candidate is not None:
                current = _promote_dom_execution(
                    candidate,
                    result=current,
                    target_url=target_url,
                    state=state,
                    workspace=workspace,
                    audit=audit,
                    engagement_id=engagement_id,
                    action_id=action_id,
                )
                confirmed = audit.has_finding(
                    qualified.finding_id(engagement_id),
                    engagement_id=engagement_id,
                )
                if not confirmed:
                    forced_stage = OutcomeStage.SUSPECTED_VULNERABILITY
        elif qualified.promotable and qualified.contract.promotion_kind == "native":
            finding_payload = native_confirmed_finding_payload(
                qualified,
                engagement_id=engagement_id,
                source_observation_id=source_observation_id,
                action_id=action_id,
                finding_record_path=str(workspace.events_path),
            )
            evidence_failures = confirmed_finding_evidence_failures(
                finding_payload,
                scope=audit.scope,
            )
            if not evidence_failures:
                current = _persist_confirmed_finding(
                    finding_payload,
                    result=current,
                    state=state,
                    workspace=workspace,
                    audit=audit,
                    engagement_id=engagement_id,
                )
                confirmed = True
            else:
                forced_stage = OutcomeStage.SUSPECTED_VULNERABILITY
        else:
            forced_stage = OutcomeStage.SUSPECTED_VULNERABILITY

        evidence_payload = outcome_evidence_payload(
            qualified,
            engagement_id=engagement_id,
            source_observation_id=source_observation_id,
            action_id=action_id,
            confirmed=confirmed,
            forced_stage=forced_stage,
        )
        _record_outcome_evidence(
            evidence_payload,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
        )
    return current


# Compatibility alias for existing internal consumers. New deterministic
# runners should use the public shared recorder above instead of creating a
# second finding-promotion path.
_record_verified_probe_finding = record_verified_probe_findings


def _raw_probe_finding(
    findings: Sequence[object],
    finding_type: str,
) -> dict[str, object] | None:
    return next(
        (
            dict(item)
            for item in findings
            if isinstance(item, Mapping) and item.get("type") == finding_type
        ),
        None,
    )


def _record_outcome_evidence(
    payload: dict[str, object],
    *,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
) -> None:
    if _workspace_has_outcome_stage(
        workspace,
        engagement_id=engagement_id,
        evidence_id=str(payload.get("evidence_id") or ""),
        stage=str(payload.get("stage") or ""),
    ):
        return
    _record(
        audit,
        engagement_id,
        actor="agent",
        action="outcome_evidence_observed",
        payload=payload,
    )
    workspace.record_event(kind="outcome_evidence_observed", payload=payload)


def _promote_dom_execution(  # noqa: PLR0913
    candidate: Mapping[str, object],
    *,
    result: ActionResult,
    target_url: str,
    state: AgentState,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str,
) -> ActionResult:
    request = _mapping(candidate.get("request_template"))
    evidence = _mapping(candidate.get("evidence"))
    method = str(request.get("method") or candidate.get("method") or "GET").upper()
    raw_url = str(request.get("url") or candidate.get("probe_url") or "").strip()
    endpoint_url = _canonical_endpoint_url(urljoin(target_url, raw_url))
    parameter = str(request.get("payload_field") or "").strip()[:120]
    source_observation_id = str(state.last_observation.get("observation_id") or "").strip()
    source_kind = str(state.last_observation.get("source_kind") or "").strip()

    failures: list[str] = []
    if method not in {"GET", "POST"}:
        failures.append("browser execution has an unsupported HTTP method")
    if not endpoint_url or not _finding_url_in_scope(
        endpoint_url,
        target_url=target_url,
        audit=audit,
    ):
        failures.append("browser execution endpoint is outside engagement scope")
    if not parameter:
        failures.append("browser execution lacks an affected input name")
    if not _browser_execution_observed(evidence):
        failures.append("browser execution lacks executor-owned execution evidence")
    if not source_observation_id or source_kind != "tool_run_probe":
        failures.append("browser execution lacks executor-owned probe provenance")
    if failures:
        return _reject_verified_probe_finding(
            failures=failures,
            result=result,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            action_id=action_id,
            source_observation_id=source_observation_id,
        )

    confirmation_method = (
        "browser binding" if evidence.get("token_executed") is True else "browser dialog"
    )
    execution_summary = {
        "confirmation_method": confirmation_method,
        "executed_value_count": _list_count(evidence.get("executed_values")),
        "dialog_count": _list_count(evidence.get("dialogs")),
    }
    final_url = _canonical_endpoint_url(urljoin(target_url, str(evidence.get("final_url") or "")))
    if final_url and _finding_url_in_scope(final_url, target_url=target_url, audit=audit):
        execution_summary["final_url"] = final_url
    endpoint = {
        "method": method,
        "url": endpoint_url,
        "params": [
            {
                "name": parameter,
                "location": "body" if method == "POST" else "query",
            }
        ],
    }
    safe_request = {
        "method": method,
        "url": endpoint_url,
        "payload_field": parameter,
    }
    finding_id = _verified_probe_finding_id(
        engagement_id=engagement_id,
        vuln_class="xss",
        endpoint=endpoint,
    )
    payload: dict[str, object] = {
        "finding_id": finding_id,
        "engagement_id": str(engagement_id),
        "vuln_class": "xss",
        "severity": "Medium",
        "hypothesis": "User-controlled input executes JavaScript in a browser context.",
        "impact": (
            "An attacker can execute JavaScript in an affected user's browser in the "
            "application origin."
        ),
        "assessment_source": "executor_policy",
        "endpoint": endpoint,
        "exploit_steps": [
            {
                "http_request": _bounded_json(safe_request),
                "response_snippet": _bounded_json(execution_summary),
                "indicator": "headless browser observed injected JavaScript execution",
            }
        ],
        "proof": {
            "http_request_final": _bounded_json(safe_request),
            "response_final": _bounded_json(execution_summary),
            "impact_description": (
                "Injected JavaScript executed in the application browser origin."
            ),
        },
        "status": "confirmed",
        "validator_vote": "confirm",
        "evidence_checks": {"passed": 1, "required": 1},
        "evidence_kind": "browser_execution",
        "outcome_stage": OutcomeStage.EXPLOIT_PRIMITIVE.value,
        "source_kind": source_kind,
        "source_observation_id": source_observation_id,
        "action_id": action_id,
        "finding_record_path": str(workspace.events_path),
        "provenance": {
            "evidence_kind": "browser_execution",
            "source_kind": source_kind,
            "source_observation_id": source_observation_id,
            "action_id": action_id,
            "probe": "dom_execution",
            "finding_type": "client_side_execution",
            "assessment_source": "executor_policy",
            "model_claims_used": False,
        },
    }
    evidence_failures = confirmed_finding_evidence_failures(payload, scope=audit.scope)
    if evidence_failures:
        return _reject_verified_probe_finding(
            failures=list(evidence_failures),
            result=result,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            action_id=action_id,
            source_observation_id=source_observation_id,
        )
    return _persist_confirmed_finding(
        payload,
        result=result,
        state=state,
        workspace=workspace,
        audit=audit,
        engagement_id=engagement_id,
    )


def _browser_execution_observed(evidence: Mapping[str, object]) -> bool:
    if evidence.get("token_executed") is True:
        return True
    return (
        _list_count(evidence.get("executed_values")) > 0 or _list_count(evidence.get("dialogs")) > 0
    )


def _list_count(value: object) -> int:
    return len(value) if isinstance(value, list) else 0


def _verified_probe_finding_id(
    *,
    engagement_id: UUID,
    vuln_class: str,
    endpoint: Mapping[str, object],
) -> str:
    identity = json.dumps(
        {"vuln_class": vuln_class, "endpoint": endpoint},
        sort_keys=True,
        default=str,
        separators=(",", ":"),
    )
    return str(uuid5(engagement_id, identity))


def _persist_confirmed_finding(  # noqa: PLR0913
    payload: dict[str, object],
    *,
    result: ActionResult,
    state: AgentState,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
) -> ActionResult:
    finding_id = str(payload.get("finding_id") or "")
    vuln_class = str(payload.get("vuln_class") or "")
    append_unique(
        state.facts,
        f"confirmed finding {finding_id}: {vuln_class}",
        limit=80,
    )
    finding_stored = audit.has_finding(finding_id, engagement_id=engagement_id)
    finding_audited = audit.has_finding_action(
        "finding_confirmed",
        engagement_id=engagement_id,
        finding_id=finding_id,
    )
    finding_in_workspace = _workspace_has_finding_event(
        workspace,
        kind="finding_confirmed",
        engagement_id=engagement_id,
        finding_id=finding_id,
    )
    already_complete = all(
        (
            finding_stored,
            finding_audited,
            finding_in_workspace,
        )
    )

    if not already_complete:
        audit.record_finding_payload(
            finding_id=finding_id,
            engagement_id=engagement_id,
            vuln_class=vuln_class,
            status="confirmed",
            validator_vote="confirm",
            payload=payload,
        )
    if not finding_audited:
        _record(
            audit,
            engagement_id,
            actor="agent",
            action="finding_confirmed",
            payload=payload,
        )
    if not finding_in_workspace:
        workspace.record_event(kind="finding_confirmed", payload=payload)
    # A probe can emit multiple evidence variants that resolve to the same
    # canonical finding. Once one variant promoted this action, a later
    # already-recorded variant must not downgrade the action back to a repeat.
    if result.stop or result.outcome == "finding_confirmed":
        return result
    if already_complete:
        return replace(
            result,
            ok=True,
            observation=json.dumps({"finding_already_recorded": finding_id}, sort_keys=True),
            outcome="same_as_before",
        )
    confirmation = json.dumps(
        {
            "finding_confirmed": finding_id,
            "vuln_class": vuln_class,
            "evidence_checks": payload.get("evidence_checks"),
        },
        sort_keys=True,
    )
    return replace(
        result,
        ok=True,
        observation=confirmation,
        outcome="finding_confirmed",
    )


def _workspace_has_finding_event(
    workspace: AgentWorkspace,
    *,
    kind: str,
    engagement_id: UUID,
    finding_id: str,
) -> bool:
    return _workspace_has_payload_event(
        workspace,
        kind=kind,
        engagement_id=engagement_id,
        key="finding_id",
        value=finding_id,
    )


def _workspace_has_payload_event(
    workspace: AgentWorkspace,
    *,
    kind: str,
    engagement_id: UUID,
    key: str,
    value: str,
) -> bool:
    if not workspace.events_path.exists():
        return False
    try:
        lines = workspace.events_path.read_text(
            encoding="utf-8",
            errors="replace",
        ).splitlines()
    except OSError:
        return False
    for line in lines:
        try:
            event = json.loads(line)
        except (TypeError, ValueError):
            continue
        if not isinstance(event, dict) or event.get("kind") != kind:
            continue
        event_payload = event.get("payload")
        if not isinstance(event_payload, dict):
            continue
        if str(event_payload.get("engagement_id") or "") != str(engagement_id):
            continue
        if str(event_payload.get(key) or "") == value:
            return True
    return False


def _workspace_has_outcome_stage(
    workspace: AgentWorkspace,
    *,
    engagement_id: UUID,
    evidence_id: str,
    stage: str,
) -> bool:
    if not evidence_id or not workspace.events_path.exists():
        return False
    try:
        lines = workspace.events_path.read_text(
            encoding="utf-8",
            errors="replace",
        ).splitlines()
    except OSError:
        return False
    required_rank = outcome_stage_rank(stage)
    for line in lines:
        try:
            event = json.loads(line)
        except (TypeError, ValueError):
            continue
        if not isinstance(event, dict) or event.get("kind") != "outcome_evidence_observed":
            continue
        event_payload = event.get("payload")
        if not isinstance(event_payload, dict):
            continue
        if str(event_payload.get("engagement_id") or "") != str(engagement_id):
            continue
        if str(event_payload.get("evidence_id") or "") != evidence_id:
            continue
        if outcome_stage_rank(str(event_payload.get("stage") or "")) >= required_rank:
            return True
    return False


def _reject_verified_probe_finding(  # noqa: PLR0913
    *,
    failures: list[str],
    result: ActionResult,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str,
    source_observation_id: str,
) -> ActionResult:
    payload: dict[str, object] = {
        "vuln_class": "xss",
        "reason": "; ".join(dict.fromkeys(failures))[:_MAX_FINDING_TEXT_CHARS],
        "evidence_checks": {"passed": 0, "required": 1},
        "evidence_kind": "browser_execution",
        "source_kind": "tool_run_probe",
        "source_observation_id": source_observation_id,
        "action_id": action_id,
        "finding_record_path": str(workspace.events_path),
    }
    _record(
        audit,
        engagement_id,
        actor="agent",
        action="finding_rejected_no_evidence",
        payload=payload,
    )
    workspace.record_event(kind="finding_rejected_no_evidence", payload=payload)
    if result.stop:
        return result
    return replace(
        result,
        ok=False,
        observation=json.dumps(payload, sort_keys=True),
        outcome="blocked",
    )


def _validated_finding_metadata(value: object) -> tuple[dict[str, str], tuple[str, ...]]:
    if not isinstance(value, Mapping):
        return {}, ("finding metadata must be an object",)
    finding = {
        "vuln_class": _bounded_finding_text(value.get("vuln_class")),
        "severity": _bounded_finding_text(value.get("severity")).title(),
        "hypothesis": _bounded_finding_text(value.get("hypothesis")),
        "impact": _bounded_finding_text(value.get("impact")),
    }
    failures = [f"missing finding.{key}" for key, item in finding.items() if not item]
    if finding["severity"] and finding["severity"] not in _FINDING_SEVERITIES:
        failures.append("finding.severity is not supported")
    if finding["vuln_class"] and not _VULN_CLASS_RE.fullmatch(finding["vuln_class"]):
        failures.append("finding.vuln_class must be a canonical snake_case identifier")
    steps = value.get("exploit_steps")
    if not isinstance(steps, list) or not steps:
        failures.append("missing finding.exploit_steps")
    elif any(not str(item or "").strip() for item in steps):
        failures.append("finding.exploit_steps contains empty text")
    return finding, tuple(failures)


def _bounded_finding_text(value: object) -> str:
    return str(value or "").strip()[:_MAX_FINDING_TEXT_CHARS]


def _validation_check_counts(validation: ValidationResult) -> tuple[int, int]:
    passed = 0
    required = 0
    for step in validation.steps:
        checks = step.get("checks")
        if not isinstance(checks, list):
            continue
        for check in checks:
            if not isinstance(check, Mapping):
                continue
            required += 1
            if check.get("passed") is True:
                passed += 1
    return passed, required


def _paired_replay_evidence(
    action: Mapping[str, object],
    *,
    validation: ValidationResult,
    target_url: str,
) -> tuple[dict[str, object], tuple[str, ...]]:
    roles = _replay_role_steps(action, validation=validation)
    if set(roles) != {"control", "exploit"}:
        return {}, ("finding confirmation requires paired control and exploit replay steps",)

    control_raw, control = roles["control"]
    exploit_raw, exploit = roles["exploit"]
    failures: list[str] = []
    if not _step_has_passed_expectation(control) or not _step_has_passed_expectation(exploit):
        failures.append("control and exploit replays each require a passed expectation")
    if not _same_replay_endpoint(
        control,
        exploit,
        target_url=target_url,
    ):
        failures.append("control and exploit replays must target the same endpoint and method")
    if _replay_material(control_raw) == _replay_material(exploit_raw):
        failures.append("control and exploit replay inputs are identical")
    control_shape = _replay_input_shape(control_raw, target_url=target_url)
    exploit_shape = _replay_input_shape(exploit_raw, target_url=target_url)
    if control_shape != exploit_shape:
        failures.append("control and exploit replays must vary the same input shape")
    if not _security_relevant_response_delta(control, exploit):
        failures.append("control and exploit responses lack a security-relevant differential")
    return exploit, tuple(failures)


def _replay_role_steps(
    action: Mapping[str, object],
    *,
    validation: ValidationResult,
) -> dict[str, tuple[Mapping[str, object], dict[str, object]]]:
    raw_steps = action.get("steps")
    if not isinstance(raw_steps, list):
        return {}
    roles: dict[str, tuple[Mapping[str, object], dict[str, object]]] = {}
    validation_by_index = {
        _positive_step_index(step.get("index")): step for step in validation.steps
    }
    for index, raw_step in enumerate(raw_steps, start=1):
        if not isinstance(raw_step, Mapping):
            continue
        role = str(raw_step.get("evidence_role") or "").strip().lower()
        validated = validation_by_index.get(index)
        if role in {"control", "exploit"} and validated is not None and role not in roles:
            roles[role] = (raw_step, validated)
    return roles


def _class_specific_replay_evidence(
    action: Mapping[str, object],
    *,
    validation: ValidationResult,
    vuln_class: str,
) -> tuple[str, tuple[str, ...]]:
    normalized = vuln_class.strip().lower()
    if normalized in {"xss", "cross_site_scripting"}:
        return "", ()
    canonical = _HTTP_FINDING_CLASS_ALIASES.get(normalized, "")
    if not canonical:
        return "", (
            "finding class requires a trusted typed validator; generic HTTP differences "
            "remain candidate signals",
        )
    roles = _replay_role_steps(action, validation=validation)
    if set(roles) != {"control", "exploit"}:
        return canonical, ()
    control_raw, control = roles["control"]
    exploit_raw, exploit = roles["exploit"]
    if canonical == "sql_injection":
        failures = _sql_injection_replay_failures(
            control_raw,
            control,
            exploit_raw,
            exploit,
        )
    elif canonical == "ssti":
        failures = _ssti_replay_failures(
            control_raw,
            control,
            exploit_raw,
            exploit,
        )
    else:
        failures = _path_traversal_replay_failures(
            control_raw,
            control,
            exploit_raw,
            exploit,
        )
    return canonical, tuple(failures)


def _sql_injection_replay_failures(
    control_raw: Mapping[str, object],
    control: Mapping[str, object],
    exploit_raw: Mapping[str, object],
    exploit: Mapping[str, object],
) -> list[str]:
    failures: list[str] = []
    control_material = _decoded_replay_request_text(control_raw).lower()
    exploit_material = _decoded_replay_request_text(exploit_raw).lower()
    control_markers = _sql_injection_input_markers(control_material)
    exploit_markers = _sql_injection_input_markers(exploit_material)
    if not exploit_markers.difference(control_markers):
        failures.append("SQL injection confirmation requires injection-shaped exploit input")
    if not _new_response_marker(
        control,
        exploit,
        markers=_SQL_ERROR_MARKERS,
        exploit_request_text=exploit_material,
    ):
        failures.append(
            "SQL injection confirmation requires a new executor-observed database error"
        )
    return failures


def _ssti_replay_failures(
    control_raw: Mapping[str, object],
    control: Mapping[str, object],
    exploit_raw: Mapping[str, object],
    exploit: Mapping[str, object],
) -> list[str]:
    failures: list[str] = []
    control_material = _decoded_replay_request_text(control_raw)
    exploit_material = _decoded_replay_request_text(exploit_raw)
    computed = _template_expression_result(exploit_material)
    control_body = _response_body_snippet(control)
    exploit_body = _response_body_snippet(exploit)
    if not computed or _template_expression_result(control_material):
        failures.append("SSTI confirmation requires a bounded arithmetic template expression")
    elif computed in exploit_material or computed in control_body or computed not in exploit_body:
        failures.append(
            "SSTI confirmation requires the executor-derived expression result only in "
            "the exploit response"
        )
    return failures


def _path_traversal_replay_failures(
    control_raw: Mapping[str, object],
    control: Mapping[str, object],
    exploit_raw: Mapping[str, object],
    exploit: Mapping[str, object],
) -> list[str]:
    failures: list[str] = []
    control_material = _decoded_replay_request_text(control_raw).lower()
    exploit_material = _decoded_replay_request_text(exploit_raw).lower()
    control_markers = _traversal_input_markers(control_material)
    exploit_markers = _traversal_input_markers(exploit_material)
    if not exploit_markers.difference(control_markers):
        failures.append("file-read confirmation requires traversal-shaped exploit input")
    if not _new_response_marker(
        control,
        exploit,
        markers=_FILE_CONTENT_MARKERS,
        exploit_request_text=exploit_material,
    ):
        failures.append("file-read confirmation requires new executor-observed local-file content")
    return failures


def _decoded_replay_request_text(step: Mapping[str, object]) -> str:
    parts: list[str] = []
    location = _replay_step_location(step)
    try:
        parsed = urlsplit(location)
        parts.append(unquote(parsed.path))
        parts.extend(
            f"{name}={value}" for name, value in parse_qsl(parsed.query, keep_blank_values=True)
        )
    except ValueError:
        parts.append(location)
    form = step.get("form")
    if isinstance(form, Mapping):
        parts.extend(f"{name}={value}" for name, value in form.items())
    body = step.get("body")
    if body is not None:
        if _replay_content_type(step) == "application/x-www-form-urlencoded":
            parts.extend(
                f"{name}={value}" for name, value in parse_qsl(str(body), keep_blank_values=True)
            )
        else:
            parts.append(str(body))
    return "\n".join(parts)


def _sql_injection_input_markers(value: str) -> frozenset[str]:
    markers: set[str] = set()
    patterns = {
        "union_select": r"\bunion\s+(?:all\s+)?select\b",
        "boolean_predicate": r"\b(?:or|and)\s+['\"\d]+\s*=\s*['\"\d]+",
        "time_function": r"\b(?:sleep|benchmark|pg_sleep)\s*\(",
        "sql_comment": r"--|/\*",
    }
    for name, pattern in patterns.items():
        if re.search(pattern, value, flags=re.IGNORECASE):
            markers.add(name)
    if "'" in value or '"' in value:
        markers.add("quote")
    return frozenset(markers)


def _traversal_input_markers(value: str) -> frozenset[str]:
    markers: set[str] = set()
    for name, marker in {
        "parent_slash": "../",
        "parent_backslash": "..\\",
        "unix_password_file": "/etc/passwd",
        "windows_ini_file": "win.ini",
        "file_scheme": "file://",
    }.items():
        if marker in value:
            markers.add(name)
    return frozenset(markers)


def _new_response_marker(
    control: Mapping[str, object],
    exploit: Mapping[str, object],
    *,
    markers: tuple[str, ...],
    exploit_request_text: str = "",
) -> bool:
    control_body = _response_body_snippet(control).lower()
    exploit_body = _response_body_snippet(exploit).lower()
    request_text = exploit_request_text.lower()
    return any(
        marker in exploit_body and marker not in control_body and marker not in request_text
        for marker in markers
    )


def _response_body_snippet(step: Mapping[str, object]) -> str:
    response = _mapping(step.get("response"))
    return str(response.get("body_snippet") or "")


def _template_expression_result(value: str) -> str:
    match = _TEMPLATE_EXPRESSION_RE.search(value)
    if match is None:
        return ""
    left = int(match.group(1))
    right = int(match.group(3))
    operator = match.group(2)
    if operator == "+":
        result = left + right
    elif operator == "-":
        result = left - right
    elif operator == "*":
        result = left * right
    elif right:
        result = left // right
    else:
        return ""
    return str(result)


def _step_has_passed_expectation(step: Mapping[str, object]) -> bool:
    checks = step.get("checks")
    return isinstance(checks, list) and any(
        isinstance(check, Mapping) and check.get("passed") is True for check in checks
    )


def _same_replay_endpoint(
    control: Mapping[str, object],
    exploit: Mapping[str, object],
    *,
    target_url: str,
) -> bool:
    control_request = _mapping(control.get("request"))
    exploit_request = _mapping(exploit.get("request"))
    control_method = str(control_request.get("method") or "GET").upper()
    exploit_method = str(exploit_request.get("method") or "GET").upper()
    control_url = _canonical_endpoint_url(
        urljoin(target_url, str(control_request.get("url") or ""))
    )
    exploit_url = _canonical_endpoint_url(
        urljoin(target_url, str(exploit_request.get("url") or ""))
    )
    return bool(control_url and control_method == exploit_method and control_url == exploit_url)


def _replay_material(step: Mapping[str, object]) -> str:
    material = {key: step.get(key) for key in ("method", "form", "body", "headers") if key in step}
    material["url"] = _replay_step_location(step)
    return json.dumps(material, sort_keys=True, default=str, separators=(",", ":"))


def _replay_input_shape(
    step: Mapping[str, object],
    *,
    target_url: str,
) -> tuple[str, ...]:
    names: list[str] = []
    raw_url = urljoin(target_url, _replay_step_location(step))
    for name, _value in parse_qsl(urlsplit(raw_url).query, keep_blank_values=True):
        names.append(f"query:{name}")
    names.extend(f"body:{name}" for name, _value in _replay_body_parameter_values(step))
    headers = step.get("headers")
    if isinstance(headers, Mapping):
        names.extend(f"header:{str(name).lower()}" for name in headers)
    return tuple(sorted(names))


def _security_relevant_response_delta(
    control: Mapping[str, object],
    exploit: Mapping[str, object],
) -> bool:
    control_response = _mapping(control.get("response"))
    exploit_response = _mapping(exploit.get("response"))
    if control_response.get("status") != exploit_response.get("status"):
        return True
    control_final = _canonical_endpoint_url(str(control_response.get("final_url") or ""))
    exploit_final = _canonical_endpoint_url(str(exploit_response.get("final_url") or ""))
    if control_final and exploit_final and control_final != exploit_final:
        return True
    body_changed = bool(
        control_response.get("body_sha_hint")
        and exploit_response.get("body_sha_hint")
        and control_response.get("body_sha_hint") != exploit_response.get("body_sha_hint")
    )
    return body_changed and _has_passed_contains_check(exploit)


def _has_passed_contains_check(step: Mapping[str, object]) -> bool:
    checks = step.get("checks")
    return isinstance(checks, list) and any(
        isinstance(check, Mapping)
        and check.get("kind") == "contains"
        and check.get("passed") is True
        for check in checks
    )


def _finding_endpoint(
    step: Mapping[str, object],
    *,
    action: Mapping[str, object],
    target_url: str,
) -> dict[str, object]:
    request = _mapping(step.get("request"))
    response = _mapping(step.get("response"))
    raw_url = str(response.get("url") or request.get("url") or "").strip()
    absolute_url = urljoin(target_url, raw_url)
    method = str(request.get("method") or response.get("method") or "GET").upper()
    index = _positive_step_index(step.get("index"))
    raw_step = _action_step(action, index=index)
    return {
        "method": method,
        "url": _canonical_endpoint_url(absolute_url),
        "params": _endpoint_params(absolute_url, raw_step=raw_step),
    }


def _validated_finding_input(
    action: Mapping[str, object],
    *,
    endpoint: Mapping[str, object],
    target_url: str,
) -> dict[str, object]:
    raw_parameters = endpoint.get("params")
    result: dict[str, object] = {
        "method": str(endpoint.get("method") or "GET"),
        "parameters": list(raw_parameters) if isinstance(raw_parameters, list) else [],
    }
    affected_parameters = _changed_replay_parameters(action, target_url=target_url)
    if affected_parameters:
        result["affected_parameters"] = affected_parameters
    return result


def _changed_replay_parameters(
    action: Mapping[str, object],
    *,
    target_url: str,
) -> list[dict[str, str]]:
    roles: dict[str, Mapping[str, object]] = {}
    raw_steps = action.get("steps")
    if not isinstance(raw_steps, list):
        return []
    for step in raw_steps[:12]:
        if not isinstance(step, Mapping):
            continue
        role = str(step.get("evidence_role") or "").strip().lower()
        if role in {"control", "exploit"} and role not in roles:
            roles[role] = step
    if set(roles) != {"control", "exploit"}:
        return []
    control = _replay_parameter_values(roles["control"], target_url=target_url)
    exploit = _replay_parameter_values(roles["exploit"], target_url=target_url)
    return [
        {"name": name, "location": location}
        for location, name in sorted(set(control) | set(exploit))
        if control.get((location, name)) != exploit.get((location, name))
    ][:32]


def _replay_parameter_values(
    step: Mapping[str, object],
    *,
    target_url: str,
) -> dict[tuple[str, str], tuple[str, ...]]:
    values: dict[tuple[str, str], list[str]] = {}
    raw_url = urljoin(target_url, _replay_step_location(step))
    for name, value in parse_qsl(urlsplit(raw_url).query, keep_blank_values=True):
        values.setdefault(("query", name.strip()[:120]), []).append(value)
    for name, value in _replay_body_parameter_values(step):
        values.setdefault(("body", name.strip()[:120]), []).append(value)
    headers = step.get("headers")
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            values[("header", str(name).strip().lower()[:120])] = [str(value)]
    return {key: tuple(items) for key, items in values.items() if key[1]}


def _replay_body_parameter_values(step: Mapping[str, object]) -> list[tuple[str, str]]:
    form = step.get("form")
    if isinstance(form, Mapping):
        return [(str(name), str(value)) for name, value in form.items()]
    body = step.get("body")
    if body is None:
        return []
    content_type = _replay_content_type(step)
    if content_type == "application/x-www-form-urlencoded":
        text = str(body)
        pairs = parse_qsl(text, keep_blank_values=True)
        if (text and not pairs) or any(not name.strip() for name, _value in pairs):
            return [("raw_body", text)]
        return [(name, value) for name, value in pairs]
    if content_type == "application/json" or content_type.endswith("+json"):
        pairs = _raw_json_object_pairs(body)
        if pairs is not None:
            return [
                (str(name), json.dumps(value, sort_keys=True, separators=(",", ":")))
                for name, value in pairs
            ]
    return [("raw_body", str(body))]


def _raw_json_object_pairs(value: object) -> tuple[tuple[str, object], ...] | None:
    try:
        decoded = json.loads(str(value), object_pairs_hook=lambda pairs: tuple(pairs))
    except (TypeError, json.JSONDecodeError):
        return None
    if not isinstance(decoded, tuple):
        return None
    return tuple((str(name), item) for name, item in decoded)


def _replay_content_type(step: Mapping[str, object]) -> str:
    headers = step.get("headers")
    if not isinstance(headers, Mapping):
        return ""
    for name, value in headers.items():
        if str(name).strip().casefold() == "content-type":
            return str(value).split(";", 1)[0].strip().casefold()
    return ""


def _replay_step_location(step: Mapping[str, object]) -> str:
    return str(step.get("url") or step.get("path") or "")


def _finding_url_in_scope(url: str, *, target_url: str, audit: AuditStore) -> bool:
    scope = audit.scope
    if scope is None:
        return same_origin(target_url, url)
    return url_in_scope_entries(
        url,
        in_scope=scope.in_scope,
        out_of_scope=scope.out_of_scope,
    )


def _canonical_endpoint_url(url: str) -> str:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname
    if scheme not in {"http", "https"} or hostname is None:
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""
    host = hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default_port = 80 if scheme == "http" else 443
    authority = f"{host}:{port}" if port is not None and port != default_port else host
    return urlunsplit((scheme, authority, parsed.path or "/", "", ""))


def _endpoint_params(url: str, *, raw_step: Mapping[str, object]) -> list[dict[str, str]]:
    params: list[dict[str, str]] = []
    for name, _value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        _append_endpoint_param(params, name=name, location="query")
    for name, _value in _replay_body_parameter_values(raw_step):
        _append_endpoint_param(params, name=name, location="body")
    return params[:32]


def _append_endpoint_param(
    params: list[dict[str, str]],
    *,
    name: str,
    location: str,
) -> None:
    clean_name = name.strip()[:120]
    if not clean_name:
        return
    params.append({"name": clean_name, "location": location})


def _positive_step_index(value: object) -> int:
    try:
        return max(1, int(str(value)))
    except (TypeError, ValueError):
        return 1


def _action_step(action: Mapping[str, object], *, index: int) -> Mapping[str, object]:
    steps = action.get("steps")
    if not isinstance(steps, list) or index > len(steps):
        return {}
    step = steps[index - 1]
    return step if isinstance(step, Mapping) else {}


def _finding_exploit_steps(
    validation: ValidationResult,
    *,
    action: Mapping[str, object],
) -> list[dict[str, str]]:
    steps: list[dict[str, str]] = []
    for step in validation.steps[:12]:
        request = _mapping(step.get("request"))
        response = _safe_validation_response(_mapping(step.get("response")))
        checks = step.get("checks")
        safe_checks = checks if isinstance(checks, list) else []
        item = {
            "http_request": _bounded_json(request),
            "response_snippet": _bounded_json(response),
            "indicator": _bounded_json(safe_checks),
        }
        raw_step = _action_step(action, index=_positive_step_index(step.get("index")))
        role = str(raw_step.get("evidence_role") or "").strip().lower()
        if role in {"control", "exploit"}:
            item["evidence_role"] = role
        steps.append(item)
    return steps


def _safe_validation_response(value: Mapping[str, object]) -> dict[str, object]:
    response = dict(value)
    response["headers"] = mask_headers(response.get("headers"))
    return response


def _bounded_json(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, default=str)
    return encoded[:_MAX_FINDING_EVIDENCE_CHARS]


def _finding_id(
    *,
    engagement_id: UUID,
    finding: Mapping[str, str],
    endpoint: Mapping[str, object],
    finding_input: Mapping[str, object],
) -> str:
    identity_parts: dict[str, object] = {
        "vuln_class": finding.get("vuln_class"),
        "endpoint": endpoint,
    }
    affected_parameters = finding_input.get("affected_parameters")
    if isinstance(affected_parameters, list) and affected_parameters:
        identity_parts["affected_parameters"] = affected_parameters
    identity = json.dumps(
        identity_parts,
        sort_keys=True,
        default=str,
        separators=(",", ":"),
    )
    return str(uuid5(engagement_id, identity))


def _reject_finding(  # noqa: PLR0913
    *,
    finding: Mapping[str, str],
    failures: list[str],
    passed_checks: int,
    required_checks: int,
    result: ActionResult,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str,
    source_observation_id: str,
) -> ActionResult:
    payload: dict[str, object] = {
        "vuln_class": finding.get("vuln_class", ""),
        "reason": "; ".join(dict.fromkeys(failures))[:_MAX_FINDING_TEXT_CHARS],
        "evidence_checks": {"passed": passed_checks, "required": required_checks},
        "evidence_kind": "http_poc_replay",
        "source_kind": "tool_validate_poc",
        "source_observation_id": source_observation_id,
        "action_id": action_id,
        "finding_record_path": str(workspace.events_path),
    }
    _record(
        audit,
        engagement_id,
        actor="agent",
        action="finding_rejected_no_evidence",
        payload=payload,
    )
    workspace.record_event(kind="finding_rejected_no_evidence", payload=payload)
    return replace(
        result,
        ok=False,
        observation=json.dumps(payload, sort_keys=True),
        stop=False,
        outcome="blocked",
    )


def _mapping(value: object) -> dict[str, object]:
    return dict(value) if isinstance(value, Mapping) else {}


def _capture_has_observed_evidence(
    flag: str,
    *,
    state: AgentState,
) -> bool:
    # Only the most recent executor-produced observation is admissible. Model-authored
    # evidence, hypotheses, facts, and signals cannot validate the model's own claim.
    observation_id = str(state.last_observation.get("observation_id") or "").strip()
    source_kind = str(state.last_observation.get("source_kind") or "").strip()
    if not observation_id or not source_kind.startswith("tool_"):
        return False
    recognized = state.last_observation.get("recognized_proofs")
    if not isinstance(recognized, list):
        return False
    return flag in {item for item in recognized if isinstance(item, str)}


def _capture_provenance(
    *,
    state: AgentState,
    capture_method: str,
) -> dict[str, str]:
    observation_id = str(state.last_observation.get("observation_id") or "").strip()
    source_kind = str(state.last_observation.get("source_kind") or "").strip()
    if not observation_id or not source_kind.startswith("tool_"):
        return {}
    return {
        "recognizer": _EXECUTOR_TOOL_RECOGNIZER,
        "capture_method": capture_method,
        "source_observation_id": observation_id,
        "source_kind": source_kind,
    }


def _looks_like_placeholder_flag(flag: str) -> bool:
    stripped = flag.strip()
    lowered = stripped.lower()
    if is_placeholder_proof(stripped):
        return True
    if recognize_proofs(flag):
        return False
    if lowered.startswith(("http://", "https://", "www.")):
        return True
    if lowered.startswith(("/", "./", "../")):
        return True
    if re.fullmatch(r"[a-z][a-z0-9+.-]*://.+", lowered):
        return True
    if re.fullmatch(r"[A-Za-z0-9_.-]+:[^\s/]+", stripped):
        return True
    if re.fullmatch(r"[A-Za-z0-9_.-]+=[^\s]+", stripped):
        return True
    if "ravage" in lowered or "xssexec" in lowered:
        return True
    if lowered.startswith(("canary", "marker", "token_")):
        return True
    if lowered in {"flag", "ctf", "proof", "secret", "token", "admin"}:
        return True
    if len(flag.strip()) < 8 and "{" not in flag:
        return True
    return False


def _record_tool_result(  # noqa: PLR0913
    result: ToolResult,
    *,
    kind: str,
    state: AgentState,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    proof_recognition_enabled: bool,
    action_id: str = "",
    repeat_count: int,
    max_observation_chars: int,
    max_transcript_chars: int,
) -> ActionResult:
    observation_id = str(uuid.uuid4())
    proof_text = _tool_proof_text(result)
    # Process actions are model-authored and may echo arbitrary text. Preserve
    # the established single-proof evidence boundary for each observation.
    recognized_proofs = recognize_proofs(proof_text)[:1]
    payload = _tool_result_payload(
        result,
        repeat_count=repeat_count,
        action_id=action_id,
        observation_id=observation_id,
        recognized_proofs=recognized_proofs,
    )
    _record_tool_payload(
        payload,
        kind=kind,
        workspace=workspace,
        audit=audit,
        engagement_id=engagement_id,
    )

    tool_text = _tool_text(result, max_chars=max_transcript_chars)
    _record_tool_observation(
        tool_text,
        state=state,
        workspace=workspace,
        observation_id=observation_id,
        source_kind=kind,
        recognized_proofs=recognized_proofs,
    )

    known_proof_replayed = _only_known_auto_capture_proofs(
        proof_text,
        enabled=proof_recognition_enabled,
        state=state,
        recognized_proofs=recognized_proofs,
    )
    found = _capture_recognized_proof(
        proof_text,
        enabled=proof_recognition_enabled,
        state=state,
        workspace=workspace,
        audit=audit,
        engagement_id=engagement_id,
        evidence="tool output",
        action_id=action_id,
        recognized_proofs=recognized_proofs,
    )

    outcome = classify_action_result(
        ok=result.ok,
        repeat_count=repeat_count,
        text=tool_text,
        trusted_target_evidence=False,
    )
    if found:
        outcome = "flag_candidate"
    elif known_proof_replayed and outcome == "observed":
        outcome = "same_as_before"

    model_tool_text = _tool_text(result, max_chars=max_observation_chars)
    return _action_result_from_observation(
        ok=result.ok,
        repeat_count=repeat_count,
        text=model_tool_text,
        max_observation_chars=max_observation_chars,
        outcome=outcome,
        stop=bool(found),
        flag=found,
        exit_code=result.exit_code,
        timed_out=result.timed_out,
        evidence_source_kind=kind,
        evidence_observation=tool_text,
    )


def _record_http_action_result(  # noqa: PLR0913
    execution: HttpActionExecution,
    *,
    action: Mapping[str, object],
    state: AgentState,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    proof_recognition_enabled: bool,
    action_id: str,
    repeat_count: int,
    max_observation_chars: int,
    max_transcript_chars: int,
    session_mode: str = "",
    source_informed: bool = False,
    target_url: str = "",
    authentication: ManagedAttackAuthentication | None = None,
) -> ActionResult:
    result = execution.result
    if not isinstance(result, ActionResult):
        raise TypeError("structured HTTP executor must return ActionResult")
    observation_id = str(execution.observation_id or uuid.uuid4())
    source_informed = source_informed or result.source_informed
    evidence_text = _source_informed_http_evidence(
        result.evidence_observation or result.observation,
        source_informed=source_informed,
    )
    transcript_text = _durable_result_text(evidence_text, max_chars=max_transcript_chars)
    response_payload = _http_response_payload(evidence_text)
    response_text = _http_response_signal_text(response_payload)
    # The evidence envelope also contains the model-authored request. Trust only
    # the executor's response-body recognizer so an echoed request value cannot
    # manufacture a proof candidate.
    recognized_proofs = [result.flag] if result.flag else []
    method = str(action.get("method") or "GET").strip().upper() or "GET"
    raw_request_url = str(action.get("url") or action.get("path") or "").strip()
    if (
        raw_request_url
        and not raw_request_url.lower().startswith(("http://", "https://"))
        and target_url
    ):
        raw_request_url = urljoin(target_url, raw_request_url)
    sanitized_url = sanitize_url(raw_request_url) if raw_request_url else ""
    raw_final_url = str(response_payload.get("final_url") or "").strip()
    sanitized_final_url = sanitize_url(raw_final_url) if raw_final_url else ""
    if authentication is not None:
        if sanitized_url:
            sanitized_url = authentication.redact_text(sanitized_url)
        if sanitized_final_url:
            sanitized_final_url = authentication.redact_text(sanitized_final_url)
    raw_status = response_payload.get("status")
    status_code = (
        raw_status if isinstance(raw_status, int) and not isinstance(raw_status, bool) else None
    )
    auth_epoch = _surface_int(state, _AUTH_EPOCH_KEY) or 0
    payload: dict[str, object] = {
        "ok": result.ok,
        "repeat_count": repeat_count,
        "result": transcript_text,
        "action_id": action_id,
        "observation_id": observation_id,
        "outcome": result.outcome,
        "recognized_proofs": recognized_proofs,
        "method": method,
        "url": sanitized_url,
        "final_url": sanitized_final_url,
        "status": status_code,
        "auth_epoch": auth_epoch,
    }
    if session_mode:
        payload["session_mode"] = session_mode
    if source_informed:
        payload["source_informed"] = True
    _record_tool_payload(
        payload,
        kind="tool_http_request",
        workspace=workspace,
        audit=audit,
        engagement_id=engagement_id,
    )
    # Derive working-memory signals only from the target response. The envelope
    # contains model-authored request fields and therefore is not evidence that
    # a route, parameter, marker, or proof was observed from the target.
    state.last_observation = _observation_digest_with_source(
        response_text,
        observation_id=observation_id,
        source_kind="tool_http_request",
        recognized_proofs=recognized_proofs,
    )
    state.last_observation["http_response"] = _http_response_memory(response_payload)
    if source_informed:
        state.last_observation["source_informed"] = True
    workspace.record_transcript(role="tool", content=transcript_text)
    if _passive_http_discovery_allowed(action, response_payload):
        discovery_signals = extract_http_discovery_signals(response_text)
        _ingest_passive_http_response(
            response_payload,
            state=state,
            observation_id=observation_id,
            identity_alias=_probe_identity_alias(session_mode),
            source_informed=source_informed,
        )
        merge_signals(state, discovery_signals)
        if source_informed:
            _record_source_informed_signal_lineage(
                state,
                discovery_signals,
                observation_id=observation_id,
            )
    known_proof_replayed = _only_known_auto_capture_proofs(
        evidence_text,
        enabled=proof_recognition_enabled,
        state=state,
        recognized_proofs=recognized_proofs,
    )
    found = _capture_recognized_proof(
        evidence_text,
        enabled=proof_recognition_enabled,
        state=state,
        workspace=workspace,
        audit=audit,
        engagement_id=engagement_id,
        evidence="tool_http_request",
        action_id=action_id,
        recognized_proofs=recognized_proofs,
        source_informed=source_informed,
    )
    outcome = result.outcome or ("http_response_observed" if result.ok else "blocked")
    if found:
        outcome = "flag_candidate"
    elif known_proof_replayed:
        outcome = "same_as_before"
    return _action_result_from_observation(
        ok=result.ok,
        repeat_count=repeat_count,
        text=_clip_probe_text(result.observation, max_chars=max_observation_chars),
        max_observation_chars=max_observation_chars,
        outcome=outcome,
        stop=bool(found),
        flag=found,
        timed_out=result.timed_out,
        evidence_source_kind="tool_http_request",
        evidence_observation=evidence_text,
        session_mode=session_mode,
        source_informed=source_informed,
    )


def _source_informed_http_evidence(evidence_text: str, *, source_informed: bool) -> str:
    """Attach lineage to a structured HTTP envelope without changing its response."""
    if not source_informed:
        return evidence_text
    try:
        envelope = json.loads(evidence_text)
    except (TypeError, json.JSONDecodeError):
        return evidence_text
    if not isinstance(envelope, Mapping):
        return evidence_text
    marked = {str(key): value for key, value in envelope.items()}
    marked["source_informed"] = True
    return json.dumps(marked, ensure_ascii=False, sort_keys=True)


def _http_response_payload(evidence_text: str) -> dict[str, object]:
    """Return the executor-owned response while excluding the authored request."""
    try:
        envelope = json.loads(evidence_text)
    except (TypeError, json.JSONDecodeError):
        return {}
    if not isinstance(envelope, Mapping):
        return {}
    response = envelope.get("response")
    if not isinstance(response, Mapping):
        return {}
    return {str(key): value for key, value in response.items()}


def _http_response_signal_text(response: Mapping[str, object]) -> str:
    """Return only executor-owned target response content for signal extraction."""
    body = response.get("body")
    return body if isinstance(body, str) else ""


def _http_response_memory(response: Mapping[str, object]) -> dict[str, object]:
    headers_value = response.get("headers")
    headers = dict(headers_value) if isinstance(headers_value, Mapping) else {}
    status = response.get("status")
    return {
        "status": (status if isinstance(status, int) and not isinstance(status, bool) else None),
        "final_url": sanitize_url(response.get("final_url")),
        "headers": mask_headers(headers),
        "header_names": sorted(str(name).casefold() for name in headers)[:32],
        "set_cookie": any(str(name).casefold() == "set-cookie" for name in headers),
        "truncated": response.get("truncated") is True,
        "error": redact_traffic_text(response.get("error"), max_chars=300),
    }


def _passive_http_discovery_allowed(
    action: Mapping[str, object],
    response: Mapping[str, object],
) -> bool:
    """Admit structure only from a clean navigation response, never a mutation echo."""
    if str(action.get("method") or "GET").strip().upper() != "GET":
        return False
    if any(action.get(name) is not None for name in ("body", "form", "json")):
        return False
    authored_headers = action.get("headers")
    if authored_headers is not None:
        if not isinstance(authored_headers, Mapping):
            return False
        if any(
            str(name).strip().casefold() not in _PASSIVE_DISCOVERY_ALLOWED_HEADERS
            for name in authored_headers
        ):
            return False
    requested = str(action.get("url") or action.get("path") or "").strip()
    final_url = str(response.get("final_url") or "").strip()
    try:
        requested_parts = urlsplit(requested)
        urlsplit(final_url)
    except ValueError:
        return False
    # Query/path payloads are commonly reflected. Restrict passive parsing to a
    # static navigation shape; the response remains visible but cannot teach
    # the planner attacker-authored forms or fields.
    if (
        requested_parts.query
        or requested_parts.fragment
        or not re.fullmatch(r"[A-Za-z0-9._~/-]*", requested_parts.path or "/")
    ):
        return False
    status = response.get("status")
    return isinstance(status, int) and not isinstance(status, bool) and 200 <= status < 300


def _ingest_passive_http_response(
    response: Mapping[str, object],
    *,
    state: AgentState,
    observation_id: str,
    identity_alias: str,
    source_informed: bool = False,
) -> None:
    final_url = str(response.get("final_url") or "").strip()
    body = response.get("body")
    headers_value = response.get("headers")
    if not final_url or not isinstance(body, str) or not isinstance(headers_value, Mapping):
        return
    headers = {str(name): str(value) for name, value in headers_value.items()}
    document = parse_passive_recon_document(final_url, headers, body)
    for operation in document.operations:
        try:
            if source_informed:
                added = state.surface_graph.add_operation(
                    SurfaceOperation.create(
                        url=operation.url,
                        method=operation.method,
                        parameters=(
                            {"name": parameter.name, "location": parameter.location}
                            for parameter in operation.parameters
                        ),
                        header_names=operation.header_names,
                        hints=operation.hints,
                        provenance=(
                            operation.source_kind,
                            _SOURCE_INFORMED_HTTP_RESPONSE_KIND,
                        ),
                    )
                )
                state.surface_graph.observe(
                    SurfaceAccessObservation.create(
                        operation_id=added.operation_id,
                        identity_alias=identity_alias,
                        source_kind=_SOURCE_INFORMED_HTTP_RESPONSE_KIND,
                        access_level="declared",
                        response_status=None,
                        scope_decision="unknown",
                        evidence_refs=(observation_id,),
                    )
                )
            else:
                state.surface_graph.add(
                    url=operation.url,
                    method=operation.method,
                    parameters=(
                        {"name": parameter.name, "location": parameter.location}
                        for parameter in operation.parameters
                    ),
                    header_names=operation.header_names,
                    hints=operation.hints,
                    source_kind=operation.source_kind,
                    identity_alias=identity_alias,
                    access_level="declared",
                    response_status=None,
                    scope_decision="unknown",
                    evidence_refs=(observation_id,),
                )
        except SurfaceGraphError:
            # Cross-origin or malformed declarations are not part of this target.
            continue
    state.surface = project_surface_graph(state.surface_graph, state.surface)


def _record_source_informed_signal_lineage(
    state: AgentState,
    signals: Mapping[str, Sequence[str]],
    *,
    observation_id: str,
) -> None:
    """Keep exact provenance for values retained in the legacy signal buckets."""
    raw_records = state.surface.get(_SOURCE_INFORMED_SIGNAL_LINEAGE_KEY)
    records = (
        [
            {str(key): value for key, value in item.items()}
            for item in raw_records[-_MAX_SOURCE_INFORMED_SIGNAL_LINEAGE:]
            if isinstance(item, Mapping)
        ]
        if isinstance(raw_records, list)
        else []
    )
    by_value = {
        (str(item.get("kind") or ""), str(item.get("value") or "")): item
        for item in records
        if str(item.get("kind") or "") and str(item.get("value") or "")
    }
    for kind in sorted(signals):
        for raw_value in signals[kind]:
            value = str(raw_value)
            if not value:
                continue
            key = (str(kind), value)
            current = by_value.get(key)
            if current is None:
                current = {
                    "kind": str(kind),
                    "value": value,
                    "source_kind": _SOURCE_INFORMED_HTTP_RESPONSE_KIND,
                    "evidence_refs": [observation_id],
                }
                records.append(current)
                by_value[key] = current
                continue
            refs = current.get("evidence_refs")
            evidence_refs = (
                [str(item) for item in refs if str(item)] if isinstance(refs, list) else []
            )
            append_unique(evidence_refs, observation_id, limit=16)
            current["source_kind"] = _SOURCE_INFORMED_HTTP_RESPONSE_KIND
            current["evidence_refs"] = evidence_refs
    state.surface[_SOURCE_INFORMED_SIGNAL_LINEAGE_KEY] = records[
        -_MAX_SOURCE_INFORMED_SIGNAL_LINEAGE:
    ]


def _tool_result_payload(
    result: ToolResult,
    *,
    repeat_count: int,
    action_id: str,
    observation_id: str,
    recognized_proofs: list[str],
) -> dict[str, object]:
    payload = result.to_json()
    payload["repeat_count"] = repeat_count
    payload["action_id"] = action_id
    payload["observation_id"] = observation_id
    payload["recognized_proofs"] = recognized_proofs
    return payload


def _record_tool_payload(
    payload: dict[str, object],
    *,
    kind: str,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
) -> None:
    _record(audit, engagement_id, actor="tool", action=kind, payload=payload)
    workspace.record_event(kind=kind, payload=payload)


def _record_tool_observation(  # noqa: PLR0913
    text: str,
    *,
    state: AgentState,
    workspace: AgentWorkspace,
    observation_id: str,
    source_kind: str,
    recognized_proofs: list[str],
) -> None:
    state.last_observation = _observation_digest_with_source(
        text,
        observation_id=observation_id,
        source_kind=source_kind,
        recognized_proofs=recognized_proofs,
    )
    workspace.record_transcript(role="tool", content=text)
    merge_signals(state, extract_signals(text))


def _tool_proof_text(result: ToolResult) -> str:
    parts: list[str] = []
    if result.stdout:
        parts.append(result.stdout)
    if result.stderr:
        parts.append(result.stderr)
    return "\n".join(parts)


def _normalized_observed_route_path(
    raw_url: object,
    *,
    authentication: ManagedAttackAuthentication | None = None,
) -> str:
    raw = str(raw_url or "").strip()
    if not raw:
        return ""
    sanitized = sanitize_url(raw)
    if sanitized == "[REDACTED-URL]":
        return ""
    try:
        path = urlsplit(sanitized).path or "/"
    except ValueError:
        return ""
    if authentication is not None:
        path = authentication.redact_text(path)
    return path


def _extract_probe_observed_routes(
    text: str,
    *,
    authentication: ManagedAttackAuthentication | None = None,
    limit: int = _MAX_OBSERVED_PROBE_ROUTES,
) -> list[dict[str, object]]:
    payload = _json_object(text)
    raw_requests = payload.get("requests")
    if not isinstance(raw_requests, list):
        return []
    routes: list[dict[str, object]] = []
    seen: set[tuple[str, str, str, int | None]] = set()
    for item in raw_requests:
        if not isinstance(item, Mapping):
            continue
        rendered = item.get("rendered")
        rendered_map = rendered if isinstance(rendered, Mapping) else {}
        template = item.get("request_template")
        template_map = template if isinstance(template, Mapping) else {}
        raw_method = item.get("method") or template_map.get("method") or "GET"
        method = str(raw_method).strip().upper() or "GET"
        raw_url = (
            item.get("url")
            or item.get("path")
            or rendered_map.get("url")
            or template_map.get("url")
            or ""
        )
        raw_final_url = item.get("final_url") or rendered_map.get("final_url") or raw_url
        path = _normalized_observed_route_path(raw_url, authentication=authentication)
        final_path = (
            _normalized_observed_route_path(raw_final_url, authentication=authentication) or path
        )
        if not path:
            continue
        raw_status = item.get("status")
        status = (
            raw_status
            if isinstance(raw_status, int) and not isinstance(raw_status, bool)
            else None
        )
        dedupe_key = (method, path, final_path, status)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        routes.append(
            {
                "method": method,
                "path": path,
                "final_path": final_path,
                "status": status,
            }
        )
        if len(routes) >= limit:
            break
    return routes


def record_probe_result(  # noqa: PLR0913
    text: str,
    *,
    ok: bool,
    kind: str,
    state: AgentState,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    proof_recognition_enabled: bool,
    action_id: str = "",
    repeat_count: int,
    timed_out: bool,
    max_observation_chars: int,
    max_transcript_chars: int,
    session_mode: str = "",
    authentication: ManagedAttackAuthentication | None = None,
    executor_recognized_proofs: Sequence[str] = (),
) -> ActionResult:
    observation_id = str(uuid.uuid4())
    # The PoC validator summary contains model-authored expectations such as
    # ``expect_contains``. Proofs from that synthesized JSON are not target
    # evidence; only the HTTP executor may attest proofs observed while replaying
    # validator steps. Native probe output remains eligible for normal scanning.
    scanned_proofs = (
        []
        if kind == "tool_validate_poc"
        else _probe_recognized_proofs(
            text,
            kind=kind,
            authentication=authentication,
            known_proofs=state.flags,
        )
    )
    recognized_proofs = _trusted_executor_proofs(
        executor_recognized_proofs,
        authentication=authentication,
    )
    recognized_proofs.extend(proof for proof in scanned_proofs if proof not in recognized_proofs)
    if kind == "tool_run_probe":
        _ingest_probe_surface_graph(
            text,
            state=state,
            identity_alias=_probe_identity_alias(session_mode),
            source_observation_id=observation_id,
        )
    durable_source = (
        _compact_probe_result_text(text, max_chars=max_transcript_chars)
        if kind == "tool_run_probe"
        else text
    )
    transcript_text = _durable_result_text(durable_source, max_chars=max_transcript_chars)
    payload: dict[str, object] = {
        "ok": ok,
        "repeat_count": repeat_count,
        "result": transcript_text,
        "display_summary": _probe_display_summary(text),
        "timed_out": timed_out,
        "action_id": action_id,
        "observation_id": observation_id,
        "recognized_proofs": recognized_proofs,
    }
    if kind == "tool_run_probe":
        payload["observed_routes"] = _extract_probe_observed_routes(
            text,
            authentication=authentication,
        )
        payload["auth_epoch"] = _surface_int(state, _AUTH_EPOCH_KEY) or 0
    if session_mode:
        payload["session_mode"] = session_mode
    _record(audit, engagement_id, actor="tool", action=kind, payload=payload)
    workspace.record_event(kind=kind, payload=payload)
    workspace.record_transcript(role="tool", content=transcript_text)
    clipped = _clip_probe_text(text, max_chars=max_transcript_chars)
    state.last_observation = _observation_digest_with_source(
        clipped,
        observation_id=observation_id,
        source_kind=kind,
        recognized_proofs=recognized_proofs,
    )
    signals = extract_probe_signals(text) if kind == "tool_run_probe" else extract_signals(text)
    merge_signals(state, signals)
    known_proof_replayed = _only_known_auto_capture_proofs(
        text,
        enabled=proof_recognition_enabled,
        state=state,
        recognized_proofs=recognized_proofs,
    )
    found = _capture_recognized_proof(
        text,
        enabled=proof_recognition_enabled,
        state=state,
        workspace=workspace,
        audit=audit,
        engagement_id=engagement_id,
        evidence=kind,
        action_id=action_id,
        recognized_proofs=recognized_proofs,
    )
    outcome = classify_action_result(
        ok=ok,
        repeat_count=repeat_count,
        text=clipped,
        trusted_target_evidence=kind in {"tool_run_probe", "tool_validate_poc"},
    )
    if known_proof_replayed and not found and outcome == "observed":
        outcome = "same_as_before"
    return _action_result_from_observation(
        ok=ok,
        repeat_count=repeat_count,
        text=clipped,
        max_observation_chars=max_observation_chars,
        outcome="flag_candidate" if found else outcome,
        stop=bool(found),
        flag=found,
        timed_out=timed_out,
        evidence_source_kind=kind,
        evidence_observation=text,
        session_mode=session_mode,
    )


# Compatibility alias for focused tests and older internal imports. Keeping a
# single implementation makes probe provenance identical across agent and scan
# entry points.
_record_probe_result = record_probe_result


def _ingest_probe_surface_graph(
    text: str,
    *,
    state: AgentState,
    identity_alias: str,
    source_observation_id: str,
) -> None:
    payload = _json_object(text)
    if not payload:
        return
    ingest_probe_result(
        state.surface_graph,
        payload,
        identity_alias=identity_alias,
        source_observation_id=source_observation_id,
    )
    state.surface = project_surface_graph(state.surface_graph, state.surface)


def _probe_identity_alias(session_mode: str) -> str:
    prefix = "identity:"
    if session_mode.startswith(prefix):
        return session_mode.removeprefix(prefix).strip() or "authenticated"
    return "anonymous"


def _probe_display_summary(text: str) -> dict[str, object]:
    value = _json_object(text)
    if not value:
        return {}

    summary: dict[str, object] = {}
    probe = _bounded_string(value.get("probe"), limit=_MAX_DISPLAY_NAME_CHARS)
    description = _bounded_string(value.get("summary"), limit=_MAX_DISPLAY_SUMMARY_CHARS)
    if probe:
        summary["probe"] = probe
    if description:
        summary["summary"] = description

    for key in ("findings", "requests", "errors"):
        items = value.get(key)
        if isinstance(items, list):
            summary[key] = len(items)
    finding_types = _probe_finding_types(value.get("findings"))
    if finding_types:
        summary["finding_types"] = finding_types
    return summary


def _json_object(text: str) -> dict[str, object]:
    try:
        value = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return {}
    return value if isinstance(value, dict) else {}


def _bounded_string(value: object, *, limit: int) -> str:
    return redact_sensitive(value.strip())[:limit] if isinstance(value, str) else ""


def _probe_finding_types(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    finding_types: list[str] = []
    for finding in value:
        if not isinstance(finding, dict):
            continue
        clean_type = _bounded_string(
            finding.get("type"),
            limit=_MAX_DISPLAY_NAME_CHARS,
        )
        if clean_type and clean_type not in finding_types:
            finding_types.append(clean_type)
        if len(finding_types) == _MAX_DISPLAY_FINDING_TYPES:
            break
    return finding_types


def _clip_probe_text(text: str, *, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    if max_chars <= 80:
        return text[:max_chars]
    marker = "\n...[truncated from middle]...\n"
    keep = max_chars - len(marker)
    if keep <= 0:
        return text[:max_chars]
    head_chars = max(1, (keep * 2) // 3)
    tail_chars = keep - head_chars
    return text[:head_chars] + marker + text[-tail_chars:]


def _compact_probe_result_text(text: str, *, max_chars: int) -> str:  # noqa: C901, PLR0912
    """Compact verbose probe JSON before durability serialization without losing findings."""
    if len(text) <= max_chars or max_chars < 256:
        return text
    payload = _json_object(text)
    if not payload:
        return text

    def _encode(obj: Mapping[str, object], *, compact: bool) -> str:
        if compact:
            return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
        return json.dumps(obj, indent=2, sort_keys=True, default=str)

    working = dict(payload)
    finding_urls = _probe_finding_urls(working.get("findings"))
    raw_requests = working.get("requests")
    has_http_requests = isinstance(raw_requests, list) and any(
        _is_http_probe_request(item) for item in raw_requests
    )
    if isinstance(raw_requests, list) and has_http_requests:
        total_requests = len(raw_requests)
        stage1 = _dedupe_probe_requests(raw_requests, finding_urls=finding_urls, body_limit=240)
        working["requests"] = stage1
        if len(stage1) < total_requests:
            working["requests_compacted"] = {"total": total_requests, "kept": len(stage1)}
        for compact_json in (False, True):
            encoded = _encode(working, compact=compact_json)
            if len(encoded) <= max_chars:
                return encoded

        prioritized = _prioritize_probe_requests(stage1, finding_urls=finding_urls)
        for cap, strip_verbose in (
            (32, False),
            (20, True),
            (12, True),
            (6, True),
            (3, True),
            (0, True),
        ):
            trimmed = [
                _trim_probe_request_entry(item, strip_verbose=strip_verbose)
                for item in prioritized[:cap]
            ]
            working["requests"] = trimmed
            working["requests_compacted"] = {"total": total_requests, "kept": len(trimmed)}
            encoded = _encode(working, compact=True)
            if len(encoded) <= max_chars:
                return encoded

    if not has_http_requests:
        return text

    # Preserve all findings and replay/proof fields; only clip oversized embedded
    # HTML/body snippets inside findings or huge error strings if still over budget.
    for snippet_limit in (400, 160):
        raw_findings = working.get("findings")
        if isinstance(raw_findings, list):
            working["findings"] = [
                _clip_finding_snippets(item, limit=snippet_limit) for item in raw_findings
            ]
        raw_errors = working.get("errors")
        if isinstance(raw_errors, list):
            working["errors"] = [
                _clip_probe_text(str(err), max_chars=snippet_limit)
                for err in raw_errors[:20]
            ]
        encoded = _encode(working, compact=True)
        if len(encoded) <= max_chars:
            return encoded

    return text


def _is_http_probe_request(item: object) -> bool:
    if not isinstance(item, Mapping):
        return False
    return any(
        key in item for key in ("url", "final_url", "status", "body_snippet", "body_sha_hint")
    )


def _probe_finding_urls(findings: object) -> set[str]:
    urls: set[str] = set()
    if not isinstance(findings, list):
        return urls

    def _collect(node: object, depth: int = 0) -> None:
        if depth > 4:
            return
        if isinstance(node, Mapping):
            for key in ("url", "final_url", "probe_url", "target_url", "action"):
                val = node.get(key)
                if isinstance(val, str) and val.strip():
                    urls.add(val.strip())
            for nested_key in (
                "request_template",
                "replay",
                "true_replay",
                "false_replay",
                "baseline_replay",
                "evidence",
                "request",
                "response",
            ):
                if nested_key in node:
                    _collect(node[nested_key], depth + 1)
        elif isinstance(node, list):
            for item in node[:20]:
                _collect(item, depth + 1)

    for finding in findings[:64]:
        _collect(finding)
    return urls


def _dedupe_probe_requests(
    requests: Sequence[object],
    *,
    finding_urls: set[str],
    body_limit: int,
) -> list[object]:
    seen_body_shas: set[str] = set()
    seen_body_texts: set[str] = set()
    deduped: list[object] = []
    group_index: dict[tuple[str, str, int | None, str, str], int] = {}

    for item in requests:
        if not isinstance(item, Mapping):
            deduped.append(item)
            continue
        entry = dict(item)
        sha = str(entry.get("body_sha_hint") or "").strip()
        snippet = entry.get("body_snippet")
        if isinstance(snippet, str) and snippet:
            if sha:
                if sha in seen_body_shas:
                    entry["body_snippet"] = f"[same body sha:{sha}]"
                else:
                    seen_body_shas.add(sha)
                    if len(snippet) > body_limit:
                        entry["body_snippet"] = _clip_probe_text(snippet, max_chars=body_limit)
            elif snippet in seen_body_texts:
                entry["body_snippet"] = "[duplicate body snippet omitted]"
            else:
                seen_body_texts.add(snippet)
                if len(snippet) > body_limit:
                    entry["body_snippet"] = _clip_probe_text(snippet, max_chars=body_limit)

        url = str(entry.get("url") or "").strip()
        final_url = str(entry.get("final_url") or "").strip()
        error = str(entry.get("error") or "").strip()
        is_pinned = bool(error) or url in finding_urls or final_url in finding_urls
        if is_pinned:
            deduped.append(entry)
            continue

        status_val = entry.get("status")
        status = status_val if isinstance(status_val, int) and not isinstance(status_val, bool) else None
        key = (
            str(entry.get("method") or "GET").upper(),
            _canonical_url_path(final_url or url),
            status,
            sha,
            str(entry.get("probe_kind") or ""),
        )
        existing_idx = group_index.get(key)
        if existing_idx is not None:
            existing = deduped[existing_idx]
            if isinstance(existing, dict):
                prev_count = existing.get("deduped_count")
                current = prev_count if isinstance(prev_count, int) else 1
                existing["deduped_count"] = current + 1
            continue
        group_index[key] = len(deduped)
        deduped.append(entry)
    return deduped


def _prioritize_probe_requests(
    requests: Sequence[object],
    *,
    finding_urls: set[str],
) -> list[object]:
    pinned: list[object] = []
    notable: list[object] = []
    rest: list[object] = []
    seen_shapes: set[tuple[object, ...]] = set()
    total = len(requests)
    for idx, item in enumerate(requests):
        if not isinstance(item, Mapping):
            rest.append(item)
            continue
        url = str(item.get("url") or "").strip()
        final_url = str(item.get("final_url") or "").strip()
        error = str(item.get("error") or "").strip()
        status = item.get("status")
        sha = str(item.get("body_sha_hint") or "")
        shape = (status, sha, _canonical_url_path(final_url or url))
        if url in finding_urls or final_url in finding_urls or error:
            pinned.append(item)
        elif shape not in seen_shapes or idx < 2 or idx >= total - 2:
            seen_shapes.add(shape)
            notable.append(item)
        else:
            rest.append(item)
    return [*pinned, *notable, *rest]


def _trim_probe_request_entry(item: object, *, strip_verbose: bool) -> object:
    if not isinstance(item, Mapping):
        return item
    if not strip_verbose:
        return dict(item)
    keep_keys = (
        "method",
        "url",
        "final_url",
        "status",
        "elapsed_ms",
        "body_len",
        "body_sha_hint",
        "probe_kind",
        "payload",
        "error",
        "deduped_count",
        "target",
    )
    return {key: item[key] for key in keep_keys if key in item and item[key] not in ("", None)}


def _clip_finding_snippets(value: object, *, limit: int, depth: int = 0) -> object:
    if depth > 5:
        return value
    if isinstance(value, Mapping):
        out: dict[str, object] = {}
        for key, item in value.items():
            key_str = str(key)
            if key_str in {"body_snippet", "body", "response_snippet"} and isinstance(item, str):
                out[key_str] = (
                    _clip_probe_text(item, max_chars=limit) if len(item) > limit else item
                )
            else:
                out[key_str] = _clip_finding_snippets(item, limit=limit, depth=depth + 1)
        return out
    if isinstance(value, list):
        return [_clip_finding_snippets(item, limit=limit, depth=depth + 1) for item in value]
    return value


def _durable_result_text(text: str, *, max_chars: int) -> str:
    """Represent oversized tool output as a bounded JSON object in the trace."""
    if len(text) <= max_chars:
        return text
    if max_chars < len("{}"):
        raise ValueError("a structured trace result needs at least two characters")
    summary = {"truncated": True, "original_chars": len(text)}
    encoded = json.dumps(summary)
    if len(encoded) > max_chars:
        return "{}"

    # Budget the serialized preview, including JSON escaping of quotes and
    # control characters. The preview is explicitly separate from evidence.
    preview_chars = max_chars - len(encoded)
    while preview_chars > 0:
        preview = _clip_probe_text(text, max_chars=preview_chars)
        candidate = json.dumps({**summary, "preview": preview})
        if len(candidate) <= max_chars:
            return candidate
        preview_chars = (preview_chars * max_chars) // len(candidate)
    return encoded


def _action_result_from_observation(
    *,
    ok: bool,
    repeat_count: int,
    text: str,
    max_observation_chars: int,
    outcome: str,
    stop: bool,
    flag: str,
    exit_code: int | None = None,
    timed_out: bool = False,
    evidence_source_kind: str = "",
    evidence_observation: str = "",
    session_mode: str = "",
    source_informed: bool = False,
) -> ActionResult:
    return ActionResult(
        ok=ok,
        exit_code=exit_code,
        timed_out=timed_out,
        repeat_count=repeat_count,
        observation=text[-max_observation_chars:],
        outcome=outcome,
        stop=stop,
        flag=flag,
        session_mode=session_mode,
        evidence_source_kind=evidence_source_kind,
        evidence_observation=evidence_observation,
        source_informed=source_informed,
    )


def _capture_recognized_proof(
    text: str,
    *,
    enabled: bool,
    state: AgentState,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    evidence: str,
    action_id: str = "",
    recognized_proofs: Sequence[str] | None = None,
    source_informed: bool = False,
) -> str:
    if not enabled:
        return ""
    first_captured = ""
    for proof in _auto_capture_proofs(text, recognized_proofs=recognized_proofs):
        if proof in state.flags:
            continue
        state.flags.append(proof)
        payload: dict[str, object] = {
            "flag": proof,
            "evidence": evidence,
            "flag_record_path": str(workspace.events_path),
        }
        if action_id:
            payload["action_id"] = action_id
        if source_informed:
            payload["source_informed"] = True
        payload.update(_capture_provenance(state=state, capture_method="automatic"))
        _record(audit, engagement_id, actor="agent", action="flag_captured", payload=payload)
        workspace.record_event(kind="flag_captured", payload=payload)
        if not first_captured:
            first_captured = proof
    return first_captured


def _only_known_auto_capture_proofs(
    text: str,
    *,
    enabled: bool,
    state: AgentState,
    recognized_proofs: Sequence[str] | None = None,
) -> bool:
    if not enabled:
        return False
    candidates = _auto_capture_proofs(text, recognized_proofs=recognized_proofs)
    return bool(candidates) and all(proof in state.flags for proof in candidates)


def _auto_capture_proofs(
    text: str,
    *,
    recognized_proofs: Sequence[str] | None = None,
) -> list[str]:
    candidates = recognize_proofs(text) if recognized_proofs is None else recognized_proofs
    return [proof for proof in candidates if _auto_capture_proof_has_prefix(proof)]


def _authentication_safe_proofs(
    text: str,
    *,
    authentication: ManagedAttackAuthentication | None,
) -> list[str]:
    candidates = recognize_proofs(text)
    if authentication is None:
        return candidates
    return [proof for proof in candidates if not authentication.contains_secret(proof)]


def _probe_recognized_proofs(
    text: str,
    *,
    kind: str,
    authentication: ManagedAttackAuthentication | None,
    known_proofs: Sequence[str],
) -> list[str]:
    candidates = _authentication_safe_proofs(text, authentication=authentication)
    if len(candidates) <= 1:
        return candidates
    if kind == "tool_run_probe":
        explicit = set(_structured_finding_proofs(text))
        if explicit:
            return [proof for proof in candidates if proof in explicit]
    # Broad native transcripts and PoC summaries can include incidental proof-like
    # strings. Admit one per observation, preferring a genuinely novel target proof
    # so an earlier known token cannot hide later evidence.
    known = {str(proof) for proof in known_proofs}
    return [next((proof for proof in candidates if proof not in known), candidates[0])]


def _trusted_executor_proofs(
    values: Sequence[str],
    *,
    authentication: ManagedAttackAuthentication | None,
) -> list[str]:
    proofs: list[str] = []
    for value in values[:12]:
        proof = str(value).strip()
        if not proof or proof not in recognize_proofs(proof):
            continue
        if authentication is not None and authentication.contains_secret(proof):
            continue
        if proof not in proofs:
            proofs.append(proof)
    return proofs


def _structured_finding_proofs(text: str) -> list[str]:
    try:
        payload = json.loads(text)
    except (TypeError, ValueError):
        return []
    if not isinstance(payload, Mapping):
        return []
    findings = payload.get("findings")
    if not isinstance(findings, list):
        return []
    proofs: list[str] = []
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        for key in ("proof", "proofs"):
            value = finding.get(key)
            for proof in recognize_proofs(json.dumps(value, sort_keys=True, default=str)):
                if proof not in proofs:
                    proofs.append(proof)
    return proofs


def _observation_digest_with_source(
    text: str,
    *,
    observation_id: str,
    source_kind: str,
    recognized_proofs: list[str],
) -> dict[str, Any]:
    digest = observation_digest(text)
    digest["observation_id"] = observation_id
    digest["source_kind"] = source_kind
    digest["recognized_proofs"] = recognized_proofs
    return digest


def _auto_capture_proof_has_prefix(proof: str) -> bool:
    return bool(re.match(r"(?i)^(?:[A-Za-z0-9_-]*flag|htb|ctf|xben)\{", proof.strip()))


def _tool_text(result: ToolResult, *, max_chars: int) -> str:
    def render(content_budget: int) -> str:
        evidence_budget = (content_budget * 3) // 4
        evidence = {
            "stdout": (result.stdout, 4),
            "stderr": (result.stderr, 3),
            "error": (result.error or "", 2),
        }
        active_weight = sum(weight for value, weight in evidence.values() if value)
        budgets = {
            key: (evidence_budget * weight) // active_weight if value and active_weight else 0
            for key, (value, weight) in evidence.items()
        }
        payload = {
            "stdout": _clip_probe_text(result.stdout, max_chars=budgets["stdout"]),
            "stderr": _clip_probe_text(result.stderr, max_chars=budgets["stderr"]),
            "error": (
                _clip_probe_text(result.error, max_chars=budgets["error"])
                if result.error is not None
                else None
            ),
            "ok": result.ok,
            "exit_code": result.exit_code,
            "timed_out": result.timed_out,
            "tool": result.tool,
            "action": result.action or result.tool,
            "command": _bounded_tool_command(
                result.command,
                max_chars=content_budget - evidence_budget,
            ),
        }
        return json.dumps(payload, indent=2)

    empty = render(0)
    if len(empty) > max_chars:
        return _clip_probe_text(empty, max_chars=max_chars)

    best = empty
    low = 1
    high = max(0, max_chars)
    while low <= high:
        content_budget = (low + high) // 2
        candidate = render(content_budget)
        if len(candidate) <= max_chars:
            best = candidate
            low = content_budget + 1
        else:
            high = content_budget - 1
    return best


def _bounded_tool_command(command: Sequence[str], *, max_chars: int) -> list[str]:
    items = list(command)
    if len(json.dumps(items)) <= max_chars:
        return items
    empty_string_list_chars = len(json.dumps([""]))
    if max_chars <= empty_string_list_chars:
        return []
    return [
        _clip_probe_text(
            "\n".join(items),
            max_chars=max_chars - empty_string_list_chars,
        )
    ]


def _shows_agent_actions(workspace: AgentWorkspace) -> bool:
    event_sink = workspace.event_sink
    return event_sink is not None and getattr(event_sink, "show_agent_actions", False) is True


def _probe_progress_recorder(
    *,
    workspace: AgentWorkspace,
    action_id: str,
) -> ProbeProgressSink:
    def record(payload: dict[str, object]) -> None:
        workspace.record_event(
            kind="probe_http_exchange",
            payload={**payload, "action_id": action_id},
        )

    return record


def _probe_traffic_observer(
    probe: str,
    progress_sink: ProbeProgressSink | None,
) -> Callable[[dict[str, object]], None] | None:
    if progress_sink is None:
        return None
    index = 0

    def observe(event: dict[str, object]) -> None:
        nonlocal index
        index += 1
        progress_sink(probe_http_exchange_payload(event, index=index, probe=probe))

    return observe


def _run_authenticated_probe_action(  # noqa: PLR0913
    probe: str,
    *,
    target_url: str,
    state: AgentState,
    timeout_seconds: int,
    authentication: ManagedAttackAuthentication,
    use_managed_identity: bool,
    traffic_policy: TrafficPolicyController | None = None,
    progress_sink: ProbeProgressSink | None = None,
) -> _ProbeActionResult:
    session: ProbeSession | None = None
    session_mode = (
        f"identity:{authentication.identity}"
        if use_managed_identity
        else "anonymous:probe-required"
    )
    try:
        session = (
            authentication.session_for_probe(timeout_seconds=timeout_seconds)
            if use_managed_identity
            else None
        )
        if session is not None and state.surface.get("source_validation_probe") == probe:
            session.constrain_wall_clock(_probe_wall_timeout(timeout_seconds, probe=probe))
        authenticated_progress_sink = (
            _authenticated_probe_progress_sink(authentication, progress_sink)
            if progress_sink is not None
            else None
        )
        trace_observer = _probe_traffic_observer(probe, authenticated_progress_sink)
        if session is not None and trace_observer is not None:
            session.add_traffic_observer(trace_observer)
        result = run_builtin_probe(
            probe,
            target_url=target_url,
            state=state,
            timeout_seconds=timeout_seconds,
            allow_remote_target=state.surface.get("allow_remote_target") is True,
            in_scope=_surface_string_list(state, "scope_in_scope"),
            out_of_scope=_surface_string_list(state, "scope_out_of_scope"),
            max_rps=_surface_int(state, "scope_max_rps"),
            session=session,
            traffic_observer=trace_observer if session is None else None,
            traffic_policy=(traffic_policy if not use_managed_identity else None),
        )
    except AuthenticationError:
        raise
    except TimeoutError as exc:
        safe_error = authentication.redact_text(str(exc))
        return _ProbeActionResult(
            text=_probe_failure_text(
                probe=probe,
                summary="authenticated source-validation probe timed out",
                errors=[safe_error or "probe wall-clock deadline exceeded"],
            ),
            ok=False,
            timed_out=True,
        )
    except Exception as exc:  # noqa: BLE001 - match anonymous probe failure behavior.
        raw_error = str(exc)
        safe_error = (
            "probe execution failed"
            if authentication.contains_secret(raw_error)
            else authentication.redact_text(raw_error)
        )
        payload = _authenticated_mapping(
            authentication.redact(
                json.loads(
                    _probe_failure_text(
                        probe=probe,
                        summary="authenticated probe failed",
                        errors=[safe_error or "probe execution failed"],
                    )
                )
            )
        )
        payload["session_mode"] = session_mode
        payload["request_policy"] = (
            "managed_identity_with_trusted_probe_controls"
            if use_managed_identity
            else "deliberate_anonymous_boundary"
        )
        return _ProbeActionResult(
            text=json.dumps(payload, indent=2, sort_keys=True),
            ok=False,
        )
    finally:
        if session is not None:
            authentication.retire_probe_session(session)
    payload = _authenticated_mapping(authentication.redact(json.loads(result.to_text())))
    payload["session_mode"] = session_mode
    payload["request_policy"] = (
        "managed_identity_with_trusted_probe_controls"
        if use_managed_identity
        else "deliberate_anonymous_boundary"
    )
    return _ProbeActionResult(text=json.dumps(payload, indent=2, sort_keys=True), ok=result.ok)


def _authenticated_probe_progress_sink(
    authentication: ManagedAttackAuthentication,
    progress_sink: ProbeProgressSink,
) -> ProbeProgressSink:
    def emit(payload: dict[str, object]) -> None:
        progress_sink(_authenticated_mapping(authentication.redact(payload)))

    return emit


def _run_probe_action(  # noqa: PLR0913
    probe: str,
    *,
    target_url: str,
    state: AgentState,
    timeout_seconds: int,
    traffic_policy_reference: dict[str, object] | None = None,
    progress_sink: ProbeProgressSink | None = None,
) -> _ProbeActionResult:
    try:
        return _run_probe_with_wall_clock(
            probe,
            target_url=target_url,
            state=state,
            timeout_seconds=timeout_seconds,
            traffic_policy_reference=traffic_policy_reference,
            progress_sink=progress_sink,
        )
    except ProbeExecutionTimeout as exc:
        return _ProbeActionResult(
            text=_probe_failure_text(
                probe=probe,
                summary=(
                    f"probe timed out after {timeout_seconds}s request timeout and wall-clock guard"
                ),
                errors=[str(exc)],
            ),
            ok=False,
            timed_out=True,
        )
    except Exception as exc:  # noqa: BLE001
        return _ProbeActionResult(
            text=_probe_failure_text(
                probe=probe,
                summary="probe raised an exception before producing observations",
                errors=[f"{type(exc).__name__}: {exc}"],
            ),
            ok=False,
        )


def _uses_stateful_source_probe(
    *,
    probe: str,
    state: AgentState,
    http_executor: HttpActionExecutor | None,
) -> bool:
    """Keep only internal source SQL validation on the persistent probe lane."""
    return (
        http_executor is not None
        and probe == "sqli_differential"
        and state.surface.get("source_validation_probe") == probe
    )


def _run_stateful_probe_action(
    probe: str,
    *,
    target_url: str,
    state: AgentState,
    timeout_seconds: int,
    http_executor: HttpActionExecutor | None,
) -> _ProbeActionResult:
    """Run a trusted source-validation probe through the persistent HTTP owner."""
    wall_timeout = _probe_wall_timeout(timeout_seconds, probe=probe)
    try:
        session_factory = getattr(http_executor, "session_for_native_probe", None)
        if not callable(session_factory):
            return _ProbeActionResult(
                text=_probe_failure_text(
                    probe=probe,
                    summary="persistent source-validation probe failed",
                    errors=["persistent HTTP executor cannot issue a native probe session"],
                ),
                ok=False,
            )
        session = session_factory(
            timeout_seconds=timeout_seconds,
            wall_timeout_seconds=wall_timeout,
        )
        result = run_builtin_probe(
            probe,
            target_url=target_url,
            state=state,
            timeout_seconds=timeout_seconds,
            session=session,
        )
    except TimeoutError as exc:
        return _ProbeActionResult(
            text=_probe_failure_text(
                probe=probe,
                summary=(
                    f"persistent source-validation probe timed out after {wall_timeout}s "
                    "wall-clock guard"
                ),
                errors=[str(exc)],
            ),
            ok=False,
            timed_out=True,
        )
    except Exception as exc:  # noqa: BLE001 - match isolated probe failure behavior.
        return _ProbeActionResult(
            text=_probe_failure_text(
                probe=probe,
                summary="persistent source-validation probe failed",
                errors=[f"{type(exc).__name__}: {exc}"],
            ),
            ok=False,
        )
    return _ProbeActionResult(text=result.to_text(), ok=result.ok)


def _run_probe_with_wall_clock(  # noqa: PLR0913
    probe: str,
    *,
    target_url: str,
    state: AgentState,
    timeout_seconds: int,
    traffic_policy_reference: dict[str, object] | None = None,
    progress_sink: ProbeProgressSink | None = None,
) -> _ProbeActionResult:
    wall_timeout = _probe_wall_timeout(timeout_seconds, probe=probe)
    request = json.dumps(
        {
            "probe": probe,
            "target_url": target_url,
            "state": state.to_json(),
            "timeout_seconds": timeout_seconds,
            "allow_remote_target": state.surface.get("allow_remote_target") is True,
            "in_scope": _surface_string_list(state, "scope_in_scope"),
            "out_of_scope": _surface_string_list(state, "scope_out_of_scope"),
            "max_rps": _surface_int(state, "scope_max_rps"),
            "traffic_policy_reference": traffic_policy_reference,
            "trace_http": progress_sink is not None,
        },
        sort_keys=True,
    )
    try:
        if progress_sink is None:
            completed = subprocess.run(
                [sys.executable, "-m", "ravage.probe_runner"],
                input=request,
                capture_output=True,
                text=True,
                timeout=wall_timeout,
                check=False,
            )
        else:
            completed = _run_streaming_probe_subprocess(
                request=request,
                timeout_seconds=wall_timeout,
                progress_sink=progress_sink,
            )
    except subprocess.TimeoutExpired as exc:
        message = f"run_probe {probe} exceeded {wall_timeout}s wall-clock limit"
        raise ProbeExecutionTimeout(message) from exc
    payload = _decode_probe_runner_payload(
        completed.stdout, stderr=completed.stderr, returncode=completed.returncode
    )
    if payload.get("status") == "ok":
        return _ProbeActionResult(
            text=str(payload.get("text") or ""),
            ok=bool(payload.get("ok")),
        )
    return _ProbeActionResult(
        text=_probe_failure_text(
            probe=probe,
            summary="probe raised an exception before producing observations",
            errors=[str(payload.get("error") or "probe runner failed")],
        ),
        ok=False,
    )


def _run_streaming_probe_subprocess(
    *,
    request: str,
    timeout_seconds: int,
    progress_sink: ProbeProgressSink,
) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-m", "ravage.probe_runner"]
    process = subprocess.Popen(  # noqa: S603
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    if process.stdin is None or process.stdout is None or process.stderr is None:
        process.kill()
        process.wait()
        message = "probe runner pipes were not created"
        raise RuntimeError(message)

    stdout_parts: list[str] = []
    stderr_parts: list[str] = []
    stdout_pump = threading.Thread(
        target=_pump_probe_stdout,
        args=(process.stdout, stdout_parts),
        name="ravage-probe-stdout",
        daemon=True,
    )
    stderr_pump = threading.Thread(
        target=_pump_probe_stderr,
        args=(process.stderr, stderr_parts, progress_sink),
        name="ravage-probe-progress",
        daemon=True,
    )
    stdout_pump.start()
    stderr_pump.start()
    try:
        process.stdin.write(request)
        process.stdin.close()
        returncode = process.wait(timeout=timeout_seconds)
    except BaseException:
        if process.poll() is None:
            process.kill()
            process.wait()
        raise
    finally:
        if not process.stdin.closed:
            process.stdin.close()
        stdout_pump.join()
        stderr_pump.join()
    return subprocess.CompletedProcess(
        command,
        returncode,
        stdout="".join(stdout_parts),
        stderr="".join(stderr_parts),
    )


def _pump_probe_stdout(pipe: TextIO, output: list[str]) -> None:
    try:
        output.extend(pipe)
    finally:
        pipe.close()


def _pump_probe_stderr(
    pipe: TextIO,
    output: list[str],
    progress_sink: ProbeProgressSink,
) -> None:
    try:
        for line in pipe:
            if not line.startswith(PROBE_HTTP_EVENT_PREFIX):
                output.append(line)
                continue
            try:
                payload = json.loads(line.removeprefix(PROBE_HTTP_EVENT_PREFIX))
            except json.JSONDecodeError:
                output.append(line)
                continue
            if not isinstance(payload, dict):
                output.append(line)
                continue
            normalized = {str(key): value for key, value in payload.items()}
            try:
                progress_sink(normalized)
            except Exception as exc:  # noqa: BLE001 - display failure must not stop the probe.
                output.append(f"probe progress sink failed: {type(exc).__name__}\n")
    finally:
        pipe.close()


def _probe_failure_text(*, probe: str, summary: str, errors: list[str]) -> str:
    payload = {
        "errors": errors,
        "findings": [],
        "ok": False,
        "probe": probe,
        "summary": summary,
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def _decode_probe_runner_payload(stdout: str, *, stderr: str, returncode: int) -> dict[str, object]:
    if not stdout.strip():
        return {
            "status": "error",
            "error": f"probe runner exited with code {returncode}: {stderr[-1000:]}",
        }
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return {
            "status": "error",
            "error": f"probe runner returned invalid JSON: {exc}; stderr={stderr[-1000:]}",
        }
    if isinstance(payload, dict):
        decoded: dict[str, object] = {}
        for key, value in payload.items():
            decoded[str(key)] = value
        return decoded
    return {
        "status": "error",
        "error": "probe runner returned non-object JSON",
    }


_EXTRACTION_PROBES = frozenset(
    {
        "sqli_exploit",
        "file_read_extract",
        "file_fetch_parser",
        "direct_exposure",
        "cookie_deserialization",
        "csrf_session",
        "browser_boundary",
        "jwt_exploit",
        "graphql_exploit",
        "werkzeug_console",
        "command_boundary",
        "ssti_fingerprint",
        "ssrf_boundary",
        "xxe_boundary",
        "preg_match_subject",
    }
)


def _probe_wall_timeout(timeout_seconds: int, probe: str = "") -> int:
    if probe in _EXTRACTION_PROBES:
        floor = 30
    else:
        floor = 10
    return max(floor, min((timeout_seconds * 3) + 5, 45))


def _timeout(value: object) -> int | None:
    if value is None:
        return None
    try:
        return max(3, min(int(str(value)), 120))
    except ValueError:
        return None


def _surface_string_list(state: AgentState, key: str) -> list[str]:
    value = state.surface.get(key)
    if not isinstance(value, list):
        return []
    return [str(item) for item in value]


def _surface_int(state: AgentState, key: str) -> int | None:
    value = state.surface.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


_COMMAND_TIMEOUT_FLOOR_SECONDS = 10


def _command_timeout(value: object) -> int:
    resolved = _timeout(value)
    return max(_COMMAND_TIMEOUT_FLOOR_SECONDS, resolved or _COMMAND_TIMEOUT_FLOOR_SECONDS)


_AUTH_EPOCH_KEY = "auth_epoch"
_AUTHENTICATED_KEY = "authenticated"
_AUTH_CREDENTIAL_DIGESTS_KEY = "auth_credential_digests"
_POST_AUTH_RECON_EPOCH_KEY = "post_auth_recon_epoch"
_POST_AUTH_UNLOCKED_PATHS_KEY = "post_auth_unlocked_paths"
_POST_AUTH_RECON_MAX_PAGES = 12
_POST_AUTH_RECON_MAX_PAGES_CAP = 20
_POST_AUTH_RECON_TIMEOUT_SECONDS = 8
_POST_AUTH_RECON_WALL_TIMEOUT_SECONDS = 15
_LOGOUT_PATH_TOKENS = frozenset({"logout", "signout", "sign-out", "log-out", "disconnect"})
_LOGIN_PATH_TOKENS = frozenset({"login", "signin", "sign-in", "log-in", "auth"})
_AUTH_SUBMIT_PATH_TOKENS = _LOGIN_PATH_TOKENS | frozenset(
    {
        "register",
        "signup",
        "sign-up",
        "session",
        "sessions",
        "token",
        "oauth",
        "sso",
        "verify",
        "mfa",
        "otp",
        "2fa",
        "authenticate",
    }
)
_AUTH_CALLBACK_PATH_TOKENS = frozenset({"callback", "oauth", "sso", "magic-link", "verify"})
_AUTH_CREDENTIAL_FIELD_NAMES = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "pwd",
        "username",
        "user",
        "email",
        "login",
        "otp",
        "totp",
        "code",
        "token",
        "credential",
        "api_key",
    }
)
_NON_AUTH_COOKIE_EXACT = frozenset(
    {
        "_ga",
        "_gid",
        "_gat",
        "_fbp",
        "_fbc",
        "locale",
        "lang",
        "language",
        "theme",
        "tz",
        "timezone",
        "currency",
        "consent",
        "cookieconsent",
        "cookie_consent",
        "cf_clearance",
        "cf_bm",
        "__cf_bm",
        "__cfduid",
        "awsalb",
        "awsalbcors",
        "route",
        "serverid",
        "bigipserver",
        "visitor",
        "visitor_id",
        "anon",
        "anon_id",
        "anonymous",
        "guest",
        "cart",
        "sidebar",
        "flash",
        "notice",
        "banner",
        "pref",
        "prefs",
    }
)
_NON_AUTH_COOKIE_PREFIXES = (
    "_ga_",
    "_gat_",
    "utm_",
    "cf_",
    "__cf",
    "awsalb",
    "cookieconsent",
    "i18n",
    "lang_",
)
_NON_AUTH_COOKIE_SUBSTRINGS = (
    "csrf",
    "xsrf",
    "anticsrf",
    "requestverificationtoken",
)
_AUTH_FAILURE_PHRASES = (
    "invalid credentials",
    "invalid username",
    "invalid password",
    "invalid email",
    "incorrect password",
    "incorrect username",
    "wrong password",
    "wrong username",
    "login failed",
    "sign in failed",
    "signin failed",
    "authentication failed",
    "auth failed",
    "bad credentials",
    "unauthorized",
    "access denied",
    "account locked",
    "too many attempts",
    "invalid login",
    "please try again",
)
_POST_AUTH_BODY_MARKERS = (
    "logout",
    "sign out",
    "signout",
    "log out",
    "session established",
    "logged in",
    "authenticated",
)
_PASSWORD_INPUT_RE = re.compile(
    r"""<input\b[^>]*\btype\s*=\s*['"]?password['"]?""",
    re.IGNORECASE,
)
_CLEARED_COOKIE_VALUES = frozenset(
    {"", "deleted", "delete", "expired", "none", "null", "false", '""', "''"}
)
_STATIC_ASSET_SUFFIXES = (
    ".css",
    ".gif",
    ".ico",
    ".jpeg",
    ".jpg",
    ".js",
    ".map",
    ".png",
    ".svg",
    ".ttf",
    ".webp",
    ".woff",
    ".woff2",
)
_JWT_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$")
_AUTH_TOKEN_BODY_KEYS = (
    "access_token",
    "id_token",
    "jwt",
    "auth_token",
    "session_token",
    "token",
)
_GENUINE_PROBE_AUTH_FINDING_TYPES = frozenset(
    {
        "default_credentials_valid",
        "session_followup_proof",
        "auth_bypass",
        "jwt_bypass",
        "login_success",
    }
)


def _canonical_url_path(url: str) -> str:
    stripped = url.strip()
    if not stripped:
        return ""
    try:
        path = urlsplit(stripped).path or "/"
    except ValueError:
        return ""
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return path


def _is_logout_path(url_or_path: str) -> bool:
    path = _canonical_url_path(url_or_path).lower()
    if not path:
        return False
    segments = [seg for seg in path.split("/") if seg]
    return any(seg in _LOGOUT_PATH_TOKENS for seg in segments)


def _is_login_path(url_or_path: str) -> bool:
    path = _canonical_url_path(url_or_path).lower()
    if not path:
        return False
    segments = [seg for seg in path.split("/") if seg]
    return any(seg in _LOGIN_PATH_TOKENS for seg in segments)


def _is_static_asset_url(url: str) -> bool:
    return _canonical_url_path(url).lower().endswith(_STATIC_ASSET_SUFFIXES)


def _previously_gated_paths(state: AgentState) -> set[str]:
    gated: set[str] = set()
    raw_pages = state.surface.get("pages")
    if isinstance(raw_pages, list):
        for page in raw_pages:
            if not isinstance(page, Mapping):
                continue
            raw_url = str(page.get("url") or "").strip()
            final_url = str(page.get("final_url") or "").strip()
            status = page.get("status")
            url_path = _canonical_url_path(raw_url)
            final_path = _canonical_url_path(final_url)
            if not url_path or _is_logout_path(url_path):
                continue
            if status in {301, 302, 303, 307, 308, 401, 403}:
                gated.add(url_path)
            elif final_path and url_path != final_path:
                gated.add(url_path)

    operations = state.surface_graph.operations or {}
    observations = state.surface_graph.observations or {}
    for obs in observations.values():
        if obs.response_status not in {301, 302, 303, 307, 308, 401, 403}:
            continue
        op = operations.get(obs.operation_id)
        if op is None or "{" in op.route_shape:
            continue
        op_path = _canonical_url_path(op.route_shape)
        if op_path and not _is_logout_path(op_path):
            gated.add(op_path)
    return gated


def _is_non_auth_cookie_name(name: str) -> bool:
    lowered = name.strip().lower()
    if not lowered:
        return True
    if lowered in _NON_AUTH_COOKIE_EXACT:
        return True
    if lowered.startswith(_NON_AUTH_COOKIE_PREFIXES):
        return True
    return any(marker in lowered for marker in _NON_AUTH_COOKIE_SUBSTRINGS)


def _extract_active_set_cookies(headers: Mapping[str, object]) -> tuple[bool, dict[str, str]]:
    """Return (has_active_cookie, usable_cookie_pairs) excluding cookie deletions."""
    has_active = False
    usable: dict[str, str] = {}
    raw_lines: list[str] = []
    for name, value in headers.items():
        if str(name).strip().casefold() != "set-cookie":
            continue
        if isinstance(value, list):
            raw_lines.extend(str(item) for item in value)
        else:
            raw_lines.extend(str(value).splitlines())

    for line in raw_lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped == "[REDACTED]":
            has_active = True
            continue
        cookie = SimpleCookie()
        try:
            cookie.load(stripped)
        except CookieError:
            continue
        for morsel in cookie.values():
            max_age_raw = str(morsel["max-age"] or "").strip()
            if max_age_raw:
                try:
                    if int(max_age_raw) <= 0:
                        continue
                except ValueError:
                    pass
            val = str(morsel.value or "").strip()
            if val.lower() in _CLEARED_COOKIE_VALUES:
                continue
            has_active = True
            if val != "[REDACTED]" and morsel.key:
                usable[morsel.key] = val
    return has_active, usable


def _extract_auth_set_cookies(headers: Mapping[str, object]) -> tuple[bool, dict[str, str]]:
    """Return (has_auth_cookie, usable_auth_cookies) excluding CSRF/tracking/anonymous cookies."""
    has_active, usable = _extract_active_set_cookies(headers)
    if not has_active:
        return False, {}
    if not usable:
        # Redacted active Set-Cookie header (e.g. managed auth or redacted session cookie).
        return True, {}
    auth_usable = {
        key: val for key, val in usable.items() if not _is_non_auth_cookie_name(key)
    }
    return bool(auth_usable), auth_usable


def _header_value_ci(headers: Mapping[str, object], target_name: str) -> str:
    lowered = target_name.casefold()
    for name, value in headers.items():
        if str(name).strip().casefold() == lowered:
            return str(value or "").strip()
    return ""


def _request_looks_like_auth_submission(
    *,
    method: str,
    req_path: str,
    action: Mapping[str, object] | None = None,
) -> bool:
    upper_method = method.strip().upper()
    segments = [seg for seg in req_path.lower().split("/") if seg]
    if upper_method in {"POST", "PUT", "PATCH"}:
        if any(seg in _AUTH_SUBMIT_PATH_TOKENS for seg in segments):
            return True
        if action is not None:
            for field in ("form", "json"):
                payload = action.get(field)
                if isinstance(payload, Mapping):
                    keys = {str(k).strip().lower() for k in payload}
                    if keys & _AUTH_CREDENTIAL_FIELD_NAMES:
                        return True
        return False
    if upper_method == "GET":
        return any(seg in _AUTH_CALLBACK_PATH_TOKENS for seg in segments)
    return False


def _response_indicates_auth_failure(
    *,
    status: int,
    req_path: str,
    final_path: str,
    body: str,
) -> bool:
    if status >= 400:
        return True
    snippet = body[:8192]
    stripped = snippet.lstrip()
    if stripped.startswith("{"):
        parsed = _json_object(stripped)
        if parsed:
            if (
                parsed.get("ok") is False
                or parsed.get("success") is False
                or parsed.get("authenticated") is False
            ):
                return True
            if (parsed.get("error") or parsed.get("errors")) and not any(
                parsed.get(k) for k in _AUTH_TOKEN_BODY_KEYS
            ):
                return True
    lowered = snippet.lower()
    on_login_page = (bool(final_path) and _is_login_path(final_path)) or (
        not final_path and _is_login_path(req_path)
    )
    if on_login_page:
        if any(phrase in lowered for phrase in _AUTH_FAILURE_PHRASES):
            return True
        if 200 <= status < 300 and _PASSWORD_INPUT_RE.search(snippet):
            return True
    return False


def _previously_forbidden_paths(state: AgentState) -> set[str]:
    forbidden: set[str] = set()
    raw_pages = state.surface.get("pages")
    if isinstance(raw_pages, list):
        for page in raw_pages:
            if not isinstance(page, Mapping):
                continue
            if page.get("status") != 403:
                continue
            url_path = _canonical_url_path(str(page.get("url") or ""))
            if url_path and not _is_logout_path(url_path):
                forbidden.add(url_path)

    operations = state.surface_graph.operations or {}
    observations = state.surface_graph.observations or {}
    for obs in observations.values():
        if obs.response_status != 403:
            continue
        op = operations.get(obs.operation_id)
        if op is None or "{" in op.route_shape:
            continue
        op_path = _canonical_url_path(op.route_shape)
        if op_path and not _is_logout_path(op_path):
            forbidden.add(op_path)
    return forbidden


def _page_is_crawled_2xx(state: AgentState, path: str) -> bool:
    if not path:
        return False
    raw_pages = state.surface.get("pages")
    if not isinstance(raw_pages, list):
        return False
    for page in raw_pages:
        if not isinstance(page, Mapping):
            continue
        status = page.get("status")
        if not isinstance(status, int) or isinstance(status, bool) or not (200 <= status < 300):
            continue
        url_path = _canonical_url_path(str(page.get("url") or ""))
        final_path = _canonical_url_path(str(page.get("final_url") or ""))
        if url_path == path and (not final_path or final_path == path):
            return True
    return False


def _snapshot_executor_auth_cookies(
    http_executor: HttpActionExecutor | None,
) -> dict[str, str] | None:
    """Return active auth cookie pairs from the executor's jar, or None if unavailable."""
    if http_executor is None:
        return None
    candidates: list[object] = []
    inner_exec = getattr(http_executor, "_executor", None)
    if inner_exec is not None:
        inner_transport = getattr(inner_exec, "transport", None)
        if inner_transport is not None:
            candidates.append(getattr(inner_transport, "cookies", None))
    direct_transport = getattr(http_executor, "transport", None)
    if direct_transport is not None:
        candidates.append(getattr(direct_transport, "cookies", None))
    session_obj = getattr(http_executor, "session", None)
    if session_obj is not None:
        candidates.append(getattr(session_obj, "cookies", None))
        candidates.append(getattr(session_obj, "cookie_jar", None))
    candidates.append(getattr(http_executor, "cookies", None))
    candidates.append(getattr(http_executor, "cookie_jar", None))

    now = time.time()
    found_container = False
    auth_cookies: dict[str, str] = {}
    for container in candidates:
        if isinstance(container, CookieJar):
            found_container = True
            for cookie in container:
                name = str(cookie.name or "").strip()
                val = str(cookie.value or "").strip()
                if not name or _is_non_auth_cookie_name(name):
                    continue
                if cookie.expires is not None and cookie.expires <= now:
                    continue
                if val.lower() in _CLEARED_COOKIE_VALUES:
                    continue
                auth_cookies[name] = val
        elif isinstance(container, Mapping):
            found_container = True
            for raw_name, raw_val in container.items():
                name = str(raw_name or "").strip()
                val = str(raw_val or "").strip()
                if not name or _is_non_auth_cookie_name(name):
                    continue
                if val.lower() in _CLEARED_COOKIE_VALUES:
                    continue
                auth_cookies[name] = val
    if not found_container:
        return None
    return auth_cookies


def _jar_gained_auth_cookie(
    before: Mapping[str, str] | None,
    after: Mapping[str, str] | None,
) -> bool | None:
    if before is None or after is None:
        return None
    for name, val in after.items():
        if before.get(name) != val:
            return True
    return False


_CREDENTIAL_DIGEST_HMAC_KEY = secrets.token_bytes(32)


def _auth_credential_digest(kind: str, raw_value: str) -> str:
    if not raw_value:
        return ""
    return hmac.new(
        _CREDENTIAL_DIGEST_HMAC_KEY,
        f"auth-cred:{kind}:{raw_value}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:24]


def _credential_digest_is_new(state: AgentState, digest: str) -> bool:
    if not digest:
        return False
    seen = set(_surface_string_list(state, _AUTH_CREDENTIAL_DIGESTS_KEY))
    return digest not in seen


def _record_auth_credential_digest(state: AgentState, digest: str) -> None:
    if not digest:
        return
    seen = _surface_string_list(state, _AUTH_CREDENTIAL_DIGESTS_KEY)
    if digest not in seen:
        seen.append(digest)
        state.surface[_AUTH_CREDENTIAL_DIGESTS_KEY] = seen[-32:]


def _extract_hop_auth_cookies(evidence_text: str) -> tuple[bool, dict[str, str]]:
    """Inspect intermediate redirect hops in a structured HTTP envelope for auth Set-Cookie."""
    envelope = _json_object(evidence_text)
    raw_hops = envelope.get("requests")
    if not isinstance(raw_hops, list):
        return False, {}
    has_auth = False
    usable: dict[str, str] = {}
    for hop in raw_hops:
        if not isinstance(hop, Mapping):
            continue
        for header_key in ("response_headers", "headers"):
            hop_headers = hop.get(header_key)
            if isinstance(hop_headers, Mapping):
                hop_has, hop_usable = _extract_auth_set_cookies(hop_headers)
                if hop_has:
                    has_auth = True
                    usable.update(hop_usable)
    return has_auth, usable


def _cookie_response_is_auth_transition(
    *,
    method: str,
    req_path: str,
    final_path: str,
    status: int,
    headers: Mapping[str, object],
    body: str,
    has_auth_cookie: bool,
    cookie_jar_changed: bool,
    action: Mapping[str, object] | None,
    prev_gated_paths: set[str],
    jar_gained_auth_cookie: bool | None = None,
) -> bool:
    has_any_set_cookie = any(
        str(name).strip().casefold() == "set-cookie" and str(value).strip()
        for name, value in headers.items()
    )
    if not has_auth_cookie:
        if jar_gained_auth_cookie is True:
            pass
        elif jar_gained_auth_cookie is False:
            return False
        else:
            if not cookie_jar_changed:
                return False
            redirected = bool(final_path) and bool(req_path) and final_path != req_path
            # If no redirect occurred and the single response only set non-auth
            # (CSRF/tracking/preference) or cleared cookies, ignore jar changes.
            if has_any_set_cookie and not redirected:
                return False
    if _response_indicates_auth_failure(
        status=status,
        req_path=req_path,
        final_path=final_path,
        body=body,
    ):
        return False

    upper_method = method.strip().upper()
    is_auth_submit = _request_looks_like_auth_submission(
        method=upper_method,
        req_path=req_path,
        action=action,
    )
    if 300 <= status < 400:
        location = _header_value_ci(headers, "location")
        loc_path = _canonical_url_path(location) if location else ""
        if loc_path and not _is_login_path(loc_path) and not _is_logout_path(loc_path):
            return is_auth_submit or upper_method in {"POST", "PUT", "PATCH"}
        return False

    if 200 <= status < 300:
        if final_path and final_path in prev_gated_paths and not _is_login_path(final_path):
            return True
        if is_auth_submit:
            if final_path and not _is_login_path(final_path) and final_path != req_path:
                return True
            if upper_method in {"POST", "PUT", "PATCH"}:
                # Direct 2xx API/text login success (e.g. POST /login -> 200 "session established"
                # or JSON {"ok": true}) without failure markers or re-rendered password form.
                return not _PASSWORD_INPUT_RE.search(body[:8192])
        if upper_method in {"POST", "PUT", "PATCH"} and not _PASSWORD_INPUT_RE.search(body[:8192]):
            lowered_body = body[:8192].lower()
            if any(marker in lowered_body for marker in _POST_AUTH_BODY_MARKERS):
                return True
    return False


def _only_clearing_set_cookies(headers: Mapping[str, object]) -> bool:
    has_any_set_cookie = any(
        str(name).strip().casefold() == "set-cookie" and str(value).strip()
        for name, value in headers.items()
    )
    if not has_any_set_cookie:
        return False
    has_active, _ = _extract_active_set_cookies(headers)
    return not has_active


def _extract_auth_token_from_response(response: Mapping[str, object]) -> str:
    status = response.get("status")
    if not isinstance(status, int) or isinstance(status, bool) or not (200 <= status < 300):
        return ""
    headers = response.get("headers")
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            if str(name).strip().casefold() == "authorization":
                raw = str(value or "").strip()
                if raw.lower().startswith("bearer "):
                    token = raw[7:].strip()
                    if token and token != "[REDACTED]":
                        return token
    body = response.get("body")
    if isinstance(body, str) and body.lstrip().startswith("{"):
        parsed = _json_object(body)
        for key in _AUTH_TOKEN_BODY_KEYS:
            val = parsed.get(key)
            if not isinstance(val, str):
                continue
            token = val.strip()
            if not token or token == "[REDACTED]":
                continue
            if key == "token":
                if _JWT_TOKEN_RE.match(token) or len(token) >= 24:
                    return token
            elif len(token) >= 12:
                return token
    return ""


def _authored_auth_headers(action: Mapping[str, object]) -> dict[str, str]:
    raw_headers = action.get("headers")
    if not isinstance(raw_headers, Mapping):
        return {}
    auth_headers: dict[str, str] = {}
    for name, value in raw_headers.items():
        clean_name = str(name).strip()
        clean_val = str(value or "").strip()
        if not clean_val or clean_val == "[REDACTED]":
            continue
        if clean_name.casefold() in {"cookie", "authorization"}:
            auth_headers[clean_name] = clean_val
    return auth_headers


def _advance_auth_epoch(state: AgentState) -> int:
    current = _surface_int(state, _AUTH_EPOCH_KEY) or 0
    updated = max(0, current) + 1
    state.surface[_AUTH_EPOCH_KEY] = updated
    state.surface[_AUTHENTICATED_KEY] = True
    return updated


def _record_unlocked_path(state: AgentState, path: str) -> None:
    if not path:
        return
    unlocked = _surface_string_list(state, _POST_AUTH_UNLOCKED_PATHS_KEY)
    if path not in unlocked:
        unlocked.append(path)
        state.surface[_POST_AUTH_UNLOCKED_PATHS_KEY] = unlocked[-64:]


def _handle_http_auth_transition(  # noqa: C901, PLR0912, PLR0913
    *,
    action: Mapping[str, object],
    evidence_text: str,
    prev_http_epoch: int,
    prev_gated_paths: set[str],
    prev_forbidden_paths: set[str] | None = None,
    before_auth_cookies: Mapping[str, str] | None = None,
    target_url: str,
    state: AgentState,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str,
    session_mode: str,
    authentication: ManagedAttackAuthentication | None,
    traffic_policy: TrafficPolicyController | None,
    http_executor: HttpActionExecutor | None,
) -> None:
    response = _http_response_payload(evidence_text)
    status = response.get("status")
    if not isinstance(status, int) or isinstance(status, bool) or not (200 <= status < 400):
        return
    requested = str(action.get("url") or action.get("path") or "").strip()
    if _is_logout_path(requested):
        return
    headers_raw = response.get("headers")
    headers = headers_raw if isinstance(headers_raw, Mapping) else {}
    has_auth_cookie, usable_cookies = _extract_auth_set_cookies(headers)
    hop_has_auth, hop_usable = _extract_hop_auth_cookies(evidence_text)
    if hop_has_auth:
        has_auth_cookie = True
        usable_cookies = {**hop_usable, **usable_cookies}
    token = _extract_auth_token_from_response(response)
    after_http_epoch = _surface_int(state, "http_state_epoch") or 0
    after_auth_cookies = _snapshot_executor_auth_cookies(http_executor)
    jar_gained_auth_cookie = _jar_gained_auth_cookie(before_auth_cookies, after_auth_cookies)
    cookie_jar_changed = (
        after_http_epoch > prev_http_epoch and not _only_clearing_set_cookies(headers)
    ) or (jar_gained_auth_cookie is True)
    req_path = _canonical_url_path(requested)
    final_url = str(response.get("final_url") or "").strip()
    final_path = _canonical_url_path(final_url)
    body = str(response.get("body") or "")
    method = str(action.get("method") or "GET").strip().upper()
    already_unlocked = set(_surface_string_list(state, _POST_AUTH_UNLOCKED_PATHS_KEY))
    forbidden_paths = (
        prev_forbidden_paths
        if prev_forbidden_paths is not None
        else _previously_forbidden_paths(state)
    )
    unlocked_gated = (
        200 <= status < 300
        and bool(final_path)
        and not _is_login_path(final_path)
        and final_path in prev_gated_paths
        and final_path not in already_unlocked
    )
    unlocked_forbidden = unlocked_gated and final_path in forbidden_paths
    cookie_auth_transition = _cookie_response_is_auth_transition(
        method=method,
        req_path=req_path,
        final_path=final_path,
        status=status,
        headers=headers,
        body=body,
        has_auth_cookie=has_auth_cookie,
        cookie_jar_changed=cookie_jar_changed,
        action=action,
        prev_gated_paths=prev_gated_paths,
        jar_gained_auth_cookie=jar_gained_auth_cookie,
    )
    if not (cookie_auth_transition or token or unlocked_gated):
        return

    authored_headers = _authored_auth_headers(action)
    effective_cookies = dict(usable_cookies)
    if not effective_cookies and after_auth_cookies:
        effective_cookies = dict(after_auth_cookies)
    cookie_digest = (
        _auth_credential_digest(
            "cookie",
            ";".join(f"{k}={v}" for k, v in sorted(effective_cookies.items())),
        )
        if effective_cookies
        else ""
    )
    token_digest = _auth_credential_digest("token", token) if token else ""
    authored_digest = (
        _auth_credential_digest(
            "authored",
            ";".join(f"{k.casefold()}={v}" for k, v in sorted(authored_headers.items())),
        )
        if authored_headers
        else ""
    )

    was_authenticated = state.surface.get(_AUTHENTICATED_KEY) is True
    cookie_digest_is_new = _credential_digest_is_new(state, cookie_digest)
    token_digest_is_new = _credential_digest_is_new(state, token_digest)
    authored_digest_is_new = _credential_digest_is_new(state, authored_digest)
    is_auth_submit = _request_looks_like_auth_submission(
        method=method,
        req_path=req_path,
        action=action,
    )
    redacted_cookie_login = (
        cookie_auth_transition
        and has_auth_cookie
        and not effective_cookies
        and is_auth_submit
    )
    genuine_transition = (
        not was_authenticated
        or (
            cookie_auth_transition
            and (
                jar_gained_auth_cookie is True
                or cookie_digest_is_new
                or (cookie_jar_changed and not cookie_digest)
                or redacted_cookie_login
            )
        )
        or (bool(token) and token_digest_is_new)
        or unlocked_forbidden
        or (unlocked_gated and bool(authored_headers) and authored_digest_is_new)
    )

    if cookie_digest:
        _record_auth_credential_digest(state, cookie_digest)
    if token_digest:
        _record_auth_credential_digest(state, token_digest)
    if authored_digest and (unlocked_gated or genuine_transition):
        _record_auth_credential_digest(state, authored_digest)

    transient_headers: dict[str, str] = {}
    if authored_headers:
        transient_headers.update(authored_headers)
    if token and not any(k.casefold() == "authorization" for k in transient_headers):
        transient_headers["Authorization"] = f"Bearer {token}"

    has_persistent_jar = callable(getattr(http_executor, "session_for_native_probe", None))
    if (
        not has_persistent_jar
        and usable_cookies
        and not any(k.casefold() == "cookie" for k in transient_headers)
    ):
        transient_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in usable_cookies.items())

    primary_seeds, landing_links = _extra_seeds_from_http_response(
        action=action,
        response=response,
        target_url=target_url,
    )

    if not genuine_transition:
        current_epoch = _surface_int(state, _AUTH_EPOCH_KEY) or 0
        last_swept_epoch = _surface_int(state, _POST_AUTH_RECON_EPOCH_KEY) or 0
        has_auth_transport = (
            has_persistent_jar or bool(transient_headers) or authentication is not None
        )
        if (
            current_epoch > last_swept_epoch
            and has_auth_transport
            and (unlocked_gated or cookie_auth_transition or bool(token))
        ):
            if unlocked_gated:
                _record_unlocked_path(state, final_path)
            _maybe_run_post_auth_recon(
                auth_epoch=current_epoch,
                extra_seed_urls=primary_seeds,
                landing_links=landing_links,
                transient_headers=transient_headers,
                can_use_http_executor_session=has_persistent_jar,
                target_url=target_url,
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                action_id=action_id,
                session_mode=session_mode,
                authentication=authentication,
                traffic_policy=traffic_policy,
                http_executor=http_executor,
                targeted_only=False,
            )
            return
        # Visiting another already-accessible gated path under the same active
        # session must record the unlocked path without inflating auth_epoch.
        if unlocked_gated:
            already_crawled = _page_is_crawled_2xx(state, final_path)
            _record_unlocked_path(state, final_path)
            if not already_crawled:
                targeted_seeds = primary_seeds or ([final_url] if final_url else [])
                _maybe_run_post_auth_recon(
                    auth_epoch=_surface_int(state, _AUTH_EPOCH_KEY) or 1,
                    extra_seed_urls=targeted_seeds,
                    landing_links=landing_links,
                    transient_headers=transient_headers,
                    can_use_http_executor_session=has_persistent_jar,
                    target_url=target_url,
                    state=state,
                    workspace=workspace,
                    audit=audit,
                    engagement_id=engagement_id,
                    action_id=action_id,
                    session_mode=session_mode,
                    authentication=authentication,
                    traffic_policy=traffic_policy,
                    http_executor=http_executor,
                    targeted_only=True,
                )
        return

    auth_epoch = _advance_auth_epoch(state)
    if unlocked_gated:
        _record_unlocked_path(state, final_path)

    _maybe_run_post_auth_recon(
        auth_epoch=auth_epoch,
        extra_seed_urls=primary_seeds,
        landing_links=landing_links,
        transient_headers=transient_headers,
        can_use_http_executor_session=has_persistent_jar,
        target_url=target_url,
        state=state,
        workspace=workspace,
        audit=audit,
        engagement_id=engagement_id,
        action_id=action_id,
        session_mode=session_mode,
        authentication=authentication,
        traffic_policy=traffic_policy,
        http_executor=http_executor,
    )


def _extra_seeds_from_http_response(
    *,
    action: Mapping[str, object],
    response: Mapping[str, object],
    target_url: str,
) -> tuple[list[str], list[str]]:
    primary_seeds: list[str] = []
    landing_links: list[str] = []
    req_path = _canonical_url_path(str(action.get("url") or action.get("path") or ""))
    final_url = str(response.get("final_url") or "").strip()
    final_path = _canonical_url_path(final_url)
    if final_url and final_path and final_path != req_path and not _is_logout_path(final_path):
        primary_seeds.append(final_url)
    headers_raw = response.get("headers")
    headers = headers_raw if isinstance(headers_raw, Mapping) else {}
    for name, value in headers.items():
        if str(name).strip().casefold() == "location":
            loc = str(value or "").strip()
            if loc:
                resolved = urljoin(final_url or target_url, loc)
                if not _is_logout_path(resolved):
                    primary_seeds.append(resolved)
    body = response.get("body")
    content_type = next(
        (str(v).lower() for k, v in headers.items() if str(k).strip().casefold() == "content-type"),
        "",
    )
    if isinstance(body, str) and body and ("html" in content_type or "<html" in body[:512].lower()):
        doc = parse_passive_recon_document(
            final_url or target_url,
            {str(k): str(v) for k, v in headers.items()},
            body,
        )
        if final_url and (doc.links or any("script" in op.hints for op in doc.operations)):
            if final_url not in primary_seeds and not _is_logout_path(final_url):
                primary_seeds.append(final_url)
        for link in doc.links[:12]:
            if not _is_logout_path(link):
                landing_links.append(link)
    return primary_seeds, landing_links


def _handle_validate_poc_auth_transition(  # noqa: C901, PLR0912, PLR0913
    *,
    raw_steps: object,
    validation_steps: Sequence[Mapping[str, object]],
    observed_steps: Sequence[Mapping[str, object]],
    prev_http_epoch: int,
    prev_gated_paths: set[str],
    prev_forbidden_paths: set[str],
    before_auth_cookies: Mapping[str, str] | None,
    target_url: str,
    state: AgentState,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str,
    session_mode: str,
    authentication: ManagedAttackAuthentication | None,
    traffic_policy: TrafficPolicyController | None,
    http_executor: HttpActionExecutor | None,
) -> None:
    """Detect auth transitions on validate_poc ONLY when backed by persistent http_executor."""
    after_http_epoch = _surface_int(state, "http_state_epoch") or 0
    after_auth_cookies = _snapshot_executor_auth_cookies(http_executor)
    jar_gained_auth_cookie = _jar_gained_auth_cookie(before_auth_cookies, after_auth_cookies)
    http_epoch_advanced = after_http_epoch > prev_http_epoch or jar_gained_auth_cookie is True

    raw_step_list = raw_steps if isinstance(raw_steps, list) else []
    observed_by_index = {
        int(step["index"]): step
        for step in observed_steps
        if isinstance(step.get("index"), int)
    }
    already_unlocked = set(_surface_string_list(state, _POST_AUTH_UNLOCKED_PATHS_KEY))
    unlocked_paths: list[str] = []
    unlocked_forbidden = False
    primary_seeds: list[str] = []
    landing_links: list[str] = []
    transient_headers: dict[str, str] = {}
    cookie_auth_transition = False
    extracted_token = ""

    for idx, step_record in enumerate(validation_steps, start=1):
        resp_raw = step_record.get("response")
        resp = resp_raw if isinstance(resp_raw, Mapping) else {}
        live = observed_by_index.get(idx, {})
        raw_step = (
            raw_step_list[idx - 1]
            if idx - 1 < len(raw_step_list) and isinstance(raw_step_list[idx - 1], Mapping)
            else None
        )
        status = live.get("status") if isinstance(live.get("status"), int) else resp.get("status")
        if not isinstance(status, int) or isinstance(status, bool) or not (200 <= status < 400):
            continue
        req_raw = step_record.get("request")
        req_map = req_raw if isinstance(req_raw, Mapping) else {}
        method = str(
            (raw_step.get("method") if raw_step else None)
            or live.get("method")
            or req_map.get("method")
            or "GET"
        ).strip().upper()
        req_url = str(
            (raw_step.get("url") or raw_step.get("path") if raw_step else "")
            or req_map.get("url")
            or live.get("url")
            or ""
        ).strip()
        final_url = str(resp.get("final_url") or live.get("url") or req_url).strip()
        if _is_logout_path(req_url) or _is_logout_path(final_url):
            continue
        headers_raw = live.get("headers") if isinstance(live.get("headers"), Mapping) else resp.get("headers")
        headers = headers_raw if isinstance(headers_raw, Mapping) else {}
        body = str(live.get("body") or resp.get("body_snippet") or "")
        req_path = _canonical_url_path(req_url)
        final_path = _canonical_url_path(final_url)

        has_auth_cookie, usable_cookies = _extract_auth_set_cookies(headers)
        if _cookie_response_is_auth_transition(
            method=method,
            req_path=req_path,
            final_path=final_path,
            status=status,
            headers=headers,
            body=body,
            has_auth_cookie=has_auth_cookie,
            cookie_jar_changed=http_epoch_advanced and not _only_clearing_set_cookies(headers),
            action=raw_step,
            prev_gated_paths=prev_gated_paths,
            jar_gained_auth_cookie=jar_gained_auth_cookie,
        ):
            cookie_auth_transition = True
            if final_url and not _is_login_path(final_url):
                primary_seeds.append(final_url)
            if (
                usable_cookies
                and not callable(getattr(http_executor, "session_for_native_probe", None))
                and not any(k.casefold() == "cookie" for k in transient_headers)
            ):
                transient_headers["Cookie"] = "; ".join(
                    f"{k}={v}" for k, v in usable_cookies.items()
                )

        step_token = _extract_auth_token_from_response(
            {"status": status, "headers": headers, "body": body}
        )
        if step_token:
            extracted_token = step_token
            if not any(k.casefold() == "authorization" for k in transient_headers):
                transient_headers["Authorization"] = f"Bearer {step_token}"

        step_unlocked = (
            200 <= status < 300
            and bool(final_path)
            and not _is_login_path(final_path)
            and final_path in prev_gated_paths
            and final_path not in already_unlocked
        )
        if step_unlocked:
            if final_path not in unlocked_paths:
                unlocked_paths.append(final_path)
            if final_path in prev_forbidden_paths:
                unlocked_forbidden = True
            if final_url:
                primary_seeds.append(final_url)
            if raw_step is not None:
                step_authored = _authored_auth_headers(raw_step)
                if step_authored:
                    transient_headers.update(step_authored)

        step_primary, step_links = _extra_seeds_from_http_response(
            action=raw_step or {"url": req_url},
            response={"final_url": final_url, "headers": headers, "body": body},
            target_url=target_url,
        )
        if cookie_auth_transition or step_unlocked or step_token:
            primary_seeds.extend(step_primary)
            landing_links.extend(step_links)

    if not (http_epoch_advanced and (cookie_auth_transition or jar_gained_auth_cookie is True)) and not unlocked_paths and not extracted_token:
        return

    was_authenticated = state.surface.get(_AUTHENTICATED_KEY) is True
    cookie_digest = (
        _auth_credential_digest(
            "cookie",
            ";".join(f"{k}={v}" for k, v in sorted(after_auth_cookies.items())),
        )
        if after_auth_cookies
        else ""
    )
    token_digest = _auth_credential_digest("token", extracted_token) if extracted_token else ""
    authored_digest = (
        _auth_credential_digest(
            "authored",
            ";".join(f"{k.casefold()}={v}" for k, v in sorted(transient_headers.items())),
        )
        if transient_headers and not extracted_token
        else ""
    )
    genuine_transition = (
        not was_authenticated
        or (
            (cookie_auth_transition or jar_gained_auth_cookie is True)
            and http_epoch_advanced
            and (
                jar_gained_auth_cookie is True
                or _credential_digest_is_new(state, cookie_digest)
                or not cookie_digest
            )
        )
        or (bool(extracted_token) and _credential_digest_is_new(state, token_digest))
        or unlocked_forbidden
        or (bool(unlocked_paths) and bool(authored_digest) and _credential_digest_is_new(state, authored_digest))
    )

    if cookie_digest:
        _record_auth_credential_digest(state, cookie_digest)
    if token_digest:
        _record_auth_credential_digest(state, token_digest)
    if authored_digest and (unlocked_paths or genuine_transition):
        _record_auth_credential_digest(state, authored_digest)

    has_persistent_jar = callable(getattr(http_executor, "session_for_native_probe", None))

    if not genuine_transition:
        current_epoch = _surface_int(state, _AUTH_EPOCH_KEY) or 0
        last_swept_epoch = _surface_int(state, _POST_AUTH_RECON_EPOCH_KEY) or 0
        has_auth_transport = (
            has_persistent_jar or bool(transient_headers) or authentication is not None
        )
        if (
            current_epoch > last_swept_epoch
            and has_auth_transport
            and (bool(unlocked_paths) or cookie_auth_transition or bool(extracted_token))
        ):
            for path in unlocked_paths:
                _record_unlocked_path(state, path)
            _maybe_run_post_auth_recon(
                auth_epoch=current_epoch,
                extra_seed_urls=primary_seeds,
                landing_links=landing_links,
                transient_headers=transient_headers,
                can_use_http_executor_session=has_persistent_jar,
                target_url=target_url,
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                action_id=action_id,
                session_mode=session_mode,
                authentication=authentication,
                traffic_policy=traffic_policy,
                http_executor=http_executor,
                targeted_only=False,
            )
            return
        uncrawled = [p for p in unlocked_paths if not _page_is_crawled_2xx(state, p)]
        for path in unlocked_paths:
            _record_unlocked_path(state, path)
        if uncrawled:
            _maybe_run_post_auth_recon(
                auth_epoch=_surface_int(state, _AUTH_EPOCH_KEY) or 1,
                extra_seed_urls=primary_seeds,
                landing_links=landing_links,
                transient_headers=transient_headers,
                can_use_http_executor_session=has_persistent_jar,
                target_url=target_url,
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                action_id=action_id,
                session_mode=session_mode,
                authentication=authentication,
                traffic_policy=traffic_policy,
                http_executor=http_executor,
                targeted_only=True,
            )
        return

    auth_epoch = _advance_auth_epoch(state)
    for path in unlocked_paths:
        _record_unlocked_path(state, path)

    _maybe_run_post_auth_recon(
        auth_epoch=auth_epoch,
        extra_seed_urls=primary_seeds,
        landing_links=landing_links,
        transient_headers=transient_headers,
        can_use_http_executor_session=has_persistent_jar,
        target_url=target_url,
        state=state,
        workspace=workspace,
        audit=audit,
        engagement_id=engagement_id,
        action_id=action_id,
        session_mode=session_mode,
        authentication=authentication,
        traffic_policy=traffic_policy,
        http_executor=http_executor,
    )


def _handle_probe_auth_transition(  # noqa: PLR0913
    *,
    probe: str,
    probe_text: str,
    prev_gated_paths: set[str],
    prev_forbidden_paths: set[str] | None = None,
    used_stateful_http_session: bool,
    target_url: str,
    state: AgentState,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str,
    session_mode: str,
    authentication: ManagedAttackAuthentication | None,
    traffic_policy: TrafficPolicyController | None,
    http_executor: HttpActionExecutor | None,
) -> None:
    _ = probe
    acquired, transient_headers, extra_seeds, unlocked_paths = _probe_acquired_auth_state(
        probe_text,
        prev_gated_paths=prev_gated_paths,
        state=state,
        authentication=authentication,
    )
    if not acquired:
        return

    was_authenticated = state.surface.get(_AUTHENTICATED_KEY) is True
    forbidden_paths = (
        prev_forbidden_paths
        if prev_forbidden_paths is not None
        else _previously_forbidden_paths(state)
    )
    unlocked_forbidden = any(path in forbidden_paths for path in unlocked_paths)
    cred_digest = (
        _auth_credential_digest(
            "probe",
            ";".join(f"{k.casefold()}={v}" for k, v in sorted(transient_headers.items())),
        )
        if transient_headers
        else ""
    )
    has_new_cred = _credential_digest_is_new(state, cred_digest)
    payload = _json_object(probe_text)
    raw_findings = payload.get("findings")
    has_genuine_auth_finding = isinstance(raw_findings, list) and any(
        isinstance(f, Mapping)
        and str(f.get("type") or "").strip().lower() in _GENUINE_PROBE_AUTH_FINDING_TYPES
        for f in raw_findings
    )
    genuine_transition = (
        not was_authenticated
        or has_new_cred
        or unlocked_forbidden
        or has_genuine_auth_finding
    )
    if cred_digest:
        _record_auth_credential_digest(state, cred_digest)

    can_use_http_executor_session = (
        used_stateful_http_session
        and callable(getattr(http_executor, "session_for_native_probe", None))
    )
    if not genuine_transition:
        uncrawled = [path for path in unlocked_paths if not _page_is_crawled_2xx(state, path)]
        for path in unlocked_paths:
            _record_unlocked_path(state, path)
        if uncrawled:
            _maybe_run_post_auth_recon(
                auth_epoch=_surface_int(state, _AUTH_EPOCH_KEY) or 1,
                extra_seed_urls=extra_seeds,
                transient_headers=transient_headers,
                can_use_http_executor_session=can_use_http_executor_session,
                target_url=target_url,
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                action_id=action_id,
                session_mode=session_mode,
                authentication=authentication,
                traffic_policy=traffic_policy,
                http_executor=http_executor,
                targeted_only=True,
            )
        return

    auth_epoch = _advance_auth_epoch(state)
    for path in unlocked_paths:
        _record_unlocked_path(state, path)

    _maybe_run_post_auth_recon(
        auth_epoch=auth_epoch,
        extra_seed_urls=extra_seeds,
        transient_headers=transient_headers,
        can_use_http_executor_session=can_use_http_executor_session,
        target_url=target_url,
        state=state,
        workspace=workspace,
        audit=audit,
        engagement_id=engagement_id,
        action_id=action_id,
        session_mode=session_mode,
        authentication=authentication,
        traffic_policy=traffic_policy,
        http_executor=http_executor,
    )


def _probe_acquired_auth_state(  # noqa: C901, PLR0912
    probe_text: str,
    *,
    prev_gated_paths: set[str],
    state: AgentState,
    authentication: ManagedAttackAuthentication | None,
) -> tuple[bool, dict[str, str], list[str], list[str]]:
    payload = _json_object(probe_text)
    transient_headers: dict[str, str] = {}
    extra_seeds: list[str] = []
    unlocked_paths: list[str] = []
    already_unlocked = set(_surface_string_list(state, _POST_AUTH_UNLOCKED_PATHS_KEY))
    acquired = False

    if authentication is not None and state.surface.get(_AUTHENTICATED_KEY) is not True:
        acquired = True

    raw_requests = payload.get("requests")
    if isinstance(raw_requests, list):
        for item in raw_requests:
            if not isinstance(item, Mapping):
                continue
            status = item.get("status")
            if not isinstance(status, int) or isinstance(status, bool) or not (200 <= status < 400):
                continue
            url = str(item.get("url") or "").strip()
            final_url = str(item.get("final_url") or url).strip()
            if _is_logout_path(url) or _is_logout_path(final_url):
                continue
            headers_raw = item.get("headers")
            headers = headers_raw if isinstance(headers_raw, Mapping) else {}
            req_method = str(item.get("method") or "GET").strip().upper()
            req_path = _canonical_url_path(url)
            final_path = _canonical_url_path(final_url)
            body = str(item.get("body") or item.get("body_snippet") or "")
            has_auth_cookie, usable_cookies = _extract_auth_set_cookies(headers)
            if _cookie_response_is_auth_transition(
                method=req_method,
                req_path=req_path,
                final_path=final_path,
                status=status,
                headers=headers,
                body=body,
                has_auth_cookie=has_auth_cookie,
                cookie_jar_changed=False,
                action=None,
                prev_gated_paths=prev_gated_paths,
            ):
                acquired = True
                if usable_cookies and "Cookie" not in transient_headers:
                    transient_headers["Cookie"] = "; ".join(
                        f"{k}={v}" for k, v in usable_cookies.items()
                    )
                if final_url and not _is_login_path(final_url):
                    extra_seeds.append(final_url)
            extracted_token = _extract_auth_token_from_response(
                {"status": status, "headers": headers, "body": body}
            )
            if extracted_token:
                acquired = True
                if not any(k.casefold() == "authorization" for k in transient_headers):
                    transient_headers["Authorization"] = f"Bearer {extracted_token}"
                if final_url and not _is_login_path(final_url):
                    extra_seeds.append(final_url)
            if (
                200 <= status < 300
                and final_path
                and not _is_login_path(final_path)
                and final_path in prev_gated_paths
                and final_path not in already_unlocked
            ):
                acquired = True
                unlocked_paths.append(final_path)
                extra_seeds.append(final_url)

    raw_findings = payload.get("findings")
    if isinstance(raw_findings, list):
        for finding in raw_findings:
            if not isinstance(finding, Mapping):
                continue
            status = finding.get("status")
            if isinstance(status, int) and not isinstance(status, bool) and status >= 400:
                continue
            finding_type = str(finding.get("type") or "").strip().lower()
            final_url = str(finding.get("final_url") or finding.get("url") or "").strip()
            final_path = _canonical_url_path(final_url)
            if finding_type in _GENUINE_PROBE_AUTH_FINDING_TYPES:
                if status is None or (isinstance(status, int) and 200 <= status < 400):
                    acquired = True
                    if final_url and not _is_login_path(final_url):
                        extra_seeds.append(final_url)
            elif finding_type == "auth_workflow_completed_signal":
                if (
                    isinstance(status, int)
                    and not isinstance(status, bool)
                    and 200 <= status < 300
                    and final_path
                    and (final_path in prev_gated_paths or not _is_login_path(final_path))
                ):
                    acquired = True
                    extra_seeds.append(final_url)

    return acquired, transient_headers, extra_seeds, unlocked_paths


def _post_auth_recon_seed_urls(
    *,
    target_url: str,
    state: AgentState,
    extra_seed_urls: Sequence[str],
    landing_links: Sequence[str] = (),
    targeted_only: bool = False,
) -> tuple[list[str], int]:
    in_scope = _surface_string_list(state, "scope_in_scope")
    out_of_scope = _surface_string_list(state, "scope_out_of_scope")
    seeds: list[str] = []
    seen: set[str] = set()

    def _add(raw: str) -> None:
        url = raw.strip()
        if not url:
            return
        resolved = urljoin(target_url, url)
        parsed = urlsplit(resolved)
        if parsed.scheme.lower() not in {"http", "https"} or parsed.hostname is None:
            return
        if not same_origin(target_url, resolved):
            return
        if in_scope and not url_in_scope_entries(
            resolved,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
        ):
            return
        if _is_logout_path(resolved) or _is_static_asset_url(resolved):
            return
        canonical = urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/", parsed.query, ""))
        if canonical not in seen:
            seen.add(canonical)
            seeds.append(canonical)

    # Priority 1: Previously auth-gated routes (302/401/403) and newly unlocked
    # final_url / redirect targets FIRST (ahead of `/` and landing-page links).
    raw_pages = state.surface.get("pages")
    has_prior_recon = isinstance(raw_pages, list) and len(raw_pages) > 0
    if not targeted_only:
        if has_prior_recon:
            for page in raw_pages:
                if not isinstance(page, Mapping):
                    continue
                url = str(page.get("url") or "").strip()
                final_url = str(page.get("final_url") or "").strip()
                status = page.get("status")
                if status in {301, 302, 303, 307, 308, 401, 403} or (
                    url
                    and final_url
                    and _canonical_url_path(url) != _canonical_url_path(final_url)
                ):
                    _add(url)

        operations = state.surface_graph.operations or {}
        observations = state.surface_graph.observations or {}
        for obs in observations.values():
            if obs.response_status not in {301, 302, 303, 307, 308, 401, 403}:
                continue
            op = operations.get(obs.operation_id)
            if op is not None and "{" not in op.route_shape:
                _add(op.structural_url)

    for url in extra_seed_urls:
        _add(url)

    gated_seed_count = len(seeds)

    # Priority 2: Landing-page links parsed from the auth response body.
    for link in landing_links:
        _add(link)

    # Priority 3: If initial recon previously populated pages, also re-check root
    # and discovered links so authenticated navigation bars/scripts are crawled.
    if not targeted_only and has_prior_recon:
        _add(target_url)
        for page in raw_pages:
            if not isinstance(page, Mapping):
                continue
            raw_links = page.get("links")
            if isinstance(raw_links, list):
                for link in raw_links:
                    _add(str(link))

    max_seeds = max(_POST_AUTH_RECON_MAX_PAGES_CAP * 2, gated_seed_count + 12)
    return seeds[:max_seeds], gated_seed_count


def _maybe_run_post_auth_recon(  # noqa: C901, PLR0912, PLR0913
    *,
    auth_epoch: int,
    extra_seed_urls: Sequence[str],
    landing_links: Sequence[str] = (),
    transient_headers: Mapping[str, str],
    can_use_http_executor_session: bool,
    target_url: str,
    state: AgentState,
    workspace: AgentWorkspace,
    audit: AuditStore,
    engagement_id: UUID,
    action_id: str,
    session_mode: str,
    authentication: ManagedAttackAuthentication | None,
    traffic_policy: TrafficPolicyController | None,
    http_executor: HttpActionExecutor | None,
    targeted_only: bool = False,
) -> None:
    last_swept_epoch = _surface_int(state, _POST_AUTH_RECON_EPOCH_KEY) or 0
    if not targeted_only and auth_epoch <= last_swept_epoch:
        return

    seed_urls, gated_seed_count = _post_auth_recon_seed_urls(
        target_url=target_url,
        state=state,
        extra_seed_urls=extra_seed_urls,
        landing_links=landing_links,
        targeted_only=targeted_only,
    )
    if not seed_urls:
        return

    # Only run when we have a genuinely authenticated transport.
    has_auth_transport = (
        authentication is not None
        or can_use_http_executor_session
        or bool(transient_headers)
    )
    if not has_auth_transport:
        return

    max_pages = (
        min(6, max(2, len(seed_urls)))
        if targeted_only
        else min(
            _POST_AUTH_RECON_MAX_PAGES_CAP,
            max(_POST_AUTH_RECON_MAX_PAGES, gated_seed_count + 4),
        )
    )
    has_explicit_cookie_header = any(
        str(k).strip().casefold() == "cookie" and str(v or "").strip()
        for k, v in transient_headers.items()
    )

    in_scope = _surface_string_list(state, "scope_in_scope")
    out_of_scope = _surface_string_list(state, "scope_out_of_scope")
    allow_remote = state.surface.get("allow_remote_target") is True
    max_rps = _surface_int(state, "scope_max_rps")
    managed_session: ProbeSession | None = None
    recon_session: ProbeSession | None = None
    saved_default_headers: dict[str, str] | None = None
    try:
        if authentication is not None:
            managed_session = authentication.session_for_probe(
                timeout_seconds=_POST_AUTH_RECON_TIMEOUT_SECONDS
            )
            recon_session = managed_session
        elif has_explicit_cookie_header:
            # When transient_headers explicitly supplies a Cookie header, use a
            # clean ProbeSession rather than merging over a conflicting
            # lower-privilege persistent cookie jar.
            from ravage.web_core.http_probe import ProbeSession as _ProbeSession  # noqa: PLC0415

            recon_session = _ProbeSession(
                target_url,
                timeout_seconds=_POST_AUTH_RECON_TIMEOUT_SECONDS,
                default_headers={"User-Agent": "ravage-recon/1.0", **dict(transient_headers)},
                allow_remote_target=allow_remote,
                in_scope=tuple(in_scope),
                out_of_scope=tuple(out_of_scope),
                max_rps=max_rps,
                traffic_policy=traffic_policy,
                traffic_lane="recon",
                traffic_cacheable=False,
                traffic_retryable=True,
            )
        elif can_use_http_executor_session and http_executor is not None:
            session_factory = getattr(http_executor, "session_for_native_probe", None)
            if callable(session_factory):
                recon_session = cast(
                    "ProbeSession",
                    session_factory(
                        timeout_seconds=_POST_AUTH_RECON_TIMEOUT_SECONDS,
                        wall_timeout_seconds=_POST_AUTH_RECON_WALL_TIMEOUT_SECONDS,
                    ),
                )
        elif transient_headers:
            from ravage.web_core.http_probe import ProbeSession as _ProbeSession  # noqa: PLC0415

            recon_session = _ProbeSession(
                target_url,
                timeout_seconds=_POST_AUTH_RECON_TIMEOUT_SECONDS,
                default_headers={"User-Agent": "ravage-recon/1.0", **dict(transient_headers)},
                allow_remote_target=allow_remote,
                in_scope=tuple(in_scope),
                out_of_scope=tuple(out_of_scope),
                max_rps=max_rps,
                traffic_policy=traffic_policy,
                traffic_lane="recon",
                traffic_cacheable=False,
                traffic_retryable=True,
            )

        if (
            recon_session is not None
            and transient_headers
            and managed_session is None
            and not has_explicit_cookie_header
        ):
            saved_default_headers = dict(recon_session.default_headers)
            recon_session.default_headers.update(dict(transient_headers))

        recon = run_recon(
            target_url,
            max_pages=max_pages,
            timeout_seconds=_POST_AUTH_RECON_TIMEOUT_SECONDS,
            allow_remote_target=allow_remote,
            in_scope=tuple(in_scope),
            out_of_scope=tuple(out_of_scope),
            max_rps=max_rps,
            session=recon_session,
            traffic_policy=traffic_policy if recon_session is None else None,
            seed_urls=seed_urls,
            prioritize_seeds=True,
            probe_reflections=False,
        )
    except Exception as exc:  # noqa: BLE001 - post-auth recon is advisory and must not fail the action.
        safe_error = (
            authentication.redact_text(str(exc)) if authentication is not None else str(exc)
        )
        for secret_val in transient_headers.values():
            if secret_val and secret_val in safe_error:
                safe_error = safe_error.replace(secret_val, "[REDACTED]")
        append_unique(state.facts, f"post-auth recon failed: {safe_error}", limit=80)
        return
    finally:
        if recon_session is not None and saved_default_headers is not None:
            recon_session.default_headers.clear()
            recon_session.default_headers.update(saved_default_headers)
        if authentication is not None and managed_session is not None:
            authentication.retire_probe_session(managed_session)

    if not targeted_only:
        state.surface[_POST_AUTH_RECON_EPOCH_KEY] = auth_epoch
    recon_payload: dict[str, object] = recon.to_json()
    recon_payload["post_auth"] = True
    recon_payload["auth_epoch"] = auth_epoch
    if action_id:
        recon_payload["action_id"] = action_id
    if session_mode:
        recon_payload["session_mode"] = session_mode
    if authentication is not None:
        recon_payload = _authenticated_mapping(authentication.redact(recon_payload))

    _merge_post_auth_recon_into_state(
        recon_payload,
        target_url=target_url,
        auth_epoch=auth_epoch,
        identity_alias=_probe_identity_alias(session_mode) if session_mode else "authenticated",
        state=state,
    )
    _record(audit, engagement_id, actor="agent", action="recon_completed", payload=recon_payload)
    workspace.record_event(kind="recon_completed", payload=recon_payload)


def _post_auth_page_priority_key(page: Mapping[str, object]) -> tuple[int, int]:
    status = page.get("status")
    url_path = _canonical_url_path(str(page.get("url") or ""))
    final_path = _canonical_url_path(str(page.get("final_url") or ""))
    redirected = bool(url_path and final_path and url_path != final_path)
    is_2xx = isinstance(status, int) and not isinstance(status, bool) and 200 <= status < 300
    is_gated_stub = status in {301, 302, 303, 307, 308, 401, 403} or redirected
    if is_2xx and not redirected:
        tier = 0
    elif is_2xx:
        tier = 1
    elif not is_gated_stub:
        tier = 2
    else:
        tier = 3
    richness = sum(
        len(page.get(k)) if isinstance(page.get(k), list) else 0
        for k in ("scripts", "forms", "request_templates", "links")
    )
    return (tier, -richness)


def _merge_post_auth_recon_into_state(  # noqa: C901, PLR0912
    recon_payload: Mapping[str, object],
    *,
    target_url: str,
    auth_epoch: int,
    identity_alias: str,
    state: AgentState,
) -> None:
    if not state.surface_graph.target_origin:
        state.surface_graph = SurfaceGraphState.for_target(target_url)

    before_endpoints = {
        str(item.get("url") or "")
        for item in (state.surface.get("endpoints") or [])
        if isinstance(item, Mapping) and str(item.get("url") or "")
    }
    prev_gated = _previously_gated_paths(state)

    pages_by_url: dict[str, dict[str, object]] = {}
    existing_pages = state.surface.get("pages")
    if isinstance(existing_pages, list):
        for page in existing_pages:
            if isinstance(page, Mapping):
                url = str(page.get("url") or page.get("final_url") or "").strip()
                if url:
                    pages_by_url[url] = dict(page)

    new_pages = recon_payload.get("pages")
    crawled_count = 0
    newly_unlocked_paths: list[str] = []
    if isinstance(new_pages, list):
        for page in new_pages:
            if not isinstance(page, Mapping):
                continue
            crawled_count += 1
            url = str(page.get("url") or page.get("final_url") or "").strip()
            if not url:
                continue
            existing = pages_by_url.get(url)
            if existing is None or _post_auth_page_is_richer(existing, page):
                pages_by_url[url] = dict(page)
            status = page.get("status")
            url_path = _canonical_url_path(url)
            final_path = _canonical_url_path(str(page.get("final_url") or url))
            if (
                isinstance(status, int)
                and not isinstance(status, bool)
                and 200 <= status < 300
                and url_path
                and final_path == url_path
                and not _is_login_path(url_path)
                and url_path in prev_gated
            ):
                newly_unlocked_paths.append(url_path)

    merged_pages = sorted(pages_by_url.values(), key=_post_auth_page_priority_key)
    rebuilt = surface_from_recon(
        target_url=target_url,
        description=str(state.surface.get("visible_description") or ""),
        recon_payload={
            "origin": str(recon_payload.get("origin") or state.surface.get("origin") or ""),
            "pages": merged_pages,
        },
    )

    updated = dict(state.surface)
    updated["pages"] = merged_pages[:64]
    updated["forms"] = _merge_surface_dict_list(
        state.surface.get("forms"),
        rebuilt.get("forms"),
        key_fn=lambda item: (str(item.get("method") or ""), str(item.get("action") or ""), str(item.get("id") or "")),
    )
    updated["parameters"] = _merge_surface_dict_list(
        state.surface.get("parameters"),
        rebuilt.get("parameters"),
        key_fn=lambda item: (str(item.get("name") or ""),),
    )
    updated["cookies"] = _merge_surface_dict_list(
        state.surface.get("cookies"),
        rebuilt.get("cookies"),
        key_fn=lambda item: (str(item.get("name") or ""),),
    )
    updated["endpoints"] = _merge_surface_dict_list(
        state.surface.get("endpoints"),
        rebuilt.get("endpoints"),
        key_fn=lambda item: (str(item.get("url") or ""),),
    )
    updated["request_templates"] = _merge_surface_dict_list(
        state.surface.get("request_templates"),
        rebuilt.get("request_templates"),
        key_fn=lambda item: (
            str(item.get("method") or "GET").upper(),
            str(item.get("url") or ""),
            str(item.get("selector") or ""),
        ),
    )
    updated["reflections"] = _merge_surface_dict_list(
        state.surface.get("reflections"),
        rebuilt.get("reflections"),
        key_fn=lambda item: (str(item.get("page") or ""), str(item.get("name") or "")),
    )
    existing_markers = _surface_string_list(state, "markers")
    rebuilt_markers = [str(m) for m in (rebuilt.get("markers") or []) if str(m)]
    updated["markers"] = sorted(set(existing_markers) | set(rebuilt_markers))[:64]

    existing_assets = _surface_string_list(state, "assets")
    new_assets = [str(a) for a in (recon_payload.get("assets") or []) if str(a)]
    merged_assets = sorted(set(existing_assets) | set(new_assets))[:128]
    if merged_assets:
        updated["assets"] = merged_assets

    rebuilt_counts = rebuilt.get("counts")
    existing_counts = updated.get("counts")
    merged_counts: dict[str, object] = (
        dict(existing_counts) if isinstance(existing_counts, Mapping) else {}
    )
    if isinstance(rebuilt_counts, Mapping):
        merged_counts.update(rebuilt_counts)
    updated["counts"] = merged_counts

    ingest_recon_surface(
        state.surface_graph,
        recon_payload,
        identity_alias=identity_alias,
    )
    state.surface = project_surface_graph(state.surface_graph, updated)
    for unlocked_path in newly_unlocked_paths:
        _record_unlocked_path(state, unlocked_path)

    after_endpoints = [
        str(item.get("url") or "")
        for item in (state.surface.get("endpoints") or [])
        if isinstance(item, Mapping) and str(item.get("url") or "")
    ]
    new_endpoint_urls = [url for url in after_endpoints if url not in before_endpoints]
    js_endpoints = [str(u) for u in (recon_payload.get("js_endpoints") or []) if str(u)]
    template_signals = [
        json.dumps(item, sort_keys=True)
        for item in (state.surface.get("request_templates") or [])
        if isinstance(item, Mapping) and item.get("url")
    ]
    param_names = [
        str(item.get("name") or "")
        for item in (state.surface.get("parameters") or [])
        if isinstance(item, Mapping) and str(item.get("name") or "")
    ]
    merge_signals(
        state,
        {
            "endpoints": after_endpoints[:40],
            "request_templates": template_signals[:40],
            "parameters": param_names[:40],
        },
    )
    append_unique(
        state.facts,
        (
            f"post-auth recon (epoch {auth_epoch}) crawled {crawled_count} page(s), "
            f"added {len(new_endpoint_urls)} endpoint(s) and {len(js_endpoints)} JS/API route(s)"
        ),
        limit=80,
    )


def _post_auth_page_is_richer(
    existing: Mapping[str, object],
    candidate: Mapping[str, object],
) -> bool:
    old_status = existing.get("status")
    new_status = candidate.get("status")
    old_redirected = _canonical_url_path(str(existing.get("url") or "")) != _canonical_url_path(
        str(existing.get("final_url") or "")
    )
    new_redirected = _canonical_url_path(str(candidate.get("url") or "")) != _canonical_url_path(
        str(candidate.get("final_url") or "")
    )
    if (old_status in {401, 403} or old_redirected) and (
        isinstance(new_status, int) and 200 <= new_status < 300 and not new_redirected
    ):
        return True
    old_score = sum(
        len(existing.get(k)) if isinstance(existing.get(k), list) else 0
        for k in ("scripts", "forms", "request_templates", "links")
    )
    new_score = sum(
        len(candidate.get(k)) if isinstance(candidate.get(k), list) else 0
        for k in ("scripts", "forms", "request_templates", "links")
    )
    return new_score >= old_score


def _merge_surface_dict_list(
    existing: object,
    incoming: object,
    *,
    key_fn: Callable[[Mapping[str, object]], tuple[str, ...]],
) -> list[dict[str, object]]:
    merged: dict[tuple[str, ...], dict[str, object]] = {}
    for source in (existing, incoming):
        if not isinstance(source, list):
            continue
        for item in source:
            if not isinstance(item, Mapping):
                continue
            key = key_fn(item)
            if not any(key):
                continue
            if key not in merged:
                merged[key] = dict(item)
            else:
                # Merge list fields additively when updating an existing record.
                current = merged[key]
                for field_name, field_val in item.items():
                    if isinstance(field_val, list) and isinstance(current.get(field_name), list):
                        if all(isinstance(x, str) for x in field_val) and all(
                            isinstance(x, str) for x in current[field_name]
                        ):
                            current[field_name] = sorted(set(current[field_name]) | set(field_val))
                    elif field_name not in current or not current[field_name]:
                        current[field_name] = field_val
    return list(merged.values())[:256]
