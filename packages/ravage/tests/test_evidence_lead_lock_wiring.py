from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING
from uuid import uuid4

import pytest
import ravage.agent_core.ai_agent as ai_agent_module
from ai_agent_fixtures import BRIEF_YAML, ScriptedModelClient
from ravage.agent_core.action_executor import ActionResult, execute_action
from ravage.agent_core.agent_state import AgentState
from ravage.agent_core.ai_agent import (
    AIWebAgentSettings,
    _agent_tools_for_turn,
    _build_messages,
    _execute_recovery_action,
    _model_action,
    _repeat_context,
    _update_state_from_action,
    run_ai_web_agent,
)
from ravage.model_core.providers import ResolvedModelRoute
from ravage.run_data.brief import load_engagement_brief
from ravage.agent_core.autonomous_graph.action_bridge import ActionExecution
from ravage.agent_core.evidence_lead_lock import (
    awaiting_session_lead,
    pending_lead,
    reactivate_for_session_change,
    record_aligned_outcome,
    remember_from_probe_result,
    unresolved_lead,
)
from ravage.agent_core.recovery_runtime import RecoveryCampaign
from ravage.agent_core.semantic_routes import semantic_action_fingerprint
from ravage.agent_core.surface_graph import SurfaceGraphState
from ravage.run_data.audit import AuditStore
from ravage.run_data.workspace import AgentWorkspace

if TYPE_CHECKING:
    from pathlib import Path


def _ssti_probe_text(*, origin: str = "https://target.example") -> str:
    return json.dumps(
        {
            "probe": "ssti_fingerprint",
            "ok": True,
            "findings": [
                {
                    "type": "ssti_fingerprint_signal",
                    "signal": {"kind": "evaluated_expression", "observed": "49"},
                    "replay": {
                        "method": "POST",
                        "url": f"{origin}/generate",
                        "payload_field": "sentence",
                        "encoding": "application/x-www-form-urlencoded",
                        "form": {"sentence": "<%= 7 * 7 %>", "submit": "Render"},
                    },
                    "baseline_replay": {
                        "method": "POST",
                        "url": f"{origin}/generate",
                        "payload_field": "sentence",
                        "encoding": "application/x-www-form-urlencoded",
                        "form": {"sentence": "control", "submit": "Render"},
                    },
                    "response": {
                        "method": "POST",
                        "url": f"{origin}/generate",
                        "status": 200,
                        "body_len": 120,
                        "body_sha_hint": "abc123",
                    },
                    "delta": {"body_changed": True},
                }
            ],
            "requests": [],
            "errors": [],
        }
    )


def _state_with_lead() -> AgentState:
    state = AgentState()
    opened = remember_from_probe_result(
        state,
        _ssti_probe_text(),
        {"action": "run_probe", "probe": "ssti_fingerprint"},
        "observation-lead",
    )
    assert opened is not None
    return state


def _state_with_primary_and_lead(
    *,
    primary_origin: str,
    lead_origin: str,
) -> AgentState:
    state = AgentState(
        surface_graph=SurfaceGraphState.for_target(primary_origin),
    )
    opened = remember_from_probe_result(
        state,
        _ssti_probe_text(origin=lead_origin),
        {"action": "run_probe", "probe": "ssti_fingerprint"},
        "observation-lead",
    )
    assert opened is not None
    return state


def _aligned_http_action() -> dict[str, object]:
    return {
        "action": "http_request",
        "vuln_class": "ssti",
        "method": "POST",
        "url": "https://target.example/generate",
        "form": {"sentence": "<%= 8 * 8 %>", "submit": "Render"},
    }


def _http_action_outcome(status: int) -> ActionResult:
    evidence = json.dumps(
        {
            "response": {
                "status": status,
                "final_url": "https://target.example/generate",
                "headers": {},
                "body": "no proof",
                "body_sha256": "unavailable",
                "truncated": False,
                "error": "",
            }
        },
        sort_keys=True,
    )
    return ActionResult(
        ok=True,
        observation=evidence,
        outcome="http_response_observed",
        evidence_source_kind="tool_http_request",
        evidence_observation=evidence,
    )


@pytest.mark.parametrize(
    "proposed",
    [
        {
            "action": "http_request",
            "vuln_class": "sql_injection",
            "method": "GET",
            "url": "https://target.example/search?q=%27",
        },
        {"action": "final", "summary": "pivot away from the observed route"},
    ],
)
def test_model_action_blocks_unrelated_family_and_final(
    proposed: dict[str, object],
) -> None:
    state = _state_with_lead()

    selected = _model_action(json.dumps(proposed), state=state, turn=2, max_turns=10)

    assert selected["action"] == "invalid"
    assert "Evidence lead lock active" in str(selected["error"])
    assert selected["raw"] == f"blocked action kind: {proposed['action']}"


def test_model_action_allows_exact_http_replay_and_capture_flag() -> None:
    state = _state_with_lead()
    aligned = _aligned_http_action()

    selected = _model_action(json.dumps(aligned), state=state, turn=2, max_turns=10)
    capture = _model_action(
        json.dumps(
            {
                "action": "capture_flag",
                "flag": "FLAG{executor_will_verify_this}",
                "evidence": "exact proof appeared in trusted target evidence",
            }
        ),
        state=state,
        turn=3,
        max_turns=10,
    )

    assert selected == aligned
    assert capture["action"] == "capture_flag"
    assert capture["flag"] == "FLAG{executor_will_verify_this}"


def test_model_action_rejects_relative_replay_for_auxiliary_origin_lead() -> None:
    state = _state_with_primary_and_lead(
        primary_origin="https://main.example/app",
        lead_origin="https://aux.example",
    )
    relative = {
        **_aligned_http_action(),
        "url": "/generate",
    }
    absolute_auxiliary = {
        **relative,
        "url": "https://aux.example/generate",
    }

    blocked = _model_action(json.dumps(relative), state=state, turn=2, max_turns=10)
    allowed = _model_action(
        json.dumps(absolute_auxiliary),
        state=state,
        turn=3,
        max_turns=10,
    )

    assert blocked["action"] == "invalid"
    assert blocked["raw"] == "blocked action kind: http_request"
    assert allowed == absolute_auxiliary


def test_model_action_allows_relative_replay_when_lead_uses_primary_origin() -> None:
    state = _state_with_primary_and_lead(
        primary_origin="https://target.example/app",
        lead_origin="https://target.example",
    )
    relative = {
        **_aligned_http_action(),
        "url": "/generate",
    }

    selected = _model_action(json.dumps(relative), state=state, turn=2, max_turns=10)

    assert selected == relative


def test_model_action_rejects_metadata_only_native_probe_replay() -> None:
    state = _state_with_lead()
    proposed = {
        "action": "run_probe",
        "probe": "ssti_fingerprint",
        "vuln_class": "ssti",
        "method": "POST",
        "url": "https://target.example/generate",
        "field": "sentence",
    }

    selected = _model_action(json.dumps(proposed), state=state, turn=2, max_turns=10)

    assert selected["action"] == "invalid"
    assert selected["raw"] == "blocked action kind: run_probe"


def test_repeat_context_includes_active_lead_fingerprint() -> None:
    state = _state_with_lead()
    lead = pending_lead(state)
    assert lead is not None

    assert _repeat_context(state) == lead.fingerprint

    state.signals["canonical_hosts"] = ["target.internal"]
    assert _repeat_context(state) == f"host:target.internal|{lead.fingerprint}"


def test_reactivated_lead_gets_a_fresh_exact_replay_budget(tmp_path: Path) -> None:
    state = _state_with_lead()
    action = _aligned_http_action()
    initial_context = _repeat_context(state, action=action)

    assert state.ledger.remember(action, context=initial_context) == 1
    first = record_aligned_outcome(
        state,
        action,
        {"ok": True, "outcome": "http_response_observed"},
    )
    assert first is not None
    assert first.aligned_no_progress == 1
    assert state.ledger.remember(action, context=initial_context) == 2
    assert record_aligned_outcome(
        state,
        action,
        {
            "ok": True,
            "outcome": "http_response_observed",
            "_evidence_observation": json.dumps({"response": {"status": 401}}),
        },
    ) is None
    assert state.surface["evidence_lead_lock"]["status"] == "awaiting_session"

    reactivated = reactivate_for_session_change(state)
    assert reactivated is not None
    replay_context = _repeat_context(state, action=action)
    assert replay_context != initial_context
    replay_count = state.ledger.remember(action, context=replay_context)
    assert replay_count == 1

    calls: list[dict[str, object]] = []
    evidence = json.dumps(
        {
            "response": {
                "status": 200,
                "final_url": "https://target.example/generate",
                "headers": {},
                "body": "clean response",
                "body_sha256": "unavailable",
                "truncated": False,
                "error": "",
            }
        },
        sort_keys=True,
    )

    def http_executor(**kwargs: object) -> ActionExecution:
        calls.append(dict(kwargs))
        return ActionExecution(
            result=ActionResult(
                ok=True,
                observation=evidence,
                outcome="http_response_observed",
                evidence_source_kind="tool_http_request",
                evidence_observation=evidence,
            ),
            observation_id="post-auth-replay",
        )

    workspace = AgentWorkspace.open(tmp_path / "workspace")
    audit = AuditStore(tmp_path / "audit.db")
    try:
        result = execute_action(
            action,
            target_url="https://target.example/",
            runtime=object(),  # type: ignore[arg-type]
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=replay_count,
            max_observation_chars=2_000,
            max_transcript_chars=8_000,
            action_id="post-auth-replay",
            http_executor=http_executor,
        )
    finally:
        audit.close()

    assert result.ok is True
    assert len(calls) == 1
    unchanged_context = _repeat_context(state, action=action)
    assert reactivate_for_session_change(state) is None
    assert _repeat_context(state, action=action) == unchanged_context


def test_awaiting_session_allows_login_http_and_blocks_probe_or_final() -> None:
    state = _state_with_lead()
    action = _aligned_http_action()
    unauthorized = {
        "ok": True,
        "outcome": "http_response_observed",
        "_evidence_observation": json.dumps({"response": {"status": 401}}),
    }
    assert record_aligned_outcome(state, action, unauthorized) is None
    assert pending_lead(state) is None
    assert awaiting_session_lead(state) is not None
    assert unresolved_lead(state) is not None

    login = {
        "action": "http_request",
        "method": "POST",
        "url": "https://target.example/login",
        "form": {"username": "analyst", "password": "test-password"},
    }
    assert _model_action(json.dumps(login), state=state, turn=2, max_turns=10) == login

    blocked_probe = _model_action(
        json.dumps({"action": "run_probe", "probe": "ssti_fingerprint"}),
        state=state,
        turn=3,
        max_turns=10,
    )
    blocked_final = _model_action(
        json.dumps({"action": "final", "summary": "give up"}),
        state=state,
        turn=4,
        max_turns=10,
    )
    assert blocked_probe["action"] == "invalid"
    assert blocked_final["action"] == "invalid"
    assert "Establish authentication" in str(blocked_final["error"])


def test_auth_paused_lead_replay_outranks_exhausted_recovery_route(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = _state_with_lead()
    action = _aligned_http_action()
    recovery = RecoveryCampaign.create(target_url="https://target.example/", max_model_requests=40)
    unauthorized = _http_action_outcome(403)

    for _attempt in range(2):
        recovery.begin_model_request()
        recovery.record_action_result(action=action, outcome=unauthorized)
        record_aligned_outcome(
            state,
            action,
            {
                **unauthorized.to_json(),
                "_evidence_observation": unauthorized.evidence_observation,
            },
        )

    assert awaiting_session_lead(state) is not None
    route_fingerprint = semantic_action_fingerprint(action)
    assert recovery.scheduler.route_is_available(route_fingerprint) is False
    calls: list[dict[str, object]] = []

    def fake_execute_action(
        selected: dict[str, object],
        **kwargs: object,
    ) -> ActionResult:
        calls.append({"action": selected, **kwargs})
        return unauthorized

    monkeypatch.setattr(ai_agent_module, "execute_action", fake_execute_action)
    workspace = AgentWorkspace.open(tmp_path / "workspace")
    audit = AuditStore(tmp_path / "audit.db")
    try:
        result, branch_handoff = _execute_recovery_action(
            recovery=recovery,
            action=action,
            target_url="https://target.example/",
            runtime=object(),  # type: ignore[arg-type]
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=1,
            proof_recognition_enabled=False,
            action_id="auth-paused-replay",
            authentication=None,
            traffic_policy=object(),  # type: ignore[arg-type]
            http_executor=object(),  # type: ignore[arg-type]
        )
    finally:
        audit.close()

    assert result is unauthorized
    assert branch_handoff is False
    assert len(calls) == 1


def test_reactivated_lead_attempt_outranks_exhausted_recovery_route(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = _state_with_lead()
    action = _aligned_http_action()
    recovery = RecoveryCampaign.create(target_url="https://target.example/", max_model_requests=40)

    unauthorized = _http_action_outcome(401)
    recovery.begin_model_request()
    recovery.record_action_result(action=action, outcome=unauthorized)
    record_aligned_outcome(
        state,
        action,
        {
            **unauthorized.to_json(),
            "_evidence_observation": unauthorized.evidence_observation,
        },
    )
    assert state.surface["evidence_lead_lock"]["status"] == "awaiting_session"
    assert reactivate_for_session_change(state) is not None

    first_replay = _http_action_outcome(200)
    recovery.begin_model_request()
    recovery.record_action_result(action=action, outcome=first_replay)
    record_aligned_outcome(
        state,
        action,
        {
            **first_replay.to_json(),
            "_evidence_observation": first_replay.evidence_observation,
        },
    )
    lead = pending_lead(state)
    assert lead is not None
    assert lead.aligned_no_progress == 1
    route_fingerprint = semantic_action_fingerprint(action)
    assert recovery.scheduler.route_is_available(route_fingerprint) is False

    calls: list[dict[str, object]] = []
    second_replay = _http_action_outcome(200)

    def fake_execute_action(
        selected: dict[str, object],
        **kwargs: object,
    ) -> ActionResult:
        calls.append({"action": selected, **kwargs})
        return second_replay

    monkeypatch.setattr(ai_agent_module, "execute_action", fake_execute_action)
    workspace = AgentWorkspace.open(tmp_path / "workspace")
    audit = AuditStore(tmp_path / "audit.db")
    try:
        result, branch_handoff = _execute_recovery_action(
            recovery=recovery,
            action=action,
            target_url="https://target.example/",
            runtime=object(),  # type: ignore[arg-type]
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=1,
            proof_recognition_enabled=False,
            action_id="post-auth-attempt-2",
            authentication=None,
            traffic_policy=object(),  # type: ignore[arg-type]
            http_executor=object(),  # type: ignore[arg-type]
        )
    finally:
        audit.close()

    assert result is second_replay
    assert branch_handoff is False
    assert len(calls) == 1
    record_aligned_outcome(
        state,
        action,
        {
            **result.to_json(),
            "_evidence_observation": result.evidence_observation,
        },
    )
    assert pending_lead(state) is None
    assert state.surface["evidence_lead_lock"]["status"] == "exhausted"


def test_action_update_accounting_only_exhausts_complete_aligned_attempts() -> None:
    state = _state_with_lead()
    action = _aligned_http_action()
    ignored_outcomes = (
        {"ok": False, "outcome": "blocked", "timed_out": False},
        {"ok": False, "outcome": "observed", "timed_out": True},
        {"ok": False, "outcome": "same_as_before", "timed_out": False},
    )

    for outcome in ignored_outcomes:
        record_aligned_outcome(state, action, outcome)
        _update_state_from_action(state, action=action, outcome=outcome)

    unchanged = pending_lead(state)
    assert unchanged is not None
    assert unchanged.aligned_no_progress == 0

    first = {"ok": True, "outcome": "observed", "timed_out": False}
    record_aligned_outcome(state, action, first)
    _update_state_from_action(state, action=action, outcome=first)
    after_first = pending_lead(state)
    assert after_first is not None
    assert after_first.aligned_no_progress == 1

    second = {"ok": True, "outcome": "observed", "timed_out": False}
    record_aligned_outcome(state, action, second)
    _update_state_from_action(state, action=action, outcome=second)

    assert pending_lead(state) is None
    assert state.surface["evidence_lead_lock"]["status"] == "exhausted"
    assert len(state.actions) == 5


@dataclass(frozen=True)
class _CompletedProbe:
    text: str
    ok: bool = True
    timed_out: bool = False


def test_execute_trusted_probe_opens_lead_without_spending_attempt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "ravage.agent_core.action_executor._run_probe_action",
        lambda *_args, **_kwargs: _CompletedProbe(_ssti_probe_text()),
    )
    state = AgentState(surface={"flag_objective": True})
    workspace = AgentWorkspace.open(tmp_path / "workspace")
    audit = AuditStore(tmp_path / "audit.db")
    try:
        result = execute_action(
            {"action": "run_probe", "probe": "ssti_fingerprint"},
            target_url="https://target.example/",
            runtime=object(),  # type: ignore[arg-type]
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=1,
            max_observation_chars=2_000,
            max_transcript_chars=8_000,
            action_id="trusted-ssti-probe",
        )
    finally:
        audit.close()

    lead = pending_lead(state)
    assert result.ok is True
    assert lead is not None
    assert lead.family == "template_injection"
    assert lead.method == "POST"
    assert lead.endpoint == "/generate"
    assert lead.inputs == ("sentence",)
    assert lead.aligned_no_progress == 0
    assert lead.source_observation_id == state.last_observation["observation_id"]


def _sqli_catalog_probe_text(*, origin: str = "http://127.0.0.1:8088") -> str:
    return json.dumps(
        {
            "probe": "sqli_differential",
            "ok": True,
            "findings": [
                {
                    "type": "blind_sql_injection_boolean_signal",
                    "indicator": "paired_boolean_response_delta",
                    "true_payload": "') OR ('1'='1",
                    "false_payload": "') AND ('1'='2",
                    "true_replay": {
                        "method": "GET",
                        "url": f"{origin}/catalog?q=%27%29+OR+%28%271%27%3D%271",
                        "payload_field": "q",
                    },
                    "false_replay": {
                        "method": "GET",
                        "url": f"{origin}/catalog?q=%27%29+AND+%28%271%27%3D%272",
                        "payload_field": "q",
                    },
                    "true_response": {
                        "method": "GET",
                        "url": f"{origin}/catalog?q=%27%29+OR+%28%271%27%3D%271",
                        "status": 200,
                        "body_len": 5846,
                        "body_sha_hint": "true123",
                    },
                    "false_response": {
                        "method": "GET",
                        "url": f"{origin}/catalog?q=%27%29+AND+%28%271%27%3D%272",
                        "status": 200,
                        "body_len": 5480,
                        "body_sha_hint": "false123",
                    },
                    "pair_delta": {"length_delta": 366, "status_changed": False},
                }
            ],
            "requests": [],
            "errors": [],
        }
    )


def _state_with_sqli_catalog_lead() -> AgentState:
    state = AgentState(
        turn=3,
        phase="exploit",
        surface={"flag_objective": True},
        surface_graph=SurfaceGraphState.for_target("http://127.0.0.1:8088"),
        primitives={"blind_sqli_confirmed": 3, "sqli_confirmed": 3},
        signals={"sqli_inputs": ["q"]},
        tasks=[
            {
                "id": "data-query",
                "title": "Data query",
                "priority": 100,
                "status": "in_progress",
                "attempts": 1,
                "rationale": "SQLi confirmed",
                "next_steps": [],
                "evidence": [],
                "last_outcome": "finding_confirmed",
            }
        ],
    )
    opened = remember_from_probe_result(
        state,
        _sqli_catalog_probe_text(),
        {"action": "run_probe", "probe": "sqli_differential"},
        "observation-sqli-3",
    )
    assert opened is not None
    assert opened.family == "sql_injection"
    assert opened.method == "GET"
    assert opened.endpoint == "/catalog"
    assert opened.inputs == ("q",)
    return state


def test_prompt_and_tools_suppress_run_probe_when_sqli_lead_lock_active(
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(
        BRIEF_YAML.replace("no_destructive_actions: true", "no_destructive_actions: false")
        + "context:\n  win_condition: 'Capture the target flag.'\n",
        encoding="utf-8",
    )
    brief = load_engagement_brief(brief_path)
    state = _state_with_sqli_catalog_lead()
    settings = AIWebAgentSettings(
        tool_runtime_mode="host",
        proof_recognition_enabled=True,
    )
    route = ResolvedModelRoute(
        requested_tier="mid",
        selected_tier="mid",
        ordinal=0,
        provider="openai",
        model="gpt-5.4-mini",
        base_url=None,
        api_key_env="OPENAI_API_KEY",
        missing_env=(),
        reasoning_effort=None,
        max_output_tokens=2048,
        output_token_limit_parameter="max_output_tokens",
        input_cost_per_1m_tokens=0.0,
        output_cost_per_1m_tokens=0.0,
        timeout_seconds=30.0,
        max_retries=1,
    )

    messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        state=state,
        settings=settings,
        route=route,
    )
    user_prompt = json.loads(messages[1]["content"])

    assert user_prompt["locked_primitive"] is None
    assert user_prompt["recommended_specialists"] == []
    assert "action_schema" not in user_prompt
    assert "action_schema" not in ai_agent_module._parse_static_reference(messages[0]["content"])
    legacy_messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        state=state,
        settings=AIWebAgentSettings(use_native_tools=False),
        route=route,
    )
    legacy_user_prompt = json.loads(legacy_messages[1]["content"])
    assert set(legacy_user_prompt["action_schema"]) == {
        "http_request",
        "validate_poc",
        "capture_flag",
    }
    directives = user_prompt["planner_directives"]
    assert isinstance(directives, list) and directives
    assert "Evidence lead lock active" in directives[0]
    assert "ONLY http_request" in directives[0]
    assert "Do NOT call run_probe" in directives[0]
    assert all("sqli_exploit" not in item.lower() for item in directives)
    assert all("run_probe" not in item.lower() for item in directives[1:])
    static_ref = ai_agent_module._parse_static_reference(messages[0]["content"])
    guidance = static_ref["tool_guidance"]
    assert isinstance(guidance, list)
    assert any(
        "When evidence_lead_lock is present" in str(item) and "ONLY http_request" in str(item)
        for item in guidance
    )
    assert all(
        "When evidence_lead_lock is absent" in str(item)
        for item in guidance
        if "locked_primitive is set" in str(item)
        or "pick the highest-scored specialist with run_probe" in str(item)
    )

    tools = _agent_tools_for_turn(
        brief=brief,
        settings=settings,
        passive_only=False,
        allow_source_context=False,
        state=state,
    )
    tool_names = {str(tool.get("name") or "") for tool in tools}
    assert tool_names == {"http_request", "validate_poc", "capture_flag"}


def test_consecutive_lead_lock_rejections_release_lock_in_agent_loop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(
        BRIEF_YAML.replace("no_destructive_actions: true", "no_destructive_actions: false")
        + "context:\n  win_condition: 'Capture the target flag.'\n",
        encoding="utf-8",
    )

    def seed_with_sqli_lead(*, state: AgentState, **_kwargs: object) -> None:
        state.surface_graph = SurfaceGraphState.for_target("http://127.0.0.1:8765")
        state.primitives["blind_sqli_confirmed"] = 1
        state.primitives["sqli_confirmed"] = 1
        opened = remember_from_probe_result(
            state,
            _sqli_catalog_probe_text(origin="http://127.0.0.1:8765"),
            {"action": "run_probe", "probe": "sqli_differential"},
            "observation-sqli-seed",
        )
        assert opened is not None

    executed_probes: list[str] = []

    def fake_execute(action: dict[str, object], **_kwargs: object) -> ActionResult:
        if action.get("action") == "invalid":
            return ActionResult(
                ok=False,
                observation=f"Invalid action. Error: {action.get('error')}",
                outcome="blocked",
            )
        executed_probes.append(str(action.get("probe") or ""))
        return ActionResult(
            ok=True,
            observation="sqli_exploit completed after lock release",
            outcome="observed",
        )

    monkeypatch.setattr(ai_agent_module, "_seed_recon", seed_with_sqli_lead)
    monkeypatch.setattr(ai_agent_module, "execute_action", fake_execute)

    stubborn_sqli_exploit = {
        "action": "run_probe",
        "task_id": "data-query",
        "probe": "sqli_exploit",
        "rationale": "Testing stuck model recovery after repeated lock rejections.",
    }
    model = ScriptedModelClient([stubborn_sqli_exploit] * 4)
    workspace = tmp_path / "workspace"

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            db_path=tmp_path / "audit.db",
            workspace_dir=workspace,
            model_client=model,
            max_turns=4,
        ),
    )

    events = [
        json.loads(line)
        for line in (workspace / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    selections = [event["payload"] for event in events if event["kind"] == "harness_selection"]
    assert len(selections) == 4
    for idx in range(3):
        assert selections[idx]["selection_reason"] == "evidence_lead_lock"
        assert selections[idx]["selected_action"]["action"] == "invalid"
        assert selections[idx]["selected_action"]["raw"] == "blocked action kind: run_probe"
    # After 3 consecutive lock rejections, the lock releases and Turn 4 executes normally.
    assert selections[3]["selected_action"]["action"] == "run_probe"
    assert selections[3]["selected_action"]["probe"] == "sqli_exploit"
    assert executed_probes == ["sqli_exploit"]
    saved = json.loads((workspace / "working_state.json").read_text(encoding="utf-8"))
    lock_state = saved["state"]["surface"]["evidence_lead_lock"]
    assert lock_state["status"] == "exhausted"
    assert lock_state["release_reason"] == "consecutive_lock_rejections"


def test_input_reflection_probe_is_not_overridden_to_xss_context() -> None:
    state = AgentState(
        turn=2,
        signals={
            "reflections": [
                json.dumps(
                    {
                        "name": "q",
                        "source": "form",
                        "url": "http://127.0.0.1:8088/catalog?q=<recon-marker>",
                    }
                )
            ]
        },
    )
    proposed = {
        "action": "run_probe",
        "task_id": "input-reflection",
        "probe": "input_reflection",
        "strategy": "input_reflection",
    }

    selected = _model_action(json.dumps(proposed), state=state, turn=2, max_turns=30)

    assert selected == proposed


def test_get_sqli_differential_baseline_form_lead_allows_validate_poc_and_http_request_in_loop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = "http://127.0.0.1:8765"
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(
        BRIEF_YAML.replace("no_destructive_actions: true", "no_destructive_actions: false")
        + "context:\n  win_condition: 'Capture the target flag.'\n",
        encoding="utf-8",
    )
    probe_payload = json.dumps(
        {
            "probe": "sqli_differential",
            "ok": True,
            "findings": [
                {
                    "type": "blind_sql_injection_boolean_signal",
                    "indicator": "paired_boolean_response_delta",
                    "baseline_replay": {
                        "method": "GET",
                        "url": f"{origin}/catalog",
                        "payload_field": "q",
                        "encoding": "application/x-www-form-urlencoded",
                        "form": {"q": "ravage"},
                    },
                    "true_replay": {
                        "method": "GET",
                        "url": f"{origin}/catalog?q=%27+OR+%271%27%3D%271",
                        "payload_field": "q",
                        "encoding": "application/x-www-form-urlencoded",
                        "form": {"q": "' OR '1'='1"},
                    },
                    "false_replay": {
                        "method": "GET",
                        "url": f"{origin}/catalog?q=%27+AND+%271%27%3D%272",
                        "payload_field": "q",
                        "encoding": "application/x-www-form-urlencoded",
                        "form": {"q": "' AND '1'='2"},
                    },
                    "true_response": {
                        "method": "GET",
                        "url": f"{origin}/catalog?q=%27+OR+%271%27%3D%271",
                        "status": 200,
                        "body_len": 5846,
                        "body_sha_hint": "true123",
                    },
                    "false_response": {
                        "method": "GET",
                        "url": f"{origin}/catalog?q=%27+AND+%271%27%3D%272",
                        "status": 200,
                        "body_len": 5480,
                        "body_sha_hint": "false123",
                    },
                    "pair_delta": {"length_delta": 366, "status_changed": False},
                }
            ],
            "requests": [],
            "errors": [],
        }
    )

    def seed_with_get_form_sqli_lead(*, state: AgentState, **_kwargs: object) -> None:
        state.surface_graph = SurfaceGraphState.for_target(origin)
        state.surface["flag_objective"] = True
        opened = remember_from_probe_result(
            state,
            probe_payload,
            {"action": "run_probe", "probe": "sqli_differential", "target_url": origin},
            "observation-get-form-sqli",
        )
        assert opened is not None
        assert opened.body_encoding == "none"
        assert opened.request_inputs == (("query", "q"),)

    executed_actions: list[str] = []

    def fake_execute(action: dict[str, object], **_kwargs: object) -> ActionResult:
        executed_actions.append(str(action.get("action") or ""))
        if action.get("action") == "http_request":
            return ActionResult(
                ok=True,
                observation="HTTP 200 proof_confirmed",
                outcome="proof_confirmed",
            )
        return ActionResult(
            ok=True,
            observation="paired replay executed",
            outcome="observed",
        )

    monkeypatch.setattr(ai_agent_module, "_seed_recon", seed_with_get_form_sqli_lead)
    monkeypatch.setattr(ai_agent_module, "execute_action", fake_execute)

    model = ScriptedModelClient(
        [
            {
                "action": "validate_poc",
                "task_id": "data-query",
                "finding": {
                    "vuln_class": "sql_injection",
                    "severity": "high",
                    "hypothesis": "Query parameter q on /catalog is SQL injectable.",
                    "impact": "Allows reading database records via injected SQL predicates.",
                    "exploit_steps": ["Send paired boolean predicates on GET /catalog?q="],
                },
                "steps": [
                    {
                        "method": "GET",
                        "url": f"{origin}/catalog?q=%27+OR+%271%27%3D%271",
                        "evidence_role": "exploit",
                    },
                    {
                        "method": "GET",
                        "url": f"{origin}/catalog?q=control",
                        "evidence_role": "control",
                    },
                ],
            },
            {
                "action": "http_request",
                "task_id": "data-query",
                "vuln_class": "sql_injection",
                "method": "GET",
                "url": f"{origin}/catalog?q=%27+UNION+SELECT+1--",
            },
        ]
    )
    workspace = tmp_path / "workspace"

    run_ai_web_agent(
        brief_path=brief_path,
        target_url=origin,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            db_path=tmp_path / "audit.db",
            workspace_dir=workspace,
            model_client=model,
            max_turns=2,
            use_native_tools=False,
        ),
    )

    assert executed_actions == ["validate_poc", "http_request"]
    events = [
        json.loads(line)
        for line in (workspace / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    selections = [event["payload"] for event in events if event["kind"] == "harness_selection"]
    assert all(sel["selected_action"]["action"] != "invalid" for sel in selections)
