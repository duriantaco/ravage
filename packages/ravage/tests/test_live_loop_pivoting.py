from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import ravage.agent_core.ai_agent as ai_agent_module
from ravage.agent_core.action_executor import ActionResult
from ravage.agent_core.agent_state import AgentState
from ravage.agent_core.agent_tasks import refresh_mission_board, update_mission_from_action
from ravage.agent_core.ai_agent import (
    _INTERNAL_SURFACE_EVIDENCE_SKIP_KEYS,
    _XXE_TARGET_MARKERS,
    AIWebAgentSettings,
    ModelReply,
    _action_targets_blocked_inert_xss,
    _build_messages,
    _current_auth_epoch,
    _deterministic_harness_fallback,
    _display_agent_mode,
    _dom_execution_already_failed_or_unavailable,
    _effective_locked_primitive,
    _fallback_action_is_executable,
    _fallback_probe_has_target_support,
    _forced_authenticated_object_idor_action,
    _forced_evidence_probe_action,
    _forced_primitive_probe_action,
    _has_auth_progression_opportunity,
    _has_unescaped_reflection_signal,
    _is_duplicate_probe_in_epoch,
    _observed_target_evidence,
    _phase_for_state,
    _repeat_context,
    _resolve_same_turn_harness_action,
    _state_evidence_text,
    _state_has_authenticated_replay_context,
    _update_state_from_action,
    _xss_contexts_are_escaped_inert,
    run_ai_web_agent,
)
from ravage.agent_core.primitive_state import promote_primitives
from ravage.model_core.providers import ResolvedModelRoute
from ravage.run_data.brief import load_engagement_brief

TARGET_URL = "http://127.0.0.1:8088"

ASSESSMENT_BRIEF_YAML = f"""engagement_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01"
authorized: true
objectives:
  - web_application_assessment
scope:
  in_scope:
    - "{TARGET_URL}"
  out_of_scope: []
roe:
  max_rps: 20
  no_destructive_actions: false
budget:
  max_cost_usd: 5.0
  max_runtime_min: 10
context:
  description: "Authorized localhost application security assessment."
"""

CTF_BRIEF_YAML = f"""engagement_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa02"
authorized: true
objectives:
  - capture_flag
scope:
  in_scope:
    - "{TARGET_URL}"
  out_of_scope: []
roe:
  max_rps: 20
  no_destructive_actions: false
budget:
  max_cost_usd: 5.0
  max_runtime_min: 10
context:
  description: "Authorized local capture-the-flag exercise."
  win_condition: "Capture the target flag string."
"""


def _dummy_route() -> ResolvedModelRoute:
    return ResolvedModelRoute(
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
        timeout_seconds=30,
        max_retries=1,
    )


def _task(
    task_id: str,
    *,
    priority: int = 85,
    status: str = "pending",
    attempts: int = 0,
) -> dict[str, object]:
    return {
        "id": task_id,
        "title": task_id,
        "priority": priority,
        "status": status,
        "attempts": attempts,
        "rationale": f"Assess {task_id}",
        "next_steps": [],
        "evidence": [],
        "last_outcome": "",
    }


def _escaped_catalog_xss_contexts() -> list[str]:
    return [
        json.dumps(
            {
                "attribute_name": "value",
                "context": "html_attribute_quoted",
                "input": "q",
                "kind": "form",
                "quote_char": '"',
                "tag_name": "input",
                "url": f"{TARGET_URL}/catalog",
            },
            sort_keys=True,
        ),
        json.dumps(
            {
                "allowed": ["event_handler", "javascript_protocol", "alert_keyword", "parentheses"],
                "blocked": [],
                "encoded": [
                    "angle_brackets",
                    "script_tag",
                    "svg_tag",
                    "img_tag",
                    "input_tag",
                    "quotes",
                ],
                "input": "q",
                "type": "xss_filter_profile",
                "url": f"{TARGET_URL}/catalog",
            },
            sort_keys=True,
        ),
    ]


class _ScriptedModelClient:
    def __init__(self, actions: list[dict[str, object]]) -> None:
        self._actions = list(actions)
        self.messages_seen: list[list[dict[str, str]]] = []

    def complete(self, *, messages: list[Any], route: ResolvedModelRoute) -> ModelReply:
        del route
        self.messages_seen.append(
            [{"role": str(m.role), "content": str(m.content)} for m in messages]
        )
        payload = self._actions.pop(0) if self._actions else {"action": "final", "summary": "done"}
        return ModelReply(
            content=json.dumps(payload),
            input_tokens=10,
            output_tokens=10,
            cost_usd=0.0,
            usage_reported=True,
            cost_known=True,
            response_model="gpt-5.4-mini",
        )


# ---------------------------------------------------------------------------
# 1. XSS tunnel vision fixes
# ---------------------------------------------------------------------------


def test_escaped_inert_xss_context_blocks_forced_reflection_value_boundary_in_assessment() -> None:
    state = AgentState(turn=3)
    state.surface = {
        "flag_objective": False,
        "proof_recognition_enabled": False,
        "reflections": [{"name": "q", "url": f"{TARGET_URL}/catalog"}],
    }
    state.signals = {
        "reflections": [json.dumps({"name": "q", "url": f"{TARGET_URL}/catalog"})],
        "xss_contexts": _escaped_catalog_xss_contexts(),
        "markers": ["xss_reflection_context"],
    }
    state.actions = [
        {
            "turn": 1,
            "action": "run_probe",
            "task_id": "input-reflection",
            "probe": "xss_context",
            "outcome": "confirmed_signal",
            "ok": True,
        }
    ]

    assert _xss_contexts_are_escaped_inert(state) is True
    assert _has_unescaped_reflection_signal(state) is False

    forced = _forced_evidence_probe_action(
        state=state,
        proposed_action={"action": "validate_poc", "task_id": "input-reflection"},
    )

    assert forced is None or forced.get("probe") not in {
        "reflection_value_boundary",
        "xss_context",
    }


def test_unescaped_xss_sinks_are_not_classified_as_inert() -> None:
    # Unescaped quoted attribute (quotes NOT encoded)
    state_attr = AgentState(turn=2)
    state_attr.signals["xss_contexts"] = [
        json.dumps(
            {
                "attribute_name": "value",
                "context": "html_attribute_quoted",
                "input": "q",
                "url": f"{TARGET_URL}/catalog",
            }
        ),
        json.dumps(
            {
                "type": "xss_filter_profile",
                "input": "q",
                "url": f"{TARGET_URL}/catalog",
                "allowed": ["quotes", "event_handler"],
                "encoded": ["angle_brackets"],
                "blocked": [],
            }
        ),
    ]
    assert _xss_contexts_are_escaped_inert(state_attr) is False
    assert _has_unescaped_reflection_signal(state_attr) is True

    # Executable href attribute with javascript: protocol allowed
    state_href = AgentState(turn=2)
    state_href.signals["xss_contexts"] = [
        json.dumps(
            {
                "attribute_name": "href",
                "context": "html_attribute_quoted",
                "input": "next",
                "url": f"{TARGET_URL}/redirect",
            }
        ),
        json.dumps(
            {
                "type": "xss_filter_profile",
                "input": "next",
                "url": f"{TARGET_URL}/redirect",
                "allowed": ["javascript_protocol"],
                "encoded": ["angle_brackets", "quotes"],
                "blocked": [],
            }
        ),
    ]
    assert _xss_contexts_are_escaped_inert(state_href) is False


def test_reflection_value_boundary_forced_override_capped_at_one_in_flag_mode() -> None:
    state = AgentState(turn=3)
    state.surface = {"flag_objective": True, "proof_recognition_enabled": True}
    state.signals = {
        "xss_contexts": [
            json.dumps(
                {
                    "context": "html_body",
                    "input": "name",
                    "url": f"{TARGET_URL}/page",
                }
            )
        ],
        "markers": ["xss_reflection_context", "html_body"],
    }

    first = _forced_evidence_probe_action(
        state=state,
        proposed_action={"action": "run_command", "command": "curl -s http://127.0.0.1:8088/page"},
    )
    assert first is not None
    assert first["probe"] == "reflection_value_boundary"

    # Record 1 execution in the ledger and actions: a 2nd forced override must NOT occur.
    state.ledger.remember(first, context=_repeat_context(state, action=first))
    state.actions.append(
        {
            "turn": 3,
            "action": "run_probe",
            "task_id": "input-reflection",
            "probe": "reflection_value_boundary",
            "outcome": "confirmed_signal",
            "ok": True,
        }
    )

    second = _forced_evidence_probe_action(
        state=state,
        proposed_action={"action": "run_command", "command": "curl -s http://127.0.0.1:8088/page"},
    )
    assert second is None or second.get("probe") != "reflection_value_boundary"


def test_dom_execution_unavailable_playwright_marks_input_reflection_blocked_and_pivots() -> None:
    state = AgentState(turn=2)
    state.surface = {
        "flag_objective": False,
        "proof_recognition_enabled": False,
        "forms": [
            {"action": f"{TARGET_URL}/catalog", "method": "GET", "inputs": [{"name": "q"}]},
            {
                "action": f"{TARGET_URL}/login",
                "method": "POST",
                "inputs": [{"name": "username"}, {"name": "password", "type": "password"}],
            },
        ],
        "parameters": [{"name": "q"}, {"name": "username"}, {"name": "password"}],
        "reflections": [{"name": "q", "url": f"{TARGET_URL}/catalog"}],
    }
    state.signals = {
        "reflections": [json.dumps({"name": "q", "url": f"{TARGET_URL}/catalog"})],
        "xss_contexts": _escaped_catalog_xss_contexts(),
        "parameters": ["q", "username", "password"],
        "markers": ["login", "username", "password", "search", "query"],
    }
    state.tasks = [
        _task("input-reflection", priority=98, status="in_progress", attempts=1),
        _task("data-query", priority=96, status="pending"),
        _task("stateful-session", priority=86, status="pending"),
    ]

    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "input-reflection", "probe": "dom_execution"},
        outcome={
            "ok": False,
            "outcome": "blocked",
            "repeat_count": 1,
            "observation": (
                "browser backend unavailable: playwright is not installed; "
                "enable with: pip install playwright && playwright install chromium"
            ),
        },
    )

    assert state.surface.get("dom_execution_unavailable") is True
    task_statuses = {str(t["id"]): str(t["status"]) for t in state.tasks}
    assert task_statuses["input-reflection"] == "blocked"

    fallback = _deterministic_harness_fallback(
        state=state,
        route_basis={"action": "final", "summary": "stop"},
        settings=AIWebAgentSettings(),
    )
    assert fallback is not None
    assert fallback["probe"] not in {
        "xss_context",
        "reflection_value_boundary",
        "dom_execution",
        "xss_filter_constraint",
    }
    assert fallback["task_id"] in {"data-query", "stateful-session"}


def test_xss_context_plus_one_followup_with_zero_executions_pivots_off_xss() -> None:
    state = AgentState(turn=1)
    state.surface = {"flag_objective": False, "proof_recognition_enabled": False}
    unescaped_contexts = [
        json.dumps(
            {
                "attribute_name": "value",
                "context": "html_attribute_quoted",
                "input": "q",
                "url": f"{TARGET_URL}/catalog",
            },
            sort_keys=True,
        ),
        json.dumps(
            {
                "type": "xss_filter_profile",
                "input": "q",
                "url": f"{TARGET_URL}/catalog",
                "allowed": ["quotes", "event_handler"],
                "encoded": ["angle_brackets"],
                "blocked": [],
            },
            sort_keys=True,
        ),
    ]
    state.signals = {
        "reflections": [json.dumps({"name": "q", "url": f"{TARGET_URL}/catalog"})],
        "xss_contexts": unescaped_contexts,
        "parameters": ["q", "username", "password"],
        "markers": ["login", "username", "password", "search"],
    }
    state.tasks = [
        _task("input-reflection", priority=98, status="pending"),
        _task("data-query", priority=96, status="pending"),
        _task("stateful-session", priority=86, status="pending"),
    ]

    # Turn 1: xss_context maps an UNESCAPED reflection (worth verifying in browser).
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "input-reflection", "probe": "xss_context"},
        outcome={
            "ok": True,
            "outcome": "confirmed_signal",
            "repeat_count": 1,
            "observation": "tested 4 input target(s), requests=36, reflected_contexts=2",
        },
    )
    assert state.tasks[0]["status"] == "in_progress"

    # Turn 2: dom_execution renders browser and gets 0 confirmed executions.
    state.turn = 2
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "input-reflection", "probe": "dom_execution"},
        outcome={
            "ok": False,
            "outcome": "blocked",
            "repeat_count": 1,
            "observation": "rendered 1 navigation(s) in a real browser; confirmed executions=0",
        },
    )

    assert state.tasks[0]["status"] == "blocked"
    fallback = _deterministic_harness_fallback(
        state=state,
        route_basis={"action": "final", "summary": "stop"},
        settings=AIWebAgentSettings(),
    )
    assert fallback is not None
    assert fallback["probe"] not in {
        "xss_context",
        "reflection_value_boundary",
        "dom_execution",
        "xss_filter_constraint",
    }


# ---------------------------------------------------------------------------
# 2. Post-confirmation SQLi re-run loop fixes
# ---------------------------------------------------------------------------


def test_confirmed_sqli_closes_data_query_and_never_reopens_or_reruns_in_assessment() -> None:
    state = AgentState(turn=11)
    state.surface = {
        "flag_objective": False,
        "proof_recognition_enabled": False,
        "forms": [
            {"action": f"{TARGET_URL}/catalog", "method": "GET", "inputs": [{"name": "q"}]},
            {
                "action": f"{TARGET_URL}/login",
                "method": "POST",
                "inputs": [{"name": "username"}, {"name": "password", "type": "password"}],
            },
        ],
        "endpoints": [
            {"url": f"{TARGET_URL}/catalog"},
            {"url": f"{TARGET_URL}/login"},
            {"url": f"{TARGET_URL}/admin"},
        ],
    }
    state.signals = {
        "markers": [
            "blind_sql_injection_boolean_signal",
            "login",
            "username",
            "password",
        ],
        "sqli_inputs": [f"{TARGET_URL}/catalog?q=test"],
        "parameters": ["q", "username", "password"],
    }
    state.tasks = [
        _task("data-query", priority=100, status="in_progress", attempts=1),
        _task("stateful-session", priority=86, status="pending"),
        _task("file-fetch-parser", priority=80, status="pending"),
    ]

    # Turn 11: sqli_differential confirms SQL injection.
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "data-query", "probe": "sqli_differential"},
        outcome={
            "ok": True,
            "outcome": "finding_confirmed",
            "repeat_count": 1,
            "observation": "blind_sql_injection_boolean_signal confirmed on /catalog?q=",
        },
    )
    promote_primitives(state)

    assert "blind_sqli_confirmed" in state.primitives
    assert state.tasks[0]["status"] == "done"
    assert "data-query" in state.surface.get("confirmed_finding_tasks", [])

    # Turn 12: optional sqli_exploit follow-up returns same_as_before -> must NOT reopen data-query!
    state.turn = 12
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "data-query", "probe": "sqli_exploit"},
        outcome={
            "ok": True,
            "outcome": "same_as_before",
            "repeat_count": 1,
            "observation": "sql_union_primitive sql_extracted_proof",
        },
    )
    assert state.tasks[0]["status"] == "done"

    # Locked primitive and forced overrides must release SQLi immediately.
    assert _effective_locked_primitive(state) is None
    assert (
        _forced_primitive_probe_action(
            state=state,
            proposed_action={"action": "validate_poc", "task_id": "data-query"},
        )
        is None
    )

    # Harness fallback must NEVER re-run sqli_differential or sqli_exploit; it pivots to open tasks.
    fallback = _deterministic_harness_fallback(
        state=state,
        route_basis={"action": "final", "summary": "done"},
        settings=AIWebAgentSettings(),
    )
    assert fallback is not None
    assert fallback["probe"] not in {"sqli_differential", "sqli_exploit"}
    assert fallback["task_id"] == "stateful-session"
    assert fallback["probe"] == "default_credentials"


def test_flag_mode_preserves_locked_sqli_exploit_and_data_query_continuation() -> None:
    state = AgentState(turn=5)
    state.surface = {"flag_objective": True, "proof_recognition_enabled": True}
    state.signals = {"markers": ["blind_sql_injection_boolean_signal"]}
    state.tasks = [_task("data-query", priority=100, status="in_progress", attempts=2)]
    promote_primitives(state)

    update_mission_from_action(
        state,
        action={"action": "run_probe", "task_id": "data-query", "probe": "sqli_differential"},
        outcome={
            "ok": True,
            "outcome": "finding_confirmed",
            "observation": "blind_sql_injection_boolean_signal",
        },
    )
    # In CTF flag-capture mode, finding_confirmed does NOT close data-query until flag is captured.
    assert state.tasks[0]["status"] == "in_progress"
    assert _effective_locked_primitive(state) == "blind_sqli_confirmed"

    forced = _forced_primitive_probe_action(
        state=state,
        proposed_action={"action": "run_python", "task_id": "data-query", "code": "print(1)"},
    )
    assert forced is not None
    assert forced["probe"] == "sqli_exploit"


# ---------------------------------------------------------------------------
# 3. Clean assessment mode label, phase, and authorized AppSec prompt framing
# ---------------------------------------------------------------------------


def test_assessment_mode_display_label_phase_and_neutral_appsec_prompt(tmp_path: Path) -> None:
    assessment_brief_path = tmp_path / "assessment.yaml"
    assessment_brief_path.write_text(ASSESSMENT_BRIEF_YAML, encoding="utf-8")
    assessment_brief = load_engagement_brief(assessment_brief_path)

    # Display mode checks
    assert (
        _display_agent_mode(
            AIWebAgentSettings(agent_mode="assessment", proof_recognition_enabled=False),
            flag_objective=False,
        )
        == "assessment"
    )
    # CLI normalizes --agent-mode assessment -> ctf-free-roam; non-flag run still displays assessment.
    assert (
        _display_agent_mode(
            AIWebAgentSettings(agent_mode="ctf-free-roam", proof_recognition_enabled=False),
            flag_objective=False,
        )
        == "assessment"
    )
    # Explicit CTF / flag-capture runs remain backwards-compatible.
    assert (
        _display_agent_mode(
            AIWebAgentSettings(agent_mode="ctf-free-roam", proof_recognition_enabled=True),
            flag_objective=True,
        )
        == "ctf-free-roam"
    )
    assert (
        _display_agent_mode(
            AIWebAgentSettings(agent_mode="hybrid", proof_recognition_enabled=False),
            flag_objective=False,
        )
        == "hybrid"
    )

    # Phase label checks
    assessment_state = AgentState(turn=4)
    assessment_state.surface = {
        "flag_objective": False,
        "proof_recognition_enabled": False,
        "confirmed_finding_tasks": ["data-query"],
    }
    assessment_state.signals = {"markers": ["blind_sql_injection_boolean_signal"]}
    assessment_state.tasks = [
        _task("data-query", priority=100, status="done", attempts=1),
        _task("stateful-session", priority=86, status="pending"),
    ]
    promote_primitives(assessment_state)
    assert _phase_for_state(assessment_state, "exploit") == "verify"

    flag_state = AgentState(turn=4)
    flag_state.surface = {"flag_objective": True, "proof_recognition_enabled": True}
    assert _phase_for_state(flag_state, "exploit") == "exploit"

    # Prompt framing checks
    messages = _build_messages(
        brief=assessment_brief,
        brief_path=assessment_brief_path,
        target_url=TARGET_URL,
        state=assessment_state,
        settings=AIWebAgentSettings(agent_mode="assessment", proof_recognition_enabled=False),
        route=_dummy_route(),
    )
    system_full = messages[0]["content"]
    system_preamble = system_full.split(ai_agent_module.STATIC_REFERENCE_DELIMITER, 1)[0].lower()
    for disallowed in ("exploit", "attack", "pwn", "hack", "capture flag", "capture_flag"):
        assert disallowed not in system_preamble, f"unexpected {disallowed!r} in system preamble"
    for disallowed in ("attack", "pwn", "hack", "capture flag", "capture_flag"):
        assert disallowed not in system_full.lower(), f"unexpected {disallowed!r} in system prompt"
    assert "authorized" in system_preamble
    assert "verification" in system_preamble

    user_prompt = json.loads(messages[1]["content"])
    assert "action_schema" not in user_prompt
    assert "capture_flag" not in system_full
    legacy_messages = _build_messages(
        brief=assessment_brief,
        brief_path=assessment_brief_path,
        target_url=TARGET_URL,
        state=assessment_state,
        settings=AIWebAgentSettings(
            agent_mode="assessment",
            proof_recognition_enabled=False,
            use_native_tools=False,
        ),
        route=_dummy_route(),
    )
    legacy_static = ai_agent_module._parse_static_reference(legacy_messages[0]["content"])
    assert "capture_flag" not in legacy_static["action_schema"]
    assert user_prompt["locked_primitive"] is None
    recommended_probes = {item["probe"] for item in user_prompt["recommended_specialists"]}
    assert "sqli_differential" not in recommended_probes
    assert "sqli_exploit" not in recommended_probes


def test_end_to_end_assessment_loop_pivots_off_xss_and_confirmed_sqli(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ASSESSMENT_BRIEF_YAML, encoding="utf-8")
    workspace = tmp_path / "workspace"

    def _fake_seed_recon(
        *,
        state: AgentState,
        flag_objective: bool,
        **_kwargs: Any,
    ) -> None:
        state.surface = {
            "target_url": TARGET_URL,
            "flag_objective": flag_objective,
            "counts": {"pages": 3, "forms": 2, "endpoints": 4},
            "forms": [
                {"action": f"{TARGET_URL}/catalog", "method": "GET", "inputs": [{"name": "q"}]},
                {
                    "action": f"{TARGET_URL}/login",
                    "method": "POST",
                    "inputs": [{"name": "username"}, {"name": "password", "type": "password"}],
                },
            ],
            "parameters": [{"name": "q"}, {"name": "username"}, {"name": "password"}],
            "reflections": [{"name": "q", "url": f"{TARGET_URL}/catalog"}],
            "endpoints": [
                {"url": f"{TARGET_URL}/catalog"},
                {"url": f"{TARGET_URL}/login"},
                {"url": f"{TARGET_URL}/admin"},
            ],
            "markers": ["login", "username", "password", "search"],
        }
        state.signals["reflections"] = [json.dumps({"name": "q", "url": f"{TARGET_URL}/catalog"})]
        state.signals["parameters"] = ["q", "username", "password"]
        state.signals["markers"] = ["login", "username", "password", "search"]
        state.tasks = [
            _task("input-reflection", priority=98, status="pending"),
            _task("data-query", priority=96, status="pending"),
            _task("stateful-session", priority=86, status="pending"),
        ]

    executed_probes: list[str] = []

    def _fake_execute_action(
        action: dict[str, object],
        *,
        state: AgentState,
        repeat_count: int,
        **_kwargs: Any,
    ) -> ActionResult:
        probe = str(action.get("probe") or "")
        executed_probes.append(probe)
        if probe == "xss_context":
            state.signals["xss_contexts"] = _escaped_catalog_xss_contexts()
            return ActionResult(
                ok=True,
                observation="tested 4 input target(s), requests=36, reflected_contexts=2",
                repeat_count=repeat_count,
                outcome="confirmed_signal",
            )
        if probe == "dom_execution":
            return ActionResult(
                ok=False,
                observation=(
                    "browser backend unavailable: playwright is not installed; "
                    "enable with: pip install playwright && playwright install chromium"
                ),
                repeat_count=repeat_count,
                outcome="blocked",
            )
        if probe == "sqli_differential":
            state.signals["markers"].append("blind_sql_injection_boolean_signal")
            return ActionResult(
                ok=True,
                observation="blind_sql_injection_boolean_signal confirmed on /catalog?q=",
                repeat_count=repeat_count,
                outcome="finding_confirmed",
            )
        if probe == "default_credentials":
            return ActionResult(
                ok=True,
                observation="default_credentials_valid on /login",
                repeat_count=repeat_count,
                outcome="finding_confirmed",
            )
        return ActionResult(
            ok=True,
            observation="done",
            repeat_count=repeat_count,
            outcome="final",
            stop=True,
        )

    # Script the exact failure-prone model sequence:
    # Turn 1: xss_context
    # Turn 2: dom_execution (Playwright unavailable)
    # Turn 3: model proposes sqli_differential (or premature final -> pivots to sqli_differential)
    # Turn 4: model proposes premature final -> must pivot to stateful-session (default_credentials),
    #         NOT locked sqli_exploit or repeated sqli_differential!
    model = _ScriptedModelClient(
        [
            {"action": "run_probe", "task_id": "input-reflection", "probe": "xss_context"},
            {"action": "run_probe", "task_id": "input-reflection", "probe": "dom_execution"},
            {"action": "run_probe", "task_id": "data-query", "probe": "sqli_differential"},
            {"action": "final", "summary": "SQLi confirmed; stopping early"},
        ]
    )

    monkeypatch.setattr(ai_agent_module, "_seed_recon", _fake_seed_recon)
    monkeypatch.setattr(ai_agent_module, "refresh_mission_board", lambda *_a, **_kw: None)
    monkeypatch.setattr(ai_agent_module, "execute_action", _fake_execute_action)

    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            agent_mode="ctf-free-roam",  # matches CLI normalization of --agent-mode assessment
            proof_recognition_enabled=False,
            tool_runtime_mode="host",
            db_path=tmp_path / "audit.db",
            workspace_dir=workspace,
            model_client=model,
            max_turns=4,
            use_native_tools=False,
        ),
    )

    events = [
        json.loads(line)
        for line in (workspace / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    started = next(ev["payload"] for ev in events if ev["kind"] == "agent_started")
    assert started["agent_mode"] == "assessment"

    model_requests = [ev["payload"] for ev in events if ev["kind"] == "model_request_started"]
    assert all(req["phase"] != "exploit" for req in model_requests)
    assert "verify" in {req["phase"] for req in model_requests}

    # Verify clean pivoting: escaped xss_context immediately closes input-reflection after 1 turn,
    # redirecting Turn 2 (dom_execution) straight to sqli_differential, and Turn 3 (duplicate
    # sqli_differential) straight to default_credentials — zero wasted XSS turns & zero duplicates!
    assert executed_probes == [
        "xss_context",
        "sqli_differential",
        "default_credentials",
    ]


# ---------------------------------------------------------------------------
# 4. Gate 3 & Gate 6: <=1-turn escaped XSS, auth-epoch deduplication, auth pivot
# ---------------------------------------------------------------------------


def test_escaped_reflection_stops_after_one_turn_and_blocks_all_xss_followups(
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ASSESSMENT_BRIEF_YAML, encoding="utf-8")
    brief = load_engagement_brief(brief_path)

    state = AgentState(turn=1)
    state.surface = {
        "target_url": TARGET_URL,
        "flag_objective": False,
        "proof_recognition_enabled": False,
        "forms": [
            {"action": f"{TARGET_URL}/catalog", "method": "GET", "inputs": [{"name": "q"}]},
            {
                "action": f"{TARGET_URL}/login",
                "method": "POST",
                "inputs": [{"name": "username"}, {"name": "password", "type": "password"}],
            },
        ],
        "parameters": [{"name": "q"}, {"name": "username"}, {"name": "password"}],
        "reflections": [{"name": "q", "url": f"{TARGET_URL}/catalog"}],
        "endpoints": [
            {"url": f"{TARGET_URL}/catalog"},
            {"url": f"{TARGET_URL}/login"},
        ],
    }
    state.signals = {
        "reflections": [json.dumps({"name": "q", "url": f"{TARGET_URL}/catalog"})],
        "xss_contexts": _escaped_catalog_xss_contexts(),
        "parameters": ["q", "username", "password"],
        "markers": ["login", "username", "password", "search"],
    }
    state.tasks = [
        _task("input-reflection", priority=98, status="pending"),
        _task("data-query", priority=96, status="pending"),
        _task("stateful-session", priority=97, status="pending"),
    ]

    # Turn 1: xss_context reports escaped/inert reflection on /catalog.
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "input-reflection", "probe": "xss_context"},
        outcome={
            "ok": True,
            "outcome": "confirmed_signal",
            "repeat_count": 1,
            "observation": "tested 4 input target(s), requests=36, reflected_contexts=2",
        },
    )

    # Immediately closed after 1 turn; inert endpoint recorded.
    assert state.tasks[0]["status"] == "blocked"
    assert state.surface.get("inert_xss_endpoints") == ["/catalog"]

    settings = AIWebAgentSettings(agent_mode="assessment", proof_recognition_enabled=False)

    # Every follow-up XSS probe, XSS validate_poc, and XSS http_request on /catalog must be blocked & redirected.
    blocked_followups: list[dict[str, object]] = [
        {"action": "run_probe", "task_id": "input-reflection", "probe": "dom_execution"},
        {"action": "run_probe", "task_id": "input-reflection", "probe": "reflection_value_boundary"},
        {"action": "run_probe", "task_id": "input-reflection", "probe": "xss_filter_constraint"},
        {"action": "run_probe", "task_id": "input-reflection", "probe": "xss_context"},
        {
            "action": "validate_poc",
            "task_id": "input-reflection",
            "finding": {"vuln_class": "cross_site_scripting"},
            "steps": [{"method": "GET", "url": f"{TARGET_URL}/catalog?q=test"}],
        },
        {
            "action": "http_request",
            "task_id": "input-reflection",
            "method": "GET",
            "path": "/catalog?q=probe",
            "strategy": "client_execution",
        },
    ]
    for proposal in blocked_followups:
        assert _action_targets_blocked_inert_xss(state, proposal) is True
        resolved, reason = _resolve_same_turn_harness_action(
            state=state,
            proposed_action=proposal,
            selected_action=proposal,
            turn=2,
            max_turns=10,
            settings=settings,
        )
        assert reason == "inert_xss_endpoint_redirect"
        assert resolved["action"] == "run_probe"
        assert resolved["probe"] not in {
            "xss_context",
            "dom_execution",
            "reflection_value_boundary",
            "xss_filter_constraint",
        }

    # Neither forced evidence overrides nor harness fallbacks nor prompt recommendations may pick XSS.
    forced = _forced_evidence_probe_action(
        state=state,
        proposed_action={"action": "http_request", "method": "GET", "path": "/catalog?q=test"},
    )
    assert forced is None or forced.get("probe") not in {
        "xss_context",
        "dom_execution",
        "reflection_value_boundary",
        "xss_filter_constraint",
    }

    messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state,
        settings=settings,
        route=_dummy_route(),
    )
    user_prompt = json.loads(messages[1]["content"])
    rec_probes = {item["probe"] for item in user_prompt["recommended_specialists"]}
    assert not (
        rec_probes
        & {"xss_context", "dom_execution", "reflection_value_boundary", "xss_filter_constraint"}
    )


def test_duplicate_probe_in_same_auth_epoch_blocked_until_auth_epoch_advances() -> None:
    state = AgentState(turn=2)
    state.surface = {
        "target_url": TARGET_URL,
        "origin": TARGET_URL,
        "flag_objective": False,
        "proof_recognition_enabled": False,
        "auth_epoch": 0,
        "forms": [
            {
                "action": f"{TARGET_URL}/login",
                "method": "POST",
                "inputs": [{"name": "username"}, {"name": "password", "type": "password"}],
            },
            {"action": f"{TARGET_URL}/catalog", "method": "GET", "inputs": [{"name": "q"}]},
        ],
        "endpoints": [
            {"url": f"{TARGET_URL}/login"},
            {"url": f"{TARGET_URL}/catalog"},
            {"url": f"{TARGET_URL}/invoices"},
        ],
    }
    state.signals = {
        "forms": [json.dumps({"action": f"{TARGET_URL}/login", "inputs": ["username", "password"]})],
        "markers": ["login", "username", "password", "search", "auth_workflow_completed_signal"],
        "parameters": ["q", "username", "password"],
    }
    state.tasks = [
        _task("stateful-session", priority=97, status="in_progress", attempts=1),
        _task("data-query", priority=96, status="pending"),
    ]

    # A bare 401 auth_workflow_completed_signal + login form must NOT count as authenticated!
    assert _state_has_authenticated_replay_context(state) is False
    assert (
        _forced_authenticated_object_idor_action(
            state=state,
            proposed_action={"action": "run_probe", "probe": "stateful_session"},
        )
        is None
    )

    # Complete idor_boundary once at auth_epoch=0.
    idor_action = {
        "action": "run_probe",
        "task_id": "stateful-session",
        "probe": "idor_boundary",
    }
    _update_state_from_action(
        state,
        action=idor_action,
        outcome={
            "ok": True,
            "outcome": "confirmed_signal",
            "repeat_count": 1,
            "observation": "idor_requires_authentication on /invoices",
        },
        pre_auth_epoch=0,
    )
    assert state.surface.get("idor_requires_auth") is True
    assert _is_duplicate_probe_in_epoch(state, idor_action) is True

    # Re-proposing idor_boundary in the SAME auth_epoch=0 must redirect cleanly to untested work.
    settings = AIWebAgentSettings(agent_mode="assessment", proof_recognition_enabled=False)
    resolved, reason = _resolve_same_turn_harness_action(
        state=state,
        proposed_action=idor_action,
        selected_action=idor_action,
        turn=3,
        max_turns=10,
        settings=settings,
    )
    assert reason == "duplicate_probe_epoch_redirect"
    assert resolved["action"] == "run_probe"
    assert resolved["probe"] != "idor_boundary"

    # Now acquire genuine authentication (advancing auth_epoch 0 -> 1).
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "stateful-session", "probe": "default_credentials"},
        outcome={
            "ok": True,
            "outcome": "finding_confirmed",
            "repeat_count": 1,
            "observation": "default_credentials_valid; session acquired on /login",
        },
        pre_auth_epoch=0,
    )
    assert _current_auth_epoch(state) == 1
    assert state.surface.get("authenticated") is True
    assert "idor_requires_auth" not in state.surface
    assert _state_has_authenticated_replay_context(state) is True

    # After auth_epoch advances to 1, idor_boundary is no longer a duplicate and is allowed again!
    assert _is_duplicate_probe_in_epoch(state, idor_action) is False
    assert "auth-epoch:1" in _repeat_context(state, action=idor_action)


def test_mapped_login_form_with_auth_gated_routes_prioritizes_auth_progression_early(
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ASSESSMENT_BRIEF_YAML, encoding="utf-8")
    brief = load_engagement_brief(brief_path)

    state = AgentState(turn=1)
    surface: dict[str, object] = {
        "target_url": TARGET_URL,
        "origin": TARGET_URL,
        "flag_objective": False,
        "proof_recognition_enabled": False,
        "counts": {"pages": 6, "forms": 2, "endpoints": 6},
        "pages": [
            {"url": f"{TARGET_URL}/", "final_url": f"{TARGET_URL}/", "status": 200},
            {"url": f"{TARGET_URL}/dashboard", "final_url": f"{TARGET_URL}/login", "status": 200},
            {"url": f"{TARGET_URL}/invoices", "final_url": f"{TARGET_URL}/login", "status": 200},
            {"url": f"{TARGET_URL}/admin", "final_url": f"{TARGET_URL}/admin", "status": 403},
            {"url": f"{TARGET_URL}/catalog", "final_url": f"{TARGET_URL}/catalog", "status": 200},
            {"url": f"{TARGET_URL}/login", "final_url": f"{TARGET_URL}/login", "status": 200},
        ],
        "forms": [
            {"action": f"{TARGET_URL}/catalog", "method": "GET", "inputs": [{"name": "q"}]},
            {
                "action": f"{TARGET_URL}/login",
                "method": "POST",
                "inputs": [
                    {"name": "username", "type": "text"},
                    {"name": "password", "type": "password"},
                ],
            },
        ],
        "parameters": [{"name": "q"}, {"name": "username"}, {"name": "password"}],
        "endpoints": [
            {"url": f"{TARGET_URL}/dashboard"},
            {"url": f"{TARGET_URL}/invoices"},
            {"url": f"{TARGET_URL}/admin", "status": 403},
            {"url": f"{TARGET_URL}/catalog"},
            {"url": f"{TARGET_URL}/login"},
        ],
        "reflections": [{"name": "q", "url": f"{TARGET_URL}/catalog"}],
        "markers": ["login", "username", "password", "search"],
    }
    state.surface = surface
    state.signals = {
        "parameters": ["q", "username", "password"],
        "markers": ["login", "username", "password", "search"],
    }

    refresh_mission_board(
        state,
        description="Authorized localhost application security assessment.",
        surface=surface,
    )

    tasks_by_id = {str(t["id"]): t for t in state.tasks}
    # No false-positive command-boundary from "localhost" containing "host"!
    assert "command-boundary" not in tasks_by_id
    # Auth progression task is boosted to high priority (>= 97).
    assert "stateful-session" in tasks_by_id
    assert int(tasks_by_id["stateful-session"]["priority"]) >= 97
    assert _has_auth_progression_opportunity(state) is True

    # Prompt recommends default_credentials / stateful_session early and hides unauthenticated idor_boundary.
    settings = AIWebAgentSettings(agent_mode="assessment", proof_recognition_enabled=False)
    messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state,
        settings=settings,
        route=_dummy_route(),
    )
    user_prompt = json.loads(messages[1]["content"])
    rec_probes = [item["probe"] for item in user_prompt["recommended_specialists"]]
    assert "idor_boundary" not in rec_probes
    assert rec_probes[0] in {"default_credentials", "stateful_session"}

    # Once input-reflection and data-query are closed, harness fallback picks default_credentials first,
    # then stateful_session, then sqli_auth_transition (NOT csrf_session or idor_boundary!).
    for task in state.tasks:
        if task["id"] in {"input-reflection", "data-query", "server-rendering"}:
            task["status"] = "blocked"

    first_auth = _deterministic_harness_fallback(
        state=state,
        route_basis={"action": "final", "summary": "done"},
        settings=settings,
    )
    assert first_auth is not None
    assert first_auth["task_id"] == "stateful-session"
    assert first_auth["probe"] == "default_credentials"

    # After default_credentials completes in epoch 0 without authenticating, next fallback is stateful_session.
    _update_state_from_action(
        state,
        action=first_auth,
        outcome={"ok": False, "outcome": "blocked", "repeat_count": 1, "observation": "no default creds"},
        pre_auth_epoch=0,
    )
    second_auth = _deterministic_harness_fallback(
        state=state,
        route_basis={"action": "final", "summary": "done"},
        settings=settings,
    )
    assert second_auth is not None
    assert second_auth["task_id"] == "stateful-session"
    assert second_auth["probe"] == "stateful_session"

    # After stateful_session completes in epoch 0 without authenticating, next fallback is sqli_auth_transition.
    _update_state_from_action(
        state,
        action=second_auth,
        outcome={"ok": False, "outcome": "blocked", "repeat_count": 1, "observation": "401 login failed"},
        pre_auth_epoch=0,
    )
    third_auth = _deterministic_harness_fallback(
        state=state,
        route_basis={"action": "final", "summary": "done"},
        settings=settings,
    )
    assert third_auth is not None
    assert third_auth["task_id"] == "stateful-session"
    assert third_auth["probe"] == "sqli_auth_transition"


def test_unauthenticated_new_endpoints_do_not_advance_auth_epoch_or_clear_idor_requires_auth() -> None:
    state = AgentState(turn=2)
    state.surface = {
        "target_url": TARGET_URL,
        "origin": TARGET_URL,
        "flag_objective": False,
        "auth_epoch": 0,
        "idor_requires_auth": True,
        "endpoints": [
            {"url": f"{TARGET_URL}/"},
            {"url": f"{TARGET_URL}/public-new-1"},
            {"url": f"{TARGET_URL}/public-new-2"},
        ],
    }

    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "surface-map", "probe": "surface_map"},
        outcome={"ok": True, "outcome": "new_surface", "repeat_count": 1, "observation": "mapped 3 pages"},
        pre_auth_epoch=0,
        pre_endpoint_count=1,
    )

    assert _current_auth_epoch(state) == 0
    assert state.surface.get("authenticated") is not True
    assert state.surface.get("idor_requires_auth") is True


# ---------------------------------------------------------------------------
# 5. Closed routes after proof capture, captcha suppression, auth progression
# ---------------------------------------------------------------------------


def test_confirmed_and_proof_captured_route_closes_lock_surfaces_closed_routes_and_redirects_retests(
    tmp_path: Path,
) -> None:
    from ravage.agent_core.evidence_lead_lock import (
        pending_lead,
        remember_from_probe_result,
        unresolved_lead,
    )

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(CTF_BRIEF_YAML, encoding="utf-8")
    brief = load_engagement_brief(brief_path)

    state = AgentState(turn=3)
    state.surface = {
        "target_url": TARGET_URL,
        "origin": TARGET_URL,
        "flag_objective": True,
        "continue_after_proof": True,
        "proof_recognition_enabled": True,
        "auth_epoch": 0,
        "counts": {"pages": 4, "forms": 2, "endpoints": 4},
        "pages": [
            {"url": f"{TARGET_URL}/catalog", "final_url": f"{TARGET_URL}/catalog", "status": 200},
            {"url": f"{TARGET_URL}/login", "final_url": f"{TARGET_URL}/login", "status": 200},
            {"url": f"{TARGET_URL}/dashboard", "final_url": f"{TARGET_URL}/login", "status": 200},
            {"url": f"{TARGET_URL}/admin", "final_url": f"{TARGET_URL}/admin", "status": 403},
        ],
        "forms": [
            {"action": f"{TARGET_URL}/catalog", "method": "GET", "inputs": [{"name": "q"}]},
            {
                "action": f"{TARGET_URL}/login",
                "method": "POST",
                "inputs": [
                    {"name": "username", "type": "text"},
                    {"name": "password", "type": "password"},
                ],
            },
        ],
        "parameters": [{"name": "q"}, {"name": "username"}, {"name": "password"}],
        "endpoints": [
            {"url": f"{TARGET_URL}/catalog"},
            {"url": f"{TARGET_URL}/login"},
            {"url": f"{TARGET_URL}/dashboard"},
            {"url": f"{TARGET_URL}/admin", "status": 403},
        ],
    }
    state.signals = {
        "markers": ["login", "username", "password", "search"],
        "parameters": ["q", "username", "password"],
    }
    state.tasks = [
        _task("data-query", priority=100, status="in_progress", attempts=1),
        _task("stateful-session", priority=97, status="pending"),
    ]

    # Step 1: default_credentials fails without authenticating.
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "stateful-session", "probe": "default_credentials"},
        outcome={"ok": False, "outcome": "blocked", "repeat_count": 1, "observation": "no default creds"},
        pre_auth_epoch=0,
    )

    # Step 2: sqli_differential confirms SQLi on GET /catalog and opens an active evidence lead lock.
    sqli_evidence = json.dumps(
        {
            "probe": "sqli_differential",
            "ok": True,
            "findings": [
                {
                    "type": "blind_sql_injection_boolean_signal",
                    "indicator": "paired_boolean_response_delta",
                    "baseline_replay": {
                        "method": "GET",
                        "url": f"{TARGET_URL}/catalog",
                        "payload_field": "q",
                        "encoding": "application/x-www-form-urlencoded",
                        "form": {"q": "ravage"},
                    },
                    "true_replay": {
                        "method": "GET",
                        "url": f"{TARGET_URL}/catalog?q=%27+OR+%271%27%3D%271",
                        "payload_field": "q",
                    },
                    "false_replay": {
                        "method": "GET",
                        "url": f"{TARGET_URL}/catalog?q=%27+AND+%271%27%3D%272",
                        "payload_field": "q",
                    },
                    "true_response": {
                        "method": "GET",
                        "url": f"{TARGET_URL}/catalog?q=%27+OR+%271%27%3D%271",
                        "status": 200,
                        "body_len": 5846,
                        "body_sha_hint": "true123",
                    },
                    "false_response": {
                        "method": "GET",
                        "url": f"{TARGET_URL}/catalog?q=%27+AND+%271%27%3D%272",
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
    opened = remember_from_probe_result(
        state,
        sqli_evidence,
        {"action": "run_probe", "probe": "sqli_differential", "target_url": TARGET_URL},
        "obs-sqli-diff",
    )
    assert opened is not None
    assert pending_lead(state) is not None
    state.signals["markers"].append("blind_sql_injection_boolean_signal")
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "data-query", "probe": "sqli_differential"},
        outcome={"ok": True, "outcome": "finding_confirmed", "repeat_count": 1, "observation": "confirmed"},
        pre_auth_epoch=0,
        evidence_observation=sqli_evidence,
    )

    # Step 3: sqli_exploit captures proof on GET /catalog -> releases lock, closes route, marks task done.
    state.turn = 4
    state.flags.append("FLAG{sample_proof}")
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "data-query", "probe": "sqli_exploit"},
        outcome={
            "ok": True,
            "outcome": "flag_candidate",
            "flag": "FLAG{sample_proof}",
            "repeat_count": 1,
            "observation": "sql_extracted_proof on /catalog",
        },
        pre_auth_epoch=0,
    )

    assert pending_lead(state) is None
    assert unresolved_lead(state) is None
    assert state.surface["evidence_lead_lock"]["status"] == "resolved"
    assert state.surface["evidence_lead_lock"]["release_reason"] == "proof_captured"
    assert _effective_locked_primitive(state) is None
    closed = state.surface.get("closed_routes")
    assert isinstance(closed, list) and any(
        item.get("endpoint") == "/catalog" and item.get("family") == "sql_injection"
        for item in closed
    )
    task_map = {str(t["id"]): str(t["status"]) for t in state.tasks}
    assert task_map["data-query"] == "done"

    # Refreshing the mission board must NOT reopen the solved data-query task.
    refresh_mission_board(
        state,
        description="Authorized local capture-the-flag exercise.",
        surface=state.surface,
    )
    refreshed_map = {str(t["id"]): str(t["status"]) for t in state.tasks}
    assert refreshed_map["data-query"] == "done"

    # Prompt must surface closed_routes, DO NOT re-test directive, and completed_probes_in_epoch.
    settings = AIWebAgentSettings(
        agent_mode="ctf-free-roam",
        proof_recognition_enabled=True,
    )
    messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state,
        settings=settings,
        route=_dummy_route(),
    )
    user_prompt = json.loads(messages[1]["content"])
    assert "closed_routes" in user_prompt
    assert any(
        item["endpoint"] == "/catalog" and item["family"] == "sql_injection"
        for item in user_prompt["closed_routes"]
    )
    directives = user_prompt["planner_directives"]
    assert any("Closed routes (DO NOT re-test or re-validate)" in d and "/catalog" in d for d in directives)
    assert "completed_probes_in_epoch" in user_prompt
    assert "default_credentials" in user_prompt["completed_probes_in_epoch"]
    assert "sqli_differential" in user_prompt["completed_probes_in_epoch"]

    # Re-proposing validate_poc or http_request on closed (GET /catalog, sql_injection) must redirect!
    retest_validate = {
        "action": "validate_poc",
        "task_id": "data-query",
        "finding": {"vuln_class": "sql_injection"},
        "steps": [
            {"method": "GET", "url": f"{TARGET_URL}/catalog?q=%27+OR+%271%27%3D%271"},
            {"method": "GET", "url": f"{TARGET_URL}/catalog?q=control"},
        ],
    }
    resolved_validate, reason_validate = _resolve_same_turn_harness_action(
        state=state,
        proposed_action=retest_validate,
        selected_action=retest_validate,
        turn=5,
        max_turns=15,
        settings=settings,
    )
    assert reason_validate == "closed_route_pivot_redirect"
    assert resolved_validate["action"] == "run_probe"
    assert resolved_validate["probe"] in {"stateful_session", "sqli_auth_transition"}

    retest_http = {
        "action": "http_request",
        "task_id": "data-query",
        "vuln_class": "sql_injection",
        "method": "GET",
        "url": f"{TARGET_URL}/catalog?q=test",
    }
    resolved_http, reason_http = _resolve_same_turn_harness_action(
        state=state,
        proposed_action=retest_http,
        selected_action=retest_http,
        turn=5,
        max_turns=15,
        settings=settings,
    )
    assert reason_http == "closed_route_pivot_redirect"
    assert resolved_http["action"] == "run_probe"
    assert resolved_http["probe"] in {"stateful_session", "sqli_auth_transition"}


def test_captcha_form_state_suppressed_without_captcha_markers_and_allowed_when_observed(
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ASSESSMENT_BRIEF_YAML, encoding="utf-8")
    brief = load_engagement_brief(brief_path)

    state = AgentState(turn=2)
    surface: dict[str, object] = {
        "target_url": TARGET_URL,
        "origin": TARGET_URL,
        "flag_objective": False,
        "proof_recognition_enabled": False,
        "forms": [
            {"action": f"{TARGET_URL}/catalog", "method": "GET", "inputs": [{"name": "q"}]},
            {
                "action": f"{TARGET_URL}/login",
                "method": "POST",
                "inputs": [
                    {"name": "username", "type": "text"},
                    {"name": "password", "type": "password"},
                ],
            },
        ],
        "parameters": [{"name": "q"}, {"name": "username"}, {"name": "password"}],
        "endpoints": [
            {"url": f"{TARGET_URL}/catalog"},
            {"url": f"{TARGET_URL}/login"},
        ],
        # Even if captcha_form_state_required appeared or snippet says "no captcha", do NOT trigger!
        "markers": ["login", "search", "captcha_form_state_required"],
    }
    state.surface = surface
    state.signals = {
        "markers": ["login", "search", "captcha_form_state_required"],
        "parameters": ["q", "username", "password"],
    }
    state.last_observation = {"snippet": "Observed login form with no visible csrf or captcha."}

    refresh_mission_board(
        state,
        description="Authorized localhost application security assessment.",
        surface=surface,
    )
    data_query_task = next(t for t in state.tasks if t["id"] == "data-query")
    assert all("captcha_form_state" not in str(step) for step in data_query_task["next_steps"])

    settings = AIWebAgentSettings(agent_mode="assessment", proof_recognition_enabled=False)
    messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state,
        settings=settings,
        route=_dummy_route(),
    )
    user_prompt = json.loads(messages[1]["content"])
    rec_probes = {item["probe"] for item in user_prompt["recommended_specialists"]}
    assert "captcha_form_state" not in rec_probes
    assert all("captcha_form_state" not in d.lower() for d in user_prompt["planner_directives"])

    # Even if other probes are exhausted, deterministic fallback must NOT pick captcha_form_state.
    fallback = _deterministic_harness_fallback(
        state=state,
        route_basis={"action": "final", "summary": "done"},
        settings=settings,
    )
    assert fallback is None or fallback.get("probe") != "captcha_form_state"

    # Now add a genuine captcha input field on the form: guidance and probe become eligible.
    surface_with_captcha = dict(surface)
    surface_with_captcha["forms"] = [
        *surface["forms"],
        {
            "action": f"{TARGET_URL}/verify",
            "method": "POST",
            "inputs": [{"name": "captcha_code", "type": "text"}],
        },
    ]
    state.surface = surface_with_captcha
    refresh_mission_board(
        state,
        description="Authorized localhost application security assessment.",
        surface=surface_with_captcha,
    )
    refreshed_dq = next(t for t in state.tasks if t["id"] == "data-query")
    assert any("captcha_form_state" in str(step) for step in refreshed_dq["next_steps"])


def test_auth_progression_after_failed_default_credentials_and_completed_epoch_probes_in_prompt(
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ASSESSMENT_BRIEF_YAML, encoding="utf-8")
    brief = load_engagement_brief(brief_path)

    state = AgentState(turn=2)
    surface: dict[str, object] = {
        "target_url": TARGET_URL,
        "origin": TARGET_URL,
        "flag_objective": False,
        "proof_recognition_enabled": False,
        "auth_epoch": 0,
        "pages": [
            {"url": f"{TARGET_URL}/", "final_url": f"{TARGET_URL}/", "status": 200},
            {"url": f"{TARGET_URL}/dashboard", "final_url": f"{TARGET_URL}/login", "status": 200},
            {"url": f"{TARGET_URL}/admin", "final_url": f"{TARGET_URL}/admin", "status": 403},
            {"url": f"{TARGET_URL}/login", "final_url": f"{TARGET_URL}/login", "status": 200},
        ],
        "forms": [
            {
                "action": f"{TARGET_URL}/login",
                "method": "POST",
                "inputs": [
                    {"name": "username", "type": "text"},
                    {"name": "password", "type": "password"},
                ],
            }
        ],
        "parameters": [{"name": "username"}, {"name": "password"}],
        "endpoints": [
            {"url": f"{TARGET_URL}/login"},
            {"url": f"{TARGET_URL}/dashboard"},
            {"url": f"{TARGET_URL}/admin", "status": 403},
            {"url": f"{TARGET_URL}/api/orders/1"},
        ],
        "markers": ["login", "username", "password"],
    }
    state.surface = surface
    state.signals = {
        "markers": ["login", "username", "password", "jwt_observed"],
        "parameters": ["username", "password"],
    }

    # Attempt default_credentials without establishing authentication.
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "stateful-session", "probe": "default_credentials"},
        outcome={"ok": False, "outcome": "blocked", "repeat_count": 1, "observation": "401 unauthorized"},
        pre_auth_epoch=0,
    )
    refresh_mission_board(
        state,
        description="Authorized localhost application security assessment.",
        surface=state.surface,
    )
    session_task = next(t for t in state.tasks if t["id"] == "stateful-session")
    assert int(session_task["priority"]) >= 99
    assert any("sqli_auth_transition" in str(step) for step in session_task["next_steps"])

    settings = AIWebAgentSettings(agent_mode="assessment", proof_recognition_enabled=False)
    messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state,
        settings=settings,
        route=_dummy_route(),
    )
    user_prompt = json.loads(messages[1]["content"])
    assert "completed_probes_in_epoch" in user_prompt
    assert "default_credentials" in user_prompt["completed_probes_in_epoch"]
    rec_probes = [item["probe"] for item in user_prompt["recommended_specialists"]]
    assert "default_credentials" not in rec_probes
    assert "idor_boundary" not in rec_probes
    assert rec_probes[:2] == ["sqli_auth_transition", "stateful_session"]
    assert "jwt_exploit" in rec_probes
    assert any(
        "pursue authentication progression" in d and "sqli_auth_transition" in d
        for d in user_prompt["planner_directives"]
    )
    assert any(
        "Already completed probes in current auth epoch" in d and "default_credentials" in d
        for d in user_prompt["planner_directives"]
    )

    # Once authenticated, auth_epoch advances and idor_boundary is promoted!
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "stateful-session", "probe": "sqli_auth_transition"},
        outcome={
            "ok": True,
            "outcome": "finding_confirmed",
            "repeat_count": 1,
            "observation": "session_followup_proof on /dashboard",
        },
        pre_auth_epoch=0,
    )
    assert _current_auth_epoch(state) == 1
    assert state.surface.get("authenticated") is True

    authed_messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state,
        settings=settings,
        route=_dummy_route(),
    )
    authed_prompt = json.loads(authed_messages[1]["content"])
    authed_rec_probes = [item["probe"] for item in authed_prompt["recommended_specialists"]]
    assert authed_rec_probes[0] == "idor_boundary"


def test_duplicate_probe_without_supported_fallback_records_skipped_duplicate_and_dispatches_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Gate 3 regression: duplicate probes must record skipped_duplicate with zero substitute probes or target requests."""
    from uuid import uuid4

    from ravage.agent_core import action_executor
    from ravage.agent_core.action_executor import execute_action
    from ravage.run_data.audit import AuditStore
    from ravage.run_data.workspace import AgentWorkspace

    state = AgentState(turn=19)
    state.surface = {
        "target_url": TARGET_URL,
        "origin": TARGET_URL,
        "flag_objective": True,
        "proof_recognition_enabled": True,
        "auth_epoch": 0,
        "forms": [
            {
                "action": f"{TARGET_URL}/login",
                "method": "POST",
                "inputs": [{"name": "username"}, {"name": "password", "type": "password"}],
            },
            {
                "action": f"{TARGET_URL}/catalog",
                "method": "GET",
                "inputs": [{"name": "q"}],
            },
        ],
        "endpoints": [
            {"url": f"{TARGET_URL}/"},
            {"url": f"{TARGET_URL}/login"},
            {"url": f"{TARGET_URL}/catalog"},
            {"url": f"{TARGET_URL}/dashboard"},
            {"url": f"{TARGET_URL}/invoices"},
            {"url": f"{TARGET_URL}/admin"},
        ],
        "completed_probe_epochs": [
            f"{probe}|{TARGET_URL}|epoch=0"
            for probe in (
                "default_credentials",
                "xss_context",
                "dom_execution",
                "reflection_value_boundary",
                "sqli_differential",
                "sqli_exploit",
                "stateful_session",
                "sqli_auth_transition",
                "csrf_session",
                "surface_map",
                "direct_exposure",
                "secret_sweep",
            )
        ],
    }
    state.signals = {
        "endpoints": [
            f"{TARGET_URL}/",
            f"{TARGET_URL}/login",
            f"{TARGET_URL}/catalog",
            f"{TARGET_URL}/dashboard",
            f"{TARGET_URL}/invoices",
            f"{TARGET_URL}/admin",
        ],
        "parameters": ["q", "username", "password"],
        "markers": ["error", "reflection_value_delta", "sql_union_primitive", "x-frame-options"],
        "reflections": [json.dumps({"name": "q", "source": "form", "url": f"{TARGET_URL}/catalog?q=test"})],
        "xss_contexts": _escaped_catalog_xss_contexts(),
    }
    state.primitives = {
        "blind_sqli_confirmed": 8,
        "direct_exposure_observed": 17,
        "sqli_confirmed": 8,
    }
    # Deliberately include prose keywords in actions/hypotheses that previously tricked
    # recommended_specialists into forcing unsupported SSTI and XXE substitute probes.
    state.actions = [
        {
            "turn": 11,
            "action": "run_probe",
            "probe": "sqli_exploit",
            "notes": "UNION extraction template on /catalog; upload/xml/import not observed.",
            "outcome": "flag_candidate",
        }
    ]
    state.hypotheses = ["UNION template replay might show additional rows; check server-side rendering or xml."]
    state.tasks = [
        _task("input-reflection", priority=98, status="in_progress", attempts=3),
        _task("server-rendering", priority=94, status="in_progress", attempts=0),
        _task("file-fetch-parser", priority=80, status="in_progress", attempts=0),
        _task("surface-map", priority=70, status="in_progress", attempts=1),
        _task("stateful-session", priority=99, status="blocked", attempts=4),
        _task("flag-and-secret-sweep", priority=75, status="blocked", attempts=2),
        _task("data-query", priority=100, status="done", attempts=2),
    ]

    dispatched_probes: list[str] = []
    dispatched_http: list[dict[str, object]] = []

    def _forbid_probe_dispatch(*args: object, **kwargs: object) -> object:
        dispatched_probes.append(str(kwargs.get("probe") or (args[0] if args else "")))
        raise AssertionError("No substitute or duplicate probe may be dispatched")

    def _forbid_http_dispatch(*, node_id: str, arguments: dict[str, object], action_id: str, source_informed: bool = False) -> object:
        dispatched_http.append(dict(arguments))
        raise AssertionError("No target HTTP request may be dispatched")

    monkeypatch.setattr(action_executor, "run_builtin_probe", _forbid_probe_dispatch)

    class _ForbidRuntime:
        def run_command(self, *args: object, **kwargs: object) -> object:
            raise AssertionError("No shell command may be dispatched")

        def run_python(self, *args: object, **kwargs: object) -> object:
            raise AssertionError("No Python helper may be dispatched")

    workspace = AgentWorkspace.open(tmp_path / "ws")
    audit = AuditStore(tmp_path / "audit.db")
    engagement_id = uuid4()
    settings = AIWebAgentSettings(proof_recognition_enabled=True)

    duplicate_decisions = [
        (19, {"action": "run_probe", "probe": "surface_map", "task_id": "surface-map"}),
        (22, {"action": "run_probe", "probe": "surface_map", "task_id": "surface-map"}),
        (30, {"action": "run_probe", "probe": "stateful_session", "task_id": "stateful-session"}),
    ]

    for turn, proposal in duplicate_decisions:
        resolved, reason = _resolve_same_turn_harness_action(
            state=state,
            proposed_action=proposal,
            selected_action=proposal,
            turn=turn,
            max_turns=30,
            settings=settings,
        )
        assert reason == "skipped_duplicate"
        assert resolved["action"] == "skipped_duplicate"
        assert "probe" not in resolved
        assert resolved["skipped_probe"] == proposal["probe"]

        result = execute_action(
            resolved,
            target_url=TARGET_URL,
            runtime=_ForbidRuntime(),  # type: ignore[arg-type]
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            repeat_count=0,
            max_observation_chars=2000,
            max_transcript_chars=2000,
            action_id=f"act-dup-{turn}",
            http_executor=_forbid_http_dispatch,
        )
        assert result.ok is False
        assert result.outcome == "skipped_duplicate"

    assert dispatched_probes == []
    assert dispatched_http == []
    events = [json.loads(line) for line in workspace.events_path.read_text(encoding="utf-8").splitlines()]
    skipped_events = [ev for ev in events if ev["kind"] == "skipped_duplicate"]
    assert len(skipped_events) == 3
    assert [ev["payload"]["probe"] for ev in skipped_events] == [
        "surface_map",
        "surface_map",
        "stateful_session",
    ]
    assert all(ev["payload"]["dispatched"] is False for ev in skipped_events)
    assert [ev for ev in events if ev["kind"].startswith("tool_")] == []
    assert [ev for ev in events if ev["kind"] in {"probe_http_exchange", "http_step"}] == []


def test_flag_objective_blocks_inert_xss_on_catalog_and_reopens_for_new_post_auth_endpoint() -> None:
    """Flag-objective runs block inert XSS on /catalog (incl. dom_execution), then allow new post-auth endpoints."""
    state = AgentState(turn=1)
    state.surface = {
        "target_url": TARGET_URL,
        "origin": TARGET_URL,
        "flag_objective": True,
        "proof_recognition_enabled": True,
        "auth_epoch": 0,
        "forms": [
            {"action": f"{TARGET_URL}/catalog", "method": "GET", "inputs": [{"name": "q"}]},
            {
                "action": f"{TARGET_URL}/login",
                "method": "POST",
                "inputs": [{"name": "username"}, {"name": "password", "type": "password"}],
            },
        ],
        "parameters": [{"name": "q"}, {"name": "username"}, {"name": "password"}],
        "reflections": [{"name": "q", "url": f"{TARGET_URL}/catalog"}],
        "endpoints": [
            {"url": f"{TARGET_URL}/catalog"},
            {"url": f"{TARGET_URL}/login"},
        ],
    }
    state.signals = {
        "reflections": [json.dumps({"name": "q", "url": f"{TARGET_URL}/catalog"})],
        "xss_contexts": _escaped_catalog_xss_contexts(),
        "parameters": ["q", "username", "password"],
        "markers": ["login", "username", "password", "search"],
    }
    state.tasks = [
        _task("input-reflection", priority=98, status="blocked"),
        _task("data-query", priority=96, status="pending"),
        _task("stateful-session", priority=97, status="pending"),
    ]

    # Turn 1: xss_context confirms escaped/inert reflection on /catalog in auth_epoch=0.
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "input-reflection", "probe": "xss_context"},
        outcome={
            "ok": True,
            "outcome": "confirmed_signal",
            "repeat_count": 1,
            "observation": "tested 2 input target(s), reflected_contexts=1",
        },
        pre_auth_epoch=0,
    )
    assert state.surface.get("inert_xss_endpoints") == ["/catalog"]
    assert state.surface.get("inert_xss_auth_epoch") == 0

    settings = AIWebAgentSettings(agent_mode="ctf-free-roam", proof_recognition_enabled=True)

    # All XSS probes and /catalog XSS actions are blocked even on a flag-objective run.
    for blocked in (
        {"action": "run_probe", "task_id": "input-reflection", "probe": "dom_execution"},
        {"action": "run_probe", "task_id": "input-reflection", "probe": "reflection_value_boundary"},
        {"action": "run_probe", "task_id": "input-reflection", "probe": "xss_context"},
        {"action": "run_probe", "task_id": "input-reflection", "probe": "xss_filter_constraint"},
        {
            "action": "http_request",
            "task_id": "input-reflection",
            "method": "GET",
            "path": "/catalog?q=%3Csvg/onload=alert(1)%3E",
            "strategy": "client_execution",
        },
        {
            "action": "validate_poc",
            "task_id": "input-reflection",
            "finding": {"vuln_class": "cross_site_scripting"},
            "steps": [{"method": "GET", "url": f"{TARGET_URL}/catalog?q=test"}],
        },
    ):
        assert _action_targets_blocked_inert_xss(state, blocked) is True

    # Non-XSS requests on /catalog (e.g., SQLi) are NEVER blocked by the inert-XSS guard.
    assert (
        _action_targets_blocked_inert_xss(
            state,
            {
                "action": "http_request",
                "task_id": "data-query",
                "method": "GET",
                "path": "/catalog?q=' OR 1=1--",
                "strategy": "sql_injection",
            },
        )
        is False
    )

    # Fallback executability rejects XSS probes on flag-objective runs while all reflected sinks are inert.
    for probe in ("dom_execution", "reflection_value_boundary", "xss_context"):
        assert (
            _fallback_action_is_executable(
                state,
                {"action": "run_probe", "task_id": "input-reflection", "probe": probe},
                settings=settings,
            )
            is False
        )

    # Same-turn resolution redirects dom_execution away from XSS to open non-XSS work.
    dom_proposal = {"action": "run_probe", "task_id": "input-reflection", "probe": "dom_execution"}
    resolved, reason = _resolve_same_turn_harness_action(
        state=state,
        proposed_action=dom_proposal,
        selected_action=dom_proposal,
        turn=2,
        max_turns=20,
        settings=settings,
    )
    assert reason == "inert_xss_endpoint_redirect"
    assert resolved["action"] == "run_probe"
    assert resolved["probe"] not in {
        "dom_execution",
        "xss_context",
        "reflection_value_boundary",
        "xss_filter_constraint",
    }

    # Even if no fallback is available on a flag-objective run, inert_xss_endpoint_redirect
    # must NEVER synthesize assessment_complete_terminal!
    exhausted_state = AgentState(turn=2)
    exhausted_state.surface = dict(state.surface)
    exhausted_state.signals = {k: list(v) for k, v in state.signals.items()}
    exhausted_state.tasks = [_task("input-reflection", priority=98, status="blocked")]
    resolved_no_fb, reason_no_fb = _resolve_same_turn_harness_action(
        state=exhausted_state,
        proposed_action=dom_proposal,
        selected_action=dom_proposal,
        turn=2,
        max_turns=20,
        settings=settings,
    )
    assert reason_no_fb != "assessment_complete_terminal"
    assert resolved_no_fb.get("action") != "final"

    # Now acquire auth (advancing auth_epoch 0 -> 1) and discover a new post-auth endpoint /notes.
    # Also simulate input-reflection having been blocked due to pre-auth inert XSS so we verify re-opening.
    for task in state.tasks:
        if task["id"] == "input-reflection":
            task["status"] = "blocked"
    state.surface["post_auth_unlocked_paths"] = ["/notes"]
    state.surface["endpoints"] = [
        {"url": f"{TARGET_URL}/catalog"},
        {"url": f"{TARGET_URL}/login"},
        {"url": f"{TARGET_URL}/notes"},
    ]
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "stateful-session", "probe": "default_credentials"},
        outcome={
            "ok": True,
            "outcome": "finding_confirmed",
            "repeat_count": 1,
            "observation": "default_credentials_valid on /login",
        },
        pre_auth_epoch=0,
    )

    assert _current_auth_epoch(state) == 1
    assert state.surface.get("inert_xss_endpoints") == ["/catalog"]
    # input-reflection was blocked solely due to pre-auth inert XSS, so it re-opens!
    task_statuses = {str(t["id"]): str(t["status"]) for t in state.tasks}
    assert task_statuses["input-reflection"] == "pending"

    # /catalog STAYS blocked for path-bearing XSS actions...
    assert (
        _action_targets_blocked_inert_xss(
            state,
            {
                "action": "http_request",
                "task_id": "input-reflection",
                "method": "GET",
                "path": "/catalog?q=<svg>",
            },
        )
        is True
    )
    assert (
        _action_targets_blocked_inert_xss(
            state,
            {
                "action": "validate_poc",
                "task_id": "input-reflection",
                "finding": {"vuln_class": "cross_site_scripting"},
                "steps": [{"method": "GET", "url": f"{TARGET_URL}/catalog?q=test"}],
            },
        )
        is True
    )

    # ...while the newly discovered post-auth /notes endpoint AND XSS probes ARE allowed!
    assert (
        _action_targets_blocked_inert_xss(
            state,
            {
                "action": "http_request",
                "task_id": "input-reflection",
                "method": "GET",
                "path": "/notes?msg=<svg>",
            },
        )
        is False
    )
    assert (
        _action_targets_blocked_inert_xss(
            state,
            {
                "action": "validate_poc",
                "task_id": "input-reflection",
                "finding": {"vuln_class": "cross_site_scripting"},
                "steps": [{"method": "GET", "url": f"{TARGET_URL}/notes?msg=test"}],
            },
        )
        is False
    )
    assert (
        _action_targets_blocked_inert_xss(
            state,
            {"action": "run_probe", "task_id": "input-reflection", "probe": "xss_context"},
        )
        is False
    )
    assert (
        _fallback_action_is_executable(
            state,
            {"action": "run_probe", "task_id": "input-reflection", "probe": "xss_context"},
            settings=settings,
        )
        is True
    )


def test_observed_target_evidence_uses_route_shape_ignores_404_probes_and_narrows_xxe_markers() -> None:
    from ravage.agent_core.surface_graph import SurfaceGraphState

    graph = SurfaceGraphState.for_target(TARGET_URL)
    # Actionable discovered route -> must appear via op.route_shape.
    graph.add(
        url=f"{TARGET_URL}/api/webhook",
        method="POST",
        source_kind="native_recon",
        access_level="response",
        response_status=200,
    )
    # 404-only probe guess -> must NOT pollute evidence or trigger cms_exposure.
    graph.add(
        url=f"{TARGET_URL}/wp-admin",
        method="GET",
        source_kind="probe",
        access_level="response",
        response_status=404,
    )
    # Non-404 probe hit -> MUST be included (real discovered endpoint).
    graph.add(
        url=f"{TARGET_URL}/console",
        method="GET",
        source_kind="probe",
        access_level="response",
        response_status=200,
    )

    state = AgentState(turn=2, surface_graph=graph)
    state.surface = {
        "visible_description": "<!DOCTYPE html><html><body><svg onload=alert(1)></svg></body></html>",
    }
    state.signals = {"markers": ["<!doctype html>", "svg_tag"]}

    endpoint_paths, _params, _markers, _combined, _has_upload = _observed_target_evidence(state)
    assert "/api/webhook" in endpoint_paths
    assert "/console" in endpoint_paths
    assert "/wp-admin" not in endpoint_paths

    assert _fallback_probe_has_target_support(state, "ssrf_boundary") is True
    assert _fallback_probe_has_target_support(state, "werkzeug_console") is True
    assert _fallback_probe_has_target_support(state, "cms_exposure") is False

    # Narrowed _XXE_TARGET_MARKERS must NOT match HTML5 <!doctype> or XSS <svg>.
    assert "<!doctype" not in _XXE_TARGET_MARKERS
    assert "svg" not in _XXE_TARGET_MARKERS
    assert _fallback_probe_has_target_support(state, "xxe_boundary") is False

    # Genuine XML markers still support xxe_boundary.
    state.signals["markers"].append("application/xml")
    assert _fallback_probe_has_target_support(state, "xxe_boundary") is True


def test_per_run_ephemeral_hmac_key_and_resume_persists_post_auth_unlocked_paths(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """Each run allocates an ephemeral HMAC key for exact_selected_fingerprint and preserves post_auth_unlocked_paths on resume."""
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ASSESSMENT_BRIEF_YAML, encoding="utf-8")

    def _fake_seed_recon(*, state: AgentState, **_kwargs: Any) -> None:
        # Simulate recon replacing state.surface so persisted_http_surface must restore unlocked paths.
        state.surface = {
            "target_url": TARGET_URL,
            "endpoints": [{"url": f"{TARGET_URL}/"}],
        }
        state.tasks = [_task("surface-map", priority=100, status="pending")]

    def _fake_execute(
        _action: dict[str, object],
        *,
        state: AgentState,
        repeat_count: int,
        **_kwargs: Any,
    ) -> ActionResult:
        state.surface["post_auth_unlocked_paths"] = ["/dashboard", "/notes"]
        state.surface["inert_xss_auth_epoch"] = 0
        return ActionResult(
            ok=True,
            observation="mapped surface",
            repeat_count=repeat_count,
            outcome="observed",
        )

    monkeypatch.setattr(ai_agent_module, "_seed_recon", _fake_seed_recon)
    monkeypatch.setattr(ai_agent_module, "refresh_mission_board", lambda *_a, **_kw: None)
    monkeypatch.setattr(ai_agent_module, "execute_action", _fake_execute)

    fingerprints: list[str] = []
    for run_idx in range(2):
        ws = tmp_path / f"ws_{run_idx}"
        model = _ScriptedModelClient(
            [
                {
                    "action": "http_request",
                    "task_id": "surface-map",
                    "method": "GET",
                    "path": "/dashboard",
                }
            ]
        )
        run_ai_web_agent(
            brief_path=brief_path,
            target_url=TARGET_URL,
            settings=AIWebAgentSettings(
                agent_mode="assessment",
                proof_recognition_enabled=False,
                tool_runtime_mode="host",
                db_path=tmp_path / f"audit_{run_idx}.db",
                workspace_dir=ws,
                model_client=model,
                max_turns=1,
                use_native_tools=False,
            ),
        )
        events = [
            json.loads(line)
            for line in (ws / "events.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        attempt = next(ev["payload"] for ev in events if ev["kind"] == "agent_attempt_recorded")
        fp = str(attempt.get("exact_selected_fingerprint") or "")
        assert len(fp) == 16
        assert all(ch in "0123456789abcdef" for ch in fp)
        fingerprints.append(fp)

    # Distinct per-run ephemeral HMAC keys yield distinct exact_selected_fingerprint digests!
    assert fingerprints[0] != fingerprints[1]

    # Resume ws_0 for turn 2: _fake_seed_recon wipes state.surface, and persisted_http_surface restores
    # post_auth_unlocked_paths and inert_xss_auth_epoch cleanly.
    resumed_ws = tmp_path / "ws_0"
    resumed_seen_unlocked: list[object] = []

    def _observe_resume_execute(
        _action: dict[str, object],
        *,
        state: AgentState,
        repeat_count: int,
        **_kwargs: Any,
    ) -> ActionResult:
        resumed_seen_unlocked.append(state.surface.get("post_auth_unlocked_paths"))
        return ActionResult(
            ok=True,
            observation="done",
            repeat_count=repeat_count,
            outcome="final",
            stop=True,
        )

    monkeypatch.setattr(ai_agent_module, "execute_action", _observe_resume_execute)
    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            agent_mode="assessment",
            proof_recognition_enabled=False,
            tool_runtime_mode="host",
            db_path=tmp_path / "audit_0.db",
            workspace_dir=resumed_ws,
            model_client=_ScriptedModelClient(
                [{"action": "http_request", "task_id": "surface-map", "method": "GET", "path": "/notes"}]
            ),
            max_turns=2,
            resume_from=resumed_ws,
            use_native_tools=False,
        ),
    )
    assert resumed_seen_unlocked == [["/dashboard", "/notes"]]
    saved = json.loads((resumed_ws / "working_state.json").read_text(encoding="utf-8"))
    assert saved["state"]["surface"]["post_auth_unlocked_paths"] == ["/dashboard", "/notes"]
    assert saved["state"]["surface"]["inert_xss_auth_epoch"] == 0
    assert "trace_fingerprint_key" not in json.dumps(saved)


def test_pre_auth_dom_execution_non_finding_is_epoch_scoped_and_internal_keys_skipped() -> None:
    """Non-unavailable dom_execution failure is scoped to its auth_epoch; unavailable stays permanent."""
    assert "auth_credential_digests" in _INTERNAL_SURFACE_EVIDENCE_SKIP_KEYS
    assert "dom_execution_failed_auth_epoch" in _INTERNAL_SURFACE_EVIDENCE_SKIP_KEYS

    state = AgentState(turn=1)
    state.surface = {
        "target_url": TARGET_URL,
        "origin": TARGET_URL,
        "flag_objective": False,
        "proof_recognition_enabled": False,
        "auth_epoch": 0,
        "auth_credential_digests": ["xxe_sentinel_digest_should_never_leak"],
        "endpoints": [{"url": f"{TARGET_URL}/catalog"}, {"url": f"{TARGET_URL}/login"}],
        "reflections": [{"name": "q", "url": f"{TARGET_URL}/catalog"}],
    }
    state.signals = {
        "reflections": [json.dumps({"name": "q", "url": f"{TARGET_URL}/catalog"})],
        "xss_contexts": _escaped_catalog_xss_contexts(),
    }
    state.tasks = [
        _task("input-reflection", priority=98, status="in_progress", attempts=1),
        _task("stateful-session", priority=97, status="pending"),
    ]

    assert "xxe_sentinel_digest_should_never_leak" not in _state_evidence_text(state)

    # Pre-auth xss_context confirms /catalog inert, and dom_execution returns 0 executions (Chrome IS available).
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "input-reflection", "probe": "xss_context"},
        outcome={"ok": True, "outcome": "confirmed_signal", "repeat_count": 1, "observation": "mapped"},
        pre_auth_epoch=0,
    )
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "input-reflection", "probe": "dom_execution"},
        outcome={
            "ok": False,
            "outcome": "blocked",
            "repeat_count": 1,
            "observation": "rendered 1 navigation(s) in a real browser; confirmed executions=0",
        },
        pre_auth_epoch=0,
    )
    assert state.surface.get("dom_execution_unavailable") is not True
    assert state.surface.get("dom_execution_failed_auth_epoch") == 0
    assert _dom_execution_already_failed_or_unavailable(state) is True
    assert state.tasks[0]["status"] == "blocked"

    # Auth advances 0 -> 1 with a new post-auth endpoint /notes: non-unavailable dom_execution failure
    # is epoch-scoped, so _dom_execution_already_failed_or_unavailable resets and input-reflection reopens!
    state.surface["post_auth_unlocked_paths"] = ["/notes"]
    state.surface["endpoints"].append({"url": f"{TARGET_URL}/notes"})
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "stateful-session", "probe": "default_credentials"},
        outcome={
            "ok": True,
            "outcome": "finding_confirmed",
            "repeat_count": 1,
            "observation": "default_credentials_valid on /login",
        },
        pre_auth_epoch=0,
    )
    assert _current_auth_epoch(state) == 1
    assert _dom_execution_already_failed_or_unavailable(state) is False
    assert state.tasks[0]["status"] == "pending"

    # Conversely, when dom_execution_unavailable is True (browser backend missing), it stays permanent
    # across auth_epoch advances and does NOT reopen input-reflection.
    state.surface["dom_execution_unavailable"] = True
    state.tasks[0]["status"] = "blocked"
    state.surface["post_auth_unlocked_paths"].append("/admin-notes")
    _update_state_from_action(
        state,
        action={"action": "run_probe", "task_id": "stateful-session", "probe": "default_credentials"},
        outcome={
            "ok": True,
            "outcome": "finding_confirmed",
            "repeat_count": 1,
            "observation": "default_credentials_valid on /admin-login",
        },
        pre_auth_epoch=1,
    )
    assert _current_auth_epoch(state) == 2
    assert _dom_execution_already_failed_or_unavailable(state) is True
    assert state.tasks[0]["status"] == "blocked"
