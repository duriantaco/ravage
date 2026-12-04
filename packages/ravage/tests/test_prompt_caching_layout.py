from __future__ import annotations

import json
from dataclasses import replace
from io import StringIO
from typing import TYPE_CHECKING, Any

import pytest
from ai_agent_fixtures import BRIEF_YAML, VulnerableOpenApiHttpClient
from ravage.agent_core.agent_state import AgentState
from ravage.agent_core.agent_tasks import refresh_mission_board
from ravage.agent_core.ai_agent import (
    STATIC_REFERENCE_DELIMITER,
    AIWebAgentSettings,
    ChatMessage,
    ModelReply,
    ToolCall,
    _build_messages,
    _parse_static_reference,
    _render_model_messages,
    run_ai_web_agent,
)
from ravage.agent_core.evidence_lead_lock import EvidenceLead, _lead_fingerprint
from ravage.model_core.providers import ResolvedModelRoute
from ravage.run_data.brief import load_engagement_brief
from ravage.runtime import FakeToolRuntime

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path

ACTIVE_BRIEF_YAML = BRIEF_YAML.replace(
    "no_destructive_actions: true",
    "no_destructive_actions: false",
)
TARGET_URL = "http://127.0.0.1:8765"


def _route() -> ResolvedModelRoute:
    return ResolvedModelRoute(
        requested_tier="mid",
        selected_tier="mid",
        ordinal=0,
        provider="openai",
        model="gpt-5.4",
        base_url=None,
        api_key_env="OPENAI_API_KEY",
        missing_env=(),
        reasoning_effort=None,
        max_output_tokens=2048,
        output_token_limit_parameter="max_output_tokens",
        input_cost_per_1m_tokens=2.5,
        output_cost_per_1m_tokens=15.0,
        timeout_seconds=30.0,
        max_retries=1,
    )


def _make_turn_states() -> list[AgentState]:
    """Create three progressively mutated states representing Turns 1, 2, and 3."""
    turn1 = AgentState(turn=1, phase="recon")
    turn1.surface = {
        "target_url": TARGET_URL,
        "origin": TARGET_URL,
        "flag_objective": False,
        "pages": [{"url": f"{TARGET_URL}/", "status": 200}],
        "forms": [
            {
                "action": f"{TARGET_URL}/search",
                "method": "GET",
                "inputs": [{"name": "q", "type": "text"}],
            }
        ],
        "endpoints": [
            {"url": f"{TARGET_URL}/search"},
            {"url": f"{TARGET_URL}/login"},
        ],
    }
    turn1.last_observation = {"summary": "Initial homepage fetched (200 OK).", "snippet": "<html>"}
    refresh_mission_board(
        turn1,
        description="Authorized assessment of sample application.",
        surface=turn1.surface,
    )

    turn2 = AgentState(
        turn=2,
        phase="exploit",
        summary="Reflected input and login form observed.",
        facts=["GET /search?q=test reflects query value", "POST /login accepts username/password"],
        hypotheses=["SQL injection on /search?q", "Default credentials on /login"],
        actions=[
            {
                "turn": 1,
                "action": "run_probe",
                "probe": "surface_map",
                "task_id": "surface-map",
                "outcome": "new_surface",
                "repeat_count": 1,
            }
        ],
        signals={
            "pages": [f"{TARGET_URL}/", f"{TARGET_URL}/search", f"{TARGET_URL}/login"],
            "forms": ["/search", "/login"],
            "parameters": ["q", "username", "password"],
            "reflections": ["q"],
            "cookies": ["session=abc"],
            "markers": ["login", "username", "password", "search"],
        },
        primitives={"sqli_candidate": 1},
        last_observation={
            "summary": "Turn 2 observation: sqlite syntax error on quote in q.",
            "snippet": "sqlite3.OperationalError",
        },
    )
    turn2.surface = {
        **turn1.surface,
        "forms": [
            *turn1.surface["forms"],
            {
                "action": f"{TARGET_URL}/login",
                "method": "POST",
                "inputs": [
                    {"name": "username", "type": "text"},
                    {"name": "password", "type": "password"},
                ],
            },
        ],
        "completed_probes_by_epoch": {"0": ["surface_map"]},
    }
    refresh_mission_board(
        turn2,
        description="Authorized assessment of sample application.",
        surface=turn2.surface,
    )

    turn3 = AgentState(
        turn=3,
        phase="verify",
        summary="SQLi confirmed on /search; pivoting to auth/session.",
        facts=[
            *turn2.facts,
            "Confirmed SQL injection differential on GET /search",
        ],
        hypotheses=["Default credentials or SQLi auth bypass on /login"],
        actions=[
            *turn2.actions,
            {
                "turn": 2,
                "action": "run_probe",
                "probe": "sqli_differential",
                "task_id": "data-query",
                "outcome": "finding_confirmed",
                "repeat_count": 1,
            },
        ],
        signals={
            **turn2.signals,
            "markers": [*turn2.signals["markers"], "sqli_confirmed"],
        },
        primitives={"sqli_confirmed": 2},
        last_observation={
            "summary": "Turn 3 observation: /search SQLi closed; moving to /login.",
            "snippet": "closed",
        },
    )
    turn3.surface = {
        **turn2.surface,
        "completed_probes_by_epoch": {"0": ["surface_map", "sqli_differential"]},
        "confirmed_finding_tasks": ["data-query"],
        "closed_routes": [
            {"method": "GET", "endpoint": "/search", "family": "sql_injection"},
        ],
    }
    refresh_mission_board(
        turn3,
        description="Authorized assessment of sample application.",
        surface=turn3.surface,
    )
    return [turn1, turn2, turn3]


@pytest.mark.parametrize("use_native_tools", [True, False])
def test_system_prefix_is_byte_identical_across_mutating_turns(
    tmp_path: Path,
    *,
    use_native_tools: bool,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    brief = load_engagement_brief(brief_path)
    settings = AIWebAgentSettings(use_native_tools=use_native_tools)

    turns = _make_turn_states()
    built = [
        _build_messages(
            brief=brief,
            brief_path=brief_path,
            target_url=TARGET_URL,
            state=state,
            settings=settings,
            route=_route(),
            traffic_budget={
                "mode": "observe",
                "physical_request_count": idx * 5,
                "max_physical_requests": 100,
                "remaining_physical_requests": 100 - idx * 5,
            },
        )
        for idx, state in enumerate(turns, start=1)
    ]

    # System message MUST be 100% byte-identical across Turns 1, 2, 3.
    sys1, sys2, sys3 = (m[0]["content"] for m in built)
    assert sys1 == sys2
    assert sys2 == sys3
    assert STATIC_REFERENCE_DELIMITER in sys1

    # Even with an active evidence lead lock on a turn, the system message stays byte-identical.
    locked_state = turns[1]
    lead = EvidenceLead(
        fingerprint="",
        family="sql_injection",
        probe="sqli_differential",
        finding_type="sql_injection",
        method="GET",
        origin=TARGET_URL,
        endpoint="/search",
        inputs=("q",),
        input_locations=(("query", "q"),),
        request_inputs=(("query", "q"),),
        body_encoding="none",
        source_kind="tool_run_probe",
        source_observation_id="obs-1",
        stage="verify",
        status="active",
    )
    lead = replace(lead, fingerprint=_lead_fingerprint(lead))
    locked_state.surface["evidence_lead_lock"] = lead.to_json()
    locked_messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=locked_state,
        settings=settings,
        route=_route(),
    )
    assert locked_messages[0]["content"] == sys1
    locked_user = json.loads(locked_messages[1]["content"])
    assert "evidence_lead_lock" in locked_user
    if use_native_tools:
        assert "action_schema" not in locked_user
    else:
        assert "action_schema" in locked_user

    # User messages MUST differ across turns as dynamic state mutates.
    usr1, usr2, usr3 = (m[1]["content"] for m in built)
    assert usr1 != usr2
    assert usr2 != usr3


def test_user_payload_is_compact_ordered_json_and_smaller_than_pretty_printed(
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    brief = load_engagement_brief(brief_path)
    state = _make_turn_states()[1]

    messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state,
        settings=AIWebAgentSettings(use_native_tools=True),
        route=_route(),
    )

    user_raw = messages[1]["content"]
    assert "\n  " not in user_raw
    parsed = json.loads(user_raw)
    assert isinstance(parsed, dict)
    # Compact JSON round-trips byte-for-byte with separators=(",", ":") and preserved order.
    assert user_raw == json.dumps(parsed, separators=(",", ":"))

    keys = list(parsed.keys())
    # Must NOT be alphabetically sorted (active_tasks would precede target_url).
    assert keys != sorted(keys)
    # Most-stable keys appear first, most-volatile keys appear last.
    assert keys.index("target_url") < keys.index("working_state")
    assert keys.index("mode") < keys.index("working_state")
    assert keys.index("working_state") < keys.index("active_tasks")
    assert keys.index("active_tasks") < keys.index("planner_directives")
    assert keys.index("planner_directives") < keys.index("recommended_specialists")

    # Compact payload is dramatically smaller than legacy pretty-printed combined JSON.
    static_ref = _parse_static_reference(messages[0]["content"])
    legacy_pretty_size = len(
        json.dumps({**static_ref, **parsed}, indent=2, sort_keys=True)
    )
    new_total_size = len(messages[0]["content"]) + len(user_raw)
    assert len(user_raw) < legacy_pretty_size * 0.45
    assert new_total_size < legacy_pretty_size * 0.90
    # Over half of the prompt now sits in the static cached system prefix.
    assert len(messages[0]["content"]) > len(user_raw)


def test_action_schema_and_tool_guidance_respect_use_native_tools_flag(
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    brief = load_engagement_brief(brief_path)
    state = _make_turn_states()[0]

    native_messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state,
        settings=AIWebAgentSettings(use_native_tools=True),
        route=_route(),
    )
    native_static = _parse_static_reference(native_messages[0]["content"])
    native_user = json.loads(native_messages[1]["content"])
    assert "action_schema" not in native_static
    assert "action_schema" not in native_user
    assert '"action_schema"' not in native_messages[0]["content"]
    assert '"action_schema"' not in native_messages[1]["content"]
    native_guidance = native_static["tool_guidance"]
    assert isinstance(native_guidance, list)
    assert "Return exactly one JSON object and no markdown." not in native_guidance
    assert any("calling exactly one provided tool" in str(item) for item in native_guidance)

    legacy_messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state,
        settings=AIWebAgentSettings(use_native_tools=False),
        route=_route(),
    )
    legacy_static = _parse_static_reference(legacy_messages[0]["content"])
    legacy_user = json.loads(legacy_messages[1]["content"])
    assert "action_schema" in legacy_static
    assert isinstance(legacy_static["action_schema"], dict)
    assert "http_request" in legacy_static["action_schema"]
    assert "action_schema" not in legacy_user
    legacy_guidance = legacy_static["tool_guidance"]
    assert isinstance(legacy_guidance, list)
    assert "Return exactly one JSON object and no markdown." in legacy_guidance


def test_no_structural_duplication_between_working_state_active_tasks_and_specialists(
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    brief = load_engagement_brief(brief_path)
    state = _make_turn_states()[1]

    messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state,
        settings=AIWebAgentSettings(use_native_tools=True),
        route=_route(),
    )
    static_ref = _parse_static_reference(messages[0]["content"])
    user = json.loads(messages[1]["content"])

    # Static reference keys live ONLY in system, NOT duplicated in user.
    for static_key in (
        "scope",
        "scoped_service_ports",
        "objective",
        "rules",
        "description",
        "win_condition",
        "methodology",
        "available_probes",
        "available_specialists",
        "tool_guidance",
    ):
        assert static_key in static_ref
        assert static_key not in user

    # working_state.mission_board keeps counts but does NOT duplicate active_tasks.
    working_state = user["working_state"]
    assert isinstance(working_state, dict)
    assert "tasks" not in working_state
    mission_board = working_state["mission_board"]
    assert isinstance(mission_board, dict)
    assert "counts" in mission_board
    assert "active" not in mission_board
    assert "tasks" not in mission_board
    assert isinstance(user["active_tasks"], list) and len(user["active_tasks"]) > 0
    # last_observation is at the volatile tail of working_state.
    ws_keys = list(working_state.keys())
    assert ws_keys[-1] == "last_observation"

    # available_specialists in system is compact (no verbose triggers/score/stage).
    specialists = static_ref["available_specialists"]
    assert isinstance(specialists, list) and len(specialists) > 0
    for spec in specialists:
        assert set(spec.keys()) <= {"name", "probe", "task_id", "purpose", "handoff"}
        assert "triggers" not in spec
        assert "score" not in spec
        assert spec["name"] and spec["probe"] and spec["purpose"]

    # recommended_specialists in user omits verbose triggers list.
    recommended = user["recommended_specialists"]
    assert isinstance(recommended, list)
    for rec in recommended:
        assert "triggers" not in rec
        assert "probe" in rec


def test_passive_mode_static_prefix_and_native_tools_contract(tmp_path: Path) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(BRIEF_YAML, encoding="utf-8")
    brief = load_engagement_brief(brief_path)

    state1 = AgentState(turn=1, facts=["Observed /"], last_observation={"summary": "GET / -> 200"})
    state2 = AgentState(
        turn=2,
        facts=["Observed /", "Observed /robots.txt"],
        last_observation={"summary": "GET /robots.txt -> 200"},
    )

    native_t1 = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state1,
        settings=AIWebAgentSettings(use_native_tools=True),
        route=_route(),
    )
    native_t2 = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state2,
        settings=AIWebAgentSettings(use_native_tools=True),
        route=_route(),
    )
    assert native_t1[0]["content"] == native_t2[0]["content"]
    assert "action_schema" not in _parse_static_reference(native_t1[0]["content"])
    assert "action_schema" not in json.loads(native_t1[1]["content"])
    assert "\n  " not in native_t1[1]["content"]

    legacy_t1 = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state1,
        settings=AIWebAgentSettings(use_native_tools=False),
        route=_route(),
    )
    legacy_t2 = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state2,
        settings=AIWebAgentSettings(use_native_tools=False),
        route=_route(),
    )
    assert legacy_t1[0]["content"] == legacy_t2[0]["content"]
    assert "action_schema" in _parse_static_reference(legacy_t1[0]["content"])
    assert "action_schema" not in json.loads(legacy_t1[1]["content"])


def test_render_model_messages_preserves_insertion_order_and_compact_json() -> None:
    user = {"z_stable": "first", "a_volatile": {"nested": [1, 2, 3]}}
    messages = _render_model_messages(
        system="sys",
        user=user,
        settings=AIWebAgentSettings(),
    )
    assert messages[0] == {"role": "system", "content": "sys"}
    assert messages[1]["content"] == '{"z_stable":"first","a_volatile":{"nested":[1,2,3]}}'


def test_run_ai_web_agent_wires_native_tools_flag_into_prompt_layout(
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")

    native_seen: list[list[ChatMessage]] = []

    class _NativeClient:
        def __init__(self) -> None:
            self.calls = 0

        def complete(
            self,
            *,
            messages: Sequence[ChatMessage],
            route: ResolvedModelRoute,
            tools: Sequence[Mapping[str, Any]] | None = None,
            tool_choice: str | Mapping[str, Any] | None = None,
        ) -> ModelReply:
            del route, tools, tool_choice
            native_seen.append(list(messages))
            self.calls += 1
            if self.calls == 1:
                return ModelReply(
                    content="",
                    tool_calls=(
                        ToolCall(
                            id="call_1",
                            name="http_request",
                            arguments={
                                "task_id": "surface-map",
                                "method": "GET",
                                "url": f"{TARGET_URL}/",
                            },
                        ),
                    ),
                )
            return ModelReply(
                content="",
                tool_calls=(
                    ToolCall(
                        id="call_2",
                        name="final",
                        arguments={"summary": "done"},
                    ),
                ),
            )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "native.db",
            workspace_dir=tmp_path / "ws_native",
            model_client=_NativeClient(),
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=2,
            use_native_tools=True,
        ),
    )

    assert len(native_seen) == 2
    # Byte-identical system prefix across turns during live loop.
    assert native_seen[0][0].content == native_seen[1][0].content
    assert "action_schema" not in _parse_static_reference(native_seen[0][0].content)
    assert "action_schema" not in json.loads(native_seen[0][1].content)
    assert "\n  " not in native_seen[0][1].content

    # Legacy plain-text client (does not accept `tools` kwarg) receives action_schema in system.
    legacy_seen: list[list[dict[str, str]]] = []

    class _LegacyClient:
        def chat(self, messages: list[dict[str, str]]) -> ModelReply:
            legacy_seen.append(list(messages))
            return ModelReply(content='{"action":"final","summary":"done"}')

    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "legacy.db",
            workspace_dir=tmp_path / "ws_legacy",
            model_client=_LegacyClient(),
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=1,
            use_native_tools=True,
        ),
    )
    assert len(legacy_seen) == 1
    assert "action_schema" in _parse_static_reference(legacy_seen[0][0]["content"])
    assert "action_schema" not in json.loads(legacy_seen[0][1]["content"])


def test_system_prefix_is_byte_identical_across_core_and_recovery_turns(
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    brief = load_engagement_brief(brief_path)
    state = _make_turn_states()[1]
    settings = AIWebAgentSettings(use_native_tools=True)

    core_messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state,
        settings=settings,
        route=_route(),
    )
    recovery_messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state,
        settings=settings,
        route=_route(),
        recovery_context={
            "role": "closure",
            "objective": {
                "task_id": "data-query",
                "probe": "sqli_differential",
                "instruction": "Verify SQL injection on /search?q with minimal replay.",
            },
            "remaining_lease": 2,
        },
    )

    assert recovery_messages[0]["content"] == core_messages[0]["content"]
    recovery_user = json.loads(recovery_messages[1]["content"])
    assert "fresh bounded role" in str(recovery_user["recovery_role_notice"])
    assert recovery_user["recovery_assignment"]["role"] == "closure"
    assert recovery_user["objective"] == "Verify SQL injection on /search?q with minimal replay."


def test_system_prefix_is_byte_identical_across_normal_and_source_context_observation_turns(
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    brief = load_engagement_brief(brief_path)
    settings = AIWebAgentSettings(allow_source_to_model=True, use_native_tools=True)

    state_turn0 = _make_turn_states()[0]
    state_turn0.surface["source_context"] = {
        "snapshot_id": "snap-1",
        "observation_chars_used": 0,
        "observation_chars_limit": 20000,
    }
    turn0 = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state_turn0,
        settings=settings,
        route=_route(),
    )

    state_turn1 = _make_turn_states()[1]
    state_turn1.surface["source_context"] = {
        "snapshot_id": "snap-1",
        "observation_chars_used": 420,
        "observation_chars_limit": 20000,
    }
    turn1_obs = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state_turn1,
        settings=settings,
        route=_route(),
        source_context_observation={"operation": "excerpt", "path": "app.py", "text": "def f(): pass"},
        source_context_http_routes=(("GET", "/hidden/admin"),),
        source_context_task_id="surface-map",
    )

    turn2_normal = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state_turn1,
        settings=settings,
        route=_route(),
    )

    assert turn0[0]["content"] == turn1_obs[0]["content"]
    assert turn1_obs[0]["content"] == turn2_normal[0]["content"]
    turn0_user = json.loads(turn0[1]["content"])
    assert any(
        "Before generic vulnerability probes, inspect the repository now" in str(d)
        for d in turn0_user["planner_directives"]
    )
    turn1_user = json.loads(turn1_obs[1]["content"])
    assert turn1_user["source_context_observation"]["operation"] == "excerpt"
    assert "action_schema" not in turn1_user


def test_authenticated_static_reference_is_structurally_redacted_before_json_serialization(
    tmp_path: Path,
) -> None:
    from ravage.auth.redaction import AuthArtifactRedactor
    from ravage.auth.secrets import SecretValue

    escaped_secret = 'svc-tok"quoted\\slash-9911'
    redactor = AuthArtifactRedactor()
    redactor.register_secret_values((SecretValue(escaped_secret),))

    class _RedactingAuth:
        identity = "service"

        @staticmethod
        def redact_prompt(value: object) -> object:
            return redactor.redact_prompt(value)

        @staticmethod
        def redact_prompt_text(value: str) -> str:
            return redactor.redact_prompt_text(value)

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(
        (
            'engagement_id: "11111111-1111-4111-8111-111111111111"\n'
            "scope:\n"
            "  in_scope:\n"
            f'    - "{TARGET_URL}"\n'
            "  out_of_scope: []\n"
            "roe:\n"
            "  max_rps: 20\n"
            "  no_destructive_actions: false\n"
            '  data_handling: "placeholders_only"\n'
            "objectives:\n"
            '  - "sql_injection"\n'
            "budget:\n"
            "  max_cost_usd: 1.0\n"
            "  max_runtime_min: 10\n"
            "context:\n"
            f'  description: "Authorized app with leaked token {escaped_secret.replace(chr(92), chr(92)*2).replace(chr(34), chr(92)+chr(34))} and Cookie: sid=xyz"\n'
            "  rules:\n"
            f'    - "Never echo {escaped_secret.replace(chr(92), chr(92)*2).replace(chr(34), chr(92)+chr(34))} in reports."\n'
        ),
        encoding="utf-8",
    )
    brief = load_engagement_brief(brief_path)
    state = _make_turn_states()[0]
    messages = _build_messages(
        brief=brief,
        brief_path=brief_path,
        target_url=TARGET_URL,
        state=state,
        settings=AIWebAgentSettings(authentication=_RedactingAuth()),  # type: ignore[arg-type]
        route=_route(),
    )

    system_content = messages[0]["content"]
    user_content = messages[1]["content"]
    json_escaped_secret = json.dumps(escaped_secret)[1:-1]
    assert escaped_secret not in system_content
    assert json_escaped_secret not in system_content
    assert escaped_secret not in user_content
    assert json_escaped_secret not in user_content

    # Must remain valid JSON that round-trips cleanly through _parse_static_reference
    # (no corruption from regex redaction running across single-line JSON quotes).
    static_ref = _parse_static_reference(system_content)
    assert "[REDACTED]" in str(static_ref["description"])
    assert any("[REDACTED]" in str(rule) for rule in static_ref["rules"])
    assert static_ref["scope"] == {"in_scope": [TARGET_URL], "out_of_scope": []}


def test_model_reply_received_emits_cache_creation_input_tokens_end_to_end(
    tmp_path: Path,
) -> None:
    from uuid import UUID

    from ravage.agent_core.autonomous_graph.model_bridge import (
        AccountedGraphModel,
        GraphModelEndpoint,
    )

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    workspace = tmp_path / "ws_cache_tokens"
    audit_path = tmp_path / "audit.db"

    class _CacheReportingClient:
        def complete(
            self,
            *,
            messages: Sequence[ChatMessage],
            route: ResolvedModelRoute,
            tools: Sequence[Mapping[str, Any]] | None = None,
            tool_choice: str | Mapping[str, Any] | None = None,
        ) -> ModelReply:
            del messages, route, tools, tool_choice
            return ModelReply(
                content="",
                tool_calls=(
                    ToolCall(
                        id="call_final",
                        name="final",
                        arguments={"summary": "done"},
                    ),
                ),
                input_tokens=8000,
                cached_input_tokens=4500,
                cache_creation_input_tokens=2100,
                output_tokens=120,
                cost_usd=0.02,
                usage_reported=True,
                cost_known=True,
            )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=audit_path,
            workspace_dir=workspace,
            model_client=_CacheReportingClient(),
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=1,
            use_native_tools=True,
        ),
    )

    ws_events = [
        json.loads(line)
        for line in workspace.joinpath("events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    reply_events = [e for e in ws_events if e["kind"] == "model_reply_received"]
    assert reply_events
    assert reply_events[0]["payload"]["cache_creation_input_tokens"] == 2100
    assert reply_events[0]["payload"]["cached_input_tokens"] == 4500

    import sqlite3

    with sqlite3.connect(audit_path) as conn:
        rows = conn.execute(
            "SELECT payload_json FROM audit_log WHERE action = 'model_reply_received'"
        ).fetchall()
    assert rows
    audit_payload = json.loads(rows[0][0])
    assert audit_payload["cache_creation_input_tokens"] == 2100
    assert audit_payload["cached_input_tokens"] == 4500

    # Verify autonomous_graph AccountedGraphModel also records cache_creation_input_tokens.
    graph_events: list[tuple[str, dict[str, Any]]] = []

    class _GraphAudit:
        def __init__(self) -> None:
            self.records: list[dict[str, Any]] = []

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

    class _GraphClient:
        def complete(
            self,
            *,
            messages: Sequence[ChatMessage],
            route: ResolvedModelRoute,
        ) -> ModelReply:
            del messages, route
            return ModelReply(
                content='{"action":"complete","summary":"done"}',
                input_tokens=5000,
                cached_input_tokens=1000,
                cache_creation_input_tokens=1750,
                output_tokens=80,
                cost_usd=0.01,
                usage_reported=True,
                cost_known=True,
            )

    import asyncio

    graph_audit = _GraphAudit()
    graph_model = AccountedGraphModel(
        client=_GraphClient(),
        route=_route(),
        audit=graph_audit,  # type: ignore[arg-type]
        engagement_id=UUID("11111111-1111-4111-8111-111111111111"),
        record_event=lambda kind, payload: graph_events.append((kind, dict(payload))),
    )
    asyncio.run(
        graph_model(
            "node-1",
            [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "{}"},
            ],
        )
    )
    graph_reply_audit = [r for r in graph_audit.records if r["action"] == "model_reply_received"]
    assert graph_reply_audit
    assert graph_reply_audit[0]["payload"]["cache_creation_input_tokens"] == 1750
    graph_reply_event = [
        payload for kind, payload in graph_events if kind == "autonomous_graph_model_reply_received"
    ]
    assert graph_reply_event
    assert graph_reply_event[0]["cache_creation_input_tokens"] == 1750

