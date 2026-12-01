from __future__ import annotations

import json
from typing import TYPE_CHECKING, cast

from ai_agent_fixtures import BRIEF_YAML, ScriptedModelClient
from ravage.agent_core import ai_agent
from ravage.agent_core.action_executor import ActionResult
from ravage.agent_core.agent_state import AgentState
from ravage.agent_core.ai_agent import (
    AIWebAgentSettings,
    _captured_proof_count,
    _final_is_premature,
    _is_duplicate_http_action_in_epoch,
    _repeat_context,
    _resolve_same_turn_harness_action,
    _update_state_from_action,
    run_ai_web_agent,
)

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

    import pytest
    from ravage.auth.runtime import ManagedAttackAuthentication


def test_premature_final_uses_open_surface_route_in_the_same_turn() -> None:
    state = AgentState(turn=3)
    state.surface["flag_objective"] = False
    state.tasks = [_task("surface-map", priority=100)]

    selected, reason = _resolve_same_turn_harness_action(
        state=state,
        proposed_action={"action": "final", "summary": "stop"},
        selected_action={
            "action": "invalid",
            "error": "final is premature while required assessment work remains",
        },
        turn=3,
        max_turns=40,
        settings=AIWebAgentSettings(),
    )

    assert reason == "premature_final_open_task_fallback"
    assert selected["action"] == "run_probe"
    assert selected["probe"] == "surface_map"
    assert selected["task_id"] == "surface-map"


def test_injected_model_final_uses_open_surface_route_in_the_same_turn() -> None:
    state = AgentState(turn=3)
    state.surface["flag_objective"] = False
    state.tasks = [_task("surface-map", priority=100)]
    proposed = {"action": "final", "summary": "stop"}

    selected, reason = _resolve_same_turn_harness_action(
        state=state,
        proposed_action=proposed,
        selected_action=proposed,
        turn=3,
        max_turns=40,
        settings=AIWebAgentSettings(),
    )

    assert reason == "premature_final_required_work_fallback"
    assert selected["action"] == "run_probe"
    assert selected["probe"] == "surface_map"
    assert selected["task_id"] == "surface-map"


def test_demo_stop_after_first_finding_turns_confirmation_terminal() -> None:
    state = AgentState(surface={"stop_after_first_finding": True})
    outcome = ActionResult(
        ok=True,
        observation="executor persisted a confirmed SQL injection finding",
        outcome="finding_confirmed",
    )

    terminal = ai_agent._stop_after_finding_outcome(state, outcome)  # noqa: SLF001

    assert terminal.stop is True
    assert terminal.outcome == "finding_confirmed"


def test_locked_primitive_precedes_a_higher_priority_open_recon_task() -> None:
    state = AgentState(turn=4)
    state.surface["flag_objective"] = False
    state.tasks = [
        _task("surface-map", priority=100),
        _task("data-query", priority=60),
    ]
    state.primitives["sqli_confirmed"] = 4

    selected, reason = _resolve_same_turn_harness_action(
        state=state,
        proposed_action={"action": "final", "summary": "stop"},
        selected_action={
            "action": "invalid",
            "error": "final is premature while required assessment work remains",
        },
        turn=4,
        max_turns=40,
        settings=AIWebAgentSettings(),
    )

    assert reason == "premature_final_open_task_fallback"
    assert selected["probe"] == "sqli_exploit"
    assert selected["task_id"] == "data-query"


def test_pending_closure_obligation_prevents_synthesized_final(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = AgentState(turn=5)
    state.surface["flag_objective"] = False
    state.tasks = [_task("surface-map", priority=100, status="done")]
    proposed = {"action": "run_probe", "probe": "surface_map"}
    monkeypatch.setattr(ai_agent, "pending_closure_obligation", lambda _state: object())

    selected, reason = _resolve_same_turn_harness_action(
        state=state,
        proposed_action=proposed,
        selected_action=proposed,
        turn=5,
        max_turns=40,
        settings=AIWebAgentSettings(),
    )

    assert selected == proposed
    assert reason is None


def test_pending_closure_obligation_rejects_an_injected_model_final(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = AgentState(turn=5)
    state.surface["flag_objective"] = False
    state.tasks = [_task("data-query", priority=100, status="done")]
    proposed = {"action": "final", "summary": "stop early"}
    monkeypatch.setattr(ai_agent, "pending_closure_obligation", lambda _state: object())

    selected, reason = _resolve_same_turn_harness_action(
        state=state,
        proposed_action=proposed,
        selected_action=proposed,
        turn=5,
        max_turns=40,
        settings=AIWebAgentSettings(),
    )

    assert selected["action"] == "invalid"
    assert reason == "premature_final_required_work_guard"


def test_live_tier_one_primitive_prevents_synthesized_final() -> None:
    state = AgentState(turn=5)
    state.surface["flag_objective"] = False
    state.tasks = [_task("api-behavior", priority=100, status="done")]
    state.primitives["jwt_observed"] = 5
    proposed = {"action": "run_probe", "probe": "surface_map"}

    selected, reason = _resolve_same_turn_harness_action(
        state=state,
        proposed_action=proposed,
        selected_action=proposed,
        turn=5,
        max_turns=40,
        settings=AIWebAgentSettings(),
    )

    assert selected == proposed
    assert reason is None


def test_injected_model_final_cannot_skip_a_live_primitive_route() -> None:
    state = AgentState(turn=5)
    state.surface["flag_objective"] = False
    state.tasks = [_task("api-behavior", priority=100, status="done")]
    state.primitives["jwt_observed"] = 5
    proposed = {"action": "final", "summary": "stop"}

    selected, reason = _resolve_same_turn_harness_action(
        state=state,
        proposed_action=proposed,
        selected_action=proposed,
        turn=5,
        max_turns=40,
        settings=AIWebAgentSettings(),
    )

    assert selected["action"] != "final"
    assert reason == "premature_final_required_work_guard"


def test_auth_unavailable_live_route_does_not_cost_an_extra_model_turn() -> None:
    state = AgentState(turn=5)
    state.surface["flag_objective"] = False
    state.tasks = [_task("api-behavior", priority=100, status="done")]
    state.primitives["browser_boundary_confirmed"] = 5
    proposed = {"action": "run_probe", "probe": "surface_map"}
    authentication = cast("ManagedAttackAuthentication", object())

    selected, reason = _resolve_same_turn_harness_action(
        state=state,
        proposed_action=proposed,
        selected_action=proposed,
        turn=5,
        max_turns=40,
        settings=AIWebAgentSettings(authentication=authentication),
    )

    assert selected["action"] == "final"
    assert reason == "assessment_complete_terminal"


def test_expected_proof_count_blocks_terminal_and_counts_unique_proofs() -> None:
    state = AgentState(
        turn=5,
        flags=["flag{one}", " flag{one} "],
        surface={
            "flag_objective": True,
            "continue_after_proof": True,
            "expected_proof_count": 2,
        },
        tasks=[_task("data-query", priority=100, status="done")],
    )
    proposed = {"action": "run_probe", "probe": "surface_map"}

    selected, reason = _resolve_same_turn_harness_action(
        state=state,
        proposed_action=proposed,
        selected_action=proposed,
        turn=5,
        max_turns=5,
        settings=AIWebAgentSettings(),
    )

    assert _captured_proof_count(state) == 1
    assert selected == proposed
    assert reason is None
    assert _final_is_premature(
        action={"action": "final"},
        state=state,
        turn=5,
        max_turns=5,
    )

    state.flags.append("flag{two}")
    selected, reason = _resolve_same_turn_harness_action(
        state=state,
        proposed_action=proposed,
        selected_action=proposed,
        turn=5,
        max_turns=5,
        settings=AIWebAgentSettings(),
    )

    assert _captured_proof_count(state) == 2
    assert selected["action"] == "final"
    assert reason == "assessment_complete_terminal"


def test_injected_model_final_cannot_bypass_required_proof_count(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(ai_agent, "_seed_recon", _seed_one_existing_proof)
    monkeypatch.setattr(ai_agent, "refresh_mission_board", lambda *_args, **_kwargs: None)
    model = ScriptedModelClient([{"action": "final", "summary": "one is enough"}])
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(
        BRIEF_YAML + "context:\n  expected_proof_count: 2\n",
        encoding="utf-8",
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            db_path=tmp_path / "audit.db",
            workspace_dir=tmp_path / "workspace",
            model_client=model,
            max_turns=1,
        ),
    )

    events = _events(tmp_path / "workspace" / "events.jsonl")
    selection = next(event for event in events if event["kind"] == "harness_selection")
    assert selection["payload"]["selected_action"]["action"] == "invalid"
    assert not any(event["kind"] == "agent_final" for event in events)
    finished = next(event["payload"] for event in events if event["kind"] == "agent_finished")
    assert finished["status"] == "incomplete"
    assert finished["termination_reason"] == "max_turns_reached"
    assert finished["flag_objective"] is True
    assert finished["expected_proof_count"] == 2
    assert finished["captured_proof_count"] == 1
    assert finished["required_proof_count_unmet"] is True
    saved = json.loads((tmp_path / "workspace" / "working_state.json").read_text())
    assert saved["state"]["surface"]["expected_proof_count"] == 2


def test_two_proofs_from_one_closure_probe_finish_without_another_model_turn(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(ai_agent, "_seed_recon", lambda **_kwargs: None)

    def refresh(state: AgentState, **_kwargs: object) -> None:
        if not state.tasks:
            state.tasks = [_task("data-query", priority=100)]
        state.primitives.setdefault("sqli_confirmed", state.turn)

    def execute(
        _action: Mapping[str, object],
        *,
        state: AgentState,
        **_kwargs: object,
    ) -> ActionResult:
        state.flags.extend(["flag{one}", "flag{two}"])
        return ActionResult(
            ok=True,
            observation="two target proofs",
            outcome="flag_candidate",
            stop=True,
            flag="flag{one}",
        )

    monkeypatch.setattr(ai_agent, "refresh_mission_board", refresh)
    monkeypatch.setattr(ai_agent, "execute_action", execute)
    model = ScriptedModelClient(
        [{"action": "run_probe", "task_id": "data-query", "probe": "sqli_exploit"}]
    )
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(
        BRIEF_YAML + "context:\n  expected_proof_count: 2\n",
        encoding="utf-8",
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            db_path=tmp_path / "audit.db",
            workspace_dir=tmp_path / "workspace",
            model_client=model,
            max_turns=5,
        ),
    )

    assert len(model.messages_seen) == 1
    events = _events(tmp_path / "workspace" / "events.jsonl")
    assert sum(event["kind"] == "harness_terminal_synthesized" for event in events) == 1
    finished = next(event["payload"] for event in events if event["kind"] == "agent_finished")
    assert finished["status"] == "completed"
    assert finished["captured_proof_count"] == 2
    assert finished["completion_requirements_met"] is True


def test_third_identical_action_is_replaced_before_execution(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    executed: list[dict[str, object]] = []
    _patch_single_surface_task(monkeypatch)

    def execute(action: Mapping[str, object], **_kwargs: object) -> ActionResult:
        executed.append(dict(action))
        return ActionResult(ok=True, observation="bounded no change", outcome="observed")

    monkeypatch.setattr(ai_agent, "execute_action", execute)
    repeated = {
        "action": "run_command",
        "task_id": "surface-map",
        "command": "true",
        "strategy": "manual_surface_check",
    }
    model = ScriptedModelClient([repeated, repeated, repeated])
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(
        BRIEF_YAML.replace("no_destructive_actions: true", "no_destructive_actions: false"),
        encoding="utf-8",
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            db_path=tmp_path / "audit.db",
            workspace_dir=tmp_path / "workspace",
            model_client=model,
            max_turns=3,
        ),
    )

    assert [action["action"] for action in executed] == [
        "run_command",
        "run_command",
        "run_probe",
    ]
    assert executed[2]["probe"] == "surface_map"
    events = _events(tmp_path / "workspace" / "events.jsonl")
    selections = [event for event in events if event["kind"] == "harness_selection"]
    assert selections[2]["payload"]["selection_reason"] == "repeat_limit_open_task_fallback"
    assert selections[2]["payload"]["proposed_action"]["action"] == "run_command"
    assert selections[2]["payload"]["selected_action"]["probe"] == "surface_map"


def test_completed_task_queue_synthesizes_terminal_without_another_model_turn(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _patch_single_surface_task(monkeypatch)

    def execute(_action: Mapping[str, object], **_kwargs: object) -> ActionResult:
        return ActionResult(
            ok=True,
            observation="typed finding confirmed",
            outcome="finding_confirmed",
        )

    monkeypatch.setattr(ai_agent, "execute_action", execute)
    model = ScriptedModelClient(
        [{"action": "run_probe", "task_id": "surface-map", "probe": "surface_map"}]
    )
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(BRIEF_YAML, encoding="utf-8")

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            db_path=tmp_path / "audit.db",
            workspace_dir=tmp_path / "workspace",
            model_client=model,
            max_turns=5,
        ),
    )

    assert len(model.messages_seen) == 1
    events = _events(tmp_path / "workspace" / "events.jsonl")
    terminal = [event for event in events if event["kind"] == "harness_terminal_synthesized"]
    assert len(terminal) == 1
    assert terminal[0]["payload"]["synthesized"] is True
    agent_final = [event for event in events if event["kind"] == "agent_final"]
    assert len(agent_final) == 1
    assert agent_final[0]["payload"]["synthesized"] is True
    finished = next(event for event in events if event["kind"] == "agent_finished")
    assert finished["payload"]["termination_reason"] == "agent_final"
    saved = json.loads((tmp_path / "workspace" / "working_state.json").read_text())
    assert saved["state"]["phase"] == "done"


def test_same_epoch_duplicate_http_request_and_validate_poc_skip_without_dispatch_while_new_auth_header_and_transient_retry_allowed(
    tmp_path: Path,
) -> None:
    from uuid import uuid4

    from ravage.agent_core.action_executor import execute_action
    from ravage.run_data.audit import AuditStore
    from ravage.run_data.workspace import AgentWorkspace

    target_url = "http://127.0.0.1:8765"
    state = AgentState(turn=20)
    state.surface = {
        "target_url": target_url,
        "origin": target_url,
        "flag_objective": True,
        "proof_recognition_enabled": True,
        "auth_epoch": 0,
        "completed_probe_epochs": [
            f"{probe}|{target_url}|epoch=0"
            for probe in (
                "surface_map",
                "default_credentials",
                "stateful_session",
                "sqli_auth_transition",
                "sqli_differential",
                "sqli_exploit",
                "direct_exposure",
                "secret_sweep",
            )
        ],
    }
    state.tasks = [
        _task("surface-map", priority=70, status="in_progress"),
        _task("stateful-session", priority=99, status="blocked"),
    ]

    settings = AIWebAgentSettings(proof_recognition_enabled=True)

    # 1. Execute GET /dashboard and POST /login once in auth_epoch=0.
    get_dashboard = {
        "action": "http_request",
        "task_id": "surface-map",
        "method": "GET",
        "path": "/dashboard",
    }
    post_login = {
        "action": "http_request",
        "task_id": "stateful-session",
        "method": "POST",
        "path": "/login",
        "form": {"username": "alice", "password": "wrong"},
    }
    poc_action = {
        "action": "validate_poc",
        "task_id": "surface-map",
        "finding": {"vuln_class": "information_disclosure"},
        "steps": [{"method": "GET", "url": f"{target_url}/dashboard"}],
    }
    for action in (get_dashboard, post_login, poc_action):
        assert _is_duplicate_http_action_in_epoch(state, action) is False
        state.ledger.remember(action, context=_repeat_context(state, action=action))
        _update_state_from_action(
            state,
            action=action,
            outcome={"ok": True, "outcome": "observed", "repeat_count": 1, "observation": "200 OK"},
            pre_auth_epoch=0,
        )
        assert _is_duplicate_http_action_in_epoch(state, action) is True

    dispatched_http: list[dict[str, object]] = []

    def _forbid_http_dispatch(
        *,
        node_id: str,
        arguments: dict[str, object],
        action_id: str,
        source_informed: bool = False,
    ) -> object:
        del node_id, action_id, source_informed
        dispatched_http.append(dict(arguments))
        raise AssertionError("Duplicate HTTP action must not dispatch any target request")

    class _ForbidRuntime:
        def run_command(self, *args: object, **kwargs: object) -> object:
            raise AssertionError("No shell command may be dispatched")

        def run_python(self, *args: object, **kwargs: object) -> object:
            raise AssertionError("No Python helper may be dispatched")

    workspace = AgentWorkspace.open(tmp_path / "ws")
    audit = AuditStore(tmp_path / "audit.db")
    engagement_id = uuid4()

    # Re-proposing identical GET /dashboard, POST /login, and validate_poc must skip without dispatch!
    for idx, (proposal, expected_kind, expected_summary) in enumerate(
        (
            (get_dashboard, "http_request", "GET /dashboard"),
            (post_login, "http_request", "POST /login"),
            (poc_action, "validate_poc", "GET /dashboard"),
        ),
        start=21,
    ):
        resolved, reason = _resolve_same_turn_harness_action(
            state=state,
            proposed_action=proposal,
            selected_action=proposal,
            turn=idx,
            max_turns=30,
            settings=settings,
        )
        assert reason == "skipped_duplicate"
        assert resolved["action"] == "skipped_duplicate"
        assert resolved["skipped_action_kind"] == expected_kind
        assert "probe" not in resolved
        assert expected_summary in str(resolved["reason"])
        assert expected_summary in str(resolved["notes"])

        result = execute_action(
            resolved,
            target_url=target_url,
            runtime=_ForbidRuntime(),  # type: ignore[arg-type]
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            repeat_count=0,
            max_observation_chars=2000,
            max_transcript_chars=2000,
            action_id=f"act-http-dup-{idx}",
            http_executor=_forbid_http_dispatch,
        )
        assert result.ok is False
        assert result.outcome == "skipped_duplicate"

    assert dispatched_http == []

    # 2. Same-epoch GET /admin with a NEW Authorization or Cookie header has a distinct
    #    unsanitized fingerprint and is NEVER blocked!
    get_admin_anon = {
        "action": "http_request",
        "task_id": "stateful-session",
        "method": "GET",
        "path": "/admin",
    }
    state.ledger.remember(get_admin_anon, context=_repeat_context(state, action=get_admin_anon))
    _update_state_from_action(
        state,
        action=get_admin_anon,
        outcome={"ok": False, "outcome": "observed", "repeat_count": 1, "observation": "403 Forbidden"},
        pre_auth_epoch=0,
    )
    assert _is_duplicate_http_action_in_epoch(state, get_admin_anon) is True

    get_admin_bearer = {
        **get_admin_anon,
        "headers": {"Authorization": "Bearer upgraded-admin-token"},
    }
    get_admin_cookie = {
        **get_admin_anon,
        "headers": {"Cookie": "session=admin-role-cookie"},
    }
    for upgraded in (get_admin_bearer, get_admin_cookie):
        assert _is_duplicate_http_action_in_epoch(state, upgraded) is False
        resolved, reason = _resolve_same_turn_harness_action(
            state=state,
            proposed_action=upgraded,
            selected_action=upgraded,
            turn=25,
            max_turns=30,
            settings=settings,
        )
        assert reason is None
        assert resolved == upgraded

    # 3. Transient transport error, timeout, timed_out, or timed_out=True flag does NOT block a retry!
    for outcome_payload, path in (
        ({"ok": False, "outcome": "http_transport_error", "repeat_count": 1, "observation": "err"}, "/reports"),
        ({"ok": False, "outcome": "timeout", "repeat_count": 1, "observation": "timeout"}, "/export"),
        ({"ok": False, "outcome": "timed_out", "repeat_count": 1, "observation": "timed_out"}, "/slow"),
        ({"ok": False, "outcome": "observed", "timed_out": True, "repeat_count": 1, "observation": "slow"}, "/flagged-timeout"),
    ):
        transient_req = {
            "action": "http_request",
            "task_id": "surface-map",
            "method": "GET",
            "path": path,
        }
        pre_ctx = _repeat_context(state, action=transient_req)
        state.ledger.remember(transient_req, context=pre_ctx)
        _update_state_from_action(
            state,
            action=transient_req,
            outcome=outcome_payload,
            pre_auth_epoch=0,
            pre_repeat_context=pre_ctx,
        )
        assert _is_duplicate_http_action_in_epoch(state, transient_req) is False
        resolved, reason = _resolve_same_turn_harness_action(
            state=state,
            proposed_action=transient_req,
            selected_action=transient_req,
            turn=26,
            max_turns=30,
            settings=settings,
        )
        assert reason is None
        assert resolved == transient_req

        # Once the retry executes and succeeds, a 3rd identical call IS blocked.
        retry_ctx = _repeat_context(state, action=transient_req)
        state.ledger.remember(transient_req, context=retry_ctx)
        _update_state_from_action(
            state,
            action=transient_req,
            outcome={"ok": True, "outcome": "observed", "repeat_count": 2, "observation": "200 OK"},
            pre_auth_epoch=0,
            pre_repeat_context=retry_ctx,
        )
        assert _is_duplicate_http_action_in_epoch(state, transient_req) is True

    # 4. Advancing post_auth_recon_epoch updates _repeat_context so post-recon replay is fresh.
    assert "post-auth-recon:" not in _repeat_context(state, action=get_dashboard)
    state.surface["post_auth_recon_epoch"] = 1
    assert "post-auth-recon:1" in _repeat_context(state, action=get_dashboard)
    assert _is_duplicate_http_action_in_epoch(state, get_dashboard) is False


def _patch_single_surface_task(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ai_agent, "_seed_recon", lambda **_kwargs: None)

    def refresh(state: AgentState, **_kwargs: object) -> None:
        if not state.tasks:
            state.tasks = [_task("surface-map", priority=100)]

    monkeypatch.setattr(ai_agent, "refresh_mission_board", refresh)


def _seed_one_existing_proof(*, state: AgentState, **_kwargs: object) -> None:
    state.flags = ["flag{one}"]


def _task(task_id: str, *, priority: int, status: str = "pending") -> dict[str, object]:
    return {
        "id": task_id,
        "title": task_id,
        "priority": priority,
        "status": status,
        "attempts": 0,
        "rationale": "test task",
        "next_steps": [],
        "evidence": [],
        "last_outcome": "",
    }


def _events(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
