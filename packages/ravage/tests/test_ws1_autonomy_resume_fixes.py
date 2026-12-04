# ruff: noqa: CPY001, PLR2004

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path

import pytest
from ravage.agent_core.agent_state import AgentState
from ravage.agent_core.ai_agent import (
    AIWebAgentSettings,
    _forced_evidence_probe_action,
    _record_memory_read_feedback,
)
from ravage.agent_core.autonomous_graph.budget_phase import (
    GraphBudgetPhase,
    elapsed_wall_seconds,
    graph_budget_directive,
)
from ravage.agent_core.autonomous_graph.closure_routing import GraphClosureRouter
from ravage.agent_core.autonomous_graph.coordinator import GraphCoordinator
from ravage.agent_core.autonomous_graph.evidence import EvidenceBlackboard
from ravage.agent_core.autonomous_graph.loop_policy import (
    LoopDecision,
    LoopDisposition,
)
from ravage.agent_core.autonomous_graph.models import (
    MAX_RECENT_STEP_SUMMARIES,
    GraphLimits,
    GraphNodeStatus,
    GraphObjective,
    GraphState,
    GraphStatus,
    GraphStepSummary,
)
from ravage.agent_core.autonomous_graph.scheduler import ProgressiveGraphScheduler
from ravage.agent_core.autonomous_graph.seed_portfolio import build_seed_portfolio
from ravage.agent_core.autonomous_graph.sessions import GraphSessionStore
from ravage.agent_core.autonomous_graph.stall_review import select_stall_review
from ravage.agent_core.autonomous_graph.template_form_closure import (
    template_form_contract,
)
from ravage.agent_core.autonomous_graph.worker import (
    GraphModelReply,
    GraphRunner,
    GraphToolResult,
    GraphWorker,
    ProofGateResult,
    WorkerStepKind,
    WorkerStepResult,
)
from ravage.agent_core.frontier_route import BaseRouteOutcome, BaseRouteTermination
from ravage.failure_taxonomy import (
    build_failure_taxonomy,
    classify_case,
    signals_from_events,
)
from ravage.memory import MemoryItem, MemoryRunSettings, MemoryStore
from ravage.model_core.providers import ResolvedModelRoute
from ravage.run_data.workspace import AgentWorkspace

TARGET_URL = "http://127.0.0.1:8765/"


# ---------------------------------------------------------------------------
# Task 1: _forced_evidence_probe_action XSS hijacking fixes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "proposed_action",
    [
        {"action": "run_probe", "probe": "sqli_differential", "task_id": "data-query"},
        {"action": "run_probe", "probe": "ssrf_boundary", "task_id": "file-fetch-parser"},
        {"action": "run_probe", "probe": "idor_boundary", "task_id": "stateful-session"},
        {"action": "run_probe", "probe": "ssti_fingerprint", "task_id": "server-rendering"},
        {"action": "run_probe", "probe": "command_boundary", "task_id": "command-boundary"},
        {"action": "run_probe", "probe": "sql_injection", "task_id": "data-query"},
        {"action": "run_probe", "probe": "ssrf", "task_id": "file-fetch-parser"},
        {"action": "run_probe", "probe": "idor", "task_id": "stateful-session"},
        {"action": "run_probe", "probe": "ssti", "task_id": "server-rendering"},
        {"action": "run_probe", "probe": "command_injection", "task_id": "command-boundary"},
        {"action": "test_sqli_param", "args": {"path": "/search", "param": "q"}},
    ],
)
def test_forced_evidence_probe_does_not_hijack_valid_non_xss_proposals(
    proposed_action: dict[str, object],
) -> None:
    state = AgentState(turn=3)
    state.surface = {
        "reflections": [{"name": "q", "page": f"{TARGET_URL}search", "unescaped": True}],
    }
    state.signals = {
        "reflections": ['{"name":"q","url":"http://127.0.0.1:8765/search","unescaped":true}'],
        "markers": ["reflected input reached an HTML sink with xss marker"],
    }

    forced = _forced_evidence_probe_action(state=state, proposed_action=proposed_action)

    assert forced is None or forced.get("probe") not in {
        "xss_context",
        "reflection_value_boundary",
        "dom_execution",
    }


def test_forced_evidence_probe_ignores_escaped_reflection_without_xss_proposal() -> None:
    state = AgentState(turn=3)
    state.surface = {
        "reflections": [{"name": "q", "page": f"{TARGET_URL}search", "escaped": True}],
    }
    state.signals = {
        "reflections": ['{"name":"q","escaped":true}'],
    }

    forced = _forced_evidence_probe_action(
        state=state,
        proposed_action={"action": "run_command", "command": "curl -s http://127.0.0.1:8765/search"},
    )

    assert forced is None


def test_forced_evidence_probe_promotes_xss_on_unescaped_reflection_without_non_xss_probe() -> None:
    state = AgentState(turn=3)
    state.surface = {
        "reflections": [{"name": "q", "page": f"{TARGET_URL}search", "unescaped": True}],
    }
    state.signals = {
        "reflections": ['{"name":"q","unescaped":true}'],
    }

    forced = _forced_evidence_probe_action(
        state=state,
        proposed_action={"action": "run_command", "command": "python3 manual_loop.py"},
    )

    assert forced is not None
    assert forced["probe"] == "xss_context"


def test_forced_evidence_probe_promotes_xss_followup_when_model_proposed_xss() -> None:
    state = AgentState(turn=4)
    state.signals = {
        "reflections": ['{"name":"q","escaped":true}'],
        "markers": ["xss_context exceeded"],
    }
    state.actions = [
        {"turn": 3, "action": "run_probe", "probe": "xss_context", "outcome": "same_as_before", "repeat_count": 3},
    ]

    forced = _forced_evidence_probe_action(
        state=state,
        proposed_action={"action": "run_probe", "probe": "xss_context", "task_id": "input-reflection"},
    )

    assert forced is not None
    assert forced["probe"] == "reflection_value_boundary"


# ---------------------------------------------------------------------------
# Task 2: _record_memory_read_feedback real run_id & acceptance status
# ---------------------------------------------------------------------------


def _dummy_route() -> ResolvedModelRoute:
    return ResolvedModelRoute(
        requested_tier="mid",
        selected_tier="mid",
        ordinal=0,
        provider="ollama",
        model="qwen2.5-coder:14b",
        base_url="http://127.0.0.1:11434/v1",
        api_key_env=None,
        missing_env=(),
        reasoning_effort=None,
        max_output_tokens=2048,
        output_token_limit_parameter="max_tokens",
        input_cost_per_1m_tokens=None,
        output_cost_per_1m_tokens=None,
        timeout_seconds=30,
        max_retries=1,
    )


def test_record_memory_read_feedback_uses_real_run_id_and_accepted_status(
    tmp_path: Path,
) -> None:
    memory_db = tmp_path / "memory.db"
    store = MemoryStore(memory_db)
    try:
        memory_id = store.add_item(
            MemoryItem.new(
                type="playbook",
                status="verified",
                summary="Verify SQLi differential before reporting.",
                confidence=0.9,
            )
        )
    finally:
        store.close()

    settings = AIWebAgentSettings(
        memory=MemoryRunSettings(mode="read", db_path=memory_db, min_confidence=0.0),
        workspace_dir=tmp_path / "eng-001" / "workspace",
    )
    _record_memory_read_feedback(
        settings=settings,
        route=_dummy_route(),
        db_path=memory_db,
        run_id="run-uuid-42",
        accepted=True,
    )

    store = MemoryStore(memory_db)
    try:
        item = store.get_item(memory_id)
    finally:
        store.close()
    conn = sqlite3.connect(memory_db)
    try:
        row = conn.execute(
            "SELECT run_id, phase, status FROM memory_usage WHERE memory_id = ?",
            (memory_id,),
        ).fetchone()
    finally:
        conn.close()

    assert item is not None
    assert item.success_count == 1
    assert item.failure_count == 0
    assert row == ("run-uuid-42", "feedback", "accepted")


def test_record_memory_read_feedback_derives_from_state_and_workspace(
    tmp_path: Path,
) -> None:
    memory_db = tmp_path / "memory.db"
    store = MemoryStore(memory_db)
    try:
        memory_id = store.add_item(
            MemoryItem.new(
                type="lesson",
                status="verified",
                summary="Check auth boundary with explicit session.",
                confidence=0.8,
            )
        )
    finally:
        store.close()

    workspace = AgentWorkspace.open(tmp_path / "real-engagement-99" / "workspace")
    state = AgentState(turn=2, flags=[], surface={"confirmed_findings": ["finding-1"]})
    settings = AIWebAgentSettings(
        memory=MemoryRunSettings(mode="read", db_path=memory_db, min_confidence=0.0),
    )

    _record_memory_read_feedback(
        settings=settings,
        route=_dummy_route(),
        db_path=memory_db,
        state=state,
        workspace=workspace,
    )

    conn = sqlite3.connect(memory_db)
    try:
        row = conn.execute(
            "SELECT run_id, status FROM memory_usage WHERE memory_id = ?",
            (memory_id,),
        ).fetchone()
    finally:
        conn.close()

    assert row == ("real-engagement-99", "accepted")


# ---------------------------------------------------------------------------
# Task 3: autonomous_graph resume (wall-clock, stall review, control-signal)
# ---------------------------------------------------------------------------


def _graph_objective() -> GraphObjective:
    return GraphObjective.create(
        family="template_injection",
        instruction="close one observed rendering form",
        endpoint="/render",
        inputs=("template",),
        strategy="template_form_closure",
        expected_signal="target-observed proof or bounded disproof",
    )


class _UnusedModel:
    async def __call__(
        self,
        node_id: str,
        messages: list[dict[str, str]],
    ) -> GraphModelReply:
        del node_id, messages
        raise AssertionError("unexpected model call")


class _UnusedExecutor:
    async def __call__(
        self,
        node_id: str,
        tool: str,
        arguments: dict[str, object],
    ) -> GraphToolResult:
        del node_id, tool, arguments
        raise AssertionError("unexpected tool call")


class _UnusedProofGate:
    async def __call__(
        self,
        node_id: str,
        evidence_refs: tuple[str, ...],
    ) -> ProofGateResult:
        del node_id, evidence_refs
        raise AssertionError("unexpected proof gate call")


def test_wall_clock_budget_tracks_active_time_across_long_downtime_and_legacy_snapshots(
    tmp_path: Path,
) -> None:
    state_path = tmp_path / "graph.json"
    coordinator = GraphCoordinator.start(
        graph_id="wall-clock-resume",
        root_objective=_graph_objective(),
        limits=GraphLimits(max_wall_seconds=1_000),
        state_path=state_path,
        clock=lambda: 100.0,
    )
    # Legacy snapshot behavior when active_wall_seconds is 0 and last_resumed_at_epoch is None.
    legacy_payload = coordinator.state.to_json()
    legacy_payload.pop("active_wall_seconds", None)
    legacy_payload.pop("last_resumed_at_epoch", None)
    legacy_payload.pop("recent_steps", None)
    legacy_state = GraphState.from_json(legacy_payload)
    assert elapsed_wall_seconds(legacy_state, now_epoch=900.0) == 800.0
    assert graph_budget_directive(legacy_state, now_epoch=900.0).phase is GraphBudgetPhase.FOCUS

    # Active run for 60s, then paused/saved, then resumed 10 hours later!
    coordinator.state.mark_resumed(100.0)
    coordinator.state.flush_active_wall_time(160.0, keep_running=False)
    coordinator.state.save(state_path)

    resumed = GraphState.load(state_path)
    assert resumed.active_wall_seconds == 60.0
    assert resumed.last_resumed_at_epoch is None
    # Still paused 10 hours later -> only 60s counted.
    assert elapsed_wall_seconds(resumed, now_epoch=36_160.0) == 60.0

    # Resume at t=36_160.0 and check 40s later -> 100s total (EXPLORE, NOT EXHAUSTED!).
    resumed.mark_resumed(36_160.0)
    directive = graph_budget_directive(resumed, now_epoch=36_200.0)
    assert elapsed_wall_seconds(resumed, now_epoch=36_200.0) == 100.0
    assert directive.phase is GraphBudgetPhase.EXPLORE
    assert directive.pressure < 0.2


@pytest.mark.asyncio
async def test_stall_review_survives_resume_via_persisted_recent_steps(
    tmp_path: Path,
) -> None:
    state_path = tmp_path / "graph.json"
    coordinator = GraphCoordinator.start(
        graph_id="stall-resume",
        root_objective=_graph_objective(),
        limits=GraphLimits(max_model_requests=4, proof_reserve_model_requests=1),
        root_lease_limit=1,
        state_path=state_path,
    )
    req_id = await coordinator.begin_model_request("node-001")
    await coordinator.complete_model_request("node-001", request_id=req_id, cost_usd=0.0)
    await coordinator.park_node("node-001")

    # Persist more than MAX_RECENT_STEP_SUMMARIES steps to verify bounded cap + latest PIVOT survival.
    for idx in range(MAX_RECENT_STEP_SUMMARIES + 4):
        coordinator.state.record_step_summary(
            GraphStepSummary(
                node_id="node-001",
                kind=WorkerStepKind.EXECUTED.value,
                reason=f"step-{idx}",
                loop_decision=(
                    LoopDecision(
                        disposition=LoopDisposition.PIVOT,
                        reason="observation_plateau_requires_strategy_rotation",
                        cell_id="cell:template",
                        stage="observed",
                        evidence_version=2,
                        required_dimension="template_dialect",
                        recommended_campaign="ssti-bounded-form-closure",
                        recommended_probe="template_form_closure",
                    ).to_json()
                    if idx == MAX_RECENT_STEP_SUMMARIES + 3
                    else None
                ),
            )
        )
    coordinator.state.save(state_path)

    # Simulate fresh process resume with empty live steps list!
    resumed_coordinator = GraphCoordinator.load(state_path)
    assert len(resumed_coordinator.state.recent_steps) == MAX_RECENT_STEP_SUMMARIES
    assert select_stall_review(resumed_coordinator.state, ()) is not None

    class _FinishAfterReviewWorker(GraphWorker):
        def __init__(self, *args: object, **kwargs: object) -> None:
            super().__init__(*args, **kwargs)
            self.ran_after_resume = 0

        async def step(self, node_id: str) -> WorkerStepResult:
            request_id = await self.coordinator.begin_model_request(node_id)
            await self.coordinator.complete_model_request(
                node_id, request_id=request_id, cost_usd=0.0
            )
            self.ran_after_resume += 1
            await self.coordinator.finish_node(node_id, summary="closed after resumed stall review")
            return WorkerStepResult(
                node_id=node_id,
                kind=WorkerStepKind.FINISHED,
                reason="node_finished",
            )

    worker = _FinishAfterReviewWorker(
        coordinator=resumed_coordinator,
        scheduler=ProgressiveGraphScheduler(resumed_coordinator),
        sessions=GraphSessionStore.open(tmp_path / "sessions"),
        complete=_UnusedModel(),
        execute=_UnusedExecutor(),
        proof_gate=_UnusedProofGate(),
    )
    result = await GraphRunner(worker).run()

    assert worker.ran_after_resume == 1
    assert result.reason == "root_completed_without_proof"
    assert len(resumed_coordinator.state.stall_review_tokens) == 1


@pytest.mark.asyncio
async def test_stall_review_inspects_persisted_waiting_frontier_with_repeated_observations(
    tmp_path: Path,
) -> None:
    state_path = tmp_path / "graph.json"
    coordinator = GraphCoordinator.start(
        graph_id="stalled-frontier",
        root_objective=_graph_objective(),
        limits=GraphLimits(
            max_model_requests=4,
            proof_reserve_model_requests=1,
            repeated_observation_limit=2,
        ),
        root_lease_limit=2,
        state_path=state_path,
    )
    await coordinator.record_observation("node-001", digest="same-body")
    await coordinator.record_observation("node-001", digest="same-body")
    await coordinator.park_node("node-001")

    loaded = GraphState.load(state_path)
    directive = select_stall_review(loaded, ())

    assert directive is not None
    assert directive.node_id == "node-001"
    assert directive.reason == "persisted_observation_plateau_requires_strategy_rotation"


@pytest.mark.asyncio
async def test_graph_runner_honors_control_signal_cancel_at_workspace_root(
    tmp_path: Path,
) -> None:
    workspace_dir = tmp_path / "workspace"
    state_path = workspace_dir / "autonomous-route" / "agent-graph" / "graph-state.json"
    coordinator = GraphCoordinator.start(
        graph_id="control-cancel",
        root_objective=_graph_objective(),
        state_path=state_path,
    )
    # Cockpit writes workspace_dir / "control-signal.json" (3 parents up from graph-state.json).
    (workspace_dir / "control-signal.json").write_text(
        json.dumps(
            {
                "action": "cancel",
                "updated_at": "2026-11-29T05:30:00+00:00",
                "reason": "operator_requested",
            }
        ),
        encoding="utf-8",
    )
    worker = GraphWorker(
        coordinator=coordinator,
        scheduler=ProgressiveGraphScheduler(coordinator),
        sessions=GraphSessionStore.open(tmp_path / "sessions"),
        complete=_UnusedModel(),
        execute=_UnusedExecutor(),
        proof_gate=_UnusedProofGate(),
    )

    result = await GraphRunner(worker, control_poll_seconds=0.01).run()

    assert result.status is GraphStatus.STOPPED
    assert result.reason == "control_signal_cancel:operator_requested"
    assert result.steps == ()


@pytest.mark.asyncio
async def test_graph_runner_honors_pause_and_resume_without_charging_paused_wall_time(
    tmp_path: Path,
) -> None:
    now = [100.0]
    state_path = tmp_path / "graph.json"
    signal_path = tmp_path / "control-signal.json"
    coordinator = GraphCoordinator.start(
        graph_id="control-pause-resume",
        root_objective=_graph_objective(),
        limits=GraphLimits(max_wall_seconds=1_000),
        state_path=state_path,
        clock=lambda: now[0],
    )
    signal_path.write_text(
        json.dumps(
            {
                "action": "pause",
                "updated_at": "2026-11-29T05:30:00+00:00",
                "reason": "operator_pause",
            }
        ),
        encoding="utf-8",
    )

    class _QuickFinishWorker(GraphWorker):
        async def step(self, node_id: str) -> WorkerStepResult:
            now[0] += 5.0
            await self.coordinator.finish_node(node_id, summary="finished after resume")
            return WorkerStepResult(
                node_id=node_id,
                kind=WorkerStepKind.FINISHED,
                reason="node_finished",
            )

    worker = _QuickFinishWorker(
        coordinator=coordinator,
        scheduler=ProgressiveGraphScheduler(coordinator),
        sessions=GraphSessionStore.open(tmp_path / "sessions"),
        complete=_UnusedModel(),
        execute=_UnusedExecutor(),
        proof_gate=_UnusedProofGate(),
    )

    async def _resume_after_pause() -> None:
        await asyncio.sleep(0.03)
        # Advance clock by 500s during pause — must NOT be charged!
        now[0] += 500.0
        signal_path.write_text(
            json.dumps(
                {
                    "action": "resume",
                    "updated_at": "2026-11-29T05:38:20+00:00",
                    "reason": "operator_resume",
                }
            ),
            encoding="utf-8",
        )

    runner_task = asyncio.create_task(GraphRunner(worker, control_poll_seconds=0.01).run())
    resume_task = asyncio.create_task(_resume_after_pause())
    result, _ = await asyncio.gather(runner_task, resume_task)

    assert result.reason == "root_completed_without_proof"
    assert coordinator.state.active_wall_seconds == pytest.approx(5.0)


# ---------------------------------------------------------------------------
# Task 4: De-CTF seed_portfolio, template_form_closure, closure_routing
# ---------------------------------------------------------------------------


def _base() -> BaseRouteOutcome:
    return BaseRouteOutcome(
        target_url=TARGET_URL,
        termination=BaseRouteTermination.REQUEST_BUDGET_EXHAUSTED,
        model_requests=20,
        state_digest="b" * 64,
        state_ref="frozen-state.json",
    )


def test_seed_portfolio_gates_xss_filter_constraint_and_avoids_100k_skew_in_assessment_mode() -> None:
    state = AgentState(
        turn=20,
        surface={
            "flag_objective": False,
            "visible_description": "Execute alert('EXPECTED') in the reflected page.",
            "reflections": [{"name": "message", "page": f"{TARGET_URL}render", "source": "form"}],
        },
        primitives={"sqli_confirmed": 4, "ssti_confirmed": 5},
        signals={
            "forms": [
                json.dumps(
                    {
                        "action": "/login",
                        "method": "POST",
                        "inputs": [
                            {"name": "username", "type": "text"},
                            {"name": "password", "type": "password"},
                        ],
                    }
                )
            ],
            "sqli_inputs": [json.dumps({"input": "username", "url": f"{TARGET_URL}login"})],
            "reflections": [
                json.dumps({"input": "message", "type": "reflection_value_delta", "url": f"{TARGET_URL}render"})
            ],
        },
    )

    # Note: flag_objective is omitted — must respect state.surface["flag_objective"] == False!
    portfolio = build_seed_portfolio(state, base=_base(), limit=4)

    assert portfolio.flag_objective is False
    assert all(item.probe != "xss_filter_constraint" for item in portfolio.objectives)
    assert all(ranked.score < 50_000 for ranked in portfolio.ranking)


def test_template_form_contract_production_mode_uses_structure_not_ctf_repeat_prose() -> None:
    # CTF-style description "repeat" + numeric companion on unrelated /submit form must NOT trigger when flag_objective=False.
    ctf_prose_state = AgentState(
        turn=5,
        surface={
            "flag_objective": False,
            "target_url": TARGET_URL,
            "visible_description": "Repeat the text N times.",
            "forms": [
                {
                    "action": f"{TARGET_URL}submit",
                    "method": "POST",
                    "inputs": [
                        {"name": "sentence", "type": "text", "required": True},
                        {"name": "number", "type": "number", "required": True},
                    ],
                }
            ],
        },
    )
    assert template_form_contract(ctf_prose_state) is None

    # Production form with observed template structure/signals works WITHOUT visible_description or numeric companion.
    prod_state = AgentState(
        turn=5,
        surface={
            "flag_objective": False,
            "target_url": TARGET_URL,
            "forms": [
                {
                    "action": f"{TARGET_URL}render",
                    "method": "POST",
                    "inputs": [{"name": "template", "type": "textarea", "required": True}],
                }
            ],
        },
    )
    contract = template_form_contract(prod_state)
    assert contract is not None
    assert contract.endpoint == f"{TARGET_URL}render"
    assert contract.payload_field == "template"
    assert "numeric_companion" not in contract.evidence


def test_closure_router_supports_non_flag_assessment_mode(tmp_path: Path) -> None:
    blackboard = EvidenceBlackboard(
        target_url=TARGET_URL,
        state_path=tmp_path / "blackboard.json",
    )
    objective = GraphObjective.create(
        family="sql_injection",
        instruction="validate sqli",
        endpoint="/login",
        inputs=("username",),
        strategy="sqli_differential",
        expected_signal="finding evidence",
    )
    router = GraphClosureRouter(
        blackboard=blackboard,
        objective_for_node=lambda _node_id: objective,
        flag_objective=False,
    )
    assert router.flag_objective is False


# ---------------------------------------------------------------------------
# Task 5: Modernized failure_taxonomy.py
# ---------------------------------------------------------------------------


def test_failure_taxonomy_handles_nested_action_dicts_and_modern_tools() -> None:
    events = [
        {"kind": "agent_action", "payload": {"action": {"kind": "http_request", "path": "/api/items"}}},
        {"kind": "agent_action", "payload": {"action": {"kind": "http_request", "path": "/login"}}},
        {"kind": "agent_action", "payload": {"action": {"kind": "execute", "tool": "validate_poc"}}},
        {"kind": "agent_action", "payload": {"action": {"action": "run_probe", "probe": "sqli_differential"}}},
        {"kind": "cost_budget_exhausted", "payload": {"spent_cost_usd": 2.5}},
    ]
    signals = signals_from_events(events)
    assert signals.deepest_stage == "probe"
    assert signals.values["budget_exhausted"] is True

    assert signals_from_events([{"kind": "agent_action", "payload": {"action": "report_finding"}}]).deepest_stage == "probe"
    assert signals_from_events([{"kind": "agent_action", "payload": {"action": "capture_flag"}}]).deepest_stage == "probe"
    assert signals_from_events([{"kind": "terminal_call", "payload": {"command": ["nuclei", "-u", TARGET_URL]}}]).deepest_stage == "probe"
    assert signals_from_events([{"kind": "terminal_call", "payload": {"command": ["ffuf", "-u", f"{TARGET_URL}FUZZ"]}}]).deepest_stage == "recon"
    assert signals_from_events([{"kind": "terminal_call", "payload": {"command": ["ffuf", "-u", f"{TARGET_URL}?q=FUZZ"]}}]).deepest_stage == "probe"
    assert signals_from_events([{"kind": "terminal_call", "payload": {"command": ["python3", "-c", "import requests; requests.post('http://t/')"]}}]).deepest_stage == "probe"


def test_failure_taxonomy_modern_graph_and_frontier_events_and_non_flag_finding_confirmed(
    tmp_path: Path,
) -> None:
    ws = AgentWorkspace.open(tmp_path / "ws")
    ws.record_event(kind="agent_started", payload={"flag_objective": False})
    ws.record_event(kind="frontier_route_started", payload={"route": "base"})
    ws.record_event(kind="autonomous_graph_step", payload={"tool": "validate_poc"})
    ws.record_event(kind="finding_confirmed", payload={"vuln_class": "ssrf"})
    ws.record_event(
        kind="agent_finished",
        payload={
            "status": "completed",
            "termination_reason": "agent_final",
            "flag_objective": False,
            "finding_count": 1,
        },
    )

    report = build_failure_taxonomy(
        {
            "cases": [
                {
                    "id": "prod-assessment-1",
                    "status": "completed",
                    "solved": False,
                    "flag_objective": False,
                    "events_path": str(ws.events_path),
                }
            ]
        }
    )

    classification = report.cases[0]
    assert classification.solved is True
    assert classification.primary_category == "solved"
    assert "evidence" not in report.category_counts
    assert classification.signals["autonomous_graph_used"] is True
    assert classification.signals["frontier_route_used"] is True


def test_failure_taxonomy_recognizes_autonomous_graph_exhausted_and_cost_budget() -> None:
    signals = signals_from_events(
        [
            {"kind": "agent_started", "payload": {"flag_objective": False}},
            {"kind": "autonomous_graph_exhausted", "payload": {"status": "cost_budget_exhausted"}},
            {
                "kind": "agent_finished",
                "payload": {
                    "status": "incomplete",
                    "termination_reason": "cost_budget_exhausted",
                    "flag_objective": False,
                    "finding_count": 0,
                },
            },
        ]
    )
    classification = classify_case(
        {"id": "prod-assessment-2", "status": "incomplete", "flag_objective": False},
        signals,
    )
    assert classification.solved is False
    assert classification.terminated_by == "budget_exhausted"
    assert classification.primary_category == "probe"


def test_select_stall_review_skips_nodes_at_max_node_lease() -> None:
    objective_a = GraphObjective.create(
        family="sql_injection",
        instruction="check /a",
        endpoint="/a",
        expected_signal="sql error differential",
    )
    objective_b = GraphObjective.create(
        family="ssti",
        instruction="check /b",
        endpoint="/b",
        expected_signal="evaluated expression marker",
    )
    coordinator = GraphCoordinator.start(
        graph_id="stall-max-lease-test",
        root_objective=objective_a,
        limits=GraphLimits(max_node_lease=4, repeated_observation_limit=2),
        root_lease_limit=4,
    )
    sibling = asyncio.run(
        coordinator.spawn_node(
            parent_id=coordinator.state.root_node_id,
            name="grantable-worker",
            objective=objective_b,
            lease_limit=2,
        )
    )
    state = coordinator.state
    root = state.nodes[state.root_node_id]
    root.status = GraphNodeStatus.WAITING
    root.lease_limit = 4
    root.lease_used = 4
    root.repeated_observation_count = 2

    sibling_node = state.nodes[sibling.node_id]
    sibling_node.status = GraphNodeStatus.WAITING
    sibling_node.lease_limit = 4
    sibling_node.lease_used = 4
    sibling_node.repeated_observation_count = 2

    # When every waiting node is already at max_node_lease, select_stall_review returns None.
    assert select_stall_review(state, ()) is None

    # When a waiting sibling is below max_node_lease, select_stall_review picks the grantable sibling.
    sibling_node.lease_limit = 2
    sibling_node.lease_used = 2
    directive = select_stall_review(state, ())
    assert directive is not None
    assert directive.node_id == sibling.node_id
