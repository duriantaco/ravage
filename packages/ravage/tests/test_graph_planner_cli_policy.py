from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

import pytest
from ravage.agent_core.agent_state import AgentState, save_agent_state
from ravage.agent_core.ai_agent import AIWebAgentSettings
from ravage.agent_core.autonomous_graph.adapter import GraphRouteConfig
from ravage.agent_core.autonomous_graph.cli_policy import (
    CLI_GRAPH_ENTRY_MODES,
    CLI_GRAPH_PLANNER_MODES,
    GRAPH_ENTRY_MODE_HELP,
    GRAPH_PLANNER_MODE_HELP,
    GraphEntryMode,
    GraphPlannerCliPolicyError,
    resolve_cli_graph_entry_mode,
    resolve_cli_graph_planner_mode,
    validate_cli_graph_planner_target,
)
from ravage.agent_core.autonomous_graph.entrypoint import (
    run_base_then_autonomous_graph_route,
)
from ravage.agent_core.autonomous_graph.operational_profile import (
    GraphOperationalProfileName,
)
from ravage.agent_core.autonomous_graph.work_planner import InvestigationPlannerMode
from ravage.agent_core.autonomous_route_selection import run_selected_autonomous_route
from ravage.run_data.workspace import AgentWorkspace
from ravage.runtime import FakeToolRuntime
from ravage.traffic.policy import TrafficPolicyConfig, TrafficPolicyController

if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.parametrize("mode", list(InvestigationPlannerMode))
def test_local_agent_graph_accepts_every_published_planner_mode(
    mode: InvestigationPlannerMode,
) -> None:
    assert (
        resolve_cli_graph_planner_mode(
            autonomous_route=True,
            autonomous_route_engine="agent-graph",
            requested_mode=mode.value,
        )
        is mode
    )


def test_omitted_mode_preserves_legacy_default() -> None:
    assert (
        resolve_cli_graph_planner_mode(
            autonomous_route=False,
            autonomous_route_engine="deterministic",
            requested_mode=None,
        )
        is InvestigationPlannerMode.LEGACY
    )


@pytest.mark.parametrize("mode", ["shadow", "online"])
def test_nonlegacy_planners_fail_closed_for_remote_targets(mode: str) -> None:
    with pytest.raises(GraphPlannerCliPolicyError, match="unavailable for remote targets"):
        validate_cli_graph_planner_target(
            mode=InvestigationPlannerMode(mode),
            remote_target=True,
        )


@pytest.mark.parametrize("mode", list(InvestigationPlannerMode))
def test_every_planner_mode_is_valid_for_local_targets(mode: InvestigationPlannerMode) -> None:
    validate_cli_graph_planner_target(mode=mode, remote_target=False)


@pytest.mark.parametrize(
    ("autonomous_route", "engine"),
    [(False, "agent-graph"), (True, "deterministic")],
)
def test_explicit_mode_requires_the_agent_graph_route(
    autonomous_route: bool,  # noqa: FBT001 - parametrized policy input.
    engine: str,
) -> None:
    with pytest.raises(GraphPlannerCliPolicyError, match="requires --autonomous-route"):
        resolve_cli_graph_planner_mode(
            autonomous_route=autonomous_route,
            autonomous_route_engine=engine,
            requested_mode="online",
        )


def test_cli_contract_exports_all_modes_and_local_only_help() -> None:
    assert tuple(mode.value for mode in InvestigationPlannerMode) == CLI_GRAPH_PLANNER_MODES
    assert "shadow and online are available only for local targets" in GRAPH_PLANNER_MODE_HELP
    assert tuple(mode.value for mode in GraphEntryMode) == CLI_GRAPH_ENTRY_MODES
    assert CLI_GRAPH_ENTRY_MODES == ("post-base", "direct")
    assert "direct" in GRAPH_ENTRY_MODE_HELP
    assert "post-base" in GRAPH_ENTRY_MODE_HELP


@pytest.mark.parametrize("mode", list(GraphEntryMode))
def test_agent_graph_accepts_every_published_entry_mode(mode: GraphEntryMode) -> None:
    assert (
        resolve_cli_graph_entry_mode(
            autonomous_route=True,
            autonomous_route_engine="agent-graph",
            requested_mode=mode.value,
        )
        is mode
    )


def test_omitted_entry_mode_preserves_post_base_default() -> None:
    assert (
        resolve_cli_graph_entry_mode(
            autonomous_route=False,
            autonomous_route_engine="frontier",
            requested_mode=None,
        )
        is GraphEntryMode.POST_BASE
    )


@pytest.mark.parametrize(
    ("autonomous_route", "engine"),
    [(False, "agent-graph"), (True, "frontier"), (True, "deterministic")],
)
def test_explicit_entry_mode_requires_agent_graph_route(
    autonomous_route: bool,  # noqa: FBT001 - parametrized policy input.
    engine: str,
) -> None:
    with pytest.raises(GraphPlannerCliPolicyError, match="requires --autonomous-route"):
        resolve_cli_graph_entry_mode(
            autonomous_route=autonomous_route,
            autonomous_route_engine=engine,
            requested_mode="direct",
        )


def test_unsupported_entry_mode_fails_closed() -> None:
    with pytest.raises(GraphPlannerCliPolicyError, match="unsupported"):
        resolve_cli_graph_entry_mode(
            autonomous_route=True,
            autonomous_route_engine="agent-graph",
            requested_mode="skip-all",
        )


def test_direct_shortcut_resolves_direct_and_rejects_conflicts() -> None:
    assert (
        resolve_cli_graph_entry_mode(
            autonomous_route=False,
            autonomous_route_engine="agent-graph",
            requested_mode=None,
            direct_shortcut=True,
        )
        is GraphEntryMode.DIRECT
    )
    assert (
        resolve_cli_graph_entry_mode(
            autonomous_route=True,
            autonomous_route_engine="agent-graph",
            requested_mode="direct",
            direct_shortcut=True,
        )
        is GraphEntryMode.DIRECT
    )
    with pytest.raises(
        GraphPlannerCliPolicyError,
        match=r"--autonomous-graph conflicts with --graph-entry-mode post-base",
    ) as post_base_err:
        resolve_cli_graph_entry_mode(
            autonomous_route=True,
            autonomous_route_engine="agent-graph",
            requested_mode="post-base",
            direct_shortcut=True,
        )
    assert "--graph-direct" not in str(post_base_err.value)
    with pytest.raises(
        GraphPlannerCliPolicyError,
        match=(
            r"--autonomous-graph requires --autonomous-route-engine agent-graph "
            r"\(cannot be combined with frontier\)"
        ),
    ) as engine_err:
        resolve_cli_graph_entry_mode(
            autonomous_route=True,
            autonomous_route_engine="frontier",
            requested_mode=None,
            direct_shortcut=True,
        )
    assert "--graph-direct" not in str(engine_err.value)
    with pytest.raises(GraphPlannerCliPolicyError, match="unsupported"):
        resolve_cli_graph_entry_mode(
            autonomous_route=True,
            autonomous_route_engine="agent-graph",
            requested_mode="invalid-mode",
            direct_shortcut=True,
        )


def test_route_selection_rejects_direct_entry_with_frontier_engine(tmp_path: Path) -> None:
    settings = AIWebAgentSettings(workspace_dir=tmp_path / "ws")
    object.__setattr__(settings, "graph_entry_mode", "direct")
    with pytest.raises(ValueError, match="direct graph entry mode requires the agent-graph"):
        run_selected_autonomous_route(
            engine="frontier",
            max_model_requests=4,
            brief_path=tmp_path / "brief.yaml",
            target_url="http://127.0.0.1:8765",
            settings=settings,
        )


def test_direct_entry_skips_base_for_remote_http_graph_and_bootstraps_zero_turns_locally(
    tmp_path: Path,
) -> None:
    @dataclass(frozen=True)
    class _FakeRouteResult:
        route_model_requests: int = 3
        route_cost_usd: float = 0.05
        reason: str = "direct_graph_done"

    def _write_brief(path: Path, target_url: str) -> None:
        path.write_text(
            f"""
engagement_id: "99999999-9999-4999-9999-999999999999"
scope:
  in_scope:
    - "{target_url}"
  out_of_scope: []
roe:
  max_rps: 5
  no_destructive_actions: true
  data_handling: "placeholders_only"
objectives:
  - "capture_flag"
budget:
  max_cost_usd: 3.0
  max_runtime_min: 10
context:
  description: "Authorized web security exercise"
""".lstrip(),
            encoding="utf-8",
        )

    # 1. Remote HTTP-only direct entry: skips base_runner completely and opens traffic-policy.json.
    remote_url = "https://target.example"
    remote_brief = tmp_path / "remote-brief.yaml"
    _write_brief(remote_brief, remote_url)
    remote_ws = tmp_path / "remote-ws"
    remote_calls: list[dict[str, object]] = []

    def fail_if_base_called(**_kwargs: object) -> None:
        message = "remote direct entry must not invoke base_runner"
        raise AssertionError(message)

    def fake_remote_runner(**kwargs: object) -> _FakeRouteResult:
        remote_calls.append(dict(kwargs))
        return _FakeRouteResult()

    remote_settings = AIWebAgentSettings(
        workspace_dir=remote_ws,
        allow_remote_target=True,
        traffic_policy_mode="low-noise",
        traffic_policy_max_physical_requests=25,
        traffic_policy_max_rps=0.5,
    )
    object.__setattr__(remote_settings, "graph_entry_mode", "direct")

    remote_result = run_base_then_autonomous_graph_route(
        brief_path=remote_brief,
        target_url=remote_url,
        settings=remote_settings,
        config=GraphRouteConfig(operational_profile=GraphOperationalProfileName.LOW_NOISE),
        base_runner=fail_if_base_called,
        remote_graph_runner=fake_remote_runner,  # type: ignore[arg-type]
    )

    assert remote_result.base_ran is False
    assert remote_result.base.model_requests == 0
    assert remote_result.route_entered is True
    assert len(remote_calls) == 1
    assert (remote_ws / "traffic-policy.json").is_file()

    # 2. Local direct entry: runs base_runner with max_turns=0 (turn-0 recon bootstrap).
    local_url = "http://127.0.0.1:8765"
    local_brief = tmp_path / "local-brief.yaml"
    _write_brief(local_brief, local_url)
    local_ws = tmp_path / "local-ws"
    seen_base_max_turns: list[int] = []
    local_graph_calls: list[dict[str, object]] = []

    def fake_local_base_runner(
        *,
        brief_path: Path,
        target_url: str,
        settings: AIWebAgentSettings,
    ) -> None:
        del brief_path
        seen_base_max_turns.append(settings.max_turns)
        ws = AgentWorkspace.open(settings.workspace_dir or local_ws)
        TrafficPolicyController.open(
            ws.root / "traffic-policy.json",
            target_url=target_url,
            config=TrafficPolicyConfig(no_destructive_actions=True),
        )
        save_agent_state(ws.state_path, target_url=target_url, state=AgentState(turn=0))
        ws.record_event(kind="agent_finished", payload={"turns": 0, "flags": [], "cost_usd": 0.0})

    def fake_local_graph_runner(**kwargs: object) -> _FakeRouteResult:
        local_graph_calls.append(dict(kwargs))
        return _FakeRouteResult()

    local_settings = AIWebAgentSettings(
        workspace_dir=local_ws,
        max_turns=20,
        tool_runtime=FakeToolRuntime(),
    )
    object.__setattr__(local_settings, "graph_entry_mode", "direct")

    local_result = run_base_then_autonomous_graph_route(
        brief_path=local_brief,
        target_url=local_url,
        settings=local_settings,
        base_runner=fake_local_base_runner,
        graph_runner=fake_local_graph_runner,  # type: ignore[arg-type]
    )

    assert seen_base_max_turns == [0]
    assert local_result.base_ran is True
    assert local_result.base.model_requests == 0
    assert local_result.route_entered is True
    assert len(local_graph_calls) == 1
