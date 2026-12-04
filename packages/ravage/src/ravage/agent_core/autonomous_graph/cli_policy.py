"""Pure CLI admission policy for autonomous-graph planner and entry modes."""

from __future__ import annotations

from enum import StrEnum

from ravage.agent_core.autonomous_graph.work_planner import InvestigationPlannerMode


class GraphEntryMode(StrEnum):
    """Entry policy controlling whether the base loop runs before agent-graph."""

    POST_BASE = "post-base"
    DIRECT = "direct"


CLI_GRAPH_PLANNER_MODES = tuple(mode.value for mode in InvestigationPlannerMode)
GRAPH_PLANNER_MODE_HELP = (
    "agent-graph planner mode: shadow records candidate rankings while legacy executes; "
    "online executes feedback rankings (shadow and online are available only for local targets; "
    "default: legacy); requires --autonomous-route "
    "--autonomous-route-engine agent-graph"
)
CLI_GRAPH_ENTRY_MODES = tuple(mode.value for mode in GraphEntryMode)
GRAPH_ENTRY_MODE_HELP = (
    "agent-graph entry mode: post-base runs the base loop first (default); "
    "direct enters the autonomous graph immediately with 0 base LLM turns; "
    "requires --autonomous-route --autonomous-route-engine agent-graph"
)


class GraphPlannerCliPolicyError(ValueError):
    """Raised when CLI route and target options cannot admit a planner or entry mode."""


def resolve_cli_graph_planner_mode(
    *,
    autonomous_route: bool,
    autonomous_route_engine: str,
    requested_mode: str | None,
) -> InvestigationPlannerMode:
    """Resolve one planner mode after applying route admission rules."""
    if requested_mode is not None and (
        not autonomous_route or autonomous_route_engine != "agent-graph"
    ):
        message = (
            "--graph-planner-mode requires --autonomous-route --autonomous-route-engine agent-graph"
        )
        raise GraphPlannerCliPolicyError(message)
    try:
        mode = InvestigationPlannerMode(requested_mode or InvestigationPlannerMode.LEGACY.value)
    except ValueError as exc:
        message = "--graph-planner-mode is unsupported"
        raise GraphPlannerCliPolicyError(message) from exc
    return mode


def resolve_cli_graph_entry_mode(
    *,
    autonomous_route: bool,
    autonomous_route_engine: str,
    requested_mode: str | None,
    direct_shortcut: bool = False,
) -> GraphEntryMode:
    """Resolve one graph entry mode after applying route admission rules."""
    if direct_shortcut:
        if requested_mode is not None:
            try:
                parsed = GraphEntryMode(requested_mode)
            except ValueError as exc:
                message = "--graph-entry-mode is unsupported"
                raise GraphPlannerCliPolicyError(message) from exc
            if parsed is GraphEntryMode.POST_BASE:
                message = "--autonomous-graph conflicts with --graph-entry-mode post-base"
                raise GraphPlannerCliPolicyError(message)
        if autonomous_route_engine and autonomous_route_engine != "agent-graph":
            message = (
                "--autonomous-graph requires --autonomous-route-engine agent-graph "
                f"(cannot be combined with {autonomous_route_engine})"
            )
            raise GraphPlannerCliPolicyError(message)
        return GraphEntryMode.DIRECT

    if requested_mode is not None and (
        not autonomous_route or autonomous_route_engine != "agent-graph"
    ):
        message = (
            "--graph-entry-mode requires --autonomous-route --autonomous-route-engine agent-graph"
        )
        raise GraphPlannerCliPolicyError(message)
    try:
        mode = GraphEntryMode(requested_mode or GraphEntryMode.POST_BASE.value)
    except ValueError as exc:
        message = "--graph-entry-mode is unsupported"
        raise GraphPlannerCliPolicyError(message) from exc
    return mode


def validate_cli_graph_planner_target(
    *,
    mode: InvestigationPlannerMode,
    remote_target: bool,
) -> None:
    """Reject planner modes whose traffic cannot be bounded for this target."""
    if remote_target and mode in {
        InvestigationPlannerMode.SHADOW,
        InvestigationPlannerMode.ONLINE,
    }:
        message = (
            f"--graph-planner-mode {mode.value} is unavailable for remote targets because "
            "its full target-traffic boundary is not yet evaluator-enforced"
        )
        raise GraphPlannerCliPolicyError(message)


__all__ = [
    "CLI_GRAPH_ENTRY_MODES",
    "CLI_GRAPH_PLANNER_MODES",
    "GRAPH_ENTRY_MODE_HELP",
    "GRAPH_PLANNER_MODE_HELP",
    "GraphEntryMode",
    "GraphPlannerCliPolicyError",
    "resolve_cli_graph_entry_mode",
    "resolve_cli_graph_planner_mode",
    "validate_cli_graph_planner_target",
]
