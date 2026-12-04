from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from ravage.agent_core.ai_agent import (
    AIWebAgentSettings,
    _open_run_traffic_policy,
    run_ai_web_agent,
)
from ravage.agent_core.autonomous_graph.adapter import GraphRouteConfig
from ravage.agent_core.autonomous_graph.operational_profile import (
    GraphOperationalProfileName,
)
from ravage.agent_core.autonomous_graph.production import (
    GraphProductionError,
    ProductionGraphRouteResult,
)
from ravage.agent_core.autonomous_graph.production import (
    run_autonomous_graph_route as run_local_autonomous_graph_route,
)
from ravage.agent_core.autonomous_graph.remote_production import (
    RemoteHttpGraphResult,
    run_remote_http_graph_route,
)
from ravage.agent_core.autonomous_graph.work_planner import InvestigationPlannerMode
from ravage.agent_core.frontier_route import (
    BaseRouteOutcome,
    BaseRouteTermination,
    route_eligibility,
)
from ravage.agent_core.frontier_runtime_handoff import prepare_frontier_runtime
from ravage.agent_core.frontier_shared_runtime import (
    SharedToolRuntime,
    make_shared_tool_runtime,
)
from ravage.agent_core.frontier_transition import inspect_base_route
from ravage.run_data.brief import load_engagement_brief
from ravage.run_data.workspace import AgentWorkspace
from ravage.traffic.policy import TrafficPolicyController, TrafficPolicyError
from ravage.web_core.scope_policy import is_local_url

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from ravage.agent_core.autonomous_graph.scoped_http import ScopedHttpTransport


class GraphBaseRunner(Protocol):
    def __call__(
        self,
        *,
        brief_path: Path,
        target_url: str,
        settings: AIWebAgentSettings,
    ) -> None: ...


class AutonomousGraphRunner(Protocol):
    def __call__(  # noqa: PLR0913 - mirrors the route adapter boundary.
        self,
        *,
        brief_path: Path,
        target_url: str,
        base: BaseRouteOutcome,
        settings: AIWebAgentSettings,
        workspace_dir: Path,
        config: GraphRouteConfig | None = None,
    ) -> ProductionGraphRouteResult: ...


class RemoteGraphRunner(Protocol):
    def __call__(  # noqa: PLR0913 - mirrors run_remote_http_graph_route boundary.
        self,
        *,
        brief_path: Path,
        target_url: str,
        settings: AIWebAgentSettings,
        workspace_dir: Path,
        config: GraphRouteConfig,
        transport: ScopedHttpTransport | None = None,
        resolver: Callable[[str, int], Sequence[str]] | None = None,
    ) -> RemoteHttpGraphResult: ...


@dataclass(frozen=True)
class BaseThenGraphResult:
    """Frozen-base outcome plus an optional opt-in graph-route result."""

    base: BaseRouteOutcome
    route: ProductionGraphRouteResult | RemoteHttpGraphResult | None
    base_ran: bool
    route_entered: bool
    route_resumed: bool
    reason: str

    @property
    def route_model_requests(self) -> int:
        return self.route.route_model_requests if self.route is not None else 0

    @property
    def total_model_requests(self) -> int:
        return self.base.model_requests + self.route_model_requests

    @property
    def base_cost_usd(self) -> float:
        return self.base.cost_usd

    @property
    def route_cost_usd(self) -> float:
        return self.route.route_cost_usd if self.route is not None else 0.0

    @property
    def total_cost_usd(self) -> float:
        return self.base_cost_usd + self.route_cost_usd


def should_use_remote_http_graph(
    *,
    target_url: str,
    settings: AIWebAgentSettings,
    config: GraphRouteConfig | None = None,
    workspace_dir: Path | None = None,
) -> bool:
    """Return whether a graph route should execute via the remote HTTP-only engine."""
    if not settings.allow_remote_target or is_local_url(target_url):
        return False
    if settings.authentication is not None:
        return False
    effective_config = config or GraphRouteConfig()
    if effective_config.planner_mode is not InvestigationPlannerMode.LEGACY:
        return False
    if workspace_dir is not None:
        if (workspace_dir / "remote-graph-state.json").exists():
            return True
        if (workspace_dir / "graph-state.json").exists():
            return False
    return (
        settings.traffic_policy_mode == "low-noise"
        or effective_config.operational_profile is GraphOperationalProfileName.LOW_NOISE
    )


def run_autonomous_graph_route(  # noqa: PLR0913 - unified graph orchestration boundary.
    *,
    brief_path: Path,
    target_url: str,
    settings: AIWebAgentSettings,
    workspace_dir: Path,
    base: BaseRouteOutcome | None = None,
    config: GraphRouteConfig | None = None,
    local_graph_runner: AutonomousGraphRunner = run_local_autonomous_graph_route,
    remote_graph_runner: RemoteGraphRunner = run_remote_http_graph_route,
    transport: ScopedHttpTransport | None = None,
    resolver: Callable[[str, int], Sequence[str]] | None = None,
) -> ProductionGraphRouteResult | RemoteHttpGraphResult:
    """
    Dispatch an autonomous graph route through a single unified contract.

    Authorized remote unauthenticated low-noise / HTTP-only graph routes execute
    through ``remote_production.run_remote_http_graph_route``; local, managed-
    identity, and process-capable observe routes execute through
    ``production.run_autonomous_graph_route``.
    """
    if should_use_remote_http_graph(
        target_url=target_url,
        settings=settings,
        config=config,
        workspace_dir=workspace_dir,
    ):
        return remote_graph_runner(
            brief_path=brief_path,
            target_url=target_url,
            settings=settings,
            workspace_dir=workspace_dir,
            config=config or GraphRouteConfig(),
            transport=transport,
            resolver=resolver,
        )
    if base is None:
        message = "local or process-capable graph route requires a base route outcome"
        raise GraphProductionError(message)
    return local_graph_runner(
        brief_path=brief_path,
        target_url=target_url,
        base=base,
        settings=settings,
        workspace_dir=workspace_dir,
        config=config,
    )


def run_base_then_autonomous_graph_route(  # noqa: PLR0913 - public boundary.
    *,
    brief_path: Path,
    target_url: str,
    settings: AIWebAgentSettings,
    config: GraphRouteConfig | None = None,
    base_runner: GraphBaseRunner = run_ai_web_agent,
    graph_runner: AutonomousGraphRunner = run_local_autonomous_graph_route,
    remote_graph_runner: RemoteGraphRunner = run_remote_http_graph_route,
) -> BaseThenGraphResult:
    """
    Run the frozen base, then independently enter the opt-in agent graph.

    This is intentionally separate from run_base_then_autonomous_route so the
    serial frontier remains the default until graph evidence earns promotion.
    Authorized remote HTTP-only graph runs dispatch through the unified router
    into ``remote_production.run_remote_http_graph_route`` while sharing the
    verified base traffic-policy ledger.
    """
    brief = load_engagement_brief(brief_path)
    base_workspace = settings.workspace_dir or Path("runs/ravage-agent/workspace")
    graph_workspace = base_workspace / "autonomous-route" / "agent-graph"
    graph_state_exists = (
        (graph_workspace / "graph-state.json").exists()
        or (graph_workspace / "remote-graph-state.json").exists()
    )
    direct_entry = str(getattr(settings, "graph_entry_mode", "post-base")) == "direct"
    base_ran = False
    shared_runtime: SharedToolRuntime | None = None

    try:
        if _base_artifacts_exist(base_workspace):
            base = inspect_base_route(
                base_workspace,
                target_url=target_url,
                max_model_requests=0 if direct_entry else settings.max_turns,
            )
        elif direct_entry and should_use_remote_http_graph(
            target_url=target_url,
            settings=settings,
            config=config,
            workspace_dir=graph_workspace,
        ):
            opened_base_workspace = AgentWorkspace.open(base_workspace)
            if (
                settings.traffic_policy_reference is None
                and not (opened_base_workspace.root / "traffic-policy.json").is_file()
            ):
                try:
                    _open_run_traffic_policy(
                        settings=settings,
                        workspace=opened_base_workspace,
                        target_url=target_url,
                        roe_max_rps=brief.roe.max_rps,
                        no_destructive_actions=brief.roe.no_destructive_actions,
                    )
                except (OSError, TrafficPolicyError, ValueError) as exc:
                    detail = f"base traffic policy handoff is invalid: {exc}"
                    raise GraphProductionError(detail) from exc
            base = BaseRouteOutcome(
                target_url=target_url,
                termination=BaseRouteTermination.EXPLORATION_EXHAUSTED,
                model_requests=0,
                state_digest="direct_graph_entry",
                state_ref=str(opened_base_workspace.root / "working_state.json"),
                proof_confirmed=False,
                cost_usd=0.0,
            )
        else:
            base_max_turns = 0 if direct_entry else settings.max_turns
            shared_runtime = make_shared_tool_runtime(
                settings,
                brief,
                session_role="base",
            )
            base_settings = replace(
                settings,
                recovery_profile="off",
                tool_runtime=shared_runtime,
                autonomous_route=True,
                max_turns=base_max_turns,
            )
            try:
                base_runner(
                    brief_path=brief_path,
                    target_url=target_url,
                    settings=base_settings,
                )
            except BaseException as exc:
                inspect_base_route(
                    base_workspace,
                    target_url=target_url,
                    max_model_requests=base_max_turns,
                    run_error=exc,
                )
                raise
            base_ran = True
            base = inspect_base_route(
                base_workspace,
                target_url=target_url,
                max_model_requests=base_max_turns,
            )

        eligibility = route_eligibility(
            base,
            route_state_exists=graph_state_exists,
        )
        if not eligibility.enter and not eligibility.resume:
            return BaseThenGraphResult(
                base=base,
                route=None,
                base_ran=base_ran,
                route_entered=False,
                route_resumed=False,
                reason=eligibility.reason,
            )

        traffic_policy_reference = _base_traffic_policy_reference(
            settings=settings,
            base=base,
            target_url=target_url,
            roe_max_rps=brief.roe.max_rps,
            no_destructive_actions=brief.roe.no_destructive_actions,
        )
        use_remote_http = should_use_remote_http_graph(
            target_url=target_url,
            settings=settings,
            config=config,
            workspace_dir=graph_workspace,
        )
        if use_remote_http:
            route_settings = replace(
                settings,
                recovery_profile="off",
                traffic_policy_reference=traffic_policy_reference,
            )
        else:
            handoff = prepare_frontier_runtime(
                settings=settings,
                brief=brief,
                workspace_dir=graph_workspace,
                base_runtime=shared_runtime,
            )
            if not handoff.verified or handoff.runtime is None:
                return BaseThenGraphResult(
                    base=base,
                    route=None,
                    base_ran=base_ran,
                    route_entered=False,
                    route_resumed=False,
                    reason=handoff.reason,
                )
            shared_runtime = handoff.runtime
            route_settings = replace(
                settings,
                recovery_profile="off",
                tool_runtime=shared_runtime,
                traffic_policy_reference=traffic_policy_reference,
            )
        route = run_autonomous_graph_route(
            brief_path=brief_path,
            target_url=target_url,
            base=base,
            settings=route_settings,
            workspace_dir=graph_workspace,
            config=config,
            local_graph_runner=graph_runner,
            remote_graph_runner=remote_graph_runner,
        )
        return BaseThenGraphResult(
            base=base,
            route=route,
            base_ran=base_ran,
            route_entered=True,
            route_resumed=eligibility.resume,
            reason=route.reason,
        )
    finally:
        if shared_runtime is not None:
            shared_runtime.shutdown()


def _base_artifacts_exist(workspace_dir: Path) -> bool:
    return any(
        path.exists()
        for path in (
            workspace_dir / "working_state.json",
            workspace_dir / "events.jsonl",
            workspace_dir / "transcript.jsonl",
        )
    )


def _base_traffic_policy_reference(
    *,
    settings: AIWebAgentSettings,
    base: BaseRouteOutcome,
    target_url: str,
    roe_max_rps: float,
    no_destructive_actions: bool = False,
) -> dict[str, object]:
    """Resolve and verify the base run's controller before graph dispatch."""
    base_workspace = AgentWorkspace.open(Path(base.state_ref).expanduser().absolute().parent)
    try:
        controller = _open_base_traffic_policy(
            settings=settings,
            base_workspace=base_workspace,
            target_url=target_url,
            roe_max_rps=roe_max_rps,
            no_destructive_actions=no_destructive_actions,
        )
    except (OSError, TrafficPolicyError, ValueError) as exc:
        detail = f"base traffic policy handoff is invalid: {exc}"
        raise GraphProductionError(detail) from exc

    authentication = settings.authentication
    if authentication is not None:
        try:
            authentication.assert_traffic_policy(controller)
        except Exception as exc:
            message = "base traffic policy handoff does not match the managed identity"
            raise GraphProductionError(message) from exc
    return controller.to_reference()


def _open_base_traffic_policy(
    *,
    settings: AIWebAgentSettings,
    base_workspace: AgentWorkspace,
    target_url: str,
    roe_max_rps: float,
    no_destructive_actions: bool = False,
) -> TrafficPolicyController:
    controller = _open_run_traffic_policy(
        settings=settings,
        workspace=base_workspace,
        target_url=target_url,
        roe_max_rps=roe_max_rps,
        no_destructive_actions=no_destructive_actions,
    )
    ledger_path = base_workspace.root / "traffic-policy.json"
    if settings.traffic_policy_reference is None:
        if controller.state_path.resolve(strict=True) == ledger_path.resolve(strict=True):
            return controller
        message = "derived traffic policy does not use the canonical base workspace ledger"
        raise TrafficPolicyError(message)

    if not ledger_path.is_file():
        return controller
    run_owned = _open_run_traffic_policy(
        settings=replace(settings, traffic_policy_reference=None),
        workspace=base_workspace,
        target_url=target_url,
        roe_max_rps=roe_max_rps,
        no_destructive_actions=no_destructive_actions,
    )
    if _traffic_policy_binding(controller) != _traffic_policy_binding(run_owned):
        message = "traffic policy reference does not match the canonical base run ledger"
        raise TrafficPolicyError(message)
    return run_owned


def _traffic_policy_binding(
    controller: TrafficPolicyController,
) -> tuple[Path, object, str]:
    return (
        controller.state_path.resolve(strict=True),
        controller.config,
        controller.target_origin,
    )


__all__ = [
    "AutonomousGraphRunner",
    "BaseThenGraphResult",
    "GraphBaseRunner",
    "RemoteGraphRunner",
    "run_autonomous_graph_route",
    "run_base_then_autonomous_graph_route",
    "should_use_remote_http_graph",
]
