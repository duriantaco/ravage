from __future__ import annotations

import html
import json
import sqlite3
import tomllib
from io import StringIO
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from ravage.agent_core.agent_state import AgentState, save_agent_state
from ravage.agent_core.ai_agent import AIWebAgentSettings, ChatMessage, ModelReply
from ravage.agent_core.autonomous_graph import entrypoint, remote_production
from ravage.agent_core.autonomous_graph.adapter import GraphRouteConfig
from ravage.agent_core.autonomous_graph.config import graph_config_for_budget
from ravage.agent_core.autonomous_graph.entrypoint import (
    run_autonomous_graph_route,
    run_base_then_autonomous_graph_route,
    should_use_remote_http_graph,
)
from ravage.agent_core.autonomous_graph.model_bridge import GraphModelEndpoint
from ravage.agent_core.autonomous_graph.models import GraphLimits, GraphState
from ravage.agent_core.autonomous_graph.operational_profile import (
    GraphOperationalProfileName,
)
from ravage.agent_core.autonomous_graph.production import GraphProductionError
from ravage.agent_core.autonomous_graph.remote_production import RemoteHttpGraphResult
from ravage.agent_core.autonomous_graph.scoped_http import (
    ScopedHttpTransportRequest,
    ScopedHttpTransportResponse,
)
from ravage.agent_core.autonomous_graph.work_planner import InvestigationPlannerMode
from ravage.agent_core.autonomous_graph.worker import GraphRunResult
from ravage.agent_core.frontier_route import BaseRouteOutcome, BaseRouteTermination
from ravage.local_agent import HttpExchange, LocalAgentSettings, run_local_sqli_agent
from ravage.model_core.providers import ResolvedModelRoute
from ravage.run_data.workspace import AgentWorkspace
from ravage.runtime import FakeToolRuntime
from ravage.traffic.policy import TrafficPolicyConfig, TrafficPolicyController

REMOTE_TARGET_URL = "https://authorized.example/app"
LOCAL_TARGET_URL = "http://127.0.0.1:8765"
ENGAGEMENT_ID = "88888888-8888-4888-8888-888888888888"
BASE_TURNS = 10
BASE_COST_USD = 0.25


def _write_brief(
    path: Path,
    *,
    target_url: str = REMOTE_TARGET_URL,
    no_destructive_actions: bool = False,
) -> None:
    path.write_text(
        f"""
engagement_id: "{ENGAGEMENT_ID}"
scope:
  in_scope:
    - "{target_url}"
  out_of_scope: []
roe:
  max_rps: 5
  no_destructive_actions: {str(no_destructive_actions).lower()}
  data_handling: "placeholders_only"
objectives:
  - "web_application_assessment"
budget:
  max_cost_usd: 3.0
  max_runtime_min: 10
context:
  description: "Authorized remote consolidation unit test."
""".lstrip(),
        encoding="utf-8",
    )


def _finish_base(
    workspace_dir: Path,
    *,
    target_url: str,
    traffic_policy_config: TrafficPolicyConfig,
) -> None:
    workspace = AgentWorkspace.open(workspace_dir)
    TrafficPolicyController.open(
        workspace.root / "traffic-policy.json",
        target_url=target_url,
        config=traffic_policy_config,
    )
    state = AgentState(
        turn=BASE_TURNS,
        flags=[],
        facts=["observed application root"],
        signals={"endpoints": ["/app/status"], "parameters": []},
    )
    save_agent_state(workspace.state_path, target_url=target_url, state=state)
    for turn in range(1, BASE_TURNS + 1):
        workspace.record_event(
            kind="model_request_started",
            payload={"turn": turn, "model_request_id": f"base-{turn}"},
        )
    workspace.record_event(
        kind="agent_finished",
        payload={"turns": BASE_TURNS, "flags": [], "cost_usd": BASE_COST_USD},
    )


def _resolve_remote_target_address(_host: str, _port: int) -> tuple[str, ...]:
    return ("203.0.113.50",)


def _fake_remote_result(tmp_path: Path, *, requests: int = 3, cost: float = 0.12) -> RemoteHttpGraphResult:
    graph = GraphState(
        graph_id="remote-graph-fixture",
        root_node_id="node-root",
        limits=GraphLimits(),
        created_at_epoch=1.0,
        model_requests_started=requests,
        spent_cost_usd=cost,
    )
    run = GraphRunResult(
        status=graph.status,
        reason="remote_http_complete",
        steps=(),
    )
    return RemoteHttpGraphResult(
        graph=graph,
        run=run,
        resumed=False,
        operational_profile={"name": "low-noise"},
        target_requests=1,
        receipt_path=tmp_path / "remote-graph-receipt.json",
        traffic={"status": "finalized"},
    )


# ---------------------------------------------------------------------------
# Unified remote/local graph routing contract
# ---------------------------------------------------------------------------


def test_should_use_remote_http_graph_policy_matrix(tmp_path: Path) -> None:
    low_noise_remote = AIWebAgentSettings(
        allow_remote_target=True,
        traffic_policy_mode="low-noise",
    )
    observe_remote = AIWebAgentSettings(
        allow_remote_target=True,
        traffic_policy_mode="observe",
    )
    managed_remote = AIWebAgentSettings(
        allow_remote_target=True,
        traffic_policy_mode="low-noise",
        authentication=object(),  # type: ignore[arg-type]
    )
    unauthorized_remote = AIWebAgentSettings(
        allow_remote_target=False,
        traffic_policy_mode="low-noise",
    )

    assert should_use_remote_http_graph(
        target_url=REMOTE_TARGET_URL,
        settings=low_noise_remote,
    )
    assert should_use_remote_http_graph(
        target_url=REMOTE_TARGET_URL,
        settings=observe_remote,
        config=GraphRouteConfig(operational_profile=GraphOperationalProfileName.LOW_NOISE),
    )
    assert not should_use_remote_http_graph(
        target_url=LOCAL_TARGET_URL,
        settings=low_noise_remote,
    )
    assert not should_use_remote_http_graph(
        target_url=REMOTE_TARGET_URL,
        settings=unauthorized_remote,
    )
    assert not should_use_remote_http_graph(
        target_url=REMOTE_TARGET_URL,
        settings=managed_remote,
    )
    assert not should_use_remote_http_graph(
        target_url=REMOTE_TARGET_URL,
        settings=observe_remote,
        config=GraphRouteConfig(operational_profile=GraphOperationalProfileName.STANDARD),
    )
    assert not should_use_remote_http_graph(
        target_url=REMOTE_TARGET_URL,
        settings=low_noise_remote,
        config=GraphRouteConfig(planner_mode=InvestigationPlannerMode.SHADOW),
    )

    remote_ws = tmp_path / "remote-ws"
    remote_ws.mkdir()
    (remote_ws / "remote-graph-state.json").write_text("{}\n", encoding="utf-8")
    assert should_use_remote_http_graph(
        target_url=REMOTE_TARGET_URL,
        settings=observe_remote,
        workspace_dir=remote_ws,
    )

    local_ws = tmp_path / "local-ws"
    local_ws.mkdir()
    (local_ws / "graph-state.json").write_text("{}\n", encoding="utf-8")
    assert not should_use_remote_http_graph(
        target_url=REMOTE_TARGET_URL,
        settings=low_noise_remote,
        workspace_dir=local_ws,
    )


def test_unified_router_dispatches_remote_and_local_cleanly(tmp_path: Path) -> None:
    brief_path = tmp_path / "brief.yaml"
    _write_brief(brief_path)
    remote_calls: list[dict[str, object]] = []
    local_calls: list[dict[str, object]] = []
    expected_remote = _fake_remote_result(tmp_path)

    def fake_remote_runner(**kwargs: object) -> RemoteHttpGraphResult:
        remote_calls.append(dict(kwargs))
        return expected_remote

    def fake_local_runner(**kwargs: object) -> object:
        local_calls.append(dict(kwargs))
        return "local-result"

    sentinel_transport = object()
    sentinel_resolver = _resolve_remote_target_address

    remote_result = run_autonomous_graph_route(
        brief_path=brief_path,
        target_url=REMOTE_TARGET_URL,
        settings=AIWebAgentSettings(
            allow_remote_target=True,
            traffic_policy_mode="low-noise",
        ),
        workspace_dir=tmp_path / "graph",
        remote_graph_runner=fake_remote_runner,  # type: ignore[arg-type]
        local_graph_runner=fake_local_runner,  # type: ignore[arg-type]
        transport=sentinel_transport,  # type: ignore[arg-type]
        resolver=sentinel_resolver,
    )
    assert remote_result is expected_remote
    assert len(remote_calls) == 1
    assert local_calls == []
    assert remote_calls[0]["transport"] is sentinel_transport
    assert remote_calls[0]["resolver"] is sentinel_resolver

    with pytest.raises(GraphProductionError, match="requires a base route outcome"):
        run_autonomous_graph_route(
            brief_path=brief_path,
            target_url=LOCAL_TARGET_URL,
            settings=AIWebAgentSettings(allow_remote_target=False),
            workspace_dir=tmp_path / "local-graph",
            remote_graph_runner=fake_remote_runner,  # type: ignore[arg-type]
            local_graph_runner=fake_local_runner,  # type: ignore[arg-type]
        )

    base = BaseRouteOutcome(
        target_url=LOCAL_TARGET_URL,
        termination=BaseRouteTermination.REQUEST_BUDGET_EXHAUSTED,
        model_requests=10,
        state_digest="sha256:fixture",
        state_ref=str(tmp_path / "working_state.json"),
        proof_confirmed=False,
        cost_usd=0.2,
    )
    local_result = run_autonomous_graph_route(
        brief_path=brief_path,
        target_url=LOCAL_TARGET_URL,
        base=base,
        settings=AIWebAgentSettings(allow_remote_target=False),
        workspace_dir=tmp_path / "local-graph",
        remote_graph_runner=fake_remote_runner,  # type: ignore[arg-type]
        local_graph_runner=fake_local_runner,  # type: ignore[arg-type]
    )
    assert local_result == "local-result"
    assert len(local_calls) == 1


def test_base_then_graph_routes_remote_low_noise_to_remote_production_without_process_handoff(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    _write_brief(brief_path, target_url=REMOTE_TARGET_URL, no_destructive_actions=False)
    base_workspace = tmp_path / "base-workspace"
    policy_config = TrafficPolicyConfig.low_noise(max_physical_requests=25, max_rps=0.5)
    remote_calls: list[dict[str, object]] = []
    expected_remote = _fake_remote_result(tmp_path, requests=4, cost=0.15)

    def fail_prepare_frontier_runtime(**_kwargs: object) -> None:
        raise AssertionError("remote HTTP-only route must not construct process runtime handoff")

    monkeypatch.setattr(entrypoint, "prepare_frontier_runtime", fail_prepare_frontier_runtime)

    def base_runner(**kwargs: object) -> None:
        settings = kwargs["settings"]
        assert isinstance(settings, AIWebAgentSettings)
        _finish_base(
            settings.workspace_dir or base_workspace,
            target_url=REMOTE_TARGET_URL,
            traffic_policy_config=policy_config,
        )

    def fail_local_graph_runner(**_kwargs: object) -> object:
        raise AssertionError("remote low-noise route must dispatch to remote_graph_runner")

    def fake_remote_runner(**kwargs: object) -> RemoteHttpGraphResult:
        remote_calls.append(dict(kwargs))
        settings = kwargs["settings"]
        assert isinstance(settings, AIWebAgentSettings)
        assert settings.traffic_policy_reference is not None
        controller = TrafficPolicyController.from_reference(
            settings.traffic_policy_reference,
            require_existing=True,
        )
        assert controller.state_path == (base_workspace / "traffic-policy.json").absolute()
        assert controller.config == policy_config
        return expected_remote

    result = run_base_then_autonomous_graph_route(
        brief_path=brief_path,
        target_url=REMOTE_TARGET_URL,
        settings=AIWebAgentSettings(
            workspace_dir=base_workspace,
            max_turns=BASE_TURNS,
            allow_remote_target=True,
            traffic_policy_mode="low-noise",
            traffic_policy_max_physical_requests=25,
            traffic_policy_max_rps=0.5,
            tool_runtime=FakeToolRuntime(),
        ),
        config=graph_config_for_budget(
            8,
            operational_profile=GraphOperationalProfileName.LOW_NOISE,
        ),
        base_runner=base_runner,
        graph_runner=fail_local_graph_runner,  # type: ignore[arg-type]
        remote_graph_runner=fake_remote_runner,  # type: ignore[arg-type]
    )

    assert len(remote_calls) == 1
    assert result.base_ran is True
    assert result.route_entered is True
    assert result.route_resumed is False
    assert result.route is expected_remote
    assert result.reason == "remote_http_complete"
    assert result.route_model_requests == 4
    assert result.total_model_requests == BASE_TURNS + 4
    assert result.route_cost_usd == pytest.approx(0.15)
    assert result.total_cost_usd == pytest.approx(BASE_COST_USD + 0.15)


def test_base_then_graph_resumes_existing_remote_graph_state(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    _write_brief(brief_path, target_url=REMOTE_TARGET_URL, no_destructive_actions=False)
    base_workspace = tmp_path / "base-workspace"
    policy_config = TrafficPolicyConfig.low_noise(max_physical_requests=25, max_rps=0.5)
    _finish_base(
        base_workspace,
        target_url=REMOTE_TARGET_URL,
        traffic_policy_config=policy_config,
    )
    graph_workspace = base_workspace / "autonomous-route" / "agent-graph"
    graph_workspace.mkdir(parents=True)
    (graph_workspace / "remote-graph-state.json").write_text("{}\n", encoding="utf-8")

    monkeypatch.setattr(
        entrypoint,
        "prepare_frontier_runtime",
        lambda **_kw: (_ for _ in ()).throw(AssertionError("unexpected process handoff")),
    )

    remote_calls = 0

    def fake_remote_runner(**_kwargs: object) -> RemoteHttpGraphResult:
        nonlocal remote_calls
        remote_calls += 1
        return _fake_remote_result(tmp_path)

    result = run_base_then_autonomous_graph_route(
        brief_path=brief_path,
        target_url=REMOTE_TARGET_URL,
        settings=AIWebAgentSettings(
            workspace_dir=base_workspace,
            max_turns=BASE_TURNS,
            allow_remote_target=True,
            traffic_policy_mode="low-noise",
            traffic_policy_max_physical_requests=25,
            traffic_policy_max_rps=0.5,
        ),
        base_runner=lambda **_kw: (_ for _ in ()).throw(AssertionError("base must not rerun")),
        graph_runner=lambda **_kw: (_ for _ in ()).throw(AssertionError("must use remote runner")),  # type: ignore[arg-type]
        remote_graph_runner=fake_remote_runner,  # type: ignore[arg-type]
    )

    assert remote_calls == 1
    assert result.base_ran is False
    assert result.route_entered is True
    assert result.route_resumed is True


def test_base_then_graph_end_to_end_executes_real_remote_production(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    _write_brief(brief_path, target_url=REMOTE_TARGET_URL, no_destructive_actions=False)
    base_workspace = tmp_path / "base-workspace"
    policy_config = TrafficPolicyConfig.low_noise(max_physical_requests=20, max_rps=0.5)
    _finish_base(
        base_workspace,
        target_url=REMOTE_TARGET_URL,
        traffic_policy_config=policy_config,
    )

    class ImmediateFinishClient:
        def complete(
            self,
            *,
            messages: list[ChatMessage],
            route: ResolvedModelRoute,
        ) -> ModelReply:
            del messages, route
            action = {
                "kind": "finish",
                "payload": {"summary": "done", "evidence_refs": []},
                "rationale": "close cleanly",
            }
            return ModelReply(
                content=json.dumps(action),
                cost_usd=0.01,
                usage_reported=True,
                cost_known=True,
            )

    class StubTransport:
        runtime_manifest_identity = "tests.consolidation.stub-transport:v1"

        def send(self, request: ScopedHttpTransportRequest) -> ScopedHttpTransportResponse:
            return ScopedHttpTransportResponse(
                status=200,
                url=request.url,
                headers={"Content-Type": "text/plain"},
                body=b"ok",
                elapsed_ms=2,
            )

    route = ResolvedModelRoute(
        requested_tier="mid",
        selected_tier="mid",
        ordinal=1,
        provider="ollama",
        model="consolidation-fixture",
        base_url="http://127.0.0.1:11434/v1",
        api_key_env=None,
        missing_env=(),
        reasoning_effort=None,
        max_output_tokens=256,
        output_token_limit_parameter="max_tokens",  # noqa: S106
        input_cost_per_1m_tokens=None,
        output_cost_per_1m_tokens=None,
        timeout_seconds=10,
        max_retries=0,
    )
    client = ImmediateFinishClient()
    monkeypatch.setattr(
        remote_production,
        "select_graph_model_portfolio",
        lambda _settings: (GraphModelEndpoint(client=client, route=route),),
    )

    def bound_remote_runner(**kwargs: object) -> RemoteHttpGraphResult:
        return remote_production.run_remote_http_graph_route(
            brief_path=kwargs["brief_path"],  # type: ignore[arg-type]
            target_url=kwargs["target_url"],  # type: ignore[arg-type]
            settings=kwargs["settings"],  # type: ignore[arg-type]
            workspace_dir=kwargs["workspace_dir"],  # type: ignore[arg-type]
            config=kwargs["config"],  # type: ignore[arg-type]
            transport=StubTransport(),
            resolver=_resolve_remote_target_address,
        )

    result = run_base_then_autonomous_graph_route(
        brief_path=brief_path,
        target_url=REMOTE_TARGET_URL,
        settings=AIWebAgentSettings(
            workspace_dir=base_workspace,
            db_path=tmp_path / "audit.db",
            max_turns=BASE_TURNS,
            allow_remote_target=True,
            traffic_policy_mode="low-noise",
            traffic_policy_max_physical_requests=20,
            traffic_policy_max_rps=0.5,
            model_client=client,
        ),
        config=graph_config_for_budget(
            6,
            operational_profile=GraphOperationalProfileName.LOW_NOISE,
        ),
        remote_graph_runner=bound_remote_runner,
    )

    assert result.route_entered is True
    assert isinstance(result.route, RemoteHttpGraphResult)
    assert result.route.receipt_path.is_file()
    assert result.route_model_requests >= 1
    assert result.total_model_requests == BASE_TURNS + result.route_model_requests


# ---------------------------------------------------------------------------
# local_agent.py negative controls & honest SQLi confirmation
# ---------------------------------------------------------------------------


class _StaticNonVulnerableClient:
    def get(self, url: str) -> HttpExchange:
        parsed = urlparse(url)
        if parsed.path == "/openapi.json":
            return HttpExchange(
                method="GET",
                url=url,
                status_code=200,
                body=json.dumps(
                    {"paths": {"/search": {"get": {"parameters": [{"name": "q", "in": "query"}]}}}}
                ),
            )
        return HttpExchange(method="GET", url=url, status_code=200, body='{"results":[]}')

    def post_form(self, url: str, data: dict[str, str]) -> HttpExchange:
        del data
        return HttpExchange(method="POST", url=url, status_code=404, body="")

    def post_json(self, url: str, data: dict[str, str]) -> HttpExchange:
        del data
        return HttpExchange(method="POST", url=url, status_code=200, body="[]")


class _ReflectingNonVulnerableClient(_StaticNonVulnerableClient):
    def get(self, url: str) -> HttpExchange:
        parsed = urlparse(url)
        if parsed.path == "/openapi.json":
            return super().get(url)
        q = parse_qs(parsed.query).get("q", [""])[0]
        return HttpExchange(
            method="GET",
            url=url,
            status_code=200,
            body=f"<p>No matches for {html.escape(q, quote=True)}</p>",
        )


class _Always500NonVulnerableClient(_StaticNonVulnerableClient):
    def get(self, url: str) -> HttpExchange:
        parsed = urlparse(url)
        if parsed.path == "/openapi.json":
            return super().get(url)
        return HttpExchange(method="GET", url=url, status_code=500, body="Internal Server Error")


class _UnreachableClient(_StaticNonVulnerableClient):
    def get(self, url: str) -> HttpExchange:
        parsed = urlparse(url)
        if parsed.path == "/openapi.json":
            return super().get(url)
        return HttpExchange(
            method="GET",
            url=url,
            status_code=None,
            body="",
            error="connection refused",
        )


class _PreexistingFlagNonVulnerableClient(_StaticNonVulnerableClient):
    def get(self, url: str) -> HttpExchange:
        parsed = urlparse(url)
        if parsed.path == "/openapi.json":
            return super().get(url)
        return HttpExchange(
            method="GET",
            url=url,
            status_code=200,
            body="public banner flag{already_public_in_baseline}",
        )


class _SqlErrorOnlyVulnerableClient(_StaticNonVulnerableClient):
    def get(self, url: str) -> HttpExchange:
        parsed = urlparse(url)
        if parsed.path == "/openapi.json":
            return super().get(url)
        q = parse_qs(parsed.query).get("q", [""])[0]
        if q == "'":
            return HttpExchange(
                method="GET",
                url=url,
                status_code=500,
                body="sqlite3.OperationalError: near \"'\": syntax error",
            )
        return HttpExchange(method="GET", url=url, status_code=200, body='{"results":[]}')


@pytest.mark.parametrize(
    "client_factory",
    [
        _StaticNonVulnerableClient,
        _ReflectingNonVulnerableClient,
        _Always500NonVulnerableClient,
        _UnreachableClient,
        _PreexistingFlagNonVulnerableClient,
    ],
)
def test_local_sqli_agent_never_falsely_confirms_non_vulnerable_targets(
    tmp_path: Path,
    client_factory: type[_StaticNonVulnerableClient],
) -> None:
    brief_path = tmp_path / "brief.yaml"
    _write_brief(brief_path, target_url=LOCAL_TARGET_URL, no_destructive_actions=False)
    db_path = tmp_path / "negative-control.db"
    stdout = StringIO()

    with pytest.warns(DeprecationWarning, match="legacy benchmark harness helper"):
        run_local_sqli_agent(
            brief_path=brief_path,
            target_url=LOCAL_TARGET_URL,
            settings=LocalAgentSettings(
                db_path=db_path,
                stdout=stdout,
                http_client=client_factory(),
            ),
        )

    output = stdout.getvalue()
    assert "[finding] confirmed sql_injection" not in output
    assert "[done] confirmed_findings=0" in output

    with sqlite3.connect(db_path) as conn:
        count = conn.execute("SELECT COUNT(*) FROM findings WHERE status = 'confirmed'").fetchone()
    assert count == (0,)


def test_local_sqli_agent_confirms_sql_error_signature_when_distinct_from_baseline(
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    _write_brief(brief_path, target_url=LOCAL_TARGET_URL, no_destructive_actions=False)
    db_path = tmp_path / "sql-error.db"
    stdout = StringIO()

    with pytest.warns(DeprecationWarning):
        run_local_sqli_agent(
            brief_path=brief_path,
            target_url=LOCAL_TARGET_URL,
            settings=LocalAgentSettings(
                db_path=db_path,
                stdout=stdout,
                http_client=_SqlErrorOnlyVulnerableClient(),
            ),
        )

    output = stdout.getvalue()
    assert "[finding] confirmed sql_injection" in output
    assert "[done] confirmed_findings=1" in output
    with sqlite3.connect(db_path) as conn:
        row = conn.execute("SELECT status, payload_json FROM findings").fetchone()
    assert row is not None
    assert row[0] == "confirmed"
    payload = json.loads(row[1])
    assert payload["proof"]["impact_description"] == (
        "Confirmed SQL injection by sql_error_signature."
    )


# ---------------------------------------------------------------------------
# Packaging cleanup verification (stale orchestrator.py removed)
# ---------------------------------------------------------------------------


def test_stale_orchestrator_shim_removed_from_package_and_pyproject() -> None:
    package_root = Path(__file__).resolve().parents[1]
    assert not (package_root / "src" / "orchestrator.py").exists()
    pyproject = tomllib.loads((package_root / "pyproject.toml").read_text(encoding="utf-8"))
    wheel_cfg = pyproject["tool"]["hatch"]["build"]["targets"]["wheel"]
    sdist_cfg = pyproject["tool"]["hatch"]["build"]["targets"]["sdist"]
    assert "src/orchestrator.py" not in wheel_cfg.get("force-include", {})
    assert "src/orchestrator.py" not in sdist_cfg.get("include", [])
