"""Unit tests for WS5 CLI integration flags (--memory, --agent-mode assessment, specs, TLS/proxy)."""

from __future__ import annotations

import argparse
import os
from typing import TYPE_CHECKING

import pytest

from ravage import __main__ as cli
from ravage.agent_core.agent_state import (
    AgentState,
    load_agent_state,
    resolve_agent_state_path,
    save_agent_state,
)
from ravage.web_core.http_probe import (
    ENV_CA_BUNDLE,
    ENV_CLIENT_CERT,
    ENV_CLIENT_KEY,
    ENV_UPSTREAM_PROXY,
)

if TYPE_CHECKING:
    from pathlib import Path


def test_resolve_memory_settings_modes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RAVAGE_MEMORY_DB", raising=False)
    db_path = tmp_path / "mem.db"

    off_settings, off_explicit = cli._resolve_memory_settings(mode="off", db_path=None)  # noqa: SLF001
    assert off_settings is None
    assert off_explicit is False

    on_settings, on_explicit = cli._resolve_memory_settings(mode="on", db_path=db_path)  # noqa: SLF001
    assert on_settings is not None
    assert on_settings.mode == "learn"
    assert on_settings.db_path == db_path
    assert on_explicit is True

    # auto with missing DB stays disabled
    auto_missing, _ = cli._resolve_memory_settings(mode="auto", db_path=db_path)  # noqa: SLF001
    assert auto_missing is None

    # auto with existing DB enables read mode
    db_path.write_bytes(b"")
    auto_present, auto_explicit = cli._resolve_memory_settings(mode="auto", db_path=db_path)  # noqa: SLF001
    assert auto_present is not None
    assert auto_present.mode == "read"
    assert auto_explicit is True


def test_agent_mode_assessment_accepted_in_choices() -> None:
    assert "assessment" in cli._AGENT_MODE_CHOICES  # noqa: SLF001
    assert "ctf-free-roam" in cli._AGENT_MODE_CHOICES  # noqa: SLF001
    assert "hybrid" in cli._AGENT_MODE_CHOICES  # noqa: SLF001


def test_network_transport_env_context_sets_and_restores(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ca_bundle = tmp_path / "ca.pem"
    cert = tmp_path / "client.pem"
    key = tmp_path / "client.key"
    for p in (ca_bundle, cert, key):
        p.write_text("dummy", encoding="utf-8")

    monkeypatch.delenv(ENV_CA_BUNDLE, raising=False)
    monkeypatch.delenv(ENV_UPSTREAM_PROXY, raising=False)
    monkeypatch.delenv(ENV_CLIENT_CERT, raising=False)
    monkeypatch.delenv(ENV_CLIENT_KEY, raising=False)

    with cli._enterprise_network_env(  # noqa: SLF001
        ca_bundle=ca_bundle,
        upstream_proxy="http://proxy.corp.local:8080",
        client_cert=cert,
        client_key=key,
    ):
        assert os.environ[ENV_CA_BUNDLE] == str(ca_bundle)
        assert os.environ[ENV_UPSTREAM_PROXY] == "http://proxy.corp.local:8080"
        assert os.environ[ENV_CLIENT_CERT] == str(cert)
        assert os.environ[ENV_CLIENT_KEY] == str(key)

    assert ENV_CA_BUNDLE not in os.environ
    assert ENV_UPSTREAM_PROXY not in os.environ
    assert ENV_CLIENT_CERT not in os.environ
    assert ENV_CLIENT_KEY not in os.environ


def test_seed_attack_api_specs_persists_openapi_and_graphql_into_state(tmp_path: Path) -> None:
    openapi_path = tmp_path / "openapi.yaml"
    openapi_path.write_text(
        """
openapi: 3.0.3
info:
  title: Demo
  version: "1.0"
paths:
  /api/orders:
    get:
      parameters:
        - name: status
          in: query
          schema:
            type: string
""".lstrip(),
        encoding="utf-8",
    )
    graphql_path = tmp_path / "schema.graphql"
    graphql_path.write_text("type Query { order(id: ID!): String }\n", encoding="utf-8")
    workspace = tmp_path / "ws"
    workspace.mkdir()
    stale = AgentState(flags=["STALE_FLAG"])
    save_agent_state(workspace / "working_state.json", target_url="http://127.0.0.1:8000", state=stale)

    resume_path, seed_path, summary = cli._seed_attack_api_specs(  # noqa: SLF001
        openapi_spec=openapi_path,
        graphql_schema=graphql_path,
        target_url="http://127.0.0.1:8000",
        workspace_dir=workspace,
        resume_from=None,
        identity="alice",
    )
    assert resume_path is None
    assert seed_path == workspace / "api-spec-seed.json"
    assert seed_path.is_file()
    assert summary is not None
    state = load_agent_state(seed_path)
    assert state is not None
    assert state.flags == []  # Fresh run must not load stale working_state.json
    assert state.surface.get("authenticated_identity") == "alice"
    endpoints = state.surface.get("endpoints", [])
    assert any("/api/orders" in str(ep) for ep in endpoints)

    # Resuming merges specs onto the prior state and returns it as resume_from.
    prior_path = tmp_path / "prior" / "working_state.json"
    prior_state = AgentState(flags=["PRIOR_FLAG"])
    save_agent_state(prior_path, target_url="http://127.0.0.1:8000", state=prior_state)
    merged_resume, merged_seed, merged_summary = cli._seed_attack_api_specs(  # noqa: SLF001
        openapi_spec=openapi_path,
        graphql_schema=None,
        target_url="http://127.0.0.1:8000",
        workspace_dir=workspace,
        resume_from=prior_path,
        identity="alice",
    )
    assert merged_resume == workspace / "api-spec-seed" / "working_state.json"
    assert merged_seed is None
    assert merged_summary is not None
    assert (
        resolve_agent_state_path(
            merged_resume, workspace_state_path=workspace / "working_state.json"
        )
        == merged_resume
    )
    merged_state = load_agent_state(merged_resume)
    assert merged_state is not None
    assert merged_state.flags == ["PRIOR_FLAG"]


def test_local_attack_command_forwards_new_cli_flags(tmp_path: Path) -> None:
    brief = tmp_path / "brief.yaml"
    spec = tmp_path / "openapi.json"
    gql = tmp_path / "schema.graphql"
    ca = tmp_path / "ca.pem"
    mem = tmp_path / "mem.db"
    for p in (brief, spec, gql, ca):
        p.write_text("{}", encoding="utf-8")

    parsed = argparse.Namespace(
        brief=brief,
        target_url="http://127.0.0.1:8000",
        model_config=None,
        model_profile="default",
        model_tier="mid",
        max_turns=6,
        timeout=10,
        tool_runtime="host",
        tool_image="ravage-kali:latest",
        display="compact",
        tool_recon=False,
        tool_recon_tool=[],
        tool_recon_ports=None,
        agent_mode="assessment",
        recovery_profile="off",
        autonomous_route=False,
        autonomous_route_engine="frontier",
        autonomous_route_max_requests=40,
        graph_planner_mode=None,
        memory="on",
        memory_db=mem,
        openapi_spec=spec,
        graphql_schema=gql,
        ca_bundle=ca,
        upstream_proxy="http://proxy.local:8080",
        client_cert=None,
        client_key=None,
        identity=None,
        source_root=None,
        allow_source_to_model=False,
        knowledge_pack=None,
        knowledge_pack_sha256=None,
        knowledge_pack_limit=4,
        knowledge_pack_max_chars=4000,
        allow_remote_target=False,
        authorized_remote_target=False,
        allow_degraded=False,
        allow_paid_models=False,
        show_agent_actions=False,
        allow_empty_description=False,
        traffic_policy="observe",
        traffic_request_profile=None,
        traffic_max_rps=5.0,
        max_physical_requests=100,
        no_color=False,
        verbose=False,
        dry_run=False,
        resume_from=None,
        report=None,
        report_format=None,
    )
    from ravage.agent_core.autonomous_graph.operational_profile import (  # noqa: PLC0415
        GraphOperationalProfileName,
    )
    from ravage.agent_core.autonomous_graph.work_planner import (  # noqa: PLC0415
        InvestigationPlannerMode,
    )

    cmd = cli._local_attack_command(  # noqa: SLF001
        parsed=parsed,
        target_url="http://127.0.0.1:8000",
        db_path=tmp_path / "audit.db",
        workspace_dir=tmp_path / "ws",
        report_path=tmp_path / "report.json",
        profile=GraphOperationalProfileName.STANDARD,
        planner_mode=InvestigationPlannerMode.LEGACY,
    )
    assert "--memory" in cmd and "on" in cmd
    assert "--memory-db" in cmd and str(mem) in cmd
    assert "--openapi-spec" in cmd and str(spec) in cmd
    assert "--graphql-schema" in cmd and str(gql) in cmd
    assert "--ca-bundle" in cmd and str(ca) in cmd
    assert "--upstream-proxy" in cmd and "http://proxy.local:8080" in cmd
    assert "--agent-mode" in cmd and "assessment" in cmd
