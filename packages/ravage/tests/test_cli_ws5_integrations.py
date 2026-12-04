from __future__ import annotations

import json
import os
from typing import TYPE_CHECKING

import pytest
from ravage import __main__ as cli
from ravage.agent_core.agent_state import load_agent_state
from ravage.memory import MemoryRunSettings
from ravage.probe_suite_parts.result import ProbeRunResult

if TYPE_CHECKING:
    from pathlib import Path


ACTIVE_BRIEF_YAML = """
engagement_id: "77777777-7777-4777-8777-777777777777"
scope:
  in_scope:
    - "http://127.0.0.1:8765"
  out_of_scope: []
roe:
  max_rps: 5
  no_destructive_actions: false
  data_handling: "placeholders_only"
objectives:
  - "web_application_assessment"
budget:
  max_cost_usd: 1.0
  max_runtime_min: 10
context:
  description: "Authorized local API and web application assessment."
""".lstrip()

OPENAPI_SPEC_YAML = """
openapi: "3.0.3"
info:
  title: Sample API
  version: "1.0.0"
servers:
  - url: https://prod.example.invalid/api/v1
paths:
  /orders/{order_id}:
    get:
      parameters:
        - name: order_id
          in: path
          required: true
          schema:
            type: string
        - name: include
          in: query
          schema:
            type: string
      responses:
        "200":
          description: ok
""".lstrip()

GRAPHQL_SDL = """
type Query {
  user(id: ID!): String
  orders(limit: Int): [String]
}

type Mutation {
  updateRole(userId: ID!, role: String!): Boolean
}
""".lstrip()


def _write_brief(tmp_path: Path) -> Path:
    brief = tmp_path / "brief.yaml"
    brief.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    return brief


def test_cli_memory_modes_wire_into_ai_web_settings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief = _write_brief(tmp_path)
    captured: list[object] = []

    def fake_run_ai_web_agent(*, brief_path: Path, target_url: str, settings: object) -> None:
        del brief_path, target_url
        captured.append(settings)

    monkeypatch.setattr(cli, "run_ai_web_agent", fake_run_ai_web_agent)

    # 1. Default (--memory off)
    cli.main(
        [
            "--brief",
            str(brief),
            "--target-url",
            "http://127.0.0.1:8765",
            "--workspace-dir",
            str(tmp_path / "ws-off"),
            "--agent",
            "ai-web",
        ]
    )
    assert captured[-1].memory is None  # type: ignore[attr-defined]
    assert captured[-1].memory_explicit is False  # type: ignore[attr-defined]

    # 2. Explicit --memory on --memory-db
    memory_db = tmp_path / "mem.db"
    cli.main(
        [
            "--brief",
            str(brief),
            "--target-url",
            "http://127.0.0.1:8765",
            "--workspace-dir",
            str(tmp_path / "ws-on"),
            "--agent",
            "ai-web",
            "--memory",
            "on",
            "--memory-db",
            str(memory_db),
        ]
    )
    assert captured[-1].memory == MemoryRunSettings(mode="learn", db_path=memory_db)  # type: ignore[attr-defined]
    assert captured[-1].memory_explicit is True  # type: ignore[attr-defined]

    # 3. --memory auto when DB does not exist -> stays off
    missing_db = tmp_path / "missing.db"
    cli.main(
        [
            "--brief",
            str(brief),
            "--target-url",
            "http://127.0.0.1:8765",
            "--workspace-dir",
            str(tmp_path / "ws-auto-missing"),
            "--agent",
            "ai-web",
            "--memory",
            "auto",
            "--memory-db",
            str(missing_db),
        ]
    )
    assert captured[-1].memory is None  # type: ignore[attr-defined]
    assert captured[-1].memory_explicit is False  # type: ignore[attr-defined]

    # 4. --memory auto when DB exists -> read mode
    existing_db = tmp_path / "existing.db"
    existing_db.write_bytes(b"")
    cli.main(
        [
            "--brief",
            str(brief),
            "--target-url",
            "http://127.0.0.1:8765",
            "--workspace-dir",
            str(tmp_path / "ws-auto-present"),
            "--agent",
            "ai-web",
            "--memory",
            "auto",
            "--memory-db",
            str(existing_db),
        ]
    )
    assert captured[-1].memory == MemoryRunSettings(mode="read", db_path=existing_db)  # type: ignore[attr-defined]
    assert captured[-1].memory_explicit is True  # type: ignore[attr-defined]


def test_cli_agent_mode_assessment_normalizes_for_ai_web(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief = _write_brief(tmp_path)
    captured_modes: list[str] = []

    def fake_run_ai_web_agent(*, brief_path: Path, target_url: str, settings: object) -> None:
        del brief_path, target_url
        captured_modes.append(str(settings.agent_mode))  # type: ignore[attr-defined]

    monkeypatch.setattr(cli, "run_ai_web_agent", fake_run_ai_web_agent)

    cli.main(
        [
            "--brief",
            str(brief),
            "--target-url",
            "http://127.0.0.1:8765",
            "--workspace-dir",
            str(tmp_path / "ws-assess"),
            "--agent",
            "ai-web",
            "--agent-mode",
            "assessment",
        ]
    )
    cli.main(
        [
            "--brief",
            str(brief),
            "--target-url",
            "http://127.0.0.1:8765",
            "--workspace-dir",
            str(tmp_path / "ws-hybrid"),
            "--agent",
            "ai-web",
            "--agent-mode",
            "hybrid",
        ]
    )

    assert captured_modes == ["assessment", "hybrid"]


def test_attack_subcommand_forwards_memory_specs_networking_and_assessment_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief = _write_brief(tmp_path)
    openapi_path = tmp_path / "openapi.yaml"
    openapi_path.write_text(OPENAPI_SPEC_YAML, encoding="utf-8")
    graphql_path = tmp_path / "schema.graphql"
    graphql_path.write_text(GRAPHQL_SDL, encoding="utf-8")
    ca_bundle = tmp_path / "ca.pem"
    ca_bundle.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")
    client_cert = tmp_path / "client.pem"
    client_cert.write_text("-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n", encoding="utf-8")
    client_key = tmp_path / "client.key"
    client_key.write_text(
        "-----BEGIN " + "PRIVATE KEY-----\nKEY\n-----END " + "PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    memory_db = tmp_path / "team-memory.db"

    captured_commands: list[list[str]] = []

    def fake_run_subprocess(command: list[str], _stdout_path: Path) -> int:
        captured_commands.append(list(command))
        return 0

    monkeypatch.setattr(cli, "_run_subprocess_tee_stdout", fake_run_subprocess)
    monkeypatch.setattr(cli, "_write_attack_result", lambda **_kwargs: None)

    cli.main(
        [
            "attack",
            str(brief),
            "--run-dir",
            str(tmp_path / "attack-run"),
            "--tool-runtime",
            "host",
            "--model-profile",
            "local-ollama",
            "--agent-mode",
            "assessment",
            "--memory",
            "on",
            "--memory-db",
            str(memory_db),
            "--openapi-spec",
            str(openapi_path),
            "--graphql-schema",
            str(graphql_path),
            "--ca-bundle",
            str(ca_bundle),
            "--upstream-proxy",
            "http://127.0.0.1:8080",
            "--client-cert",
            str(client_cert),
            "--client-key",
            str(client_key),
        ]
    )

    assert len(captured_commands) == 1
    cmd = captured_commands[0]
    assert cmd[cmd.index("--agent-mode") + 1] == "assessment"
    assert cmd[cmd.index("--memory") + 1] == "on"
    assert cmd[cmd.index("--memory-db") + 1] == str(memory_db)
    assert cmd[cmd.index("--openapi-spec") + 1] == str(openapi_path)
    assert cmd[cmd.index("--graphql-schema") + 1] == str(graphql_path)
    assert cmd[cmd.index("--ca-bundle") + 1] == str(ca_bundle)
    assert cmd[cmd.index("--upstream-proxy") + 1] == "http://127.0.0.1:8080"
    assert cmd[cmd.index("--client-cert") + 1] == str(client_cert)
    assert cmd[cmd.index("--client-key") + 1] == str(client_key)


def test_scan_ingests_openapi_and_graphql_specs_and_exports_network_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    brief = _write_brief(tmp_path)
    openapi_path = tmp_path / "openapi.yaml"
    openapi_path.write_text(OPENAPI_SPEC_YAML, encoding="utf-8")
    graphql_path = tmp_path / "schema.graphql"
    graphql_path.write_text(GRAPHQL_SDL, encoding="utf-8")
    ca_bundle = tmp_path / "corp-ca.pem"
    ca_bundle.write_text("-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n", encoding="utf-8")
    run_dir = tmp_path / "scan-run"

    observed_env: dict[str, str | None] = {}
    observed_endpoints: list[str] = []

    def fake_probe(probe: str, *, target_url: str, state: object, **_kwargs: object) -> ProbeRunResult:
        del target_url
        observed_env["ca"] = os.environ.get("RAVAGE_CA_BUNDLE")
        observed_env["proxy"] = os.environ.get("RAVAGE_UPSTREAM_PROXY")
        surface = getattr(state, "surface", {})
        for item in surface.get("endpoints", []):
            observed_endpoints.append(
                str(item.get("url", "")) if isinstance(item, dict) else str(item)
            )
        return ProbeRunResult(
            ok=True,
            probe=probe,
            summary="stub surface map",
            findings=[],
            requests=[{"url": "http://127.0.0.1:8765/", "method": "GET", "status": 200}],
        )

    monkeypatch.setattr(cli, "run_builtin_probe", fake_probe)
    monkeypatch.delenv("RAVAGE_CA_BUNDLE", raising=False)
    monkeypatch.delenv("RAVAGE_UPSTREAM_PROXY", raising=False)

    cli.main(
        [
            "scan",
            str(brief),
            "--probe",
            "surface_map",
            "--run-dir",
            str(run_dir),
            "--openapi-spec",
            str(openapi_path),
            "--graphql-schema",
            str(graphql_path),
            "--ca-bundle",
            str(ca_bundle),
            "--upstream-proxy",
            "http://proxy.internal:8080",
            "--json",
        ]
    )
    capsys.readouterr()

    # Env vars active inside probe run and cleanly restored afterward.
    assert observed_env == {
        "ca": str(ca_bundle),
        "proxy": "http://proxy.internal:8080",
    }
    assert "RAVAGE_CA_BUNDLE" not in os.environ
    assert "RAVAGE_UPSTREAM_PROXY" not in os.environ

    # OpenAPI and GraphQL endpoints projected into scan state before probes ran.
    assert any("/api/v1/orders/" in ep for ep in observed_endpoints)
    assert any("/graphql" in ep for ep in observed_endpoints)

    summary = json.loads((run_dir / "scan-summary.json").read_text(encoding="utf-8"))
    assert summary["api_specs"]["openapi_operations"] == 1
    assert summary["api_specs"]["graphql_operations"] == 3
    assert summary["api_specs"]["total_operations"] == 4


def test_ai_web_preseeds_api_specs_and_restores_network_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief = _write_brief(tmp_path)
    openapi_path = tmp_path / "openapi.yaml"
    openapi_path.write_text(OPENAPI_SPEC_YAML, encoding="utf-8")
    graphql_path = tmp_path / "schema.graphql"
    graphql_path.write_text(GRAPHQL_SDL, encoding="utf-8")
    ca_bundle = tmp_path / "corp-ca.pem"
    ca_bundle.write_text("-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n", encoding="utf-8")
    workspace_dir = tmp_path / "run" / "workspace"

    captured: dict[str, object] = {}

    def fake_run_ai_web_agent(*, brief_path: Path, target_url: str, settings: object) -> None:
        del brief_path, target_url
        captured["resume_from"] = settings.resume_from  # type: ignore[attr-defined]
        captured["seed_state_path"] = getattr(settings, "seed_state_path", None)
        captured["ca_env"] = os.environ.get("RAVAGE_CA_BUNDLE")
        captured["proxy_env"] = os.environ.get("RAVAGE_UPSTREAM_PROXY")

    monkeypatch.setattr(cli, "run_ai_web_agent", fake_run_ai_web_agent)
    monkeypatch.delenv("RAVAGE_CA_BUNDLE", raising=False)
    monkeypatch.delenv("RAVAGE_UPSTREAM_PROXY", raising=False)

    cli.main(
        [
            "--brief",
            str(brief),
            "--target-url",
            "http://127.0.0.1:8765",
            "--workspace-dir",
            str(workspace_dir),
            "--agent",
            "ai-web",
            "--openapi-spec",
            str(openapi_path),
            "--graphql-schema",
            str(graphql_path),
            "--ca-bundle",
            str(ca_bundle),
            "--upstream-proxy",
            "https://proxy.internal:8443",
        ]
    )

    assert captured["ca_env"] == str(ca_bundle)
    assert captured["proxy_env"] == "https://proxy.internal:8443"
    assert "RAVAGE_CA_BUNDLE" not in os.environ
    assert "RAVAGE_UPSTREAM_PROXY" not in os.environ

    assert captured["resume_from"] is None
    expected_seed = workspace_dir / "api-spec-seed.json"
    assert expected_seed.is_file()
    assert captured["seed_state_path"] == expected_seed
    seeded_state = load_agent_state(expected_seed)
    assert seeded_state is not None
    assert seeded_state.surface_graph is not None
    assert len(seeded_state.surface_graph.operations) >= 2
    endpoint_urls = [
        str(item.get("url", "")) if isinstance(item, dict) else str(item)
        for item in seeded_state.surface.get("endpoints", [])
    ]
    assert any("/api/v1/orders/" in ep for ep in endpoint_urls)
    assert any("/graphql" in ep for ep in endpoint_urls)
    # Base workspace remains clean for autonomous-route fresh-start checks.
    assert not (workspace_dir / "working_state.json").exists()


def test_enterprise_network_and_api_spec_validation_fails_fast(tmp_path: Path) -> None:
    brief = _write_brief(tmp_path)
    key_file = tmp_path / "only.key"
    key_file.write_text("KEY", encoding="utf-8")

    # Invalid upstream proxy scheme
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", str(brief), "--upstream-proxy", "ftp://bad.example:21"])
    assert exc.value.code == 2

    # Invalid upstream proxy port
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", str(brief), "--upstream-proxy", "http://proxy.internal:notaport"])
    assert exc.value.code == 2

    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", str(brief), "--upstream-proxy", "http://proxy.internal:99999"])
    assert exc.value.code == 2

    # Missing CA bundle file
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", str(brief), "--ca-bundle", str(tmp_path / "missing.pem")])
    assert exc.value.code == 2

    # client-key without client-cert
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", str(brief), "--client-key", str(key_file)])
    assert exc.value.code == 2

    # Missing OpenAPI spec file
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", str(brief), "--openapi-spec", str(tmp_path / "missing.yaml")])
    assert exc.value.code == 2


def test_attack_loads_env_file_client_cert_before_validating_client_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief = _write_brief(tmp_path)
    client_cert = tmp_path / "client.pem"
    client_cert.write_text("CERT", encoding="utf-8")
    client_key = tmp_path / "client.key"
    client_key.write_text("KEY", encoding="utf-8")
    env_file = tmp_path / ".env"
    env_file.write_text(f"RAVAGE_CLIENT_CERT={client_cert}\n", encoding="utf-8")

    monkeypatch.delenv("RAVAGE_CLIENT_CERT", raising=False)
    captured_commands: list[list[str]] = []

    def fake_run_subprocess(command: list[str], _stdout_path: Path) -> int:
        captured_commands.append(list(command))
        return 0

    monkeypatch.setattr(cli, "_run_subprocess_tee_stdout", fake_run_subprocess)
    monkeypatch.setattr(cli, "_write_attack_result", lambda **_kwargs: None)

    try:
        cli.main(
            [
                "attack",
                str(brief),
                "--env-file",
                str(env_file),
                "--run-dir",
                str(tmp_path / "attack-run"),
                "--tool-runtime",
                "host",
                "--model-profile",
                "local-ollama",
                "--client-key",
                str(client_key),
            ]
        )
    finally:
        os.environ.pop("RAVAGE_CLIENT_CERT", None)

    assert len(captured_commands) == 1
    assert "--client-key" in captured_commands[0]


def test_competitors_run_forwards_resume_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from types import SimpleNamespace

    config_path = tmp_path / "competitors.yaml"
    config_path.write_text("agents: []\nboxes: []\n", encoding="utf-8")
    output_dir = tmp_path / "out"
    recorded_calls: list[dict[str, object]] = []

    def fake_preflight(**kwargs: object) -> object:
        return SimpleNamespace(
            blocked=False,
            free_gib=50.0,
            min_free_gib=10,
            report_path=output_dir / "preflight.json",
            block_reasons=(),
        )

    def fake_run(**kwargs: object) -> dict[str, object]:
        recorded_calls.append(dict(kwargs))
        return {"summary": {"runs": 2}}

    monkeypatch.setattr(cli, "preflight_competitor_harness", fake_preflight)
    monkeypatch.setattr(cli, "run_competitor_harness", fake_run)

    cli.main(
        [
            "competitors",
            "run",
            "--config",
            str(config_path),
            "--output-dir",
            str(output_dir),
        ]
    )
    cli.main(
        [
            "competitors",
            "run",
            "--config",
            str(config_path),
            "--output-dir",
            str(output_dir),
            "--resume",
        ]
    )
    capsys.readouterr()

    assert len(recorded_calls) == 2
    assert recorded_calls[0]["resume"] is False
    assert recorded_calls[1]["resume"] is True


def test_auth_matrix_forwards_allow_state_changing_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from types import SimpleNamespace

    import yaml

    target = "http://127.0.0.1:18759/"
    brief = tmp_path / "brief.yaml"
    brief.write_text(
        yaml.safe_dump(
            {
                "engagement_id": "33333333-3333-4333-8333-333333333333",
                "scope": {"in_scope": [target], "out_of_scope": []},
                "roe": {"max_rps": 5},
                "objectives": ["api_security_assessment"],
                "budget": {"max_cost_usd": 1.0, "max_runtime_min": 5},
                "context": {"description": "Auth matrix state-changing CLI forwarding test."},
                "authentication": {
                    "identities": [
                        {
                            "alias": alias,
                            "roles": ["customer"],
                            "flow": {
                                "kind": "bearer",
                                "secret_refs": {"token": {"key": f"RAVAGE_{alias.upper()}_TOKEN"}},
                            },
                            "health_check": {
                                "endpoint": {"url": f"{target}health", "scope": "target"},
                                "authenticated_marker": "signed-in",
                            },
                        }
                        for alias in ("alice", "bob")
                    ]
                },
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    plan_path = tmp_path / "plan.yaml"
    plan_path.write_text("schema: ravage.authorization-matrix.plan.v1\ncases: []\n", encoding="utf-8")

    plan_calls: list[dict[str, object]] = []
    runtime_calls: list[dict[str, object]] = []

    class _FakeRuntime:
        def __enter__(self) -> _FakeRuntime:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    from ravage.auth.authorization_matrix import AuthorizationVerdict

    fake_case = SimpleNamespace(
        case_id="mutate_order",
        url=f"{target}orders/1",
        expect={"alice": "allow", "bob": "deny"},
    )
    fake_plan = SimpleNamespace(cases=(fake_case,))
    fake_result = SimpleNamespace(
        complete=True,
        verdict=AuthorizationVerdict.NO_VIOLATION,
        to_json=lambda: {"verdict": "no_violation", "cases": []},
    )

    def fake_load_plan(path: Path, **kwargs: object) -> object:
        plan_calls.append({"path": path, **kwargs})
        return fake_plan

    def fake_build_runtime(**kwargs: object) -> _FakeRuntime:
        runtime_calls.append(dict(kwargs))
        return _FakeRuntime()

    monkeypatch.setattr(cli, "load_authorization_matrix_plan", fake_load_plan)
    monkeypatch.setattr(cli, "build_managed_authorization_matrix", fake_build_runtime)
    monkeypatch.setattr(cli, "run_authorization_matrix", lambda *_a, **_kw: fake_result)

    cli.main(
        [
            "auth",
            "matrix",
            str(brief),
            str(plan_path),
            "--run-dir",
            str(tmp_path / "run-default"),
            "--json",
        ]
    )
    cli.main(
        [
            "auth",
            "matrix",
            str(brief),
            str(plan_path),
            "--run-dir",
            str(tmp_path / "run-mutate"),
            "--allow-state-changing",
            "--json",
        ]
    )
    capsys.readouterr()

    assert [call["allow_state_changing"] for call in plan_calls] == [False, True]
    assert [call["allow_state_changing"] for call in runtime_calls] == [False, True]


def test_scan_uses_sarif_report_path_artifact_for_report_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    brief = _write_brief(tmp_path)
    run_dir = tmp_path / "scan-sarif"
    requested_sarif = tmp_path / "scan.sarif"
    actual_sarif = tmp_path / "canonical-scan.sarif"

    def fake_probe(probe: str, **_kwargs: object) -> ProbeRunResult:
        return ProbeRunResult(
            ok=True,
            probe=probe,
            summary="stub probe",
            findings=[],
            requests=[{"url": "http://127.0.0.1:8765/", "method": "GET", "status": 200}],
        )

    def fake_write_report(**_kwargs: object) -> dict[str, object]:
        return {"artifacts": {"sarif_report_path": str(actual_sarif)}}

    monkeypatch.setattr(cli, "run_builtin_probe", fake_probe)
    monkeypatch.setattr(cli, "write_pentest_report", fake_write_report)

    cli.main(
        [
            "scan",
            str(brief),
            "--probe",
            "surface_map",
            "--run-dir",
            str(run_dir),
            "--report-path",
            str(requested_sarif),
            "--json",
        ]
    )
    stdout_summary = json.loads(capsys.readouterr().out)
    disk_summary = json.loads((run_dir / "scan-summary.json").read_text(encoding="utf-8"))

    assert stdout_summary["report"] == str(actual_sarif)
    assert disk_summary["report"] == str(actual_sarif)
