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


def test_cli_passes_interactive_options_to_build_authenticated_attack_runtime_and_preflight(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import yaml  # type: ignore[import-untyped]
    from ravage.auth.interactive_flows import InteractiveAuthOptions, _playwright_browser_driver
    from ravage.auth.preflight import AuthPreflightResult

    target = "http://127.0.0.1:18791/"
    brief = tmp_path / "brief.yaml"
    brief.write_text(
        yaml.safe_dump(
            {
                "engagement_id": "44444444-4444-4444-8444-444444444444",
                "scope": {"in_scope": [target], "out_of_scope": []},
                "roe": {"max_rps": 5},
                "objectives": ["web_application_assessment"],
                "budget": {"max_cost_usd": 1.0, "max_runtime_min": 5},
                "context": {"description": "Interactive auth CLI wiring test."},
                "authentication": {
                    "identities": [
                        {
                            "alias": "browser_user",
                            "roles": ["user"],
                            "flow": {
                                "kind": "browser",
                                "endpoint": {"url": f"{target}login", "scope": "target"},
                                "browser": {"username_selector": "#u", "password_selector": "#p"},
                            },
                            "health_check": {
                                "endpoint": {"url": f"{target}me", "scope": "target"},
                                "authenticated_marker": "Logout",
                            },
                        },
                        {
                            "alias": "cp_file",
                            "roles": ["user"],
                            "flow": {
                                "kind": "operator_checkpoint",
                                "operator_checkpoint": {
                                    "kind": "captcha",
                                    "handoff_path": str(tmp_path / "handoff.json"),
                                },
                            },
                            "health_check": {
                                "endpoint": {"url": f"{target}me", "scope": "target"},
                                "authenticated_marker": "Logout",
                            },
                        },
                    ]
                },
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    preflight_options: list[object] = []

    def fake_preflight(*_args: object, **kwargs: object) -> AuthPreflightResult:
        preflight_options.append(kwargs.get("interactive_options"))
        return AuthPreflightResult(
            identity="browser_user",
            flow="browser",
            passed=True,
            reason_code="ready",
            stages=(),
        )

    monkeypatch.setattr(cli, "run_auth_preflight", fake_preflight)

    # 1. With Playwright available, auth check wires browser_driver and TTY-guarded checkpoint callback.
    monkeypatch.setattr(cli, "browser_auth_forwarding_available", lambda: True)
    cli.main(["auth", "check", str(brief), "--identity", "browser_user", "--json"])
    capsys.readouterr()
    assert len(preflight_options) == 1
    opts_pw = preflight_options[-1]
    assert isinstance(opts_pw, InteractiveAuthOptions)
    assert opts_pw.browser_driver is _playwright_browser_driver
    assert opts_pw.operator_checkpoint_callback is cli._cli_operator_checkpoint_callback  # noqa: SLF001

    # 2. When Playwright is unavailable, browser_driver stays None (fail closed).
    monkeypatch.setattr(cli, "browser_auth_forwarding_available", lambda: False)
    cli.main(["auth", "check", str(brief), "--identity", "browser_user", "--json"])
    capsys.readouterr()
    opts_no_pw = preflight_options[-1]
    assert isinstance(opts_no_pw, InteractiveAuthOptions)
    assert opts_no_pw.browser_driver is None
    assert opts_no_pw.operator_checkpoint_callback is cli._cli_operator_checkpoint_callback  # noqa: SLF001

    # 3. File-based operator_checkpoint does NOT shadow handoff_path with interactive callback.
    cli.main(["auth", "check", str(brief), "--identity", "cp_file", "--json"])
    capsys.readouterr()
    opts_cp_file = preflight_options[-1]
    assert isinstance(opts_cp_file, InteractiveAuthOptions)
    assert opts_cp_file.operator_checkpoint_callback is None

    # 4. Direct ai-web attack path forwards InteractiveAuthOptions to build_authenticated_attack_runtime.
    runtime_options: list[object] = []

    class _FakeManagedAuth:
        def close(self) -> None:
            return None

    def fake_build_runtime(**kwargs: object) -> _FakeManagedAuth:
        runtime_options.append(kwargs.get("interactive_options"))
        return _FakeManagedAuth()

    monkeypatch.setattr(cli, "browser_auth_forwarding_available", lambda: True)
    monkeypatch.setattr(cli, "build_authenticated_attack_runtime", fake_build_runtime)
    monkeypatch.setattr(cli, "run_ai_web_agent", lambda **_kwargs: None)

    cli.main(
        [
            "--brief",
            str(brief),
            "--target-url",
            target,
            "--workspace-dir",
            str(tmp_path / "ws-auth"),
            "--agent",
            "ai-web",
            "--identity",
            "browser_user",
        ]
    )
    assert len(runtime_options) == 1
    rt_opts = runtime_options[0]
    assert isinstance(rt_opts, InteractiveAuthOptions)
    assert rt_opts.browser_driver is _playwright_browser_driver
    assert rt_opts.operator_checkpoint_callback is cli._cli_operator_checkpoint_callback  # noqa: SLF001


def test_cli_operator_checkpoint_fails_closed_in_noninteractive_ci_mode_without_hanging(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import builtins
    import getpass
    import io
    import json
    import sys

    import ravage.auth.preflight as preflight_module
    import yaml  # type: ignore[import-untyped]
    from ravage.auth import ConfiguredAuthenticationError
    from ravage.auth.interactive_flows import OperatorCheckpointChallenge, OperatorCheckpointHandoff

    def _never_block(*_args: object, **_kwargs: object) -> str:
        raise AssertionError("checkpoint must never call input()/getpass() in non-interactive mode")

    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    monkeypatch.setattr(getpass, "getpass", _never_block)
    monkeypatch.setattr(builtins, "input", _never_block)

    challenge = OperatorCheckpointChallenge(
        kind="webauthn",
        target_url="https://target.test/",
        endpoint_url="https://target.test/login",
        timeout_seconds=60,
        instructions="Tap your security key",
    )
    with pytest.raises(ConfiguredAuthenticationError, match="non-interactive"):
        cli._cli_operator_checkpoint_callback(challenge)  # noqa: SLF001

    # End-to-end `ravage auth check` on an operator_checkpoint flow without handoff_path fails closed.
    target = "http://127.0.0.1:18792/"
    brief = tmp_path / "cp-brief.yaml"
    brief.write_text(
        yaml.safe_dump(
            {
                "engagement_id": "55555555-5555-4555-8555-555555555555",
                "scope": {"in_scope": [target], "out_of_scope": []},
                "roe": {"max_rps": 5},
                "objectives": ["web_application_assessment"],
                "budget": {"max_cost_usd": 1.0, "max_runtime_min": 5},
                "context": {"description": "Non-interactive CI checkpoint fail-closed test."},
                "authentication": {
                    "identities": [
                        {
                            "alias": "cp",
                            "roles": ["user"],
                            "flow": {
                                "kind": "operator_checkpoint",
                                "operator_checkpoint": {"kind": "push_mfa", "timeout_seconds": 30},
                            },
                            "health_check": {
                                "endpoint": {"url": f"{target}me", "scope": "target"},
                                "authenticated_marker": "Logout",
                            },
                        }
                    ]
                },
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    class _NoNetSession:
        def __init__(self, target_url: str, **_kwargs: object) -> None:
            self.target_url = target_url
            self.default_headers: dict[str, str] = {}
            self.cookies: dict[str, str] = {}

        def fork(self, *, timeout_seconds: int | None = None) -> _NoNetSession:
            del timeout_seconds
            return _NoNetSession(self.target_url)

        def in_scope(self, url: str) -> bool:
            return url.startswith(self.target_url)

    monkeypatch.setattr(preflight_module, "ProbeSession", _NoNetSession)

    with pytest.raises(SystemExit) as exc_info:
        cli.main(["auth", "check", str(brief), "--identity", "cp", "--json"])
    assert exc_info.value.code == 1
    result_payload = json.loads(capsys.readouterr().out)
    assert result_payload["passed"] is False
    assert result_payload["reason_code"] == "login_configuration_error"
    assert result_payload["stages"][2]["name"] == "login"
    assert result_payload["stages"][2]["status"] == "failed"

    # When stdin IS an interactive TTY, callback prompts via getpass on stderr and parses JSON handoff.
    class _FakeTty(io.StringIO):
        def isatty(self) -> bool:
            return True

    getpass_streams: list[object] = []

    def _fake_getpass(_prompt: str = "", **kwargs: object) -> str:
        getpass_streams.append(kwargs.get("stream"))
        return '{"token": "tty-handoff-token-999"}'

    monkeypatch.setattr(sys, "stdin", _FakeTty())
    monkeypatch.setattr(getpass, "getpass", _fake_getpass)
    handoff = cli._cli_operator_checkpoint_callback(challenge)  # noqa: SLF001
    assert isinstance(handoff, OperatorCheckpointHandoff)
    assert handoff.token == "tty-handoff-token-999"
    assert getpass_streams == [sys.stderr]

    # Invalid JSON / OSError suppresses __cause__ so pasted secret input never leaks.
    monkeypatch.setattr(
        getpass,
        "getpass",
        lambda _prompt="", **_kwargs: "{bad-secret-payload-777",
    )
    with pytest.raises(ConfiguredAuthenticationError) as bad_json_exc:
        cli._cli_operator_checkpoint_callback(challenge)  # noqa: SLF001
    assert bad_json_exc.value.__cause__ is None
    assert "bad-secret-payload-777" not in str(bad_json_exc.value)

    def _raise_oserror(_prompt: str = "", **_kwargs: object) -> str:
        raise OSError("tty-unavailable-secret")

    monkeypatch.setattr(getpass, "getpass", _raise_oserror)
    with pytest.raises(ConfiguredAuthenticationError) as os_exc:
        cli._cli_operator_checkpoint_callback(challenge)  # noqa: SLF001
    assert os_exc.value.__cause__ is None


def test_auth_add_supports_canonical_interactive_flow_types_and_preserves_legacy_types(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import json
    import stat

    import yaml  # type: ignore[import-untyped]
    from ravage.run_data.brief import load_engagement_brief

    target = "https://target.test/"
    brief = tmp_path / "brief.yaml"
    env_file = tmp_path / ".env.ravage"
    brief.write_text(
        yaml.safe_dump(
            {
                "engagement_id": "66666666-6666-4666-8666-666666666666",
                "scope": {"in_scope": [target], "out_of_scope": []},
                "roe": {"max_rps": 5},
                "objectives": ["web_application_assessment"],
                "budget": {"max_cost_usd": 1.0, "max_runtime_min": 5},
                "context": {"description": "Canonical auth add flow types test."},
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    # 1. oauth2_oidc with external discovery endpoint
    cli.main(
        [
            "auth",
            "add",
            str(brief),
            "--identity",
            "oidc_user",
            "--type",
            "oauth2_oidc",
            "--discovery-url",
            "https://idp.example.test/.well-known/openid-configuration",
            "--redirect-uri",
            "/oauth/callback",
            "--oauth2-scope",
            "openid profile",
            "--health",
            "/api/me",
            "--marker",
            "Authenticated",
            "--env-file",
            str(env_file),
            "--json",
        ]
    )
    oidc_out = json.loads(capsys.readouterr().out)
    assert oidc_out["flow"] == "oauth2_oidc"
    assert oidc_out["environment_keys"] == ["RAVAGE_OIDC_USER_CLIENT_ID"]
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600

    # 2. saml with external IdP + target ACS
    cli.main(
        [
            "auth",
            "add",
            str(brief),
            "--identity",
            "saml_user",
            "--type",
            "saml",
            "--login",
            "/sso/saml",
            "--idp-url",
            "https://idp.example.test/sso",
            "--acs-url",
            "/sso/acs",
            "--relay-state",
            "/dashboard",
            "--health",
            "/api/me",
            "--marker",
            "Authenticated",
            "--env-file",
            str(env_file),
            "--json",
        ]
    )
    saml_out = json.loads(capsys.readouterr().out)
    assert saml_out["flow"] == "saml"
    assert set(saml_out["environment_keys"]) == {
        "RAVAGE_SAML_USER_USERNAME",
        "RAVAGE_SAML_USER_PASSWORD",
    }

    # 3. browser with selectors, storage token extraction, and headed flag
    cli.main(
        [
            "auth",
            "add",
            str(brief),
            "--identity",
            "browser_user",
            "--type",
            "browser",
            "--login",
            "/login",
            "--username-selector",
            "#email",
            "--password-selector",
            "#pass",
            "--wait-for-cookie",
            "session_id",
            "--storage-token-key",
            "access_token",
            "--storage-kind",
            "sessionStorage",
            "--headed",
            "--browser-timeout",
            "45",
            "--health",
            "/api/me",
            "--marker",
            "Authenticated",
            "--env-file",
            str(env_file),
            "--json",
        ]
    )
    browser_out = json.loads(capsys.readouterr().out)
    assert browser_out["flow"] == "browser"

    # 4. operator_checkpoint with webauthn and handoff_path
    cli.main(
        [
            "auth",
            "add",
            str(brief),
            "--identity",
            "cp_user",
            "--type",
            "operator_checkpoint",
            "--checkpoint-kind",
            "webauthn",
            "--handoff-path",
            str(tmp_path / "cp.json"),
            "--checkpoint-instructions",
            "Complete hardware key challenge",
            "--health",
            "/api/me",
            "--marker",
            "Authenticated",
            "--json",
        ]
    )
    cp_out = json.loads(capsys.readouterr().out)
    assert cp_out["flow"] == "operator_checkpoint"
    assert cp_out["environment_keys"] == []

    # 5. Existing legacy types (form, bearer, header) remain 100% backward-compatible
    cli.main(
        [
            "auth",
            "add",
            str(brief),
            "--identity",
            "form_user",
            "--type",
            "form",
            "--login",
            "/login",
            "--health",
            "/api/me",
            "--marker",
            "Authenticated",
            "--env-file",
            str(env_file),
            "--json",
        ]
    )
    assert json.loads(capsys.readouterr().out)["flow"] == "form"

    cli.main(
        [
            "auth",
            "add",
            str(brief),
            "--identity",
            "bearer_user",
            "--type",
            "bearer",
            "--health",
            "/api/me",
            "--marker",
            "Authenticated",
            "--env-file",
            str(env_file),
            "--json",
        ]
    )
    assert json.loads(capsys.readouterr().out)["flow"] == "bearer"

    cli.main(
        [
            "auth",
            "add",
            str(brief),
            "--identity",
            "header_user",
            "--type",
            "header",
            "--header",
            "X-Custom-Key",
            "--health",
            "/api/me",
            "--marker",
            "Authenticated",
            "--env-file",
            str(env_file),
            "--json",
        ]
    )
    assert json.loads(capsys.readouterr().out)["flow"] == "static_header"

    # Validate the entire resulting YAML against EngagementBrief schema.
    loaded = load_engagement_brief(brief)
    assert loaded.authentication is not None
    by_alias = {item.alias: item for item in loaded.authentication.identities}
    assert set(by_alias) == {
        "oidc_user",
        "saml_user",
        "browser_user",
        "cp_user",
        "form_user",
        "bearer_user",
        "header_user",
    }
    assert by_alias["oidc_user"].flow.endpoint is not None
    assert by_alias["oidc_user"].flow.endpoint.scope == "auth_dependency"
    assert by_alias["oidc_user"].flow.use_pkce is True
    assert by_alias["oidc_user"].flow.oauth2_scope == "openid profile"
    assert by_alias["saml_user"].flow.idp_endpoint is not None
    assert by_alias["saml_user"].flow.idp_endpoint.scope == "auth_dependency"
    assert by_alias["saml_user"].flow.acs_endpoint is not None
    assert by_alias["saml_user"].flow.acs_endpoint.scope == "target"
    assert by_alias["browser_user"].flow.browser is not None
    assert by_alias["browser_user"].flow.browser.headless is False
    assert by_alias["browser_user"].flow.browser.storage_kind == "sessionStorage"
    assert by_alias["browser_user"].flow.browser.timeout_seconds == 45
    assert by_alias["cp_user"].flow.operator_checkpoint is not None
    assert by_alias["cp_user"].flow.operator_checkpoint.kind == "webauthn"

    # 6. Fail-closed checks: cross-flow flag rejection (including 0), remote plain-HTTP, and out_of_scope
    with pytest.raises(SystemExit) as exc_flag:
        cli.main(
            [
                "auth",
                "add",
                str(brief),
                "--identity",
                "bad_form",
                "--type",
                "form",
                "--checkpoint-kind",
                "captcha",
                "--health",
                "/api/me",
                "--marker",
                "Authenticated",
            ]
        )
    assert exc_flag.value.code == 2

    with pytest.raises(SystemExit) as exc_zero_flag:
        cli.main(
            [
                "auth",
                "add",
                str(brief),
                "--identity",
                "bad_form_zero",
                "--type",
                "form",
                "--browser-timeout",
                "0",
                "--health",
                "/api/me",
                "--marker",
                "Authenticated",
            ]
        )
    assert exc_zero_flag.value.code == 2
    assert "--browser-timeout is only valid for --type browser" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc_http:
        cli.main(
            [
                "auth",
                "add",
                str(brief),
                "--identity",
                "bad_oidc",
                "--type",
                "oauth2_oidc",
                "--login",
                "http://idp.example.test/authorize",
                "--health",
                "/api/me",
                "--marker",
                "Authenticated",
            ]
        )
    assert exc_http.value.code == 2
    capsys.readouterr()

    # Cross-origin auth_dependency endpoints and redirect_uri excluded by out_of_scope are rejected.
    oos_brief = tmp_path / "oos-brief.yaml"
    oos_brief.write_text(
        yaml.safe_dump(
            {
                "engagement_id": "77777777-7777-4777-8777-777777777777",
                "scope": {
                    "in_scope": [target],
                    "out_of_scope": [
                        "https://blocked-idp.example.test/",
                        "https://target.test/blocked-callback",
                    ],
                },
                "roe": {"max_rps": 5},
                "objectives": ["web_application_assessment"],
                "budget": {"max_cost_usd": 1.0, "max_runtime_min": 5},
                "context": {"description": "Out-of-scope auth dependency rejection test."},
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    with pytest.raises(SystemExit) as exc_oos_idp:
        cli.main(
            [
                "auth",
                "add",
                str(oos_brief),
                "--identity",
                "blocked_idp",
                "--type",
                "oauth2_oidc",
                "--discovery-url",
                "https://blocked-idp.example.test/.well-known/openid-configuration",
                "--health",
                "/api/me",
                "--marker",
                "Authenticated",
            ]
        )
    assert exc_oos_idp.value.code == 2
    assert "out_of_scope" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc_oos_redirect:
        cli.main(
            [
                "auth",
                "add",
                str(oos_brief),
                "--identity",
                "blocked_redirect",
                "--type",
                "oauth2_oidc",
                "--discovery-url",
                "https://idp.example.test/.well-known/openid-configuration",
                "--redirect-uri",
                "https://target.test/blocked-callback",
                "--health",
                "/api/me",
                "--marker",
                "Authenticated",
            ]
        )
    assert exc_oos_redirect.value.code == 2
    assert "outside the engagement scope" in capsys.readouterr().err
