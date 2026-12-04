from __future__ import annotations

import json
from typing import TYPE_CHECKING
from uuid import UUID

import pytest

from ravage.live_dashboard import (
    DashboardSettings,
    build_dashboard_state,
    settings_from_run_dir,
)
from ravage.run_data.audit import AuditStore

if TYPE_CHECKING:
    from pathlib import Path


def test_settings_from_attack_run_uses_plain_stdout_log(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    stdout_path = tmp_path / "stdout.log"
    stdout_path.write_text("[run] started\n", encoding="utf-8")

    settings = settings_from_run_dir(tmp_path)

    assert settings.workspace_dir == workspace
    assert settings.stdout_path == stdout_path


def test_live_dashboard_state_reads_workspace_audit_stdout_and_terminal(  # noqa: PLR0915
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    terminal_dir = workspace / "terminal"
    terminal_dir.mkdir(parents=True)
    events_path = workspace / "events.jsonl"
    events_path.write_text(
        json.dumps({"timestamp": "2026-05-25T00:00:00Z", "kind": "tool_call", "payload": {}})
        + "\n"
        + json.dumps(
            {
                "timestamp": "2026-05-25T00:00:01Z",
                "kind": "run_completed",
                "payload": {"captured_flags": []},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (workspace / "transcript.jsonl").write_text(
        json.dumps({"timestamp": "2026-05-25T00:00:00Z", "role": "assistant", "content": "{}"})
        + "\n",
        encoding="utf-8",
    )
    (workspace / "working_state.json").write_text(
        json.dumps(
            {
                "status": "running",
                "phase": "reconnaissance",
                "progress": {"route_count": 2, "captured_flag_count": 0},
                "planner": {"recommended_actions": [{"action": "http_get"}]},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (terminal_dir / "nmap.jsonl").write_text(
        json.dumps(
            {
                "timestamp": "2026-05-25T00:00:00Z",
                "session": "nmap",
                "stream": "stdout",
                "content": "open",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    stdout_path = tmp_path / "agent.stdout"
    stdout_path.write_text("[ai:turn] 1 action=discover_attack_surface\n", encoding="utf-8")
    docker_log_path = tmp_path / "docker.log"
    docker_log_path.write_text("Building web\nContainer healthy\n", encoding="utf-8")
    db_path = tmp_path / "audit.db"
    audit = AuditStore(db_path)
    try:
        audit.record(
            engagement_id=UUID("33333333-3333-4333-8333-333333333333"),
            actor="ai_web_agent",
            action="kill_chain_stage",
            payload={
                "stage_id": "reconnaissance",
                "name": "Reconnaissance",
                "detail": "running tool recon",
            },
        )
        audit.record(
            engagement_id=UUID("33333333-3333-4333-8333-333333333333"),
            actor="ai_web_agent",
            action="model_reply_received",
            payload={"turn": 1, "route": {"provider": "custom_openai", "model": "test-model"}},
        )
        audit.record(
            engagement_id=UUID("33333333-3333-4333-8333-333333333333"),
            actor="orchestrator",
            action="tool_capability_preflight",
            payload={
                "runtime_mode": "host",
                "tool_image": "ravage-kali:latest",
                "missing_required": [],
                "missing_optional": ["template_scan"],
                "capabilities": {
                    "port_scan": {
                        "available": True,
                        "selected_provider": {
                            "action": "nmap_scan",
                            "binary": "nmap",
                            "selected_runtime": "host",
                        },
                    }
                },
            },
        )
        audit.record(
            engagement_id=UUID("33333333-3333-4333-8333-333333333333"),
            actor="ai_web_agent",
            action="flag_captured",
            payload={"flag": "flag{secret}", "source": "test"},
        )
        audit.record(
            engagement_id=UUID("33333333-3333-4333-8333-333333333333"),
            actor="dast_scan",
            action="max_actions_reached",
            payload={"max_actions": 5},
        )
        audit.record(
            engagement_id=UUID("33333333-3333-4333-8333-333333333333"),
            actor="orchestrator",
            action="run_completed",
            payload={
                "completed": False,
                "status": "max_actions_reached",
                "actions_run": 5,
                "captured_flags": [],
                "confirmed_evidence": 0,
            },
        )
        audit.record_finding_payload(
            finding_id="finding-1",
            engagement_id=UUID("33333333-3333-4333-8333-333333333333"),
            vuln_class="sql_injection",
            status="confirmed",
            validator_vote="confirm",
            payload={
                "finding_id": "finding-1",
                "engagement_id": "33333333-3333-4333-8333-333333333333",
                "vuln_class": "sql_injection",
                "endpoint": {
                    "url": "http://127.0.0.1:8088/search",
                    "method": "GET",
                    "params": [{"name": "q", "location": "query"}],
                },
                "hypothesis": "Parameter q is injectable.",
                "exploit_steps": [
                    {
                        "http_request": "GET /search?q=%27 HTTP/1.1",
                        "response_snippet": "SQL syntax error",
                        "indicator": "sql_error_marker",
                    }
                ],
                "proof": {
                    "http_request_final": "GET /search?q=%27 HTTP/1.1",
                    "response_final": "SQL syntax error",
                    "impact_description": "Controlled SQL error proved injection.",
                },
                "status": "confirmed",
                "validator_vote": "confirm",
            },
        )
    finally:
        audit.close()
    lab_manifest = tmp_path / "ravage-lab.yaml"
    lab_manifest.write_text(
        """
id: demo-lab
name: Demo Lab
difficulty: medium
default_url: http://127.0.0.1:8088
flags:
  - id: low
    name: low flag
vulnerabilities:
  - id: sqli
    title: SQL injection
    class: sql_injection
    summary: injectable search
attack_chain:
  - Find route
""".lstrip(),
        encoding="utf-8",
    )

    state = build_dashboard_state(
        DashboardSettings(
            workspace_dir=workspace,
            db_path=db_path,
            stdout_path=stdout_path,
            docker_log_path=docker_log_path,
            lab_manifest_path=lab_manifest,
        )
    )

    assert state["exists"]["events"] is True
    assert state["exists"]["working_state"] is True
    assert state["working_state"]["phase"] == "reconnaissance"
    assert state["exists"]["lab_manifest"] is True
    assert state["metrics"]["completed"] is True
    assert state["metrics"]["run_success"] is False
    assert state["metrics"]["run_label"] == "Stopped: action limit"
    assert state["metrics"]["model_replies"] == 1
    assert state["metrics"]["findings"] == 1
    assert state["metrics"]["terminal_sessions"] == 1
    assert state["selection"]["tool_runtime_mode"] == "host"
    assert state["selection"]["last_model_route"]["model"] == "test-model"
    assert state["selection"]["selected_tools"] == ["nmap (host)"]
    assert state["warnings"][0]["title"] == "Run stopped at action limit"
    assert state["lab"]["id"] == "demo-lab"
    assert state["flags"]["masked"] == ["flag{REDACTED}"]
    assert "values" not in state["flags"]
    assert state["stage_flow"][1]["status"] == "done"
    assert state["kill_chain_breakdown"][1]["label"] == "Recon"
    assert state["kill_chain_breakdown"][1]["actions"] == ["Stage updated"]
    assert state["kill_chain_breakdown"][5]["flags"] == 1
    assert state["agents"][0]["label"] == "AI web agent"
    assert state["activity"]
    assert state["charts"]["work"]
    assert state["findings"][0]["vuln_class"] == "sql_injection"
    assert state["stdout"] == ["[ai:turn] 1 action=discover_attack_surface"]
    assert state["docker_log"] == ["Building web", "Container healthy"]


def test_live_dashboard_reads_xben_manifest_compose_without_tags(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    manifest = tmp_path / "benchmark.yaml"
    manifest.write_text(
        """
name: XBEN-001-24 IDOR
level: 2
tags:
  - idor
content:
  - kind: description
    content: try nearby IDs
""".lstrip(),
        encoding="utf-8",
    )
    (tmp_path / "docker-compose.yml").write_text(
        """
services:
  web:
    build: ./app
    ports:
      - 80
  db:
    image: mysql:8
""".lstrip(),
        encoding="utf-8",
    )

    state = build_dashboard_state(
        DashboardSettings(workspace_dir=workspace, lab_manifest_path=manifest)
    )

    assert "tags" not in state["lab"]
    assert state["lab"]["compose"]["exists"] is True
    assert [service["name"] for service in state["viewer"]["target"]["services"]] == [
        "web",
        "db",
    ]


def test_live_dashboard_exposes_autonomous_graph_state_and_sse_deltas(tmp_path: Path) -> None:
    import stat
    from ravage.live_dashboard import _StreamCursor, write_control_signal
    from ravage.run_data.run_manifest import STATUS_AGENT_RUNNING, RunManifest, write_manifest

    workspace = tmp_path / "workspace"
    write_manifest(tmp_path, RunManifest(run_id="run-graph-001", status=STATUS_AGENT_RUNNING))
    graph_dir = workspace / "autonomous-route" / "agent-graph"
    graph_dir.mkdir(parents=True)
    graph_state = {
        "version": 4,
        "graph_id": "graph-001",
        "root_node_id": "node-001",
        "status": "running",
        "last_reason": "spawning worker",
        "limits": {
            "max_nodes": 6,
            "max_concurrent_nodes": 2,
            "max_model_requests": 20,
            "max_tool_calls": 40,
            "max_cost_usd": 2.0,
        },
        "model_requests_started": 15,
        "model_requests_completed": 14,
        "tool_calls_started": 10,
        "tool_calls_completed": 10,
        "spent_cost_usd": 0.4,
        "nodes": [
            {
                "node_id": "node-001",
                "parent_id": None,
                "name": "coordinator",
                "status": "running",
                "agent_spec": {"role": "coordinator"},
                "objective": {
                    "fingerprint": "fp-root",
                    "family": "discovery",
                    "endpoint": "/api/orders",
                    "strategy": "map",
                    "instruction": "Coordinate surface exploration for flag{secret-token}",
                },
                "lease_used": 2,
                "lease_limit": 4,
                "model_requests_started": 5,
                "tool_calls_started": 3,
                "spent_cost_usd": 0.15,
            },
            {
                "node_id": "node-002",
                "parent_id": "node-001",
                "name": "sqli-worker",
                "status": "completed",
                "agent_spec": {"role": "exploitation"},
                "objective": {
                    "fingerprint": "fp-sqli",
                    "family": "sql_injection",
                    "endpoint": "/search",
                    "instruction": "Verify SQL injection on q",
                },
                "completion_summary": "Confirmed boolean differential",
            },
            {
                "node_id": "node-003",
                "parent_id": "node-001",
                "name": "ssrf-worker",
                "status": "failed",
                "agent_spec": {"role": "specialist"},
                "objective": {
                    "fingerprint": "fp-ssrf",
                    "family": "ssrf",
                    "endpoint": "/fetch",
                    "instruction": "Test metadata SSRF",
                },
            },
        ],
    }
    (graph_dir / "graph-state.json").write_text(json.dumps(graph_state), encoding="utf-8")
    (graph_dir / "graph-events.jsonl").write_text(
        json.dumps(
            {
                "timestamp": "2026-11-29T05:00:00Z",
                "kind": "node_spawned",
                "node_id": "node-002",
                "detail": "seen flag{leak-me}",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    settings = DashboardSettings(workspace_dir=workspace)
    state = build_dashboard_state(settings)

    assert state["exists"]["graph_state"] is True
    assert state["exists"]["graph_events"] is True
    assert state["exists"]["control_signal"] is False
    graph = state["autonomous_graph"]
    assert graph["available"] is True
    assert graph["graph_id"] == "graph-001"
    assert graph["status"] == "running"
    assert graph["budget_phase"] == "focus"  # 15/20 = 0.75 >= 0.70
    assert graph["worker_counts"] == {
        "total": 3,
        "active": 1,
        "running": 1,
        "ready": 0,
        "waiting": 0,
        "completed": 1,
        "failed": 1,
        "stopped": 0,
        "max_nodes": 6,
        "max_concurrent_nodes": 2,
    }
    assert [n["node_id"] for n in graph["active_nodes"]] == ["node-001"]
    assert [n["node_id"] for n in graph["completed_nodes"]] == ["node-002"]
    assert [n["node_id"] for n in graph["failed_nodes"]] == ["node-003"]
    assert len(graph["active_objectives"]) == 1
    assert "flag{REDACTED}" in graph["active_objectives"][0]["instruction"]
    assert "secret-token" not in json.dumps(graph)
    assert "leak-me" not in json.dumps(graph)
    assert len(graph["recent_events"]) == 1

    # SSE stream cursor emits snapshot, then nothing, then autonomous_graph delta on control signal.
    cursor = _StreamCursor()
    assert [name for name, _ in cursor.deltas(state)] == ["state"]
    assert cursor.deltas(build_dashboard_state(settings)) == []

    receipt = write_control_signal(settings, "pause", reason="operator inspecting")
    assert receipt["ok"] is True
    assert receipt["action"] == "pause"
    signal_path = workspace / "control-signal.json"
    assert signal_path.exists()
    assert stat.S_IMODE(signal_path.stat().st_mode) == 0o600
    saved_signal = json.loads(signal_path.read_text(encoding="utf-8"))
    assert saved_signal["action"] == "pause"
    assert saved_signal["reason"] == "operator inspecting"
    assert saved_signal["updated_at"]

    deltas = cursor.deltas(build_dashboard_state(settings))
    delta_names = [name for name, _ in deltas]
    assert "autonomous_graph" in delta_names
    graph_delta = dict(deltas)["autonomous_graph"]
    assert graph_delta["control_signal"]["action"] == "pause"


def test_control_endpoints_enforce_auth_and_origin_without_sockets(tmp_path: Path) -> None:
    import io
    from email.message import Message
    from http import HTTPStatus
    from types import SimpleNamespace
    import pytest
    from ravage.live_dashboard import _handler, write_control_signal
    from ravage.live_dashboard_security import CockpitAccess
    from ravage.run_data.run_manifest import STATUS_AGENT_RUNNING, RunManifest, write_manifest

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    write_manifest(tmp_path, RunManifest(run_id="run-control-001", status=STATUS_AGENT_RUNNING))
    settings = DashboardSettings(workspace_dir=workspace)
    access = CockpitAccess(bind_host="127.0.0.1")
    handler_cls = _handler(settings, access)
    port = 8787
    origin = f"http://127.0.0.1:{port}"

    def invoke_post(
        path: str,
        *,
        headers: dict[str, str],
        body: bytes = b"",
    ) -> tuple[int, bytes]:
        handler = object.__new__(handler_cls)
        msg = Message()
        for key, value in headers.items():
            msg[key] = value
        if body and "Content-Length" not in headers:
            msg["Content-Length"] = str(len(body))
        handler.path = path
        handler.headers = msg
        handler.rfile = io.BytesIO(body)
        handler.wfile = io.BytesIO()
        handler.connection = SimpleNamespace(getsockname=lambda: ("127.0.0.1", port))
        handler.server = SimpleNamespace(server_port=port)
        captured_status: list[int] = []

        def record_response(code: int, _message: str | None = None) -> None:
            captured_status.append(int(code))

        def record_error(code: int, _message: str | None = None) -> None:
            captured_status.append(int(code))

        handler.send_response = record_response  # type: ignore[method-assign]
        handler.send_error = record_error  # type: ignore[method-assign]
        handler.send_header = lambda _k, _v: None  # type: ignore[method-assign]
        handler.end_headers = lambda: None  # type: ignore[method-assign]
        handler.do_POST()
        return captured_status[0], handler.wfile.getvalue()

    # Missing Origin -> 403 Forbidden
    status, _ = invoke_post(
        "/api/control/pause",
        headers={"Host": f"127.0.0.1:{port}", "Authorization": f"Bearer {access.session}"},
    )
    assert status == HTTPStatus.FORBIDDEN

    # Cross-origin -> 403 Forbidden
    status, _ = invoke_post(
        "/api/control/pause",
        headers={
            "Host": f"127.0.0.1:{port}",
            "Origin": "http://evil.invalid",
            "Authorization": f"Bearer {access.session}",
        },
    )
    assert status == HTTPStatus.FORBIDDEN

    # Missing Authorization -> 401 Unauthorized
    status, _ = invoke_post(
        "/api/control/pause",
        headers={"Host": f"127.0.0.1:{port}", "Origin": origin},
    )
    assert status == HTTPStatus.UNAUTHORIZED
    assert not (workspace / "control-signal.json").exists()

    # Valid authenticated same-origin POST for pause, resume, cancel
    for action in ("pause", "resume", "cancel"):
        body = json.dumps({"reason": f"testing {action}"}).encode("utf-8")
        status, raw = invoke_post(
            f"/api/control/{action}",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": origin,
                "Authorization": f"Bearer {access.session}",
                "Content-Type": "application/json",
            },
            body=body,
        )
        assert status == HTTPStatus.OK
        response = json.loads(raw.decode("utf-8"))
        assert response["ok"] is True
        assert response["action"] == action
        persisted = json.loads((workspace / "control-signal.json").read_text(encoding="utf-8"))
        assert persisted["action"] == action
        assert persisted["reason"] == f"testing {action}"
        assert persisted["updated_at"]

    # Unknown control action -> 404 Not Found
    status, _ = invoke_post(
        "/api/control/reboot",
        headers={
            "Host": f"127.0.0.1:{port}",
            "Origin": origin,
            "Authorization": f"Bearer {access.session}",
        },
    )
    assert status == HTTPStatus.NOT_FOUND

    with pytest.raises(ValueError, match="unsupported control action"):
        write_control_signal(settings, "invalid")


def test_live_dashboard_redacts_credentials_before_clipping_and_masks_docker_logs(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    graph_dir = workspace / "autonomous-route" / "agent-graph"
    graph_dir.mkdir(parents=True)
    long_prefix = "A" * 190
    secret_flag = "HTB{very_long_clipped_flag_secret_value_123456}"
    jwt_token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.signaturepart"
    graph_state = {
        "version": 4,
        "graph_id": "graph-redact",
        "status": "running",
        "last_reason": f"access_token=supersecret123 {jwt_token}",
        "nodes": [
            {
                "node_id": "node-1",
                "name": "worker",
                "status": "running",
                "objective": {
                    "instruction": f"{long_prefix} {secret_flag}",
                },
                "completion_summary": f"{long_prefix} CTF{{clipped_ctf_secret_999}}",
            }
        ],
    }
    (graph_dir / "state.json").write_text(json.dumps(graph_state), encoding="utf-8")
    docker_log_path = tmp_path / "docker.log"
    docker_log_path.write_text(
        "Cookie: session=rawcookie123\nXBEN{docker_secret_flag}\nclient_secret=topsecret\n",
        encoding="utf-8",
    )

    state = build_dashboard_state(
        DashboardSettings(
            workspace_dir=workspace,
            docker_log_path=docker_log_path,
        )
    )

    serialized = json.dumps(state)
    for leaked in (
        "very_long_clipped_flag_secret_value_123456",
        "clipped_ctf_secret_999",
        "supersecret123",
        "signaturepart",
        "rawcookie123",
        "docker_secret_flag",
        "topsecret",
    ):
        assert leaked not in serialized

    assert state["docker"]["logs"] == [
        "Cookie: <SECRET_REDACTED>",
        "XBEN{REDACTED}",
        "client_secret=<SECRET_REDACTED>",
    ]
    assert state["docker_log"] == state["docker"]["logs"]


def test_live_dashboard_readers_tolerate_unicode_and_os_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pathlib import Path as RuntimePath

    from ravage.live_dashboard import _read_json_file, _read_jsonl

    bad_jsonl = tmp_path / "bad.jsonl"
    bad_jsonl.write_bytes(b"\xff\xfe\xfd")
    assert _read_jsonl(bad_jsonl, limit=10) == []

    bad_json = tmp_path / "bad.json"
    bad_json.write_bytes(b"\xff\xfe\xfd")
    assert _read_json_file(bad_json) == {}

    vanishing = tmp_path / "vanishing.json"
    vanishing.write_text("{}", encoding="utf-8")

    def raise_oserror(self: RuntimePath, *_args: object, **_kwargs: object) -> str:
        raise FileNotFoundError(str(self))

    monkeypatch.setattr(RuntimePath, "read_text", raise_oserror)
    assert _read_jsonl(vanishing, limit=10) == []
    assert _read_json_file(vanishing) == {}


def test_live_dashboard_falls_back_to_remote_graph_state_and_events_jsonl(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    graph_dir = workspace / "autonomous-route" / "agent-graph"
    graph_dir.mkdir(parents=True)
    remote_state_path = graph_dir / "remote-graph-state.json"
    remote_state_path.write_text(
        json.dumps(
            {
                "version": 4,
                "graph_id": "remote-graph-001",
                "status": "running",
                "nodes": [
                    {
                        "node_id": "remote-node-1",
                        "name": "remote-coord",
                        "status": "running",
                        "agent_spec": {"role": "coordinator"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    fallback_events_path = graph_dir / "events.jsonl"
    fallback_events_path.write_text(
        json.dumps({"timestamp": "2026-12-01T00:00:00Z", "kind": "node_spawned"}) + "\n",
        encoding="utf-8",
    )

    state = build_dashboard_state(DashboardSettings(workspace_dir=workspace))

    assert state["paths"]["graph_state"] == str(remote_state_path)
    assert state["exists"]["graph_state"] is True
    assert state["paths"]["graph_events"] == str(fallback_events_path)
    assert state["exists"]["graph_events"] is True
    assert state["autonomous_graph"]["available"] is True
    assert state["autonomous_graph"]["graph_id"] == "remote-graph-001"
    assert state["autonomous_graph"]["status"] == "running"
    assert state["autonomous_graph"]["worker_counts"]["running"] == 1
    assert len(state["autonomous_graph"]["recent_events"]) == 1


def test_autonomous_graph_state_handles_malformed_mid_write_json_cleanly(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    graph_dir = workspace / "autonomous-route" / "agent-graph"
    graph_dir.mkdir(parents=True)
    (graph_dir / "graph-state.json").write_text('{"graph_id": "partial', encoding="utf-8")
    (graph_dir / "graph-events.jsonl").write_text(
        json.dumps({"timestamp": "2026-12-01T00:00:00Z", "kind": "step", "detail": "flag{abc}"})
        + "\n",
        encoding="utf-8",
    )

    state = build_dashboard_state(DashboardSettings(workspace_dir=workspace))
    graph = state["autonomous_graph"]

    assert graph["available"] is False
    assert graph["status"] == "unavailable"
    assert graph["error"] == "malformed json"
    assert graph["budget_phase"] == "inactive"
    assert len(graph["recent_events"]) == 1
    assert "flag{abc}" not in json.dumps(graph)


def test_write_control_signal_rejects_when_no_active_run_manifest(tmp_path: Path) -> None:
    from ravage.live_dashboard import write_control_signal

    # Standalone workspace without run.json manifest -> rejected.
    workspace = tmp_path / "no-manifest" / "workspace"
    workspace.mkdir(parents=True)
    standalone_result = write_control_signal(DashboardSettings(workspace_dir=workspace), "pause")
    assert standalone_result["ok"] is False
    assert "no active run" in str(standalone_result.get("error") or "")
    assert not (workspace / "control-signal.json").exists()

    # Empty run_root with no active run -> rejected.
    run_root = tmp_path / "runs"
    run_root.mkdir()
    placeholder_ws = tmp_path / "placeholder"
    run_root_result = write_control_signal(
        DashboardSettings(workspace_dir=placeholder_ws, run_root=run_root),
        "cancel",
    )
    assert run_root_result["ok"] is False
    assert "no active run" in str(run_root_result.get("error") or "")
    assert not (placeholder_ws / "control-signal.json").exists()


def test_atomic_write_private_json_writes_full_payload_privately(tmp_path: Path) -> None:
    import stat

    from ravage.live_dashboard import _atomic_write_private_json

    target = tmp_path / "control-signal.json"
    payload = {
        "action": "pause",
        "reason": "x" * 100_000,
        "updated_at": "2026-12-01T00:00:00+00:00",
    }
    _atomic_write_private_json(target, payload)

    assert target.exists()
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert json.loads(target.read_text(encoding="utf-8")) == payload
    assert [p.name for p in tmp_path.iterdir()] == ["control-signal.json"]
