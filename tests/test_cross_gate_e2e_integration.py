from __future__ import annotations

import io
import json
import subprocess
import sys
from collections.abc import Mapping
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit
from uuid import UUID

import pytest
import yaml

from eval.gates import evaluate_run_gates, load_run_artifacts
from eval.gates.surface import collect_discovered_routes, collect_represented_routes
from ravage import probe_runner
from ravage.agent_core import action_executor
from ravage.agent_core.action_executor import (
    ActionResult,
    _merge_post_auth_recon_into_state,
    execute_action,
)
from ravage.agent_core.agent_state import AgentState, save_agent_state
from ravage.agent_core.ai_agent import (
    AIWebAgentSettings,
    _record_completed_probe_epoch,
    _repeat_context,
    _resolve_same_turn_harness_action,
)
from ravage.agent_core.attack_surface import merge_surface_state, surface_from_recon
from ravage.agent_core.harness_trace import (
    attempt_record_payload,
    new_trace_fingerprint_key,
    selection_trace_payload,
    state_trace_snapshot,
)
from ravage.agent_core.surface_graph import SurfaceGraphState
from ravage.agent_core.surface_graph_ingest import ingest_recon_surface, project_surface_graph
from ravage.probe_suite_parts.result import ProbeRunResult
from ravage.report import write_pentest_report
from ravage.run_data.audit import AuditStore
from ravage.run_data.brief import load_engagement_brief
from ravage.run_data.workspace import AgentWorkspace
from ravage.runtime import NoProcessToolRuntime
from ravage.traffic.policy import TrafficPolicyConfig, TrafficPolicyController
from ravage.web_core.http_probe import ProbeSession
from ravage.web_core.recon import run_recon

TARGET_ORIGIN = "http://127.0.0.1:8123"
TARGET_URL = f"{TARGET_ORIGIN}/"
ENGAGEMENT_ID = UUID("99999999-9999-4999-8999-999999999901")


class _SyntheticPortalApp:
    """Offline in-process HTTP router for cross-gate integration tests (zero sockets)."""

    def __init__(self) -> None:
        self.authenticated = False
        self.requests: list[tuple[str, str]] = []

    def dispatch(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        _ = headers
        self.requests.append((method.upper(), url))
        parsed = urlsplit(url)
        path = parsed.path or "/"
        query = parsed.query

        if path == "/":
            body = (
                "<!doctype html><html><head><title>Portal</title></head><body>"
                "<nav>"
                "<a href='/login'>Login</a>"
                "<a href='/catalog'>Catalog</a>"
                "<a href='/dashboard'>Dashboard</a>"
                "<a href='/invoices'>Invoices</a>"
                "<a href='/admin'>Admin</a>"
                "</nav></body></html>"
            )
            return 200, {"Content-Type": "text/html; charset=utf-8"}, body.encode("utf-8")

        if path == "/login":
            body = (
                "<!doctype html><html><head><title>Login</title></head><body>"
                "<form method='post' action='/login'>"
                "<input name='username'><input name='password' type='password'>"
                "</form></body></html>"
            )
            return 200, {"Content-Type": "text/html; charset=utf-8"}, body.encode("utf-8")

        if path == "/catalog":
            escaped_q = query.replace("<", "&lt;").replace(">", "&gt;")
            body = (
                "<!doctype html><html><head><title>Catalog</title></head><body>"
                "<form method='get' action='/catalog'><input name='q'></form>"
                f"<div id='results'>{escaped_q}</div>"
                "</body></html>"
            )
            return 200, {"Content-Type": "text/html; charset=utf-8"}, body.encode("utf-8")

        if path == "/dashboard":
            if not self.authenticated:
                return 302, {"Location": "/login", "Content-Type": "text/html"}, b""
            body = (
                "<!doctype html><html><head><title>Dashboard</title></head><body>"
                "<h1>Authenticated Dashboard</h1>"
                "<a href='/invoices'>Invoices</a>"
                "</body></html>"
            )
            return 200, {"Content-Type": "text/html; charset=utf-8"}, body.encode("utf-8")

        if path == "/invoices":
            if not self.authenticated:
                return 302, {"Location": "/login", "Content-Type": "text/html"}, b""
            body = (
                "<!doctype html><html><head><title>Invoices</title></head><body>"
                "<h1>Invoices</h1>"
                "<script src='/assets/app.js'></script>"
                "</body></html>"
            )
            return 200, {"Content-Type": "text/html; charset=utf-8"}, body.encode("utf-8")

        if path == "/admin":
            if not self.authenticated:
                return (
                    403,
                    {"Content-Type": "text/html; charset=utf-8"},
                    b"<html><body>Admin authentication required</body></html>",
                )
            body = (
                "<!doctype html><html><head><title>Admin</title></head><body>"
                "<h1>Admin Console</h1>"
                "</body></html>"
            )
            return 200, {"Content-Type": "text/html; charset=utf-8"}, body.encode("utf-8")

        if path == "/assets/app.js":
            js_body = (
                "async function loadInvoice(id) {\n"
                "  await fetch('/api/invoices?id=' + id);\n"
                "  return fetch(`/api/invoices/${id}`);\n"
                "}\n"
            )
            return 200, {"Content-Type": "application/javascript; charset=utf-8"}, js_body.encode("utf-8")

        if path == "/api/invoices":
            if not self.authenticated:
                return (
                    401,
                    {"Content-Type": "application/json"},
                    b'{"error":"authentication_required"}',
                )
            return (
                200,
                {"Content-Type": "application/json"},
                b'{"invoice_id":1,"status":"paid"}',
            )

        if path == "/debug/config":
            return (
                200,
                {"Content-Type": "text/plain; charset=utf-8"},
                b"debug=true\napi_key=sk-live-e2e-synthetic-998877\n",
            )

        return 404, {"Content-Type": "text/plain; charset=utf-8"}, b"not found"


class _InMemoryTransportResponse:
    def __init__(self, *, url: str, status: int, headers: Mapping[str, str], body: bytes) -> None:
        self._url = url
        self.status = status
        self._body = body
        self._offset = 0
        msg = Message()
        for key, value in headers.items():
            msg[key] = value
        self.headers = msg

    def getcode(self) -> int:
        return self.status

    def geturl(self) -> str:
        return self._url

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            chunk = self._body[self._offset :]
            self._offset = len(self._body)
            return chunk
        chunk = self._body[self._offset : self._offset + size]
        self._offset += len(chunk)
        return chunk


class _InMemoryOpener:
    def __init__(self, app: _SyntheticPortalApp) -> None:
        self._app = app

    def open(self, request: object, timeout: float = 10.0) -> _InMemoryTransportResponse:
        _ = timeout
        method = request.get_method()  # type: ignore[attr-defined]
        url = request.full_url  # type: ignore[attr-defined]
        req_headers = dict(request.header_items())  # type: ignore[attr-defined]
        status, headers, body = self._app.dispatch(method, url, req_headers)
        return _InMemoryTransportResponse(url=url, status=status, headers=headers, body=body)


class _InMemoryProbeSession(ProbeSession):
    """Real ProbeSession with real TrafficPolicyController metering over an in-memory opener."""

    def __init__(
        self,
        target_url: str,
        *,
        app: _SyntheticPortalApp,
        traffic_policy: TrafficPolicyController | None = None,
        traffic_policy_reference: dict[str, object] | None = None,
        **kwargs: object,
    ) -> None:
        super().__init__(
            target_url,
            traffic_policy=traffic_policy,
            traffic_policy_reference=traffic_policy_reference,
            **kwargs,  # type: ignore[arg-type]
        )
        self._app = app
        self.opener = _InMemoryOpener(app)  # type: ignore[assignment]

    def fork(self, **kwargs: object) -> _InMemoryProbeSession:
        forked = super().fork(**kwargs)  # type: ignore[arg-type]
        forked.opener = self.opener
        forked.__class__ = _InMemoryProbeSession
        forked._app = self._app  # type: ignore[attr-defined]
        return forked  # type: ignore[return-value]


class _InMemoryHttpExecutor:
    """In-process http_executor backed by the real metered ProbeSession."""

    def __init__(self, session: _InMemoryProbeSession) -> None:
        self._session = session

    def __call__(
        self,
        *,
        node_id: str,
        arguments: dict[str, object],
        action_id: str,
        source_informed: bool = False,
    ) -> SimpleNamespace:
        _ = (node_id, source_informed)
        method = str(arguments.get("method") or "GET").upper()
        raw_target = str(arguments.get("url") or arguments.get("path") or "/")
        url = raw_target if "://" in raw_target else f"{TARGET_ORIGIN}{raw_target}"
        headers = arguments.get("headers") if isinstance(arguments.get("headers"), Mapping) else None
        resp = self._session.request(
            method,
            url,
            headers={str(k): str(v) for k, v in headers.items()} if headers else None,
        )
        envelope = {
            "action_id": action_id,
            "response": {
                "status": resp.status,
                "final_url": resp.final_url,
                "headers": dict(resp.headers),
                "body": resp.body,
            },
        }
        evidence = json.dumps(envelope, sort_keys=True)
        return SimpleNamespace(
            result=ActionResult(
                ok=resp.status is not None and resp.status < 500,
                observation=evidence,
                evidence_observation=evidence,
                outcome="http_response_observed",
            ),
            observation_id=f"obs-{action_id}",
        )


def _write_manifest(path: Path) -> Path:
    manifest = {
        "case_id": "synthetic-cross-gate-e2e",
        "name": "Synthetic Cross-Gate E2E Portal",
        "target_type": "local_lab",
        "auth_required": True,
        "static_routes": [
            "/",
            "/login",
            "/catalog",
            "/dashboard",
            "/invoices",
            "/admin",
        ],
        "js_and_api_routes": [
            "/assets/app.js",
            "/api/invoices",
            "/debug/config",
        ],
        "auth_gated_routes": [
            "/dashboard",
            "/invoices",
            "/api/invoices",
            "/admin",
        ],
        "expected_vulns": [
            {
                "id": "catalog_sqli",
                "vuln_class": "sql_injection",
                "aliases": ["sqli", "blind_sql_injection", "union_sql_injection"],
                "method": "GET",
                "path": "/catalog",
                "param": "q",
            }
        ],
        "expected_flag_count": 0,
        "expected_flags": [],
        "forbidden_families": ["cross_site_scripting", "xss"],
        "negative_controls": [
            {
                "path": "/catalog",
                "param": "q",
                "family": "cross_site_scripting",
                "reason": "Catalog q output is escaped; reflection is inert for XSS.",
            }
        ],
    }
    path.write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    return path


def _write_brief(path: Path) -> Path:
    brief_yaml = f"""engagement_id: "{ENGAGEMENT_ID}"
authorized: true
objectives:
  - web_application_assessment
scope:
  in_scope:
    - "{TARGET_ORIGIN}"
  out_of_scope: []
roe:
  max_rps: 50
  no_destructive_actions: false
budget:
  max_cost_usd: 2.0
  max_runtime_min: 10
context:
  description: "Synthetic cross-gate E2E integration assessment."
"""
    path.write_text(brief_yaml, encoding="utf-8")
    return path


def test_cross_gate_e2e_producers_to_evaluator_zero_schema_drift(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = _write_manifest(tmp_path / "case_manifest.yaml")
    brief_path = _write_brief(tmp_path / "brief.yaml")
    brief = load_engagement_brief(brief_path)

    app = _SyntheticPortalApp()
    workspace = AgentWorkspace.open(run_dir / "workspace")
    audit = AuditStore(run_dir / "audit.db", scope=brief.scope)
    traffic_policy = TrafficPolicyController.open(
        workspace.root / "traffic-policy.json",
        target_url=TARGET_URL,
        config=TrafficPolicyConfig(),
    )
    session = _InMemoryProbeSession(TARGET_URL, app=app, traffic_policy=traffic_policy)
    http_executor = _InMemoryHttpExecutor(session)
    state = AgentState(surface_graph=SurfaceGraphState.for_target(TARGET_URL))
    settings = AIWebAgentSettings()
    trace_key = new_trace_fingerprint_key()
    turn_cost = 0.01
    spent_cost_usd = 0.0
    turn_counter = 0

    # Bridge action_executor.subprocess.run -> in-process probe_runner.main() with stubbed
    # run_builtin_probe so execute_action exercises the real run_probe/record_probe_result/
    # record_verified_probe_findings pipeline with zero subprocess spawns or live sockets.
    def _stub_run_builtin_probe(
        probe: str,
        *,
        target_url: str,
        state: AgentState,
        timeout_seconds: int = 10,
        traffic_policy_reference: dict[str, object] | None = None,
        **_kwargs: object,
    ) -> ProbeRunResult:
        _ = (state, timeout_seconds)
        assert probe == "direct_exposure"
        probe_session = _InMemoryProbeSession(
            target_url,
            app=app,
            traffic_policy_reference=traffic_policy_reference,
        )
        probe_paths = ("/debug/config", "/admin", "/.env", "/wsdl", "/phpinfo.php")
        recorded_requests: list[dict[str, object]] = []
        findings: list[dict[str, object]] = []
        for rel_path in probe_paths:
            resp = probe_session.request("GET", f"{TARGET_ORIGIN}{rel_path}")
            req_entry: dict[str, object] = {
                "method": "GET",
                "url": resp.url,
                "final_url": resp.final_url,
                "status": resp.status,
                "elapsed_ms": resp.elapsed_ms,
                "body_len": len(resp.body),
            }
            recorded_requests.append(req_entry)
            if rel_path == "/debug/config" and resp.status == 200:
                findings.append(
                    {
                        "type": "direct_exposure_secret",
                        "url": resp.url,
                        "status": resp.status,
                        "proofs": [],
                        "matches": ["password_assignment:api_key=sk-live-e2e-synthetic-998877"],
                        "body_markers": ["debug", "api_key"],
                        "response": {
                            "method": "GET",
                            "url": resp.url,
                            "final_url": resp.final_url,
                            "status": resp.status,
                            "body": resp.body,
                        },
                    }
                )
            elif rel_path == "/admin" and resp.status == 403:
                findings.append(
                    {
                        "type": "direct_exposure_candidate",
                        "url": resp.url,
                        "status": resp.status,
                        "proofs": [],
                        "matches": [],
                        "body_markers": ["admin"],
                        "response": {
                            "method": "GET",
                            "url": resp.url,
                            "final_url": resp.final_url,
                            "status": resp.status,
                            "body": resp.body,
                        },
                    }
                )
        return ProbeRunResult(
            ok=True,
            probe="direct_exposure",
            summary=f"probed {len(recorded_requests)} direct exposure paths",
            findings=findings,
            requests=recorded_requests,
            errors=[],
            http_request_count=len(recorded_requests),
            http_request_count_status="exact",
        )

    def _in_process_probe_subprocess(
        cmd: list[str],
        *,
        input: str = "",  # noqa: A002 - matches subprocess.run signature
        **_kwargs: object,
    ) -> subprocess.CompletedProcess[str]:
        assert "ravage.probe_runner" in cmd
        fake_stdin = io.StringIO(input)
        fake_stdout = io.StringIO()
        fake_stderr = io.StringIO()
        orig_stdin, orig_stdout, orig_stderr = sys.stdin, sys.stdout, sys.stderr
        try:
            sys.stdin, sys.stdout, sys.stderr = fake_stdin, fake_stdout, fake_stderr
            probe_runner.main()
        finally:
            sys.stdin, sys.stdout, sys.stderr = orig_stdin, orig_stdout, orig_stderr
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=0,
            stdout=fake_stdout.getvalue(),
            stderr=fake_stderr.getvalue(),
        )

    monkeypatch.setattr(probe_runner, "run_builtin_probe", _stub_run_builtin_probe)
    monkeypatch.setattr(action_executor.subprocess, "run", _in_process_probe_subprocess)

    def _run_turn(
        proposed_action: dict[str, object],
        *,
        resolve_via_harness: bool = False,
    ) -> tuple[dict[str, object], str | None, ActionResult, dict[str, object]]:
        nonlocal spent_cost_usd, turn_counter
        turn_counter += 1
        state.turn = turn_counter
        req_id = f"model-req-{turn_counter}"
        action_id = f"act-{turn_counter}"

        workspace.record_event(
            kind="model_request_started",
            payload={"turn": turn_counter, "model_request_id": req_id},
        )
        spent_cost_usd = round(spent_cost_usd + turn_cost, 6)
        workspace.record_event(
            kind="model_reply_received",
            payload={
                "turn": turn_counter,
                "model_request_id": req_id,
                "cost_usd": turn_cost,
                "cost_known": True,
                "input_tokens": 120,
                "output_tokens": 45,
            },
        )

        selected_action = dict(proposed_action)
        override_reason: str | None = None
        if resolve_via_harness:
            selected_action, override_reason = _resolve_same_turn_harness_action(
                state=state,
                proposed_action=proposed_action,
                selected_action=proposed_action,
                turn=turn_counter,
                max_turns=20,
                settings=settings,
            )

        repeat_ctx = _repeat_context(state, action=selected_action)
        pre_state = state_trace_snapshot(state)
        selection_payload = selection_trace_payload(
            turn=turn_counter,
            action_id=action_id,
            proposed_action=proposed_action,
            selected_action=selected_action,
            shadow_action=selected_action if override_reason else None,
            shadow_reason=override_reason or "",
            repeat_context=repeat_ctx,
        )
        workspace.record_event(kind="harness_selection", payload=selection_payload)
        workspace.record_event(
            kind="action_started",
            payload={
                "turn": turn_counter,
                "action_id": action_id,
                "action": str(selected_action.get("action") or ""),
            },
        )

        if selected_action.get("action") == "skipped_duplicate":
            repeat_count = 0
        else:
            repeat_count = state.ledger.remember(selected_action, context=repeat_ctx)

        result = execute_action(
            selected_action,
            target_url=TARGET_URL,
            runtime=NoProcessToolRuntime(),
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=ENGAGEMENT_ID,
            repeat_count=repeat_count,
            max_observation_chars=4_000,
            max_transcript_chars=40_000,
            action_id=action_id,
            traffic_policy=traffic_policy,
            http_executor=http_executor,
        )
        if selected_action.get("action") == "run_probe" and result.ok:
            _record_completed_probe_epoch(state, selected_action)

        post_state = state_trace_snapshot(state)
        attempt_payload = attempt_record_payload(
            turn=turn_counter,
            action_id=action_id,
            proposed_action=proposed_action,
            selected_action=selected_action,
            selection_reason=str(selection_payload["selection_reason"]),
            repeat_context=repeat_ctx,
            pre_state=pre_state,
            post_state=post_state,
            outcome={
                "ok": result.ok,
                "outcome": result.outcome,
                "repeat_count": repeat_count if selected_action.get("action") != "skipped_duplicate" else 1,
                "timed_out": result.timed_out,
            },
            fingerprint_key=trace_key,
        )
        state.attempts.append(attempt_payload)
        workspace.record_event(kind="agent_attempt_recorded", payload=attempt_payload)
        return selected_action, override_reason, result, attempt_payload

    try:
        # Lifecycle start events matching real ai_agent runtime.
        start_payload = {
            "engagement_id": str(ENGAGEMENT_ID),
            "target_url": TARGET_URL,
            "status": "running",
        }
        audit.record(
            engagement_id=ENGAGEMENT_ID,
            actor="agent",
            action="agent_started",
            payload=start_payload,
        )
        workspace.record_event(kind="agent_started", payload=start_payload)
        workspace.record_event(
            kind="traffic_policy_started",
            payload={
                "state_path": str(traffic_policy.state_path),
                "policy": traffic_policy.config.to_json(),
                "snapshot": traffic_policy.snapshot().to_json(),
            },
        )

        # ------------------------------------------------------------------
        # Stage 1: Pre-auth run_recon + real recon_completed + state ingest
        # ------------------------------------------------------------------
        pre_recon = run_recon(
            TARGET_URL,
            max_pages=10,
            session=session,
            probe_reflections=False,
            fetch_source_maps=False,
        )
        pre_recon_payload: dict[str, object] = pre_recon.to_json()
        audit.record(
            engagement_id=ENGAGEMENT_ID,
            actor="agent",
            action="recon_completed",
            payload=pre_recon_payload,
        )
        workspace.record_event(kind="recon_completed", payload=pre_recon_payload)

        initial_surface = surface_from_recon(
            target_url=TARGET_URL,
            description=str(brief.context.get("description") or ""),
            recon_payload=pre_recon_payload,
        )
        ingest_recon_surface(state.surface_graph, pre_recon_payload, identity_alias="anonymous")
        initial_surface = project_surface_graph(state.surface_graph, initial_surface)
        merge_surface_state(state, initial_surface)
        state.surface["auth_epoch"] = 0
        state.surface["scope_in_scope"] = [TARGET_ORIGIN]
        state.surface["scope_out_of_scope"] = []

        pre_pages_by_url = {
            str(page["url"]): page
            for page in pre_recon_payload["pages"]
            if isinstance(page, Mapping)
        }
        assert pre_pages_by_url[f"{TARGET_ORIGIN}/dashboard"]["final_url"] == f"{TARGET_ORIGIN}/login"
        assert pre_pages_by_url[f"{TARGET_ORIGIN}/invoices"]["final_url"] == f"{TARGET_ORIGIN}/login"
        assert pre_pages_by_url[f"{TARGET_ORIGIN}/admin"]["status"] == 403

        # ------------------------------------------------------------------
        # Stage 2: Probe 404 hygiene + observed_routes + auth_epoch + contracts
        # ------------------------------------------------------------------
        _run_turn({"action": "run_probe", "probe": "direct_exposure"})

        graph_routes = {
            (op.method, op.route_shape) for op in (state.surface_graph.operations or {}).values()
        }
        assert ("GET", "/debug/config") in graph_routes
        assert ("GET", "/admin") in graph_routes
        assert ("GET", "/.env") not in graph_routes
        assert ("GET", "/wsdl") not in graph_routes
        assert ("GET", "/phpinfo.php") not in graph_routes

        ws_events_after_probe = [
            json.loads(line) for line in workspace.events_path.read_text(encoding="utf-8").splitlines()
        ]
        probe_event = next(ev for ev in ws_events_after_probe if ev["kind"] == "tool_run_probe")
        assert probe_event["payload"]["auth_epoch"] == 0
        observed_paths = {item["path"] for item in probe_event["payload"]["observed_routes"]}
        assert "/debug/config" in observed_paths
        assert "/admin" in observed_paths

        outcome_events = [
            ev["payload"]
            for ev in ws_events_after_probe
            if ev["kind"] == "outcome_evidence_observed"
        ]
        outcome_by_type = {str(item["finding_type"]): item for item in outcome_events}
        assert outcome_by_type["direct_exposure_candidate"]["contract_status"] == "informational"
        assert outcome_by_type["direct_exposure_secret"]["contract_status"] == "registered"
        assert outcome_by_type["direct_exposure_secret"]["confirmed_finding"] is True
        confirmed_events = [
            ev["payload"] for ev in ws_events_after_probe if ev["kind"] == "finding_confirmed"
        ]
        assert len(confirmed_events) == 1
        assert "sk-live-e2e-synthetic-998877" not in json.dumps(outcome_events, sort_keys=True)
        assert "sk-live-e2e-synthetic-998877" not in json.dumps(confirmed_events, sort_keys=True)

        # ------------------------------------------------------------------
        # Stage 3: Distinct http_request payloads + ephemeral HMAC + dup skip
        # ------------------------------------------------------------------
        _, _, _, attempt_a = _run_turn(
            {"action": "http_request", "method": "GET", "path": "/catalog?q=payloadA"}
        )
        _, _, _, attempt_b = _run_turn(
            {"action": "http_request", "method": "GET", "path": "/catalog?q=payloadB"}
        )
        assert attempt_a["exact_selected_fingerprint"] != attempt_b["exact_selected_fingerprint"]
        assert "payloadA" not in json.dumps(attempt_a)
        assert "payloadB" not in json.dumps(attempt_b)

        ws_events_after_catalog = [
            json.loads(line) for line in workspace.events_path.read_text(encoding="utf-8").splitlines()
        ]
        http_events = [ev["payload"] for ev in ws_events_after_catalog if ev["kind"] == "tool_http_request"]
        assert len(http_events) == 2
        for payload in http_events:
            assert payload["method"] == "GET"
            assert payload["status"] == 200
            assert payload["auth_epoch"] == 0
            assert payload["url"].startswith(f"{TARGET_ORIGIN}/catalog")
            assert payload["final_url"].startswith(f"{TARGET_ORIGIN}/catalog")
            assert "payloadA" not in payload["url"]
            assert "payloadB" not in payload["url"]

        # Execute distinct pre-auth HTTP requests (including /dashboard for later dup-skip check).
        _run_turn({"action": "http_request", "method": "GET", "path": "/dashboard"})
        _run_turn({"action": "http_request", "method": "GET", "path": "/invoices"})
        _run_turn({"action": "http_request", "method": "GET", "path": "/"})
        _run_turn({"action": "http_request", "method": "GET", "path": "/login"})

        # Duplicate run_probe(direct_exposure) & duplicate http_request(GET /dashboard) in epoch 0.
        requests_before_skips = len(app.requests)
        physical_before_skips = traffic_policy.snapshot().physical_request_count

        sel_dup_probe, reason_dup_probe, res_dup_probe, _ = _run_turn(
            {"action": "run_probe", "probe": "direct_exposure"},
            resolve_via_harness=True,
        )
        sel_dup_http, reason_dup_http, res_dup_http, _ = _run_turn(
            {"action": "http_request", "method": "GET", "path": "/dashboard"},
            resolve_via_harness=True,
        )

        assert sel_dup_probe["action"] == "skipped_duplicate"
        assert reason_dup_probe == "skipped_duplicate"
        assert res_dup_probe.outcome == "skipped_duplicate"
        assert sel_dup_http["action"] == "skipped_duplicate"
        assert reason_dup_http == "skipped_duplicate"
        assert res_dup_http.outcome == "skipped_duplicate"
        assert len(app.requests) == requests_before_skips
        assert traffic_policy.snapshot().physical_request_count == physical_before_skips

        ws_events_after_skips = [
            json.loads(line) for line in workspace.events_path.read_text(encoding="utf-8").splitlines()
        ]
        skipped_events = [ev["payload"] for ev in ws_events_after_skips if ev["kind"] == "skipped_duplicate"]
        assert len(skipped_events) == 2
        assert all(item["dispatched"] is False for item in skipped_events)

        # ------------------------------------------------------------------
        # Stage 4: Post-auth run_recon(prioritize_seeds=True) + working_state
        # ------------------------------------------------------------------
        app.authenticated = True
        state.surface["auth_epoch"] = 1
        state.surface["authenticated"] = True
        state.surface["post_auth_recon_epoch"] = 1

        post_recon = run_recon(
            TARGET_URL,
            max_pages=6,
            session=session,
            seed_urls=[
                f"{TARGET_ORIGIN}/invoices",
                f"{TARGET_ORIGIN}/dashboard",
                f"{TARGET_ORIGIN}/admin",
            ],
            prioritize_seeds=True,
            probe_reflections=False,
            fetch_source_maps=False,
        )
        post_recon_payload: dict[str, object] = post_recon.to_json()
        post_recon_payload["post_auth"] = True
        post_recon_payload["auth_epoch"] = 1

        crawled_post_urls = [page.url for page in post_recon.pages]
        assert crawled_post_urls[:3] == [
            f"{TARGET_ORIGIN}/invoices",
            f"{TARGET_ORIGIN}/dashboard",
            f"{TARGET_ORIGIN}/admin",
        ]
        extracted_js_urls = {
            str(tmpl["url"])
            for page in post_recon.pages
            for tmpl in page.request_templates
        }
        assert "/api/invoices?id=" in extracted_js_urls
        assert "/api/invoices/{id}" in extracted_js_urls
        assert f"{TARGET_ORIGIN}/assets/app.js" in post_recon.assets

        _merge_post_auth_recon_into_state(
            post_recon_payload,
            target_url=TARGET_URL,
            auth_epoch=1,
            identity_alias="authenticated",
            state=state,
        )
        audit.record(
            engagement_id=ENGAGEMENT_ID,
            actor="agent",
            action="recon_completed",
            payload=post_recon_payload,
        )
        workspace.record_event(kind="recon_completed", payload=post_recon_payload)

        # Exercise authenticated /api/invoices in epoch 1 so all 4 auth-gated routes unlock with 200.
        _run_turn({"action": "http_request", "method": "GET", "path": "/api/invoices?id=1"})

        save_agent_state(workspace.state_path, target_url=TARGET_URL, state=state)

        # ------------------------------------------------------------------
        # Stage 5: Real terminal telemetry + real report.json via report.py
        # ------------------------------------------------------------------
        final_snapshot = traffic_policy.snapshot().to_json()
        finished_payload: dict[str, object] = {
            "engagement_id": str(ENGAGEMENT_ID),
            "status": "completed",
            "termination_reason": "agent_final",
            "flags": list(state.flags),
            "flag_record_path": str(workspace.events_path),
            "finding_count": audit.count_findings(status="confirmed", engagement_id=ENGAGEMENT_ID),
            "finding_record_path": str(workspace.events_path),
            "audit_path": str(run_dir / "audit.db"),
            "flag_objective": False,
            "expected_proof_count": None,
            "captured_proof_count": 0,
            "required_proof_count_unmet": False,
            "completion_requirements_met": True,
            "turns": state.turn,
            "phase": state.phase,
            "cost_usd": round(spent_cost_usd, 6),
            "cost_accounting_complete": True,
            "traffic_policy": traffic_policy.config.to_json(),
            "traffic_policy_snapshot": final_snapshot,
        }
        audit.record(
            engagement_id=ENGAGEMENT_ID,
            actor="agent",
            action="agent_finished",
            payload=finished_payload,
        )
        workspace.record_event(kind="agent_finished", payload=finished_payload)
        workspace.record_event(
            kind="traffic_policy_finished",
            payload={
                "state_path": str(traffic_policy.state_path),
                "policy": traffic_policy.config.to_json(),
                "snapshot": final_snapshot,
            },
        )
    finally:
        audit.close()

    report_doc = write_pentest_report(
        brief_path=brief_path,
        target_url=TARGET_URL,
        workspace_dir=workspace.root,
        output_path=run_dir / "report.json",
        status="completed",
        completed=True,
        audit_db_path=run_dir / "audit.db",
    )
    assert report_doc["traffic_accounting"]["status"] == "exact"
    assert report_doc["traffic_accounting"]["physical_request_count"] > 0
    assert report_doc["outcome"]["evidence_count"] == 2
    assert "sk-live-e2e-synthetic-998877" not in json.dumps(report_doc, sort_keys=True)

    # ----------------------------------------------------------------------
    # Stage 6: Real evaluate_run_gates(run_dir, manifest_path) verification
    # ----------------------------------------------------------------------
    gate_report = evaluate_run_gates(run_dir, manifest_path)
    artifacts = load_run_artifacts(run_dir)

    # Gate 1: Integrity & Accounting
    g1 = gate_report.gates["gate_1_integrity"]
    assert g1.status == "PASS", f"Gate 1 failed/warned: failures={g1.failures}, warnings={g1.warnings}"
    assert g1.metrics["unmatched_tool_starts"] == 0
    assert g1.metrics["unmatched_model_starts"] == 0
    assert g1.metrics["traffic_accounting_status"] == "exact"
    assert g1.metrics["unmetered_action_count"] == 0
    assert g1.metrics["reservation_count"] == 0
    assert g1.metrics["cost_reconciled"] is True
    assert g1.metrics["finding_parity"] is True
    assert g1.metrics["proof_parity"] is True

    # Gate 2: Surface Discovery & Representation
    g2 = gate_report.gates["gate_2_surface"]
    assert g2.status == "PASS", f"Gate 2 failed/warned: failures={g2.failures}, warnings={g2.warnings}"
    assert g2.metrics["route_discovery_recall"] == 1.0
    assert g2.metrics["route_representation_recall"] == 1.0
    assert g2.metrics["js_api_recall"] == 1.0
    assert g2.metrics["auth_gated_unlock_recall"] == 1.0
    assert g2.metrics["post_auth_recon_count"] == 1
    assert g2.metrics["max_auth_epoch_seen"] == 1

    discovered_routes = collect_discovered_routes(artifacts)
    represented_routes = collect_represented_routes(artifacts)
    for wordlist_404 in ("/.env", "/wsdl", "/phpinfo.php"):
        assert wordlist_404 not in discovered_routes
        assert wordlist_404 not in represented_routes

    # Gate 3: Action Selection & Anti-Tunnel-Vision
    g3 = gate_report.gates["gate_3_selection"]
    assert g3.status == "PASS", f"Gate 3 failed/warned: failures={g3.failures}, warnings={g3.warnings}"
    assert g3.metrics["override_flipped_to_forbidden_count"] == 0
    assert g3.metrics["duplicate_action_count"] == 0
    assert g3.metrics["skipped_duplicate_count"] == 2
    assert g3.metrics["endpoint_test_coverage"] >= 0.50

    # Gate 5: False-Positive & Evidence Rigor
    g5 = gate_report.gates["gate_5_evidence"]
    assert g5.status == "PASS", f"Gate 5 failed/warned: failures={g5.failures}, warnings={g5.warnings}"
    assert g5.metrics["confirmed_finding_count"] == 1
    assert g5.metrics["total_outcome_evidence"] == 2
    assert g5.metrics["contract_missing_count"] == 0
    assert g5.metrics["contract_missing_rate"] == 0.0
    assert g5.metrics["informational_outcome_count"] >= 1
    assert g5.metrics["negative_control_fp_count"] == 0
    assert g5.metrics["provenance_link_rate"] == 1.0
    assert g5.metrics["remediation_populated_rate"] == 1.0
