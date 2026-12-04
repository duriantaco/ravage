from __future__ import annotations

import argparse
import json
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from ravage.agent_core.action_executor import ActionResult, execute_action, record_probe_result
from ravage.agent_core.agent_state import AgentState
from ravage.run_data.audit import AuditStore
from ravage.run_data.workspace import AgentWorkspace
from ravage.runtime import NoProcessToolRuntime, ToolRuntime
from ravage.traffic.policy import TrafficPolicyConfig, TrafficPolicyController


class _FakeAuth:
    identity = "analyst"

    def assert_traffic_policy(self, _policy: object) -> None:
        return None

    def redact_text(self, text: str) -> str:
        return text.replace("corp_tenant_alpha", "[REDACTED]")

    def redact(self, value: object) -> object:
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return {k: self.redact(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.redact(v) for v in value]
        return value


def _audit_payloads(audit: AuditStore, engagement_id: object, action: str) -> list[dict[str, object]]:
    rows = audit._conn.execute(  # noqa: SLF001
        "SELECT payload_json FROM audit_log WHERE engagement_id = ? AND action = ?",
        (str(engagement_id), action),
    ).fetchall()
    return [json.loads(str(row[0])) for row in rows]


def test_tool_http_request_emits_sanitized_top_level_fields_to_workspace_and_audit(
    tmp_path: Path,
) -> None:
    base = "http://127.0.0.1:8101"
    state = AgentState()
    state.surface["auth_epoch"] = 2

    def _stub_http(
        *,
        node_id: str,
        arguments: dict[str, object],
        action_id: str,
        source_informed: bool = False,
    ) -> SimpleNamespace:
        _ = (node_id, arguments, source_informed)
        envelope = {
            "action_id": action_id,
            "response": {
                "status": 200,
                "final_url": f"{base}/profile/corp_tenant_alpha?token=super_secret_12345",
                "headers": {"Content-Type": "text/html"},
                "body": "<html>ok</html>",
            },
        }
        evidence = json.dumps(envelope, sort_keys=True)
        return SimpleNamespace(
            result=ActionResult(
                ok=True,
                observation=evidence,
                evidence_observation=evidence,
                outcome="http_response_observed",
            ),
            observation_id="obs-http-1",
        )

    workspace = AgentWorkspace.open(tmp_path / "workspace")
    audit = AuditStore(tmp_path / "audit.db")
    engagement_id = uuid4()
    try:
        execute_action(
            {
                "action": "http_request",
                "method": "post",
                "path": "/account/corp_tenant_alpha?api_key=leak_me_not",
            },
            target_url=f"{base}/",
            runtime=NoProcessToolRuntime(),
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            repeat_count=1,
            max_observation_chars=4_000,
            max_transcript_chars=20_000,
            action_id="http-telemetry-1",
            authentication=_FakeAuth(),  # type: ignore[arg-type]
            http_executor=_stub_http,
        )
        audit_payloads = _audit_payloads(audit, engagement_id, "tool_http_request")
    finally:
        audit.close()

    ws_events = [json.loads(line) for line in workspace.events_path.read_text().splitlines()]
    http_ws = next(ev for ev in ws_events if ev["kind"] == "tool_http_request")
    assert len(audit_payloads) == 1

    for payload in (http_ws["payload"], audit_payloads[0]):
        assert payload["method"] == "POST"
        assert payload["status"] == 200
        assert payload["auth_epoch"] == 2
        assert payload["url"].startswith(f"{base}/account/[REDACTED]")
        assert "leak_me_not" not in payload["url"]
        assert "corp_tenant_alpha" not in payload["url"]
        assert payload["final_url"].startswith(f"{base}/profile/[REDACTED]")
        assert "super_secret_12345" not in payload["final_url"]
        assert "corp_tenant_alpha" not in payload["final_url"]


def test_tool_run_probe_emits_unconditional_deduped_capped_redacted_observed_routes(
    tmp_path: Path,
) -> None:
    base = "http://127.0.0.1:8102"
    requests: list[dict[str, object]] = [
        # Duplicate route with different query strings -> deduplicated to 1 entry
        {
            "method": "GET",
            "url": f"{base}/catalog?q=alpha&token=secret1",
            "final_url": f"{base}/catalog?q=alpha",
            "status": 200,
        },
        {
            "method": "get",
            "url": f"{base}/catalog?q=beta&token=secret2",
            "final_url": f"{base}/catalog",
            "status": 200,
        },
        # Authenticated secret in path -> redacted
        {
            "method": "POST",
            "url": f"{base}/users/corp_tenant_alpha/settings",
            "final_url": f"{base}/users/corp_tenant_alpha/done",
            "status": 302,
        },
        # dom_execution rendered request shape (no top-level url/status)
        {
            "input": "q",
            "method": "GET",
            "request_template": {"method": "GET", "url": f"{base}/search?q=payload"},
            "rendered": {
                "available": True,
                "url": f"{base}/search?q=payload",
                "final_url": f"{base}/search-results",
            },
        },
    ]
    # Add 150 distinct routes to verify cap at 120
    for idx in range(150):
        requests.append(
            {
                "method": "GET",
                "url": f"{base}/route-{idx}?secret=val{idx}",
                "final_url": f"{base}/route-{idx}",
                "status": 200,
            }
        )

    probe_text = json.dumps(
        {
            "ok": True,
            "probe": "surface_map",
            "summary": "mapped routes",
            "findings": [],
            "requests": requests,
            "errors": [],
        }
    )

    # Workspace has NO event_sink (show_agent_actions is False!)
    workspace = AgentWorkspace.open(tmp_path / "workspace")
    assert workspace.event_sink is None
    audit = AuditStore(tmp_path / "audit.db")
    engagement_id = uuid4()
    state = AgentState()
    state.surface["auth_epoch"] = 3
    try:
        record_probe_result(
            probe_text,
            ok=True,
            kind="tool_run_probe",
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            proof_recognition_enabled=False,
            action_id="probe-routes-1",
            repeat_count=1,
            timed_out=False,
            max_observation_chars=4_000,
            max_transcript_chars=20_000,
            authentication=_FakeAuth(),  # type: ignore[arg-type]
        )
        audit_payloads = _audit_payloads(audit, engagement_id, "tool_run_probe")
    finally:
        audit.close()

    ws_events = [json.loads(line) for line in workspace.events_path.read_text().splitlines()]
    probe_ws = next(ev for ev in ws_events if ev["kind"] == "tool_run_probe")
    assert len(audit_payloads) == 1

    for payload in (probe_ws["payload"], audit_payloads[0]):
        assert payload["auth_epoch"] == 3
        observed = payload["observed_routes"]
        assert isinstance(observed, list)
        assert len(observed) == 120
        assert observed[0] == {
            "method": "GET",
            "path": "/catalog",
            "final_path": "/catalog",
            "status": 200,
        }
        assert observed[1] == {
            "method": "POST",
            "path": "/users/[REDACTED]/settings",
            "final_path": "/users/[REDACTED]/done",
            "status": 302,
        }
        assert observed[2] == {
            "method": "GET",
            "path": "/search",
            "final_path": "/search-results",
            "status": None,
        }
        serialized = json.dumps(observed)
        assert "corp_tenant_alpha" not in serialized
        assert "secret1" not in serialized


def test_dom_execution_does_not_double_charge_proxy_unmetered_or_charge_preflight_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    controller = TrafficPolicyController.open(
        tmp_path / "traffic.json",
        target_url="https://127.0.0.1/",
        config=TrafficPolicyConfig(),
    )

    def fake_run_proxy_already_recorded(*_args: object, **_kwargs: object) -> argparse.Namespace:
        # Simulate _BrowserTrafficMeteringProxy recording the CONNECT tunnel itself.
        controller.record_unmetered_action()
        return argparse.Namespace(
            returncode=0,
            stdout=json.dumps(
                {
                    "status": "ok",
                    "ok": True,
                    "text": json.dumps(
                        {
                            "probe": "dom_execution",
                            "ok": True,
                            "summary": "rendered over HTTPS",
                            "findings": [],
                            "requests": [
                                {
                                    "input": "q",
                                    "method": "GET",
                                    "rendered": {
                                        "available": True,
                                        "url": "https://127.0.0.1/?q=1",
                                        "traffic_metered": True,
                                        "metered_request_count": 0,
                                        "browser_launched": True,
                                        "http_request_count_status": "lower_bound",
                                    },
                                }
                            ],
                            "errors": [],
                            "http_request_count": 0,
                            "http_request_count_status": "lower_bound",
                        }
                    ),
                }
            ),
            stderr="",
        )

    monkeypatch.setattr("ravage.agent_core.action_executor.subprocess.run", fake_run_proxy_already_recorded)
    audit = AuditStore(tmp_path / "audit.db")
    try:
        execute_action(
            {"action": "run_probe", "probe": "dom_execution"},
            target_url="https://127.0.0.1/",
            runtime=ToolRuntime(),
            state=AgentState(),
            workspace=AgentWorkspace.open(tmp_path / "workspace"),
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=1,
            max_observation_chars=10_000,
            max_transcript_chars=80_000,
            traffic_policy=controller,
        )
        # Must stay 1 (recorded by proxy), NOT double-charged to 2!
        assert controller.snapshot().unmetered_action_count == 1

        # Non-metered external probe failing pre-flight must NOT be charged unmetered_action_count.
        controller2 = TrafficPolicyController.open(
            tmp_path / "traffic2.json",
            target_url="http://127.0.0.1/",
            config=TrafficPolicyConfig(),
        )
        monkeypatch.setattr(
            "ravage.agent_core.action_executor.probe_requires_external_process",
            lambda name: name == "other_external_probe",
        )
        monkeypatch.setattr(
            "ravage.agent_core.action_executor.subprocess.run",
            lambda *_a, **_kw: argparse.Namespace(
                returncode=0,
                stdout=json.dumps({"status": "error", "error": "binary missing"}),
                stderr="",
            ),
        )
        execute_action(
            {"action": "run_probe", "probe": "other_external_probe"},
            target_url="http://127.0.0.1/",
            runtime=ToolRuntime(),
            state=AgentState(),
            workspace=AgentWorkspace.open(tmp_path / "workspace2"),
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=1,
            max_observation_chars=10_000,
            max_transcript_chars=80_000,
            traffic_policy=controller2,
        )
        assert controller2.snapshot().unmetered_action_count == 0
        assert controller2.snapshot().accounting_status == "exact"

        # no_destructive_actions=True still blocks dom_execution pre-flight!
        restricted = TrafficPolicyController.open(
            tmp_path / "traffic3.json",
            target_url="http://127.0.0.1/",
            config=TrafficPolicyConfig(no_destructive_actions=True),
        )
        monkeypatch.setattr(
            "ravage.agent_core.action_executor.subprocess.run",
            lambda *_a, **_kw: pytest.fail("dom_execution must be blocked when no_destructive_actions=True"),
        )
        blocked = execute_action(
            {"action": "run_probe", "probe": "dom_execution"},
            target_url="http://127.0.0.1/",
            runtime=ToolRuntime(),
            state=AgentState(),
            workspace=AgentWorkspace.open(tmp_path / "workspace3"),
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=1,
            max_observation_chars=10_000,
            max_transcript_chars=80_000,
            traffic_policy=restricted,
        )
        assert blocked.outcome == "blocked"
        assert restricted.snapshot().blocked_count == 1
    finally:
        audit.close()


def test_peer_review_fixes_hmac_digest_http_step_auth_epoch_and_unmetered_preflight(
    tmp_path: Path,
) -> None:
    import hashlib

    from ravage.agent_core.action_executor import (
        _auth_credential_digest,
        _dom_execution_had_unmetered_browser_launch,
    )
    from ravage.web_core.http_probe import ProbeResponse

    # 1. Credential digest uses an ephemeral per-process HMAC, NOT unsalted SHA-256.
    unsalted = hashlib.sha256(b"auth-cred:cookie:sid=weak123").hexdigest()[:24]
    digest = _auth_credential_digest("cookie", "sid=weak123")
    assert len(digest) == 24
    assert digest != unsalted
    assert digest == _auth_credential_digest("cookie", "sid=weak123")

    # 2. Unmetered redirect preflight (available=True, traffic_metered=False, browser_launched=False)
    #    is honestly flagged as unmetered.
    preflight_probe_text = json.dumps(
        {
            "probe": "dom_execution",
            "http_request_count_status": "lower_bound",
            "requests": [
                {
                    "input": "q",
                    "method": "GET",
                    "rendered": {
                        "available": True,
                        "traffic_metered": False,
                        "browser_launched": False,
                        "http_request_count_status": "lower_bound",
                        "error": "redirect target outside scope",
                    },
                }
            ],
        }
    )
    assert _dom_execution_had_unmetered_browser_launch(preflight_probe_text) is True

    # 3. http_step emitted during validate_poc includes top-level auth_epoch.
    base = "http://127.0.0.1:8103"
    state = AgentState()
    state.surface["auth_epoch"] = 4

    class _StepExecutor:
        def request(
            self,
            method: str,
            url: str,
            **_kw: object,
        ) -> ProbeResponse:
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                headers={"Content-Type": "text/plain"},
                body="ok",
            )

    workspace = AgentWorkspace.open(tmp_path / "workspace-step")
    audit = AuditStore(tmp_path / "audit-step.db")
    try:
        execute_action(
            {
                "action": "validate_poc",
                "steps": [{"method": "GET", "path": "/health", "expect_status": 200}],
            },
            target_url=f"{base}/",
            runtime=NoProcessToolRuntime(),
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=1,
            max_observation_chars=4_000,
            max_transcript_chars=20_000,
            action_id="poc-step-epoch",
            http_executor=_StepExecutor(),  # type: ignore[arg-type]
        )
    finally:
        audit.close()

    ws_events = [json.loads(line) for line in workspace.events_path.read_text().splitlines()]
    http_step = next(ev for ev in ws_events if ev["kind"] == "http_step")
    assert http_step["payload"]["auth_epoch"] == 4
