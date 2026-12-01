from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from ravage.agent_core.action_executor import (
    ActionResult,
    _compact_probe_result_text,
    execute_action,
    record_probe_result,
)
from ravage.agent_core.agent_state import AgentState
from ravage.agent_core.attack_surface import merge_surface_state, surface_from_recon
from ravage.agent_core.surface_graph import SurfaceGraphState
from ravage.agent_core.surface_graph_ingest import ingest_recon_surface, project_surface_graph
from ravage.run_data.audit import AuditStore
from ravage.run_data.workspace import AgentWorkspace
from ravage.runtime import NoProcessToolRuntime
from ravage.web_core.http_probe import ProbeResponse, ProbeSession
from ravage.web_core.recon import run_recon


class _AuthAwareStubSession(ProbeSession):
    """Sandbox-safe in-process ProbeSession stub modeling auth-gated pages and JS assets."""

    def __init__(
        self,
        target_url: str,
        *,
        authenticated_cookie: str = "",
        required_admin_bearer: str = "",
    ) -> None:
        super().__init__(target_url)
        self.base = target_url.rstrip("/")
        self.cookie_jar: dict[str, str] = {}
        self.authenticated_cookie = authenticated_cookie
        self.required_admin_bearer = required_admin_bearer
        self.requested_urls: list[str] = []

    def fork(self, **kwargs: object) -> _AuthAwareStubSession:
        _ = kwargs
        return self

    def _has_user_session(self, headers: Mapping[str, str] | None) -> bool:
        if self.cookie_jar.get("sid") == self.authenticated_cookie and self.authenticated_cookie:
            return True
        merged = {**self.default_headers, **(headers or {})}
        cookie_hdr = next(
            (v for k, v in merged.items() if k.casefold() == "cookie"),
            "",
        )
        return bool(self.authenticated_cookie and f"sid={self.authenticated_cookie}" in cookie_hdr)

    def _has_admin_bearer(self, headers: Mapping[str, str] | None) -> bool:
        if not self.required_admin_bearer:
            return False
        merged = {**self.default_headers, **(headers or {})}
        auth_hdr = next(
            (v for k, v in merged.items() if k.casefold() == "authorization"),
            "",
        )
        return auth_hdr == f"Bearer {self.required_admin_bearer}"

    def request(  # type: ignore[override]
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        **_kwargs: object,
    ) -> ProbeResponse:
        self.requested_urls.append(url)
        self._physical_request_counter.increment()
        authed = self._has_user_session(headers)
        is_admin = self._has_admin_bearer(headers)

        if url == f"{self.base}/":
            nav = (
                "<a href='/portal'>Portal</a>"
                "<a href='/billing'>Billing</a>"
                "<a href='/ops'>Ops</a>"
                "<a href='/login'>Login</a>"
            )
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                headers={"Content-Type": "text/html; charset=utf-8"},
                body=f"<html><body><nav>{nav}</nav></body></html>",
            )
        if url == f"{self.base}/login":
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                headers={"Content-Type": "text/html; charset=utf-8"},
                body=(
                    "<html><body><form method='post' action='/login'>"
                    "<input name='username'><input name='password' type='password'>"
                    "</form></body></html>"
                ),
            )
        if url == f"{self.base}/portal":
            if not authed:
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=302,
                    final_url=url,
                    elapsed_ms=1,
                    headers={"Location": "/login", "Content-Type": "text/html"},
                    body="",
                )
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                headers={"Content-Type": "text/html; charset=utf-8"},
                body="<html><body><h1>Portal</h1><a href='/billing'>Billing</a></body></html>",
            )
        if url == f"{self.base}/billing":
            if not authed:
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=302,
                    final_url=url,
                    elapsed_ms=1,
                    headers={"Location": "/login", "Content-Type": "text/html"},
                    body="",
                )
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                headers={"Content-Type": "text/html; charset=utf-8"},
                body=(
                    "<html><body><h1>Billing</h1>"
                    "<a href='/api/records?id=101'>Record 101</a>"
                    "<script src='/assets/bundle.js'></script>"
                    "</body></html>"
                ),
            )
        if url == f"{self.base}/assets/bundle.js":
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                headers={"Content-Type": "text/javascript; charset=utf-8"},
                body=(
                    "window.PORTAL_CFG = {\n"
                    "  apiBase: '/api',\n"
                    "  recordHint: '/api/records?id=102',\n"
                    "  debugRoute: '/debug/status'\n"
                    "};\n"
                ),
            )
        if url == f"{self.base}/ops":
            if not is_admin:
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=403,
                    final_url=url,
                    elapsed_ms=1,
                    headers={"Content-Type": "text/html; charset=utf-8"},
                    body="<html><body>Forbidden</body></html>",
                )
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                headers={"Content-Type": "text/html; charset=utf-8"},
                body=(
                    "<html><body><h1>Ops</h1>"
                    "<form method='get' action='/ops/preview'><input name='target'></form>"
                    "<script src='/assets/ops.js'></script>"
                    "</body></html>"
                ),
            )
        if url == f"{self.base}/assets/ops.js":
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                headers={"Content-Type": "text/javascript; charset=utf-8"},
                body="fetch('/api/ops/jobs', { method: 'GET' });",
            )
        return ProbeResponse(
            method=method,
            url=url,
            status=404,
            final_url=url,
            elapsed_ms=1,
            headers={"Content-Type": "text/plain"},
            body="not found",
        )


class _StubStatefulHttpExecutor:
    """In-memory http_executor stub providing cookie-bearing session_for_native_probe."""

    def __init__(self, state: AgentState, session: _AuthAwareStubSession) -> None:
        self.state = state
        self.session = session

    def session_for_native_probe(
        self,
        *,
        timeout_seconds: int = 8,
        wall_timeout_seconds: int | None = None,
    ) -> ProbeSession:
        _ = (timeout_seconds, wall_timeout_seconds)
        return self.session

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
        path = str(arguments.get("path") or arguments.get("url") or "/")
        headers = arguments.get("headers") if isinstance(arguments.get("headers"), Mapping) else {}
        base = self.session.base

        if method == "POST" and path == "/login":
            form = arguments.get("form") if isinstance(arguments.get("form"), Mapping) else {}
            if form.get("username") == "user" and form.get("password") == "valid":
                self.session.cookie_jar["sid"] = self.session.authenticated_cookie
                current_epoch = int(self.state.surface.get("http_state_epoch") or 0)
                self.state.surface["http_state_epoch"] = current_epoch + 1
                envelope = {
                    "action_id": action_id,
                    "response": {
                        "status": 200,
                        "final_url": f"{base}/portal",
                        "headers": {
                            "Content-Type": "text/html; charset=utf-8",
                            "Set-Cookie": f"sid={self.session.authenticated_cookie}; HttpOnly; Path=/",
                        },
                        "body": "<html><body><h1>Portal</h1><a href='/billing'>Billing</a></body></html>",
                    },
                }
            else:
                envelope = {
                    "action_id": action_id,
                    "response": {
                        "status": 401,
                        "final_url": f"{base}/login",
                        "headers": {"Content-Type": "text/html; charset=utf-8"},
                        "body": "<html><body>Invalid credentials</body></html>",
                    },
                }
        elif method == "GET" and path == "/logout":
            self.session.cookie_jar.clear()
            envelope = {
                "action_id": action_id,
                "response": {
                    "status": 302,
                    "final_url": f"{base}/",
                    "headers": {
                        "Location": "/",
                        "Set-Cookie": "sid=deleted; Max-Age=0; Path=/",
                    },
                    "body": "",
                },
            }
        else:
            resp = self.session.request(
                method,
                f"{base}{path}" if path.startswith("/") else path,
                headers={str(k): str(v) for k, v in headers.items()},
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
        ok = envelope["response"]["status"] is not None and envelope["response"]["status"] < 500
        return SimpleNamespace(
            result=ActionResult(
                ok=ok,
                observation=evidence,
                evidence_observation=evidence,
                outcome="http_response_observed",
            ),
            observation_id=f"obs-{action_id}",
        )


def _seed_initial_unauthenticated_state(base: str, session: _AuthAwareStubSession) -> AgentState:
    recon = run_recon(f"{base}/", max_pages=10, session=session, probe_reflections=False)
    recon_payload = recon.to_json()
    state = AgentState(surface_graph=SurfaceGraphState.for_target(f"{base}/"))
    surface = surface_from_recon(
        target_url=f"{base}/",
        description="Generic customer portal",
        recon_payload=recon_payload,
    )
    ingest_recon_surface(state.surface_graph, recon_payload, identity_alias="anonymous")
    surface = project_surface_graph(state.surface_graph, surface)
    merge_surface_state(state, surface)
    state.surface["scope_in_scope"] = [f"{base}/"]
    state.surface["scope_out_of_scope"] = []
    return state


def test_post_auth_recon_triggers_on_login_and_role_upgrade_without_duplicates(
    tmp_path: Path,
) -> None:
    base = "http://127.0.0.1:8091"
    session = _AuthAwareStubSession(
        f"{base}/",
        authenticated_cookie="sess-user-01",
        required_admin_bearer="admin-jwt-token-secret",
    )
    state = _seed_initial_unauthenticated_state(base, session)

    # Before login, auth-gated /billing redirected to /login so bundle.js & JS APIs are unseen.
    initial_urls = {str(item["url"]) for item in state.surface.get("endpoints", [])}
    assert f"{base}/assets/bundle.js" not in initial_urls
    assert f"{base}/api/records?id=102" not in initial_urls
    assert f"{base}/debug/status" not in initial_urls

    executor = _StubStatefulHttpExecutor(state, session)
    workspace = AgentWorkspace.open(tmp_path / "workspace")
    audit = AuditStore(tmp_path / "audit.db")
    engagement_id = uuid4()
    try:
        # 1. Failed login (401) must NOT advance auth_epoch or run post-auth recon.
        execute_action(
            {
                "action": "http_request",
                "method": "POST",
                "path": "/login",
                "form": {"username": "user", "password": "wrong"},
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
            action_id="login-fail",
            http_executor=executor,
        )
        assert state.surface.get("auth_epoch") is None
        assert state.surface.get("authenticated") is not True

        # 2. Successful login acquires session cookie -> triggers bounded post-auth recon sweep!
        execute_action(
            {
                "action": "http_request",
                "method": "POST",
                "path": "/login",
                "form": {"username": "user", "password": "valid"},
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
            action_id="login-ok",
            http_executor=executor,
        )

        assert state.surface["auth_epoch"] == 1
        assert state.surface["authenticated"] is True
        assert state.surface["post_auth_recon_epoch"] == 1

        post_urls = {str(item["url"]) for item in state.surface.get("endpoints", [])}
        assert f"{base}/assets/bundle.js" in post_urls
        assert f"{base}/api/records?id=102" in post_urls
        assert f"{base}/debug/status" in post_urls
        assert f"{base}/assets/bundle.js" in state.surface.get("assets", [])

        # 3. Normal authenticated GET in the same epoch does NOT re-run post-auth recon.
        events_before = [
            json.loads(line) for line in workspace.events_path.read_text().splitlines()
        ]
        recon_count_after_login = sum(
            1 for ev in events_before if ev["kind"] == "recon_completed"
        )
        assert recon_count_after_login == 1

        execute_action(
            {"action": "http_request", "method": "GET", "path": "/portal"},
            target_url=f"{base}/",
            runtime=NoProcessToolRuntime(),
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            repeat_count=1,
            max_observation_chars=4_000,
            max_transcript_chars=20_000,
            action_id="portal-again",
            http_executor=executor,
        )
        events_mid = [
            json.loads(line) for line in workspace.events_path.read_text().splitlines()
        ]
        assert sum(1 for ev in events_mid if ev["kind"] == "recon_completed") == 1

        # 4. Unlocking a previously 403-gated route (/ops) via Bearer token advances auth_epoch
        #    and triggers a second bounded post-auth recon sweep discovering /ops/preview & /assets/ops.js.
        execute_action(
            {
                "action": "http_request",
                "method": "GET",
                "path": "/ops",
                "headers": {"Authorization": "Bearer admin-jwt-token-secret"},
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
            action_id="ops-unlock",
            http_executor=executor,
        )

        assert state.surface["auth_epoch"] == 2
        assert state.surface["post_auth_recon_epoch"] == 2
        upgraded_urls = {str(item["url"]) for item in state.surface.get("endpoints", [])}
        assert f"{base}/assets/ops.js" in upgraded_urls
        assert f"{base}/api/ops/jobs" in upgraded_urls
        assert f"{base}/ops/preview" in upgraded_urls
        # Secret token must never be persisted into state.surface!
        assert "admin-jwt-token-secret" not in json.dumps(state.surface)

        # 5. Logout clearing cookies must NOT advance auth_epoch or run post-auth recon.
        execute_action(
            {"action": "http_request", "method": "GET", "path": "/logout"},
            target_url=f"{base}/",
            runtime=NoProcessToolRuntime(),
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            repeat_count=1,
            max_observation_chars=4_000,
            max_transcript_chars=20_000,
            action_id="logout-clear",
            http_executor=executor,
        )
        assert state.surface["auth_epoch"] == 2
    finally:
        audit.close()

    events_final = [json.loads(line) for line in workspace.events_path.read_text().splitlines()]
    recon_events = [ev for ev in events_final if ev["kind"] == "recon_completed"]
    assert len(recon_events) == 2
    assert recon_events[0]["payload"]["post_auth"] is True
    assert recon_events[0]["payload"]["auth_epoch"] == 1
    assert recon_events[1]["payload"]["auth_epoch"] == 2


def test_failed_401_probe_auth_workflow_signal_never_triggers_post_auth_recon(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = "http://127.0.0.1:8092"
    session = _AuthAwareStubSession(f"{base}/", authenticated_cookie="sess-user-02")
    state = _seed_initial_unauthenticated_state(base, session)

    fake_probe_text = json.dumps(
        {
            "ok": True,
            "probe": "stateful_session",
            "summary": "submitted 1 auth-like form(s), findings=1",
            "findings": [
                {
                    "type": "auth_workflow_completed_signal",
                    "status": 401,
                    "final_url": f"{base}/login",
                    "markers": ["dashboard"],
                    "proofs": [],
                }
            ],
            "requests": [
                {
                    "method": "POST",
                    "url": f"{base}/login",
                    "final_url": f"{base}/login",
                    "status": 401,
                    "headers": {"content-type": "text/html"},
                    "body_len": 1200,
                    "body_sha_hint": "abc123",
                    "body_snippet": "<html>Invalid username or password</html>",
                }
            ],
            "errors": [],
        }
    )

    class _FakeCompleted:
        def __init__(self, stdout: str) -> None:
            self.stdout = stdout
            self.stderr = ""
            self.returncode = 0

    monkeypatch.setattr(
        "ravage.agent_core.action_executor.subprocess.run",
        lambda *_a, **_kw: _FakeCompleted(
            json.dumps({"status": "ok", "ok": True, "text": fake_probe_text})
        ),
    )

    workspace = AgentWorkspace.open(tmp_path / "workspace")
    audit = AuditStore(tmp_path / "audit.db")
    try:
        execute_action(
            {"action": "run_probe", "probe": "stateful_session"},
            target_url=f"{base}/",
            runtime=NoProcessToolRuntime(),
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=1,
            max_observation_chars=4_000,
            max_transcript_chars=80_000,
            action_id="probe-401",
        )
    finally:
        audit.close()

    assert state.surface.get("auth_epoch") is None
    assert state.surface.get("authenticated") is not True
    events = [json.loads(line) for line in workspace.events_path.read_text().splitlines()]
    assert not any(ev["kind"] == "recon_completed" for ev in events)


def test_oversized_verbose_probe_payload_compacts_under_80kb_preserving_findings_and_evidence(
    tmp_path: Path,
) -> None:
    base = "http://127.0.0.1:8093"
    repeated_html = "<!doctype html><html><head><style>" + (".btn{color:#111;}" * 35) + "</style></head><body>Login</body></html>"
    requests = [
        {
            "method": "POST",
            "url": f"{base}/login",
            "final_url": f"{base}/login",
            "status": 401,
            "elapsed_ms": 3,
            "headers": {"content-type": "text/html; charset=utf-8", "server": "nginx/1.27"},
            "body_len": len(repeated_html),
            "body_sha_hint": "f3e8029a2a02595f",
            "body_snippet": repeated_html,
            "probe_kind": "auth_form_submit",
            "payload": f"candidate_{idx}",
            "truncated": False,
            "error": "",
        }
        for idx in range(180)
    ]
    # Add a distinct finding-bearing request that MUST be retained.
    finding_url = f"{base}/search?q=%27+OR+1%3D1--"
    requests.append(
        {
            "method": "GET",
            "url": finding_url,
            "final_url": finding_url,
            "status": 500,
            "elapsed_ms": 8,
            "headers": {"content-type": "text/html"},
            "body_len": 250,
            "body_sha_hint": "9999aaaa0000bbbb",
            "body_snippet": "OperationalError: unrecognized token near quote",
            "probe_kind": "syntax_error",
            "payload": "' OR 1=1--",
            "truncated": False,
            "error": "",
        }
    )

    finding_obj = {
        "type": "sqli_error_differential",
        "url": finding_url,
        "payload": "' OR 1=1--",
        "true_replay": {
            "method": "GET",
            "url": finding_url,
            "payload_field": "q",
        },
        "proofs": ["flag{compaction_keeps_findings_7741}"],
    }
    raw_probe = json.dumps(
        {
            "ok": True,
            "probe": "sqli_differential",
            "summary": "tested 20 SQL-shaped target(s), requests=181, findings=1",
            "http_request_count": 181,
            "http_request_count_status": "exact",
            "findings": [finding_obj],
            "requests": requests,
            "errors": [],
        },
        indent=2,
        sort_keys=True,
    )
    assert len(raw_probe) > 120_000

    compacted = _compact_probe_result_text(raw_probe, max_chars=80_000)
    assert len(compacted) <= 80_000
    parsed = json.loads(compacted)
    assert parsed.get("truncated") is not True
    assert parsed["ok"] is True
    assert parsed["probe"] == "sqli_differential"
    assert parsed["http_request_count"] == 181
    assert parsed["findings"] == [finding_obj]
    assert parsed["requests_compacted"]["total"] == 181
    assert parsed["requests_compacted"]["kept"] < 181
    assert any(req.get("url") == finding_url for req in parsed["requests"])

    # End-to-end through record_probe_result -> artifact file is valid, non-truncated JSON!
    workspace = AgentWorkspace.open(tmp_path / "workspace")
    audit = AuditStore(tmp_path / "audit.db")
    state = AgentState(surface_graph=SurfaceGraphState.for_target(f"{base}/"))
    try:
        action_result = record_probe_result(
            raw_probe,
            ok=True,
            kind="tool_run_probe",
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=uuid4(),
            proof_recognition_enabled=True,
            action_id="compact-probe",
            repeat_count=1,
            timed_out=False,
            max_observation_chars=10_000,
            max_transcript_chars=80_000,
        )
    finally:
        audit.close()

    assert action_result.flag == "flag{compaction_keeps_findings_7741}"
    events = [json.loads(line) for line in workspace.events_path.read_text().splitlines()]
    probe_event = next(ev for ev in events if ev["kind"] == "tool_run_probe")
    recorded_result = probe_event["payload"]["result"]
    if isinstance(recorded_result, dict) and "artifact_path" in recorded_result:
        stored_text = Path(recorded_result["artifact_path"]).read_text(encoding="utf-8")
    else:
        stored_text = str(recorded_result)
    assert len(stored_text) <= 80_000
    stored_json = json.loads(stored_text)
    assert stored_json.get("truncated") is not True
    assert stored_json["findings"] == [finding_obj]
    assert stored_json["http_request_count"] == 181


def test_anonymous_csrf_cookie_and_200_failed_login_do_not_mark_authenticated(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = "http://127.0.0.1:8094"
    session = _AuthAwareStubSession(f"{base}/", authenticated_cookie="sess-real")
    state = _seed_initial_unauthenticated_state(base, session)
    workspace = AgentWorkspace.open(tmp_path / "workspace")
    audit = AuditStore(tmp_path / "audit.db")
    engagement_id = uuid4()

    responses = [
        # 1. GET / sets a CSRF cookie and anonymous tracking cookie -> NOT authenticated!
        {
            "action_id": "get-csrf",
            "response": {
                "status": 200,
                "final_url": f"{base}/",
                "headers": {
                    "Content-Type": "text/html",
                    "Set-Cookie": ["csrftoken=tok123; Path=/", "_ga=GA1.2.123; Path=/"],
                },
                "body": "<html><body>Welcome</body></html>",
            },
        },
        # 2. GET /login sets an anonymous session cookie -> NOT authenticated!
        {
            "action_id": "get-login",
            "response": {
                "status": 200,
                "final_url": f"{base}/login",
                "headers": {
                    "Content-Type": "text/html",
                    "Set-Cookie": "sid=anon-prelogin; HttpOnly; Path=/",
                },
                "body": "<html><form method='post' action='/login'><input name='username'><input name='password' type='password'></form></html>",
            },
        },
        # 3. Failed POST /login returning 200 on /login with failure text and rotated cookie -> NOT authenticated!
        {
            "action_id": "post-login-200-fail",
            "response": {
                "status": 200,
                "final_url": f"{base}/login",
                "headers": {
                    "Content-Type": "text/html",
                    "Set-Cookie": "sid=anon-rotated; HttpOnly; Path=/",
                },
                "body": "<html><body>Invalid username or password</body></html>",
            },
        },
    ]

    def _stub_http(**_kwargs: object) -> SimpleNamespace:
        envelope = responses.pop(0)
        state.surface["http_state_epoch"] = int(state.surface.get("http_state_epoch") or 0) + 1
        evidence = json.dumps(envelope, sort_keys=True)
        return SimpleNamespace(
            result=ActionResult(
                ok=True,
                observation=evidence,
                evidence_observation=evidence,
                outcome="http_response_observed",
            ),
            observation_id=str(envelope["action_id"]),
        )

    try:
        for action in (
            {"action": "http_request", "method": "GET", "path": "/"},
            {"action": "http_request", "method": "GET", "path": "/login"},
            {
                "action": "http_request",
                "method": "POST",
                "path": "/login",
                "form": {"username": "user", "password": "wrong"},
            },
        ):
            execute_action(
                action,
                target_url=f"{base}/",
                runtime=NoProcessToolRuntime(),
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                repeat_count=1,
                max_observation_chars=4_000,
                max_transcript_chars=20_000,
                action_id="no-auth",
                http_executor=_stub_http,
            )
            assert state.surface.get("authenticated") is not True
            assert state.surface.get("auth_epoch") is None

        # 4. Probe GET / setting CSRF/anonymous cookie must also NOT set authenticated=True!
        fake_probe_text = json.dumps(
            {
                "ok": True,
                "probe": "surface_map",
                "summary": "mapped 1 page",
                "findings": [],
                "requests": [
                    {
                        "method": "GET",
                        "url": f"{base}/",
                        "final_url": f"{base}/",
                        "status": 200,
                        "headers": {"Set-Cookie": "csrftoken=xyz; Path=/"},
                        "body_snippet": "<html><body>Home</body></html>",
                    }
                ],
                "errors": [],
            }
        )

        class _FakeCompleted:
            stdout = json.dumps({"status": "ok", "ok": True, "text": fake_probe_text})
            stderr = ""
            returncode = 0

        monkeypatch.setattr(
            "ravage.agent_core.action_executor.subprocess.run",
            lambda *_a, **_kw: _FakeCompleted(),
        )
        execute_action(
            {"action": "run_probe", "probe": "surface_map"},
            target_url=f"{base}/",
            runtime=NoProcessToolRuntime(),
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            repeat_count=1,
            max_observation_chars=4_000,
            max_transcript_chars=80_000,
            action_id="probe-csrf",
        )
        assert state.surface.get("authenticated") is not True
        assert state.surface.get("auth_epoch") is None
    finally:
        audit.close()


def test_continue_after_proof_triggers_post_auth_recon_even_when_stop_is_true(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = "http://127.0.0.1:8095"
    session = _AuthAwareStubSession(f"{base}/", authenticated_cookie="sess-proof-01")
    state = _seed_initial_unauthenticated_state(base, session)
    state.surface["continue_after_proof"] = True

    class _ProofLoginExecutor(_StubStatefulHttpExecutor):
        def __call__(
            self,
            *,
            node_id: str,
            arguments: dict[str, object],
            action_id: str,
            source_informed: bool = False,
        ) -> SimpleNamespace:
            self.session.cookie_jar["sid"] = self.session.authenticated_cookie
            self.state.surface["http_state_epoch"] = int(self.state.surface.get("http_state_epoch") or 0) + 1
            envelope = {
                "action_id": action_id,
                "response": {
                    "status": 200,
                    "final_url": f"{base}/portal",
                    "headers": {
                        "Content-Type": "text/html; charset=utf-8",
                        "Set-Cookie": f"sid={self.session.authenticated_cookie}; HttpOnly; Path=/",
                    },
                    "body": "<html><body>flag{login_proof_9991}<a href='/billing'>Billing</a></body></html>",
                },
            }
            evidence = json.dumps(envelope, sort_keys=True)
            return SimpleNamespace(
                result=ActionResult(
                    ok=True,
                    observation=evidence,
                    evidence_observation=evidence,
                    outcome="http_response_observed",
                    flag="flag{login_proof_9991}",
                ),
                observation_id=f"obs-{action_id}",
            )

    workspace = AgentWorkspace.open(tmp_path / "workspace")
    audit = AuditStore(tmp_path / "audit.db")
    try:
        res = execute_action(
            {
                "action": "http_request",
                "method": "POST",
                "path": "/login",
                "form": {"username": "user", "password": "valid"},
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
            proof_recognition_enabled=True,
            action_id="login-with-proof",
            http_executor=_ProofLoginExecutor(state, session),
        )
        assert res.stop is True
        assert res.flag == "flag{login_proof_9991}"
        assert state.surface["auth_epoch"] == 1
        assert state.surface["post_auth_recon_epoch"] == 1
        post_urls = {str(item["url"]) for item in state.surface.get("endpoints", [])}
        assert f"{base}/assets/bundle.js" in post_urls

        # Probe auth transition with continue_after_proof=True also runs even if proof sets stop=True
        state2 = _seed_initial_unauthenticated_state(base, _AuthAwareStubSession(f"{base}/"))
        state2.surface["continue_after_proof"] = True
        fake_probe_text = json.dumps(
            {
                "ok": True,
                "probe": "default_credentials",
                "summary": "valid credentials found",
                "findings": [
                    {
                        "type": "default_credentials_valid",
                        "status": 200,
                        "final_url": f"{base}/portal",
                        "proofs": ["flag{probe_login_proof_8821}"],
                    }
                ],
                "requests": [
                    {
                        "method": "POST",
                        "url": f"{base}/login",
                        "final_url": f"{base}/portal",
                        "status": 200,
                        "headers": {
                            "Content-Type": "application/json",
                            "Authorization": "Bearer probe_ephemeral_jwt_secret_xyz",
                        },
                        "body_snippet": json.dumps({"ok": True, "proof": "flag{probe_login_proof_8821}"}),
                    }
                ],
                "errors": [],
            }
        )
        monkeypatch.setattr(
            "ravage.agent_core.action_executor.subprocess.run",
            lambda *_a, **_kw: SimpleNamespace(
                stdout=json.dumps({"status": "ok", "ok": True, "text": fake_probe_text}),
                stderr="",
                returncode=0,
            ),
        )
        captured_recon: list[dict[str, object]] = []

        def fake_run_recon(*args: object, **kwargs: object) -> SimpleNamespace:
            sess = kwargs.get("session")
            captured_recon.append(
                {
                    "prioritize_seeds": kwargs.get("prioritize_seeds"),
                    "headers": dict(getattr(sess, "default_headers", {})),
                }
            )
            return SimpleNamespace(to_json=lambda: {"origin": base, "pages": [], "assets": []})

        monkeypatch.setattr("ravage.agent_core.action_executor.run_recon", fake_run_recon)
        probe_res = execute_action(
            {"action": "run_probe", "probe": "default_credentials"},
            target_url=f"{base}/",
            runtime=NoProcessToolRuntime(),
            state=state2,
            workspace=AgentWorkspace.open(tmp_path / "workspace2"),
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=1,
            max_observation_chars=4_000,
            max_transcript_chars=80_000,
            proof_recognition_enabled=True,
            action_id="probe-login-proof",
        )
        assert probe_res.stop is True
        assert state2.surface["auth_epoch"] == 1
        assert len(captured_recon) == 1
        assert captured_recon[0]["prioritize_seeds"] is True
        assert captured_recon[0]["headers"]["Authorization"] == "Bearer probe_ephemeral_jwt_secret_xyz"
        # Bearer token must NEVER be persisted into state.surface or events!
        assert "probe_ephemeral_jwt_secret_xyz" not in json.dumps(state2.surface)
    finally:
        audit.close()


def test_same_session_gated_path_visits_do_not_inflate_auth_epoch(
    tmp_path: Path,
) -> None:
    base = "http://127.0.0.1:8096"

    class _MultiGatedSession(_AuthAwareStubSession):
        def request(  # type: ignore[override]
            self,
            method: str,
            url: str,
            *,
            headers: dict[str, str] | None = None,
            **_kwargs: object,
        ) -> ProbeResponse:
            authed = self._has_user_session(headers)
            if url in {f"{self.base}/invoices", f"{self.base}/reports"}:
                self.requested_urls.append(url)
                self._physical_request_counter.increment()
                if not authed:
                    return ProbeResponse(
                        method=method,
                        url=url,
                        status=302,
                        final_url=url,
                        elapsed_ms=1,
                        headers={"Location": "/login", "Content-Type": "text/html"},
                        body="",
                    )
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=200,
                    final_url=url,
                    elapsed_ms=1,
                    headers={"Content-Type": "text/html"},
                    body=f"<html><body><h1>{url}</h1></body></html>",
                )
            return super().request(method, url, headers=headers, **_kwargs)

    session = _MultiGatedSession(f"{base}/", authenticated_cookie="sess-same-01")
    state = _seed_initial_unauthenticated_state(base, session)

    executor = _StubStatefulHttpExecutor(state, session)
    workspace = AgentWorkspace.open(tmp_path / "workspace")
    audit = AuditStore(tmp_path / "audit.db")
    engagement_id = uuid4()
    try:
        # 1. Login -> auth_epoch = 1
        execute_action(
            {
                "action": "http_request",
                "method": "POST",
                "path": "/login",
                "form": {"username": "user", "password": "valid"},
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
            action_id="login-1",
            http_executor=executor,
        )
        assert state.surface["auth_epoch"] == 1

        # 2. Visiting additional previously-gated paths (/invoices and /reports) under the SAME
        #    active session cookie must record unlocked paths WITHOUT bumping auth_epoch!
        state.surface["pages"].extend(
            [
                {"url": f"{base}/invoices", "final_url": f"{base}/login", "status": 302},
                {"url": f"{base}/reports", "final_url": f"{base}/login", "status": 302},
            ]
        )
        for path in ("/invoices", "/reports"):
            execute_action(
                {"action": "http_request", "method": "GET", "path": path},
                target_url=f"{base}/",
                runtime=NoProcessToolRuntime(),
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                repeat_count=1,
                max_observation_chars=4_000,
                max_transcript_chars=20_000,
                action_id=f"visit-{path.strip('/')}",
                http_executor=executor,
            )
            assert state.surface["auth_epoch"] == 1
            assert path in state.surface["post_auth_unlocked_paths"]
    finally:
        audit.close()


def test_intermediate_302_session_cookie_with_final_200_csrf_cookie_triggers_auth_transition(
    tmp_path: Path,
) -> None:
    base = "http://127.0.0.1:8097"
    session = _AuthAwareStubSession(f"{base}/", authenticated_cookie="sess-hop-302")
    state = _seed_initial_unauthenticated_state(base, session)

    class _RedirectHopExecutor(_StubStatefulHttpExecutor):
        def __call__(
            self,
            *,
            node_id: str,
            arguments: dict[str, object],
            action_id: str,
            source_informed: bool = False,
        ) -> SimpleNamespace:
            # Intermediate 302 set sid in jar, while final 200 landing page only sets csrftoken!
            self.session.cookie_jar["sid"] = self.session.authenticated_cookie
            self.state.surface["http_state_epoch"] = int(self.state.surface.get("http_state_epoch") or 0) + 1
            envelope = {
                "action_id": action_id,
                "response": {
                    "status": 200,
                    "final_url": f"{base}/portal",
                    "headers": {
                        "Content-Type": "text/html; charset=utf-8",
                        "Set-Cookie": "csrftoken=final_landing_csrf; Path=/",
                    },
                    "body": "<html><body><h1>Portal</h1></body></html>",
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
                observation_id=f"obs-{action_id}",
            )

    workspace = AgentWorkspace.open(tmp_path / "workspace")
    audit = AuditStore(tmp_path / "audit.db")
    try:
        execute_action(
            {
                "action": "http_request",
                "method": "POST",
                "path": "/login",
                "form": {"username": "user", "password": "valid"},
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
            action_id="login-302-csrf",
            http_executor=_RedirectHopExecutor(state, session),
        )
        assert state.surface["auth_epoch"] == 1
        assert state.surface["authenticated"] is True
        assert state.surface["post_auth_recon_epoch"] == 1
    finally:
        audit.close()


def test_post_auth_seed_ordering_budget_explicit_cookie_and_2xx_page_priority(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ravage.agent_core.action_executor import (
        _maybe_run_post_auth_recon,
        _merge_post_auth_recon_into_state,
        _passive_http_discovery_allowed,
        _post_auth_recon_seed_urls,
    )

    base = "http://127.0.0.1:8098"
    state = AgentState(surface_graph=SurfaceGraphState.for_target(f"{base}/"))
    state.surface = {
        "scope_in_scope": [f"{base}/"],
        "scope_out_of_scope": [],
        "pages": [
            {"url": f"{base}/", "final_url": f"{base}/", "status": 200, "links": [f"{base}/about"]},
            {"url": f"{base}/admin", "final_url": f"{base}/admin", "status": 403},
            {"url": f"{base}/reports", "final_url": f"{base}/login", "status": 302},
        ],
    }
    seeds, gated_count = _post_auth_recon_seed_urls(
        target_url=f"{base}/",
        state=state,
        extra_seed_urls=[f"{base}/dashboard"],
        landing_links=[f"{base}/help", f"{base}/faq"],
    )
    assert gated_count == 3
    # Gated paths and newly unlocked final_url MUST come BEFORE landing links and root `/`
    assert seeds[:3] == [f"{base}/admin", f"{base}/reports", f"{base}/dashboard"]
    assert seeds.index(f"{base}/help") > 2
    assert seeds.index(f"{base}/") > seeds.index(f"{base}/help")

    # Explicit Cookie header in transient_headers must use a clean ProbeSession, NOT http_executor's jar!
    executor_session_called = False

    class _LowerPrivExecutor:
        def session_for_native_probe(self, **_kw: object) -> ProbeSession:
            nonlocal executor_session_called
            executor_session_called = True
            return ProbeSession(f"{base}/")

    captured_recon_kwargs: dict[str, object] = {}

    def fake_run_recon(*_args: object, **kwargs: object) -> SimpleNamespace:
        captured_recon_kwargs.update(kwargs)
        return SimpleNamespace(to_json=lambda: {"origin": base, "pages": [], "assets": []})

    monkeypatch.setattr("ravage.agent_core.action_executor.run_recon", fake_run_recon)
    workspace = AgentWorkspace.open(tmp_path / "workspace")
    audit = AuditStore(tmp_path / "audit.db")
    try:
        _maybe_run_post_auth_recon(
            auth_epoch=1,
            extra_seed_urls=[f"{base}/dashboard"],
            landing_links=[f"{base}/help"],
            transient_headers={"Cookie": "sid=elevated_cookie_val"},
            can_use_http_executor_session=True,
            target_url=f"{base}/",
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=uuid4(),
            action_id="explicit-cookie-recon",
            session_mode="",
            authentication=None,
            traffic_policy=None,
            http_executor=_LowerPrivExecutor(),  # type: ignore[arg-type]
        )
    finally:
        audit.close()

    assert executor_session_called is False
    assert captured_recon_kwargs["prioritize_seeds"] is True
    assert captured_recon_kwargs["max_pages"] == 12
    recon_sess = captured_recon_kwargs["session"]
    assert isinstance(recon_sess, ProbeSession)
    assert recon_sess.default_headers["Cookie"] == "sid=elevated_cookie_val"

    # _merge_post_auth_recon_into_state prioritizes 2xx pages over stale 302/401/403 stubs!
    big_state = AgentState(surface_graph=SurfaceGraphState.for_target(f"{base}/"))
    big_state.surface = {
        "pages": [
            {"url": f"{base}/stub-{i}", "final_url": f"{base}/login", "status": 302}
            for i in range(70)
        ]
    }
    _merge_post_auth_recon_into_state(
        {
            "origin": base,
            "pages": [
                {"url": f"{base}/unlocked-a", "final_url": f"{base}/unlocked-a", "status": 200},
                {"url": f"{base}/unlocked-b", "final_url": f"{base}/unlocked-b", "status": 200},
            ],
        },
        target_url=f"{base}/",
        auth_epoch=1,
        identity_alias="authenticated",
        state=big_state,
    )
    kept_urls = [p["url"] for p in big_state.surface["pages"]]
    assert len(kept_urls) == 64
    assert f"{base}/unlocked-a" in kept_urls[:2]
    assert f"{base}/unlocked-b" in kept_urls[:2]

    # _passive_http_discovery_allowed allows Authorization/Cookie only and rejects other headers.
    resp_200 = {"status": 200, "final_url": f"{base}/dashboard"}
    assert _passive_http_discovery_allowed(
        {"method": "GET", "path": "/dashboard", "headers": {"Authorization": "Bearer tok", "cookie": "sid=1"}},
        resp_200,
    ) is True
    assert _passive_http_discovery_allowed(
        {"method": "GET", "path": "/dashboard", "headers": {"Authorization": "Bearer tok", "Host": "evil.example"}},
        resp_200,
    ) is False
    assert _passive_http_discovery_allowed(
        {"method": "GET", "path": "/dashboard", "headers": {"X-Forwarded-Host": "evil.example"}},
        resp_200,
    ) is False
    assert _passive_http_discovery_allowed(
        {"method": "GET", "path": "/dashboard?q=1", "headers": {"Authorization": "Bearer tok"}},
        resp_200,
    ) is False


def test_validate_poc_triggers_post_auth_recon_only_on_persistent_session(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ravage.traffic.policy import TrafficPolicyConfig, TrafficPolicyController

    base = "http://127.0.0.1:8099"
    session = _AuthAwareStubSession(f"{base}/", authenticated_cookie="sess-poc-01")
    state = _seed_initial_unauthenticated_state(base, session)
    policy = TrafficPolicyController.open(
        tmp_path / "traffic.json",
        target_url=f"{base}/",
        config=TrafficPolicyConfig(),
    )

    class _PersistentPocExecutor(_StubStatefulHttpExecutor):
        def request(
            self,
            method: str,
            url: str,
            *,
            data: bytes | None = None,
            headers: dict[str, str] | None = None,
            timeout_seconds: float = 10,
        ) -> ProbeResponse:
            _ = (data, timeout_seconds)
            if method.upper() == "POST" and url.endswith("/login"):
                self.session.cookie_jar["sid"] = self.session.authenticated_cookie
                self.state.surface["http_state_epoch"] = int(self.state.surface.get("http_state_epoch") or 0) + 1
                return ProbeResponse(
                    method="POST",
                    url=url,
                    status=200,
                    final_url=f"{base}/portal",
                    elapsed_ms=1,
                    headers={
                        "Content-Type": "text/html",
                        "Set-Cookie": f"sid={self.session.authenticated_cookie}; Path=/",
                    },
                    body="<html><body><h1>Portal</h1></body></html>",
                )
            return self.session.request(method, url, headers=headers)

    executor = _PersistentPocExecutor(state, session)
    workspace = AgentWorkspace.open(tmp_path / "workspace")
    audit = AuditStore(tmp_path / "audit.db")
    try:
        res = execute_action(
            {
                "action": "validate_poc",
                "steps": [
                    {
                        "method": "POST",
                        "path": "/login",
                        "form": {"username": "user", "password": "valid"},
                        "expect_status": 200,
                    }
                ],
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
            action_id="poc-persistent-login",
            traffic_policy=policy,
            http_executor=executor,
        )
        assert res.ok is True
        assert state.surface["auth_epoch"] == 1
        assert state.surface["post_auth_recon_epoch"] == 1
        post_urls = {str(item["url"]) for item in state.surface.get("endpoints", [])}
        assert f"{base}/assets/bundle.js" in post_urls

        # Ephemeral validate_poc (http_executor=None -> retired poc_session) must NEVER trigger!
        ephemeral_state = _seed_initial_unauthenticated_state(base, _AuthAwareStubSession(f"{base}/"))
        monkeypatch.setattr(
            "ravage.agent_core.action_executor.validate_http_poc",
            lambda **_kw: SimpleNamespace(
                ok=True,
                steps=[
                    {
                        "index": 1,
                        "request": {"method": "POST", "url": f"{base}/login"},
                        "response": {
                            "status": 200,
                            "final_url": f"{base}/portal",
                            "headers": {"Set-Cookie": "sid=ephemeral; Path=/"},
                            "body_snippet": "<html>Portal</html>",
                        },
                    }
                ],
                to_text=lambda: json.dumps({"ok": True, "summary": "ok", "steps": [], "errors": []}),
            ),
        )
        execute_action(
            {
                "action": "validate_poc",
                "steps": [{"method": "POST", "path": "/login"}],
            },
            target_url=f"{base}/",
            runtime=NoProcessToolRuntime(),
            state=ephemeral_state,
            workspace=AgentWorkspace.open(tmp_path / "workspace-ephemeral"),
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=1,
            max_observation_chars=4_000,
            max_transcript_chars=20_000,
            action_id="poc-ephemeral-login",
            http_executor=None,
        )
        assert ephemeral_state.surface.get("auth_epoch") is None
        assert ephemeral_state.surface.get("authenticated") is not True
    finally:
        audit.close()


def test_pending_post_auth_recon_reconciles_without_double_bumping_auth_epoch(
    tmp_path: Path,
) -> None:
    base = "http://127.0.0.1:8104"
    session = _AuthAwareStubSession(f"{base}/", authenticated_cookie="sess-pending-01")
    state = _seed_initial_unauthenticated_state(base, session)
    # Simulate an already-authenticated state whose post_auth_recon_epoch lagged behind auth_epoch
    # (e.g., an earlier recon attempt failed transiently or had no transport yet).
    session.cookie_jar["sid"] = session.authenticated_cookie
    state.surface["authenticated"] = True
    state.surface["auth_epoch"] = 1
    state.surface["post_auth_recon_epoch"] = 0

    executor = _StubStatefulHttpExecutor(state, session)
    workspace = AgentWorkspace.open(tmp_path / "workspace-http")
    audit = AuditStore(tmp_path / "audit.db")
    try:
        execute_action(
            {"action": "http_request", "method": "GET", "path": "/billing"},
            target_url=f"{base}/",
            runtime=NoProcessToolRuntime(),
            state=state,
            workspace=workspace,
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=1,
            max_observation_chars=4_000,
            max_transcript_chars=20_000,
            action_id="reconcile-http",
            http_executor=executor,
        )
        # Reconciles post_auth_recon_epoch to 1 WITHOUT double-bumping auth_epoch to 2!
        assert state.surface["auth_epoch"] == 1
        assert state.surface["post_auth_recon_epoch"] == 1
        assert f"{base}/assets/bundle.js" in {
            str(item["url"]) for item in state.surface.get("endpoints", [])
        }

        # Same reconciliation on persistent validate_poc path!
        session2 = _AuthAwareStubSession(f"{base}/", authenticated_cookie="sess-pending-02")
        state2 = _seed_initial_unauthenticated_state(base, session2)
        session2.cookie_jar["sid"] = session2.authenticated_cookie
        state2.surface["authenticated"] = True
        state2.surface["auth_epoch"] = 1
        state2.surface["post_auth_recon_epoch"] = 0

        class _PendingPocExecutor(_StubStatefulHttpExecutor):
            def request(
                self,
                method: str,
                url: str,
                **_kw: object,
            ) -> ProbeResponse:
                full_url = f"{self.session.base}{url}" if url.startswith("/") else url
                return self.session.request(method, full_url)

        execute_action(
            {
                "action": "validate_poc",
                "steps": [{"method": "GET", "path": "/billing", "expect_status": 200}],
            },
            target_url=f"{base}/",
            runtime=NoProcessToolRuntime(),
            state=state2,
            workspace=AgentWorkspace.open(tmp_path / "workspace-poc"),
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=1,
            max_observation_chars=4_000,
            max_transcript_chars=20_000,
            action_id="reconcile-poc",
            http_executor=_PendingPocExecutor(state2, session2),
        )
        assert state2.surface["auth_epoch"] == 1
        assert state2.surface["post_auth_recon_epoch"] == 1
        assert f"{base}/assets/bundle.js" in {
            str(item["url"]) for item in state2.surface.get("endpoints", [])
        }
    finally:
        audit.close()
