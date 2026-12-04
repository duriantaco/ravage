from __future__ import annotations

import json
import sys
import types
from http.cookiejar import Cookie

import pytest

import ravage.probe_suite as probe_suite
import ravage.runtime.browser as browser
from ravage.agent_core.agent_state import AgentState
from ravage.web_core.http_probe import ProbeSession

TARGET = "http://127.0.0.1:8080"


def _make_cookie(
    *,
    name: str,
    value: str,
    domain: str,
    path: str = "/",
    secure: bool = False,
) -> Cookie:
    return Cookie(
        version=0,
        name=name,
        value=value,
        port=None,
        port_specified=False,
        domain=domain,
        domain_specified=bool(domain),
        domain_initial_dot=domain.startswith("."),
        path=path,
        path_specified=True,
        secure=secure,
        expires=None,
        discard=True,
        comment=None,
        comment_url=None,
        rest={"HttpOnly": None},
        rfc2109=False,
    )


def test_authenticated_dom_execution_availability_tracks_playwright_forwarding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Without Playwright, dom_execution remains excluded from authenticated runs.
    monkeypatch.setattr(probe_suite, "browser_auth_forwarding_available", lambda: False)
    assert probe_suite.authenticated_probe_unavailability("dom_execution")
    assert "dom_execution" in probe_suite.authenticated_unavailable_probes()

    # With Playwright credential forwarding available, dom_execution is allowed.
    monkeypatch.setattr(probe_suite, "browser_auth_forwarding_available", lambda: True)
    assert probe_suite.authenticated_probe_unavailability("dom_execution") == ""
    assert "dom_execution" not in probe_suite.authenticated_unavailable_probes()
    # Other unmanaged probes stay blocked.
    assert probe_suite.authenticated_probe_unavailability("browser_boundary")
    assert probe_suite.authenticated_probe_unavailability("captcha_form_state")
    assert probe_suite.authenticated_probe_unavailability("cms_exposure")


def test_extract_session_browser_credentials_scopes_to_target_origin() -> None:
    session = ProbeSession(
        f"{TARGET}/app",
        default_headers={
            "Authorization": "Bearer super_secret_token_abc",
            "X-API-Key": "api_key_value_xyz",
            "Host": "127.0.0.1:8080",
            "User-Agent": "ravage-probe/1.0",
            "Cookie": "raw=should-be-dropped",
        },
    )
    session.cookies.set_cookie(
        _make_cookie(name="sid", value="session_cookie_12345", domain="127.0.0.1")
    )
    session.cookies.set_cookie(
        _make_cookie(name="foreign", value="other_site_secret", domain="evil.example")
    )

    headers, cookies = browser.extract_session_browser_credentials(session, origin=TARGET)

    assert headers == {
        "Authorization": "Bearer super_secret_token_abc",
        "X-API-Key": "api_key_value_xyz",
    }
    assert len(cookies) == 1
    assert cookies[0]["name"] == "sid"
    assert cookies[0]["value"] == "session_cookie_12345"
    assert cookies[0]["domain"] == "127.0.0.1"
    assert cookies[0]["httpOnly"] is True


def test_render_url_refuses_cdp_fallback_when_credentials_supplied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        browser,
        "_playwright_backend_status",
        lambda: browser.BrowserStatus(available=False, reason="playwright missing"),
    )

    def fail_if_cdp_called(*_args: object, **_kwargs: object) -> browser.BrowserObservation:
        pytest.fail("Chrome DevTools fallback must not run when credentials are supplied")

    monkeypatch.setattr(browser, "_render_url_with_chrome_devtools", fail_if_cdp_called)

    obs = browser.render_url(
        f"{TARGET}/profile?q=1",
        token="TOK123",
        origin=TARGET,
        extra_headers={"Authorization": "Bearer secret_token_12345"},
    )
    assert obs.available is False
    assert "Playwright" in obs.reason
    assert "secret_token_12345" not in json.dumps(obs.to_json())


def test_render_url_and_render_request_inject_scoped_credentials_into_playwright_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorded_context_kwargs: list[dict[str, object]] = []
    recorded_added_cookies: list[list[dict[str, object]]] = []
    route_handlers: list[object] = []

    class _FakePage:
        def __init__(self) -> None:
            self.url = f"{TARGET}/dashboard?q=test"
            self._binding = None

        def expose_function(self, name: str, fn: object) -> None:
            if name == browser.EXEC_BINDING:
                self._binding = fn

        def on(self, _event: str, _handler: object) -> None:
            return None

        def goto(self, url: str, **_kwargs: object) -> None:
            self.url = url
            if callable(self._binding):
                self._binding("XSSEXEC_AUTH_TOKEN")

        def set_content(self, _html: str, **_kwargs: object) -> None:
            return None

        def evaluate(self, _expr: str) -> None:
            return None

        def wait_for_load_state(self, _state: str, **_kwargs: object) -> None:
            return None

        def wait_for_timeout(self, _ms: int) -> None:
            return None

        def title(self) -> str:
            return "Authenticated Dashboard"

        def content(self) -> str:
            return "<html><body>ok</body></html>"

    class _FakeContext:
        def add_cookies(self, cookies: list[dict[str, object]]) -> None:
            recorded_added_cookies.append(list(cookies))

        def route(self, _pattern: str, handler: object) -> None:
            route_handlers.append(handler)

        def new_page(self) -> _FakePage:
            return _FakePage()

    class _FakeBrowser:
        def new_context(self, **kwargs: object) -> _FakeContext:
            recorded_context_kwargs.append(dict(kwargs))
            return _FakeContext()

        def close(self) -> None:
            return None

    class _FakeChromium:
        def launch(self, **_kwargs: object) -> _FakeBrowser:
            return _FakeBrowser()

    class _FakePlaywrightManager:
        def __enter__(self) -> object:
            return types.SimpleNamespace(chromium=_FakeChromium())

        def __exit__(self, *_exc: object) -> None:
            return None

    fake_sync_api = types.ModuleType("playwright.sync_api")
    fake_sync_api.Error = RuntimeError  # type: ignore[attr-defined]
    fake_sync_api.TimeoutError = TimeoutError  # type: ignore[attr-defined]
    fake_sync_api.sync_playwright = lambda: _FakePlaywrightManager()  # type: ignore[attr-defined]
    fake_playwright = types.ModuleType("playwright")
    fake_playwright.sync_api = fake_sync_api  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", fake_playwright)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)
    monkeypatch.setattr(
        browser,
        "_resolve_scoped_redirects",
        lambda url, **_kwargs: (url, ""),
    )

    secret_auth = "Bearer top_secret_jwt_999"
    secret_cookie = "super_secret_sid_888"

    obs = browser.render_url(
        f"{TARGET}/dashboard?q=test",
        token="XSSEXEC_AUTH_TOKEN",
        origin=TARGET,
        extra_headers={"Authorization": secret_auth, "Host": "spoofed.example"},
        cookies=[
            {"name": "sid", "value": secret_cookie, "domain": "127.0.0.1", "path": "/"},
            {"name": "cross", "value": "leak_me_not", "domain": "other.example", "path": "/"},
        ],
    )

    assert obs.available is True
    assert obs.token_executed is True
    assert recorded_context_kwargs[0]["extra_http_headers"] == {"Authorization": secret_auth}
    assert len(recorded_added_cookies[0]) == 1
    assert recorded_added_cookies[0][0]["name"] == "sid"
    assert recorded_added_cookies[0][0]["domain"] == "127.0.0.1"

    # Secrets must NEVER appear in the serialized BrowserObservation.
    serialized = json.dumps(obs.to_json())
    assert secret_auth not in serialized
    assert secret_cookie not in serialized

    # Verify the installed route guard aborts cross-origin requests.
    aborted: list[str] = []
    continued: list[str] = []

    class _FakeRoute:
        def __init__(self, url: str) -> None:
            self.request = types.SimpleNamespace(url=url)

        def continue_(self) -> None:
            continued.append(self.request.url)

        def abort(self) -> None:
            aborted.append(self.request.url)

    guard = route_handlers[0]
    assert callable(guard)
    guard(_FakeRoute(f"{TARGET}/api/me"))
    guard(_FakeRoute("https://attacker.example/steal"))
    assert continued == [f"{TARGET}/api/me"]
    assert aborted == ["https://attacker.example/steal"]

    # POST via render_request also forwards scoped credentials cleanly.
    post_obs = browser.render_request(
        f"{TARGET}/submit",
        method="POST",
        fields={"msg": "hi"},
        token="XSSEXEC_AUTH_TOKEN",
        origin=TARGET,
        extra_headers={"Authorization": secret_auth},
        cookies=[{"name": "sid", "value": secret_cookie, "domain": "127.0.0.1"}],
    )
    assert post_obs.available is True
    assert post_obs.token_executed is True
    assert recorded_context_kwargs[-1]["extra_http_headers"] == {"Authorization": secret_auth}


def test_probe_suite_dom_execution_forwards_session_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = ProbeSession(
        f"{TARGET}/search",
        default_headers={"Authorization": "Bearer session_bearer_token"},
    )
    session.cookies.set_cookie(
        _make_cookie(name="auth_sid", value="cookie_secret_val", domain="127.0.0.1")
    )
    state = AgentState()
    state.surface["endpoints"] = [{"url": f"{TARGET}/search?q=hello"}]
    state.surface["parameters"] = [{"name": "q", "locations": [f"{TARGET}/search?q=hello"]}]

    captured_calls: list[dict[str, object]] = []

    def fake_render_url(url: str, **kwargs: object) -> browser.BrowserObservation:
        captured_calls.append({"url": url, **kwargs})
        return browser.BrowserObservation(
            available=True,
            url=url,
            token_executed=True,
            final_url=url,
            executed_values=[str(kwargs.get("token") or "")],
        )

    monkeypatch.setattr(
        probe_suite,
        "browser_backend_status",
        lambda: browser.BrowserStatus(available=True),
    )
    monkeypatch.setattr(probe_suite, "render_url", fake_render_url)

    result = probe_suite.run_builtin_probe(
        "dom_execution",
        target_url=f"{TARGET}/search",
        state=state,
        session=session,
    )

    assert result.ok is True
    assert result.findings
    assert captured_calls
    first_call = captured_calls[0]
    assert first_call["extra_headers"] == {"Authorization": "Bearer session_bearer_token"}
    cookies = first_call["cookies"]
    assert isinstance(cookies, list)
    assert len(cookies) == 1
    assert cookies[0]["name"] == "auth_sid"
    # Credentials must never leak into the ProbeRunResult findings/requests.
    serialized_result = json.dumps(
        {"summary": result.summary, "findings": result.findings, "requests": result.requests}
    )
    assert "session_bearer_token" not in serialized_result
    assert "cookie_secret_val" not in serialized_result


def test_browser_redacts_bare_auth_tokens_across_all_observation_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bare_token = "eyJhbGciOiJIUzI1NiJ9.secretpayload.sig123"
    cookie_val = "sid_secret_987654"
    extracted = browser._credential_secret_values(
        {"Authorization": f"Bearer {bare_token}"},
        [{"name": "sid", "value": cookie_val}],
    )
    assert bare_token in extracted
    assert f"Bearer {bare_token}" in extracted
    assert cookie_val in extracted

    def _run_with_final_url(final_url: str) -> browser.BrowserObservation:
        class _LeakyPage:
            def __init__(self) -> None:
                self.url = final_url
                self._binding = None
                self._handlers: dict[str, object] = {}

            def expose_function(self, name: str, fn: object) -> None:
                if name == browser.EXEC_BINDING:
                    self._binding = fn

            def on(self, event: str, handler: object) -> None:
                self._handlers[event] = handler

            def goto(self, _url: str, **_kwargs: object) -> None:
                if callable(self._binding):
                    self._binding(f"exec:{bare_token}")
                console_cb = self._handlers.get("console")
                if callable(console_cb):
                    console_cb(types.SimpleNamespace(type="log", text=f"log:{bare_token}:{cookie_val}"))
                pageerror_cb = self._handlers.get("pageerror")
                if callable(pageerror_cb):
                    pageerror_cb(RuntimeError(f"err:{bare_token}"))
                dialog_cb = self._handlers.get("dialog")
                if callable(dialog_cb):
                    dialog_cb(
                        types.SimpleNamespace(
                            type="alert",
                            message=f"dlg:{cookie_val}",
                            dismiss=lambda: None,
                        )
                    )

            def wait_for_timeout(self, _ms: int) -> None:
                return None

            def title(self) -> str:
                return f"Title {bare_token}"

            def content(self) -> str:
                return f"<html><body>token={bare_token} sid={cookie_val}</body></html>"

        class _FakeContext:
            def add_cookies(self, _cookies: list[dict[str, object]]) -> None:
                return None

            def route(self, _pattern: str, _handler: object) -> None:
                return None

            def new_page(self) -> _LeakyPage:
                return _LeakyPage()

        class _FakeBrowser:
            def new_context(self, **_kwargs: object) -> _FakeContext:
                return _FakeContext()

            def close(self) -> None:
                return None

        class _FakePlaywrightManager:
            def __enter__(self) -> object:
                return types.SimpleNamespace(
                    chromium=types.SimpleNamespace(launch=lambda **_kw: _FakeBrowser())
                )

            def __exit__(self, *_exc: object) -> None:
                return None

        fake_sync_api = types.ModuleType("playwright.sync_api")
        fake_sync_api.Error = RuntimeError  # type: ignore[attr-defined]
        fake_sync_api.TimeoutError = TimeoutError  # type: ignore[attr-defined]
        fake_sync_api.sync_playwright = lambda: _FakePlaywrightManager()  # type: ignore[attr-defined]
        fake_playwright = types.ModuleType("playwright")
        fake_playwright.sync_api = fake_sync_api  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "playwright", fake_playwright)
        monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)
        monkeypatch.setattr(browser, "_resolve_scoped_redirects", lambda u, **_kw: (u, ""))

        return browser.render_url(
            f"{TARGET}/profile",
            token="TOK",
            origin=TARGET,
            extra_headers={"Authorization": f"Bearer {bare_token}"},
            cookies=[{"name": "sid", "value": cookie_val, "domain": "127.0.0.1"}],
        )

    normal_obs = _run_with_final_url(f"{TARGET}/profile?t={bare_token}")
    normal_json = json.dumps(normal_obs.to_json())
    assert bare_token not in normal_json
    assert cookie_val not in normal_json
    assert "[REDACTED]" in normal_obs.body_snippet
    assert "[REDACTED]" in normal_obs.title
    assert "[REDACTED]" in normal_obs.final_url

    oos_obs = _run_with_final_url(f"https://evil.example/cb?token={bare_token}&sid={cookie_val}")
    oos_json = json.dumps(oos_obs.to_json())
    assert bare_token not in oos_json
    assert cookie_val not in oos_json
    assert "outside scope" in oos_obs.error


def test_resolve_scoped_redirects_disables_ambient_proxy_and_enforces_cookie_boundaries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handlers_passed: list[object] = []
    seen_cookie_headers: list[str] = []

    class _FakeHttpResponse:
        status = 200
        headers: dict[str, str] = {}

        def getcode(self) -> int:
            return self.status

        def __enter__(self) -> _FakeHttpResponse:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    class _FakeOpener:
        def open(self, request: object, timeout: float = 5) -> object:
            _ = timeout
            seen_cookie_headers.append(str(request.get_header("Cookie") or ""))  # type: ignore[attr-defined]
            return _FakeHttpResponse()

    def _fake_build_opener(*handlers: object) -> _FakeOpener:
        handlers_passed.extend(handlers)
        return _FakeOpener()

    monkeypatch.setattr(browser, "build_opener", _fake_build_opener)

    cookies = [
        {"name": "app_only", "value": "v1", "domain": "127.0.0.1", "path": "/app", "secure": False},
        {"name": "secure_only", "value": "v2", "domain": "127.0.0.1", "path": "/", "secure": True},
        {"name": "root_ok", "value": "v3", "domain": "127.0.0.1", "path": "/", "secure": False},
    ]
    resolved, err = browser._resolve_scoped_redirects(
        f"{TARGET}/application",
        origin=TARGET,
        timeout_seconds=5,
        cookies=cookies,
    )
    assert err == ""
    assert resolved == f"{TARGET}/application"
    assert any(isinstance(h, browser.ProxyHandler) and h.proxies == {} for h in handlers_passed)
    # /app must NOT match /application, and secure cookie must NOT be sent over http://
    assert seen_cookie_headers == ["root_ok=v3"]
