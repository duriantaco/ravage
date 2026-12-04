from __future__ import annotations

from dataclasses import dataclass, field
from typing import cast

import pytest
from pentest_schemas import (
    AuthEndpoint,
    AuthenticationConfig,
    AuthFlow,
    AuthHealthCheck,
    AuthIdentity,
    SecretReference,
    TotpConfig,
)
from ravage.auth import (
    AuthenticationError,
    MappingSecretResolver,
    SessionManager,
)
from ravage.auth.configured import (
    ConfiguredAuthenticationError,
    UnsupportedConfiguredAuthFlowError,
    _form_login,
    _totp,
    assert_secure_configured_auth_transport,
    identity_profile_from_config,
    identity_profiles_from_config,
)
from ravage.auth.sessions import IdentitySecrets
from ravage.web_core.http_probe import ProbeResponse, ProbeSession


@dataclass
class _Backend:
    posted_fields: list[dict[str, str]] = field(default_factory=list)


class _ConfiguredSession:
    def __init__(self, backend: _Backend) -> None:
        self.backend = backend
        self.default_headers: dict[str, str] = {}
        self.cookies: dict[str, str] = {}
        self.authenticated = False
        self.target_url = "https://target.test/"
        self.identity_alias: str | None = None
        self.identity_generation: int | None = None

    def fork(self, *, timeout_seconds: int | None = None) -> _ConfiguredSession:
        del timeout_seconds
        return _ConfiguredSession(self.backend)

    def bind_traffic_identity(
        self,
        identity_alias: str,
        *,
        generation: int | None = None,
    ) -> None:
        self.identity_alias = identity_alias
        self.identity_generation = generation

    def in_scope(self, url: str) -> bool:
        return url.startswith("https://target.test/")

    def get(self, url: str) -> ProbeResponse:
        return self.request("GET", url)

    def post_form(self, url: str, fields: dict[str, str]) -> ProbeResponse:
        self.backend.posted_fields.append(dict(fields))
        if (
            url == "https://target.test/sessions"
            and fields.get("username") == "alice"
            and fields.get("password") == "correct-horse"
            and fields.get("csrf_token") == "rotating-login-token"
        ):
            self.authenticated = True
            self.cookies["session"] = "alice-session"
            return self._response("POST", url, status=303)
        return self._response("POST", url, status=200, body="Welcome, maybe")

    def request(
        self,
        method: str,
        url: str,
        *,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> ProbeResponse:
        del data, headers
        if url == "https://target.test/login":
            return self._response(
                method,
                url,
                body=(
                    '<form method="post" action="/sessions">'
                    '<input type="hidden" name="csrf_token" '
                    'value="rotating-login-token">'
                    '<input name="username"><input name="password" type="password">'
                    "</form>"
                ),
            )
        if url == "https://target.test/me":
            bearer_ok = self.default_headers.get("Authorization") == "Bearer service-token"
            if self.authenticated or bearer_ok:
                return self._response(method, url, body="Account settings")
            return self._response(method, url, status=401, body="Sign in")
        return self._response(method, url, status=404)

    @staticmethod
    def _response(
        method: str,
        url: str,
        *,
        status: int = 200,
        body: str = "",
    ) -> ProbeResponse:
        return ProbeResponse(
            method=method,
            url=url,
            status=status,
            final_url=url,
            elapsed_ms=1,
            body=body,
        )


def _health() -> AuthHealthCheck:
    return AuthHealthCheck(
        endpoint=AuthEndpoint(url="https://target.test/me", scope="target"),
        authenticated_marker="Account settings",
        unauthenticated_marker="Sign in",
    )


def test_form_config_resolves_secrets_at_login_and_preserves_rotating_hidden_fields() -> None:
    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="alice",
                roles=["customer"],
                flow=AuthFlow(
                    kind="form",
                    endpoint=AuthEndpoint(
                        url="https://target.test/login",
                        scope="target",
                    ),
                    secret_refs={
                        "username": SecretReference(key="ALICE_USERNAME"),
                        "password": SecretReference(key="ALICE_PASSWORD"),
                    },
                ),
                health_check=_health(),
            )
        ]
    )
    profiles = identity_profiles_from_config(config)
    backend = _Backend()
    manager = SessionManager(
        cast("ProbeSession", _ConfiguredSession(backend)),
        profiles,
        secret_resolver=MappingSecretResolver(
            {
                "ALICE_USERNAME": "alice",
                "ALICE_PASSWORD": "correct-horse",
            },
            provider="environment",
        ),
    )

    handle = manager.acquire("alice")
    configured_session = cast("_ConfiguredSession", handle.session)

    assert handle.generation == 1
    assert configured_session.identity_alias == "alice"
    assert configured_session.identity_generation == 1
    assert backend.posted_fields == [
        {
            "csrf_token": "rotating-login-token",
            "password": "correct-horse",
            "username": "alice",
        }
    ]
    assert "correct-horse" not in repr(profiles[0])
    assert profiles[0].to_public_dict()["secrets"] == {
        "username": {"provider": "environment", "key": "ALICE_USERNAME"},
        "password": {"provider": "environment", "key": "ALICE_PASSWORD"},
    }


def test_bearer_config_is_applied_before_the_protected_health_check() -> None:
    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="service",
                roles=["api"],
                flow=AuthFlow(
                    kind="bearer",
                    secret_refs={"token": SecretReference(key="SERVICE_TOKEN")},
                ),
                health_check=_health(),
            )
        ]
    )
    manager = SessionManager(
        cast("ProbeSession", _ConfiguredSession(_Backend())),
        identity_profiles_from_config(config),
        secret_resolver=MappingSecretResolver(
            {"SERVICE_TOKEN": "service-token"},
            provider="environment",
        ),
    )

    handle = manager.acquire("service")
    configured_session = cast("_ConfiguredSession", handle.session)

    assert configured_session.identity_alias == "service"
    assert configured_session.identity_generation == 1
    assert handle.session.default_headers["Authorization"] == "Bearer service-token"


def test_deceptive_form_success_is_rejected_by_the_protected_health_check() -> None:
    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="alice",
                roles=["customer"],
                flow=AuthFlow(
                    kind="form",
                    endpoint=AuthEndpoint(
                        url="https://target.test/login",
                        scope="target",
                    ),
                    secret_refs={
                        "username": SecretReference(key="ALICE_USERNAME"),
                        "password": SecretReference(key="ALICE_PASSWORD"),
                    },
                ),
                health_check=_health(),
            )
        ]
    )
    manager = SessionManager(
        cast("ProbeSession", _ConfiguredSession(_Backend())),
        identity_profiles_from_config(config),
        secret_resolver=MappingSecretResolver(
            {
                "ALICE_USERNAME": "alice",
                "ALICE_PASSWORD": "wrong-password",
            },
            provider="environment",
        ),
    )

    with pytest.raises(AuthenticationError):
        manager.acquire("alice")


def test_browser_and_sso_flows_fail_explicitly_until_checkpoint_adapter_is_armed() -> None:
    for kind in ("browser", "oauth2_oidc", "saml"):
        config = AuthenticationConfig(
            identities=[
                AuthIdentity(
                    alias="operator",
                    roles=["admin"],
                    flow=AuthFlow(
                        kind=kind,
                        endpoint=AuthEndpoint(
                            url="https://identity.test/login",
                            scope="auth_dependency",
                        ),
                    ),
                    health_check=_health(),
                )
            ]
        )

        with pytest.raises(
            UnsupportedConfiguredAuthFlowError,
            match="checkpoint adapter",
        ):
            identity_profiles_from_config(config)


def test_selected_supported_identity_ignores_unrelated_interactive_flow() -> None:
    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="service",
                roles=["api"],
                flow=AuthFlow(
                    kind="bearer",
                    secret_refs={"token": SecretReference(key="SERVICE_TOKEN")},
                ),
                health_check=_health(),
            ),
            AuthIdentity(
                alias="operator",
                roles=["admin"],
                flow=AuthFlow(
                    kind="oauth2_oidc",
                    endpoint=AuthEndpoint(
                        url="https://identity.test/login",
                        scope="auth_dependency",
                    ),
                ),
                health_check=_health(),
            ),
        ]
    )

    profile = identity_profile_from_config(config, "service")

    assert profile.name == "service"


def test_configured_auth_requires_https_except_for_local_development() -> None:
    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="service",
                roles=["api"],
                flow=AuthFlow(
                    kind="bearer",
                    secret_refs={"token": SecretReference(key="SERVICE_TOKEN")},
                ),
                health_check=_health(),
            )
        ]
    )

    with pytest.raises(ConfiguredAuthenticationError, match="requires HTTPS"):
        assert_secure_configured_auth_transport(
            config,
            target_url="http://target.test/",
            alias="service",
        )

    assert_secure_configured_auth_transport(
        config,
        target_url="http://127.0.0.1:8080/",
        alias="service",
    )


def test_totp_uses_rfc6238_generation_without_persisting_the_secret() -> None:
    config = TotpConfig(
        secret=SecretReference(key="TOTP_SECRET"),
        digits=8,
        period_seconds=30,
        algorithm="sha1",
    )

    assert _totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", config, at=59) == "94287082"


@pytest.mark.parametrize("form_action", ["/login", "/other"])
def test_restricted_form_login_admits_only_configured_post(
    monkeypatch: pytest.MonkeyPatch, form_action: str
) -> None:
    endpoint = "http://127.0.0.1/login"
    session = ProbeSession(endpoint, no_destructive_actions=True)
    dispatched: list[tuple[str, str]] = []

    def transport(_request: object, *, method: str, absolute_url: str, **_kwargs: object) -> ProbeResponse:
        dispatched.append((method, absolute_url))
        return ProbeResponse(
            method=method, url=absolute_url, final_url=absolute_url, status=200,
            elapsed_ms=0, body=f'<form method="post" action="{form_action}"></form>',
        )

    monkeypatch.setattr(session, "_execute_transport_request", transport)
    flow = AuthFlow(kind="form", endpoint=AuthEndpoint(url=endpoint, scope="target"))
    login = _form_login(flow)
    secrets = IdentitySecrets("tester", {}, MappingSecretResolver({}))
    if form_action == "/login":
        assert login(session, secrets)
        assert dispatched == [("GET", endpoint), ("POST", endpoint)]
    else:
        with pytest.raises(ConfiguredAuthenticationError, match="configured form submission"):
            login(session, secrets)
        assert dispatched == [("GET", endpoint)]
    previous = list(dispatched)
    blocked = session.post_form(endpoint, {})
    assert blocked.status is None
    assert "no_destructive_actions" in blocked.error
    assert dispatched == previous


def test_preflight_allows_auth_dependency_endpoint_and_scope_checks_target_aux_endpoints(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json
    from uuid import UUID

    import ravage.auth.preflight as preflight_module
    from pentest_schemas import Budget, EngagementBrief, RulesOfEngagement, Scope
    from ravage.auth import run_auth_preflight

    target = "https://target.test/"

    class _FakePreflightSession:
        def __init__(self, target_url: str, **_kwargs: object) -> None:
            self.target_url = target_url
            self.default_headers: dict[str, str] = {}
            self.cookies: dict[str, str] = {}

        def fork(self, *, timeout_seconds: int | None = None) -> _FakePreflightSession:
            del timeout_seconds
            return _FakePreflightSession(self.target_url)

        def in_scope(self, url: str) -> bool:
            return url.startswith(target)

    monkeypatch.setattr(preflight_module, "ProbeSession", _FakePreflightSession)

    def _make_brief(flow: AuthFlow) -> EngagementBrief:
        return EngagementBrief(
            engagement_id=UUID("00000000-0000-4000-8000-000000000001"),
            scope=Scope(in_scope=[target]),
            roe=RulesOfEngagement(max_rps=10),
            objectives=["web_application_assessment"],
            budget=Budget(max_cost_usd=1.0, max_runtime_min=5),
            authentication=AuthenticationConfig(
                identities=[
                    AuthIdentity(
                        alias="user",
                        roles=["customer"],
                        flow=flow,
                        health_check=_health(),
                    )
                ]
            ),
        )

    # 1. auth_dependency flow.endpoint must NOT fail with auth_endpoint_out_of_scope.
    oidc_brief = _make_brief(
        AuthFlow(
            kind="oauth2_oidc",
            endpoint=AuthEndpoint(
                url="https://idp.external.test/.well-known/openid-configuration",
                scope="auth_dependency",
            ),
            redirect_uri="https://target.test/callback",
            secret_refs={"client_id": SecretReference(key="MISSING_OIDC_CLIENT")},
        )
    )
    oidc_result = run_auth_preflight(
        oidc_brief,
        "user",
        target,
        environment={},
        allow_remote_target=True,
    )
    assert oidc_result.stages[0].status.value == "passed"
    assert oidc_result.reason_code == "secret_unavailable"

    # 2. Target-scoped auxiliary endpoints outside scope MUST fail auth_endpoint_out_of_scope.
    out_of_scope_flows = [
        AuthFlow(
            kind="bearer",
            refresh_endpoint=AuthEndpoint(url="https://other.test/oauth/refresh", scope="target"),
            secret_refs={"refresh_token": SecretReference(key="REFRESH_TOK")},
        ),
        AuthFlow(
            kind="form",
            endpoint=AuthEndpoint(url="https://target.test/login", scope="target"),
            totp=TotpConfig(
                secret=SecretReference(key="TOTP_SEC"),
                mfa_endpoint=AuthEndpoint(url="https://other.test/mfa", scope="target"),
            ),
        ),
        AuthFlow(
            kind="oauth2_oidc",
            endpoint=AuthEndpoint(url="https://idp.external.test/authorize", scope="auth_dependency"),
            token_endpoint=AuthEndpoint(url="https://other.test/oauth/token", scope="target"),
            redirect_uri="https://target.test/callback",
            secret_refs={"client_id": SecretReference(key="OIDC_CLIENT")},
        ),
        AuthFlow(
            kind="saml",
            endpoint=AuthEndpoint(url="https://idp.external.test/sso", scope="auth_dependency"),
            acs_endpoint=AuthEndpoint(url="https://other.test/sso/acs", scope="target"),
        ),
    ]
    for bad_flow in out_of_scope_flows:
        res = run_auth_preflight(
            _make_brief(bad_flow),
            "user",
            target,
            environment={"REFRESH_TOK": "x", "TOTP_SEC": "JBSWY3DPEHPK3PXP", "OIDC_CLIENT": "c"},
            allow_remote_target=True,
        )
        assert not res.passed, json.dumps(res.to_dict())
        assert res.reason_code == "auth_endpoint_out_of_scope", bad_flow.kind


def test_refreshable_bearer_and_json_login_register_rotated_refresh_tokens_in_redactor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json

    from ravage.auth import AuthArtifactRedactor
    from ravage.auth.interactive_flows import InteractiveAuthOptions

    resolver = MappingSecretResolver(
        {
            "INITIAL_REFRESH": "initial-refresh-secret-000",
            "JSON_USER": "alice",
            "JSON_PASS": "json-pass-secret-111",
        },
        provider="environment",
    )

    # 1. Refreshable bearer login registers rotated refresh_token
    bearer_redactor = AuthArtifactRedactor()
    bearer_cfg = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="svc",
                roles=["api"],
                flow=AuthFlow(
                    kind="bearer",
                    refresh_endpoint=AuthEndpoint(
                        url="http://127.0.0.1:8000/oauth/token",
                        scope="target",
                    ),
                    secret_refs={"refresh_token": SecretReference(key="INITIAL_REFRESH")},
                ),
                health_check=AuthHealthCheck(
                    endpoint=AuthEndpoint(url="http://127.0.0.1:8000/me", scope="target")
                ),
            )
        ]
    )
    bearer_profile = identity_profile_from_config(
        bearer_cfg,
        "svc",
        interactive_options=InteractiveAuthOptions(redactor=bearer_redactor),
    )
    bearer_session = ProbeSession("http://127.0.0.1:8000")
    monkeypatch.setattr(
        bearer_session,
        "post_form",
        lambda url, _fields, **_kw: ProbeResponse(
            method="POST",
            url=url,
            status=200,
            final_url=url,
            elapsed_ms=1,
            body=json.dumps(
                {
                    "access_token": "bearer-access-rotated-111",
                    "refresh_token": "bearer-refresh-rotated-222",
                }
            ),
        ),
    )
    assert bearer_profile.login is not None
    assert bearer_profile.login(
        bearer_session, IdentitySecrets("svc", bearer_profile.secrets, resolver)
    )
    assert bearer_redactor.contains_secret("bearer-access-rotated-111")
    assert bearer_redactor.contains_secret("bearer-refresh-rotated-222")

    # 2. JSON login registers both initial and rotated refresh_token
    json_redactor = AuthArtifactRedactor()
    json_cfg = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="alice",
                roles=["user"],
                flow=AuthFlow(
                    kind="json_login",
                    endpoint=AuthEndpoint(url="http://127.0.0.1:8000/api/login", scope="target"),
                    refresh_endpoint=AuthEndpoint(
                        url="http://127.0.0.1:8000/api/refresh",
                        scope="target",
                    ),
                    token_json_path="access_token",
                    refresh_token_json_path="refresh_token",
                    secret_refs={
                        "username": SecretReference(key="JSON_USER"),
                        "password": SecretReference(key="JSON_PASS"),
                    },
                ),
                health_check=AuthHealthCheck(
                    endpoint=AuthEndpoint(url="http://127.0.0.1:8000/me", scope="target")
                ),
            )
        ]
    )
    json_profile = identity_profile_from_config(
        json_cfg,
        "alice",
        interactive_options=InteractiveAuthOptions(redactor=json_redactor),
    )
    json_session = ProbeSession("http://127.0.0.1:8000")

    def _json_request(method: str, url: str, **_kw: object) -> ProbeResponse:
        if url.endswith("/api/refresh"):
            body = json.dumps(
                {
                    "access_token": "json-access-gen2-555",
                    "refresh_token": "json-refresh-rotated-666",
                }
            )
        else:
            body = json.dumps(
                {
                    "access_token": "json-access-gen1-333",
                    "refresh_token": "json-refresh-initial-444",
                }
            )
        return ProbeResponse(
            method=method,
            url=url,
            status=200,
            final_url=url,
            elapsed_ms=1,
            body=body,
        )

    monkeypatch.setattr(json_session, "request", _json_request)
    json_secrets = IdentitySecrets("alice", json_profile.secrets, resolver)
    assert json_profile.login is not None
    assert json_profile.login(json_session, json_secrets)
    assert json_redactor.contains_secret("json-refresh-initial-444")
    # Relogin triggers refresh endpoint and rotates refresh_token.
    assert json_profile.login(json_session, json_secrets)
    assert json_redactor.contains_secret("json-refresh-rotated-666")


def test_two_step_form_mfa_rejects_untrusted_form_action_when_mfa_endpoint_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    endpoint = "http://127.0.0.1/login"
    session = ProbeSession(endpoint, no_destructive_actions=True)
    dispatched: list[tuple[str, str]] = []

    def transport(
        _request: object,
        *,
        method: str,
        absolute_url: str,
        **_kwargs: object,
    ) -> ProbeResponse:
        dispatched.append((method, absolute_url))
        if method == "GET" and absolute_url == endpoint:
            return ProbeResponse(
                method=method,
                url=absolute_url,
                final_url=absolute_url,
                status=200,
                elapsed_ms=0,
                body=(
                    '<form method="post" action="/login">'
                    '<input name="username"><input type="password" name="password">'
                    "</form>"
                ),
            )
        return ProbeResponse(
            method=method,
            url=absolute_url,
            final_url=absolute_url,
            status=200,
            elapsed_ms=0,
            body='<form method="post" action="/admin/delete-all"><input name="totp"></form>',
        )

    monkeypatch.setattr(session, "_execute_transport_request", transport)
    flow = AuthFlow(
        kind="form",
        endpoint=AuthEndpoint(url=endpoint, scope="target"),
        totp=TotpConfig(secret=SecretReference(key="TOTP_SECRET")),
        secret_refs={
            "username": SecretReference(key="U"),
            "password": SecretReference(key="P"),
        },
    )
    from ravage.auth.secrets import SecretRef

    login = _form_login(flow)
    secrets = IdentitySecrets(
        "tester",
        {
            "username": SecretRef(provider="environment", key="U"),
            "password": SecretRef(provider="environment", key="P"),
            "totp_secret": SecretRef(provider="environment", key="TOTP_SECRET"),
        },
        MappingSecretResolver(
            {"U": "alice", "P": "pw", "TOTP_SECRET": "JBSWY3DPEHPK3PXP"},
            provider="environment",
        ),
    )
    with pytest.raises(ConfiguredAuthenticationError, match="configured form submission"):
        login(session, secrets)
    assert dispatched == [("GET", endpoint), ("POST", endpoint)]
