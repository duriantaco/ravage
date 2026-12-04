"""Unit tests for WS2 auth/session, enterprise networking, WAF, and multi-method auth matrix."""

from __future__ import annotations

import base64
import json
import ssl
import time
from typing import TYPE_CHECKING

import pytest
from pentest_schemas.authentication import (
    AuthEndpoint,
    AuthenticationConfig,
    AuthFlow,
    AuthHealthCheck,
    AuthIdentity,
    SecretReference,
    TotpConfig,
)

from ravage.auth.authorization_matrix import (
    AuthorizationMatrixCase,
    AuthorizationMatrixPlanError,
    AuthorizationMatrixRuntimeError,
    parse_authorization_matrix_plan,
)
from ravage.auth.authorization_matrix_runtime import ManagedAuthorizationMatrix
from ravage.auth.configured import identity_profile_from_config
from ravage.auth.secrets import EnvironmentSecretResolver
from ravage.auth.sessions import (
    DEFAULT_HEALTH_CHECK_TTL_SECONDS,
    IdentityProfile,
    IdentitySecrets,
    SessionManager,
    jwt_token_is_expired,
    response_signals_session_expiry,
)
from ravage.traffic.policy import (
    RequestIntent,
    TrafficOutcome,
    TrafficPolicyConfig,
    TrafficPolicyController,
    detect_waf_challenge,
)
from ravage.web_core.http_probe import (
    ENV_CA_BUNDLE,
    ENV_UPSTREAM_PROXY,
    ProbeResponse,
    ProbeSession,
)
from ravage.web_core.scope_policy import url_in_scope_entries

if TYPE_CHECKING:
    from pathlib import Path


def _fake_jwt(exp: int) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256"}).encode()).decode().rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps({"sub": "alice", "exp": exp}).encode()).decode().rstrip("=")
    return f"{header}.{payload}.sig"


def test_scope_policy_wildcard_subdomain_and_ipv4_cidr() -> None:
    in_scope = ["https://app.example.com/", "*.example.com", "10.20.0.0/24"]
    out_of_scope = ["https://admin.example.com/"]
    assert url_in_scope_entries("https://api.example.com/v1/orders", in_scope=in_scope, out_of_scope=out_of_scope)
    assert url_in_scope_entries("https://a.b.example.com/status", in_scope=in_scope, out_of_scope=out_of_scope)
    assert not url_in_scope_entries("https://evil-example.com/", in_scope=in_scope, out_of_scope=out_of_scope)
    assert not url_in_scope_entries("https://example.com.evil.com/", in_scope=in_scope, out_of_scope=out_of_scope)
    assert not url_in_scope_entries("https://admin.example.com/users", in_scope=in_scope, out_of_scope=out_of_scope)
    assert url_in_scope_entries("http://10.20.0.42:8080/health", in_scope=in_scope, out_of_scope=out_of_scope)
    assert not url_in_scope_entries("http://10.20.1.42:8080/health", in_scope=in_scope, out_of_scope=out_of_scope)


def test_waf_challenge_detection_across_providers() -> None:
    assert detect_waf_challenge(
        status=403,
        headers={"cf-mitigated": "challenge", "server": "cloudflare"},
        body="<html>Just a moment... cf-browser-verification</html>",
    ) == "cloudflare"
    assert detect_waf_challenge(
        status=403,
        headers={"x-amzn-waf-action": "captcha"},
        body="<html>AWS WAF Challenge</html>",
    ) == "aws_waf"
    assert detect_waf_challenge(
        status=403,
        headers={"server": "AkamaiGHost"},
        body="Access Denied. Reference #18.12345.67890",
    ) == "akamai"
    assert detect_waf_challenge(
        status=406,
        headers={"x-cdn": "Imperva"},
        body="Request unsuccessful. Incapsula incident ID: 12345",
    ) == "imperva"
    assert detect_waf_challenge(status=200, headers={}, body="ok") is None
    assert detect_waf_challenge(status=403, headers={}, body="Forbidden") is None


def test_traffic_policy_records_waf_challenge_telemetry(tmp_path: Path) -> None:
    controller = TrafficPolicyController.open(
        tmp_path / "policy.json",
        target_url="https://app.example.com",
        config=TrafficPolicyConfig(mode="enforce", max_rps=100.0, max_physical_requests=20),
    )
    intent = RequestIntent("GET", "https://app.example.com/api", lane="probe")
    decision = controller.acquire(intent)
    assert decision.lease is not None
    controller.begin_dispatch(decision.lease)
    controller.complete(
        decision.lease,
        TrafficOutcome(
            status=403,
            headers={"cf-mitigated": "challenge"},
            body="Just a moment... cf-browser-verification",
        ),
    )
    snapshot = controller.snapshot()
    assert snapshot.waf_challenge_count == 1
    assert controller.budget_snapshot()["waf_challenge_detected"] is True
    assert controller.budget_snapshot()["last_waf_vendor"] == "cloudflare"


def test_http_probe_resolves_ca_bundle_and_upstream_proxy_from_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    default_ca = ssl.get_default_verify_paths().cafile
    if default_ca is None:
        import certifi  # noqa: PLC0415

        default_ca = certifi.where()
    monkeypatch.setenv(ENV_CA_BUNDLE, str(default_ca))
    monkeypatch.setenv(ENV_UPSTREAM_PROXY, "http://proxy.internal:8080")

    session = ProbeSession("https://app.example.com", allow_remote_target=True)
    assert session.ca_bundle == str(default_ca)
    assert session.upstream_proxy == "http://proxy.internal:8080"


def test_session_manager_caches_health_checks_within_ttl_and_invalidates_on_expiry() -> None:
    now = [1000.0]
    future_exp = int(time.time()) + 3600
    health_calls = [0]
    login_calls = [0]

    session = ProbeSession("http://127.0.0.1:8000")

    def _login(sess: ProbeSession, _secrets: IdentitySecrets) -> None:
        login_calls[0] += 1
        sess.default_headers["Authorization"] = f"Bearer {_fake_jwt(future_exp)}"

    def _health(_sess: ProbeSession) -> bool:
        health_calls[0] += 1
        return True

    profile = IdentityProfile(name="alice", login=_login, health_check=_health)
    manager = SessionManager(
        session,
        [profile],
        clock=lambda: now[0],
        health_check_ttl_seconds=DEFAULT_HEALTH_CHECK_TTL_SECONDS,
    )
    handle = manager.acquire("alice")
    assert login_calls[0] == 1
    initial_checks = health_calls[0]

    # Within TTL: ensure_healthy does NOT issue another HTTP health check!
    now[0] += 10.0
    manager.ensure_healthy(handle)
    assert health_calls[0] == initial_checks

    # Explicit invalidation forces re-check immediately
    assert manager.invalidate_health_cache(handle) is True
    manager.ensure_healthy(handle)
    assert health_calls[0] == initial_checks + 1

    # Signal helper recognizes 401/403/login-redirect
    assert response_signals_session_expiry(
        ProbeResponse(
            method="GET",
            url="http://127.0.0.1:8000/api",
            status=401,
            final_url="http://127.0.0.1:8000/api",
            elapsed_ms=1,
        )
    )
    assert response_signals_session_expiry(
        ProbeResponse(
            method="GET",
            url="http://127.0.0.1:8000/api",
            status=302,
            final_url="http://127.0.0.1:8000/api",
            elapsed_ms=1,
            headers={"Location": "/login?next=/api"},
        )
    )
    assert jwt_token_is_expired(_fake_jwt(int(now[0]) - 60), now=now[0]) is True
    assert jwt_token_is_expired(_fake_jwt(int(now[0]) + 3600), now=now[0]) is False


def test_configured_json_login_and_refreshable_bearer_and_two_step_totp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("API_USER", "alice@example.test")
    monkeypatch.setenv("API_PASS", "s3cr3t-pass!")
    monkeypatch.setenv("API_REFRESH", "refresh-tok-001")
    monkeypatch.setenv("API_TOTP", "JBSWY3DPEHPK3PXP")
    resolver = EnvironmentSecretResolver()

    # 1. JSON API login extracting nested access_token
    json_cfg = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="alice",
                roles=["user"],
                flow=AuthFlow(
                    kind="json_login",
                    endpoint=AuthEndpoint(url="http://127.0.0.1:8000/api/login", scope="target"),
                    token_json_path="data.access_token",
                    secret_refs={
                        "username": SecretReference(key="API_USER"),
                        "password": SecretReference(key="API_PASS"),
                    },
                ),
                health_check=AuthHealthCheck(
                    endpoint=AuthEndpoint(url="http://127.0.0.1:8000/api/me", scope="target")
                ),
            )
        ]
    )
    json_session = ProbeSession("http://127.0.0.1:8000")
    posted: list[tuple[str, object]] = []

    def _fake_request(method: str, url: str, data: object = None, **_kwargs: object) -> ProbeResponse:
        posted.append((url, data))
        return ProbeResponse(
            method=method,
            url=url,
            status=200,
            final_url=url,
            elapsed_ms=1,
            headers={"Content-Type": "application/json"},
            body=json.dumps({"data": {"access_token": "tok-json-123"}}),
        )

    monkeypatch.setattr(json_session, "request", _fake_request)
    json_profile = identity_profile_from_config(json_cfg, "alice")
    json_secrets = IdentitySecrets("alice", json_profile.secrets, resolver)
    assert json_profile.login is not None
    json_profile.login(json_session, json_secrets)
    assert posted[0][0] == "http://127.0.0.1:8000/api/login"
    assert json_session.default_headers["Authorization"] == "Bearer tok-json-123"

    # 2. Refreshable bearer token grant
    refresh_cfg = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="svc",
                roles=["service"],
                flow=AuthFlow(
                    kind="bearer",
                    refresh_endpoint=AuthEndpoint(url="http://127.0.0.1:8000/oauth/token", scope="target"),
                    grant_type="refresh_token",
                    secret_refs={
                        "refresh_token": SecretReference(key="API_REFRESH"),
                    },
                ),
                health_check=AuthHealthCheck(
                    endpoint=AuthEndpoint(url="http://127.0.0.1:8000/api/me", scope="target")
                ),
            )
        ]
    )
    refresh_session = ProbeSession("http://127.0.0.1:8000")
    calls = [0]

    def _fake_refresh_post(url: str, _data: object = None, **_kwargs: object) -> ProbeResponse:
        calls[0] += 1
        return ProbeResponse(
            method="POST",
            url=url,
            status=200,
            final_url=url,
            elapsed_ms=1,
            headers={"Content-Type": "application/json"},
            body=json.dumps({"access_token": f"fresh-tok-{calls[0]}"}),
        )

    monkeypatch.setattr(refresh_session, "post_form", _fake_refresh_post)
    refresh_profile = identity_profile_from_config(refresh_cfg, "svc")
    refresh_secrets = IdentitySecrets("svc", refresh_profile.secrets, resolver)
    assert refresh_profile.login is not None
    refresh_profile.login(refresh_session, refresh_secrets)
    assert refresh_session.default_headers["Authorization"] == "Bearer fresh-tok-1"
    refresh_profile.login(refresh_session, refresh_secrets)
    assert refresh_session.default_headers["Authorization"] == "Bearer fresh-tok-2"

    # 3. Two-step TOTP MFA form login
    mfa_cfg = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="mfa_user",
                roles=["user"],
                flow=AuthFlow(
                    kind="form",
                    endpoint=AuthEndpoint(url="http://127.0.0.1:8000/login", scope="target"),
                    totp=TotpConfig(
                        secret=SecretReference(key="API_TOTP"),
                        field_name="otp",
                        mfa_endpoint=AuthEndpoint(url="http://127.0.0.1:8000/login/mfa", scope="target"),
                    ),
                    secret_refs={
                        "username": SecretReference(key="API_USER"),
                        "password": SecretReference(key="API_PASS"),
                    },
                ),
                health_check=AuthHealthCheck(
                    endpoint=AuthEndpoint(url="http://127.0.0.1:8000/dashboard", scope="target")
                ),
            )
        ]
    )
    mfa_session = ProbeSession("http://127.0.0.1:8000")
    mfa_posts: list[tuple[str, dict[str, str]]] = []

    def _fake_get(url: str, **_kwargs: object) -> ProbeResponse:
        if url.endswith("/login/mfa"):
            return ProbeResponse(
                method="GET",
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                body='<form method="post" action="/login/mfa"><input name="otp" /></form>',
            )
        return ProbeResponse(
            method="GET",
            url=url,
            status=200,
            final_url=url,
            elapsed_ms=1,
            body='<form method="post" action="/login"><input name="username" /><input type="password" name="password" /></form>',
        )

    def _fake_mfa_post(url: str, data: dict[str, str], **_kwargs: object) -> ProbeResponse:
        mfa_posts.append((url, dict(data)))
        return ProbeResponse(method="POST", url=url, status=200, final_url=url, elapsed_ms=1, body="ok")

    monkeypatch.setattr(mfa_session, "get", _fake_get)
    monkeypatch.setattr(mfa_session, "post_form", _fake_mfa_post)
    mfa_profile = identity_profile_from_config(mfa_cfg, "mfa_user")
    mfa_secrets = IdentitySecrets("mfa_user", mfa_profile.secrets, resolver)
    assert mfa_profile.login is not None
    mfa_profile.login(mfa_session, mfa_secrets)
    assert len(mfa_posts) == 2
    assert mfa_posts[0][0] == "http://127.0.0.1:8000/login"
    assert mfa_posts[1][0] == "http://127.0.0.1:8000/login/mfa"
    assert len(mfa_posts[1][1]["otp"]) == 6


def test_authorization_matrix_opt_in_state_changing_and_no_destructive_block(
    tmp_path: Path,
) -> None:
    payload = {
        "schema": "ravage.authorization-matrix.plan.v1",
        "cases": [
            {
                "id": "update_order",
                "method": "PATCH",
                "url": "http://127.0.0.1:8000/api/orders/42",
                "owner": "alice",
                "marker_env": "ORDER_MARKER",
                "body": {"status": "shipped"},
                "expect": {"alice": "allow", "bob": "deny"},
            }
        ],
    }
    # Default rejects state-changing methods
    with pytest.raises(AuthorizationMatrixPlanError):
        parse_authorization_matrix_plan(payload, known_identities=("alice", "bob"))

    # Opt-in accepts PATCH + serialized JSON body
    plan = parse_authorization_matrix_plan(
        payload,
        known_identities=("alice", "bob"),
        allow_state_changing=True,
    )
    assert plan.cases[0].method == "PATCH"
    assert plan.cases[0].content_type == "application/json"
    assert plan.cases[0].body == '{"status": "shipped"}'

    # Direct case enforces GET-only unless allow_state_changing=True
    with pytest.raises(AuthorizationMatrixPlanError):
        AuthorizationMatrixCase(
            case_id="del_order",
            method="DELETE",
            url="http://127.0.0.1:8000/api/orders/42",
            owner="alice",
            marker_env="ORDER_MARKER",
            expect={"alice": "allow", "bob": "deny"},
        )

    # Runtime hard-blocks state-changing methods whenever no_destructive_actions=True
    class _StubOwner:
        def __init__(self, identity: str, policy: TrafficPolicyController, net: object) -> None:
            self.identity = identity
            self._policy = policy
            self.network_context = net
            self.calls: list[tuple[str, str, bytes | None, dict[str, str] | None]] = []

        def assert_traffic_policy(self, policy: TrafficPolicyController) -> None:
            assert policy is self._policy

        def request(
            self,
            method: str,
            url: str,
            *,
            data: bytes | None = None,
            headers: dict[str, str] | None = None,
            timeout_seconds: float | None = None,
        ) -> ProbeResponse:
            _ = timeout_seconds
            self.calls.append((method, url, data, headers))
            return ProbeResponse(method=method, url=url, status=200, final_url=url, elapsed_ms=1, body="ok")

        def close(self) -> None:
            pass

    policy_nd = TrafficPolicyController.open(
        tmp_path / "nd.json",
        target_url="http://127.0.0.1:8000",
        config=TrafficPolicyConfig(mode="enforce", no_destructive_actions=True),
    )
    anon = ProbeSession("http://127.0.0.1:8000", traffic_policy=policy_nd)
    matrix_nd = ManagedAuthorizationMatrix(
        owners={
            "alice": _StubOwner("alice", policy_nd, anon.network_context),  # type: ignore[dict-item]
            "bob": _StubOwner("bob", policy_nd, anon.network_context),  # type: ignore[dict-item]
        },
        roles={"alice": ("owner",), "bob": ("user",)},
        anonymous_session=anon,
        traffic_policy=policy_nd,
        initial_traffic_snapshot=policy_nd.snapshot(),
        allow_state_changing=True,
    )
    with pytest.raises(AuthorizationMatrixRuntimeError, match="no_destructive_actions"):
        matrix_nd.request("alice", "PATCH", "http://127.0.0.1:8000/api/orders/42", body="{}")

    # When no_destructive_actions=False and allow_state_changing=True, PATCH forwards cleanly
    policy_ok = TrafficPolicyController.open(
        tmp_path / "ok.json",
        target_url="http://127.0.0.1:8000",
        config=TrafficPolicyConfig(mode="enforce", no_destructive_actions=False),
    )
    anon_ok = ProbeSession("http://127.0.0.1:8000", traffic_policy=policy_ok)
    alice_ok = _StubOwner("alice", policy_ok, anon_ok.network_context)
    bob_ok = _StubOwner("bob", policy_ok, anon_ok.network_context)
    matrix_ok = ManagedAuthorizationMatrix(
        owners={"alice": alice_ok, "bob": bob_ok},  # type: ignore[dict-item]
        roles={"alice": ("owner",), "bob": ("user",)},
        anonymous_session=anon_ok,
        traffic_policy=policy_ok,
        initial_traffic_snapshot=policy_ok.snapshot(),
        allow_state_changing=True,
    )
    resp = matrix_ok.request(
        "alice",
        "PATCH",
        "http://127.0.0.1:8000/api/orders/42",
        body='{"status":"shipped"}',
        content_type="application/json",
    )
    assert resp.status == 200
    assert alice_ok.calls[0][0] == "PATCH"
    assert alice_ok.calls[0][2] == b'{"status":"shipped"}'
    assert alice_ok.calls[0][3] == {"Content-Type": "application/json"}


def test_authorization_matrix_real_session_data_kwarg_and_traffic_lane(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from ravage.auth.authorization_matrix_runtime import build_managed_authorization_matrix

    monkeypatch.setenv("TOK_ALICE", "alice-token-123456")
    monkeypatch.setenv("TOK_BOB", "bob-token-123456")

    def _bearer_identity(alias: str, env_key: str) -> AuthIdentity:
        return AuthIdentity(
            alias=alias,
            roles=["user"],
            flow=AuthFlow(
                kind="bearer",
                secret_refs={"token": SecretReference(key=env_key)},
            ),
            health_check=AuthHealthCheck(
                endpoint=AuthEndpoint(url="http://127.0.0.1:8000/api/me", scope="target")
            ),
        )

    cfg = AuthenticationConfig(
        identities=[_bearer_identity("alice", "TOK_ALICE"), _bearer_identity("bob", "TOK_BOB")]
    )
    recorded_requests: list[tuple[str, str, bytes | None]] = []

    def _fake_execute(
        self: ProbeSession,
        request: object,
        *,
        method: str,
        absolute_url: str,
        **_kwargs: object,
    ) -> ProbeResponse:
        body_bytes = getattr(request, "data", None)
        recorded_requests.append((method, absolute_url, body_bytes))
        return ProbeResponse(
            method=method,
            url=absolute_url,
            status=200,
            final_url=absolute_url,
            elapsed_ms=1,
            body="ok",
        )

    monkeypatch.setattr(ProbeSession, "_execute_transport_request", _fake_execute)

    # 1. State-changing PATCH through real ManagedAttackAuthentication + ProbeSession uses data=
    policy = TrafficPolicyController.open(
        tmp_path / "real-matrix.json",
        target_url="http://127.0.0.1:8000",
        config=TrafficPolicyConfig(mode="enforce", no_destructive_actions=False),
    )
    with build_managed_authorization_matrix(
        config=cfg,
        target_url="http://127.0.0.1:8000",
        identities=("alice", "bob"),
        timeout_seconds=5,
        allow_remote_target=False,
        in_scope=("http://127.0.0.1:8000/",),
        out_of_scope=(),
        max_rps=None,
        secret_resolver=EnvironmentSecretResolver(),
        traffic_policy=policy,
        allow_state_changing=True,
    ) as matrix:
        resp = matrix.request(
            "alice",
            "PATCH",
            "http://127.0.0.1:8000/api/orders/9",
            body='{"status":"paid"}',
            content_type="application/json",
        )
        assert resp.status == 200
        assert ("PATCH", "http://127.0.0.1:8000/api/orders/9", b'{"status":"paid"}') in recorded_requests
        anon_resp = matrix.request(
            None,
            "PATCH",
            "http://127.0.0.1:8000/api/orders/9",
            body='{"status":"anon"}',
            content_type="application/json",
        )
        assert anon_resp.status == 200
        assert ("PATCH", "http://127.0.0.1:8000/api/orders/9", b'{"status":"anon"}') in recorded_requests

    # 2. traffic_lane="authorization_matrix" permits GET query parameters under no_destructive_actions=True
    policy_ro = TrafficPolicyController.open(
        tmp_path / "real-matrix-ro.json",
        target_url="http://127.0.0.1:8000",
        config=TrafficPolicyConfig(mode="enforce", no_destructive_actions=True),
    )
    with build_managed_authorization_matrix(
        config=cfg,
        target_url="http://127.0.0.1:8000",
        identities=("alice", "bob"),
        timeout_seconds=5,
        allow_remote_target=False,
        in_scope=("http://127.0.0.1:8000/",),
        out_of_scope=(),
        max_rps=None,
        secret_resolver=EnvironmentSecretResolver(),
        traffic_policy=policy_ro,
        allow_state_changing=False,
    ) as matrix_ro:
        resp_q = matrix_ro.request("alice", "GET", "http://127.0.0.1:8000/api/orders?id=42")
        assert resp_q.status == 200
        anon_q = matrix_ro.request(None, "GET", "http://127.0.0.1:8000/api/orders?id=42")
        assert anon_q.status == 200


def test_imperva_waf_requires_block_marker_and_cidr_blocks_obfuscated_ips() -> None:
    # Ordinary application 403/406 behind Imperva CDN must NOT false-positive
    assert (
        detect_waf_challenge(
            status=403,
            headers={"x-cdn": "Imperva", "x-iinfo": "10-12345-0"},
            body="Forbidden: missing admin role",
        )
        is None
    )
    assert (
        detect_waf_challenge(
            status=406,
            headers={"x-iinfo": "10-12345-0"},
            body="Not Acceptable",
        )
        is None
    )
    assert (
        detect_waf_challenge(
            status=403,
            headers={"x-iinfo": "10-12345-0"},
            body="<html>Request unsuccessful. Please contact support.</html>",
        )
        == "imperva"
    )
    assert (
        detect_waf_challenge(
            status=403,
            headers={},
            body='<iframe src="/_Incapsula_Resource?SWJIYLWA=1"></iframe>',
        )
        == "imperva"
    )

    # CIDR out_of_scope must not be bypassed by IPv4-mapped IPv6 or legacy IPv4 forms
    in_scope = ["10.0.0.0/8", "2001:db8::/32"]
    out_of_scope = ["10.0.0.0/24", "2001:db8:dead::/48"]
    assert not url_in_scope_entries("http://[::ffff:10.0.0.5]/admin", in_scope=in_scope, out_of_scope=out_of_scope)
    assert not url_in_scope_entries("http://0x0a000005/admin", in_scope=in_scope, out_of_scope=out_of_scope)
    assert not url_in_scope_entries("http://167772165/admin", in_scope=in_scope, out_of_scope=out_of_scope)
    assert not url_in_scope_entries("http://012.0.0.5/admin", in_scope=in_scope, out_of_scope=out_of_scope)
    assert url_in_scope_entries("http://[::ffff:10.0.1.5]/ok", in_scope=in_scope, out_of_scope=out_of_scope)
    assert url_in_scope_entries("http://[2001:db8::1]/ok", in_scope=in_scope, out_of_scope=out_of_scope)
    assert not url_in_scope_entries("http://[2001:db8:dead::1]/blocked", in_scope=in_scope, out_of_scope=out_of_scope)


def test_configured_login_url_canonicalization_under_no_destructive_actions() -> None:
    from ravage.auth.interactive_flows import (
        grant_pending_configured_login,
        is_pending_configured_login,
    )

    body = b"username=alice&password=secret"
    with grant_pending_configured_login("https://APP.Example.Test:443/login#top", body):
        assert is_pending_configured_login("https://app.example.test/login", body) is True
        intent = RequestIntent("POST", "https://app.example.test/login", body=body)
        assert intent.non_destructive_restriction() == ""
        assert is_pending_configured_login("https://app.example.test/other", body) is False

    with grant_pending_configured_login("http://127.0.0.1:80", body):
        assert is_pending_configured_login("http://127.0.0.1/", body) is True


def test_session_jwt_expiry_inspects_custom_token_header_and_prefix() -> None:
    from ravage.auth.sessions import _session_bearer_jwt_expired

    expired_jwt = _fake_jwt(int(time.time()) - 120)
    fresh_jwt = _fake_jwt(int(time.time()) + 3600)

    # Direct helper checks custom header + empty prefix and custom prefix
    raw_header_session = ProbeSession("http://127.0.0.1:8000")
    raw_header_session.default_headers["X-Auth-Token"] = expired_jwt
    assert _session_bearer_jwt_expired(raw_header_session) is False
    assert (
        _session_bearer_jwt_expired(
            raw_header_session,
            token_header_name="X-Auth-Token",
            token_prefix="",
        )
        is True
    )

    prefixed_session = ProbeSession("http://127.0.0.1:8000")
    prefixed_session.default_headers["X-API-Auth"] = f"JWT {expired_jwt}"
    assert (
        _session_bearer_jwt_expired(
            prefixed_session,
            token_header_name="X-API-Auth",
            token_prefix="JWT",
        )
        is True
    )
    assert (
        _session_bearer_jwt_expired(
            prefixed_session,
            token_header_name="X-API-Auth",
            token_prefix="Token",
        )
        is False
    )

    # End-to-end with SessionManager TTL cache: expired JWT in custom header busts cache
    now = [1000.0]
    health_calls = [0]
    login_calls = [0]
    base_session = ProbeSession("http://127.0.0.1:8000")

    def _login(sess: ProbeSession, _secrets: IdentitySecrets) -> None:
        login_calls[0] += 1
        token = fresh_jwt if login_calls[0] == 1 else fresh_jwt
        sess.default_headers["X-Custom-Auth"] = f"Token {token}"

    def _health(_sess: ProbeSession) -> bool:
        health_calls[0] += 1
        return True

    profile = IdentityProfile(
        name="custom_jwt",
        login=_login,
        health_check=_health,
        token_header_name="X-Custom-Auth",
        token_prefix="Token",
    )
    manager = SessionManager(
        base_session,
        [profile],
        clock=lambda: now[0],
        health_check_ttl_seconds=DEFAULT_HEALTH_CHECK_TTL_SECONDS,
    )
    handle = manager.acquire("custom_jwt")
    initial_checks = health_calls[0]

    # Still fresh -> cache hit
    now[0] += 5.0
    manager.ensure_healthy(handle)
    assert health_calls[0] == initial_checks

    # Replace header with an expired JWT -> cache MUST be invalidated even within TTL
    handle.session.default_headers["X-Custom-Auth"] = f"Token {expired_jwt}"
    manager.ensure_healthy(handle)
    assert health_calls[0] == initial_checks + 1


def test_ordinary_403_does_not_invalidate_health_cache_ttl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = [2000.0]
    health_calls = [0]
    responses = [
        ProbeResponse(
            method="GET",
            url="http://127.0.0.1:8000/admin",
            status=403,
            final_url="http://127.0.0.1:8000/admin",
            elapsed_ms=1,
            headers={"Content-Type": "application/json"},
            body='{"error":"Forbidden: admin role required"}',
        ),
        ProbeResponse(
            method="GET",
            url="http://127.0.0.1:8000/admin",
            status=403,
            final_url="http://127.0.0.1:8000/admin",
            elapsed_ms=1,
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            body="Forbidden",
        ),
        ProbeResponse(
            method="GET",
            url="http://127.0.0.1:8000/admin",
            status=403,
            final_url="http://127.0.0.1:8000/admin",
            elapsed_ms=1,
            headers={},
            body="Your session expired, please sign in again.",
        ),
    ]

    assert response_signals_session_expiry(responses[0]) is False
    assert response_signals_session_expiry(responses[1]) is True
    assert response_signals_session_expiry(responses[2]) is True

    # End-to-end SessionManager.request: ordinary 403 preserves TTL cache; 403 with marker invalidates
    idx = [0]

    def _fake_transport(
        _self: ProbeSession,
        _request: object,
        *,
        method: str,
        absolute_url: str,
        **_kwargs: object,
    ) -> ProbeResponse:
        del method, absolute_url
        resp = responses[idx[0]]
        idx[0] += 1
        return resp

    monkeypatch.setattr(ProbeSession, "_execute_transport_request", _fake_transport)

    base = ProbeSession("http://127.0.0.1:8000")

    def _health(_sess: ProbeSession) -> bool:
        health_calls[0] += 1
        return True

    manager = SessionManager(
        base,
        [IdentityProfile(name="alice", health_check=_health)],
        clock=lambda: now[0],
        health_check_ttl_seconds=DEFAULT_HEALTH_CHECK_TTL_SECONDS,
    )
    handle = manager.acquire("alice")
    checks_after_acquire = health_calls[0]

    # 1. Ordinary 403 -> TTL cache remains warm, ensure_healthy does NOT re-run health check
    resp1 = manager.request("alice", "GET", "http://127.0.0.1:8000/admin")
    assert resp1.status == 403
    now[0] += 5.0
    manager.ensure_healthy(handle)
    assert health_calls[0] == checks_after_acquire

    # 2. 403 with WWW-Authenticate -> invalidates TTL cache, ensure_healthy re-runs health check
    resp2 = manager.request("alice", "GET", "http://127.0.0.1:8000/admin")
    assert resp2.status == 403
    manager.ensure_healthy(handle)
    assert health_calls[0] == checks_after_acquire + 1
