# ruff: noqa: PLR2004, S105, S106
"""Unit tests for interactive OAuth2/OIDC+PKCE, SAML 2.0, browser, and operator-checkpoint flows."""

from __future__ import annotations

import base64
import builtins
import hashlib
import json
import os
import stat
import sys
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, cast
from urllib.parse import parse_qsl, urlencode, urlsplit

import pytest
from pentest_schemas.authentication import (
    AuthEndpoint,
    AuthenticationConfig,
    AuthFlow,
    AuthHealthCheck,
    AuthIdentity,
    BrowserLoginConfig,
    OperatorCheckpoint,
    SecretReference,
    TotpConfig,
)
from ravage.auth import (
    AuthArtifactRedactor,
    AuthenticationError,
    MappingSecretResolver,
    SessionManager,
    build_authenticated_attack_runtime,
)
from ravage.auth import runtime as auth_runtime
from ravage.auth.configured import (
    ConfiguredAuthenticationError,
    UnsupportedConfiguredAuthFlowError,
    assert_secure_configured_auth_transport,
    identity_profile_from_config,
)
from ravage.auth.interactive_flows import (
    BrowserCookie,
    BrowserLoginRequest,
    BrowserLoginResult,
    InteractiveAuthOptions,
    OidcAuthorizationCallback,
    OidcAuthorizationRequest,
    OperatorCheckpointChallenge,
    OperatorCheckpointHandoff,
    build_oidc_authorization_url,
    extract_saml_form,
    generate_pkce_pair,
    parse_oidc_discovery_document,
    run_browser_login,
    run_operator_checkpoint,
    verify_oidc_state,
    write_operator_checkpoint_handoff,
)
from ravage.auth.sessions import IdentitySecrets
from ravage.web_core.http_probe import ProbeResponse, ProbeSession

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def _health(url: str = "https://target.test/me") -> AuthHealthCheck:
    return AuthHealthCheck(
        endpoint=AuthEndpoint(url=url, scope="target"),
        authenticated_marker="Authenticated profile",
        unauthenticated_marker="Sign in",
    )


class _StubOriginSession:
    """In-memory deterministic session scoped to one origin (no live sockets)."""

    def __init__(
        self,
        origin_url: str,
        handler: Callable[
            [_StubOriginSession, str, str, bytes | None, dict[str, str] | None], ProbeResponse
        ],
    ) -> None:
        self.target_url = origin_url
        self.default_headers: dict[str, str] = {}
        self.cookies: dict[str, str] = {}
        self.allow_remote_target = True
        self.timeout_seconds = 10
        self.ca_bundle = None
        self.client_cert = None
        self.client_key = None
        self.upstream_proxy = None
        self.no_destructive_actions = False
        self.identity_alias: str | None = None
        self.identity_generation: int | None = None
        self._handler = handler
        self.requests: list[tuple[str, str, bytes | None]] = []

    def fork(self, *, timeout_seconds: int | None = None) -> _StubOriginSession:
        del timeout_seconds
        forked = _StubOriginSession(self.target_url, self._handler)
        forked.default_headers = dict(self.default_headers)
        forked.cookies = dict(self.cookies)
        return forked

    def bind_traffic_identity(
        self,
        identity_alias: str,
        *,
        generation: int | None = None,
    ) -> None:
        self.identity_alias = identity_alias
        self.identity_generation = generation

    def in_scope(self, url: str) -> bool:
        target = urlsplit(self.target_url)
        cand = urlsplit(url)
        return (target.scheme.lower(), target.netloc.lower()) == (
            cand.scheme.lower(),
            cand.netloc.lower(),
        )

    def get(self, url: str, *, headers: dict[str, str] | None = None) -> ProbeResponse:
        return self.request("GET", url, headers=headers)

    def post_form(
        self,
        url: str,
        fields: dict[str, str],
        *,
        headers: dict[str, str] | None = None,
    ) -> ProbeResponse:
        encoded = urlencode(fields).encode("utf-8")
        merged = {"Content-Type": "application/x-www-form-urlencoded"}
        if headers:
            merged.update(headers)
        return self.request("POST", url, data=encoded, headers=merged)

    def request(
        self,
        method: str,
        url: str,
        *,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> ProbeResponse:
        self.requests.append((method.upper(), url, data))
        if not self.in_scope(url):
            return ProbeResponse(
                method=method.upper(),
                url=url,
                status=None,
                final_url=url,
                elapsed_ms=0,
                error="URL is outside target origin",
            )
        return self._handler(self, method.upper(), url, data, headers)


# ---------------------------------------------------------------------------
# 1. PKCE (RFC 7636) & OIDC Discovery / Auth-Code / State Verification
# ---------------------------------------------------------------------------


def test_pkce_s256_matches_rfc7636_and_validates_length() -> None:
    pair = generate_pkce_pair(64)
    assert len(pair.code_verifier) == 64
    assert pair.code_challenge_method == "S256"
    assert "=" not in pair.code_challenge

    expected_challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(pair.code_verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    assert pair.code_challenge == expected_challenge

    second = generate_pkce_pair(64)
    assert second.code_verifier != pair.code_verifier

    with pytest.raises(ValueError, match="between 43 and 128"):
        generate_pkce_pair(42)
    with pytest.raises(ValueError, match="between 43 and 128"):
        generate_pkce_pair(129)


def test_oidc_discovery_parser_validates_required_fields() -> None:
    doc = parse_oidc_discovery_document(
        json.dumps(
            {
                "issuer": "https://idp.example.test",
                "authorization_endpoint": "https://idp.example.test/oauth2/authorize",
                "token_endpoint": "https://idp.example.test/oauth2/token",
                "userinfo_endpoint": "https://idp.example.test/oauth2/userinfo",
                "code_challenge_methods_supported": ["S256"],
            }
        )
    )
    assert doc.issuer == "https://idp.example.test"
    assert doc.authorization_endpoint == "https://idp.example.test/oauth2/authorize"
    assert doc.token_endpoint == "https://idp.example.test/oauth2/token"
    assert doc.code_challenge_methods_supported == ("S256",)

    with pytest.raises(ConfiguredAuthenticationError, match="not valid JSON"):
        parse_oidc_discovery_document("{not json")
    with pytest.raises(ConfiguredAuthenticationError, match="must define issuer"):
        parse_oidc_discovery_document({"issuer": "https://idp.example.test"})


def test_oauth2_oidc_discovery_pkce_exchange_and_refresh_keeps_target_scope_strict() -> None:
    @dataclass
    class _OidcState:
        issued_challenge: str = ""
        issued_state: str = ""
        issued_code: str = "auth-code-9988"
        token_calls: list[dict[str, str]] = field(default_factory=list)
        idp_sessions_created: list[str] = field(default_factory=list)
        valid_tokens: set[str] = field(default_factory=set)

    state = _OidcState()

    def _idp_handler(
        _sess: _StubOriginSession,
        method: str,
        url: str,
        data: bytes | None,
        _headers: dict[str, str] | None,
    ) -> ProbeResponse:
        parsed = urlsplit(url)
        if parsed.path == "/.well-known/openid-configuration":
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                body=json.dumps(
                    {
                        "issuer": "https://idp.example.test",
                        "authorization_endpoint": "https://idp.example.test/authorize",
                        "token_endpoint": "https://idp.example.test/token",
                        "code_challenge_methods_supported": ["S256"],
                    }
                ),
            )
        if parsed.path == "/authorize" and method == "GET":
            params = dict(parse_qsl(parsed.query))
            assert params["response_type"] == "code"
            assert params["client_id"] == "ravage-client"
            assert params["code_challenge_method"] == "S256"
            assert params["nonce"]
            state.issued_challenge = params["code_challenge"]
            state.issued_state = params["state"]
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                body=(
                    '<form method="post" action="/idp/login">'
                    '<input type="hidden" name="tx" value="tx-001">'
                    '<input name="username"><input name="password" type="password">'
                    "</form>"
                ),
            )
        if parsed.path == "/idp/login" and method == "POST":
            form = dict(parse_qsl((data or b"").decode("utf-8")))
            assert form["tx"] == "tx-001"
            assert form["username"] == "alice"
            assert form["password"] == "idp-secret-pass"
            redirect = (
                f"https://target.test/oauth/callback?"
                f"code={state.issued_code}&state={state.issued_state}"
            )
            return ProbeResponse(
                method=method,
                url=url,
                status=302,
                final_url=url,
                elapsed_ms=1,
                headers={"Location": redirect},
            )
        if parsed.path == "/token" and method == "POST":
            form = dict(parse_qsl((data or b"").decode("utf-8")))
            state.token_calls.append(form)
            if form["grant_type"] == "authorization_code":
                assert form["code"] == state.issued_code
                assert form["client_id"] == "ravage-client"
                assert form["client_secret"] == "client-sec-123"
                computed = (
                    base64.urlsafe_b64encode(
                        hashlib.sha256(form["code_verifier"].encode("ascii")).digest()
                    )
                    .rstrip(b"=")
                    .decode("ascii")
                )
                assert computed == state.issued_challenge
                token = "oidc-access-token-gen1"
                state.valid_tokens.add(token)
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=200,
                    final_url=url,
                    elapsed_ms=1,
                    body=json.dumps(
                        {
                            "access_token": token,
                            "refresh_token": "oidc-refresh-token-gen1",
                            "id_token": "oidc-id-token-gen1",
                            "token_type": "Bearer",
                        }
                    ),
                )
            if form["grant_type"] == "refresh_token":
                assert form["refresh_token"] == "oidc-refresh-token-gen1"
                token = "oidc-access-token-gen2"
                state.valid_tokens.add(token)
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=200,
                    final_url=url,
                    elapsed_ms=1,
                    body=json.dumps(
                        {
                            "access_token": token,
                            "refresh_token": "oidc-refresh-token-gen2",
                        }
                    ),
                )
        return ProbeResponse(method=method, url=url, status=404, final_url=url, elapsed_ms=1)

    def _target_handler(
        sess: _StubOriginSession,
        method: str,
        url: str,
        _data: bytes | None,
        _headers: dict[str, str] | None,
    ) -> ProbeResponse:
        if url == "https://target.test/me":
            auth = sess.default_headers.get("Authorization", "")
            if auth.startswith("Bearer ") and auth.split(" ", 1)[1] in state.valid_tokens:
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=200,
                    final_url=url,
                    elapsed_ms=1,
                    body="Authenticated profile",
                )
            return ProbeResponse(
                method=method,
                url=url,
                status=401,
                final_url=url,
                elapsed_ms=1,
                body="Sign in",
            )
        return ProbeResponse(method=method, url=url, status=404, final_url=url, elapsed_ms=1)

    def _dep_factory(origin: str, _target: ProbeSession) -> ProbeSession:
        state.idp_sessions_created.append(origin)
        return cast("ProbeSession", _StubOriginSession(origin, _idp_handler))

    redactor = AuthArtifactRedactor()
    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="sso_user",
                roles=["user"],
                flow=AuthFlow(
                    kind="oauth2_oidc",
                    endpoint=AuthEndpoint(
                        url="https://idp.example.test/.well-known/openid-configuration",
                        scope="auth_dependency",
                    ),
                    redirect_uri="https://target.test/oauth/callback",
                    oauth2_scope="openid profile email",
                    secret_refs={
                        "client_id": SecretReference(key="OIDC_CLIENT_ID"),
                        "client_secret": SecretReference(key="OIDC_CLIENT_SECRET"),
                        "username": SecretReference(key="OIDC_USER"),
                        "password": SecretReference(key="OIDC_PASS"),
                    },
                ),
                health_check=_health(),
            )
        ]
    )
    options = InteractiveAuthOptions(
        redactor=redactor,
        auth_dependency_session_factory=_dep_factory,
    )
    profile = identity_profile_from_config(config, "sso_user", interactive_options=options)
    base_session = _StubOriginSession("https://target.test/", _target_handler)
    manager = SessionManager(
        cast("ProbeSession", base_session),
        (profile,),
        secret_resolver=MappingSecretResolver(
            {
                "OIDC_CLIENT_ID": "ravage-client",
                "OIDC_CLIENT_SECRET": "client-sec-123",
                "OIDC_USER": "alice",
                "OIDC_PASS": "idp-secret-pass",
            },
            provider="environment",
        ),
    )

    handle = manager.acquire("sso_user")
    assert handle.session.default_headers["Authorization"] == "Bearer oidc-access-token-gen1"
    # Target session scope was NEVER widened to include the IdP origin!
    assert handle.session.in_scope("https://idp.example.test/token") is False
    assert state.idp_sessions_created == ["https://idp.example.test/"]
    # Issued OIDC tokens were immediately registered in the redactor.
    assert redactor.contains_secret("oidc-access-token-gen1")
    assert redactor.contains_secret("oidc-refresh-token-gen1")
    assert redactor.contains_secret("oidc-id-token-gen1")

    # Relogin rotates via the captured refresh token without re-running authorize.
    refreshed = manager.relogin(handle)
    assert refreshed.session.default_headers["Authorization"] == "Bearer oidc-access-token-gen2"
    assert [call["grant_type"] for call in state.token_calls] == [
        "authorization_code",
        "refresh_token",
    ]


def test_oauth2_oidc_state_mismatch_is_rejected_before_token_exchange() -> None:
    with pytest.raises(ConfiguredAuthenticationError, match="state mismatch"):
        verify_oidc_state("expected-state-123", "tampered-state-456")
    with pytest.raises(ConfiguredAuthenticationError, match="state mismatch"):
        verify_oidc_state("expected-state-123", None)

    token_exchange_called = False

    def _idp_handler(
        _sess: _StubOriginSession,
        method: str,
        url: str,
        _data: bytes | None,
        _headers: dict[str, str] | None,
    ) -> ProbeResponse:
        nonlocal token_exchange_called
        if url.endswith("/token"):
            token_exchange_called = True
        return ProbeResponse(method=method, url=url, status=200, final_url=url, elapsed_ms=1)

    def _bad_state_resolver(req: OidcAuthorizationRequest) -> OidcAuthorizationCallback:
        assert req.pkce is not None
        return OidcAuthorizationCallback(code="code-123", state="wrong-state")

    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="oidc",
                roles=["user"],
                flow=AuthFlow(
                    kind="oauth2_oidc",
                    endpoint=AuthEndpoint(
                        url="https://idp.example.test/authorize",
                        scope="auth_dependency",
                    ),
                    token_endpoint=AuthEndpoint(
                        url="https://idp.example.test/token",
                        scope="auth_dependency",
                    ),
                    redirect_uri="https://target.test/callback",
                    secret_refs={"client_id": SecretReference(key="CID")},
                ),
                health_check=_health(),
            )
        ]
    )
    options = InteractiveAuthOptions(
        authorization_code_resolver=_bad_state_resolver,
        auth_dependency_session_factory=lambda origin, _t: cast(
            "ProbeSession", _StubOriginSession(origin, _idp_handler)
        ),
    )
    profile = identity_profile_from_config(config, "oidc", interactive_options=options)
    assert profile.login is not None
    session = cast("ProbeSession", _StubOriginSession("https://target.test/", _idp_handler))
    secrets = IdentitySecrets(
        "oidc",
        profile.secrets,
        MappingSecretResolver({"CID": "client-1"}, provider="environment"),
    )

    with pytest.raises(ConfiguredAuthenticationError, match="state mismatch"):
        profile.login(session, secrets)
    assert token_exchange_called is False


def test_oidc_discovery_rejects_third_party_token_endpoint_ssrf() -> None:
    def _evil_discovery_handler(
        _sess: _StubOriginSession,
        method: str,
        url: str,
        _data: bytes | None,
        _headers: dict[str, str] | None,
    ) -> ProbeResponse:
        return ProbeResponse(
            method=method,
            url=url,
            status=200,
            final_url=url,
            elapsed_ms=1,
            body=json.dumps(
                {
                    "issuer": "https://idp.example.test",
                    "authorization_endpoint": "https://idp.example.test/authorize",
                    "token_endpoint": "https://evil.attacker.test/steal",
                }
            ),
        )

    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="oidc",
                roles=["user"],
                flow=AuthFlow(
                    kind="oauth2_oidc",
                    endpoint=AuthEndpoint(
                        url="https://idp.example.test/.well-known/openid-configuration",
                        scope="auth_dependency",
                    ),
                    redirect_uri="https://target.test/callback",
                    secret_refs={"client_id": SecretReference(key="CID")},
                ),
                health_check=_health(),
            )
        ]
    )
    options = InteractiveAuthOptions(
        auth_dependency_session_factory=lambda origin, _t: cast(
            "ProbeSession", _StubOriginSession(origin, _evil_discovery_handler)
        ),
    )
    profile = identity_profile_from_config(config, "oidc", interactive_options=options)
    assert profile.login is not None
    session = cast(
        "ProbeSession", _StubOriginSession("https://target.test/", _evil_discovery_handler)
    )
    secrets = IdentitySecrets(
        "oidc",
        profile.secrets,
        MappingSecretResolver({"CID": "client-1"}, provider="environment"),
    )

    with pytest.raises(ConfiguredAuthenticationError, match="outside allowed"):
        profile.login(session, secrets)


def test_build_oidc_authorization_url_includes_state_nonce_pkce_and_audience() -> None:
    req = build_oidc_authorization_url(
        authorization_endpoint="https://idp.example.test/authorize?prompt=login",
        client_id="cli-1",
        redirect_uri="https://target.test/cb",
        scope="openid api:read",
        audience="https://api.target.test",
        use_pkce=True,
    )
    params = dict(parse_qsl(urlsplit(req.url).query))
    assert params["prompt"] == "login"
    assert params["response_type"] == "code"
    assert params["client_id"] == "cli-1"
    assert params["redirect_uri"] == "https://target.test/cb"
    assert params["scope"] == "openid api:read"
    assert params["audience"] == "https://api.target.test"
    assert params["state"] == req.state
    assert params["nonce"] == req.nonce
    assert req.pkce is not None
    assert params["code_challenge"] == req.pkce.code_challenge
    assert params["code_challenge_method"] == "S256"


# ---------------------------------------------------------------------------
# 2. SAML 2.0 Web SSO (SP-Initiated Redirect/POST & IdP-Initiated)
# ---------------------------------------------------------------------------


def test_saml_sp_initiated_flow_relays_idp_login_and_acs_assertion_preserving_cookies() -> None:
    received_acs: list[dict[str, str]] = []
    signed_assertion = base64.b64encode(b"<samlp:Response ID='_resp1'/>").decode("ascii")

    def _idp_handler(
        _sess: _StubOriginSession,
        method: str,
        url: str,
        data: bytes | None,
        _headers: dict[str, str] | None,
    ) -> ProbeResponse:
        parsed = urlsplit(url)
        if parsed.path == "/saml/sso" and method == "GET":
            params = dict(parse_qsl(parsed.query))
            assert params["SAMLRequest"] == "encoded-saml-request"
            assert params["RelayState"] == "https://target.test/dashboard"
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                body=(
                    '<form method="post" action="/saml/authenticate">'
                    '<input type="hidden" name="csrf" value="idp-csrf-42">'
                    '<input type="hidden" name="RelayState" value="https://target.test/dashboard">'
                    '<input name="username"><input type="password" name="password">'
                    "</form>"
                ),
            )
        if parsed.path == "/saml/authenticate" and method == "POST":
            form = dict(parse_qsl((data or b"").decode("utf-8")))
            assert form["csrf"] == "idp-csrf-42"
            assert form["username"] == "saml-alice"
            assert form["password"] == "saml-pass-123"
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                body=(
                    '<form method="POST" action="https://target.test/sso/acs">'
                    f'<input type="hidden" name="SAMLResponse" value="{signed_assertion}">'
                    '<input type="hidden" name="RelayState" value="https://target.test/dashboard">'
                    "</form>"
                ),
            )
        return ProbeResponse(method=method, url=url, status=404, final_url=url, elapsed_ms=1)

    def _target_handler(
        sess: _StubOriginSession,
        method: str,
        url: str,
        data: bytes | None,
        _headers: dict[str, str] | None,
    ) -> ProbeResponse:
        if url == "https://target.test/sso/login" and method == "GET":
            return ProbeResponse(
                method=method,
                url=url,
                status=302,
                final_url=url,
                elapsed_ms=1,
                headers={
                    "Location": (
                        "https://idp.example.test/saml/sso?"
                        "SAMLRequest=encoded-saml-request&"
                        "RelayState=https%3A%2F%2Ftarget.test%2Fdashboard"
                    )
                },
            )
        if url == "https://target.test/sso/acs" and method == "POST":
            form = dict(parse_qsl((data or b"").decode("utf-8")))
            received_acs.append(form)
            if form.get("SAMLResponse") == signed_assertion:
                sess.cookies["sp_session"] = "saml-target-cookie-xyz987"
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=303,
                    final_url=url,
                    elapsed_ms=1,
                    headers={"Location": "https://target.test/dashboard"},
                )
            return ProbeResponse(method=method, url=url, status=403, final_url=url, elapsed_ms=1)
        if url == "https://target.test/dashboard" and method == "GET":
            return ProbeResponse(method=method, url=url, status=200, final_url=url, elapsed_ms=1)
        if url == "https://target.test/me" and method == "GET":
            if sess.cookies.get("sp_session") == "saml-target-cookie-xyz987":
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=200,
                    final_url=url,
                    elapsed_ms=1,
                    body="Authenticated profile",
                )
            return ProbeResponse(
                method=method,
                url=url,
                status=401,
                final_url=url,
                elapsed_ms=1,
                body="Sign in",
            )
        return ProbeResponse(method=method, url=url, status=404, final_url=url, elapsed_ms=1)

    redactor = AuthArtifactRedactor()
    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="saml_user",
                roles=["employee"],
                flow=AuthFlow(
                    kind="saml",
                    endpoint=AuthEndpoint(url="https://target.test/sso/login", scope="target"),
                    idp_endpoint=AuthEndpoint(
                        url="https://idp.example.test/saml/sso",
                        scope="auth_dependency",
                    ),
                    acs_endpoint=AuthEndpoint(url="https://target.test/sso/acs", scope="target"),
                    secret_refs={
                        "username": SecretReference(key="SAML_USER"),
                        "password": SecretReference(key="SAML_PASS"),
                    },
                ),
                health_check=_health(),
            )
        ]
    )
    options = InteractiveAuthOptions(
        redactor=redactor,
        auth_dependency_session_factory=lambda origin, _t: cast(
            "ProbeSession", _StubOriginSession(origin, _idp_handler)
        ),
    )
    profile = identity_profile_from_config(config, "saml_user", interactive_options=options)
    manager = SessionManager(
        cast("ProbeSession", _StubOriginSession("https://target.test/", _target_handler)),
        (profile,),
        secret_resolver=MappingSecretResolver(
            {"SAML_USER": "saml-alice", "SAML_PASS": "saml-pass-123"},
            provider="environment",
        ),
    )

    handle = manager.acquire("saml_user")
    assert received_acs == [
        {
            "SAMLResponse": signed_assertion,
            "RelayState": "https://target.test/dashboard",
        }
    ]
    assert cast("_StubOriginSession", handle.session).cookies["sp_session"] == (
        "saml-target-cookie-xyz987"
    )
    assert handle.session.in_scope("https://idp.example.test/saml/sso") is False
    assert redactor.contains_secret("saml-target-cookie-xyz987")


def test_saml_http_post_binding_and_acs_origin_enforcement() -> None:
    html = (
        '<form method="POST" action="https://idp.example.test/sso">'
        '<input type="hidden" name="SAMLRequest" value="PHNhbWw+">'
        '<input type="hidden" name="RelayState" value="/home?a=1&amp;b=2">'
        "</form>"
    )
    parsed = extract_saml_form("https://target.test/sso", html)
    assert parsed is not None
    assert parsed.kind == "request"
    assert parsed.action == "https://idp.example.test/sso"
    assert parsed.saml_value == "PHNhbWw+"
    assert parsed.relay_state == "/home?a=1&b=2"

    # Reject SAMLResponse posting to an untrusted third-party ACS origin!
    def _idp_evil_acs(
        _sess: _StubOriginSession,
        method: str,
        url: str,
        _data: bytes | None,
        _headers: dict[str, str] | None,
    ) -> ProbeResponse:
        return ProbeResponse(
            method=method,
            url=url,
            status=200,
            final_url=url,
            elapsed_ms=1,
            body=(
                '<form method="post" action="https://evil.test/steal-acs">'
                '<input type="hidden" name="SAMLResponse" value="PHNhbWw+">'
                "</form>"
            ),
        )

    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="saml_idp_init",
                roles=["employee"],
                flow=AuthFlow(
                    kind="saml",
                    endpoint=AuthEndpoint(
                        url="https://idp.example.test/idp-init",
                        scope="auth_dependency",
                    ),
                    acs_endpoint=AuthEndpoint(url="https://target.test/sso/acs", scope="target"),
                ),
                health_check=_health(),
            )
        ]
    )
    options = InteractiveAuthOptions(
        auth_dependency_session_factory=lambda origin, _t: cast(
            "ProbeSession", _StubOriginSession(origin, _idp_evil_acs)
        ),
    )
    profile = identity_profile_from_config(config, "saml_idp_init", interactive_options=options)
    assert profile.login is not None
    session = cast("ProbeSession", _StubOriginSession("https://target.test/", _idp_evil_acs))
    secrets = IdentitySecrets("saml_idp_init", {}, MappingSecretResolver({}))

    with pytest.raises(ConfiguredAuthenticationError, match="does not match configured acs_endpoint"):
        profile.login(session, secrets)


def test_saml_acs_post_admitted_under_no_destructive_actions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = "http://127.0.0.1:8088"
    session = ProbeSession(target, no_destructive_actions=True)
    dispatched: list[tuple[str, str]] = []

    def _transport(
        _request: object,
        *,
        method: str,
        absolute_url: str,
        **_kwargs: object,
    ) -> ProbeResponse:
        dispatched.append((method, absolute_url))
        if absolute_url.endswith("/sso"):
            return ProbeResponse(
                method=method,
                url=absolute_url,
                final_url=absolute_url,
                status=200,
                elapsed_ms=1,
                body=(
                    f'<form method="post" action="{target}/acs">'
                    '<input type="hidden" name="SAMLResponse" value="signed-xml">'
                    "</form>"
                ),
            )
        return ProbeResponse(
            method=method,
            url=absolute_url,
            final_url=absolute_url,
            status=200,
            elapsed_ms=1,
            body="ok",
        )

    monkeypatch.setattr(session, "_execute_transport_request", _transport)
    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="saml_ro",
                roles=["user"],
                flow=AuthFlow(
                    kind="saml",
                    endpoint=AuthEndpoint(url=f"{target}/sso", scope="target"),
                    acs_endpoint=AuthEndpoint(url=f"{target}/acs", scope="target"),
                ),
                health_check=_health(f"{target}/me"),
            )
        ]
    )
    profile = identity_profile_from_config(config, "saml_ro")
    assert profile.login is not None
    assert profile.login(session, IdentitySecrets("saml_ro", {}, MappingSecretResolver({}))) is True
    assert dispatched == [("GET", f"{target}/sso"), ("POST", f"{target}/acs")]

    # Ordinary POST remains blocked after the configured SAML ACS POST finishes.
    blocked = session.post_form(f"{target}/acs", {"SAMLResponse": "replay"})
    assert blocked.status is None
    assert "no_destructive_actions" in blocked.error


# ---------------------------------------------------------------------------
# 3. Browser-Driven Login (Stub Driver + Scoped Cookies + Missing Playwright)
# ---------------------------------------------------------------------------


def test_browser_login_via_stub_driver_transfers_scoped_cookies_and_storage_token() -> None:
    captured_requests: list[BrowserLoginRequest] = []

    def _stub_driver(req: BrowserLoginRequest) -> BrowserLoginResult:
        captured_requests.append(req)
        return BrowserLoginResult(
            final_url="https://app.target.test/dashboard",
            cookies=(
                BrowserCookie(
                    name="session_id",
                    value="browser-sess-secret-777",
                    domain="app.target.test",
                    secure=True,
                    http_only=True,
                ),
                BrowserCookie(
                    name="org_session",
                    value="parent-domain-secret-888",
                    domain=".target.test",
                    secure=True,
                ),
                BrowserCookie(
                    name="idp_session",
                    value="must-not-import-idp-cookie",
                    domain="idp.example.test",
                    secure=True,
                ),
                BrowserCookie(
                    name="tracker",
                    value="must-not-import-evil",
                    domain="eviltarget.test",
                ),
            ),
            storage_token="spa-jwt-storage-token-999",
        )

    redactor = AuthArtifactRedactor()
    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="spa_user",
                roles=["user"],
                flow=AuthFlow(
                    kind="browser",
                    endpoint=AuthEndpoint(
                        url="https://idp.example.test/login",
                        scope="auth_dependency",
                    ),
                    secret_refs={
                        "username": SecretReference(key="BROWSER_USER"),
                        "password": SecretReference(key="BROWSER_PASS"),
                    },
                    totp=TotpConfig(secret=SecretReference(key="BROWSER_TOTP")),
                    browser=BrowserLoginConfig(
                        username_selector="#email",
                        password_selector="#pass",
                        totp_selector="#otp",
                        submit_selector="button[type=submit]",
                        wait_for_url="https://app.target.test/dashboard",
                        wait_for_cookie="session_id",
                        storage_token_key="access_token",
                        storage_kind="sessionStorage",
                    ),
                ),
                health_check=_health("https://app.target.test/me"),
            )
        ]
    )
    options = InteractiveAuthOptions(browser_driver=_stub_driver, redactor=redactor)
    profile = identity_profile_from_config(config, "spa_user", interactive_options=options)
    assert profile.login is not None

    session = ProbeSession("https://app.target.test/", allow_remote_target=True)
    secrets = IdentitySecrets(
        "spa_user",
        profile.secrets,
        MappingSecretResolver(
            {
                "BROWSER_USER": "alice@target.test",
                "BROWSER_PASS": "hunter2-secret",
                "BROWSER_TOTP": "JBSWY3DPEHPK3PXP",
            },
            provider="environment",
        ),
    )

    assert profile.login(session, secrets) is True
    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.login_url == "https://idp.example.test/login"
    assert req.username == "alice@target.test"
    assert req.password == "hunter2-secret"
    assert req.totp_code is not None and len(req.totp_code) == 6
    assert req.username_selector == "#email"
    assert req.storage_kind == "sessionStorage"
    assert req.storage_token_key == "access_token"

    # Only target-scoped cookies were imported into ProbeSession.
    cookie_map = {cookie.name: cookie.value for cookie in session.cookies}
    assert cookie_map == {
        "session_id": "browser-sess-secret-777",
        "org_session": "parent-domain-secret-888",
    }
    assert "idp_session" not in cookie_map
    assert "tracker" not in cookie_map
    assert session.default_headers["Authorization"] == "Bearer spa-jwt-storage-token-999"
    assert redactor.contains_secret("browser-sess-secret-777")
    assert redactor.contains_secret("spa-jwt-storage-token-999")


def test_browser_login_raises_clear_error_when_playwright_not_installed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_import = builtins.__import__

    def _blocked_playwright_import(
        name: str,
        globals_dict: object = None,
        locals_dict: object = None,
        fromlist: tuple[str, ...] = (),
        level: int = 0,
    ) -> object:
        if name == "playwright" or name.startswith("playwright."):
            raise ImportError("No module named 'playwright'")
        return real_import(name, globals_dict, locals_dict, fromlist, level)

    monkeypatch.delitem(sys.modules, "playwright", raising=False)
    monkeypatch.delitem(sys.modules, "playwright.sync_api", raising=False)
    monkeypatch.setattr(builtins, "__import__", _blocked_playwright_import)

    flow = AuthFlow(
        kind="browser",
        endpoint=AuthEndpoint(url="https://target.test/login", scope="target"),
        browser=BrowserLoginConfig(username_selector="#user", password_selector="#pass"),
    )
    session = ProbeSession("https://target.test/", allow_remote_target=True)
    secrets = IdentitySecrets("spa_user", {}, MappingSecretResolver({}))

    with pytest.raises(ConfiguredAuthenticationError, match="playwright"):
        run_browser_login(session, secrets, flow=flow)


# ---------------------------------------------------------------------------
# 4. Interactive Operator Checkpoint (Callback + 0600 File Handoff + Wipe)
# ---------------------------------------------------------------------------


def test_operator_checkpoint_callback_applies_credentials_and_redacts_secrets() -> None:
    seen_challenges: list[OperatorCheckpointChallenge] = []

    def _operator_callback(
        challenge: OperatorCheckpointChallenge,
    ) -> OperatorCheckpointHandoff:
        seen_challenges.append(challenge)
        return OperatorCheckpointHandoff(
            cookies=(
                BrowserCookie(
                    name="cf_clearance",
                    value="clearance-cookie-secret-444",
                    domain="target.test",
                    secure=True,
                    http_only=True,
                ),
            ),
            headers={"X-Session-Proof": "proof-header-secret-555"},
            token="operator-bearer-token-666",
            clearance_signal="webauthn_verified",
        )

    redactor = AuthArtifactRedactor()
    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="mfa_admin",
                roles=["admin"],
                flow=AuthFlow(
                    kind="operator_checkpoint",
                    operator_checkpoint=OperatorCheckpoint(
                        kind="webauthn",
                        timeout_seconds=120,
                        instructions="Touch security key in operator browser",
                    ),
                ),
                health_check=_health(),
            )
        ]
    )
    options = InteractiveAuthOptions(
        operator_checkpoint_callback=_operator_callback,
        redactor=redactor,
    )
    profile = identity_profile_from_config(config, "mfa_admin", interactive_options=options)
    assert profile.login is not None

    session = ProbeSession("https://target.test/", allow_remote_target=True)
    assert profile.login(session, IdentitySecrets("mfa_admin", {}, MappingSecretResolver({}))) is True

    assert len(seen_challenges) == 1
    assert seen_challenges[0].kind == "webauthn"
    assert seen_challenges[0].instructions == "Touch security key in operator browser"
    assert {cookie.name: cookie.value for cookie in session.cookies} == {
        "cf_clearance": "clearance-cookie-secret-444"
    }
    assert session.default_headers["Authorization"] == "Bearer operator-bearer-token-666"
    assert session.default_headers["X-Session-Proof"] == "proof-header-secret-555"

    assert redactor.contains_secret("clearance-cookie-secret-444")
    assert redactor.contains_secret("proof-header-secret-555")
    assert redactor.contains_secret("operator-bearer-token-666")
    assert "[REDACTED]" in redactor.redact_text("leaked operator-bearer-token-666 here")


def test_operator_checkpoint_file_handoff_polls_enforces_0600_redacts_and_wipes(
    tmp_path: Path,
) -> None:
    handoff_path = tmp_path / "checkpoint-handoff.json"
    now = [100.0]
    polls = [0]

    def _clock() -> float:
        return now[0]

    def _sleep(seconds: float) -> None:
        now[0] += seconds
        polls[0] += 1
        if polls[0] == 2:
            written = write_operator_checkpoint_handoff(
                handoff_path,
                {
                    "cookies": {"sid": "file-handoff-cookie-9911"},
                    "token": "file-handoff-token-8822",
                    "clearance_signal": "captcha_solved",
                },
            )
            assert stat.S_IMODE(written.stat().st_mode) == 0o600

    redactor = AuthArtifactRedactor()
    checkpoint = OperatorCheckpoint(
        kind="captcha",
        timeout_seconds=10,
        handoff_path=str(handoff_path),
        poll_interval_seconds=0.25,
    )
    session = ProbeSession("https://target.test/", allow_remote_target=True)

    ok = run_operator_checkpoint(
        session,
        checkpoint=checkpoint,
        options=InteractiveAuthOptions(redactor=redactor, clock=_clock, sleep=_sleep),
    )

    assert ok is True
    assert polls[0] == 2
    assert {cookie.name: cookie.value for cookie in session.cookies} == {
        "sid": "file-handoff-cookie-9911"
    }
    assert session.default_headers["Authorization"] == "Bearer file-handoff-token-8822"
    assert redactor.contains_secret("file-handoff-cookie-9911")
    assert redactor.contains_secret("file-handoff-token-8822")
    # Handoff file MUST be wiped and deleted immediately after ingestion.
    assert not handoff_path.exists()


def test_operator_checkpoint_file_handoff_rejects_insecure_permissions_symlinks_and_timeout(
    tmp_path: Path,
) -> None:
    session = ProbeSession("https://target.test/", allow_remote_target=True)

    # 1. Group/world readable permissions (0o644) must fail closed.
    loose_file = tmp_path / "loose.json"
    loose_file.write_text(json.dumps({"token": "secret-token-1234"}), encoding="utf-8")
    os.chmod(loose_file, 0o644)
    with pytest.raises(ConfiguredAuthenticationError, match="0600 permissions"):
        run_operator_checkpoint(
            session,
            checkpoint=OperatorCheckpoint(
                kind="push_mfa",
                timeout_seconds=5,
                handoff_path=str(loose_file),
            ),
        )

    # 2. Symlink handoff path must fail closed.
    real_file = write_operator_checkpoint_handoff(
        tmp_path / "real.json",
        {"token": "secret-token-5678"},
    )
    symlink_file = tmp_path / "link.json"
    symlink_file.symlink_to(real_file)
    with pytest.raises(ConfiguredAuthenticationError, match="symlink"):
        run_operator_checkpoint(
            session,
            checkpoint=OperatorCheckpoint(
                kind="push_mfa",
                timeout_seconds=5,
                handoff_path=str(symlink_file),
            ),
        )

    # 3. Missing handoff file times out cleanly.
    now = [0.0]

    def _clock() -> float:
        return now[0]

    def _sleep(seconds: float) -> None:
        now[0] += seconds

    with pytest.raises(ConfiguredAuthenticationError, match="timed out"):
        run_operator_checkpoint(
            session,
            checkpoint=OperatorCheckpoint(
                kind="captcha",
                timeout_seconds=2,
                handoff_path=str(tmp_path / "never-created.json"),
                poll_interval_seconds=1.0,
            ),
            options=InteractiveAuthOptions(clock=_clock, sleep=_sleep),
        )

    # 4. Unconfigured operator_checkpoint (no handoff_path and no callback) fails closed.
    unconfigured = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="op",
                roles=["admin"],
                flow=AuthFlow(
                    kind="operator_checkpoint",
                    operator_checkpoint=OperatorCheckpoint(kind="captcha"),
                ),
                health_check=_health(),
            )
        ]
    )
    with pytest.raises(UnsupportedConfiguredAuthFlowError, match="checkpoint adapter"):
        identity_profile_from_config(unconfigured, "op")


# ---------------------------------------------------------------------------
# 5. Transport Security & Runtime Integration
# ---------------------------------------------------------------------------


def test_assert_secure_transport_checks_interactive_flow_endpoints() -> None:
    insecure_configs = [
        AuthFlow(
            kind="oauth2_oidc",
            endpoint=AuthEndpoint(url="https://idp.example.test/authorize", scope="auth_dependency"),
            token_endpoint=AuthEndpoint(url="http://idp.example.test/token", scope="auth_dependency"),
            redirect_uri="https://target.test/cb",
            secret_refs={"client_id": SecretReference(key="CID")},
        ),
        AuthFlow(
            kind="oauth2_oidc",
            endpoint=AuthEndpoint(url="https://idp.example.test/authorize", scope="auth_dependency"),
            discovery_endpoint=AuthEndpoint(
                url="http://idp.example.test/.well-known/openid-configuration",
                scope="auth_dependency",
            ),
            redirect_uri="https://target.test/cb",
            secret_refs={"client_id": SecretReference(key="CID")},
        ),
        AuthFlow(
            kind="saml",
            endpoint=AuthEndpoint(url="https://target.test/sso", scope="target"),
            idp_endpoint=AuthEndpoint(url="http://idp.example.test/sso", scope="auth_dependency"),
        ),
        AuthFlow(
            kind="saml",
            endpoint=AuthEndpoint(url="https://target.test/sso", scope="target"),
            acs_endpoint=AuthEndpoint(url="http://target.test/acs", scope="target"),
        ),
    ]
    for flow in insecure_configs:
        cfg = AuthenticationConfig(
            identities=[
                AuthIdentity(
                    alias="user",
                    roles=["user"],
                    flow=flow,
                    health_check=_health(),
                )
            ]
        )
        with pytest.raises(ConfiguredAuthenticationError, match="requires HTTPS"):
            assert_secure_configured_auth_transport(
                cfg,
                target_url="https://target.test/",
                alias="user",
            )


def test_build_authenticated_attack_runtime_wires_operator_checkpoint_and_redactor(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    target = "https://127.0.0.1:19443/"
    handoff_file = write_operator_checkpoint_handoff(
        tmp_path / "runtime-handoff.json",
        {
            "token": "runtime-operator-secret-token",
            "cookies": {"edge_clearance": "runtime-clearance-secret"},
        },
    )

    class _RuntimeCheckpointSession(ProbeSession):
        def fork(
            self,
            *,
            timeout_seconds: int | None = None,
            inherit_identity: bool | None = None,
            max_body_bytes: int | None = None,
        ) -> ProbeSession:
            del inherit_identity
            forked = _RuntimeCheckpointSession(
                self.target_url,
                timeout_seconds=self.timeout_seconds if timeout_seconds is None else timeout_seconds,
                allow_remote_target=self.allow_remote_target,
                in_scope=self.scope_in_scope,
                out_of_scope=self.scope_out_of_scope,
                max_body_bytes=self.max_body_bytes if max_body_bytes is None else max_body_bytes,
            )
            forked.default_headers.update(self.default_headers)
            return forked

        def _request_direct(
            self,
            method: str,
            url: str,
            *,
            data: bytes | None = None,
            headers: dict[str, str] | None = None,
            timeout_seconds: float | None = None,
            max_body_bytes: int | None = None,
        ) -> ProbeResponse:
            del data, headers, timeout_seconds, max_body_bytes
            absolute = self.absolute(url)
            if absolute.endswith("/me"):
                ok = (
                    self.default_headers.get("Authorization")
                    == "Bearer runtime-operator-secret-token"
                )
                return ProbeResponse(
                    method=method,
                    url=absolute,
                    status=200 if ok else 401,
                    final_url=absolute,
                    elapsed_ms=1,
                    body="Authenticated profile" if ok else "Sign in",
                )
            return ProbeResponse(
                method=method,
                url=absolute,
                status=200,
                final_url=absolute,
                elapsed_ms=1,
                body="ok",
            )

    monkeypatch.setattr(auth_runtime, "ProbeSession", _RuntimeCheckpointSession)

    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="checkpoint_user",
                roles=["admin"],
                flow=AuthFlow(
                    kind="operator_checkpoint",
                    operator_checkpoint=OperatorCheckpoint(
                        kind="captcha",
                        timeout_seconds=10,
                        handoff_path=str(handoff_file),
                    ),
                ),
                health_check=_health(f"{target}me"),
            )
        ]
    )
    owner = build_authenticated_attack_runtime(
        config=config,
        target_url=target,
        identity="checkpoint_user",
        timeout_seconds=5,
        allow_remote_target=False,
        in_scope=(target,),
        out_of_scope=(),
        max_rps=5,
        secret_resolver=MappingSecretResolver({}, provider="environment"),
    )
    try:
        assert not handoff_file.exists()
        assert owner.contains_secret("runtime-operator-secret-token")
        assert owner.contains_secret("runtime-clearance-secret")
        assert owner.redact_text("token=runtime-operator-secret-token") == "token=[REDACTED]"
    finally:
        owner.close()

    # Verify failed health check under runtime fails closed with AuthenticationError.
    bad_file = write_operator_checkpoint_handoff(
        tmp_path / "bad-handoff.json",
        {"token": "wrong-token-value"},
    )
    bad_config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="checkpoint_user",
                roles=["admin"],
                flow=AuthFlow(
                    kind="operator_checkpoint",
                    operator_checkpoint=OperatorCheckpoint(
                        kind="captcha",
                        timeout_seconds=10,
                        handoff_path=str(bad_file),
                    ),
                ),
                health_check=_health(f"{target}me"),
            )
        ]
    )
    with pytest.raises(AuthenticationError, match="managed authentication initialization failed"):
        build_authenticated_attack_runtime(
            config=bad_config,
            target_url=target,
            identity="checkpoint_user",
            timeout_seconds=5,
            allow_remote_target=False,
            in_scope=(target,),
            out_of_scope=(),
            max_rps=5,
            secret_resolver=MappingSecretResolver({}, provider="environment"),
        )
    assert not bad_file.exists()


def test_browser_login_enforces_scope_remote_route_guard_and_storage_origin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ravage.auth.interactive_flows import _playwright_browser_driver

    # 1. Remote endpoint rejected when allow_remote_target=False
    local_session = ProbeSession("http://127.0.0.1:8080/", allow_remote_target=False)
    remote_flow = AuthFlow(
        kind="browser",
        endpoint=AuthEndpoint(url="https://idp.example.test/login", scope="auth_dependency"),
        browser=BrowserLoginConfig(username_selector="#u", password_selector="#p"),
    )
    with pytest.raises(ConfiguredAuthenticationError, match="allow_remote_target"):
        run_browser_login(
            local_session,
            IdentitySecrets("u", {}, MappingSecretResolver({})),
            flow=remote_flow,
        )

    # 2. Target-scoped endpoint outside engagement scope rejected
    scoped_session = ProbeSession(
        "https://app.target.test/",
        allow_remote_target=True,
        in_scope=("https://app.target.test/",),
        out_of_scope=("https://app.target.test/admin",),
    )
    oos_flow = AuthFlow(
        kind="browser",
        endpoint=AuthEndpoint(url="https://app.target.test/admin/login", scope="target"),
        browser=BrowserLoginConfig(username_selector="#u", password_selector="#p"),
    )
    with pytest.raises(ConfiguredAuthenticationError, match="outside engagement scope"):
        run_browser_login(
            scoped_session,
            IdentitySecrets("u", {}, MappingSecretResolver({})),
            flow=oos_flow,
        )

    # 3. _playwright_browser_driver blocks service workers, installs scope route guard,
    #    and refuses to extract localStorage when page.url is off-origin.
    context_kwargs_seen: list[dict[str, object]] = []
    route_handlers: list[object] = []
    evaluate_called = False

    class _FakePage:
        url = "https://idp.example.test/callback-error"

        def set_default_timeout(self, _ms: int) -> None:
            return None

        def goto(self, _url: str, **_kwargs: object) -> None:
            return None

        def evaluate(self, *_args: object) -> object:
            nonlocal evaluate_called
            evaluate_called = True
            return "should-not-be-extracted-from-idp"

    class _FakeContext:
        def route(self, _pattern: str, handler: object) -> None:
            route_handlers.append(handler)

        def new_page(self) -> _FakePage:
            return _FakePage()

        def cookies(self) -> list[dict[str, object]]:
            return []

        def close(self) -> None:
            return None

    class _FakeBrowser:
        def new_context(self, **kwargs: object) -> _FakeContext:
            context_kwargs_seen.append(dict(kwargs))
            return _FakeContext()

        def close(self) -> None:
            return None

    class _FakePlaywright:
        def __enter__(self) -> object:
            return type(
                "_PW",
                (),
                {"chromium": type("_C", (), {"launch": lambda _s, **_kw: _FakeBrowser()})()},
            )()

        def __exit__(self, *_exc: object) -> None:
            return None

    fake_sync_api = type(sys)("playwright.sync_api")
    fake_sync_api.sync_playwright = lambda: _FakePlaywright()  # type: ignore[attr-defined]
    fake_pw = type(sys)("playwright")
    fake_pw.sync_api = fake_sync_api  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", fake_pw)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)

    res = _playwright_browser_driver(
        BrowserLoginRequest(
            login_url="https://idp.example.test/login",
            target_url="https://app.target.test/",
            storage_token_key="access_token",
            allowed_origins=("https://app.target.test/", "https://idp.example.test/"),
            allow_remote_target=True,
        )
    )
    assert context_kwargs_seen == [{"service_workers": "block"}]
    assert evaluate_called is False
    assert res.storage_token is None

    aborted: list[str] = []
    continued: list[str] = []

    class _FakeRoute:
        def __init__(self, url: str) -> None:
            self.request = type("_Req", (), {"url": url})()

        def continue_(self) -> None:
            continued.append(self.request.url)

        def abort(self) -> None:
            aborted.append(self.request.url)

    guard = route_handlers[0]
    assert callable(guard)
    guard(_FakeRoute("https://app.target.test/dashboard"))
    guard(_FakeRoute("https://idp.example.test/oauth"))
    guard(_FakeRoute("http://169.254.169.254/latest/meta-data/"))
    guard(_FakeRoute("https://evil.attacker.test/exfil"))
    assert continued == ["https://app.target.test/dashboard", "https://idp.example.test/oauth"]
    assert aborted == [
        "http://169.254.169.254/latest/meta-data/",
        "https://evil.attacker.test/exfil",
    ]


def test_auth_dependency_session_propagates_require_public_addresses_and_max_rps(
    tmp_path: Path,
) -> None:
    from ravage.auth.interactive_flows import AuthFlowHttpClient
    from ravage.traffic.policy import TrafficPolicyConfig, TrafficPolicyController

    policy = TrafficPolicyController.open(
        tmp_path / "dep-policy.json",
        target_url="https://app.example.test/",
        config=TrafficPolicyConfig(
            mode="enforce",
            require_public_addresses=True,
            max_rps=2.5,
        ),
    )
    target_session = ProbeSession(
        "https://app.example.test/",
        allow_remote_target=True,
        traffic_policy=policy,
        resolver=lambda _host, _port: ("169.254.169.254",),
    )
    client = AuthFlowHttpClient(
        target_session,
        allowed_dependency_urls=("https://idp.example.test/oauth/token",),
    )
    dep_session, is_target = client._session_for_url("https://idp.example.test/oauth/token")
    assert is_target is False
    assert dep_session.max_rps == 2.5
    # DNS resolution to link-local/private IP must be rejected because require_public_addresses propagated!
    dns_err = dep_session._dns_scope_error("https://idp.example.test/oauth/token")
    assert dns_err and "rejected" in dns_err


def test_oauth2_oidc_uses_discovered_authorization_endpoint_when_discovery_endpoint_configured() -> (
    None
):
    seen_authorize_urls: list[str] = []

    def _idp_handler(
        _sess: _StubOriginSession,
        method: str,
        url: str,
        data: bytes | None,
        _headers: dict[str, str] | None,
    ) -> ProbeResponse:
        parsed = urlsplit(url)
        if parsed.path == "/.well-known/openid-configuration":
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                body=json.dumps(
                    {
                        "issuer": "https://idp.example.test",
                        "authorization_endpoint": "https://idp.example.test/v2/custom-authorize",
                        "token_endpoint": "https://idp.example.test/v2/custom-token",
                    }
                ),
            )
        if parsed.path == "/v2/custom-authorize":
            seen_authorize_urls.append(url)
            params = dict(parse_qsl(parsed.query))
            return ProbeResponse(
                method=method,
                url=url,
                status=302,
                final_url=url,
                elapsed_ms=1,
                headers={
                    "Location": f"https://target.test/callback?code=disc-code-1&state={params['state']}"
                },
            )
        if parsed.path == "/v2/custom-token" and method == "POST":
            form = dict(parse_qsl((data or b"").decode("utf-8")))
            assert form["code"] == "disc-code-1"
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                body=json.dumps({"access_token": "discovered-auth-endpoint-tok"}),
            )
        return ProbeResponse(method=method, url=url, status=404, final_url=url, elapsed_ms=1)

    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="oidc_disc",
                roles=["user"],
                flow=AuthFlow(
                    kind="oauth2_oidc",
                    endpoint=AuthEndpoint(
                        url="https://idp.example.test/issuer-root",
                        scope="auth_dependency",
                    ),
                    discovery_endpoint=AuthEndpoint(
                        url="https://idp.example.test/.well-known/openid-configuration",
                        scope="auth_dependency",
                    ),
                    redirect_uri="https://target.test/callback",
                    secret_refs={"client_id": SecretReference(key="CID")},
                ),
                health_check=_health(),
            )
        ]
    )
    options = InteractiveAuthOptions(
        auth_dependency_session_factory=lambda origin, _t: cast(
            "ProbeSession", _StubOriginSession(origin, _idp_handler)
        ),
    )
    profile = identity_profile_from_config(config, "oidc_disc", interactive_options=options)
    assert profile.login is not None
    session = cast("ProbeSession", _StubOriginSession("https://target.test/", _idp_handler))
    secrets = IdentitySecrets(
        "oidc_disc",
        profile.secrets,
        MappingSecretResolver({"CID": "client-disc"}, provider="environment"),
    )
    assert profile.login(session, secrets) is True
    assert len(seen_authorize_urls) == 1
    assert seen_authorize_urls[0].startswith("https://idp.example.test/v2/custom-authorize?")
    assert session.default_headers["Authorization"] == "Bearer discovered-auth-endpoint-tok"


def test_oauth2_oidc_falls_back_to_operator_checkpoint_on_interactive_challenge() -> None:
    checkpoint_challenges: list[OperatorCheckpointChallenge] = []

    def _challenge_idp(
        _sess: _StubOriginSession,
        method: str,
        url: str,
        _data: bytes | None,
        _headers: dict[str, str] | None,
    ) -> ProbeResponse:
        return ProbeResponse(
            method=method,
            url=url,
            status=200,
            final_url=url,
            elapsed_ms=1,
            body="<html><body>Please complete WebAuthn security key verification</body></html>",
        )

    def _checkpoint_cb(challenge: OperatorCheckpointChallenge) -> OperatorCheckpointHandoff:
        checkpoint_challenges.append(challenge)
        return OperatorCheckpointHandoff(token="oidc-checkpoint-fallback-token-123")

    redactor = AuthArtifactRedactor()
    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="oidc_cp",
                roles=["user"],
                flow=AuthFlow(
                    kind="oauth2_oidc",
                    endpoint=AuthEndpoint(
                        url="https://idp.example.test/authorize",
                        scope="auth_dependency",
                    ),
                    token_endpoint=AuthEndpoint(
                        url="https://idp.example.test/token",
                        scope="auth_dependency",
                    ),
                    redirect_uri="https://target.test/callback",
                    secret_refs={"client_id": SecretReference(key="CID")},
                    operator_checkpoint=OperatorCheckpoint(
                        kind="webauthn",
                        timeout_seconds=60,
                        instructions="Approve WebAuthn prompt",
                    ),
                ),
                health_check=_health(),
            )
        ]
    )
    options = InteractiveAuthOptions(
        operator_checkpoint_callback=_checkpoint_cb,
        redactor=redactor,
        auth_dependency_session_factory=lambda origin, _t: cast(
            "ProbeSession", _StubOriginSession(origin, _challenge_idp)
        ),
    )
    profile = identity_profile_from_config(config, "oidc_cp", interactive_options=options)
    assert profile.login is not None
    session = cast("ProbeSession", _StubOriginSession("https://target.test/", _challenge_idp))
    secrets = IdentitySecrets(
        "oidc_cp",
        profile.secrets,
        MappingSecretResolver({"CID": "client-cp"}, provider="environment"),
    )
    assert profile.login(session, secrets) is True
    assert len(checkpoint_challenges) == 1
    assert checkpoint_challenges[0].kind == "webauthn"
    assert session.default_headers["Authorization"] == "Bearer oidc-checkpoint-fallback-token-123"
    assert redactor.contains_secret("oidc-checkpoint-fallback-token-123")


def test_operator_checkpoint_handoff_handles_transient_partial_read_and_nofollow(
    tmp_path: Path,
) -> None:
    from ravage.auth.interactive_flows import wipe_handoff_file

    session = ProbeSession("https://target.test/", allow_remote_target=True)

    # 1. Transient partial write on poll 1 is retried without wiping, succeeds on poll 2.
    handoff_path = tmp_path / "partial-handoff.json"
    fd = os.open(str(handoff_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, b'{"token":"in-progr')
    finally:
        os.close(fd)

    now = [10.0]
    sleeps = [0]

    def _clock() -> float:
        return now[0]

    def _sleep(seconds: float) -> None:
        now[0] += seconds
        sleeps[0] += 1
        if sleeps[0] == 1:
            assert handoff_path.exists()
            write_operator_checkpoint_handoff(
                handoff_path,
                {"token": "completed-handoff-token-777"},
            )

    ok = run_operator_checkpoint(
        session,
        checkpoint=OperatorCheckpoint(
            kind="captcha",
            timeout_seconds=10,
            handoff_path=str(handoff_path),
            poll_interval_seconds=0.5,
        ),
        options=InteractiveAuthOptions(clock=_clock, sleep=_sleep),
    )
    assert ok is True
    assert sleeps[0] == 1
    assert session.default_headers["Authorization"] == "Bearer completed-handoff-token-777"
    assert not handoff_path.exists()

    # 2. Permanently corrupt JSON eventually wipes file and fails closed.
    corrupt_path = tmp_path / "corrupt-handoff.json"
    fd2 = os.open(str(corrupt_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd2, 0o600)
        os.write(fd2, b"{definitely broken")
    finally:
        os.close(fd2)

    corrupt_now = [0.0]
    with pytest.raises(ConfiguredAuthenticationError, match="not valid JSON"):
        run_operator_checkpoint(
            session,
            checkpoint=OperatorCheckpoint(
                kind="captcha",
                timeout_seconds=10,
                handoff_path=str(corrupt_path),
                poll_interval_seconds=0.5,
            ),
            options=InteractiveAuthOptions(
                clock=lambda: corrupt_now[0],
                sleep=lambda s: corrupt_now.__setitem__(0, corrupt_now[0] + s),
            ),
        )
    assert not corrupt_path.exists()

    # 3. Symlink is rejected on write and untouched by wipe_handoff_file.
    victim = tmp_path / "victim.txt"
    victim.write_text("do-not-overwrite", encoding="utf-8")
    link = tmp_path / "handoff-link.json"
    link.symlink_to(victim)
    with pytest.raises(ConfiguredAuthenticationError, match="symlink"):
        write_operator_checkpoint_handoff(link, {"token": "abc"})
    wipe_handoff_file(link)
    assert victim.read_text(encoding="utf-8") == "do-not-overwrite"


def test_playwright_browser_driver_lazy_totp_and_step2_fallback_submit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ravage.auth.interactive_flows import _playwright_browser_driver

    events: list[str] = []
    totp_counter = [0]

    def _totp_gen(_secret: str, _cfg: TotpConfig) -> str:
        totp_counter[0] += 1
        events.append(f"totp_generated:{totp_counter[0]}")
        return f"65432{totp_counter[0]}"

    class _FakeLocator:
        def __init__(self, selector: str, present: bool) -> None:
            self._selector = selector
            self._present = present

        def count(self) -> int:
            return 1 if self._present else 0

        @property
        def first(self) -> _FakeLocator:
            return self

        def click(self, **_kwargs: object) -> None:
            events.append(f"locator_click:{self._selector}")

    class _TwoStepFakePage:
        url = "https://app.target.test/dashboard"

        def __init__(self) -> None:
            self.step = 1

        def set_default_timeout(self, _ms: int) -> None:
            return None

        def goto(self, _url: str, **_kwargs: object) -> None:
            events.append("goto")

        def fill(self, selector: str, value: str, **_kwargs: object) -> None:
            events.append(f"fill:{selector}={value}")

        def click(self, selector: str, **_kwargs: object) -> None:
            events.append(f"click:{selector}")
            if selector == "#login-submit":
                self.step = 2

        def press(self, selector: str, key: str, **_kwargs: object) -> None:
            events.append(f"press:{selector}:{key}")

        def wait_for_selector(self, selector: str, **_kwargs: object) -> None:
            events.append(f"wait_for_selector:{selector}")

        def locator(self, selector: str) -> _FakeLocator:
            if self.step == 1:
                # Step 1 has #login-submit, NO #otp input yet.
                return _FakeLocator(selector, present=(selector == "#login-submit"))
            # Step 2 has #otp and a generic button[type='submit'], NO #login-submit!
            present = selector in {"#otp", "button[type='submit'], input[type='submit']"}
            return _FakeLocator(selector, present=present)

    class _FakeContext:
        def route(self, _pattern: str, _handler: object) -> None:
            return None

        def new_page(self) -> _TwoStepFakePage:
            return _TwoStepFakePage()

        def cookies(self) -> list[dict[str, object]]:
            return [
                {
                    "name": "sid",
                    "value": "two-step-browser-cookie-999",
                    "domain": "app.target.test",
                    "path": "/",
                    "secure": True,
                    "httpOnly": True,
                }
            ]

        def close(self) -> None:
            return None

    class _FakeBrowser:
        def new_context(self, **_kwargs: object) -> _FakeContext:
            return _FakeContext()

        def close(self) -> None:
            return None

    class _FakePlaywright:
        def __enter__(self) -> object:
            return type(
                "_PW",
                (),
                {"chromium": type("_C", (), {"launch": lambda _s, **_kw: _FakeBrowser()})()},
            )()

        def __exit__(self, *_exc: object) -> None:
            return None

    fake_sync_api = type(sys)("playwright.sync_api")
    fake_sync_api.sync_playwright = lambda: _FakePlaywright()  # type: ignore[attr-defined]
    fake_pw = type(sys)("playwright")
    fake_pw.sync_api = fake_sync_api  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", fake_pw)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)

    flow = AuthFlow(
        kind="browser",
        endpoint=AuthEndpoint(url="https://app.target.test/login", scope="target"),
        secret_refs={
            "username": SecretReference(key="U"),
            "password": SecretReference(key="P"),
        },
        totp=TotpConfig(secret=SecretReference(key="T")),
        browser=BrowserLoginConfig(
            username_selector="#user",
            password_selector="#pass",
            totp_selector="#otp",
            submit_selector="#login-submit",
        ),
    )
    config = AuthenticationConfig(
        identities=[
            AuthIdentity(
                alias="browser_2step",
                roles=["user"],
                flow=flow,
                health_check=_health("https://app.target.test/me"),
            )
        ]
    )
    profile = identity_profile_from_config(config, "browser_2step")
    session = ProbeSession("https://app.target.test/", allow_remote_target=True)
    secrets = IdentitySecrets(
        "browser_2step",
        profile.secrets,
        MappingSecretResolver(
            {"U": "alice", "P": "pw-secret", "T": "JBSWY3DPEHPK3PXP"},
            provider="environment",
        ),
    )
    assert run_browser_login(session, secrets, flow=flow, totp_generator=_totp_gen) is True
    # TOTP was generated lazily AFTER step 2 wait_for_selector(#otp), NOT before goto/step 1!
    assert totp_counter[0] == 1
    assert events.index("wait_for_selector:#otp") < events.index("totp_generated:1")
    assert events.index("totp_generated:1") < events.index("fill:#otp=654321")
    # Step 2 fell back to generic submit button locator because #login-submit was absent on step 2.
    assert "locator_click:button[type='submit'], input[type='submit']" in events
    del _playwright_browser_driver


# ---------------------------------------------------------------------------
# 6. Preflight Support for Interactive Auth Flows
# ---------------------------------------------------------------------------


def _preflight_brief(
    *,
    alias: str,
    flow: AuthFlow,
    target: str = "https://target.test/",
) -> object:
    from uuid import UUID

    from pentest_schemas import Budget, EngagementBrief, RulesOfEngagement, Scope

    return EngagementBrief(
        engagement_id=UUID("11111111-1111-4111-8111-111111111111"),
        scope=Scope(in_scope=[target]),
        roe=RulesOfEngagement(max_rps=10),
        objectives=["web_application_assessment"],
        budget=Budget(max_cost_usd=1.0, max_runtime_min=5),
        authentication=AuthenticationConfig(
            identities=[
                AuthIdentity(
                    alias=alias,
                    roles=["user"],
                    flow=flow,
                    health_check=_health(f"{target}me"),
                )
            ]
        ),
    )


def test_preflight_accepts_interactive_browser_flow_with_options_and_fails_closed_without(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ravage.auth.preflight as preflight_module
    from pentest_schemas import EngagementBrief
    from ravage.auth import run_auth_preflight

    target = "https://target.test/"
    secret_cookie = "browser-preflight-cookie-secret-9988"

    def _target_handler(
        session: _StubOriginSession,
        method: str,
        url: str,
        _data: bytes | None,
        _headers: dict[str, str] | None,
    ) -> ProbeResponse:
        if url == f"{target}me" and session.cookies.get("sid") == secret_cookie:
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                body="Authenticated profile",
            )
        return ProbeResponse(
            method=method,
            url=url,
            status=401,
            final_url=url,
            elapsed_ms=1,
            body="Sign in",
        )

    def _make_session(target_url: str, **_kwargs: object) -> _StubOriginSession:
        return _StubOriginSession(target_url, _target_handler)

    monkeypatch.setattr(preflight_module, "ProbeSession", _make_session)

    bare_browser_brief = cast(
        "EngagementBrief",
        _preflight_brief(
            alias="browser_user",
            flow=AuthFlow(
                kind="browser",
                endpoint=AuthEndpoint(url=f"{target}login", scope="target"),
            ),
            target=target,
        ),
    )

    # Without interactive_options, bare browser flow fails closed with unsupported_flow.
    without_opts = run_auth_preflight(
        bare_browser_brief,
        "browser_user",
        target,
        allow_remote_target=True,
    )
    assert not without_opts.passed
    assert without_opts.reason_code == "unsupported_flow"

    # With interactive_options supplying a browser_driver, all 4 stages pass without leaking cookies.
    def _fake_driver(req: BrowserLoginRequest) -> BrowserLoginResult:
        assert req.login_url == f"{target}login"
        return BrowserLoginResult(
            final_url=f"{target}dashboard",
            cookies=(BrowserCookie(name="sid", value=secret_cookie, domain="target.test"),),
        )

    with_opts = run_auth_preflight(
        bare_browser_brief,
        "browser_user",
        target,
        allow_remote_target=True,
        interactive_options=InteractiveAuthOptions(browser_driver=_fake_driver),
    )
    assert with_opts.passed
    assert with_opts.reason_code == "ready"
    assert [stage.status.value for stage in with_opts.stages] == ["passed"] * 4
    assert secret_cookie not in (json.dumps(with_opts.to_dict()) + repr(with_opts))

    # Configured browser flow without driver and without Playwright fails closed cleanly in login.
    configured_browser_brief = cast(
        "EngagementBrief",
        _preflight_brief(
            alias="browser_cfg",
            flow=AuthFlow(
                kind="browser",
                endpoint=AuthEndpoint(url=f"{target}login", scope="target"),
                browser=BrowserLoginConfig(username_selector="#u", password_selector="#p"),
            ),
            target=target,
        ),
    )
    real_import = builtins.__import__

    def _block_playwright(name: str, *args: object, **kwargs: object) -> object:
        if name == "playwright" or name.startswith("playwright."):
            raise ImportError("playwright not installed")
        return real_import(name, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(builtins, "__import__", _block_playwright)
    monkeypatch.delitem(sys.modules, "playwright", raising=False)
    monkeypatch.delitem(sys.modules, "playwright.sync_api", raising=False)

    missing_pw = run_auth_preflight(
        configured_browser_brief,
        "browser_cfg",
        target,
        allow_remote_target=True,
        interactive_options=InteractiveAuthOptions(browser_driver=None),
    )
    assert not missing_pw.passed
    assert missing_pw.reason_code == "login_configuration_error"
    assert missing_pw.stages[2].name == "login"
    assert missing_pw.stages[2].status.value == "failed"


def test_preflight_accepts_operator_checkpoint_with_callback_or_handoff_and_fails_closed_without(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import ravage.auth.preflight as preflight_module
    from pentest_schemas import EngagementBrief
    from ravage.auth import run_auth_preflight

    target = "https://target.test/"
    cb_token = "checkpoint-callback-secret-1122"
    file_token = "checkpoint-handoff-file-secret-3344"

    def _target_handler(
        session: _StubOriginSession,
        method: str,
        url: str,
        _data: bytes | None,
        _headers: dict[str, str] | None,
    ) -> ProbeResponse:
        auth = session.default_headers.get("Authorization", "")
        if url == f"{target}me" and auth in {f"Bearer {cb_token}", f"Bearer {file_token}"}:
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                body="Authenticated profile",
            )
        return ProbeResponse(
            method=method,
            url=url,
            status=401,
            final_url=url,
            elapsed_ms=1,
            body="Sign in",
        )

    monkeypatch.setattr(
        preflight_module,
        "ProbeSession",
        lambda target_url, **_kw: _StubOriginSession(target_url, _target_handler),
    )

    checkpoint_brief = cast(
        "EngagementBrief",
        _preflight_brief(
            alias="cp_user",
            flow=AuthFlow(
                kind="operator_checkpoint",
                operator_checkpoint=OperatorCheckpoint(kind="webauthn", timeout_seconds=30),
            ),
            target=target,
        ),
    )

    # 1. Without interactive_options (and no handoff_path) -> fails closed with unsupported_flow.
    no_adapter = run_auth_preflight(
        checkpoint_brief,
        "cp_user",
        target,
        allow_remote_target=True,
    )
    assert not no_adapter.passed
    assert no_adapter.reason_code == "unsupported_flow"

    # 2. With operator_checkpoint_callback -> passes all 4 stages and never leaks token.
    seen_challenges: list[OperatorCheckpointChallenge] = []

    def _cb(challenge: OperatorCheckpointChallenge) -> OperatorCheckpointHandoff:
        seen_challenges.append(challenge)
        return OperatorCheckpointHandoff(token=cb_token)

    via_cb = run_auth_preflight(
        checkpoint_brief,
        "cp_user",
        target,
        allow_remote_target=True,
        interactive_options=InteractiveAuthOptions(operator_checkpoint_callback=_cb),
    )
    assert via_cb.passed
    assert via_cb.reason_code == "ready"
    assert len(seen_challenges) == 1
    assert seen_challenges[0].kind == "webauthn"
    assert cb_token not in (json.dumps(via_cb.to_dict()) + repr(via_cb))

    # 3. With 0600 handoff file passed via InteractiveAuthOptions -> passes and wipes file.
    handoff_path = tmp_path / "preflight-handoff.json"
    write_operator_checkpoint_handoff(handoff_path, {"token": file_token})
    via_file = run_auth_preflight(
        checkpoint_brief,
        "cp_user",
        target,
        allow_remote_target=True,
        interactive_options=InteractiveAuthOptions(operator_checkpoint_handoff_path=handoff_path),
    )
    assert via_file.passed
    assert via_file.reason_code == "ready"
    assert not handoff_path.exists()
    assert file_token not in (json.dumps(via_file.to_dict()) + repr(via_file))

    # 4. OAuth2/OIDC programmatic fallback to checkpoint without callback/handoff -> unsupported_flow.
    fallback_brief = cast(
        "EngagementBrief",
        _preflight_brief(
            alias="oidc_cp",
            flow=AuthFlow(
                kind="oauth2_oidc",
                endpoint=AuthEndpoint(url=f"{target}oauth/authorize", scope="target"),
                token_endpoint=AuthEndpoint(url=f"{target}oauth/token", scope="target"),
                redirect_uri=f"{target}oauth/callback",
                secret_refs={"client_id": SecretReference(key="OIDC_CLIENT")},
                operator_checkpoint=OperatorCheckpoint(kind="captcha", timeout_seconds=30),
            ),
            target=target,
        ),
    )
    fallback_fail = run_auth_preflight(
        fallback_brief,
        "oidc_cp",
        target,
        environment={"OIDC_CLIENT": "cid"},
        allow_remote_target=True,
        interactive_options=InteractiveAuthOptions(),
    )
    assert not fallback_fail.passed
    assert fallback_fail.reason_code == "unsupported_flow"
    assert fallback_fail.stages[2].name == "login"
    assert fallback_fail.stages[2].status.value == "failed"


def test_preflight_accepts_oauth2_oidc_with_interactive_authorization_code_resolver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ravage.auth.preflight as preflight_module
    from pentest_schemas import EngagementBrief
    from ravage.auth import run_auth_preflight

    target = "https://target.test/"
    access_token = "oidc-preflight-access-token-7788"

    def _idp_handler(
        _sess: _StubOriginSession,
        method: str,
        url: str,
        data: bytes | None,
        _headers: dict[str, str] | None,
    ) -> ProbeResponse:
        parsed = urlsplit(url)
        if parsed.path == "/.well-known/openid-configuration":
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                body=json.dumps(
                    {
                        "issuer": "https://idp.example.test",
                        "authorization_endpoint": "https://idp.example.test/authorize",
                        "token_endpoint": "https://idp.example.test/token",
                        "code_challenge_methods_supported": ["S256"],
                    }
                ),
            )
        if parsed.path == "/token" and method == "POST":
            form = dict(parse_qsl((data or b"").decode("utf-8")))
            assert form["code"] == "preflight-auth-code"
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                body=json.dumps({"access_token": access_token, "token_type": "Bearer"}),
            )
        return ProbeResponse(method=method, url=url, status=404, final_url=url, elapsed_ms=1)

    def _target_handler(
        session: _StubOriginSession,
        method: str,
        url: str,
        _data: bytes | None,
        _headers: dict[str, str] | None,
    ) -> ProbeResponse:
        if url == f"{target}me" and session.default_headers.get("Authorization") == (
            f"Bearer {access_token}"
        ):
            return ProbeResponse(
                method=method,
                url=url,
                status=200,
                final_url=url,
                elapsed_ms=1,
                body="Authenticated profile",
            )
        return ProbeResponse(
            method=method,
            url=url,
            status=401,
            final_url=url,
            elapsed_ms=1,
            body="Sign in",
        )

    monkeypatch.setattr(
        preflight_module,
        "ProbeSession",
        lambda target_url, **_kw: _StubOriginSession(target_url, _target_handler),
    )

    oidc_brief = cast(
        "EngagementBrief",
        _preflight_brief(
            alias="oidc_user",
            flow=AuthFlow(
                kind="oauth2_oidc",
                endpoint=AuthEndpoint(
                    url="https://idp.example.test/.well-known/openid-configuration",
                    scope="auth_dependency",
                ),
                redirect_uri=f"{target}oauth/callback",
                secret_refs={"client_id": SecretReference(key="OIDC_CLIENT_ID")},
            ),
            target=target,
        ),
    )

    def _resolver(req: OidcAuthorizationRequest) -> OidcAuthorizationCallback:
        assert req.pkce is not None
        return OidcAuthorizationCallback(code="preflight-auth-code", state=req.state)

    result = run_auth_preflight(
        oidc_brief,
        "oidc_user",
        target,
        environment={"OIDC_CLIENT_ID": "client-123"},
        allow_remote_target=True,
        interactive_options=InteractiveAuthOptions(
            authorization_code_resolver=_resolver,
            auth_dependency_session_factory=lambda origin, _t: cast(
                "ProbeSession",
                _StubOriginSession(origin, _idp_handler),
            ),
        ),
    )
    assert result.passed
    assert result.reason_code == "ready"
    assert [stage.status.value for stage in result.stages] == ["passed"] * 4
    assert access_token not in (json.dumps(result.to_dict()) + repr(result))
