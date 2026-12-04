# Config validation errors intentionally preserve actionable call-site context.
# ruff: noqa: EM101, EM102, TRY003

"""Interactive authentication flows: OAuth2/OIDC + PKCE, SAML 2.0, Browser, and Operator Checkpoints."""

from __future__ import annotations

import base64
import errno
import hashlib
import hmac
import json
import os
import re
import secrets as py_secrets
import stat
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass, field
from html.parser import HTMLParser
from http.cookiejar import Cookie
from pathlib import Path
from typing import TYPE_CHECKING, Literal
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from ravage.web_core.http_probe import ProbeNetworkContext, ProbeResponse, ProbeSession
from ravage.web_core.scope_policy import is_local_url, same_origin

from .secrets import SecretValue

if TYPE_CHECKING:
    from pentest_schemas.authentication import (
        AuthEndpoint,
        AuthFlow,
        BrowserLoginConfig,
        BrowserStorageKind,
        OperatorCheckpoint,
        OperatorCheckpointKind,
        TotpConfig,
    )

    from .redaction import AuthArtifactRedactor
    from .sessions import IdentitySecrets

_MAX_AUTH_REDIRECTS = 5
_MAX_SAML_STEPS = 10
_HTTP_REDIRECT_MIN = 300
_HTTP_ERROR_MIN = 400
_PKCE_MIN_VERIFIER_LEN = 43
_PKCE_MAX_VERIFIER_LEN = 128
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_MAX_HANDOFF_PARTIAL_READ_RETRIES = 3
_STATIC_HEADER_REFERENCE_ALIAS = "static_header_value"
_TOTP_REFERENCE_ALIAS = "totp_secret"
_RESERVED_OAUTH_SECRET_SLOTS = frozenset(
    {
        "client_id",
        "client_secret",
        "authorization_code",
        "refresh_token",
        _STATIC_HEADER_REFERENCE_ALIAS,
        _TOTP_REFERENCE_ALIAS,
    }
)
_MFA_INPUT_NAMES = frozenset(
    {
        "code",
        "mfa",
        "mfa_code",
        "one_time_code",
        "otp",
        "otp_code",
        "token",
        "totp",
        "totp_code",
        "two_factor_code",
        "verification_code",
    }
)
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

# Only the configured authentication callback can bind this exact POST. It
# expires before control returns to a model action or another identity.
_pending_login: ContextVar[tuple[str, bytes] | None] = ContextVar("pending_login", default=None)


def canonicalize_login_url(url: str) -> str:
    """Canonicalize an HTTP(S) login URL for consistent pending-login matching."""
    text = str(url).strip()
    parsed = urlsplit(text)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return text
    host = parsed.hostname.rstrip(".").lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        return text
    default_port = 443 if scheme == "https" else 80
    netloc = host if port is None or port == default_port else f"{host}:{port}"
    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def is_pending_configured_login(url: str, body: bytes | None) -> bool:
    expected = _pending_login.get()
    return bool(
        expected
        and body is not None
        and expected == (canonicalize_login_url(url), hashlib.sha256(body).digest())
    )


@contextmanager
def grant_pending_configured_login(url: str, body: bytes) -> Iterator[None]:
    """Temporarily admit one exact configured authentication POST under no_destructive_actions."""
    digest = hashlib.sha256(body).digest()
    token = _pending_login.set((canonicalize_login_url(url), digest))
    try:
        yield
    finally:
        _pending_login.reset(token)


class ConfiguredAuthenticationError(RuntimeError):
    """Configured authentication cannot be executed safely."""


class UnsupportedConfiguredAuthFlowError(ConfiguredAuthenticationError):
    """The typed flow is recognized but needs a browser/operator adapter."""


class _ProgrammaticAuthorizationIncompleteError(ConfiguredAuthenticationError):
    """Programmatic OAuth2/OIDC capture hit an interactive challenge or incomplete flow."""


def require_secure_auth_url(url: str) -> None:
    if url.lower().startswith("http://") and not is_local_url(url):
        raise ConfiguredAuthenticationError(
            "configured authentication requires HTTPS for non-local endpoints"
        )


def apply_token_header(
    session: ProbeSession,
    token: str,
    *,
    header_name: str = "Authorization",
    prefix: str = "Bearer",
) -> None:
    session.default_headers[header_name] = f"{prefix} {token}" if prefix else token


def extract_json_path(body: str, path: str) -> str | None:
    try:
        current: object = json.loads(body)
    except (ValueError, TypeError):
        return None
    for segment in path.split("."):
        if isinstance(current, dict) and segment in current:
            current = current[segment]
        elif isinstance(current, list) and segment.isdigit():
            index = int(segment)
            if 0 <= index < len(current):
                current = current[index]
            else:
                return None
        else:
            return None
    if isinstance(current, str) and current.strip():
        return current.strip()
    return None


def _register_secret_in_redactor(
    redactor: AuthArtifactRedactor | None,
    value: str | None,
) -> None:
    if redactor is None or not value:
        return
    stripped = value.strip()
    if not stripped:
        return
    candidates = [stripped]
    if " " in stripped:
        scheme, _, token_part = stripped.partition(" ")
        if scheme and token_part.strip():
            candidates.append(token_part.strip())
    redactor.register_secret_values(
        tuple(SecretValue(candidate) for candidate in candidates),
        context_free=True,
        url_segment=True,
    )


def _header_value(headers: Mapping[str, str], target_name: str) -> str:
    folded = target_name.casefold()
    for name, value in headers.items():
        if str(name).casefold() == folded:
            return str(value)
    return ""


def _origin_url(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ConfiguredAuthenticationError(f"invalid authentication URL: {url}")
    return urlunsplit((parsed.scheme.lower(), parsed.netloc, "/", "", ""))


def cookie_domain_matches_host(cookie_domain: str, target_host: str) -> bool:
    """Return whether a cookie domain is validly scoped to the target host."""
    normalized_target = target_host.rstrip(".").lower()
    normalized_cookie = cookie_domain.strip().rstrip(".").lower()
    if not normalized_target or not normalized_cookie:
        return False
    if normalized_cookie.startswith("."):
        base = normalized_cookie.lstrip(".")
        if not base:
            return False
        return normalized_target == base or normalized_target.endswith(f".{base}")
    return normalized_target == normalized_cookie


def build_http_cookie(
    *,
    name: str,
    value: str,
    domain: str,
    path: str = "/",
    secure: bool = False,
    http_only: bool = False,
    expires: float | None = None,
) -> Cookie:
    normalized_domain = domain.strip()
    domain_initial_dot = normalized_domain.startswith(".")
    rest: dict[str, str] = {"HttpOnly": ""} if http_only else {}
    return Cookie(
        version=0,
        name=name,
        value=value,
        port=None,
        port_specified=False,
        domain=normalized_domain,
        domain_specified=bool(normalized_domain),
        domain_initial_dot=domain_initial_dot,
        path=path or "/",
        path_specified=True,
        secure=secure,
        expires=int(expires) if expires is not None else None,
        discard=expires is None,
        comment=None,
        comment_url=None,
        rest=rest,
        rfc2109=False,
    )


def _set_session_cookie(session: ProbeSession, cookie: Cookie) -> None:
    jar = session.cookies
    if hasattr(jar, "set_cookie"):
        jar.set_cookie(cookie)
    elif isinstance(jar, dict):
        jar[cookie.name] = cookie.value or ""


def _session_has_cookie(session: ProbeSession, cookie_name: str) -> bool:
    jar = session.cookies
    if isinstance(jar, dict):
        return bool(jar.get(cookie_name))
    return any(getattr(cookie, "name", None) == cookie_name for cookie in jar)


# ---------------------------------------------------------------------------
# HTML Form Parsing (stdlib html.parser)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ParsedHtmlForm:
    action: str
    method: str
    hidden_fields: Mapping[str, str]
    input_names: frozenset[str]
    input_values: Mapping[str, str]
    password_fields: frozenset[str]


class _HtmlFormParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.forms: list[ParsedHtmlForm] = []
        self._action = ""
        self._method = ""
        self._hidden: dict[str, str] | None = None
        self._input_names: set[str] | None = None
        self._input_values: dict[str, str] | None = None
        self._password_fields: set[str] | None = None

    def handle_starttag(
        self,
        tag: str,
        attrs: Sequence[tuple[str, str | None]],
    ) -> None:
        attributes = {name.casefold(): value or "" for name, value in attrs}
        lowered = tag.casefold()
        if lowered == "form":
            self._action = urljoin(self.base_url, attributes.get("action") or self.base_url)
            self._method = (attributes.get("method") or "GET").upper()
            self._hidden = {}
            self._input_names = set()
            self._input_values = {}
            self._password_fields = set()
            return
        if (
            lowered != "input"
            or self._hidden is None
            or self._input_names is None
            or self._input_values is None
            or self._password_fields is None
        ):
            return
        name = attributes.get("name", "").strip()
        if not name:
            return
        input_type = attributes.get("type", "text").casefold()
        value = attributes.get("value", "")
        self._input_names.add(name)
        self._input_values[name] = value
        if input_type == "hidden":
            self._hidden[name] = value
        elif input_type == "password":
            self._password_fields.add(name)

    def handle_endtag(self, tag: str) -> None:
        if (
            tag.casefold() != "form"
            or self._hidden is None
            or self._input_names is None
            or self._input_values is None
            or self._password_fields is None
        ):
            return
        self.forms.append(
            ParsedHtmlForm(
                action=self._action,
                method=self._method,
                hidden_fields=dict(self._hidden),
                input_names=frozenset(self._input_names),
                input_values=dict(self._input_values),
                password_fields=frozenset(self._password_fields),
            )
        )
        self._hidden = None
        self._input_names = None
        self._input_values = None
        self._password_fields = None


def parse_html_forms(base_url: str, body: str) -> list[ParsedHtmlForm]:
    parser = _HtmlFormParser(base_url)
    parser.feed(body)
    return parser.forms


# ---------------------------------------------------------------------------
# Scoped Auth-Dependency HTTP Client
# ---------------------------------------------------------------------------

AuthDependencySessionFactory = Callable[[str, ProbeSession], ProbeSession]


class AuthFlowHttpClient:
    """Route auth requests across target scope and explicitly configured auth_dependency origins.

    Target scope on ``target_session`` is never widened or mutated. Cross-origin
    requests are admitted ONLY to origins explicitly declared as ``auth_dependency``
    endpoints on the active OAuth2/OIDC or SAML flow, each isolated in its own
    ephemeral session.
    """

    def __init__(
        self,
        target_session: ProbeSession,
        *,
        allowed_dependency_urls: Sequence[str] = (),
        dependency_session_factory: AuthDependencySessionFactory | None = None,
    ) -> None:
        self._target_session = target_session
        self._allowed_dependency_urls = tuple(allowed_dependency_urls)
        self._dependency_session_factory = dependency_session_factory
        self._dependency_sessions: dict[str, ProbeSession] = {}

    def is_allowed(self, url: str) -> bool:
        if self._target_session.in_scope(url):
            return True
        return any(same_origin(url, allowed) for allowed in self._allowed_dependency_urls)

    def _session_for_url(self, url: str) -> tuple[ProbeSession, bool]:
        require_secure_auth_url(url)
        if self._target_session.in_scope(url):
            return self._target_session, True
        if not any(same_origin(url, allowed) for allowed in self._allowed_dependency_urls):
            raise ConfiguredAuthenticationError(
                f"authentication flow URL is outside allowed target/auth_dependency origins: {url}"
            )
        origin = _origin_url(url)
        existing = self._dependency_sessions.get(origin)
        if existing is not None:
            return existing, False
        if self._dependency_session_factory is not None:
            dep_session = self._dependency_session_factory(origin, self._target_session)
        else:
            target_policy = getattr(self._target_session, "traffic_policy", None)
            policy_config = getattr(target_policy, "config", None)
            target_net = getattr(self._target_session, "network_context", None)
            require_public = bool(
                getattr(policy_config, "require_public_addresses", False)
                or getattr(target_net, "_require_public_addresses", False)
            )
            dep_network_context = ProbeNetworkContext(
                resolver=getattr(target_net, "_resolver", None),
            )
            if require_public:
                dep_network_context.require_public_addresses()
            effective_max_rps = getattr(self._target_session, "max_rps", None)
            if effective_max_rps is None and policy_config is not None:
                effective_max_rps = getattr(policy_config, "max_rps", None)
            dep_session = ProbeSession(
                origin,
                timeout_seconds=getattr(self._target_session, "timeout_seconds", 10),
                allow_remote_target=bool(
                    getattr(self._target_session, "allow_remote_target", False)
                ),
                in_scope=(origin,),
                max_rps=effective_max_rps,
                network_context=dep_network_context,
                ca_bundle=getattr(self._target_session, "ca_bundle", None),
                client_cert=getattr(self._target_session, "client_cert", None),
                client_key=getattr(self._target_session, "client_key", None),
                upstream_proxy=getattr(self._target_session, "upstream_proxy", None),
            )
        self._dependency_sessions[origin] = dep_session
        return dep_session, False

    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> ProbeResponse:
        session, _is_target = self._session_for_url(url)
        if headers:
            return session.request("GET", url, headers=headers)
        return session.get(url)

    def post_form(
        self,
        url: str,
        fields: dict[str, str],
        *,
        headers: dict[str, str] | None = None,
    ) -> ProbeResponse:
        session, is_target = self._session_for_url(url)
        encoded = urlencode(fields).encode("utf-8")
        if is_target and getattr(session, "no_destructive_actions", False):
            with grant_pending_configured_login(url, encoded):
                if headers:
                    merged = {"Content-Type": "application/x-www-form-urlencoded", **headers}
                    return session.request("POST", url, data=encoded, headers=merged)
                return session.post_form(url, fields)
        if headers:
            merged = {"Content-Type": "application/x-www-form-urlencoded", **headers}
            return session.request("POST", url, data=encoded, headers=merged)
        return session.post_form(url, fields)

    def post_json(
        self,
        url: str,
        payload: Mapping[str, object],
        *,
        headers: dict[str, str] | None = None,
    ) -> ProbeResponse:
        session, is_target = self._session_for_url(url)
        encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        merged = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if headers:
            merged.update(headers)
        if is_target and getattr(session, "no_destructive_actions", False):
            with grant_pending_configured_login(url, encoded):
                return session.request("POST", url, data=encoded, headers=merged)
        return session.request("POST", url, data=encoded, headers=merged)


def _collect_allowed_dependency_urls(flow: AuthFlow) -> tuple[str, ...]:
    candidates: list[AuthEndpoint | None] = [
        flow.endpoint,
        flow.discovery_endpoint,
        flow.token_endpoint,
        flow.refresh_endpoint,
        flow.idp_endpoint,
        flow.acs_endpoint,
    ]
    urls: list[str] = []
    for candidate in candidates:
        if candidate is not None and candidate.scope == "auth_dependency":
            urls.append(candidate.url)
    return tuple(urls)


# ---------------------------------------------------------------------------
# 1. OAuth2 / OIDC Authorization Code + PKCE (RFC 7636)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PkcePair:
    code_verifier: str
    code_challenge: str
    code_challenge_method: Literal["S256"] = "S256"


def generate_pkce_pair(length: int = 64) -> PkcePair:
    """Generate an RFC 7636 PKCE verifier and S256 challenge."""
    if not _PKCE_MIN_VERIFIER_LEN <= length <= _PKCE_MAX_VERIFIER_LEN:
        raise ValueError(
            f"PKCE code_verifier length must be between {_PKCE_MIN_VERIFIER_LEN} "
            f"and {_PKCE_MAX_VERIFIER_LEN}"
        )
    verifier = py_secrets.token_urlsafe(length)[:length]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return PkcePair(
        code_verifier=verifier,
        code_challenge=challenge,
        code_challenge_method="S256",
    )


@dataclass(frozen=True, slots=True)
class OidcDiscoveryDocument:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    userinfo_endpoint: str | None = None
    jwks_uri: str | None = None
    code_challenge_methods_supported: tuple[str, ...] = ()


def parse_oidc_discovery_document(
    body: str | Mapping[str, object],
) -> OidcDiscoveryDocument:
    """Parse and validate an OIDC /.well-known/openid-configuration document."""
    raw: object
    if isinstance(body, str):
        try:
            raw = json.loads(body)
        except (ValueError, TypeError) as exc:
            raise ConfiguredAuthenticationError(
                "OIDC discovery document is not valid JSON"
            ) from exc
    else:
        raw = body
    if not isinstance(raw, Mapping):
        raise ConfiguredAuthenticationError("OIDC discovery document must be a JSON object")

    issuer = raw.get("issuer")
    authorization_endpoint = raw.get("authorization_endpoint")
    token_endpoint = raw.get("token_endpoint")
    if (
        not isinstance(issuer, str)
        or not issuer.strip()
        or not isinstance(authorization_endpoint, str)
        or not authorization_endpoint.lower().startswith(("http://", "https://"))
        or not isinstance(token_endpoint, str)
        or not token_endpoint.lower().startswith(("http://", "https://"))
    ):
        raise ConfiguredAuthenticationError(
            "OIDC discovery document must define issuer, authorization_endpoint, and token_endpoint"
        )

    userinfo_raw = raw.get("userinfo_endpoint")
    jwks_raw = raw.get("jwks_uri")
    methods_raw = raw.get("code_challenge_methods_supported")
    methods: tuple[str, ...] = ()
    if isinstance(methods_raw, list):
        methods = tuple(str(item) for item in methods_raw if isinstance(item, str) and item)

    return OidcDiscoveryDocument(
        issuer=issuer.strip(),
        authorization_endpoint=authorization_endpoint.strip(),
        token_endpoint=token_endpoint.strip(),
        userinfo_endpoint=userinfo_raw.strip()
        if isinstance(userinfo_raw, str) and userinfo_raw.strip()
        else None,
        jwks_uri=jwks_raw.strip() if isinstance(jwks_raw, str) and jwks_raw.strip() else None,
        code_challenge_methods_supported=methods,
    )


def discover_oidc_configuration(
    http_client: AuthFlowHttpClient,
    discovery_url: str,
) -> OidcDiscoveryDocument:
    """Fetch and parse an OIDC discovery document from an allowed origin."""
    normalized = discovery_url.rstrip("/")
    if not normalized.endswith("/.well-known/openid-configuration"):
        normalized = f"{normalized}/.well-known/openid-configuration"
    response = http_client.get(normalized, headers={"Accept": "application/json"})
    if response.status is None or response.status >= _HTTP_ERROR_MIN:
        raise ConfiguredAuthenticationError(
            f"OIDC discovery request failed with status {response.status}"
        )
    return parse_oidc_discovery_document(response.body)


@dataclass(frozen=True, slots=True)
class OidcAuthorizationRequest:
    url: str
    state: str
    nonce: str
    pkce: PkcePair | None
    redirect_uri: str


@dataclass(frozen=True, slots=True)
class OidcAuthorizationCallback:
    code: str | None
    state: str | None
    error: str | None = None
    error_description: str | None = None


AuthorizationCodeResolver = Callable[
    [OidcAuthorizationRequest],
    OidcAuthorizationCallback | str | Mapping[str, str],
]


def build_oidc_authorization_url(
    *,
    authorization_endpoint: str,
    client_id: str,
    redirect_uri: str,
    scope: str | None = None,
    audience: str | None = None,
    use_pkce: bool = True,
    state: str | None = None,
    nonce: str | None = None,
) -> OidcAuthorizationRequest:
    """Construct an OAuth2/OIDC authorization URL with cryptographic state, nonce, and PKCE."""
    require_secure_auth_url(authorization_endpoint)
    require_secure_auth_url(redirect_uri)
    effective_state = state or py_secrets.token_urlsafe(32)
    effective_nonce = nonce or py_secrets.token_urlsafe(32)
    pkce = generate_pkce_pair() if use_pkce else None

    parsed = urlsplit(authorization_endpoint)
    params = list(parse_qsl(parsed.query, keep_blank_values=True))
    additions: list[tuple[str, str]] = [
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("scope", scope or "openid"),
        ("state", effective_state),
        ("nonce", effective_nonce),
    ]
    if pkce is not None:
        additions.append(("code_challenge", pkce.code_challenge))
        additions.append(("code_challenge_method", pkce.code_challenge_method))
    if audience:
        additions.append(("audience", audience))

    params.extend(additions)
    built_url = urlunsplit(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path or "/",
            urlencode(params),
            "",
        )
    )
    return OidcAuthorizationRequest(
        url=built_url,
        state=effective_state,
        nonce=effective_nonce,
        pkce=pkce,
        redirect_uri=redirect_uri,
    )


def parse_authorization_redirect_url(redirect_url: str) -> OidcAuthorizationCallback:
    """Extract code, state, and optional error fields from an OAuth2 redirect URL."""
    parsed = urlsplit(redirect_url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    return OidcAuthorizationCallback(
        code=params.get("code") or None,
        state=params.get("state") or None,
        error=params.get("error") or None,
        error_description=params.get("error_description") or None,
    )


def verify_oidc_state(expected_state: str, returned_state: str | None) -> None:
    """Verify OAuth2/OIDC callback state using constant-time comparison."""
    if not returned_state or not hmac.compare_digest(expected_state, returned_state):
        raise ConfiguredAuthenticationError(
            "OAuth2/OIDC state mismatch: authorization callback rejected"
        )


def _url_matches_redirect_uri(candidate_url: str, redirect_uri: str) -> bool:
    if not same_origin(candidate_url, redirect_uri):
        return False
    cand = urlsplit(candidate_url)
    expected = urlsplit(redirect_uri)
    return (cand.path or "/") == (expected.path or "/")


def _normalize_oidc_callback(
    result: OidcAuthorizationCallback | str | Mapping[str, str],
) -> OidcAuthorizationCallback:
    if isinstance(result, OidcAuthorizationCallback):
        return result
    if isinstance(result, str):
        return parse_authorization_redirect_url(result)
    if isinstance(result, Mapping):
        return OidcAuthorizationCallback(
            code=str(result["code"]) if result.get("code") else None,
            state=str(result["state"]) if result.get("state") else None,
            error=str(result["error"]) if result.get("error") else None,
            error_description=(
                str(result["error_description"]) if result.get("error_description") else None
            ),
        )
    raise ConfiguredAuthenticationError("authorization_code_resolver returned an unsupported type")


@dataclass(frozen=True, slots=True)
class OidcTokenResponse:
    access_token: str
    refresh_token: str | None = None
    id_token: str | None = None
    token_type: str = "Bearer"


def exchange_oidc_authorization_code(
    *,
    http_client: AuthFlowHttpClient,
    token_endpoint: str,
    code: str,
    redirect_uri: str,
    client_id: str,
    code_verifier: str | None = None,
    client_secret: str | None = None,
    use_json: bool = False,
    token_json_path: str | None = None,
    refresh_token_json_path: str | None = None,
) -> OidcTokenResponse:
    """Exchange an authorization code (+ optional PKCE verifier) at the token endpoint."""
    require_secure_auth_url(token_endpoint)
    payload: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
    }
    if code_verifier:
        payload["code_verifier"] = code_verifier
    if client_secret:
        payload["client_secret"] = client_secret

    response = (
        http_client.post_json(token_endpoint, payload)
        if use_json
        else http_client.post_form(token_endpoint, payload)
    )
    if response.status is None or response.status >= _HTTP_ERROR_MIN:
        raise ConfiguredAuthenticationError(
            f"OAuth2/OIDC token exchange failed with status {response.status}"
        )
    access_token = extract_json_path(response.body, token_json_path or "access_token")
    if not access_token:
        raise ConfiguredAuthenticationError(
            "OAuth2/OIDC token response did not contain an access token"
        )
    refresh_token = extract_json_path(
        response.body,
        refresh_token_json_path or "refresh_token",
    )
    id_token = extract_json_path(response.body, "id_token")
    token_type = extract_json_path(response.body, "token_type") or "Bearer"
    return OidcTokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        id_token=id_token,
        token_type=token_type,
    )


def _capture_authorization_callback_programmatically(
    *,
    http_client: AuthFlowHttpClient,
    auth_request: OidcAuthorizationRequest,
    secrets: IdentitySecrets,
    totp_config: TotpConfig | None = None,
    totp_generator: Callable[[str, TotpConfig], str] | None = None,
) -> OidcAuthorizationCallback:
    current_url = auth_request.url
    response = http_client.get(current_url)
    credentials_submitted = False

    for _ in range(_MAX_AUTH_REDIRECTS + 2):
        if response.status is None or response.status >= _HTTP_ERROR_MIN:
            raise _ProgrammaticAuthorizationIncompleteError(
                f"OAuth2/OIDC authorization request failed with status {response.status}"
            )
        location = _header_value(response.headers, "location")
        if _HTTP_REDIRECT_MIN <= response.status < _HTTP_ERROR_MIN and location:
            next_url = urljoin(response.final_url or current_url, location)
            if _url_matches_redirect_uri(next_url, auth_request.redirect_uri):
                return parse_authorization_redirect_url(next_url)
            current_url = next_url
            response = http_client.get(current_url)
            continue

        # Check if the IdP presented an HTML login form and credentials are available.
        forms = parse_html_forms(response.final_url or current_url, response.body)
        if forms and not credentials_submitted:
            login_fields = _credential_fields_from_secrets(
                secrets,
                excluded=_RESERVED_OAUTH_SECRET_SLOTS,
            )
            if login_fields:
                selected = _select_best_login_form(forms, login_fields.keys())
                if selected is not None and selected.method == "POST":
                    merged = dict(selected.hidden_fields)
                    merged.update(login_fields)
                    if (
                        totp_config is not None
                        and totp_generator is not None
                        and _TOTP_REFERENCE_ALIAS in secrets
                    ):
                        merged[totp_config.field_name] = totp_generator(
                            secrets.require(_TOTP_REFERENCE_ALIAS).reveal(),
                            totp_config,
                        )
                    current_url = selected.action
                    response = http_client.post_form(current_url, merged)
                    credentials_submitted = True
                    continue

        break

    raise _ProgrammaticAuthorizationIncompleteError(
        "OAuth2/OIDC authorization endpoint did not redirect to redirect_uri with a code"
    )


def _credential_fields_from_secrets(
    secrets: IdentitySecrets,
    *,
    excluded: frozenset[str],
) -> dict[str, str]:
    fields: dict[str, str] = {}
    for name in secrets.keys():
        if name not in excluded:
            fields[name] = secrets.require(name).reveal()
    return fields


def _select_best_login_form(
    forms: Sequence[ParsedHtmlForm],
    credential_names: Sequence[str] | set[str] | object,
) -> ParsedHtmlForm | None:
    if not forms:
        return None
    cred_set = set(credential_names) if isinstance(credential_names, (set, frozenset, list, tuple)) else set(credential_names)  # type: ignore[arg-type]
    return max(
        forms,
        key=lambda form: (
            form.method == "POST",
            len(cred_set & form.input_names),
            bool(form.password_fields),
        ),
    )


def _is_discovery_url(url: str) -> bool:
    return url.rstrip("/").endswith("/.well-known/openid-configuration")


def _has_oauth2_oidc_code_params(flow: AuthFlow) -> bool:
    if flow.endpoint is None:
        return False
    has_client_id = "client_id" in flow.secret_refs
    has_token_source = (
        flow.token_endpoint is not None
        or flow.discovery_endpoint is not None
        or _is_discovery_url(flow.endpoint.url)
    )
    return bool(has_client_id and flow.redirect_uri and has_token_source)


def validate_oauth2_oidc_flow_configuration(
    flow: AuthFlow,
    *,
    options: InteractiveAuthOptions | None = None,
) -> None:
    """Fail closed if an oauth2_oidc authorization-code flow lacks required parameters."""
    if flow.endpoint is None:
        raise ConfiguredAuthenticationError("oauth2_oidc authentication requires an endpoint")
    if _has_oauth2_oidc_code_params(flow):
        return
    if flow.operator_checkpoint is not None:
        validate_operator_checkpoint_flow_configuration(flow, options=options)
        return
    raise UnsupportedConfiguredAuthFlowError(
        "oauth2_oidc authentication requires secret_refs.client_id, redirect_uri, "
        "and token_endpoint or OIDC discovery configuration (or a checkpoint adapter)"
    )


def run_oauth2_oidc_login(
    session: ProbeSession,
    secrets: IdentitySecrets,
    *,
    flow: AuthFlow,
    options: InteractiveAuthOptions | None = None,
    totp_generator: Callable[[str, TotpConfig], str] | None = None,
    refresh_state: dict[str, str | None] | None = None,
    state_lock: threading.Lock | None = None,
) -> bool:
    """Execute an OAuth2/OIDC Authorization Code + PKCE login flow."""
    validate_oauth2_oidc_flow_configuration(flow, options=options)
    assert flow.endpoint is not None

    effective_options = options or InteractiveAuthOptions()
    if not _has_oauth2_oidc_code_params(flow):
        assert flow.operator_checkpoint is not None
        return run_operator_checkpoint(
            session,
            checkpoint=flow.operator_checkpoint,
            endpoint_url=flow.endpoint.url,
            token_header_name=flow.token_header_name,
            token_prefix=flow.token_prefix,
            options=effective_options,
        )

    assert flow.redirect_uri is not None

    require_secure_auth_url(session.target_url)
    require_secure_auth_url(flow.endpoint.url)
    require_secure_auth_url(flow.redirect_uri)

    http_client = AuthFlowHttpClient(
        session,
        allowed_dependency_urls=_collect_allowed_dependency_urls(flow),
        dependency_session_factory=effective_options.auth_dependency_session_factory,
    )

    discovery: OidcDiscoveryDocument | None = None
    if flow.discovery_endpoint is not None:
        require_secure_auth_url(flow.discovery_endpoint.url)
        discovery = discover_oidc_configuration(http_client, flow.discovery_endpoint.url)
    elif _is_discovery_url(flow.endpoint.url):
        discovery = discover_oidc_configuration(http_client, flow.endpoint.url)

    authorization_endpoint = (
        discovery.authorization_endpoint if discovery is not None else flow.endpoint.url
    )
    token_endpoint = (
        flow.token_endpoint.url
        if flow.token_endpoint is not None
        else (discovery.token_endpoint if discovery is not None else "")
    )
    if not token_endpoint:
        raise ConfiguredAuthenticationError("oauth2_oidc flow could not resolve token_endpoint")

    # Ensure discovered endpoints stay within explicitly allowed origins.
    if not http_client.is_allowed(authorization_endpoint):
        raise ConfiguredAuthenticationError(
            "discovered OIDC authorization_endpoint is outside allowed target/auth_dependency origins"
        )
    if not http_client.is_allowed(token_endpoint):
        raise ConfiguredAuthenticationError(
            "discovered OIDC token_endpoint is outside allowed target/auth_dependency origins"
        )

    client_id = secrets.require("client_id").reveal()
    client_secret = (
        secrets.require("client_secret").reveal() if "client_secret" in secrets else None
    )

    # Attempt refresh-token rotation first if we already hold a refresh token.
    stored_refresh: str | None = None
    if refresh_state is not None:
        if state_lock is not None:
            with state_lock:
                stored_refresh = refresh_state.get("refresh_token")
        else:
            stored_refresh = refresh_state.get("refresh_token")
    if stored_refresh:
        refresh_url = (
            flow.refresh_endpoint.url if flow.refresh_endpoint is not None else token_endpoint
        )
        if http_client.is_allowed(refresh_url):
            refresh_payload: dict[str, str] = {
                "grant_type": "refresh_token",
                "refresh_token": stored_refresh,
                "client_id": client_id,
            }
            if client_secret:
                refresh_payload["client_secret"] = client_secret
            if flow.oauth2_scope:
                refresh_payload["scope"] = flow.oauth2_scope
            refresh_resp = (
                http_client.post_json(refresh_url, refresh_payload)
                if flow.form_encoding == "json"
                else http_client.post_form(refresh_url, refresh_payload)
            )
            if refresh_resp.status is not None and refresh_resp.status < _HTTP_ERROR_MIN:
                refreshed = extract_json_path(
                    refresh_resp.body,
                    flow.token_json_path or "access_token",
                )
                if refreshed:
                    rotated = extract_json_path(
                        refresh_resp.body,
                        flow.refresh_token_json_path or "refresh_token",
                    )
                    if rotated and refresh_state is not None:
                        if state_lock is not None:
                            with state_lock:
                                refresh_state["refresh_token"] = rotated
                        else:
                            refresh_state["refresh_token"] = rotated
                    apply_token_header(
                        session,
                        refreshed,
                        header_name=flow.token_header_name,
                        prefix=flow.token_prefix,
                    )
                    _register_secret_in_redactor(effective_options.redactor, refreshed)
                    _register_secret_in_redactor(effective_options.redactor, rotated)
                    return True

    auth_request = build_oidc_authorization_url(
        authorization_endpoint=authorization_endpoint,
        client_id=client_id,
        redirect_uri=flow.redirect_uri,
        scope=flow.oauth2_scope,
        audience=flow.oauth2_audience,
        use_pkce=flow.use_pkce,
    )

    if effective_options.authorization_code_resolver is not None:
        callback = _normalize_oidc_callback(
            effective_options.authorization_code_resolver(auth_request)
        )
    else:
        try:
            callback = _capture_authorization_callback_programmatically(
                http_client=http_client,
                auth_request=auth_request,
                secrets=secrets,
                totp_config=flow.totp,
                totp_generator=totp_generator,
            )
        except _ProgrammaticAuthorizationIncompleteError:
            if flow.operator_checkpoint is not None:
                return run_operator_checkpoint(
                    session,
                    checkpoint=flow.operator_checkpoint,
                    endpoint_url=authorization_endpoint,
                    token_header_name=flow.token_header_name,
                    token_prefix=flow.token_prefix,
                    options=effective_options,
                )
            raise

    if callback.error:
        if flow.operator_checkpoint is not None:
            return run_operator_checkpoint(
                session,
                checkpoint=flow.operator_checkpoint,
                endpoint_url=authorization_endpoint,
                token_header_name=flow.token_header_name,
                token_prefix=flow.token_prefix,
                options=effective_options,
            )
        detail = f": {callback.error_description}" if callback.error_description else ""
        raise ConfiguredAuthenticationError(
            f"OAuth2/OIDC authorization failed with error {callback.error!r}{detail}"
        )

    verify_oidc_state(auth_request.state, callback.state)
    if not callback.code:
        raise ConfiguredAuthenticationError("OAuth2/OIDC callback did not contain an authorization code")

    tokens = exchange_oidc_authorization_code(
        http_client=http_client,
        token_endpoint=token_endpoint,
        code=callback.code,
        redirect_uri=flow.redirect_uri,
        client_id=client_id,
        code_verifier=auth_request.pkce.code_verifier if auth_request.pkce is not None else None,
        client_secret=client_secret,
        use_json=(flow.form_encoding == "json"),
        token_json_path=flow.token_json_path,
        refresh_token_json_path=flow.refresh_token_json_path,
    )

    apply_token_header(
        session,
        tokens.access_token,
        header_name=flow.token_header_name,
        prefix=flow.token_prefix,
    )
    _register_secret_in_redactor(effective_options.redactor, tokens.access_token)
    _register_secret_in_redactor(effective_options.redactor, tokens.refresh_token)
    _register_secret_in_redactor(effective_options.redactor, tokens.id_token)

    if tokens.refresh_token and refresh_state is not None:
        if state_lock is not None:
            with state_lock:
                refresh_state["refresh_token"] = tokens.refresh_token
        else:
            refresh_state["refresh_token"] = tokens.refresh_token

    return True


def make_oauth2_oidc_login(
    flow: AuthFlow,
    *,
    options: InteractiveAuthOptions | None = None,
    totp_generator: Callable[[str, TotpConfig], str] | None = None,
) -> Callable[[ProbeSession, IdentitySecrets], bool]:
    validate_oauth2_oidc_flow_configuration(flow, options=options)
    lock = threading.Lock()
    refresh_state: dict[str, str | None] = {"refresh_token": None}

    def login(session: ProbeSession, secrets: IdentitySecrets) -> bool:
        return run_oauth2_oidc_login(
            session,
            secrets,
            flow=flow,
            options=options,
            totp_generator=totp_generator,
            refresh_state=refresh_state,
            state_lock=lock,
        )

    return login


# ---------------------------------------------------------------------------
# 2. SAML 2.0 Web SSO Flow (SP-Initiated & IdP-Initiated)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SamlFormPayload:
    kind: Literal["request", "response"]
    action: str
    method: str
    saml_field_name: str
    saml_value: str
    relay_state: str | None
    relay_state_field_name: str
    hidden_fields: Mapping[str, str]


def extract_saml_form(base_url: str, body: str) -> SamlFormPayload | None:
    """Find a SAML 2.0 HTTP-POST binding form carrying SAMLResponse or SAMLRequest."""
    forms = parse_html_forms(base_url, body)
    for target_kind, target_key in (("response", "samlresponse"), ("request", "samlrequest")):
        for form in forms:
            matched_saml: tuple[str, str] | None = None
            relay_state: str | None = None
            relay_field_name = "RelayState"
            for field_name, field_value in form.input_values.items():
                lowered = field_name.casefold()
                if lowered == target_key and field_value:
                    matched_saml = (field_name, field_value)
                elif lowered == "relaystate":
                    relay_state = field_value
                    relay_field_name = field_name
            if matched_saml is not None:
                return SamlFormPayload(
                    kind=target_kind,  # type: ignore[arg-type]
                    action=form.action,
                    method=form.method,
                    saml_field_name=matched_saml[0],
                    saml_value=matched_saml[1],
                    relay_state=relay_state,
                    relay_state_field_name=relay_field_name,
                    hidden_fields=dict(form.hidden_fields),
                )
    return None


def validate_saml_flow_configuration(flow: AuthFlow) -> None:
    """Fail closed if a SAML flow lacks target/ACS/credential parameters."""
    if flow.endpoint is None:
        raise ConfiguredAuthenticationError("saml authentication requires an endpoint")
    if (
        flow.endpoint.scope == "auth_dependency"
        and flow.acs_endpoint is None
        and flow.idp_endpoint is None
        and not flow.secret_refs
    ):
        raise UnsupportedConfiguredAuthFlowError(
            "saml authentication with an auth_dependency endpoint requires acs_endpoint, "
            "idp_endpoint, or credentials (or a checkpoint adapter)"
        )


def _select_saml_mfa_form(
    forms: Sequence[ParsedHtmlForm],
    field_name: str,
) -> ParsedHtmlForm | None:
    target_names = _MFA_INPUT_NAMES | {field_name.casefold()}
    matching = [
        form
        for form in forms
        if any(name.casefold() in target_names for name in form.input_names)
        and not form.password_fields
    ]
    if not matching:
        return None
    return max(
        matching,
        key=lambda form: (
            form.method == "POST",
            field_name.casefold() in {name.casefold() for name in form.input_names},
        ),
    )


def run_saml_sso_flow(
    session: ProbeSession,
    secrets: IdentitySecrets,
    *,
    flow: AuthFlow,
    options: InteractiveAuthOptions | None = None,
    totp_generator: Callable[[str, TotpConfig], str] | None = None,
) -> bool:
    """Execute an SP-initiated or IdP-initiated SAML 2.0 Web SSO flow."""
    validate_saml_flow_configuration(flow)
    assert flow.endpoint is not None

    require_secure_auth_url(session.target_url)
    require_secure_auth_url(flow.endpoint.url)
    if flow.idp_endpoint is not None:
        require_secure_auth_url(flow.idp_endpoint.url)
    if flow.acs_endpoint is not None:
        require_secure_auth_url(flow.acs_endpoint.url)

    effective_options = options or InteractiveAuthOptions()
    http_client = AuthFlowHttpClient(
        session,
        allowed_dependency_urls=_collect_allowed_dependency_urls(flow),
        dependency_session_factory=effective_options.auth_dependency_session_factory,
    )

    current_url = flow.endpoint.url
    response = http_client.get(current_url)
    credentials_submitted = False
    mfa_submitted = False

    for _ in range(_MAX_SAML_STEPS):
        if response.status is None or response.status >= _HTTP_ERROR_MIN:
            return False

        # 1. HTTP-Redirect binding (3xx Location).
        location = _header_value(response.headers, "location")
        if _HTTP_REDIRECT_MIN <= response.status < _HTTP_ERROR_MIN and location:
            next_url = urljoin(response.final_url or current_url, location)
            current_url = next_url
            response = http_client.get(current_url)
            continue

        base_url = response.final_url or current_url
        saml_form = extract_saml_form(base_url, response.body)

        # 2. Signed SAMLResponse -> POST to SP Assertion Consumer Service (ACS).
        if saml_form is not None and saml_form.kind == "response":
            acs_url = saml_form.action
            require_secure_auth_url(acs_url)
            if flow.acs_endpoint is not None and acs_url != flow.acs_endpoint.url:
                raise ConfiguredAuthenticationError(
                    "SAMLResponse form action does not match configured acs_endpoint"
                )
            if not session.in_scope(acs_url):
                raise ConfiguredAuthenticationError(
                    "SAMLResponse ACS endpoint is outside the target scope"
                )
            acs_fields = dict(saml_form.hidden_fields)
            acs_fields[saml_form.saml_field_name] = saml_form.saml_value
            if saml_form.relay_state is not None:
                acs_fields[saml_form.relay_state_field_name] = saml_form.relay_state
            elif flow.relay_state is not None:
                acs_fields[saml_form.relay_state_field_name] = flow.relay_state

            acs_response = http_client.post_form(acs_url, acs_fields)
            if acs_response.status is None or acs_response.status >= _HTTP_ERROR_MIN:
                return False

            # Follow bounded in-scope post-ACS redirects so target session cookies settle.
            follow_response = acs_response
            follow_url = acs_url
            for _ in range(2):
                follow_location = _header_value(follow_response.headers, "location")
                if (
                    follow_response.status is None
                    or not _HTTP_REDIRECT_MIN <= follow_response.status < _HTTP_ERROR_MIN
                    or not follow_location
                ):
                    break
                next_target = urljoin(follow_response.final_url or follow_url, follow_location)
                if not session.in_scope(next_target):
                    break
                follow_url = next_target
                follow_response = session.get(follow_url)
                if follow_response.status is None or follow_response.status >= _HTTP_ERROR_MIN:
                    return False

            _register_session_cookies_in_redactor(session, effective_options.redactor)
            return True

        # 3. SP HTTP-POST SAMLRequest -> POST to IdP.
        if saml_form is not None and saml_form.kind == "request":
            if saml_form.method != "POST":
                raise ConfiguredAuthenticationError("SAMLRequest form resolved to a non-POST form")
            req_fields = dict(saml_form.hidden_fields)
            req_fields[saml_form.saml_field_name] = saml_form.saml_value
            if saml_form.relay_state is not None:
                req_fields[saml_form.relay_state_field_name] = saml_form.relay_state
            elif flow.relay_state is not None:
                req_fields[saml_form.relay_state_field_name] = flow.relay_state
            current_url = saml_form.action
            response = http_client.post_form(current_url, req_fields)
            continue

        # 4. IdP login form or TOTP challenge form.
        forms = parse_html_forms(base_url, response.body)
        if forms:
            if (
                credentials_submitted
                and not mfa_submitted
                and flow.totp is not None
                and totp_generator is not None
                and _TOTP_REFERENCE_ALIAS in secrets
            ):
                mfa_form = _select_saml_mfa_form(forms, flow.totp.field_name)
                if mfa_form is not None and mfa_form.method == "POST":
                    mfa_fields = dict(mfa_form.hidden_fields)
                    mfa_fields[flow.totp.field_name] = totp_generator(
                        secrets.require(_TOTP_REFERENCE_ALIAS).reveal(),
                        flow.totp,
                    )
                    current_url = mfa_form.action
                    response = http_client.post_form(current_url, mfa_fields)
                    mfa_submitted = True
                    continue

            if not credentials_submitted:
                login_fields = _credential_fields_from_secrets(
                    secrets,
                    excluded=frozenset({_STATIC_HEADER_REFERENCE_ALIAS, _TOTP_REFERENCE_ALIAS}),
                )
                if login_fields:
                    selected = _select_best_login_form(forms, login_fields.keys())
                    if selected is not None and selected.method == "POST":
                        merged = dict(selected.hidden_fields)
                        merged.update(login_fields)
                        if (
                            flow.totp is not None
                            and totp_generator is not None
                            and _TOTP_REFERENCE_ALIAS in secrets
                            and any(
                                name.casefold() in _MFA_INPUT_NAMES
                                or name.casefold() == flow.totp.field_name.casefold()
                                for name in selected.input_names
                            )
                        ):
                            merged[flow.totp.field_name] = totp_generator(
                                secrets.require(_TOTP_REFERENCE_ALIAS).reveal(),
                                flow.totp,
                            )
                            mfa_submitted = True
                        current_url = selected.action
                        response = http_client.post_form(current_url, merged)
                        credentials_submitted = True
                        continue

        # 5. Optional operator checkpoint fallback if configured on SAML flow.
        if flow.operator_checkpoint is not None:
            return run_operator_checkpoint(
                session,
                checkpoint=flow.operator_checkpoint,
                endpoint_url=current_url,
                token_header_name=flow.token_header_name,
                token_prefix=flow.token_prefix,
                options=effective_options,
            )

        return False

    return False


def make_saml_login(
    flow: AuthFlow,
    *,
    options: InteractiveAuthOptions | None = None,
    totp_generator: Callable[[str, TotpConfig], str] | None = None,
) -> Callable[[ProbeSession, IdentitySecrets], bool]:
    validate_saml_flow_configuration(flow)

    def login(session: ProbeSession, secrets: IdentitySecrets) -> bool:
        return run_saml_sso_flow(
            session,
            secrets,
            flow=flow,
            options=options,
            totp_generator=totp_generator,
        )

    return login


# ---------------------------------------------------------------------------
# 3. Browser-Driven Login (Playwright + Injectable Driver)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class BrowserCookie:
    name: str
    value: str
    domain: str
    path: str = "/"
    secure: bool = False
    http_only: bool = False
    expires: float | None = None


@dataclass(frozen=True, slots=True)
class BrowserLoginRequest:
    login_url: str
    target_url: str
    username: str | None = None
    password: str | None = None
    totp_code: str | None = None
    totp_code_supplier: Callable[[], str] | None = field(default=None, repr=False, compare=False)
    username_selector: str | None = None
    password_selector: str | None = None
    totp_selector: str | None = None
    submit_selector: str | None = None
    wait_for_url: str | None = None
    wait_for_selector: str | None = None
    wait_for_cookie: str | None = None
    storage_token_key: str | None = None
    storage_kind: BrowserStorageKind = "localStorage"
    headless: bool = True
    timeout_seconds: int = 30
    allowed_origins: tuple[str, ...] = ()
    allow_remote_target: bool = False


@dataclass(frozen=True, slots=True)
class BrowserLoginResult:
    final_url: str
    cookies: tuple[BrowserCookie, ...] = ()
    storage_token: str | None = None


BrowserLoginDriver = Callable[[BrowserLoginRequest], BrowserLoginResult]


def _browser_login_url_allowed(
    candidate_url: str,
    *,
    allowed_origin_urls: Sequence[str],
    allow_remote_target: bool,
) -> bool:
    lowered = candidate_url.strip().lower()
    if lowered in {"about:blank", "about:srcdoc"} or lowered.startswith(("data:", "blob:")):
        return True
    parsed = urlsplit(candidate_url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return False
    if not allow_remote_target and not is_local_url(candidate_url):
        return False
    return any(same_origin(candidate_url, allowed) for allowed in allowed_origin_urls)


def _playwright_browser_driver(request: BrowserLoginRequest) -> BrowserLoginResult:
    """Execute browser login with Playwright Chromium and close cleanly."""
    try:
        from playwright.sync_api import sync_playwright  # noqa: PLC0415
    except ImportError as exc:
        raise ConfiguredAuthenticationError(
            "browser authentication requires the optional 'playwright' package "
            "(install with `pip install playwright && playwright install chromium`) "
            "or an injected browser_driver"
        ) from exc

    allowed_origin_urls = tuple(
        dict.fromkeys(
            (
                request.target_url,
                request.login_url,
                *request.allowed_origins,
            )
        )
    )
    timeout_ms = request.timeout_seconds * 1000
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=request.headless)
        context = None
        try:
            context = browser.new_context(service_workers="block")

            def _guard_route(route: object) -> None:
                req_url = str(getattr(getattr(route, "request", None), "url", "") or "")
                if _browser_login_url_allowed(
                    req_url,
                    allowed_origin_urls=allowed_origin_urls,
                    allow_remote_target=request.allow_remote_target,
                ):
                    route.continue_()  # type: ignore[attr-defined]
                else:
                    route.abort()  # type: ignore[attr-defined]

            context.route("**/*", _guard_route)
            page = context.new_page()
            page.set_default_timeout(timeout_ms)
            page.goto(request.login_url, wait_until="domcontentloaded", timeout=timeout_ms)

            if request.username_selector and request.username is not None:
                page.fill(request.username_selector, request.username, timeout=timeout_ms)
            if request.password_selector and request.password is not None:
                page.fill(request.password_selector, request.password, timeout=timeout_ms)

            has_totp = request.totp_code_supplier is not None or request.totp_code is not None

            def _resolve_totp_code() -> str:
                if request.totp_code_supplier is not None:
                    return request.totp_code_supplier()
                assert request.totp_code is not None
                return request.totp_code

            totp_filled_inline = False
            if request.totp_selector and has_totp:
                if page.locator(request.totp_selector).count() > 0:
                    page.fill(request.totp_selector, _resolve_totp_code(), timeout=timeout_ms)
                    totp_filled_inline = True

            if request.submit_selector:
                page.click(request.submit_selector, timeout=timeout_ms)
            elif request.password_selector:
                page.press(request.password_selector, "Enter", timeout=timeout_ms)
            elif request.username_selector:
                page.press(request.username_selector, "Enter", timeout=timeout_ms)

            if request.totp_selector and has_totp and not totp_filled_inline:
                page.wait_for_selector(request.totp_selector, timeout=timeout_ms)
                page.fill(request.totp_selector, _resolve_totp_code(), timeout=timeout_ms)
                if request.submit_selector and page.locator(request.submit_selector).count() > 0:
                    page.click(request.submit_selector, timeout=timeout_ms)
                else:
                    fallback_submit = page.locator("button[type='submit'], input[type='submit']")
                    if fallback_submit.count() > 0:
                        fallback_submit.first.click(timeout=timeout_ms)
                    else:
                        page.press(request.totp_selector, "Enter", timeout=timeout_ms)

            if request.wait_for_url:
                page.wait_for_url(request.wait_for_url, timeout=timeout_ms)
            if request.wait_for_selector:
                page.wait_for_selector(request.wait_for_selector, timeout=timeout_ms)
            if request.wait_for_cookie:
                deadline = time.monotonic() + request.timeout_seconds
                while time.monotonic() < deadline:
                    current_cookies = context.cookies()
                    if any(
                        str(item.get("name", "")) == request.wait_for_cookie
                        for item in current_cookies
                    ):
                        break
                    time.sleep(0.1)
                else:
                    raise ConfiguredAuthenticationError(
                        f"browser login timed out waiting for cookie {request.wait_for_cookie!r}"
                    )

            raw_cookies = context.cookies()
            extracted_cookies = tuple(
                BrowserCookie(
                    name=str(item.get("name", "")),
                    value=str(item.get("value", "")),
                    domain=str(item.get("domain", "")),
                    path=str(item.get("path", "/") or "/"),
                    secure=bool(item.get("secure", False)),
                    http_only=bool(item.get("httpOnly", False)),
                    expires=(
                        float(item["expires"])
                        if isinstance(item.get("expires"), (int, float))
                        and float(item["expires"]) > 0
                        else None
                    ),
                )
                for item in raw_cookies
                if item.get("name")
            )

            storage_token: str | None = None
            final_url = str(page.url)
            if request.storage_token_key and same_origin(final_url, request.target_url):
                evaluated = page.evaluate(
                    "([kind, key]) => window[kind] ? window[kind].getItem(key) : null",
                    [request.storage_kind, request.storage_token_key],
                )
                if isinstance(evaluated, str) and evaluated.strip():
                    storage_token = evaluated.strip()

            return BrowserLoginResult(
                final_url=final_url,
                cookies=extracted_cookies,
                storage_token=storage_token,
            )
        finally:
            if context is not None:
                with suppress(Exception):
                    context.close()
            with suppress(Exception):
                browser.close()


def validate_browser_flow_configuration(
    flow: AuthFlow,
    *,
    options: InteractiveAuthOptions | None = None,
) -> None:
    if flow.endpoint is None:
        raise ConfiguredAuthenticationError("browser authentication requires an endpoint")
    has_driver = options is not None and options.browser_driver is not None
    if flow.browser is None and not flow.secret_refs and not has_driver:
        raise UnsupportedConfiguredAuthFlowError(
            "browser authentication requires browser login configuration, credentials, "
            "or a browser/checkpoint adapter"
        )


def _import_scoped_cookies(
    session: ProbeSession,
    cookies: Sequence[BrowserCookie],
    *,
    redactor: AuthArtifactRedactor | None = None,
) -> int:
    target_host = urlsplit(session.target_url).hostname or ""
    imported = 0
    for item in cookies:
        if not item.name or not item.domain:
            continue
        if not cookie_domain_matches_host(item.domain, target_host):
            continue
        http_cookie = build_http_cookie(
            name=item.name,
            value=item.value,
            domain=item.domain,
            path=item.path,
            secure=item.secure,
            http_only=item.http_only,
            expires=item.expires,
        )
        _set_session_cookie(session, http_cookie)
        _register_secret_in_redactor(redactor, item.value)
        imported += 1
    return imported


def _register_session_cookies_in_redactor(
    session: ProbeSession,
    redactor: AuthArtifactRedactor | None,
) -> None:
    if redactor is None:
        return
    jar = session.cookies
    if isinstance(jar, dict):
        for val in jar.values():
            _register_secret_in_redactor(redactor, str(val))
        return
    for cookie in jar:
        val = getattr(cookie, "value", None)
        if isinstance(val, str) and val:
            _register_secret_in_redactor(redactor, val)


def run_browser_login(
    session: ProbeSession,
    secrets: IdentitySecrets,
    *,
    flow: AuthFlow,
    options: InteractiveAuthOptions | None = None,
    totp_generator: Callable[[str, TotpConfig], str] | None = None,
) -> bool:
    """Run a browser-driven login flow and transfer scoped cookies/tokens into ProbeSession."""
    validate_browser_flow_configuration(flow, options=options)
    assert flow.endpoint is not None

    require_secure_auth_url(session.target_url)
    require_secure_auth_url(flow.endpoint.url)

    allow_remote = bool(getattr(session, "allow_remote_target", False))
    if not allow_remote and (
        not is_local_url(session.target_url) or not is_local_url(flow.endpoint.url)
    ):
        raise ConfiguredAuthenticationError(
            "browser login remote target or endpoint requires allow_remote_target=True"
        )
    if flow.endpoint.scope == "target" and not session.in_scope(flow.endpoint.url):
        raise ConfiguredAuthenticationError(
            f"browser login target endpoint is outside engagement scope: {flow.endpoint.url}"
        )

    allowed_origin_candidates: list[str] = [_origin_url(session.target_url), _origin_url(flow.endpoint.url)]
    for dep_ep in (
        flow.idp_endpoint,
        flow.discovery_endpoint,
        flow.token_endpoint,
        flow.refresh_endpoint,
        flow.acs_endpoint,
        flow.totp.mfa_endpoint if flow.totp is not None else None,
    ):
        if dep_ep is not None:
            allowed_origin_candidates.append(_origin_url(dep_ep.url))
    allowed_origins = tuple(dict.fromkeys(allowed_origin_candidates))

    effective_options = options or InteractiveAuthOptions()
    cfg: BrowserLoginConfig | None = flow.browser

    username = _resolve_first_secret(secrets, ("username", "email", "user", "login"))
    password = _resolve_first_secret(secrets, ("password", "passwd", "pwd"))
    totp_code: str | None = None
    totp_code_supplier: Callable[[], str] | None = None
    if (
        flow.totp is not None
        and totp_generator is not None
        and _TOTP_REFERENCE_ALIAS in secrets
    ):
        totp_secret = secrets.require(_TOTP_REFERENCE_ALIAS).reveal()
        totp_cfg = flow.totp
        totp_gen = totp_generator

        def _next_totp_code() -> str:
            return totp_gen(totp_secret, totp_cfg)

        totp_code_supplier = _next_totp_code
        if effective_options.browser_driver is not None:
            totp_code = _next_totp_code()

    request = BrowserLoginRequest(
        login_url=flow.endpoint.url,
        target_url=session.target_url,
        username=username,
        password=password,
        totp_code=totp_code,
        totp_code_supplier=totp_code_supplier,
        username_selector=cfg.username_selector if cfg is not None else None,
        password_selector=cfg.password_selector if cfg is not None else None,
        totp_selector=cfg.totp_selector if cfg is not None else None,
        submit_selector=cfg.submit_selector if cfg is not None else None,
        wait_for_url=cfg.wait_for_url if cfg is not None else None,
        wait_for_selector=cfg.wait_for_selector if cfg is not None else None,
        wait_for_cookie=cfg.wait_for_cookie if cfg is not None else None,
        storage_token_key=cfg.storage_token_key if cfg is not None else None,
        storage_kind=cfg.storage_kind if cfg is not None else "localStorage",
        headless=cfg.headless if cfg is not None else True,
        timeout_seconds=cfg.timeout_seconds if cfg is not None else 30,
        allowed_origins=allowed_origins,
        allow_remote_target=allow_remote,
    )

    driver = effective_options.browser_driver or _playwright_browser_driver
    result = driver(request)

    imported_cookies = _import_scoped_cookies(
        session,
        result.cookies,
        redactor=effective_options.redactor,
    )

    if request.wait_for_cookie and not _session_has_cookie(session, request.wait_for_cookie):
        return False

    final_url_same_origin = not result.final_url or same_origin(result.final_url, session.target_url)
    applied_token = False
    if request.storage_token_key is not None:
        if not result.storage_token or not final_url_same_origin:
            return False
        apply_token_header(
            session,
            result.storage_token,
            header_name=flow.token_header_name,
            prefix=flow.token_prefix,
        )
        _register_secret_in_redactor(effective_options.redactor, result.storage_token)
        applied_token = True
    elif result.storage_token and final_url_same_origin:
        apply_token_header(
            session,
            result.storage_token,
            header_name=flow.token_header_name,
            prefix=flow.token_prefix,
        )
        _register_secret_in_redactor(effective_options.redactor, result.storage_token)
        applied_token = True

    if imported_cookies == 0 and not applied_token:
        if flow.operator_checkpoint is not None:
            return run_operator_checkpoint(
                session,
                checkpoint=flow.operator_checkpoint,
                endpoint_url=result.final_url or flow.endpoint.url,
                token_header_name=flow.token_header_name,
                token_prefix=flow.token_prefix,
                options=effective_options,
            )
        return False

    return True


def _resolve_first_secret(
    secrets: IdentitySecrets,
    candidates: Sequence[str],
) -> str | None:
    for name in candidates:
        if name in secrets:
            return secrets.require(name).reveal()
    return None


def make_browser_login(
    flow: AuthFlow,
    *,
    options: InteractiveAuthOptions | None = None,
    totp_generator: Callable[[str, TotpConfig], str] | None = None,
) -> Callable[[ProbeSession, IdentitySecrets], bool]:
    validate_browser_flow_configuration(flow, options=options)

    def login(session: ProbeSession, secrets: IdentitySecrets) -> bool:
        return run_browser_login(
            session,
            secrets,
            flow=flow,
            options=options,
            totp_generator=totp_generator,
        )

    return login


# ---------------------------------------------------------------------------
# 4. Interactive Operator Checkpoint (CAPTCHA / WebAuthn / Push MFA)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OperatorCheckpointChallenge:
    kind: OperatorCheckpointKind
    target_url: str
    endpoint_url: str | None
    timeout_seconds: int
    instructions: str | None = None
    handoff_path: str | None = None


@dataclass(frozen=True, slots=True)
class OperatorCheckpointHandoff:
    cookies: tuple[BrowserCookie, ...] = ()
    headers: Mapping[str, str] = field(default_factory=dict)
    token: str | None = None
    clearance_signal: str | None = None

    @classmethod
    def from_mapping(
        cls,
        payload: Mapping[str, object],
        *,
        default_target_url: str,
    ) -> OperatorCheckpointHandoff:
        parsed_target = urlsplit(default_target_url)
        default_domain = parsed_target.hostname or ""
        default_secure = parsed_target.scheme.lower() == "https"

        cookies: list[BrowserCookie] = []
        raw_cookies = payload.get("cookies")
        if isinstance(raw_cookies, Mapping):
            for name, value in raw_cookies.items():
                if not isinstance(name, str) or not name.strip() or not isinstance(value, str):
                    raise ConfiguredAuthenticationError(
                        "operator checkpoint cookies mapping must use string names and values"
                    )
                cookies.append(
                    BrowserCookie(
                        name=name.strip(),
                        value=value,
                        domain=default_domain,
                        path="/",
                        secure=default_secure,
                        http_only=True,
                    )
                )
        elif isinstance(raw_cookies, list):
            for entry in raw_cookies:
                if not isinstance(entry, Mapping):
                    raise ConfiguredAuthenticationError(
                        "operator checkpoint cookie list entries must be JSON objects"
                    )
                name = entry.get("name")
                value = entry.get("value")
                if not isinstance(name, str) or not name.strip() or not isinstance(value, str):
                    raise ConfiguredAuthenticationError(
                        "operator checkpoint cookie objects require string name and value"
                    )
                domain = entry.get("domain")
                cookies.append(
                    BrowserCookie(
                        name=name.strip(),
                        value=value,
                        domain=(
                            domain.strip()
                            if isinstance(domain, str) and domain.strip()
                            else default_domain
                        ),
                        path=str(entry.get("path", "/") or "/"),
                        secure=bool(entry.get("secure", default_secure)),
                        http_only=bool(entry.get("http_only", entry.get("httpOnly", False))),
                        expires=(
                            float(entry["expires"])
                            if isinstance(entry.get("expires"), (int, float))
                            and float(entry["expires"]) > 0
                            else None
                        ),
                    )
                )
        elif raw_cookies is not None:
            raise ConfiguredAuthenticationError(
                "operator checkpoint cookies must be a JSON object or list of cookie objects"
            )

        headers: dict[str, str] = {}
        raw_headers = payload.get("headers")
        if isinstance(raw_headers, Mapping):
            for name, value in raw_headers.items():
                if not isinstance(name, str) or not isinstance(value, str):
                    raise ConfiguredAuthenticationError(
                        "operator checkpoint headers must use string names and values"
                    )
                clean_name = name.strip()
                if not _HEADER_NAME_RE.fullmatch(clean_name) or "\r" in value or "\n" in value:
                    raise ConfiguredAuthenticationError(
                        f"operator checkpoint supplied invalid header {name!r}"
                    )
                headers[clean_name] = value
        elif raw_headers is not None:
            raise ConfiguredAuthenticationError("operator checkpoint headers must be a JSON object")

        raw_token = payload.get("token")
        token: str | None = None
        if raw_token is not None:
            if not isinstance(raw_token, str) or not raw_token.strip():
                raise ConfiguredAuthenticationError(
                    "operator checkpoint token must be a non-empty string"
                )
            if "\r" in raw_token or "\n" in raw_token:
                raise ConfiguredAuthenticationError("operator checkpoint token contains invalid characters")
            token = raw_token.strip()

        raw_signal = payload.get("clearance_signal", payload.get("status"))
        clearance_signal: str | None = None
        if raw_signal is not None:
            if not isinstance(raw_signal, str) or not raw_signal.strip():
                raise ConfiguredAuthenticationError(
                    "operator checkpoint clearance_signal must be a non-empty string"
                )
            clearance_signal = raw_signal.strip()

        if not cookies and not headers and token is None and clearance_signal is None:
            raise ConfiguredAuthenticationError(
                "operator checkpoint handoff must supply cookies, headers, token, or clearance_signal"
            )

        return cls(
            cookies=tuple(cookies),
            headers=headers,
            token=token,
            clearance_signal=clearance_signal,
        )


OperatorCheckpointCallback = Callable[
    [OperatorCheckpointChallenge],
    OperatorCheckpointHandoff | Mapping[str, object],
]


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        written += os.write(fd, view[written:])


def write_operator_checkpoint_handoff(
    path: str | Path,
    payload: Mapping[str, object],
) -> Path:
    """Safely write an operator checkpoint handoff JSON file with strict 0600 permissions."""
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        raise ConfiguredAuthenticationError("operator checkpoint handoff path cannot be a symlink")
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    try:
        fd = os.open(
            str(target),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_NOFOLLOW,
            0o600,
        )
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ConfiguredAuthenticationError(
                "operator checkpoint handoff path cannot be a symlink"
            ) from exc
        raise
    try:
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ConfiguredAuthenticationError(
                "operator checkpoint handoff path must be a regular file"
            )
        os.fchmod(fd, 0o600)
        _write_all_fd(fd, encoded)
        os.fsync(fd)
    finally:
        os.close(fd)
    return target


def wipe_handoff_file(path: Path) -> None:
    """Overwrite an ingested handoff file with zero bytes and unlink it."""
    if path.is_symlink():
        return
    try:
        fd = os.open(str(path), os.O_RDWR | _O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return
        with suppress(OSError):
            if not path.is_symlink():
                path.unlink()
        return
    try:
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            return
        if file_stat.st_size > 0:
            os.lseek(fd, 0, os.SEEK_SET)
            _write_all_fd(fd, b"\x00" * file_stat.st_size)
            os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)
    with suppress(OSError):
        if not path.is_symlink():
            path.unlink()


def _read_and_wipe_handoff_file(
    handoff_path: Path,
    *,
    default_target_url: str,
    timeout_seconds: int,
    poll_interval_seconds: float,
    kind: OperatorCheckpointKind,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
) -> OperatorCheckpointHandoff:
    deadline = clock() + float(timeout_seconds)
    partial_read_attempts = 0
    while True:
        if handoff_path.is_symlink():
            raise ConfiguredAuthenticationError(
                "operator checkpoint handoff file cannot be a symlink"
            )
        fd: int | None = None
        try:
            fd = os.open(str(handoff_path), os.O_RDONLY | _O_NOFOLLOW)
        except FileNotFoundError:
            fd = None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ConfiguredAuthenticationError(
                    "operator checkpoint handoff file cannot be a symlink"
                ) from exc
            if exc.errno != errno.ENOENT:
                raise ConfiguredAuthenticationError(
                    "operator checkpoint handoff file could not be opened safely"
                ) from exc
            fd = None

        if fd is not None:
            try:
                file_stat = os.fstat(fd)
                if not stat.S_ISREG(file_stat.st_mode):
                    raise ConfiguredAuthenticationError(
                        "operator checkpoint handoff path must be a regular file"
                    )
                mode = stat.S_IMODE(file_stat.st_mode)
                if mode & 0o077 != 0:
                    raise ConfiguredAuthenticationError(
                        "operator checkpoint handoff file must have 0600 permissions"
                    )
                with os.fdopen(fd, "rb") as handle:
                    fd = None
                    raw_bytes = handle.read()
            finally:
                if fd is not None:
                    os.close(fd)

            try:
                raw_text = raw_bytes.decode("utf-8")
                parsed = json.loads(raw_text)
            except (UnicodeDecodeError, ValueError, TypeError) as exc:
                remaining = deadline - clock()
                if partial_read_attempts < _MAX_HANDOFF_PARTIAL_READ_RETRIES and remaining > 0:
                    partial_read_attempts += 1
                    sleep(min(poll_interval_seconds, remaining))
                    continue
                wipe_handoff_file(handoff_path)
                raise ConfiguredAuthenticationError(
                    "operator checkpoint handoff file is not valid JSON"
                ) from exc

            wipe_handoff_file(handoff_path)
            if not isinstance(parsed, Mapping):
                raise ConfiguredAuthenticationError(
                    "operator checkpoint handoff JSON must be an object"
                )
            return OperatorCheckpointHandoff.from_mapping(
                parsed,
                default_target_url=default_target_url,
            )

        remaining = deadline - clock()
        if remaining <= 0:
            raise ConfiguredAuthenticationError(
                f"operator checkpoint ({kind}) timed out waiting for handoff file after "
                f"{timeout_seconds}s"
            )
        sleep(min(poll_interval_seconds, remaining))


def validate_operator_checkpoint_flow_configuration(
    flow: AuthFlow,
    *,
    options: InteractiveAuthOptions | None = None,
) -> None:
    if flow.operator_checkpoint is None:
        raise ConfiguredAuthenticationError(
            "operator_checkpoint authentication requires operator_checkpoint configuration"
        )
    has_callback = options is not None and options.operator_checkpoint_callback is not None
    has_path = bool(flow.operator_checkpoint.handoff_path) or bool(
        options is not None and options.operator_checkpoint_handoff_path
    )
    if not has_callback and not has_path:
        raise UnsupportedConfiguredAuthFlowError(
            "operator_checkpoint authentication requires operator_checkpoint.handoff_path "
            "or an operator checkpoint adapter"
        )


def run_operator_checkpoint(
    session: ProbeSession,
    *,
    checkpoint: OperatorCheckpoint,
    endpoint_url: str | None = None,
    token_header_name: str = "Authorization",
    token_prefix: str = "Bearer",
    options: InteractiveAuthOptions | None = None,
) -> bool:
    """Execute an out-of-band operator checkpoint via callback or 0600 workspace handoff file."""
    require_secure_auth_url(session.target_url)
    if endpoint_url is not None:
        require_secure_auth_url(endpoint_url)

    effective_options = options or InteractiveAuthOptions()
    raw_handoff_path = effective_options.operator_checkpoint_handoff_path or checkpoint.handoff_path
    handoff_path_str = str(raw_handoff_path) if raw_handoff_path is not None else None

    challenge = OperatorCheckpointChallenge(
        kind=checkpoint.kind,
        target_url=session.target_url,
        endpoint_url=endpoint_url,
        timeout_seconds=checkpoint.timeout_seconds,
        instructions=checkpoint.instructions,
        handoff_path=handoff_path_str,
    )

    if effective_options.operator_checkpoint_callback is not None:
        raw_result = effective_options.operator_checkpoint_callback(challenge)
        if isinstance(raw_result, OperatorCheckpointHandoff):
            handoff = raw_result
        elif isinstance(raw_result, Mapping):
            handoff = OperatorCheckpointHandoff.from_mapping(
                raw_result,
                default_target_url=session.target_url,
            )
        else:
            raise ConfiguredAuthenticationError(
                "operator checkpoint callback returned an unsupported result type"
            )
    elif handoff_path_str is not None:
        handoff = _read_and_wipe_handoff_file(
            Path(handoff_path_str).expanduser(),
            default_target_url=session.target_url,
            timeout_seconds=checkpoint.timeout_seconds,
            poll_interval_seconds=checkpoint.poll_interval_seconds,
            kind=checkpoint.kind,
            clock=effective_options.clock or time.monotonic,
            sleep=effective_options.sleep or time.sleep,
        )
    else:
        raise UnsupportedConfiguredAuthFlowError(
            "operator_checkpoint authentication requires handoff_path or an operator checkpoint adapter"
        )

    if handoff.cookies:
        imported = _import_scoped_cookies(
            session,
            handoff.cookies,
            redactor=effective_options.redactor,
        )
        if imported == 0:
            raise ConfiguredAuthenticationError(
                "operator checkpoint cookies did not match the target host"
            )

    if handoff.token is not None:
        apply_token_header(
            session,
            handoff.token,
            header_name=token_header_name,
            prefix=token_prefix,
        )
        _register_secret_in_redactor(effective_options.redactor, handoff.token)

    for header_name, header_value in handoff.headers.items():
        session.default_headers[header_name] = header_value
        _register_secret_in_redactor(effective_options.redactor, header_value)

    if handoff.clearance_signal is not None:
        _register_secret_in_redactor(effective_options.redactor, handoff.clearance_signal)

    return True


def make_operator_checkpoint_login(
    flow: AuthFlow,
    *,
    options: InteractiveAuthOptions | None = None,
) -> Callable[[ProbeSession, IdentitySecrets], bool]:
    validate_operator_checkpoint_flow_configuration(flow, options=options)
    assert flow.operator_checkpoint is not None
    checkpoint = flow.operator_checkpoint
    endpoint_url = flow.endpoint.url if flow.endpoint is not None else None

    def login(session: ProbeSession, _secrets: IdentitySecrets) -> bool:
        return run_operator_checkpoint(
            session,
            checkpoint=checkpoint,
            endpoint_url=endpoint_url,
            token_header_name=flow.token_header_name,
            token_prefix=flow.token_prefix,
            options=options,
        )

    return login


# ---------------------------------------------------------------------------
# Public Interactive Options Bundle
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class InteractiveAuthOptions:
    """Optional runtime hooks for OAuth2/OIDC, SAML, browser, and operator checkpoint flows."""

    authorization_code_resolver: AuthorizationCodeResolver | None = None
    browser_driver: BrowserLoginDriver | None = None
    operator_checkpoint_callback: OperatorCheckpointCallback | None = None
    operator_checkpoint_handoff_path: str | Path | None = None
    redactor: AuthArtifactRedactor | None = None
    auth_dependency_session_factory: AuthDependencySessionFactory | None = None
    clock: Callable[[], float] | None = None
    sleep: Callable[[float], None] | None = None


__all__ = [
    "AuthDependencySessionFactory",
    "AuthFlowHttpClient",
    "AuthorizationCodeResolver",
    "BrowserCookie",
    "BrowserLoginDriver",
    "BrowserLoginRequest",
    "BrowserLoginResult",
    "ConfiguredAuthenticationError",
    "InteractiveAuthOptions",
    "OidcAuthorizationCallback",
    "OidcAuthorizationRequest",
    "OidcDiscoveryDocument",
    "OidcTokenResponse",
    "OperatorCheckpointCallback",
    "OperatorCheckpointChallenge",
    "OperatorCheckpointHandoff",
    "ParsedHtmlForm",
    "PkcePair",
    "SamlFormPayload",
    "UnsupportedConfiguredAuthFlowError",
    "apply_token_header",
    "build_http_cookie",
    "build_oidc_authorization_url",
    "cookie_domain_matches_host",
    "discover_oidc_configuration",
    "exchange_oidc_authorization_code",
    "extract_json_path",
    "extract_saml_form",
    "generate_pkce_pair",
    "grant_pending_configured_login",
    "is_pending_configured_login",
    "make_browser_login",
    "make_oauth2_oidc_login",
    "make_operator_checkpoint_login",
    "make_saml_login",
    "parse_authorization_redirect_url",
    "parse_html_forms",
    "parse_oidc_discovery_document",
    "require_secure_auth_url",
    "run_browser_login",
    "run_oauth2_oidc_login",
    "run_operator_checkpoint",
    "run_saml_sso_flow",
    "validate_browser_flow_configuration",
    "validate_oauth2_oidc_flow_configuration",
    "validate_operator_checkpoint_flow_configuration",
    "validate_saml_flow_configuration",
    "verify_oidc_state",
    "wipe_handoff_file",
    "write_operator_checkpoint_handoff",
]
