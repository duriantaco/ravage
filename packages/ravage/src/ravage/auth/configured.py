# Config validation errors intentionally preserve actionable call-site context.
# ruff: noqa: EM101, EM102, TRY003

from __future__ import annotations

import base64
import binascii
import hmac
import json
import struct
import threading
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import TYPE_CHECKING
from urllib.parse import urlencode, urljoin

from ravage.web_core.scope_policy import is_local_url

from .interactive_flows import (
    ConfiguredAuthenticationError,
    InteractiveAuthOptions,
    UnsupportedConfiguredAuthFlowError,
    _register_secret_in_redactor,
    canonicalize_login_url,
    grant_pending_configured_login,
    is_pending_configured_login,
    make_browser_login,
    make_oauth2_oidc_login,
    make_operator_checkpoint_login,
    make_saml_login,
)
from .secrets import SecretRef
from .sessions import IdentityProfile, IdentitySecrets, SessionHealth, jwt_token_is_expired

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from pentest_schemas import (
        AuthenticationConfig,
        AuthFlow,
        AuthHealthCheck,
        AuthIdentity,
        SecretReference,
        TotpConfig,
    )

    from ravage.web_core.http_probe import ProbeResponse, ProbeSession

    from .redaction import AuthArtifactRedactor


_MAX_AUTH_REDIRECTS = 5
_HTTP_REDIRECT_MIN = 300
_HTTP_ERROR_MIN = 400
_STATIC_HEADER_REFERENCE_ALIAS = "static_header_value"
_TOTP_REFERENCE_ALIAS = "totp_secret"


def identity_profiles_from_config(
    config: AuthenticationConfig,
    *,
    interactive_options: InteractiveAuthOptions | None = None,
) -> tuple[IdentityProfile, ...]:
    """
    Compile a validated brief authentication section into runtime profiles.

    Secret values are intentionally absent here. The returned profiles retain
    only provider references and resolve them inside the login callback.
    """
    return tuple(
        _identity_profile(identity, interactive_options=interactive_options)
        for identity in config.identities
    )


def identity_profile_from_config(
    config: AuthenticationConfig,
    alias: str,
    *,
    interactive_options: InteractiveAuthOptions | None = None,
) -> IdentityProfile:
    """Compile only the selected identity, leaving unrelated flows untouched."""
    selected = next(
        (identity for identity in config.identities if identity.alias == alias),
        None,
    )
    if selected is None:
        available = ", ".join(identity.alias for identity in config.identities)
        raise ConfiguredAuthenticationError(f"unknown identity; configured identities: {available}")
    return _identity_profile(selected, interactive_options=interactive_options)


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
_MFA_CHALLENGE_TOKEN_KEYS = (
    "mfa_token",
    "challenge_token",
    "temp_token",
    "session_token",
    "pre_auth_token",
)


def assert_secure_configured_auth_transport(
    config: AuthenticationConfig,
    *,
    target_url: str,
    alias: str,
) -> None:
    """Reject cleartext credential transport except on the local development loopback."""
    selected = next(
        (identity for identity in config.identities if identity.alias == alias),
        None,
    )
    if selected is None:
        return
    urls = [target_url]
    if selected.flow.endpoint is not None:
        urls.append(selected.flow.endpoint.url)
    if selected.flow.refresh_endpoint is not None:
        urls.append(selected.flow.refresh_endpoint.url)
    if selected.flow.discovery_endpoint is not None:
        urls.append(selected.flow.discovery_endpoint.url)
    if selected.flow.token_endpoint is not None:
        urls.append(selected.flow.token_endpoint.url)
    if selected.flow.redirect_uri is not None:
        urls.append(selected.flow.redirect_uri)
    if selected.flow.idp_endpoint is not None:
        urls.append(selected.flow.idp_endpoint.url)
    if selected.flow.acs_endpoint is not None:
        urls.append(selected.flow.acs_endpoint.url)
    if selected.flow.totp is not None and selected.flow.totp.mfa_endpoint is not None:
        urls.append(selected.flow.totp.mfa_endpoint.url)
    urls.append(selected.health_check.endpoint.url)
    for url in urls:
        if url.lower().startswith("http://") and not is_local_url(url):
            raise ConfiguredAuthenticationError(
                "configured authentication requires HTTPS for non-local endpoints"
            )


def _identity_profile(
    identity: AuthIdentity,
    *,
    interactive_options: InteractiveAuthOptions | None = None,
) -> IdentityProfile:
    references = {
        name: _secret_ref(reference) for name, reference in identity.flow.secret_refs.items()
    }
    references.update(_flow_secret_references(identity.flow, existing=references))
    if identity.flow.kind == "static_header" and identity.flow.static_header is not None:
        token_header_name = identity.flow.static_header.name
        token_prefix = ""
    else:
        token_header_name = identity.flow.token_header_name
        token_prefix = identity.flow.token_prefix
    return IdentityProfile(
        name=identity.alias,
        login=_login_callback(identity.flow, interactive_options=interactive_options),
        health_check=_health_callback(identity.health_check, flow=identity.flow),
        secrets=references,
        health_check_ttl_seconds=identity.health_check.cache_ttl_seconds,
        token_header_name=token_header_name,
        token_prefix=token_prefix,
    )


def _flow_secret_references(
    flow: AuthFlow,
    *,
    existing: Mapping[str, SecretRef],
) -> dict[str, SecretRef]:
    references: dict[str, SecretRef] = {}
    if flow.static_header is not None:
        _reserve_secret_alias(
            references,
            existing,
            _STATIC_HEADER_REFERENCE_ALIAS,
            _secret_ref(flow.static_header.value),
        )
    if flow.totp is not None:
        _reserve_secret_alias(
            references,
            existing,
            _TOTP_REFERENCE_ALIAS,
            _secret_ref(flow.totp.secret),
        )
    return references


def _reserve_secret_alias(
    target: dict[str, SecretRef],
    existing: Mapping[str, SecretRef],
    name: str,
    reference: SecretRef,
) -> None:
    collision = existing.get(name)
    if collision is not None and collision != reference:
        raise ConfiguredAuthenticationError(
            f"configured authentication reserves secret alias {name!r}"
        )
    target[name] = reference


def _secret_ref(reference: SecretReference) -> SecretRef:
    return SecretRef(provider=reference.provider, key=reference.key)


def _login_callback(
    flow: AuthFlow,
    *,
    interactive_options: InteractiveAuthOptions | None = None,
) -> Callable[[ProbeSession, IdentitySecrets], bool | None] | None:
    redactor = interactive_options.redactor if interactive_options is not None else None
    if flow.kind == "form":
        if flow.form_encoding == "json":
            return _json_login(flow, redactor=redactor)
        return _form_login(flow)
    if flow.kind == "json_login":
        return _json_login(flow, redactor=redactor)
    if flow.kind == "bearer":
        if flow.refresh_endpoint is not None:
            return _refreshable_bearer_login(flow, redactor=redactor)
        if "token" not in flow.secret_refs:
            raise ConfiguredAuthenticationError("bearer authentication requires secret_refs.token")
        return _bearer_login(flow)
    if flow.kind == "oauth2_client_credentials" or (
        flow.kind == "oauth2_oidc" and flow.grant_type == "client_credentials"
    ):
        return _oauth2_client_credentials_login(flow, redactor=redactor)
    if flow.kind == "static_header":
        if flow.static_header is None:
            raise ConfiguredAuthenticationError(
                "static-header authentication is missing its header configuration"
            )
        return _static_header_login(flow.static_header.name)
    if flow.kind == "oauth2_oidc":
        return make_oauth2_oidc_login(
            flow,
            options=interactive_options,
            totp_generator=_totp,
        )
    if flow.kind == "saml":
        return make_saml_login(
            flow,
            options=interactive_options,
            totp_generator=_totp,
        )
    if flow.kind == "browser":
        return make_browser_login(
            flow,
            options=interactive_options,
            totp_generator=_totp,
        )
    if flow.kind == "operator_checkpoint":
        return make_operator_checkpoint_login(
            flow,
            options=interactive_options,
        )
    raise UnsupportedConfiguredAuthFlowError(f"unsupported configured auth flow: {flow.kind}")


def _apply_token_header(
    session: ProbeSession,
    token: str,
    *,
    header_name: str = "Authorization",
    prefix: str = "Bearer",
) -> None:
    session.default_headers[header_name] = f"{prefix} {token}" if prefix else token


def _bearer_login(
    flow: AuthFlow,
) -> Callable[[ProbeSession, IdentitySecrets], None]:
    def login(session: ProbeSession, secrets: IdentitySecrets) -> None:
        _require_secure_auth_url(session.target_url)
        token = secrets.require("token").reveal()
        _apply_token_header(
            session,
            token,
            header_name=flow.token_header_name,
            prefix=flow.token_prefix,
        )

    return login


def _refreshable_bearer_login(
    flow: AuthFlow,
    *,
    redactor: AuthArtifactRedactor | None = None,
) -> Callable[[ProbeSession, IdentitySecrets], bool]:
    refresh_endpoint = flow.refresh_endpoint
    if refresh_endpoint is None:
        raise ConfiguredAuthenticationError("refreshable bearer flow requires refresh_endpoint")
    if refresh_endpoint.scope != "target":
        raise UnsupportedConfiguredAuthFlowError(
            "token refresh through an auth dependency requires a browser adapter"
        )

    lock = threading.Lock()
    state: dict[str, str | bool | None] = {
        "initialized": False,
        "refresh_token": None,
    }

    def login(session: ProbeSession, secrets: IdentitySecrets) -> bool:
        _require_secure_auth_url(session.target_url)
        _require_secure_auth_url(refresh_endpoint.url)
        with lock:
            initial_call = not bool(state["initialized"])
            if initial_call and "token" in secrets:
                initial_token = secrets.require("token").reveal()
                if not jwt_token_is_expired(initial_token):
                    state["initialized"] = True
                    if "refresh_token" in secrets:
                        state["refresh_token"] = secrets.require("refresh_token").reveal()
                    _apply_token_header(
                        session,
                        initial_token,
                        header_name=flow.token_header_name,
                        prefix=flow.token_prefix,
                    )
                    return True
            current_refresh = state["refresh_token"]
            if not isinstance(current_refresh, str) or not current_refresh:
                if "refresh_token" not in secrets:
                    return False
                current_refresh = secrets.require("refresh_token").reveal()

        if not session.in_scope(refresh_endpoint.url):
            raise ConfiguredAuthenticationError(
                "configured refresh endpoint is outside the target scope"
            )
        payload: dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": current_refresh,
        }
        if "client_id" in secrets:
            payload["client_id"] = secrets.require("client_id").reveal()
        if "client_secret" in secrets:
            payload["client_secret"] = secrets.require("client_secret").reveal()
        if flow.oauth2_scope:
            payload["scope"] = flow.oauth2_scope

        response = _submit_token_request(
            session,
            refresh_endpoint.url,
            payload,
            use_json=(flow.form_encoding == "json"),
        )
        if response.status is None or response.status >= _HTTP_ERROR_MIN:
            return False
        token_path = flow.token_json_path or "access_token"
        access_token = _extract_json_path(response.body, token_path)
        if not access_token:
            return False
        refresh_path = flow.refresh_token_json_path or "refresh_token"
        rotated_refresh = _extract_json_path(response.body, refresh_path)
        with lock:
            state["initialized"] = True
            if rotated_refresh:
                state["refresh_token"] = rotated_refresh
            else:
                state["refresh_token"] = current_refresh
        _apply_token_header(
            session,
            access_token,
            header_name=flow.token_header_name,
            prefix=flow.token_prefix,
        )
        _register_secret_in_redactor(redactor, access_token)
        _register_secret_in_redactor(redactor, rotated_refresh)
        return True

    return login


def _oauth2_client_credentials_login(
    flow: AuthFlow,
    *,
    redactor: AuthArtifactRedactor | None = None,
) -> Callable[[ProbeSession, IdentitySecrets], bool]:
    endpoint = flow.endpoint
    if endpoint is None:
        raise ConfiguredAuthenticationError(
            "oauth2_client_credentials authentication requires an endpoint"
        )
    if endpoint.scope != "target":
        raise UnsupportedConfiguredAuthFlowError(
            "oauth2_client_credentials through an auth dependency requires a browser adapter"
        )

    def login(session: ProbeSession, secrets: IdentitySecrets) -> bool:
        _require_secure_auth_url(endpoint.url)
        if not session.in_scope(endpoint.url):
            raise ConfiguredAuthenticationError(
                "configured OAuth2 token endpoint is outside the target scope"
            )
        payload: dict[str, str] = {
            "grant_type": "client_credentials",
            "client_id": secrets.require("client_id").reveal(),
            "client_secret": secrets.require("client_secret").reveal(),
        }
        if flow.oauth2_scope:
            payload["scope"] = flow.oauth2_scope
        response = _submit_token_request(
            session,
            endpoint.url,
            payload,
            use_json=(flow.form_encoding == "json"),
        )
        if response.status is None or response.status >= _HTTP_ERROR_MIN:
            return False
        token_path = flow.token_json_path or "access_token"
        access_token = _extract_json_path(response.body, token_path)
        if not access_token:
            return False
        _apply_token_header(
            session,
            access_token,
            header_name=flow.token_header_name,
            prefix=flow.token_prefix,
        )
        _register_secret_in_redactor(redactor, access_token)
        return True

    return login


def _static_header_login(
    header_name: str,
) -> Callable[[ProbeSession, IdentitySecrets], None]:
    def login(session: ProbeSession, secrets: IdentitySecrets) -> None:
        _require_secure_auth_url(session.target_url)
        session.default_headers[header_name] = secrets.require(
            _STATIC_HEADER_REFERENCE_ALIAS
        ).reveal()

    return login


def _json_login(
    flow: AuthFlow,
    *,
    redactor: AuthArtifactRedactor | None = None,
) -> Callable[[ProbeSession, IdentitySecrets], bool]:
    endpoint = flow.endpoint
    if endpoint is None:
        raise ConfiguredAuthenticationError("json login authentication requires an endpoint")
    if endpoint.scope != "target":
        raise UnsupportedConfiguredAuthFlowError(
            "json login through an auth dependency requires a browser adapter"
        )
    if flow.refresh_endpoint is not None and flow.refresh_endpoint.scope != "target":
        raise UnsupportedConfiguredAuthFlowError(
            "token refresh through an auth dependency requires a browser adapter"
        )
    if (
        flow.totp is not None
        and flow.totp.mfa_endpoint is not None
        and flow.totp.mfa_endpoint.scope != "target"
    ):
        raise UnsupportedConfiguredAuthFlowError(
            "MFA through an auth dependency requires a browser adapter"
        )

    lock = threading.Lock()
    state: dict[str, str | None] = {"refresh_token": None}

    def login(session: ProbeSession, secrets: IdentitySecrets) -> bool:
        _require_secure_auth_url(endpoint.url)
        if not session.in_scope(endpoint.url):
            raise ConfiguredAuthenticationError(
                "configured json login endpoint is outside the target scope"
            )

        # On relogin, try refresh_endpoint first if we hold a rotated refresh token.
        with lock:
            stored_refresh = state["refresh_token"]
        if stored_refresh and flow.refresh_endpoint is not None:
            _require_secure_auth_url(flow.refresh_endpoint.url)
            if session.in_scope(flow.refresh_endpoint.url):
                refresh_resp = _submit_token_request(
                    session,
                    flow.refresh_endpoint.url,
                    {
                        "grant_type": "refresh_token",
                        "refresh_token": stored_refresh,
                    },
                    use_json=True,
                )
                if refresh_resp.status is not None and refresh_resp.status < _HTTP_ERROR_MIN:
                    token_path = flow.token_json_path or "access_token"
                    refreshed_token = _extract_json_path(refresh_resp.body, token_path)
                    if refreshed_token:
                        _apply_token_header(
                            session,
                            refreshed_token,
                            header_name=flow.token_header_name,
                            prefix=flow.token_prefix,
                        )
                        _register_secret_in_redactor(redactor, refreshed_token)
                        if flow.refresh_token_json_path:
                            rotated = _extract_json_path(
                                refresh_resp.body,
                                flow.refresh_token_json_path,
                            )
                            if rotated:
                                with lock:
                                    state["refresh_token"] = rotated
                                _register_secret_in_redactor(redactor, rotated)
                        return True

        payload: dict[str, str] = {}
        for name in secrets.keys():
            if name not in {
                _STATIC_HEADER_REFERENCE_ALIAS,
                _TOTP_REFERENCE_ALIAS,
            }:
                payload[name] = secrets.require(name).reveal()

        two_step_mfa = flow.totp is not None and flow.totp.mfa_endpoint is not None
        if flow.totp is not None and not two_step_mfa:
            payload[flow.totp.field_name] = _totp(
                secrets.require(_TOTP_REFERENCE_ALIAS).reveal(),
                flow.totp,
            )

        response = _submit_json_login(
            session,
            endpoint.url,
            payload,
            configured_endpoint=endpoint.url,
        )
        if response.status is None or response.status >= _HTTP_ERROR_MIN:
            return False

        final_response = response
        if two_step_mfa and flow.totp is not None and flow.totp.mfa_endpoint is not None:
            mfa_url = flow.totp.mfa_endpoint.url
            _require_secure_auth_url(mfa_url)
            if not session.in_scope(mfa_url):
                raise ConfiguredAuthenticationError(
                    "configured MFA endpoint is outside the target scope"
                )
            mfa_payload: dict[str, str] = {
                flow.totp.field_name: _totp(
                    secrets.require(_TOTP_REFERENCE_ALIAS).reveal(),
                    flow.totp,
                )
            }
            step1_json = _parse_json_object(response.body)
            if step1_json is not None:
                for challenge_key in _MFA_CHALLENGE_TOKEN_KEYS:
                    value = step1_json.get(challenge_key)
                    if isinstance(value, str) and value:
                        mfa_payload[challenge_key] = value
                        break
            final_response = _submit_json_login(
                session,
                mfa_url,
                mfa_payload,
                configured_endpoint=mfa_url,
            )
            if final_response.status is None or final_response.status >= _HTTP_ERROR_MIN:
                return False

        if flow.token_json_path is not None:
            token = _extract_json_path(final_response.body, flow.token_json_path)
            if not token:
                return False
            _apply_token_header(
                session,
                token,
                header_name=flow.token_header_name,
                prefix=flow.token_prefix,
            )
            _register_secret_in_redactor(redactor, token)
        if flow.refresh_token_json_path is not None:
            refresh_token = _extract_json_path(
                final_response.body,
                flow.refresh_token_json_path,
            )
            if refresh_token:
                with lock:
                    state["refresh_token"] = refresh_token
                _register_secret_in_redactor(redactor, refresh_token)
        return True

    return login


def _form_login(
    flow: AuthFlow,
) -> Callable[[ProbeSession, IdentitySecrets], bool]:
    endpoint = flow.endpoint
    if endpoint is None:
        raise ConfiguredAuthenticationError("form authentication requires an endpoint")
    if endpoint.scope != "target":
        raise UnsupportedConfiguredAuthFlowError(
            "form authentication through an auth dependency requires a browser adapter"
        )
    if (
        flow.totp is not None
        and flow.totp.mfa_endpoint is not None
        and flow.totp.mfa_endpoint.scope != "target"
    ):
        raise UnsupportedConfiguredAuthFlowError(
            "MFA through an auth dependency requires a browser adapter"
        )

    def login(session: ProbeSession, secrets: IdentitySecrets) -> bool:
        _require_secure_auth_url(endpoint.url)
        page = session.get(endpoint.url)
        if page.status is None or page.status >= _HTTP_ERROR_MIN:
            return False
        form = _select_login_form(
            base_url=page.final_url or endpoint.url,
            body=page.body,
            secret_names=secrets.keys(),
        )
        fields = dict(form.hidden_fields) if form is not None else {}
        secret_names = secrets.keys()
        for name in secret_names:
            if name not in {
                _STATIC_HEADER_REFERENCE_ALIAS,
                _TOTP_REFERENCE_ALIAS,
            }:
                fields[name] = secrets.require(name).reveal()

        explicit_mfa_endpoint = flow.totp.mfa_endpoint if flow.totp is not None else None
        inferred_two_step_mfa = (
            flow.totp is not None
            and explicit_mfa_endpoint is None
            and form is not None
            and bool(form.input_names)
            and not _form_has_totp_input(form, flow.totp.field_name)
        )
        if flow.totp is not None and explicit_mfa_endpoint is None and not inferred_two_step_mfa:
            fields[flow.totp.field_name] = _totp(
                secrets.require(_TOTP_REFERENCE_ALIAS).reveal(),
                flow.totp,
            )
        action = endpoint.url if form is None else form.action
        if form is not None and form.method != "POST":
            raise ConfiguredAuthenticationError("configured form login resolved to a non-POST form")
        if not session.in_scope(action):
            raise ConfiguredAuthenticationError(
                "configured form login action is outside the target scope"
            )
        response = _submit_login(session, action, fields, configured_endpoint=endpoint.url)
        if response.status is None or response.status >= _HTTP_ERROR_MIN:
            return False

        final_response = response
        if flow.totp is not None and (explicit_mfa_endpoint is not None or inferred_two_step_mfa):
            mfa_response = _submit_two_step_form_mfa(
                session,
                step1_response=response,
                totp_config=flow.totp,
                totp_secret=secrets.require(_TOTP_REFERENCE_ALIAS).reveal(),
                configured_mfa_url=(
                    explicit_mfa_endpoint.url if explicit_mfa_endpoint is not None else None
                ),
            )
            if mfa_response is None:
                return False
            final_response = mfa_response

        if flow.token_json_path is not None:
            token = _extract_json_path(final_response.body, flow.token_json_path)
            if not token:
                return False
            _apply_token_header(
                session,
                token,
                header_name=flow.token_header_name,
                prefix=flow.token_prefix,
            )
        return final_response.status is not None and final_response.status < _HTTP_ERROR_MIN

    return login


def _form_has_totp_input(form: _ParsedForm, field_name: str) -> bool:
    lowered_inputs = {name.casefold() for name in form.input_names}
    if field_name.casefold() in lowered_inputs:
        return True
    return bool(lowered_inputs & _MFA_INPUT_NAMES)


def _submit_two_step_form_mfa(
    session: ProbeSession,
    *,
    step1_response: ProbeResponse,
    totp_config: TotpConfig,
    totp_secret: str,
    configured_mfa_url: str | None,
) -> ProbeResponse | None:
    mfa_page: ProbeResponse
    if configured_mfa_url is not None:
        _require_secure_auth_url(configured_mfa_url)
        if not session.in_scope(configured_mfa_url):
            raise ConfiguredAuthenticationError(
                "configured MFA endpoint is outside the target scope"
            )
        mfa_page = session.get(configured_mfa_url)
        base_url = mfa_page.final_url or configured_mfa_url
    else:
        location = next(
            (
                str(v)
                for k, v in step1_response.headers.items()
                if str(k).casefold() == "location"
            ),
            "",
        )
        if (
            step1_response.status is not None
            and _HTTP_REDIRECT_MIN <= step1_response.status < _HTTP_ERROR_MIN
            and location
        ):
            next_url = urljoin(step1_response.final_url or step1_response.url, location)
            _require_secure_auth_url(next_url)
            if not session.in_scope(next_url):
                raise ConfiguredAuthenticationError(
                    "MFA redirect target is outside the target scope"
                )
            mfa_page = session.get(next_url)
            base_url = mfa_page.final_url or next_url
        else:
            mfa_page = step1_response
            base_url = step1_response.final_url or step1_response.url

    if mfa_page.status is None or mfa_page.status >= _HTTP_ERROR_MIN:
        return None

    mfa_form = _select_mfa_form(
        base_url=base_url,
        body=mfa_page.body,
        field_name=totp_config.field_name,
    )
    if mfa_form is None and configured_mfa_url is None:
        # Step 1 already completed without presenting an MFA challenge form.
        return step1_response

    if mfa_form is not None and mfa_form.method != "POST":
        raise ConfiguredAuthenticationError("configured MFA form resolved to a non-POST form")
    mfa_fields = dict(mfa_form.hidden_fields) if mfa_form is not None else {}
    field_key = totp_config.field_name
    if mfa_form is not None and field_key not in mfa_form.input_names:
        matched_input = next(
            (
                name
                for name in mfa_form.input_names
                if name.casefold() in _MFA_INPUT_NAMES or name.casefold() == field_key.casefold()
            ),
            field_key,
        )
        field_key = matched_input
    mfa_fields[field_key] = _totp(totp_secret, totp_config)
    mfa_action = (
        mfa_form.action
        if mfa_form is not None
        else (configured_mfa_url or base_url)
    )
    _require_secure_auth_url(mfa_action)
    if not session.in_scope(mfa_action):
        raise ConfiguredAuthenticationError("configured MFA form action is outside the target scope")
    response = _submit_login(
        session,
        mfa_action,
        mfa_fields,
        configured_endpoint=configured_mfa_url,
    )
    if response.status is None or response.status >= _HTTP_ERROR_MIN:
        return None
    return response


def _submit_login(
    session: ProbeSession,
    action: str,
    fields: dict[str, str],
    *,
    configured_endpoint: str | None,
) -> ProbeResponse:
    if not getattr(session, "no_destructive_actions", False):
        return session.post_form(action, fields)
    if configured_endpoint is None or canonicalize_login_url(action) != canonicalize_login_url(
        configured_endpoint
    ):
        raise ConfiguredAuthenticationError(
            "no_destructive_actions requires the configured form submission endpoint"
        )
    encoded = urlencode(fields).encode("utf-8")
    with grant_pending_configured_login(configured_endpoint, encoded):
        return session.post_form(action, fields)


def _submit_json_login(
    session: ProbeSession,
    action: str,
    payload: Mapping[str, object],
    *,
    configured_endpoint: str,
) -> ProbeResponse:
    encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if not getattr(session, "no_destructive_actions", False):
        return session.request("POST", action, data=encoded, headers=headers)
    if canonicalize_login_url(action) != canonicalize_login_url(configured_endpoint):
        raise ConfiguredAuthenticationError(
            "no_destructive_actions requires the configured json login endpoint"
        )
    with grant_pending_configured_login(configured_endpoint, encoded):
        return session.request("POST", action, data=encoded, headers=headers)


def _submit_token_request(
    session: ProbeSession,
    endpoint_url: str,
    payload: dict[str, str],
    *,
    use_json: bool,
) -> ProbeResponse:
    if use_json:
        return _submit_json_login(
            session,
            endpoint_url,
            payload,
            configured_endpoint=endpoint_url,
        )
    return _submit_login(
        session,
        endpoint_url,
        payload,
        configured_endpoint=endpoint_url,
    )


def _parse_json_object(body: str) -> dict[str, object] | None:
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _extract_json_path(body: str, path: str) -> str | None:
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


def _session_token_value(
    session: ProbeSession,
    *,
    header_name: str,
    prefix: str,
) -> str | None:
    for name, value in session.default_headers.items():
        if str(name).casefold() == header_name.casefold():
            text = str(value).strip()
            if prefix:
                expected_prefix = f"{prefix} ".casefold()
                if text.casefold().startswith(expected_prefix):
                    return text[len(prefix) + 1 :].strip()
                return None
            return text
    return None


def _health_callback(
    health: AuthHealthCheck,
    *,
    flow: AuthFlow | None = None,
) -> Callable[[ProbeSession], SessionHealth]:
    if health.endpoint.scope != "target":
        raise UnsupportedConfiguredAuthFlowError(
            "authentication health checks must run against the target scope"
        )
    if flow is not None and flow.kind == "static_header" and flow.static_header is not None:
        header_name = flow.static_header.name
        prefix = ""
    else:
        header_name = flow.token_header_name if flow is not None else "Authorization"
        prefix = flow.token_prefix if flow is not None else "Bearer"

    def check(session: ProbeSession) -> SessionHealth:
        token = _session_token_value(session, header_name=header_name, prefix=prefix)
        if token and jwt_token_is_expired(token):
            return SessionHealth.EXPIRED
        _require_secure_auth_url(health.endpoint.url)
        response = _health_request(session, health)
        if response.error or response.status not in health.success_statuses:
            return SessionHealth.EXPIRED
        if (
            health.authenticated_marker is not None
            and health.authenticated_marker not in response.body
        ):
            return SessionHealth.EXPIRED
        if (
            health.unauthenticated_marker is not None
            and health.unauthenticated_marker in response.body
        ):
            return SessionHealth.EXPIRED
        return SessionHealth.HEALTHY

    return check


def _require_secure_auth_url(url: str) -> None:
    if url.lower().startswith("http://") and not is_local_url(url):
        raise ConfiguredAuthenticationError(
            "configured authentication requires HTTPS for non-local endpoints"
        )


def _health_request(session: ProbeSession, health: AuthHealthCheck) -> ProbeResponse:
    url = health.endpoint.url
    response = session.request(health.method, url)
    if not health.follow_redirects:
        return response
    for _ in range(_MAX_AUTH_REDIRECTS):
        if response.status is None or not _HTTP_REDIRECT_MIN <= response.status < _HTTP_ERROR_MIN:
            return response
        location = response.headers.get("location")
        if not location:
            return response
        next_url = urljoin(response.final_url or url, location)
        if not session.in_scope(next_url):
            return response
        url = next_url
        response = session.request(health.method, url)
    return response


@dataclass(frozen=True, slots=True)
class _ParsedForm:
    action: str
    method: str
    hidden_fields: Mapping[str, str]
    input_names: frozenset[str]


class _LoginFormParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.forms: list[_ParsedForm] = []
        self._action = ""
        self._method = ""
        self._hidden: dict[str, str] | None = None
        self._input_names: set[str] | None = None

    def handle_starttag(
        self,
        tag: str,
        attrs: Sequence[tuple[str, str | None]],
    ) -> None:
        attributes = {name.casefold(): value or "" for name, value in attrs}
        if tag.casefold() == "form":
            self._action = urljoin(self.base_url, attributes.get("action") or self.base_url)
            self._method = (attributes.get("method") or "GET").upper()
            self._hidden = {}
            self._input_names = set()
            return
        if tag.casefold() != "input" or self._hidden is None or self._input_names is None:
            return
        name = attributes.get("name", "").strip()
        if not name:
            return
        self._input_names.add(name)
        if attributes.get("type", "text").casefold() == "hidden":
            self._hidden[name] = attributes.get("value", "")

    def handle_endtag(self, tag: str) -> None:
        if tag.casefold() != "form" or self._hidden is None or self._input_names is None:
            return
        self.forms.append(
            _ParsedForm(
                action=self._action,
                method=self._method,
                hidden_fields=dict(self._hidden),
                input_names=frozenset(self._input_names),
            )
        )
        self._hidden = None
        self._input_names = None


def _select_login_form(
    *,
    base_url: str,
    body: str,
    secret_names: Sequence[str],
) -> _ParsedForm | None:
    parser = _LoginFormParser(base_url)
    parser.feed(body)
    if not parser.forms:
        return None
    credential_names = set(secret_names) - {
        _STATIC_HEADER_REFERENCE_ALIAS,
        _TOTP_REFERENCE_ALIAS,
    }
    return max(
        parser.forms,
        key=lambda form: (
            form.method == "POST",
            len(credential_names & form.input_names),
            "password" in form.input_names,
        ),
    )


def _select_mfa_form(
    *,
    base_url: str,
    body: str,
    field_name: str,
) -> _ParsedForm | None:
    parser = _LoginFormParser(base_url)
    parser.feed(body)
    if not parser.forms:
        return None
    target_names = _MFA_INPUT_NAMES | {field_name.casefold()}
    matching = [
        form
        for form in parser.forms
        if any(name.casefold() in target_names for name in form.input_names)
        and "password" not in {name.casefold() for name in form.input_names}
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


def _totp(secret: str, config: TotpConfig, *, at: float | None = None) -> str:
    normalized = "".join(secret.split()).upper()
    padding = "=" * ((8 - len(normalized) % 8) % 8)
    try:
        key = base64.b32decode(normalized + padding, casefold=True)
    except (binascii.Error, ValueError):
        raise ConfiguredAuthenticationError("configured TOTP secret is not valid base32") from None
    counter = int(time.time() if at is None else at) // config.period_seconds
    digest = hmac.new(
        key,
        struct.pack(">Q", counter),
        config.algorithm,
    ).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{code % (10**config.digits):0{config.digits}d}"


__all__ = [
    "ConfiguredAuthenticationError",
    "InteractiveAuthOptions",
    "UnsupportedConfiguredAuthFlowError",
    "assert_secure_configured_auth_transport",
    "identity_profile_from_config",
    "identity_profiles_from_config",
    "is_pending_configured_login",
]
