# ruff: noqa: BLE001, EM101, EM102, FBT001, PLR0913, SLF001, TRY003, TRY301
from __future__ import annotations

import base64
import json
import math
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Never, Self, SupportsIndex
from urllib.parse import urlsplit

from ravage.web_core.http_probe import ProbeResponse, ProbeSession

from .secrets import EnvironmentSecretResolver, SecretRef, SecretResolver, SecretValue

_IDENTITY_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_UNAUTHORIZED_STATUS = 401
_FORBIDDEN_STATUS = 403
_REDIRECT_STATUS_MIN = 300
_REDIRECT_STATUS_MAX = 400
_AUTOMATIC_REPLAY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
DEFAULT_HEALTH_CHECK_TTL_SECONDS = 30.0
_JWT_EXPIRY_LEEWAY_SECONDS = 30.0
_LOGIN_REDIRECT_MARKERS = (
    "/login",
    "/signin",
    "/sign-in",
    "/sign_in",
    "/log-in",
    "/log_in",
    "/sso",
    "/oauth",
    "/auth/login",
    "login.php",
    "login.jsp",
    "login.aspx",
)
_SESSION_EXPIRY_BODY_MARKERS = (
    "session expired",
    "session has expired",
    "session invalid",
    "invalid session",
    "token expired",
    "token has expired",
    "expired token",
    "invalid token",
    "jwt expired",
    "not authenticated",
    "unauthenticated",
    "authentication required",
    "login required",
    "sign in required",
    "please log in",
    "please sign in",
    "re-authenticate",
    "reauthenticate",
)
_SESSION_EXPIRY_BODY_INSPECT_CHARS = 8192


def _validated_health_ttl(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("health_check_ttl_seconds must be a finite non-negative number")
    ttl = float(value)
    if not math.isfinite(ttl) or ttl < 0.0:
        raise ValueError("health_check_ttl_seconds must be a finite non-negative number")
    return ttl


def _iter_header_items(headers: object) -> Iterable[tuple[str, str]]:
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            yield str(key), str(value)
        return
    if isinstance(headers, Iterable) and not isinstance(headers, (str, bytes)):
        for item in headers:
            if isinstance(item, tuple) and len(item) == 2:
                yield str(item[0]), str(item[1])


def _location_signals_login_redirect(headers: object) -> bool:
    location = next(
        (value for key, value in _iter_header_items(headers) if key.casefold() == "location"),
        "",
    )
    if not location:
        return False
    path = urlsplit(location).path.casefold()
    return any(marker in path for marker in _LOGIN_REDIRECT_MARKERS)


def response_signals_session_expiry(response: ProbeResponse) -> bool:
    """Return True when a response indicates auth rejection or a login redirect."""
    status = getattr(response, "status", None)
    if status == _UNAUTHORIZED_STATUS:
        return True
    headers = getattr(response, "headers", None) or ()
    if status == _FORBIDDEN_STATUS:
        if any(
            key.casefold() == "www-authenticate" and value.strip()
            for key, value in _iter_header_items(headers)
        ):
            return True
        if _location_signals_login_redirect(headers):
            return True
        body = getattr(response, "body", None)
        if isinstance(body, str) and body:
            sample = body[:_SESSION_EXPIRY_BODY_INSPECT_CHARS].casefold()
            if any(marker in sample for marker in _SESSION_EXPIRY_BODY_MARKERS):
                return True
        return False
    if status is not None and _REDIRECT_STATUS_MIN <= status < _REDIRECT_STATUS_MAX:
        return _location_signals_login_redirect(headers)
    return False


def jwt_token_is_expired(
    token: str,
    *,
    leeway_seconds: float = _JWT_EXPIRY_LEEWAY_SECONDS,
    now: float | None = None,
) -> bool:
    """Inspect a JWT's ``exp`` claim locally without verifying signature."""
    parts = token.strip().split(".")
    if len(parts) != 3 or not parts[1]:
        return False
    payload_segment = parts[1]
    padding = "=" * (-len(payload_segment) % 4)
    try:
        decoded = base64.urlsafe_b64decode(payload_segment + padding)
        payload = json.loads(decoded.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    if not isinstance(payload, dict):
        return False
    exp = payload.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        return False
    current_time = time.time() if now is None else now
    return (current_time + leeway_seconds) >= float(exp)


def _session_bearer_jwt_expired(
    session: ProbeSession,
    *,
    token_header_name: str = "Authorization",
    token_prefix: str = "Bearer",
) -> bool:
    default_headers = getattr(session, "default_headers", None)
    if not isinstance(default_headers, Mapping):
        return False
    target_header = token_header_name.strip().casefold() or "authorization"
    normalized_prefix = token_prefix.strip()
    for name, value in default_headers.items():
        if str(name).casefold() != target_header:
            continue
        text = str(value).strip()
        if not text:
            continue
        if normalized_prefix:
            expected_prefix = f"{normalized_prefix} ".casefold()
            if not text.casefold().startswith(expected_prefix):
                continue
            token = text[len(normalized_prefix) + 1 :].strip()
        else:
            token = text
        if token and jwt_token_is_expired(token):
            return True
    return False


class SessionError(RuntimeError):
    """Base error for managed authentication sessions."""


class UnknownIdentityError(SessionError):
    """The requested identity was not registered with the manager."""


class SessionManagerClosedError(SessionError):
    """The manager no longer accepts session operations."""


class AuthenticationError(SessionError):
    """An identity could not establish an authenticated session."""


class HealthCheckError(SessionError):
    """An identity health callback failed without exposing its raw exception."""


class SessionHealth(StrEnum):
    HEALTHY = "healthy"
    EXPIRED = "expired"


class SessionLifecycle(StrEnum):
    NEW = "new"
    AUTHENTICATING = "authenticating"
    READY = "ready"
    INVALIDATED = "invalidated"
    FAILED = "failed"
    CLOSED = "closed"


@dataclass(frozen=True, slots=True)
class SessionRequestPolicy:
    """
    Conservative unauthorized-session recovery for managed HTTP requests.

    Replay is deliberately limited to HTTP read operations. Even methods that
    are nominally idempotent can trigger unsafe application behavior, so PUT,
    DELETE, POST, and PATCH are never automatically replayed.
    """

    auto_relogin_on_unauthorized: bool = True

    def permits_replay(self, method: str, status: int | None) -> bool:
        return (
            self.auto_relogin_on_unauthorized
            and status == _UNAUTHORIZED_STATUS
            and method.upper() in _AUTOMATIC_REPLAY_METHODS
        )


class IdentitySecrets:
    """A redacted, identity-scoped view over declared secret references."""

    __slots__ = ("__identity", "__references", "__resolver")

    def __init__(
        self,
        identity: str,
        references: Mapping[str, SecretRef],
        resolver: SecretResolver,
    ) -> None:
        self.__identity = identity
        self.__references = references
        self.__resolver = resolver

    @property
    def identity(self) -> str:
        return self.__identity

    def require(self, name: str) -> SecretValue:
        try:
            reference = self.__references[name]
        except KeyError:
            raise KeyError(f"identity {self.__identity!r} has no secret named {name!r}") from None
        return self.__resolver.resolve(reference)

    def __getitem__(self, name: str) -> SecretValue:
        return self.require(name)

    def __contains__(self, name: object) -> bool:
        return name in self.__references

    def keys(self) -> tuple[str, ...]:
        return tuple(self.__references)

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(identity={self.__identity!r}, "
            f"names={self.keys()!r}, values=[REDACTED])"
        )

    def __reduce__(self) -> Never:
        raise TypeError("identity secrets cannot be serialized")

    def __reduce_ex__(self, protocol: SupportsIndex) -> Never:
        del protocol
        raise TypeError("identity secrets cannot be serialized")


type LoginCallback = Callable[[ProbeSession, IdentitySecrets], bool | None]
type HealthCheckCallback = Callable[[ProbeSession], bool | SessionHealth]


@dataclass(frozen=True, slots=True)
class IdentityProfile:
    """Authentication lifecycle hooks for one isolated logical identity."""

    name: str
    login: LoginCallback | None = field(default=None, repr=False, compare=False)
    health_check: HealthCheckCallback | None = field(
        default=None,
        repr=False,
        compare=False,
    )
    secrets: Mapping[str, SecretRef] = field(default_factory=dict)
    health_check_ttl_seconds: float | None = None
    token_header_name: str = "Authorization"
    token_prefix: str = "Bearer"

    def __post_init__(self) -> None:
        if not _IDENTITY_NAME.fullmatch(self.name):
            raise ValueError(
                "identity name must begin with a letter and contain only "
                "letters, numbers, dots, dashes, or underscores"
            )
        copied: dict[str, SecretRef] = {}
        for name, reference in self.secrets.items():
            if not isinstance(name, str) or not _IDENTITY_NAME.fullmatch(name):
                raise ValueError("secret alias must be a simple non-empty name")
            if not isinstance(reference, SecretRef):
                raise TypeError("identity secrets must contain SecretRef values")
            copied[name] = reference
        object.__setattr__(self, "secrets", MappingProxyType(copied))
        if self.health_check_ttl_seconds is not None:
            object.__setattr__(
                self,
                "health_check_ttl_seconds",
                _validated_health_ttl(self.health_check_ttl_seconds),
            )

    @property
    def requires_login(self) -> bool:
        return self.login is not None

    def to_public_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "requires_login": self.requires_login,
            "has_health_check": self.health_check is not None,
            "secrets": {
                name: reference.to_public_dict() for name, reference in self.secrets.items()
            },
        }


class SessionHandle:
    """A generation-bound reference to one identity's current HTTP session."""

    __slots__ = ("__generation", "__identity", "__manager_token", "__session")

    def __init__(
        self,
        *,
        identity: str,
        generation: int,
        session: ProbeSession,
        manager_token: object,
    ) -> None:
        self.__identity = identity
        self.__generation = generation
        self.__session = session
        self.__manager_token = manager_token

    @property
    def identity(self) -> str:
        return self.__identity

    @property
    def generation(self) -> int:
        return self.__generation

    @property
    def session(self) -> ProbeSession:
        return self.__session

    def __repr__(self) -> str:
        return f"{type(self).__name__}(identity={self.identity!r}, generation={self.generation})"

    def __reduce__(self) -> Never:
        raise TypeError("session handles cannot be serialized")

    def __reduce_ex__(self, protocol: SupportsIndex) -> Never:
        del protocol
        raise TypeError("session handles cannot be serialized")

    def _belongs_to(self, manager_token: object) -> bool:
        return self.__manager_token is manager_token


@dataclass(frozen=True, slots=True)
class SessionSnapshot:
    identity: str
    lifecycle: SessionLifecycle
    generation: int
    has_session: bool
    last_failure: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "identity": self.identity,
            "lifecycle": self.lifecycle.value,
            "generation": self.generation,
            "has_session": self.has_session,
            "last_failure": self.last_failure,
        }


@dataclass(slots=True)
class _IdentitySlot:
    profile: IdentityProfile
    lock: threading.RLock = field(default_factory=threading.RLock)
    session: ProbeSession | None = None
    generation: int = 0
    lifecycle: SessionLifecycle = SessionLifecycle.NEW
    last_failure: str = ""
    last_health_check_at: float | None = None


class SessionManager:
    """
    Own isolated, refreshable ``ProbeSession`` instances per identity.

    Lifecycle work is synchronized independently for each identity. A refresh
    accepts the caller's generation-bound handle, so concurrent refreshes of the
    same expired generation collapse into one login operation.
    """

    __slots__ = (
        "__base_session",
        "__clock",
        "__closed",
        "__health_check_ttl_seconds",
        "__manager_lock",
        "__manager_token",
        "__resolver",
        "__slots_by_name",
    )

    def __init__(
        self,
        base_session: ProbeSession,
        profiles: Iterable[IdentityProfile],
        *,
        secret_resolver: SecretResolver | None = None,
        health_check_ttl_seconds: float = 0.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        slots: dict[str, _IdentitySlot] = {}
        for profile in profiles:
            if not isinstance(profile, IdentityProfile):
                raise TypeError("profiles must contain IdentityProfile values")
            if profile.name in slots:
                raise ValueError(f"duplicate identity profile: {profile.name}")
            slots[profile.name] = _IdentitySlot(profile=profile)
        if not slots:
            raise ValueError("at least one identity profile is required")
        self.__base_session = base_session
        self.__resolver = secret_resolver or EnvironmentSecretResolver()
        self.__health_check_ttl_seconds = _validated_health_ttl(health_check_ttl_seconds)
        self.__clock = clock
        self.__slots_by_name = slots
        self.__manager_token = object()
        self.__manager_lock = threading.Lock()
        self.__closed = False

    @property
    def identities(self) -> tuple[str, ...]:
        return tuple(self.__slots_by_name)

    @property
    def health_check_ttl_seconds(self) -> float:
        return self.__health_check_ttl_seconds

    def acquire(self, identity: str, *, verify: bool = False) -> SessionHandle:
        slot = self._slot(identity)
        with slot.lock:
            self._require_open()
            if slot.session is None or slot.lifecycle is not SessionLifecycle.READY:
                return self._login_locked(slot)
            if (
                verify
                and slot.profile.health_check is not None
                and not self._is_healthy_locked(slot, slot.session)
            ):
                return self._login_locked(slot)
            return self._handle_locked(slot)

    def request(
        self,
        identity: str,
        method: str,
        url: str,
        *,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
        policy: SessionRequestPolicy | None = None,
        timeout_seconds: float | None = None,
    ) -> ProbeResponse:
        """
        Execute an identity-scoped request with bounded 401 recovery.

        A read request may establish one fresh generation and be replayed once.
        State-changing requests are never replayed; their 401 response is
        returned after invalidating the expired generation.
        """
        request_policy = policy or SessionRequestPolicy()
        slot = self._slot(identity)
        # ProbeSession owns a mutable CookieJar. Holding the identity lifecycle
        # lock across request + recovery prevents cookie/token rotation and
        # generation changes from racing within one logical identity.
        with slot.lock:
            self._require_open()
            handle = self.acquire(identity)
            response = handle.session.request(
                method,
                url,
                data=data,
                headers=headers,
                timeout_seconds=timeout_seconds,
            )
            if response.status != _UNAUTHORIZED_STATUS:
                if response_signals_session_expiry(response):
                    slot.last_health_check_at = None
                return response
            if not request_policy.permits_replay(method, response.status):
                self.invalidate(handle)
                return response
            refreshed = self.relogin(handle)
            retried = refreshed.session.request(
                method,
                url,
                data=data,
                headers=headers,
                timeout_seconds=timeout_seconds,
            )
            if retried.status == _UNAUTHORIZED_STATUS:
                self.invalidate(refreshed)
            elif response_signals_session_expiry(retried):
                slot.last_health_check_at = None
            return retried

    def ensure_healthy(
        self,
        handle: SessionHandle,
        *,
        force: bool = False,
    ) -> SessionHandle:
        slot = self._slot_for_handle(handle)
        with slot.lock:
            self._require_open()
            if not self._matches_locked(slot, handle):
                if slot.session is None or slot.lifecycle is not SessionLifecycle.READY:
                    return self._login_locked(slot)
                return self._handle_locked(slot)
            if slot.profile.health_check is None:
                return self._handle_locked(slot)
            if not force and self._health_cache_fresh_locked(slot, handle.session):
                return self._handle_locked(slot)
            if self._is_healthy_locked(slot, handle.session):
                return self._handle_locked(slot)
            return self._login_locked(slot)

    def invalidate_health_cache(self, handle: SessionHandle) -> bool:
        """Force the next ``ensure_healthy`` call to run an active check."""
        slot = self._slot_for_handle(handle)
        with slot.lock:
            self._require_open()
            if not self._matches_locked(slot, handle):
                return False
            slot.last_health_check_at = None
            return True

    def relogin(self, handle: SessionHandle) -> SessionHandle:
        """Refresh once for the handle's generation, coalescing other callers."""
        slot = self._slot_for_handle(handle)
        with slot.lock:
            self._require_open()
            if not self._matches_locked(slot, handle):
                if slot.session is None or slot.lifecycle is not SessionLifecycle.READY:
                    return self._login_locked(slot)
                return self._handle_locked(slot)
            return self._login_locked(slot)

    def invalidate(self, handle: SessionHandle) -> bool:
        """Invalidate only if ``handle`` still names the current generation."""
        slot = self._slot_for_handle(handle)
        with slot.lock:
            self._require_open()
            if not self._matches_locked(slot, handle):
                return False
            self._retire_session(slot.session)
            slot.session = None
            slot.lifecycle = SessionLifecycle.INVALIDATED
            slot.last_failure = ""
            slot.last_health_check_at = None
            return True

    def is_current(self, handle: SessionHandle) -> bool:
        try:
            slot = self._slot_for_handle(handle)
        except SessionError:
            return False
        with slot.lock:
            return self._matches_locked(slot, handle)

    def snapshot(self, identity: str) -> SessionSnapshot:
        slot = self._known_slot(identity)
        with slot.lock:
            return SessionSnapshot(
                identity=identity,
                lifecycle=slot.lifecycle,
                generation=slot.generation,
                has_session=slot.session is not None,
                last_failure=slot.last_failure,
            )

    def configure_request_gate(
        self,
        gate: Callable[[str, str], object] | None,
    ) -> None:
        """Apply a physical-request gate to the base and every live identity."""
        with self.__manager_lock:
            if self.__closed:
                raise SessionManagerClosedError("session manager is closed")
        self.__base_session.configure_request_gate(gate)
        for slot in self.__slots_by_name.values():
            with slot.lock:
                if slot.session is not None:
                    slot.session.configure_request_gate(gate)

    def close(self) -> None:
        with self.__manager_lock:
            if self.__closed:
                return
            self.__closed = True
        for slot in self.__slots_by_name.values():
            with slot.lock:
                self._retire_session(slot.session)
                slot.session = None
                slot.lifecycle = SessionLifecycle.CLOSED
                slot.last_failure = ""
                slot.last_health_check_at = None

    def __enter__(self) -> Self:
        with self.__manager_lock:
            if self.__closed:
                raise SessionManagerClosedError("session manager is closed")
        return self

    def __exit__(self, *exc_info: object) -> None:
        del exc_info
        self.close()

    def __repr__(self) -> str:
        return f"{type(self).__name__}(identities={self.identities!r}, closed={self.__closed})"

    def __reduce__(self) -> Never:
        raise TypeError("session managers cannot be serialized")

    def __reduce_ex__(self, protocol: SupportsIndex) -> Never:
        del protocol
        raise TypeError("session managers cannot be serialized")

    def _slot(self, identity: str) -> _IdentitySlot:
        with self.__manager_lock:
            if self.__closed:
                raise SessionManagerClosedError("session manager is closed")
        return self._known_slot(identity)

    def _known_slot(self, identity: str) -> _IdentitySlot:
        try:
            return self.__slots_by_name[identity]
        except KeyError:
            raise UnknownIdentityError(f"unknown identity: {identity}") from None

    def _require_open(self) -> None:
        with self.__manager_lock:
            if self.__closed:
                raise SessionManagerClosedError("session manager is closed")

    def _slot_for_handle(self, handle: SessionHandle) -> _IdentitySlot:
        if not isinstance(handle, SessionHandle) or not handle._belongs_to(self.__manager_token):
            raise UnknownIdentityError("session handle belongs to another manager")
        return self._slot(handle.identity)

    def _matches_locked(self, slot: _IdentitySlot, handle: SessionHandle) -> bool:
        return (
            slot.lifecycle is SessionLifecycle.READY
            and slot.generation == handle.generation
            and slot.session is handle.session
        )

    def _handle_locked(self, slot: _IdentitySlot) -> SessionHandle:
        if slot.session is None or slot.lifecycle is not SessionLifecycle.READY:
            raise SessionError("identity session is not ready")
        return SessionHandle(
            identity=slot.profile.name,
            generation=slot.generation,
            session=slot.session,
            manager_token=self.__manager_token,
        )

    def _login_locked(self, slot: _IdentitySlot) -> SessionHandle:
        slot.lifecycle = SessionLifecycle.AUTHENTICATING
        candidate: ProbeSession | None = None
        try:
            candidate = self.__base_session.fork()
            bind_traffic_identity = getattr(candidate, "bind_traffic_identity", None)
            if callable(bind_traffic_identity):
                bind_traffic_identity(
                    slot.profile.name,
                    generation=slot.generation + 1,
                )
            if slot.profile.login is not None:
                secrets = IdentitySecrets(
                    slot.profile.name,
                    slot.profile.secrets,
                    self.__resolver,
                )
                result = slot.profile.login(candidate, secrets)
                if result is not None and result is not True:
                    raise AuthenticationError("login callback rejected the session")
            if slot.profile.health_check is not None and not self._health_result(
                slot.profile.health_check(candidate)
            ):
                raise AuthenticationError("post-login health check rejected the session")
        except Exception:
            self._retire_session(candidate)
            self._retire_session(slot.session)
            slot.session = None
            slot.lifecycle = SessionLifecycle.FAILED
            slot.last_failure = "authentication_failed"
            slot.last_health_check_at = None
            raise AuthenticationError(
                f"authentication failed for identity {slot.profile.name!r}"
            ) from None

        self._retire_session(slot.session)
        slot.session = candidate
        slot.generation += 1
        slot.lifecycle = SessionLifecycle.READY
        slot.last_failure = ""
        slot.last_health_check_at = self.__clock()
        return self._handle_locked(slot)

    def _health_cache_fresh_locked(
        self,
        slot: _IdentitySlot,
        session: ProbeSession,
    ) -> bool:
        ttl = (
            slot.profile.health_check_ttl_seconds
            if slot.profile.health_check_ttl_seconds is not None
            else self.__health_check_ttl_seconds
        )
        if ttl <= 0.0 or slot.last_health_check_at is None:
            return False
        if _session_bearer_jwt_expired(
            session,
            token_header_name=slot.profile.token_header_name,
            token_prefix=slot.profile.token_prefix,
        ):
            slot.last_health_check_at = None
            return False
        elapsed = self.__clock() - slot.last_health_check_at
        return 0.0 <= elapsed < ttl

    def _is_healthy_locked(
        self,
        slot: _IdentitySlot,
        session: ProbeSession,
    ) -> bool:
        health_check = slot.profile.health_check
        if health_check is None:
            return True
        try:
            healthy = self._health_result(health_check(session))
        except Exception:
            slot.last_failure = "health_check_failed"
            slot.last_health_check_at = None
            raise HealthCheckError(
                f"health check failed for identity {slot.profile.name!r}"
            ) from None
        slot.last_failure = "" if healthy else "session_expired"
        slot.last_health_check_at = self.__clock() if healthy else None
        return healthy

    @staticmethod
    def _health_result(result: bool | SessionHealth) -> bool:
        if result is True or result is SessionHealth.HEALTHY:
            return True
        if result is False or result is SessionHealth.EXPIRED:
            return False
        raise TypeError("health callback must return bool or SessionHealth")

    @staticmethod
    def _retire_session(session: ProbeSession | None) -> None:
        if session is None:
            return
        session.default_headers.clear()
        with suppress(KeyError, ValueError):
            session.cookies.clear()
