from __future__ import annotations

import base64
import contextlib
import html
import ipaddress
import json
import os
import re
import secrets
import select
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from http.client import HTTPConnection, HTTPException, HTTPMessage, HTTPSConnection
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import IO, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from ravage.runtime.common import assert_tool_target_url
from ravage.traffic.policy import (
    RequestIntent,
    TrafficDecisionKind,
    TrafficOutcome,
    TrafficPolicyBlocked,
    TrafficPolicyController,
    TrafficPolicyError,
)
from ravage.web_core.scope_policy import is_local_url, same_origin, url_in_scope_entries

# JavaScript binding the probe payloads call to prove real DOM execution. A
# reflected marker only tells us text came back; calling this binding (or firing
# a dialog that carries the token) tells us the browser actually executed it.
EXEC_BINDING = "__ravage_exec"

_NAV_TIMEOUT_PADDING_MS = 2_000
_DEFAULT_SETTLE_MS = 1_500
_SNIPPET_CHARS = 600
_CONSOLE_CHARS = 2_000
_MAX_REDIRECTS = 6
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_CHROME_CANDIDATES = (
    "google-chrome",
    "chromium",
    "chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
)
_HTTP_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_EXCLUDED_BROWSER_HEADERS = frozenset(
    {
        "accept-encoding",
        "connection",
        "content-length",
        "cookie",
        "host",
        "keep-alive",
        "proxy-authorization",
        "transfer-encoding",
        "upgrade",
        "user-agent",
    }
)
_VALID_SAME_SITE = frozenset({"Strict", "Lax", "None"})
_AUTH_REQUIRES_PLAYWRIGHT_REASON = (
    "authenticated browser rendering requires Playwright for scoped credential forwarding"
)
_PROXY_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
_MAX_PROXY_BODY_BYTES = 32_000_000
_PROXY_BYPASS_LOOPBACK_FLAG = "--proxy-bypass-list=<-loopback>"


class _BrowserRoute(Protocol):
    request: object

    def continue_(self) -> None:
        ...

    def abort(self) -> None:
        ...


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(
        self,
        req: Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> Request | None:
        _ = req, fp, code, msg, headers, newurl
        return None


@dataclass(frozen=True)
class BrowserStatus:
    available: bool
    reason: str = ""


@dataclass(frozen=True)
class BrowserObservation:
    available: bool
    url: str
    token_executed: bool = False
    final_url: str = ""
    title: str = ""
    executed_values: list[str] = field(default_factory=list)
    dialogs: list[str] = field(default_factory=list)
    console: list[str] = field(default_factory=list)
    page_errors: list[str] = field(default_factory=list)
    body_snippet: str = ""
    error: str = ""
    reason: str = ""
    traffic_metered: bool = False
    metered_request_count: int = 0
    browser_launched: bool = False
    http_request_count_status: str = "lower_bound"

    def to_json(self) -> dict[str, object]:
        return {
            "available": self.available,
            "url": self.url,
            "token_executed": self.token_executed,
            "final_url": self.final_url,
            "title": self.title,
            "executed_values": self.executed_values,
            "dialogs": self.dialogs,
            "console": self.console,
            "page_errors": self.page_errors,
            "body_snippet": self.body_snippet,
            "error": self.error,
            "reason": self.reason,
            "traffic_metered": self.traffic_metered,
            "metered_request_count": self.metered_request_count,
            "browser_launched": self.browser_launched,
            "http_request_count_status": self.http_request_count_status,
        }


def _metering_metadata(
    *,
    traffic_policy: TrafficPolicyController | None,
    metered_request_count: int,
    browser_launched: bool,
    opaque_tunnel_count: int = 0,
) -> tuple[bool, int, bool, str]:
    """Return ``(traffic_metered, metered_request_count, browser_launched, http_request_count_status)``."""
    if traffic_policy is None:
        return (False, 0, browser_launched, "lower_bound")
    status = "lower_bound" if opaque_tunnel_count > 0 else "exact"
    return (True, max(0, metered_request_count), browser_launched, status)


def browser_backend_status() -> BrowserStatus:
    """Report whether a headless browser backend is usable, without launching it."""
    playwright_status = _playwright_backend_status()
    if playwright_status.available:
        return playwright_status
    chrome_path = _chrome_executable()
    if chrome_path:
        return BrowserStatus(
            available=True,
            reason=f"{playwright_status.reason}; using local Chrome DevTools fallback",
        )
    return playwright_status


def browser_auth_forwarding_available() -> bool:
    """Report whether the browser backend supports scoped credential forwarding."""
    return _playwright_backend_status().available


def extract_session_browser_credentials(
    session: object,
    *,
    origin: str,
) -> tuple[dict[str, str], list[dict[str, object]]]:
    """Extract target-origin scoped headers and cookies from a ProbeSession.

    Only non-hop-by-hop headers (e.g. Authorization, X-API-Key, custom session
    headers) and target-host-matched cookies are returned. Values are never
    logged, serialized to artifacts, or forwarded to non-target origins.
    """
    raw_headers = getattr(session, "default_headers", None)
    headers = (
        _normalize_browser_headers(raw_headers)
        if isinstance(raw_headers, Mapping)
        else {}
    )
    raw_cookies: list[dict[str, object]] = []
    cookie_jar = getattr(session, "cookies", None)
    if isinstance(cookie_jar, CookieJar):
        now = time.time()
        for cookie in cookie_jar:
            if not cookie.name or cookie.value is None:
                continue
            if cookie.expires is not None and cookie.expires <= now:
                continue
            record: dict[str, object] = {
                "name": str(cookie.name),
                "value": str(cookie.value),
                "domain": str(cookie.domain or ""),
                "path": str(cookie.path or "/"),
                "secure": bool(cookie.secure),
                "httpOnly": bool(cookie.has_nonstandard_attr("HttpOnly")),
            }
            same_site = cookie.get_nonstandard_attr("SameSite")
            if isinstance(same_site, str) and same_site.capitalize() in _VALID_SAME_SITE:
                record["sameSite"] = same_site.capitalize()
            raw_cookies.append(record)
    scoped_cookies = _normalize_browser_cookies(raw_cookies, origin=origin)
    return headers, scoped_cookies


def _playwright_backend_status() -> BrowserStatus:
    try:
        import playwright.sync_api  # noqa: F401, PLC0415 - optional dependency probed lazily.
    except Exception as exc:  # noqa: BLE001 - any import failure means unavailable.
        return BrowserStatus(
            available=False,
            reason=f"playwright import failed: {exc}",
        )
    return BrowserStatus(available=True)


def _chrome_executable() -> str:
    for candidate in _CHROME_CANDIDATES:
        if "/" in candidate:
            if os.path.exists(candidate) and os.access(candidate, os.X_OK):
                return candidate
            continue
        path = shutil.which(candidate)
        if path:
            return path
    return ""


def render_url(  # noqa: C901, PLR0913
    url: str,
    *,
    token: str,
    origin: str,
    timeout_seconds: int = 10,
    settle_ms: int = _DEFAULT_SETTLE_MS,
    allow_remote_target: bool = False,
    in_scope: Sequence[str] = (),
    out_of_scope: Sequence[str] = (),
    extra_headers: Mapping[str, str] | None = None,
    cookies: Sequence[Mapping[str, object]] | None = None,
    traffic_policy: TrafficPolicyController | None = None,
) -> BrowserObservation:
    """
    Load ``url`` in headless Chromium and report whether ``token`` executed.

    Target-origin and URL-scope guards mirror the HTTP probe path so the browser
    cannot be steered outside the authorized target. When ``extra_headers`` or
    ``cookies`` are provided, they are strictly scoped to ``origin`` inside an
    isolated Playwright context and never logged or leaked to artifacts. When
    ``traffic_policy`` is provided, redirect preflight and every browser HTTP
    request are metered through the shared policy via an in-process loopback
    forward proxy. Any backend or navigation failure is returned as a
    structured observation rather than raised, so a missing browser never
    aborts the agent loop.
    """
    scoped_headers = _normalize_browser_headers(extra_headers)
    scoped_cookies = _normalize_browser_cookies(cookies, origin=origin)
    has_credentials = bool(extra_headers or cookies)
    secret_values = _credential_secret_values(scoped_headers, scoped_cookies)

    status = _playwright_backend_status()
    if not status.available:
        if has_credentials:
            metered, count, launched, count_status = _metering_metadata(
                traffic_policy=traffic_policy,
                metered_request_count=0,
                browser_launched=False,
            )
            return BrowserObservation(
                available=False,
                url=url,
                reason=_AUTH_REQUIRES_PLAYWRIGHT_REASON,
                traffic_metered=metered,
                metered_request_count=count,
                browser_launched=launched,
                http_request_count_status=count_status,
            )
        return _render_url_with_chrome_devtools(
            url,
            token=token,
            origin=origin,
            timeout_seconds=timeout_seconds,
            settle_ms=settle_ms,
            unavailable_reason=status.reason,
            allow_remote_target=allow_remote_target,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            traffic_policy=traffic_policy,
        )

    scope_error = _scope_error(
        origin=origin,
        url=url,
        allow_remote_target=allow_remote_target,
        in_scope=in_scope,
        out_of_scope=out_of_scope,
    )
    if scope_error:
        metered, count, launched, count_status = _metering_metadata(
            traffic_policy=traffic_policy,
            metered_request_count=0,
            browser_launched=False,
        )
        return BrowserObservation(
            available=True,
            url=url,
            error=scope_error,
            traffic_metered=metered,
            metered_request_count=count,
            browser_launched=launched,
            http_request_count_status=count_status,
        )

    redirect_metered_count = 0

    def _note_redirect_dispatch() -> None:
        nonlocal redirect_metered_count
        redirect_metered_count += 1

    resolved_url, redirect_error = _resolve_scoped_redirects(
        url,
        origin=origin,
        timeout_seconds=timeout_seconds,
        allow_remote_target=allow_remote_target,
        in_scope=in_scope,
        out_of_scope=out_of_scope,
        extra_headers=scoped_headers,
        cookies=scoped_cookies,
        traffic_policy=traffic_policy,
        _on_metered_dispatch=_note_redirect_dispatch if traffic_policy is not None else None,
    )
    if redirect_error:
        metered, count, launched, count_status = _metering_metadata(
            traffic_policy=traffic_policy,
            metered_request_count=redirect_metered_count,
            browser_launched=False,
        )
        return BrowserObservation(
            available=True,
            url=url,
            error=_redact_browser_secrets(redirect_error, secret_values),
            traffic_metered=metered,
            metered_request_count=count,
            browser_launched=launched,
            http_request_count_status=count_status,
        )

    from playwright.sync_api import (  # noqa: PLC0415 - optional dependency imported lazily.
        Error as PlaywrightError,
    )
    from playwright.sync_api import (
        TimeoutError as PlaywrightTimeoutError,
    )
    from playwright.sync_api import (
        sync_playwright,
    )

    executed: list[str] = []
    dialogs: list[str] = []
    console: list[str] = []
    page_errors: list[str] = []
    nav_timeout_ms = max(1, timeout_seconds) * 1000 + _NAV_TIMEOUT_PADDING_MS
    browser_launched = False
    proxy: _BrowserTrafficMeteringProxy | None = None

    with contextlib.ExitStack() as stack:
        if traffic_policy is not None:
            try:
                proxy = stack.enter_context(
                    _BrowserTrafficMeteringProxy(
                        origin=origin,
                        traffic_policy=traffic_policy,
                        timeout_seconds=timeout_seconds,
                        allow_remote_target=allow_remote_target,
                        in_scope=in_scope,
                        out_of_scope=out_of_scope,
                    )
                )
            except OSError as exc:
                metered, count, launched, count_status = _metering_metadata(
                    traffic_policy=traffic_policy,
                    metered_request_count=redirect_metered_count,
                    browser_launched=False,
                )
                return _redact_browser_observation(
                    BrowserObservation(
                        available=True,
                        url=url,
                        error=f"browser traffic metering proxy failed to start: {exc!s}"[:300],
                        traffic_metered=metered,
                        metered_request_count=count,
                        browser_launched=launched,
                        http_request_count_status=count_status,
                    ),
                    secret_values,
                )

        launch_args = _playwright_chromium_launch_args(
            proxy_url=proxy.proxy_url if proxy is not None else None,
        )
        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(
                    headless=True,
                    args=launch_args,
                )
                browser_launched = True
                try:
                    context_kwargs: dict[str, object] = {
                        "ignore_https_errors": True,
                        "service_workers": "block",
                    }
                    if scoped_headers:
                        context_kwargs["extra_http_headers"] = scoped_headers
                    context = browser.new_context(**context_kwargs)
                    if scoped_cookies:
                        context.add_cookies(scoped_cookies)
                    context.route(
                        "**/*",
                        lambda route: _guard_route(
                            route,
                            origin,
                            allow_remote_target=allow_remote_target,
                            in_scope=in_scope,
                            out_of_scope=out_of_scope,
                        ),
                    )
                    page = context.new_page()
                    page.expose_function(
                        EXEC_BINDING,
                        lambda *args: executed.append(str(args[0]) if args else ""),
                    )
                    page.on("dialog", lambda dialog: _handle_dialog(dialog, dialogs))
                    page.on("console", lambda message: console.append(_console_text(message)))
                    page.on("pageerror", lambda error: page_errors.append(_clip(str(error))))
                    page.goto(resolved_url, wait_until="load", timeout=nav_timeout_ms)
                    page.wait_for_timeout(settle_ms)
                    final_url = page.url
                    final_scope_error = _scope_error(
                        origin=origin,
                        url=final_url,
                        allow_remote_target=allow_remote_target,
                        in_scope=in_scope,
                        out_of_scope=out_of_scope,
                    )
                    if final_scope_error:
                        metered, count, launched, count_status = _metering_metadata(
                            traffic_policy=traffic_policy,
                            metered_request_count=(
                                redirect_metered_count
                                + (proxy.metered_request_count if proxy is not None else 0)
                            ),
                            browser_launched=browser_launched,
                            opaque_tunnel_count=(
                                proxy.connect_tunnel_count if proxy is not None else 0
                            ),
                        )
                        return _redact_browser_observation(
                            BrowserObservation(
                                available=True,
                                url=url,
                                token_executed=_token_executed(token, executed, dialogs),
                                final_url=final_url,
                                executed_values=executed[:10],
                                dialogs=dialogs[:10],
                                console=console[:20],
                                page_errors=page_errors[:10],
                                error=f"final browser URL outside scope: {final_scope_error}",
                                traffic_metered=metered,
                                metered_request_count=count,
                                browser_launched=launched,
                                http_request_count_status=count_status,
                            ),
                            secret_values,
                        )
                    title = _clip(page.title())
                    body = page.content()
                finally:
                    browser.close()
        except (PlaywrightTimeoutError, PlaywrightError) as exc:
            error = _redact_browser_secrets(_classify_launch_error(str(exc)), secret_values)
            backend_unavailable = _is_backend_unavailable_error(str(exc))
            metered, count, launched, count_status = _metering_metadata(
                traffic_policy=traffic_policy,
                metered_request_count=(
                    redirect_metered_count
                    + (proxy.metered_request_count if proxy is not None else 0)
                ),
                browser_launched=browser_launched,
                opaque_tunnel_count=proxy.connect_tunnel_count if proxy is not None else 0,
            )
            return _redact_browser_observation(
                BrowserObservation(
                    available=not backend_unavailable,
                    url=url,
                    token_executed=_token_executed(token, executed, dialogs),
                    executed_values=executed,
                    dialogs=dialogs,
                    console=console[:20],
                    page_errors=page_errors[:10],
                    error=error,
                    reason=error if backend_unavailable else "",
                    traffic_metered=metered,
                    metered_request_count=count,
                    browser_launched=launched,
                    http_request_count_status=count_status,
                ),
                secret_values,
            )
        except Exception as exc:  # noqa: BLE001 - the browser must never crash the loop.
            metered, count, launched, count_status = _metering_metadata(
                traffic_policy=traffic_policy,
                metered_request_count=(
                    redirect_metered_count
                    + (proxy.metered_request_count if proxy is not None else 0)
                ),
                browser_launched=browser_launched,
                opaque_tunnel_count=proxy.connect_tunnel_count if proxy is not None else 0,
            )
            return _redact_browser_observation(
                BrowserObservation(
                    available=True,
                    url=url,
                    error=str(exc)[:300],
                    traffic_metered=metered,
                    metered_request_count=count,
                    browser_launched=launched,
                    http_request_count_status=count_status,
                ),
                secret_values,
            )

        metered, count, launched, count_status = _metering_metadata(
            traffic_policy=traffic_policy,
            metered_request_count=(
                redirect_metered_count
                + (proxy.metered_request_count if proxy is not None else 0)
            ),
            browser_launched=browser_launched,
            opaque_tunnel_count=proxy.connect_tunnel_count if proxy is not None else 0,
        )
        return _redact_browser_observation(
            BrowserObservation(
                available=True,
                url=url,
                token_executed=_token_executed(token, executed, dialogs),
                final_url=final_url,
                title=title,
                executed_values=executed[:10],
                dialogs=dialogs[:10],
                console=console[:20],
                page_errors=page_errors[:10],
                body_snippet=_clip(body, _SNIPPET_CHARS),
                traffic_metered=metered,
                metered_request_count=count,
                browser_launched=launched,
                http_request_count_status=count_status,
            ),
            secret_values,
        )


def render_request(  # noqa: C901, PLR0913
    url: str,
    *,
    method: str,
    fields: dict[str, str] | None,
    token: str,
    origin: str,
    page_url: str = "",
    timeout_seconds: int = 10,
    settle_ms: int = _DEFAULT_SETTLE_MS,
    allow_remote_target: bool = False,
    in_scope: Sequence[str] = (),
    out_of_scope: Sequence[str] = (),
    extra_headers: Mapping[str, str] | None = None,
    cookies: Sequence[Mapping[str, object]] | None = None,
    traffic_policy: TrafficPolicyController | None = None,
) -> BrowserObservation:
    """Render a same-origin GET/POST request in Chromium.

    ``render_url`` is enough for query-string XSS, but form-backed sinks often
    require preserving the original method and hidden fields. This helper keeps
    the browser verifier aligned with the discovered request template.
    """
    upper_method = method.upper()
    if upper_method == "GET":
        return render_url(
            url,
            token=token,
            origin=origin,
            timeout_seconds=timeout_seconds,
            settle_ms=settle_ms,
            allow_remote_target=allow_remote_target,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            extra_headers=extra_headers,
            cookies=cookies,
            traffic_policy=traffic_policy,
        )
    if upper_method != "POST":
        metered, count, launched, count_status = _metering_metadata(
            traffic_policy=traffic_policy,
            metered_request_count=0,
            browser_launched=False,
        )
        return BrowserObservation(
            available=True,
            url=url,
            error=f"unsupported browser request method: {upper_method}",
            traffic_metered=metered,
            metered_request_count=count,
            browser_launched=launched,
            http_request_count_status=count_status,
        )

    scoped_headers = _normalize_browser_headers(extra_headers)
    scoped_cookies = _normalize_browser_cookies(cookies, origin=origin)
    has_credentials = bool(extra_headers or cookies)
    secret_values = _credential_secret_values(scoped_headers, scoped_cookies)

    status = _playwright_backend_status()
    if not status.available:
        if has_credentials:
            metered, count, launched, count_status = _metering_metadata(
                traffic_policy=traffic_policy,
                metered_request_count=0,
                browser_launched=False,
            )
            return BrowserObservation(
                available=False,
                url=url,
                reason=_AUTH_REQUIRES_PLAYWRIGHT_REASON,
                traffic_metered=metered,
                metered_request_count=count,
                browser_launched=launched,
                http_request_count_status=count_status,
            )
        return _render_request_with_chrome_devtools(
            url,
            method=upper_method,
            fields=fields or {},
            token=token,
            origin=origin,
            page_url=page_url,
            timeout_seconds=timeout_seconds,
            settle_ms=settle_ms,
            unavailable_reason=status.reason,
            allow_remote_target=allow_remote_target,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            traffic_policy=traffic_policy,
        )

    scope_error = _scope_error(
        origin=origin,
        url=url,
        allow_remote_target=allow_remote_target,
        in_scope=in_scope,
        out_of_scope=out_of_scope,
    )
    if scope_error:
        metered, count, launched, count_status = _metering_metadata(
            traffic_policy=traffic_policy,
            metered_request_count=0,
            browser_launched=False,
        )
        return BrowserObservation(
            available=True,
            url=url,
            error=scope_error,
            traffic_metered=metered,
            metered_request_count=count,
            browser_launched=launched,
            http_request_count_status=count_status,
        )
    # POST verifier pages only need a same-origin context before auto-submitting
    # the preserved form. Fetching the form page itself can be slow or side-effectful,
    # so prefer the origin root unless the caller supplied no origin.
    start_url = _scoped_start_url(
        origin=origin,
        page_url=page_url,
        request_url=url,
        allow_remote_target=allow_remote_target,
        in_scope=in_scope,
        out_of_scope=out_of_scope,
    )

    from playwright.sync_api import (  # noqa: PLC0415 - optional dependency imported lazily.
        Error as PlaywrightError,
    )
    from playwright.sync_api import (
        TimeoutError as PlaywrightTimeoutError,
    )
    from playwright.sync_api import (
        sync_playwright,
    )

    executed: list[str] = []
    dialogs: list[str] = []
    console: list[str] = []
    page_errors: list[str] = []
    nav_timeout_ms = max(1, timeout_seconds) * 1000 + _NAV_TIMEOUT_PADDING_MS
    browser_launched = False
    proxy: _BrowserTrafficMeteringProxy | None = None

    with contextlib.ExitStack() as stack:
        if traffic_policy is not None:
            try:
                proxy = stack.enter_context(
                    _BrowserTrafficMeteringProxy(
                        origin=origin,
                        traffic_policy=traffic_policy,
                        timeout_seconds=timeout_seconds,
                        allow_remote_target=allow_remote_target,
                        in_scope=in_scope,
                        out_of_scope=out_of_scope,
                    )
                )
            except OSError as exc:
                metered, count, launched, count_status = _metering_metadata(
                    traffic_policy=traffic_policy,
                    metered_request_count=0,
                    browser_launched=False,
                )
                return _redact_browser_observation(
                    BrowserObservation(
                        available=True,
                        url=url,
                        error=f"browser traffic metering proxy failed to start: {exc!s}"[:300],
                        traffic_metered=metered,
                        metered_request_count=count,
                        browser_launched=launched,
                        http_request_count_status=count_status,
                    ),
                    secret_values,
                )

        launch_args = _playwright_chromium_launch_args(
            proxy_url=proxy.proxy_url if proxy is not None else None,
        )
        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(
                    headless=True,
                    args=launch_args,
                )
                browser_launched = True
                try:
                    context_kwargs: dict[str, object] = {
                        "ignore_https_errors": True,
                        "service_workers": "block",
                    }
                    if scoped_headers:
                        context_kwargs["extra_http_headers"] = scoped_headers
                    context = browser.new_context(**context_kwargs)
                    if scoped_cookies:
                        context.add_cookies(scoped_cookies)
                    context.route(
                        "**/*",
                        lambda route: _guard_route(
                            route,
                            origin,
                            allow_remote_target=allow_remote_target,
                            in_scope=in_scope,
                            out_of_scope=out_of_scope,
                        ),
                    )
                    page = context.new_page()
                    page.expose_function(
                        EXEC_BINDING,
                        lambda *args: executed.append(str(args[0]) if args else ""),
                    )
                    page.on("dialog", lambda dialog: _handle_dialog(dialog, dialogs))
                    page.on("console", lambda message: console.append(_console_text(message)))
                    page.on("pageerror", lambda error: page_errors.append(_clip(str(error))))
                    page.goto(start_url, wait_until="load", timeout=nav_timeout_ms)
                    page.set_content(
                        _auto_submit_form_html(url, upper_method, fields or {}),
                        wait_until="domcontentloaded",
                    )
                    page.evaluate("document.forms[0].submit()")
                    page.wait_for_load_state("load", timeout=nav_timeout_ms)
                    page.wait_for_timeout(settle_ms)
                    final_url = page.url
                    final_scope_error = _scope_error(
                        origin=origin,
                        url=final_url,
                        allow_remote_target=allow_remote_target,
                        in_scope=in_scope,
                        out_of_scope=out_of_scope,
                    )
                    if final_scope_error:
                        metered, count, launched, count_status = _metering_metadata(
                            traffic_policy=traffic_policy,
                            metered_request_count=(
                                proxy.metered_request_count if proxy is not None else 0
                            ),
                            browser_launched=browser_launched,
                            opaque_tunnel_count=(
                                proxy.connect_tunnel_count if proxy is not None else 0
                            ),
                        )
                        return _redact_browser_observation(
                            BrowserObservation(
                                available=True,
                                url=url,
                                token_executed=_token_executed(token, executed, dialogs),
                                final_url=final_url,
                                executed_values=executed[:10],
                                dialogs=dialogs[:10],
                                console=console[:20],
                                page_errors=page_errors[:10],
                                error=f"final browser URL outside scope: {final_scope_error}",
                                traffic_metered=metered,
                                metered_request_count=count,
                                browser_launched=launched,
                                http_request_count_status=count_status,
                            ),
                            secret_values,
                        )
                    title = _clip(page.title())
                    body = page.content()
                finally:
                    browser.close()
        except (PlaywrightTimeoutError, PlaywrightError) as exc:
            error = _redact_browser_secrets(_classify_launch_error(str(exc)), secret_values)
            backend_unavailable = _is_backend_unavailable_error(str(exc))
            metered, count, launched, count_status = _metering_metadata(
                traffic_policy=traffic_policy,
                metered_request_count=proxy.metered_request_count if proxy is not None else 0,
                browser_launched=browser_launched,
                opaque_tunnel_count=proxy.connect_tunnel_count if proxy is not None else 0,
            )
            return _redact_browser_observation(
                BrowserObservation(
                    available=not backend_unavailable,
                    url=url,
                    token_executed=_token_executed(token, executed, dialogs),
                    executed_values=executed,
                    dialogs=dialogs,
                    console=console[:20],
                    page_errors=page_errors[:10],
                    error=error,
                    reason=error if backend_unavailable else "",
                    traffic_metered=metered,
                    metered_request_count=count,
                    browser_launched=launched,
                    http_request_count_status=count_status,
                ),
                secret_values,
            )
        except Exception as exc:  # noqa: BLE001 - the browser must never crash the loop.
            metered, count, launched, count_status = _metering_metadata(
                traffic_policy=traffic_policy,
                metered_request_count=proxy.metered_request_count if proxy is not None else 0,
                browser_launched=browser_launched,
                opaque_tunnel_count=proxy.connect_tunnel_count if proxy is not None else 0,
            )
            return _redact_browser_observation(
                BrowserObservation(
                    available=True,
                    url=url,
                    error=str(exc)[:300],
                    traffic_metered=metered,
                    metered_request_count=count,
                    browser_launched=launched,
                    http_request_count_status=count_status,
                ),
                secret_values,
            )

        metered, count, launched, count_status = _metering_metadata(
            traffic_policy=traffic_policy,
            metered_request_count=proxy.metered_request_count if proxy is not None else 0,
            browser_launched=browser_launched,
            opaque_tunnel_count=proxy.connect_tunnel_count if proxy is not None else 0,
        )
        return _redact_browser_observation(
            BrowserObservation(
                available=True,
                url=url,
                token_executed=_token_executed(token, executed, dialogs),
                final_url=final_url,
                title=title,
                executed_values=executed[:10],
                dialogs=dialogs[:10],
                console=console[:20],
                page_errors=page_errors[:10],
                body_snippet=_clip(body, _SNIPPET_CHARS),
                traffic_metered=metered,
                metered_request_count=count,
                browser_launched=launched,
                http_request_count_status=count_status,
            ),
            secret_values,
        )


def _render_url_with_chrome_devtools(  # noqa: PLR0913
    url: str,
    *,
    token: str,
    origin: str,
    timeout_seconds: int,
    settle_ms: int,
    unavailable_reason: str,
    allow_remote_target: bool,
    in_scope: Sequence[str],
    out_of_scope: Sequence[str],
    traffic_policy: TrafficPolicyController | None = None,
) -> BrowserObservation:
    chrome_path = _chrome_executable()
    if not chrome_path:
        metered, count, launched, count_status = _metering_metadata(
            traffic_policy=traffic_policy,
            metered_request_count=0,
            browser_launched=False,
        )
        return BrowserObservation(
            available=False,
            url=url,
            reason=unavailable_reason,
            traffic_metered=metered,
            metered_request_count=count,
            browser_launched=launched,
            http_request_count_status=count_status,
        )
    scope_error = _scope_error(
        origin=origin,
        url=url,
        allow_remote_target=allow_remote_target,
        in_scope=in_scope,
        out_of_scope=out_of_scope,
    )
    if scope_error:
        metered, count, launched, count_status = _metering_metadata(
            traffic_policy=traffic_policy,
            metered_request_count=0,
            browser_launched=False,
        )
        return BrowserObservation(
            available=True,
            url=url,
            error=scope_error,
            traffic_metered=metered,
            metered_request_count=count,
            browser_launched=launched,
            http_request_count_status=count_status,
        )
    if allow_remote_target and not is_local_url(origin):
        reason = (
            "remote browser execution requires Playwright so every navigation and "
            "subresource request can be scope-intercepted"
        )
        metered, count, launched, count_status = _metering_metadata(
            traffic_policy=traffic_policy,
            metered_request_count=0,
            browser_launched=False,
        )
        return BrowserObservation(
            available=False,
            url=url,
            reason=reason,
            traffic_metered=metered,
            metered_request_count=count,
            browser_launched=launched,
            http_request_count_status=count_status,
        )
    redirect_metered_count = 0

    def _note_redirect_dispatch() -> None:
        nonlocal redirect_metered_count
        redirect_metered_count += 1

    resolved_url, redirect_error = _resolve_scoped_redirects(
        url,
        origin=origin,
        timeout_seconds=timeout_seconds,
        allow_remote_target=allow_remote_target,
        in_scope=in_scope,
        out_of_scope=out_of_scope,
        traffic_policy=traffic_policy,
        _on_metered_dispatch=_note_redirect_dispatch if traffic_policy is not None else None,
    )
    if redirect_error:
        metered, count, launched, count_status = _metering_metadata(
            traffic_policy=traffic_policy,
            metered_request_count=redirect_metered_count,
            browser_launched=False,
        )
        return BrowserObservation(
            available=True,
            url=url,
            error=redirect_error,
            traffic_metered=metered,
            metered_request_count=count,
            browser_launched=launched,
            http_request_count_status=count_status,
        )

    proxy: _BrowserTrafficMeteringProxy | None = None
    page: _ChromeDevToolsPage | None = None
    with contextlib.ExitStack() as stack:
        if traffic_policy is not None:
            try:
                proxy = stack.enter_context(
                    _BrowserTrafficMeteringProxy(
                        origin=origin,
                        traffic_policy=traffic_policy,
                        timeout_seconds=timeout_seconds,
                        allow_remote_target=allow_remote_target,
                        in_scope=in_scope,
                        out_of_scope=out_of_scope,
                    )
                )
            except OSError as exc:
                metered, count, launched, count_status = _metering_metadata(
                    traffic_policy=traffic_policy,
                    metered_request_count=redirect_metered_count,
                    browser_launched=False,
                )
                return BrowserObservation(
                    available=True,
                    url=url,
                    error=f"browser traffic metering proxy failed to start: {exc!s}"[:300],
                    traffic_metered=metered,
                    metered_request_count=count,
                    browser_launched=launched,
                    http_request_count_status=count_status,
                )
        try:
            page = _ChromeDevToolsPage(
                chrome_path,
                timeout_seconds=timeout_seconds,
                proxy_url=proxy.proxy_url if proxy is not None else None,
            )
            with page:
                page.prepare()
                page.navigate(resolved_url)
                page.wait_for_settle(settle_ms)
                metered, count, launched, count_status = _metering_metadata(
                    traffic_policy=traffic_policy,
                    metered_request_count=(
                        redirect_metered_count
                        + (proxy.metered_request_count if proxy is not None else 0)
                    ),
                    browser_launched=page.launched,
                    opaque_tunnel_count=proxy.connect_tunnel_count if proxy is not None else 0,
                )
                return page.observation(
                    url=url,
                    token=token,
                    origin=origin,
                    allow_remote_target=allow_remote_target,
                    in_scope=in_scope,
                    out_of_scope=out_of_scope,
                    traffic_metered=metered,
                    metered_request_count=count,
                    browser_launched=launched,
                    http_request_count_status=count_status,
                )
        except Exception as exc:  # noqa: BLE001 - browser fallback must not crash the probe.
            metered, count, launched, count_status = _metering_metadata(
                traffic_policy=traffic_policy,
                metered_request_count=(
                    redirect_metered_count
                    + (proxy.metered_request_count if proxy is not None else 0)
                ),
                browser_launched=bool(page.launched if page is not None else False),
                opaque_tunnel_count=proxy.connect_tunnel_count if proxy is not None else 0,
            )
            return BrowserObservation(
                available=True,
                url=url,
                error=f"chrome devtools fallback failed: {exc!s}"[:300],
                traffic_metered=metered,
                metered_request_count=count,
                browser_launched=launched,
                http_request_count_status=count_status,
            )


def _render_request_with_chrome_devtools(  # noqa: PLR0913
    url: str,
    *,
    method: str,
    fields: dict[str, str],
    token: str,
    origin: str,
    page_url: str,
    timeout_seconds: int,
    settle_ms: int,
    unavailable_reason: str,
    allow_remote_target: bool,
    in_scope: Sequence[str],
    out_of_scope: Sequence[str],
    traffic_policy: TrafficPolicyController | None = None,
) -> BrowserObservation:
    chrome_path = _chrome_executable()
    if not chrome_path:
        metered, count, launched, count_status = _metering_metadata(
            traffic_policy=traffic_policy,
            metered_request_count=0,
            browser_launched=False,
        )
        return BrowserObservation(
            available=False,
            url=url,
            reason=unavailable_reason,
            traffic_metered=metered,
            metered_request_count=count,
            browser_launched=launched,
            http_request_count_status=count_status,
        )
    if method != "POST":
        metered, count, launched, count_status = _metering_metadata(
            traffic_policy=traffic_policy,
            metered_request_count=0,
            browser_launched=False,
        )
        return BrowserObservation(
            available=True,
            url=url,
            error=f"unsupported browser request method: {method}",
            traffic_metered=metered,
            metered_request_count=count,
            browser_launched=launched,
            http_request_count_status=count_status,
        )
    scope_error = _scope_error(
        origin=origin,
        url=url,
        allow_remote_target=allow_remote_target,
        in_scope=in_scope,
        out_of_scope=out_of_scope,
    )
    if scope_error:
        metered, count, launched, count_status = _metering_metadata(
            traffic_policy=traffic_policy,
            metered_request_count=0,
            browser_launched=False,
        )
        return BrowserObservation(
            available=True,
            url=url,
            error=scope_error,
            traffic_metered=metered,
            metered_request_count=count,
            browser_launched=launched,
            http_request_count_status=count_status,
        )
    if allow_remote_target and not is_local_url(origin):
        reason = (
            "remote browser execution requires Playwright so every navigation and "
            "subresource request can be scope-intercepted"
        )
        metered, count, launched, count_status = _metering_metadata(
            traffic_policy=traffic_policy,
            metered_request_count=0,
            browser_launched=False,
        )
        return BrowserObservation(
            available=False,
            url=url,
            reason=reason,
            traffic_metered=metered,
            metered_request_count=count,
            browser_launched=launched,
            http_request_count_status=count_status,
        )
    start_url = _scoped_start_url(
        origin=origin,
        page_url=page_url,
        request_url=url,
        allow_remote_target=allow_remote_target,
        in_scope=in_scope,
        out_of_scope=out_of_scope,
    )
    proxy: _BrowserTrafficMeteringProxy | None = None
    page: _ChromeDevToolsPage | None = None
    with contextlib.ExitStack() as stack:
        if traffic_policy is not None:
            try:
                proxy = stack.enter_context(
                    _BrowserTrafficMeteringProxy(
                        origin=origin,
                        traffic_policy=traffic_policy,
                        timeout_seconds=timeout_seconds,
                        allow_remote_target=allow_remote_target,
                        in_scope=in_scope,
                        out_of_scope=out_of_scope,
                    )
                )
            except OSError as exc:
                metered, count, launched, count_status = _metering_metadata(
                    traffic_policy=traffic_policy,
                    metered_request_count=0,
                    browser_launched=False,
                )
                return BrowserObservation(
                    available=True,
                    url=url,
                    error=f"browser traffic metering proxy failed to start: {exc!s}"[:300],
                    traffic_metered=metered,
                    metered_request_count=count,
                    browser_launched=launched,
                    http_request_count_status=count_status,
                )
        try:
            page = _ChromeDevToolsPage(
                chrome_path,
                timeout_seconds=timeout_seconds,
                proxy_url=proxy.proxy_url if proxy is not None else None,
            )
            with page:
                page.prepare()
                page.navigate(start_url)
                page.submit_form(url, method, fields)
                page.wait_for_settle(settle_ms)
                metered, count, launched, count_status = _metering_metadata(
                    traffic_policy=traffic_policy,
                    metered_request_count=proxy.metered_request_count if proxy is not None else 0,
                    browser_launched=page.launched,
                    opaque_tunnel_count=proxy.connect_tunnel_count if proxy is not None else 0,
                )
                return page.observation(
                    url=url,
                    token=token,
                    origin=origin,
                    allow_remote_target=allow_remote_target,
                    in_scope=in_scope,
                    out_of_scope=out_of_scope,
                    traffic_metered=metered,
                    metered_request_count=count,
                    browser_launched=launched,
                    http_request_count_status=count_status,
                )
        except Exception as exc:  # noqa: BLE001 - browser fallback must not crash the probe.
            metered, count, launched, count_status = _metering_metadata(
                traffic_policy=traffic_policy,
                metered_request_count=proxy.metered_request_count if proxy is not None else 0,
                browser_launched=bool(page.launched if page is not None else False),
                opaque_tunnel_count=proxy.connect_tunnel_count if proxy is not None else 0,
            )
            return BrowserObservation(
                available=True,
                url=url,
                error=f"chrome devtools fallback failed: {exc!s}"[:300],
                traffic_metered=metered,
                metered_request_count=count,
                browser_launched=launched,
                http_request_count_status=count_status,
            )


def _chrome_launch_args(
    chrome_path: str,
    *,
    debugging_port: int,
    user_data_dir: str,
    proxy_url: str | None = None,
) -> list[str]:
    """Build headless Chrome CLI arguments, routing loopback traffic via proxy when active."""
    cmd = [
        chrome_path,
        "--headless=new",
        "--disable-gpu",
        "--disable-background-networking",
        "--no-first-run",
        "--no-default-browser-check",
        f"--remote-debugging-port={debugging_port}",
        f"--user-data-dir={user_data_dir}",
    ]
    if proxy_url:
        cmd.append(f"--proxy-server={proxy_url}")
        cmd.append(_PROXY_BYPASS_LOOPBACK_FLAG)
    cmd.append("about:blank")
    return cmd


def _playwright_chromium_launch_args(*, proxy_url: str | None = None) -> list[str]:
    """Build Playwright Chromium launch arguments, routing loopback traffic via proxy when active."""
    args = ["--no-sandbox", "--disable-dev-shm-usage"]
    if proxy_url:
        args.append(f"--proxy-server={proxy_url}")
        args.append(_PROXY_BYPASS_LOOPBACK_FLAG)
    return args


@dataclass(frozen=True)
class _ProxyUpstreamResponse:
    status: int
    reason: str
    headers: tuple[tuple[str, str], ...]
    body: bytes


def _strip_hop_by_hop_headers(
    headers: Sequence[tuple[str, str]],
) -> list[tuple[str, str]]:
    dynamic_hop: set[str] = set()
    for name, value in headers:
        if name.lower() in {"connection", "proxy-connection"}:
            for token in value.split(","):
                cleaned = token.strip().lower()
                if cleaned:
                    dynamic_hop.add(cleaned)
    excluded = _PROXY_HOP_BY_HOP_HEADERS | dynamic_hop
    return [(name, value) for name, value in headers if name.lower() not in excluded]


def _parse_connect_authority(raw_authority: str) -> tuple[str, int] | None:
    authority = raw_authority.strip()
    if not authority or any(ch.isspace() for ch in authority) or "@" in authority:
        return None
    if authority.startswith("["):
        end_bracket = authority.find("]")
        if end_bracket <= 1:
            return None
        host = authority[1:end_bracket]
        remainder = authority[end_bracket + 1 :]
        if not remainder.startswith(":"):
            return None
        port_text = remainder[1:]
    else:
        host, sep, port_text = authority.rpartition(":")
        if not sep or not host or ":" in host:
            return None
    if not port_text.isdigit():
        return None
    port = int(port_text)
    if not 1 <= port <= 65535:
        return None
    return host, port


def _connect_target_url(host: str, port: int) -> str:
    lowered = host.strip().lower()
    formatted = f"[{lowered}]" if ":" in lowered and not lowered.startswith("[") else lowered
    netloc = formatted if port == 443 else f"{formatted}:{port}"
    return urlunsplit(("https", netloc, "/", "", ""))


def _is_loopback_host(host: str) -> bool:
    cleaned = host.strip().lower().strip("[]").rstrip(".")
    if cleaned == "localhost" or cleaned.endswith(".localhost"):
        return True
    try:
        parsed = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped.is_loopback
    return parsed.is_loopback


def _read_chunked_body(rfile: IO[bytes], *, max_bytes: int = _MAX_PROXY_BODY_BYTES) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        size_line = rfile.readline(4096)
        if not size_line:
            raise ValueError("unexpected EOF reading chunked request body")
        size_token = size_line.split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_token, 16)
        except ValueError as exc:
            raise ValueError("invalid chunk size in request body") from exc
        if chunk_size < 0:
            raise ValueError("negative chunk size in request body")
        if chunk_size == 0:
            while True:
                trailer = rfile.readline(4096)
                if trailer in {b"", b"\r\n", b"\n"}:
                    break
            break
        total += chunk_size
        if total > max_bytes:
            raise OverflowError("request body exceeds proxy limit")
        chunk = rfile.read(chunk_size)
        if len(chunk) != chunk_size:
            raise ValueError("truncated chunk in request body")
        chunks.append(chunk)
        crlf = rfile.read(2)
        if crlf != b"\r\n":
            raise ValueError("missing chunk terminator in request body")
    return b"".join(chunks)


def _forward_http_upstream(
    method: str,
    target_url: str,
    headers: Sequence[tuple[str, str]],
    body: bytes,
    timeout_seconds: float,
    *,
    allow_remote_target: bool = False,
) -> _ProxyUpstreamResponse:
    parsed = urlsplit(target_url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    if scheme not in {"http", "https"} or not host:
        raise ValueError("invalid upstream target URL")
    port = parsed.port or (443 if scheme == "https" else 80)
    request_target = parsed.path or "/"
    if parsed.query:
        request_target = f"{request_target}?{parsed.query}"

    conn: HTTPConnection
    if scheme == "https":
        if allow_remote_target and not is_local_url(target_url):
            tls_context = ssl.create_default_context()
        else:
            tls_context = ssl._create_unverified_context()  # noqa: S323 - local test targets only.
        conn = HTTPSConnection(host, port, timeout=timeout_seconds, context=tls_context)
    else:
        conn = HTTPConnection(host, port, timeout=timeout_seconds)

    forwarded_headers = _strip_hop_by_hop_headers(headers)
    has_host = any(name.lower() == "host" for name, _ in forwarded_headers)
    try:
        conn.putrequest(
            method,
            request_target,
            skip_host=has_host,
            skip_accept_encoding=True,
        )
        for name, value in forwarded_headers:
            if name.lower() == "content-length":
                continue
            conn.putheader(name, value)
        if body or method in {"POST", "PUT", "PATCH"}:
            conn.putheader("Content-Length", str(len(body)))
        conn.putheader("Connection", "close")
        conn.endheaders(body if body else None)
        response = conn.getresponse()
        resp_body = b"" if method == "HEAD" else response.read()
        resp_headers = tuple((str(k), str(v)) for k, v in response.headers.items())
        return _ProxyUpstreamResponse(
            status=int(response.status),
            reason=str(response.reason or ""),
            headers=resp_headers,
            body=resp_body,
        )
    finally:
        with contextlib.suppress(Exception):
            conn.close()


class _MeteringHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        proxy: _BrowserTrafficMeteringProxy,
    ) -> None:
        self.metering_proxy = proxy
        super().__init__(server_address, handler_class)


class _BrowserTrafficMeteringProxy:
    """In-process loopback HTTP(S) forward proxy that enforces scope and TrafficPolicyController."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        origin: str,
        traffic_policy: TrafficPolicyController,
        timeout_seconds: int = 10,
        allow_remote_target: bool = False,
        in_scope: Sequence[str] = (),
        out_of_scope: Sequence[str] = (),
        upstream_transport: Callable[
            [str, str, Sequence[tuple[str, str]], bytes, float],
            _ProxyUpstreamResponse,
        ]
        | None = None,
        connect_opener: Callable[[str, int, float], socket.socket] | None = None,
        bind_host: str = "127.0.0.1",
        bind_port: int = 0,
    ) -> None:
        self.origin = origin
        self.traffic_policy = traffic_policy
        self.timeout_seconds = max(1, timeout_seconds)
        self.allow_remote_target = allow_remote_target
        self.in_scope = tuple(in_scope)
        self.out_of_scope = tuple(out_of_scope)
        self._upstream_transport = upstream_transport
        self._connect_opener = connect_opener
        self._bind_host = bind_host
        self._bind_port = bind_port
        self._lock = threading.Lock()
        self._metered_request_count = 0
        self._blocked_request_count = 0
        self._connect_tunnel_count = 0
        self._server: _MeteringHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._shutdown_event = threading.Event()

    @property
    def port(self) -> int:
        if self._server is None:
            return 0
        return int(self._server.server_address[1])

    @property
    def proxy_url(self) -> str:
        if self._server is None:
            return ""
        return f"http://{self._bind_host}:{self.port}"

    @property
    def metered_request_count(self) -> int:
        with self._lock:
            return self._metered_request_count

    @property
    def blocked_request_count(self) -> int:
        with self._lock:
            return self._blocked_request_count

    @property
    def connect_tunnel_count(self) -> int:
        with self._lock:
            return self._connect_tunnel_count

    def _increment_metered(self) -> None:
        with self._lock:
            self._metered_request_count += 1

    def _increment_blocked(self) -> None:
        with self._lock:
            self._blocked_request_count += 1

    def _increment_connect_tunnel(self) -> None:
        with self._lock:
            self._connect_tunnel_count += 1

    def start(self) -> None:
        if self._server is not None:
            return
        self._shutdown_event.clear()
        server = _MeteringHTTPServer(
            (self._bind_host, self._bind_port),
            _BrowserMeteringProxyHandler,
            proxy=self,
        )
        self._server = server
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="ravage-browser-metering-proxy",
            daemon=True,
        )
        self._thread = thread
        thread.start()

    def close(self) -> None:
        self._shutdown_event.set()
        server = self._server
        thread = self._thread
        self._server = None
        self._thread = None
        if server is not None:
            with contextlib.suppress(Exception):
                server.shutdown()
            if thread is not None:
                thread.join(timeout=2.0)
            with contextlib.suppress(Exception):
                server.server_close()

    def __enter__(self) -> _BrowserTrafficMeteringProxy:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @staticmethod
    def _error_response(
        status: int,
        reason: str,
        message: str,
        *,
        blocked_by: str = "",
    ) -> _ProxyUpstreamResponse:
        body = message.encode("utf-8", errors="replace")
        headers: list[tuple[str, str]] = [
            ("Content-Type", "text/plain; charset=utf-8"),
        ]
        if blocked_by:
            headers.append(("X-Ravage-Proxy-Blocked", blocked_by))
        return _ProxyUpstreamResponse(
            status=status,
            reason=reason,
            headers=tuple(headers),
            body=body,
        )

    def _resolve_request_url(
        self,
        raw_target: str,
        headers: Sequence[tuple[str, str]],
    ) -> tuple[str, str]:
        target = raw_target.strip()
        if target.startswith("/"):
            host_header = next(
                (value.strip() for name, value in headers if name.lower() == "host" and value.strip()),
                "",
            )
            if not host_header:
                return "", "missing Host header for relative proxy request"
            target = f"http://{host_header}{target}"
        parsed = urlsplit(target)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"} or not parsed.hostname:
            return "", "proxy request URL must be an absolute HTTP(S) URL"
        if parsed.username is not None or parsed.password is not None:
            return "", "proxy request URL cannot contain userinfo"
        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError:
            return "", "proxy request URL has an invalid port"
        if self.port and _is_loopback_host(parsed.hostname) and port == self.port:
            return "", "proxy self-loop blocked"
        canonical_url = urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
        return canonical_url, ""

    def _connect_scope_error(self, host: str, port: int) -> str:
        if self.port and _is_loopback_host(host) and port == self.port:
            return "proxy self-loop blocked"
        tunnel_url = _connect_target_url(host, port)
        try:
            assert_tool_target_url(
                tunnel_url,
                allow_remote_target=self.allow_remote_target,
            )
        except ValueError as exc:
            return str(exc)
        try:
            if not same_origin(self.origin, tunnel_url):
                return "url is outside target origin"
        except ValueError as exc:
            return str(exc)
        if self.in_scope and not (
            url_in_scope_entries(
                tunnel_url,
                in_scope=self.in_scope,
                out_of_scope=self.out_of_scope,
            )
            or url_in_scope_entries(
                self.origin,
                in_scope=self.in_scope,
                out_of_scope=self.out_of_scope,
            )
        ):
            return "url is outside engagement scope"
        return ""

    def handle_http_request(  # noqa: C901, PLR0911, PLR0912
        self,
        method: str,
        raw_target: str,
        headers: Sequence[tuple[str, str]],
        body: bytes = b"",
    ) -> _ProxyUpstreamResponse:
        """Enforce scope and TrafficPolicyController, then forward one HTTP request upstream."""
        upper_method = method.strip().upper()
        if not upper_method:
            return self._error_response(400, "Bad Request", "empty HTTP method")
        canonical_url, url_error = self._resolve_request_url(raw_target, headers)
        if url_error:
            if url_error == "proxy self-loop blocked":
                self._increment_blocked()
                return self._error_response(403, "Forbidden", url_error, blocked_by="scope")
            return self._error_response(400, "Bad Request", url_error)

        scope_error = _scope_error(
            origin=self.origin,
            url=canonical_url,
            allow_remote_target=self.allow_remote_target,
            in_scope=self.in_scope,
            out_of_scope=self.out_of_scope,
        )
        if scope_error:
            self._increment_blocked()
            return self._error_response(
                403,
                "Forbidden",
                f"Blocked by browser scope policy: {scope_error}",
                blocked_by="scope",
            )

        forwarded_headers = _strip_hop_by_hop_headers(headers)
        intent_headers = {name: value for name, value in forwarded_headers}
        try:
            intent = RequestIntent(
                method=upper_method,
                url=canonical_url,
                headers=intent_headers,
                body=body if body else None,
                lane="browser_proxy",
                cacheable=False,
                retryable=False,
                timing_sensitive=False,
            )
        except (ValueError, TypeError) as exc:
            self._increment_blocked()
            return self._error_response(400, "Bad Request", str(exc))

        lease = None
        lease_state = "none"
        try:
            try:
                decision = self.traffic_policy.acquire(intent)
            except TrafficPolicyBlocked as exc:
                self._increment_blocked()
                return self._error_response(
                    429,
                    "Too Many Requests",
                    f"Blocked by traffic policy: {exc}",
                    blocked_by="traffic_policy",
                )
            except TrafficPolicyError as exc:
                self._increment_blocked()
                return self._error_response(502, "Bad Gateway", f"Traffic policy error: {exc}")

            if decision.kind is TrafficDecisionKind.BLOCKED:
                self._increment_blocked()
                return self._error_response(
                    429,
                    "Too Many Requests",
                    f"Blocked by traffic policy: {decision.reason}",
                    blocked_by="traffic_policy",
                )
            if decision.kind is TrafficDecisionKind.CACHE_HIT and decision.cached is not None:
                cached = decision.cached
                return _ProxyUpstreamResponse(
                    status=cached.status,
                    reason="OK",
                    headers=tuple((str(k), str(v)) for k, v in cached.headers.items()),
                    body=cached.body_bytes or b"",
                )
            if decision.kind is not TrafficDecisionKind.DISPATCH or decision.lease is None:
                self._increment_blocked()
                return self._error_response(
                    429,
                    "Too Many Requests",
                    "Traffic policy did not issue a dispatch lease",
                    blocked_by="traffic_policy",
                )

            lease = decision.lease
            lease_state = "reserved"
            try:
                self.traffic_policy.begin_dispatch(lease)
                lease_state = "dispatched"
                self._increment_metered()
            except TrafficPolicyBlocked as exc:
                self._increment_blocked()
                return self._error_response(
                    429,
                    "Too Many Requests",
                    f"Blocked by traffic policy: {exc}",
                    blocked_by="traffic_policy",
                )
            except TimeoutError as exc:
                self._increment_blocked()
                return self._error_response(
                    504,
                    "Gateway Timeout",
                    f"Traffic policy wait timed out: {exc}",
                    blocked_by="traffic_policy",
                )
            except TrafficPolicyError as exc:
                self._increment_blocked()
                return self._error_response(502, "Bad Gateway", f"Traffic policy error: {exc}")

            try:
                if self._upstream_transport is not None:
                    upstream = self._upstream_transport(
                        upper_method,
                        canonical_url,
                        forwarded_headers,
                        body,
                        float(self.timeout_seconds),
                    )
                else:
                    upstream = _forward_http_upstream(
                        upper_method,
                        canonical_url,
                        forwarded_headers,
                        body,
                        float(self.timeout_seconds),
                        allow_remote_target=self.allow_remote_target,
                    )
            except (OSError, HTTPException, ValueError) as exc:
                with contextlib.suppress(Exception):
                    self.traffic_policy.complete(
                        lease,
                        TrafficOutcome(status=None, transport_error=True),
                    )
                lease_state = "settled"
                return self._error_response(
                    502,
                    "Bad Gateway",
                    f"Upstream request failed: {exc}",
                )

            outcome_headers = {name: value for name, value in upstream.headers}
            outcome_body = upstream.body[:8192].decode("utf-8", errors="replace")
            with contextlib.suppress(Exception):
                self.traffic_policy.complete(
                    lease,
                    TrafficOutcome(
                        status=upstream.status,
                        headers=outcome_headers,
                        transport_error=False,
                        body=outcome_body,
                    ),
                )
            lease_state = "settled"
            return upstream
        finally:
            if lease is not None:
                if lease_state == "reserved":
                    with contextlib.suppress(Exception):
                        self.traffic_policy.cancel(lease)
                elif lease_state == "dispatched":
                    with contextlib.suppress(Exception):
                        self.traffic_policy.complete(
                            lease,
                            TrafficOutcome(status=None, transport_error=True),
                        )

    def open_connect_tunnel(
        self,
        raw_authority: str,
    ) -> tuple[socket.socket | None, _ProxyUpstreamResponse | None]:
        """Validate scope and meter a CONNECT tunnel, returning the upstream socket or an error."""
        parsed = _parse_connect_authority(raw_authority)
        if parsed is None:
            return None, self._error_response(400, "Bad Request", "invalid CONNECT target")
        host, port = parsed
        scope_error = self._connect_scope_error(host, port)
        if scope_error:
            self._increment_blocked()
            return None, self._error_response(
                403,
                "Forbidden",
                f"Blocked by browser scope policy: {scope_error}",
                blocked_by="scope",
            )

        # An HTTPS CONNECT tunnel relays opaque TLS bytes that can multiplex an
        # unbounded number of HTTP/1.1 keep-alive or HTTP/2 requests. Notify the
        # durable policy before acquiring a lease or opening a socket so ENFORCE
        # and no_destructive_actions fail closed and OBSERVE downgrades ledger
        # accounting_status to "lower_bound".
        try:
            self.traffic_policy.record_unmetered_action()
        except TrafficPolicyBlocked as exc:
            self._increment_blocked()
            return None, self._error_response(
                429,
                "Too Many Requests",
                f"Blocked by traffic policy: {exc}",
                blocked_by="traffic_policy",
            )
        except TrafficPolicyError as exc:
            self._increment_blocked()
            return None, self._error_response(502, "Bad Gateway", f"Traffic policy error: {exc}")

        tunnel_url = _connect_target_url(host, port)
        intent = RequestIntent(
            method="CONNECT",
            url=tunnel_url,
            headers={},
            body=None,
            lane="browser_proxy",
            cacheable=False,
            retryable=False,
            timing_sensitive=False,
        )
        lease = None
        lease_state = "none"
        try:
            try:
                decision = self.traffic_policy.acquire(intent)
            except TrafficPolicyBlocked as exc:
                self._increment_blocked()
                return None, self._error_response(
                    429,
                    "Too Many Requests",
                    f"Blocked by traffic policy: {exc}",
                    blocked_by="traffic_policy",
                )
            except TrafficPolicyError as exc:
                self._increment_blocked()
                return None, self._error_response(502, "Bad Gateway", f"Traffic policy error: {exc}")

            if decision.kind is TrafficDecisionKind.BLOCKED:
                self._increment_blocked()
                return None, self._error_response(
                    429,
                    "Too Many Requests",
                    f"Blocked by traffic policy: {decision.reason}",
                    blocked_by="traffic_policy",
                )
            if decision.kind is not TrafficDecisionKind.DISPATCH or decision.lease is None:
                self._increment_blocked()
                return None, self._error_response(
                    429,
                    "Too Many Requests",
                    "Traffic policy did not issue a dispatch lease",
                    blocked_by="traffic_policy",
                )

            lease = decision.lease
            lease_state = "reserved"
            try:
                self.traffic_policy.begin_dispatch(lease)
                lease_state = "dispatched"
                self._increment_metered()
            except TrafficPolicyBlocked as exc:
                self._increment_blocked()
                return None, self._error_response(
                    429,
                    "Too Many Requests",
                    f"Blocked by traffic policy: {exc}",
                    blocked_by="traffic_policy",
                )
            except TimeoutError as exc:
                self._increment_blocked()
                return None, self._error_response(
                    504,
                    "Gateway Timeout",
                    f"Traffic policy wait timed out: {exc}",
                    blocked_by="traffic_policy",
                )
            except TrafficPolicyError as exc:
                self._increment_blocked()
                return None, self._error_response(502, "Bad Gateway", f"Traffic policy error: {exc}")

            try:
                if self._connect_opener is not None:
                    upstream_sock = self._connect_opener(host, port, float(self.timeout_seconds))
                else:
                    upstream_sock = socket.create_connection(
                        (host, port),
                        timeout=float(self.timeout_seconds),
                    )
            except OSError as exc:
                with contextlib.suppress(Exception):
                    self.traffic_policy.complete(
                        lease,
                        TrafficOutcome(status=None, transport_error=True),
                    )
                lease_state = "settled"
                return None, self._error_response(
                    502,
                    "Bad Gateway",
                    f"Upstream CONNECT failed: {exc}",
                )

            self._increment_connect_tunnel()
            with contextlib.suppress(Exception):
                self.traffic_policy.complete(
                    lease,
                    TrafficOutcome(status=200, transport_error=False),
                )
            lease_state = "settled"
            return upstream_sock, None
        finally:
            if lease is not None:
                if lease_state == "reserved":
                    with contextlib.suppress(Exception):
                        self.traffic_policy.cancel(lease)
                elif lease_state == "dispatched":
                    with contextlib.suppress(Exception):
                        self.traffic_policy.complete(
                            lease,
                            TrafficOutcome(status=None, transport_error=True),
                        )

    def relay_tunnel(self, client_sock: socket.socket, upstream_sock: socket.socket) -> None:
        idle_timeout = max(1.0, float(self.timeout_seconds))
        last_activity = time.monotonic()
        sockets = [client_sock, upstream_sock]
        try:
            while not self._shutdown_event.is_set():
                try:
                    readable, _, errored = select.select(sockets, [], sockets, 0.2)
                except (OSError, ValueError):
                    break
                if errored:
                    break
                if not readable:
                    if time.monotonic() - last_activity >= idle_timeout:
                        break
                    continue
                for ready in readable:
                    peer = upstream_sock if ready is client_sock else client_sock
                    try:
                        chunk = ready.recv(65536)
                    except OSError:
                        return
                    if not chunk:
                        return
                    try:
                        peer.sendall(chunk)
                    except OSError:
                        return
                    last_activity = time.monotonic()
        finally:
            with contextlib.suppress(Exception):
                upstream_sock.close()


class _BrowserMeteringProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        self.timeout = max(1.0, float(self._proxy.timeout_seconds))
        super().setup()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        _ = format, args

    @property
    def _proxy(self) -> _BrowserTrafficMeteringProxy:
        server = self.server
        assert isinstance(server, _MeteringHTTPServer)
        return server.metering_proxy

    def _read_request_body(self) -> bytes:
        transfer_encoding = str(self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in transfer_encoding:
            return _read_chunked_body(self.rfile, max_bytes=_MAX_PROXY_BODY_BYTES)
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return b""
        try:
            length = int(str(raw_length).strip())
        except ValueError as exc:
            raise ValueError("invalid Content-Length header") from exc
        if length < 0:
            raise ValueError("negative Content-Length header")
        if length > _MAX_PROXY_BODY_BYTES:
            raise OverflowError("request body exceeds proxy limit")
        if length == 0:
            return b""
        return self.rfile.read(length)

    def _write_proxy_response(
        self,
        response: _ProxyUpstreamResponse,
        *,
        method: str,
    ) -> None:
        self.close_connection = True
        try:
            self.send_response(response.status, response.reason)
            cleaned_headers = _strip_hop_by_hop_headers(response.headers)
            no_body = (
                method == "HEAD"
                or response.status in {204, 304}
                or 100 <= response.status < 200
            )
            has_content_length = False
            for name, value in cleaned_headers:
                if name.lower() == "content-length":
                    if method == "HEAD":
                        self.send_header(name, value)
                        has_content_length = True
                    continue
                self.send_header(name, value)
            if not no_body:
                self.send_header("Content-Length", str(len(response.body)))
            elif method == "HEAD" and not has_content_length:
                self.send_header("Content-Length", str(len(response.body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if not no_body and response.body:
                self.wfile.write(response.body)
        except OSError:
            return

    def _handle_http(self) -> None:
        method = str(self.command or "").upper()
        try:
            body = self._read_request_body()
        except OverflowError as exc:
            self._write_proxy_response(
                self._proxy._error_response(413, "Content Too Large", str(exc)),
                method=method,
            )
            return
        except ValueError as exc:
            self._write_proxy_response(
                self._proxy._error_response(400, "Bad Request", str(exc)),
                method=method,
            )
            return
        except TimeoutError:
            self._write_proxy_response(
                self._proxy._error_response(408, "Request Timeout", "timed out reading request body"),
                method=method,
            )
            return
        except OSError:
            self.close_connection = True
            return
        incoming_headers = [(str(k), str(v)) for k, v in self.headers.items()]
        response = self._proxy.handle_http_request(method, self.path, incoming_headers, body)
        self._write_proxy_response(response, method=method)

    def do_GET(self) -> None:  # noqa: N802
        self._handle_http()

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle_http()

    def do_POST(self) -> None:  # noqa: N802
        self._handle_http()

    def do_PUT(self) -> None:  # noqa: N802
        self._handle_http()

    def do_DELETE(self) -> None:  # noqa: N802
        self._handle_http()

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle_http()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._handle_http()

    def do_CONNECT(self) -> None:  # noqa: N802
        self.close_connection = True
        upstream_sock, error_response = self._proxy.open_connect_tunnel(self.path)
        if error_response is not None or upstream_sock is None:
            self._write_proxy_response(
                error_response
                or self._proxy._error_response(502, "Bad Gateway", "CONNECT tunnel failed"),
                method="CONNECT",
            )
            return
        try:
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
        except OSError:
            with contextlib.suppress(Exception):
                upstream_sock.close()
            return
        self._proxy.relay_tunnel(self.connection, upstream_sock)


class _ChromeDevToolsPage:
    def __init__(
        self,
        chrome_path: str,
        *,
        timeout_seconds: int,
        proxy_url: str | None = None,
    ) -> None:
        self.chrome_path = chrome_path
        self.timeout_seconds = max(1, timeout_seconds)
        self.proxy_url = proxy_url
        self.port = _free_tcp_port()
        self.tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self.process: subprocess.Popen[bytes] | None = None
        self.ws: _CdpWebSocket | None = None
        self.launched = False
        self._next_id = 1
        self._last_load = 0.0
        self.executed: list[str] = []
        self.dialogs: list[str] = []
        self.console: list[str] = []
        self.page_errors: list[str] = []

    def __enter__(self) -> _ChromeDevToolsPage:
        self.tmpdir = tempfile.TemporaryDirectory(prefix="ravage-chrome-")
        cmd = _chrome_launch_args(
            self.chrome_path,
            debugging_port=self.port,
            user_data_dir=self.tmpdir.name,
            proxy_url=self.proxy_url,
        )
        self.process = subprocess.Popen(  # noqa: S603
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.launched = True
        try:
            ws_url = self._open_page_websocket_url()
            self.ws = _CdpWebSocket.connect(ws_url, timeout_seconds=self.timeout_seconds)
        except Exception:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, *_exc: object) -> None:
        with contextlib.suppress(Exception):
            if self.ws is not None:
                self.ws.close()
        if self.process is not None:
            self.process.terminate()
            with contextlib.suppress(Exception):
                self.process.wait(timeout=2)
            if self.process.poll() is None:
                with contextlib.suppress(Exception):
                    self.process.kill()
        if self.tmpdir is not None:
            self.tmpdir.cleanup()

    def prepare(self) -> None:
        self.command("Runtime.enable")
        self.command("Page.enable")
        self.command("Runtime.addBinding", {"name": EXEC_BINDING})
        self.command(
            "Page.addScriptToEvaluateOnNewDocument",
            {"source": _devtools_bootstrap_source()},
        )

    def navigate(self, url: str) -> None:
        self.command("Page.navigate", {"url": url})
        self.wait_for_load()

    def submit_form(self, url: str, method: str, fields: dict[str, str]) -> None:
        form_html = _auto_submit_form_html(url, method, fields)
        expression = (
            "document.open();"
            f"document.write({json.dumps(form_html)});"
            "document.close();"
            "document.forms[0].submit();"
        )
        self.command("Runtime.evaluate", {"expression": expression, "awaitPromise": False})
        self.wait_for_load()

    def wait_for_load(self) -> None:
        deadline = time.monotonic() + self.timeout_seconds + (_NAV_TIMEOUT_PADDING_MS / 1000)
        while time.monotonic() < deadline:
            event = self.recv(timeout=min(0.25, max(0.01, deadline - time.monotonic())))
            if event is None:
                continue
            self.process_message(event)
            if event.get("method") == "Page.loadEventFired":
                self._last_load = time.monotonic()
                return

    def wait_for_settle(self, settle_ms: int) -> None:
        deadline = time.monotonic() + max(0, settle_ms) / 1000
        while time.monotonic() < deadline:
            event = self.recv(timeout=min(0.2, max(0.01, deadline - time.monotonic())))
            if event is not None:
                self.process_message(event)

    def observation(
        self,
        *,
        url: str,
        token: str,
        origin: str,
        allow_remote_target: bool = False,
        in_scope: Sequence[str] = (),
        out_of_scope: Sequence[str] = (),
        traffic_metered: bool = False,
        metered_request_count: int = 0,
        browser_launched: bool = False,
        http_request_count_status: str = "lower_bound",
    ) -> BrowserObservation:
        final_url = self.evaluate_string("location.href")
        final_scope_error = (
            _scope_error(
                origin=origin,
                url=final_url,
                allow_remote_target=allow_remote_target,
                in_scope=in_scope,
                out_of_scope=out_of_scope,
            )
            if final_url
            else ""
        )
        title = self.evaluate_string("document.title")
        body = self.evaluate_string("document.documentElement ? document.documentElement.outerHTML : ''")
        return BrowserObservation(
            available=True,
            url=url,
            token_executed=_token_executed(token, self.executed, self.dialogs),
            final_url=final_url,
            title=_clip(title),
            executed_values=self.executed[:10],
            dialogs=self.dialogs[:10],
            console=self.console[:20],
            page_errors=self.page_errors[:10],
            body_snippet=_clip(body, _SNIPPET_CHARS),
            error=f"final browser URL outside scope: {final_scope_error}" if final_scope_error else "",
            traffic_metered=traffic_metered,
            metered_request_count=metered_request_count,
            browser_launched=browser_launched,
            http_request_count_status=http_request_count_status,
        )

    def evaluate_string(self, expression: str) -> str:
        response = self.command(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True},
        )
        result = response.get("result")
        if not isinstance(result, dict):
            return ""
        value = result.get("result")
        if not isinstance(value, dict):
            return ""
        return str(value.get("value") or "")

    def command(self, method: str, params: dict[str, object] | None = None) -> dict[str, object]:
        if self.ws is None:
            raise RuntimeError("devtools websocket is not connected")
        command_id = self._next_id
        self._next_id += 1
        self.ws.send_json({"id": command_id, "method": method, "params": params or {}})
        deadline = time.monotonic() + self.timeout_seconds + (_NAV_TIMEOUT_PADDING_MS / 1000)
        while time.monotonic() < deadline:
            message = self.recv(timeout=min(0.25, max(0.01, deadline - time.monotonic())))
            if message is None:
                continue
            if message.get("id") == command_id:
                error = message.get("error")
                if error:
                    raise RuntimeError(str(error)[:300])
                return message
            self.process_message(message)
        raise TimeoutError(f"timed out waiting for {method}")

    def recv(self, *, timeout: float) -> dict[str, object] | None:
        if self.ws is None:
            return None
        return self.ws.recv_json(timeout=timeout)

    def process_message(self, message: dict[str, object]) -> None:
        method = str(message.get("method") or "")
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        if method == "Runtime.bindingCalled":
            if params.get("name") == EXEC_BINDING:
                self.executed.append(_clip(str(params.get("payload") or "")))
        elif method == "Page.javascriptDialogOpening":
            self.dialogs.append(_clip(str(params.get("message") or "")))
            self._send_no_wait("Page.handleJavaScriptDialog", {"accept": False})
        elif method == "Runtime.consoleAPICalled":
            args = params.get("args") if isinstance(params.get("args"), list) else []
            text = " ".join(_cdp_arg_text(arg) for arg in args if isinstance(arg, dict)).strip()
            if text:
                self.console.append(_clip(text, _CONSOLE_CHARS))
        elif method == "Runtime.exceptionThrown":
            details = params.get("exceptionDetails")
            self.page_errors.append(_clip(json.dumps(details, sort_keys=True) if details else "runtime exception"))

    def _send_no_wait(self, method: str, params: dict[str, object]) -> None:
        if self.ws is None:
            return
        command_id = self._next_id
        self._next_id += 1
        self.ws.send_json({"id": command_id, "method": method, "params": params})

    def _open_page_websocket_url(self) -> str:
        deadline = time.monotonic() + self.timeout_seconds + 3
        last_error = ""
        # Always bypass ambient HTTP_PROXY/HTTPS_PROXY when speaking to Chrome's
        # local DevTools endpoint; Chrome's --proxy-server only governs browser traffic.
        direct_opener = build_opener(ProxyHandler({}))
        while time.monotonic() < deadline:
            if self.process is not None and self.process.poll() is not None:
                raise RuntimeError("chrome exited before DevTools became ready")
            try:
                request = Request(
                    f"http://127.0.0.1:{self.port}/json/new?{quote('about:blank', safe='')}",
                    method="PUT",
                )
                with direct_opener.open(request, timeout=1) as response:  # noqa: S310 - localhost CDP only.
                    payload = json.loads(response.read().decode("utf-8", errors="replace"))
                ws_url = str(payload.get("webSocketDebuggerUrl") or "")
                if ws_url:
                    return ws_url
            except Exception as exc:  # noqa: BLE001 - retry until Chrome exposes CDP.
                last_error = str(exc)
                time.sleep(0.1)
        raise TimeoutError(f"chrome devtools endpoint did not become ready: {last_error}")


class _CdpWebSocket:
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock

    @classmethod
    def connect(cls, ws_url: str, *, timeout_seconds: int) -> "_CdpWebSocket":
        parsed = urlsplit(ws_url)
        if parsed.scheme != "ws":
            raise ValueError("unsupported DevTools websocket URL")
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += f"?{parsed.query}"
        sock = socket.create_connection((host, port), timeout=max(1, timeout_seconds))
        sock.settimeout(max(1, timeout_seconds))
        key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        sock.sendall(request.encode("ascii"))
        response = _read_http_headers(sock)
        if b" 101 " not in response.split(b"\r\n", 1)[0]:
            raise RuntimeError("DevTools websocket handshake failed")
        return cls(sock)

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._send_frame(b"", opcode=0x8)
        with contextlib.suppress(Exception):
            self.sock.close()

    def send_json(self, payload: dict[str, object]) -> None:
        self._send_frame(json.dumps(payload, separators=(",", ":")).encode("utf-8"), opcode=0x1)

    def recv_json(self, *, timeout: float) -> dict[str, object] | None:
        self.sock.settimeout(timeout)
        try:
            while True:
                opcode, payload = self._recv_frame()
                if opcode == 0x1:
                    return json.loads(payload.decode("utf-8", errors="replace"))
                if opcode == 0x8:
                    return None
                if opcode == 0x9:
                    self._send_frame(payload, opcode=0xA)
        except socket.timeout:
            return None

    def _send_frame(self, payload: bytes, *, opcode: int) -> None:
        first = 0x80 | opcode
        length = len(payload)
        if length < 126:
            header = struct.pack("!BB", first, 0x80 | length)
        elif length <= 0xFFFF:
            header = struct.pack("!BBH", first, 0x80 | 126, length)
        else:
            header = struct.pack("!BBQ", first, 0x80 | 127, length)
        mask = secrets.token_bytes(4)
        masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
        self.sock.sendall(header + mask + masked)

    def _recv_frame(self) -> tuple[int, bytes]:
        header = _read_exact(self.sock, 2)
        first, second = header[0], header[1]
        opcode = first & 0x0F
        length = second & 0x7F
        if length == 126:
            length = struct.unpack("!H", _read_exact(self.sock, 2))[0]
        elif length == 127:
            length = struct.unpack("!Q", _read_exact(self.sock, 8))[0]
        masked = bool(second & 0x80)
        mask = _read_exact(self.sock, 4) if masked else b""
        payload = _read_exact(self.sock, length) if length else b""
        if masked:
            payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
        return opcode, payload


def _auto_submit_form_html(url: str, method: str, fields: dict[str, str]) -> str:
    controls = "\n".join(
        (
            '<input type="hidden" '
            f'name="{html.escape(str(name), quote=True)}" '
            f'value="{html.escape(str(value), quote=True)}">'
        )
        for name, value in fields.items()
    )
    return (
        "<!doctype html><html><body>"
        f'<form method="{html.escape(method, quote=True)}" action="{html.escape(url, quote=True)}">'
        f"{controls}</form></body></html>"
    )


def _devtools_bootstrap_source() -> str:
    return (
        "try {"
        "window.addEventListener('error', function(e) {"
        "  try { console.log('RAVAGE_PAGE_ERROR ' + (e.message || 'error')); } catch (_) {}"
        "});"
        "} catch (_) {}"
    )


def _cdp_arg_text(arg: dict[str, object]) -> str:
    if "value" in arg:
        return str(arg.get("value") or "")
    if "description" in arg:
        return str(arg.get("description") or "")
    return ""


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _read_http_headers(sock: socket.socket) -> bytes:
    chunks: list[bytes] = []
    while True:
        chunk = sock.recv(1)
        if not chunk:
            break
        chunks.append(chunk)
        if b"".join(chunks).endswith(b"\r\n\r\n"):
            break
        if len(chunks) > 16384:
            raise RuntimeError("websocket handshake headers too large")
    return b"".join(chunks)


def _read_exact(sock: socket.socket, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise RuntimeError("websocket closed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _scope_error(
    *,
    origin: str,
    url: str,
    allow_remote_target: bool = False,
    in_scope: Sequence[str] = (),
    out_of_scope: Sequence[str] = (),
) -> str:
    try:
        assert_tool_target_url(
            url,
            allow_remote_target=allow_remote_target,
        )
    except ValueError as exc:
        return str(exc)
    try:
        if not same_origin(origin, url):
            return "url is outside target origin"
    except ValueError as exc:
        return str(exc)
    if in_scope and not url_in_scope_entries(
        url,
        in_scope=in_scope,
        out_of_scope=out_of_scope,
    ):
        return "url is outside engagement scope"
    return ""


def _scoped_start_url(
    *,
    origin: str,
    page_url: str,
    request_url: str,
    allow_remote_target: bool,
    in_scope: Sequence[str],
    out_of_scope: Sequence[str],
) -> str:
    for candidate in (origin, page_url, request_url):
        if candidate and not _scope_error(
            origin=origin,
            url=candidate,
            allow_remote_target=allow_remote_target,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
        ):
            return candidate
    return request_url


def _normalize_browser_headers(
    extra_headers: Mapping[str, str] | None,
) -> dict[str, str]:
    if not extra_headers:
        return {}
    normalized: dict[str, str] = {}
    for raw_name, raw_value in extra_headers.items():
        name = str(raw_name).strip()
        value = str(raw_value).strip()
        if not name or not value:
            continue
        if name.lower() in _EXCLUDED_BROWSER_HEADERS:
            continue
        if not _HTTP_HEADER_NAME_RE.fullmatch(name):
            continue
        if any(ch in value for ch in ("\r", "\n", "\x00")):
            continue
        normalized[name] = value
    return normalized


def _cookie_domain_matches_host(cookie_domain: str, target_host: str) -> bool:
    normalized_target = target_host.strip().lower().rstrip(".")
    normalized_cookie = cookie_domain.strip().lower().lstrip(".").rstrip(".")
    if not normalized_target:
        return False
    if not normalized_cookie:
        return True
    if normalized_target == normalized_cookie:
        return True
    # Only allow parent-domain cookies when the target is a subdomain of cookie_domain
    # (never sibling subdomains or unrelated domains).
    return normalized_target.endswith(f".{normalized_cookie}")


def _normalize_browser_cookies(
    cookies: Sequence[Mapping[str, object]] | None,
    *,
    origin: str,
) -> list[dict[str, object]]:
    if not cookies:
        return []
    parsed_origin = urlsplit(origin)
    target_host = (parsed_origin.hostname or "").strip().lower()
    if not target_host:
        return []
    is_https = parsed_origin.scheme.lower() == "https"
    normalized: list[dict[str, object]] = []
    for raw_cookie in cookies:
        if not isinstance(raw_cookie, Mapping):
            continue
        name = str(raw_cookie.get("name") or "").strip()
        value = str(raw_cookie.get("value") or "")
        if not name or any(ch in name for ch in ("\r", "\n", ";", "=", "\x00")):
            continue
        if any(ch in value for ch in ("\r", "\n", "\x00")):
            continue
        raw_domain = str(raw_cookie.get("domain") or "").strip()
        if raw_domain and not _cookie_domain_matches_host(raw_domain, target_host):
            continue
        path = str(raw_cookie.get("path") or "/").strip() or "/"
        if not path.startswith("/"):
            path = "/" + path
        # Always pin the cookie to exact target_host (host-only, no leading dot)
        # so the browser cannot transmit it to any sibling/parent domain.
        cookie_record: dict[str, object] = {
            "name": name,
            "value": value,
            "domain": target_host,
            "path": path,
            "httpOnly": bool(raw_cookie.get("httpOnly", raw_cookie.get("httponly", False))),
            "secure": bool(raw_cookie.get("secure", False)) if is_https else False,
        }
        raw_same_site = str(raw_cookie.get("sameSite") or raw_cookie.get("samesite") or "").strip()
        if raw_same_site:
            candidate = raw_same_site.capitalize()
            if candidate in _VALID_SAME_SITE:
                cookie_record["sameSite"] = candidate
        normalized.append(cookie_record)
    return normalized


def _credential_secret_values(
    headers: Mapping[str, str],
    cookies: Sequence[Mapping[str, object]],
) -> tuple[str, ...]:
    secrets_set: set[str] = set()
    for value in headers.values():
        stripped = str(value).strip()
        if len(stripped) >= 6:
            secrets_set.add(stripped)
        if " " in stripped:
            scheme, _, token_part = stripped.partition(" ")
            token = token_part.strip()
            if scheme and len(token) >= 6:
                secrets_set.add(token)
    for cookie in cookies:
        value = str(cookie.get("value") or "").strip()
        if len(value) >= 6:
            secrets_set.add(value)
    return tuple(sorted(secrets_set, key=len, reverse=True))


def _redact_browser_secrets(text: str, secret_values: Sequence[str]) -> str:
    redacted = text
    for secret in secret_values:
        if secret and secret in redacted:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def _redact_browser_observation(
    observation: BrowserObservation,
    secret_values: Sequence[str],
) -> BrowserObservation:
    if not secret_values:
        return observation
    return BrowserObservation(
        available=observation.available,
        url=_redact_browser_secrets(observation.url, secret_values),
        token_executed=observation.token_executed,
        final_url=_redact_browser_secrets(observation.final_url, secret_values),
        title=_redact_browser_secrets(observation.title, secret_values),
        executed_values=[
            _redact_browser_secrets(item, secret_values) for item in observation.executed_values
        ],
        dialogs=[_redact_browser_secrets(item, secret_values) for item in observation.dialogs],
        console=[_redact_browser_secrets(item, secret_values) for item in observation.console],
        page_errors=[
            _redact_browser_secrets(item, secret_values) for item in observation.page_errors
        ],
        body_snippet=_redact_browser_secrets(observation.body_snippet, secret_values),
        error=_redact_browser_secrets(observation.error, secret_values),
        reason=_redact_browser_secrets(observation.reason, secret_values),
        traffic_metered=observation.traffic_metered,
        metered_request_count=observation.metered_request_count,
        browser_launched=observation.browser_launched,
        http_request_count_status=observation.http_request_count_status,
    )


def _cookie_path_matches(request_path: str, cookie_path: str) -> bool:
    req = request_path or "/"
    cpath = cookie_path or "/"
    if req == cpath:
        return True
    if cpath.endswith("/"):
        return req.startswith(cpath)
    return req.startswith(f"{cpath}/")


def _scoped_cookie_header_for_url(
    url: str,
    cookies: Sequence[Mapping[str, object]] | None,
) -> str:
    if not cookies:
        return ""
    parsed = urlsplit(url)
    target_host = (parsed.hostname or "").rstrip(".").lower()
    request_path = parsed.path or "/"
    is_https = parsed.scheme.lower() == "https"
    pairs: list[str] = []
    for cookie in cookies:
        name = str(cookie.get("name") or "").strip()
        if not name:
            continue
        if bool(cookie.get("secure", False)) and not is_https:
            continue
        domain = str(cookie.get("domain") or "").strip()
        if domain and not _cookie_domain_matches_host(domain, target_host):
            continue
        cookie_path = str(cookie.get("path") or "/").strip() or "/"
        if not _cookie_path_matches(request_path, cookie_path):
            continue
        pairs.append(f"{name}={cookie.get('value', '')}")
    return "; ".join(pairs)


def _resolve_scoped_redirects(  # noqa: C901, PLR0912, PLR0913
    url: str,
    *,
    origin: str,
    timeout_seconds: int,
    allow_remote_target: bool = False,
    in_scope: Sequence[str] = (),
    out_of_scope: Sequence[str] = (),
    extra_headers: Mapping[str, str] | None = None,
    cookies: Sequence[Mapping[str, object]] | None = None,
    traffic_policy: TrafficPolicyController | None = None,
    _on_metered_dispatch: Callable[[], None] | None = None,
) -> tuple[str, str]:
    opener = build_opener(ProxyHandler({}), _NoRedirectHandler)
    current = url
    for _ in range(_MAX_REDIRECTS):
        scope_error = _scope_error(
            origin=origin,
            url=current,
            allow_remote_target=allow_remote_target,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
        )
        if scope_error:
            return "", scope_error
        request_headers: dict[str, str] = {
            "User-Agent": "ravage-browser-probe/1.0",
            "Accept-Encoding": "identity",
        }
        if extra_headers:
            request_headers.update(extra_headers)
        cookie_header = _scoped_cookie_header_for_url(current, cookies)
        if cookie_header:
            request_headers["Cookie"] = cookie_header
        request = Request(
            current,
            method="GET",
            headers=request_headers,
        )

        lease = None
        lease_state = "none"
        status: int | None = None
        location: str | None = None
        try:
            if traffic_policy is not None:
                try:
                    intent = RequestIntent(
                        method="GET",
                        url=current,
                        headers=request_headers,
                        lane="browser_redirect",
                        cacheable=False,
                        retryable=False,
                        timing_sensitive=False,
                    )
                except (ValueError, TypeError) as exc:
                    return "", f"traffic policy rejected redirect probe: {exc}"
                try:
                    decision = traffic_policy.acquire(intent)
                except TrafficPolicyBlocked as exc:
                    return "", f"traffic policy blocked redirect probe: {exc}"
                except TrafficPolicyError as exc:
                    return "", f"traffic policy error during redirect probe: {exc}"
                if decision.kind is TrafficDecisionKind.BLOCKED:
                    return "", f"traffic policy blocked redirect probe: {decision.reason}"
                if decision.kind is TrafficDecisionKind.CACHE_HIT and decision.cached is not None:
                    status = int(decision.cached.status)
                    location = next(
                        (
                            str(value)
                            for name, value in decision.cached.headers.items()
                            if str(name).lower() == "location"
                        ),
                        None,
                    )
                else:
                    if decision.kind is not TrafficDecisionKind.DISPATCH or decision.lease is None:
                        return "", "traffic policy did not issue a dispatch lease for redirect probe"
                    lease = decision.lease
                    lease_state = "reserved"
                    try:
                        traffic_policy.begin_dispatch(lease)
                        lease_state = "dispatched"
                        if _on_metered_dispatch is not None:
                            _on_metered_dispatch()
                    except TrafficPolicyBlocked as exc:
                        return "", f"traffic policy blocked redirect probe: {exc}"
                    except (TimeoutError, TrafficPolicyError) as exc:
                        return "", f"traffic policy error during redirect probe: {exc}"

            if status is None:
                resp_headers: dict[str, str] = {}
                try:
                    with opener.open(request, timeout=max(1, min(timeout_seconds, 10))) as response:
                        status = int(getattr(response, "status", response.getcode()))
                        raw_headers = getattr(response, "headers", None)
                        if raw_headers is not None:
                            location = raw_headers.get("Location")
                            resp_headers = {str(k): str(v) for k, v in raw_headers.items()}
                except HTTPError as exc:
                    status = exc.code
                    raw_headers = getattr(exc, "headers", None)
                    if raw_headers is not None:
                        location = raw_headers.get("Location")
                        resp_headers = {str(k): str(v) for k, v in raw_headers.items()}
                    with contextlib.suppress(Exception):
                        exc.close()
                except (OSError, URLError, HTTPException):
                    if traffic_policy is not None and lease is not None and lease_state == "dispatched":
                        with contextlib.suppress(Exception):
                            traffic_policy.complete(
                                lease,
                                TrafficOutcome(status=None, transport_error=True),
                            )
                        lease_state = "settled"
                    return current, ""

                if traffic_policy is not None and lease is not None and lease_state == "dispatched":
                    with contextlib.suppress(Exception):
                        traffic_policy.complete(
                            lease,
                            TrafficOutcome(
                                status=status,
                                headers=resp_headers,
                                transport_error=False,
                            ),
                        )
                    lease_state = "settled"
        finally:
            if traffic_policy is not None and lease is not None:
                if lease_state == "reserved":
                    with contextlib.suppress(Exception):
                        traffic_policy.cancel(lease)
                elif lease_state == "dispatched":
                    with contextlib.suppress(Exception):
                        traffic_policy.complete(
                            lease,
                            TrafficOutcome(status=None, transport_error=True),
                        )

        if status not in _REDIRECT_STATUSES or not location:
            return current, ""
        next_url = urljoin(current, location)
        scope_error = _scope_error(
            origin=origin,
            url=next_url,
            allow_remote_target=allow_remote_target,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
        )
        if scope_error:
            return "", f"redirect target outside scope: {scope_error}"
        current = next_url
    return "", "redirect chain exceeded browser probe limit"


def _token_executed(token: str, executed: list[str], dialogs: list[str]) -> bool:
    return any(token in value for value in executed) or any(token in message for message in dialogs)


def _request_in_scope(
    origin: str,
    url: str,
    *,
    allow_remote_target: bool = False,
    in_scope: Sequence[str] = (),
    out_of_scope: Sequence[str] = (),
) -> bool:
    return (
        _scope_error(
            origin=origin,
            url=url,
            allow_remote_target=allow_remote_target,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
        )
        == ""
    )


def _guard_route(
    route: _BrowserRoute,
    origin: str,
    *,
    allow_remote_target: bool = False,
    in_scope: Sequence[str] = (),
    out_of_scope: Sequence[str] = (),
) -> None:
    request = getattr(route, "request", None)
    request_url = str(getattr(request, "url", ""))
    if _request_in_scope(
        origin,
        request_url,
        allow_remote_target=allow_remote_target,
        in_scope=in_scope,
        out_of_scope=out_of_scope,
    ):
        route.continue_()
        return
    with contextlib.suppress(Exception):
        route.abort()


def _handle_dialog(dialog: object, sink: list[str]) -> None:
    message = getattr(dialog, "message", "")
    sink.append(_clip(str(message)))
    dismiss = getattr(dialog, "dismiss", None)
    if callable(dismiss):
        # Dialog may already be handled or the page gone; dismissal is best-effort.
        with contextlib.suppress(Exception):
            dismiss()


def _console_text(message: object) -> str:
    text = str(getattr(message, "text", ""))
    return _clip(text, _CONSOLE_CHARS)


def _classify_launch_error(message: str) -> str:
    lowered = message.lower()
    if _is_backend_unavailable_error(lowered):
        return (
            "chromium not installed for playwright; run `playwright install chromium`. "
            f"detail: {message[:200]}"
        )
    return message[:300]


def _is_backend_unavailable_error(message: str) -> bool:
    lowered = message.lower()
    return "executable doesn't exist" in lowered or "playwright install" in lowered


def _clip(text: str, limit: int = 240) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"...[+{len(text) - limit}]"
