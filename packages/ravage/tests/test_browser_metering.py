from __future__ import annotations

import contextlib
import json
import socket
import sys
import threading
import types
from http.client import RemoteDisconnected
from pathlib import Path
from urllib.error import URLError
from urllib.request import ProxyHandler, Request

import pytest

import ravage.runtime.browser as browser
from ravage.traffic.policy import (
    TrafficPolicyConfig,
    TrafficPolicyController,
    TrafficPolicyMode,
)


def _open_policy(
    tmp_path: Path,
    *,
    target_url: str,
    mode: TrafficPolicyMode = TrafficPolicyMode.ENFORCE,
    max_physical_requests: int | None = None,
    max_rps: float | None = None,
    no_destructive_actions: bool = False,
    clock=None,
    sleep=None,
) -> TrafficPolicyController:
    kwargs: dict[str, object] = {}
    if clock is not None:
        kwargs["clock"] = clock
    if sleep is not None:
        kwargs["sleep"] = sleep
    return TrafficPolicyController.open(
        tmp_path / "traffic_policy.json",
        target_url=target_url,
        config=TrafficPolicyConfig(
            mode=mode,
            max_physical_requests=max_physical_requests,
            max_rps=max_rps,
            no_destructive_actions=no_destructive_actions,
        ),
        **kwargs,  # type: ignore[arg-type]
    )


def _send_raw_via_handler(
    proxy: browser._BrowserTrafficMeteringProxy,
    raw_request: bytes,
) -> bytes:
    """Exercise the real HTTP/1.1 BaseHTTPRequestHandler over an in-process socketpair."""
    assert proxy._server is not None
    client_sock, server_sock = socket.socketpair()
    client_sock.settimeout(3.0)
    server_sock.settimeout(3.0)
    errors: list[BaseException] = []

    def _run_handler() -> None:
        try:
            browser._BrowserMeteringProxyHandler(
                server_sock,
                ("127.0.0.1", 12345),
                proxy._server,
            )
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            with contextlib.suppress(OSError):
                server_sock.close()

    worker = threading.Thread(target=_run_handler, daemon=True)
    worker.start()
    try:
        client_sock.sendall(raw_request)
        chunks: list[bytes] = []
        while True:
            chunk = client_sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        with contextlib.suppress(OSError):
            client_sock.close()
        worker.join(timeout=3.0)
        assert not errors, f"proxy handler raised unexpectedly: {errors!r}"


def _parse_http_response(raw: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").split("\r\n")
    status_code = int(lines[0].split(" ", 2)[1])
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers.append((name.strip(), value.strip()))
    return status_code, headers, body


def _make_echo_upstream(
    recorded: list[dict[str, object]],
):
    def _upstream(
        method: str,
        target_url: str,
        headers: object,
        body: bytes,
        timeout: float,
    ) -> browser._ProxyUpstreamResponse:
        _ = timeout
        header_list = list(headers)  # type: ignore[arg-type]
        headers_lower = {str(k).lower(): str(v) for k, v in header_list}
        entry = {
            "method": method,
            "url": target_url,
            "headers": headers_lower,
            "body": body.decode("utf-8", errors="replace"),
        }
        recorded.append(entry)
        payload = json.dumps(
            {
                "method": method,
                "url": target_url,
                "body": body.decode("utf-8", errors="replace"),
                "x_test": headers_lower.get("x-test", ""),
                "cookie": headers_lower.get("cookie", ""),
            }
        ).encode("utf-8")
        return browser._ProxyUpstreamResponse(
            status=200,
            reason="OK",
            headers=(
                ("Content-Type", "application/json"),
                ("Set-Cookie", "a=1; Path=/"),
                ("Set-Cookie", "b=2; Path=/"),
            ),
            body=payload,
        )

    return _upstream


def test_metering_proxy_forwards_and_meters_http_get_post_and_chunked(tmp_path: Path) -> None:
    origin = "http://127.0.0.1:8080"
    recorded: list[dict[str, object]] = []
    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=10)

    with browser._BrowserTrafficMeteringProxy(
        origin=origin,
        traffic_policy=policy,
        timeout_seconds=5,
        upstream_transport=_make_echo_upstream(recorded),
    ) as proxy:
        assert proxy.port > 0
        assert proxy.proxy_url == f"http://127.0.0.1:{proxy.port}"

        raw_get = _send_raw_via_handler(
            proxy,
            (
                f"GET {origin}/search?q=hello HTTP/1.1\r\n"
                "Host: 127.0.0.1:8080\r\n"
                "X-Test: alpha\r\n"
                "Cookie: sid=xyz\r\n"
                "Proxy-Connection: keep-alive\r\n"
                "\r\n"
            ).encode("ascii"),
        )
        status, headers, body = _parse_http_response(raw_get)
        assert status == 200
        set_cookies = [v for k, v in headers if k.lower() == "set-cookie"]
        assert set_cookies == ["a=1; Path=/", "b=2; Path=/"]
        get_data = json.loads(body.decode("utf-8"))
        assert get_data == {
            "method": "GET",
            "url": f"{origin}/search?q=hello",
            "body": "",
            "x_test": "alpha",
            "cookie": "sid=xyz",
        }
        # Hop-by-hop Proxy-Connection must be stripped before upstream.
        assert "proxy-connection" not in recorded[0]["headers"]  # type: ignore[operator]

        post_body = b"name=ravage&mode=test"
        raw_post = _send_raw_via_handler(
            proxy,
            (
                f"POST {origin}/submit HTTP/1.1\r\n"
                "Host: 127.0.0.1:8080\r\n"
                "Content-Type: application/x-www-form-urlencoded\r\n"
                f"Content-Length: {len(post_body)}\r\n"
                "\r\n"
            ).encode("ascii")
            + post_body,
        )
        status, _headers, body = _parse_http_response(raw_post)
        assert status == 200
        post_data = json.loads(body.decode("utf-8"))
        assert post_data["method"] == "POST"
        assert post_data["url"] == f"{origin}/submit"
        assert post_data["body"] == "name=ravage&mode=test"

        # Chunked POST body is decoded and metered cleanly.
        raw_chunked = _send_raw_via_handler(
            proxy,
            (
                f"POST {origin}/chunked HTTP/1.1\r\n"
                "Host: 127.0.0.1:8080\r\n"
                "Transfer-Encoding: chunked\r\n"
                "\r\n"
                "5\r\nhello\r\n"
                "6\r\n world\r\n"
                "0\r\n\r\n"
            ).encode("ascii"),
        )
        status, _headers, body = _parse_http_response(raw_chunked)
        assert status == 200
        assert json.loads(body.decode("utf-8"))["body"] == "hello world"

        assert proxy.metered_request_count == 3
        assert proxy.blocked_request_count == 0
        assert proxy.connect_tunnel_count == 0

    # Clean shutdown resets port and closes server cleanly.
    assert proxy.port == 0
    assert proxy.proxy_url == ""

    snap = policy.snapshot()
    assert snap.physical_request_count == 3
    assert snap.completed_request_count == 3
    assert snap.pending_dispatch_count == 0
    assert snap.accounting_status == "exact"
    assert len(recorded) == 3


def test_metering_proxy_blocks_out_of_scope_without_forwarding_or_spending_budget(
    tmp_path: Path,
) -> None:
    origin = "http://127.0.0.1:8080"
    recorded: list[dict[str, object]] = []
    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=5)

    with browser._BrowserTrafficMeteringProxy(
        origin=origin,
        traffic_policy=policy,
        timeout_seconds=5,
        in_scope=[f"{origin}/app"],
        out_of_scope=[f"{origin}/app/admin"],
        upstream_transport=_make_echo_upstream(recorded),
    ) as proxy:
        # Different port on loopback -> 403, never forwarded.
        raw_other = _send_raw_via_handler(
            proxy,
            b"GET http://127.0.0.1:9999/leak HTTP/1.1\r\nHost: 127.0.0.1:9999\r\n\r\n",
        )
        status, headers, _ = _parse_http_response(raw_other)
        assert status == 403
        assert dict((k.lower(), v) for k, v in headers).get("x-ravage-proxy-blocked") == "scope"

        # External host -> 403, never forwarded.
        raw_ext = _send_raw_via_handler(
            proxy,
            b"GET http://evil.example/steal HTTP/1.1\r\nHost: evil.example\r\n\r\n",
        )
        status, headers, _ = _parse_http_response(raw_ext)
        assert status == 403
        assert dict((k.lower(), v) for k, v in headers).get("x-ravage-proxy-blocked") == "scope"

        # Explicit out_of_scope path on target origin -> 403.
        raw_oos = _send_raw_via_handler(
            proxy,
            f"GET {origin}/app/admin HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n".encode("ascii"),
        )
        status, _, _ = _parse_http_response(raw_oos)
        assert status == 403

        # Self-loop targeting proxy's own bound port -> 403.
        raw_loop = _send_raw_via_handler(
            proxy,
            f"GET {proxy.proxy_url}/self HTTP/1.1\r\nHost: 127.0.0.1:{proxy.port}\r\n\r\n".encode(
                "ascii"
            ),
        )
        status, _, _ = _parse_http_response(raw_loop)
        assert status == 403

        assert proxy.metered_request_count == 0
        assert proxy.blocked_request_count == 4

    assert recorded == []
    assert policy.snapshot().physical_request_count == 0


def test_metering_proxy_enforces_max_physical_requests_and_blocks_excess(tmp_path: Path) -> None:
    origin = "http://127.0.0.1:8080"
    recorded: list[dict[str, object]] = []
    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=2)

    with browser._BrowserTrafficMeteringProxy(
        origin=origin,
        traffic_policy=policy,
        timeout_seconds=5,
        upstream_transport=_make_echo_upstream(recorded),
    ) as proxy:
        for idx in range(2):
            raw = _send_raw_via_handler(
                proxy,
                f"GET {origin}/item/{idx} HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n".encode("ascii"),
            )
            status, _, _ = _parse_http_response(raw)
            assert status == 200

        raw_blocked = _send_raw_via_handler(
            proxy,
            f"GET {origin}/item/2 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n".encode("ascii"),
        )
        status, headers, body = _parse_http_response(raw_blocked)
        assert status == 429
        assert (
            dict((k.lower(), v) for k, v in headers).get("x-ravage-proxy-blocked")
            == "traffic_policy"
        )
        assert "whole-run physical request limit reached" in body.decode("utf-8")

        assert proxy.metered_request_count == 2
        assert proxy.blocked_request_count == 1

    assert len(recorded) == 2
    snap = policy.snapshot()
    assert snap.physical_request_count == 2
    assert snap.completed_request_count == 2
    assert snap.blocked_count == 1


def test_metering_proxy_enforces_max_rps_pacing(tmp_path: Path) -> None:
    now = [1000.0]
    sleeps: list[float] = []

    def fake_clock() -> float:
        return now[0]

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    origin = "http://127.0.0.1:8080"
    policy = _open_policy(
        tmp_path,
        target_url=origin,
        max_physical_requests=5,
        max_rps=2.0,
        clock=fake_clock,
        sleep=fake_sleep,
    )
    recorded: list[dict[str, object]] = []
    proxy = browser._BrowserTrafficMeteringProxy(
        origin=origin,
        traffic_policy=policy,
        upstream_transport=_make_echo_upstream(recorded),
    )

    resp1 = proxy.handle_http_request("GET", f"{origin}/one", [("Host", "127.0.0.1:8080")])
    resp2 = proxy.handle_http_request("GET", f"{origin}/two", [("Host", "127.0.0.1:8080")])

    assert resp1.status == 200
    assert resp2.status == 200
    assert [item["url"] for item in recorded] == [f"{origin}/one", f"{origin}/two"]
    assert sleeps and sum(sleeps) == pytest.approx(0.5, abs=0.02)
    assert proxy.metered_request_count == 2
    assert policy.snapshot().completed_request_count == 2


def test_metering_proxy_connect_tunnels_in_scope_and_rejects_out_of_scope(tmp_path: Path) -> None:
    https_origin = "https://127.0.0.1:8443"
    policy = _open_policy(
        tmp_path,
        target_url=https_origin,
        mode=TrafficPolicyMode.OBSERVE,
    )
    connect_targets: list[tuple[str, int]] = []

    def _in_process_connect(host: str, port: int, timeout: float) -> socket.socket:
        _ = timeout
        connect_targets.append((host, port))
        proxy_end, upstream_end = socket.socketpair()

        def _echo_peer() -> None:
            with upstream_end:
                upstream_end.settimeout(2.0)
                data = upstream_end.recv(4096)
                if data:
                    upstream_end.sendall(b"ECHO:" + data)

        threading.Thread(target=_echo_peer, daemon=True).start()
        return proxy_end

    with browser._BrowserTrafficMeteringProxy(
        origin=https_origin,
        traffic_policy=policy,
        timeout_seconds=3,
        connect_opener=_in_process_connect,
    ) as proxy:
        # 1) Out-of-scope CONNECT must be rejected with 403 and never open upstream.
        raw_oos = _send_raw_via_handler(
            proxy,
            b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
        )
        status, headers, _ = _parse_http_response(raw_oos)
        assert status == 403
        assert dict((k.lower(), v) for k, v in headers).get("x-ravage-proxy-blocked") == "scope"
        assert connect_targets == []

        # 2) In-scope CONNECT in OBSERVE mode records unmetered action (downgrading
        #    ledger accounting_status to "lower_bound") and bidirectionally relays bytes.
        assert proxy._server is not None
        client_sock, server_sock = socket.socketpair()
        client_sock.settimeout(3.0)
        server_sock.settimeout(3.0)
        worker = threading.Thread(
            target=lambda: browser._BrowserMeteringProxyHandler(
                server_sock,
                ("127.0.0.1", 12345),
                proxy._server,
            ),
            daemon=True,
        )
        worker.start()
        try:
            client_sock.sendall(
                b"CONNECT 127.0.0.1:8443 HTTP/1.1\r\nHost: 127.0.0.1:8443\r\n\r\n"
            )
            header = b""
            while b"\r\n\r\n" not in header:
                chunk = client_sock.recv(1024)
                assert chunk
                header += chunk
            assert header.startswith(b"HTTP/1.1 200 ")
            client_sock.sendall(b"hello-tunnel")
            echoed = client_sock.recv(4096)
            assert echoed == b"ECHO:hello-tunnel"
        finally:
            with contextlib.suppress(OSError):
                client_sock.close()
            worker.join(timeout=3.0)
            with contextlib.suppress(OSError):
                server_sock.close()

        assert connect_targets == [("127.0.0.1", 8443)]
        assert proxy.metered_request_count == 1
        assert proxy.connect_tunnel_count == 1
        assert proxy.blocked_request_count == 1

    snap = policy.snapshot()
    assert snap.physical_request_count == 1
    assert snap.completed_request_count == 1
    assert snap.unmetered_action_count == 1
    assert snap.accounting_status == "lower_bound"


def test_metering_proxy_connect_fails_closed_in_enforce_and_non_destructive_modes(
    tmp_path: Path,
) -> None:
    https_origin = "https://127.0.0.1:8443"
    opened_sockets: list[tuple[str, int]] = []

    def _unexpected_connect(host: str, port: int, timeout: float) -> socket.socket:
        _ = timeout
        opened_sockets.append((host, port))
        raise AssertionError("CONNECT must not open upstream socket when blocked by policy")

    # 1) ENFORCE mode must fail closed with 429 and zero sockets opened.
    enforce_policy = _open_policy(
        tmp_path / "enforce",
        target_url=https_origin,
        mode=TrafficPolicyMode.ENFORCE,
        max_physical_requests=5,
    )
    with browser._BrowserTrafficMeteringProxy(
        origin=https_origin,
        traffic_policy=enforce_policy,
        timeout_seconds=3,
        connect_opener=_unexpected_connect,
    ) as proxy:
        raw = _send_raw_via_handler(
            proxy,
            b"CONNECT 127.0.0.1:8443 HTTP/1.1\r\nHost: 127.0.0.1:8443\r\n\r\n",
        )
        status, headers, body = _parse_http_response(raw)
        assert status == 429
        assert (
            dict((k.lower(), v) for k, v in headers).get("x-ravage-proxy-blocked")
            == "traffic_policy"
        )
        assert "unmetered" in body.decode("utf-8").lower()
        assert proxy.metered_request_count == 0
        assert proxy.connect_tunnel_count == 0
        assert proxy.blocked_request_count == 1

    assert opened_sockets == []
    enforce_snap = enforce_policy.snapshot()
    assert enforce_snap.physical_request_count == 0
    assert enforce_snap.unmetered_action_count == 0
    assert enforce_snap.blocked_count == 1
    assert enforce_snap.accounting_status == "exact"

    # 2) OBSERVE mode with no_destructive_actions=True must also fail closed with 429.
    nodest_policy = _open_policy(
        tmp_path / "nodest",
        target_url=https_origin,
        mode=TrafficPolicyMode.OBSERVE,
        no_destructive_actions=True,
    )
    with browser._BrowserTrafficMeteringProxy(
        origin=https_origin,
        traffic_policy=nodest_policy,
        timeout_seconds=3,
        connect_opener=_unexpected_connect,
    ) as proxy:
        raw = _send_raw_via_handler(
            proxy,
            b"CONNECT 127.0.0.1:8443 HTTP/1.1\r\nHost: 127.0.0.1:8443\r\n\r\n",
        )
        status, headers, _ = _parse_http_response(raw)
        assert status == 429
        assert (
            dict((k.lower(), v) for k, v in headers).get("x-ravage-proxy-blocked")
            == "traffic_policy"
        )

    assert opened_sockets == []
    nodest_snap = nodest_policy.snapshot()
    assert nodest_snap.physical_request_count == 0
    assert nodest_snap.blocked_count == 1
    assert nodest_snap.accounting_status == "exact"


def test_metering_proxy_rejects_connect_for_plain_http_origin(tmp_path: Path) -> None:
    origin = "http://127.0.0.1:8080"
    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=5)
    proxy = browser._BrowserTrafficMeteringProxy(origin=origin, traffic_policy=policy)

    sock, error_resp = proxy.open_connect_tunnel("127.0.0.1:8080")
    assert sock is None
    assert error_resp is not None
    assert error_resp.status == 403
    assert policy.snapshot().physical_request_count == 0


def test_metering_proxy_completes_lease_on_upstream_transport_error(tmp_path: Path) -> None:
    origin = "http://127.0.0.1:8080"
    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=5)

    def failing_upstream(*_args: object) -> browser._ProxyUpstreamResponse:
        raise ConnectionRefusedError("upstream down")

    proxy = browser._BrowserTrafficMeteringProxy(
        origin=origin,
        traffic_policy=policy,
        upstream_transport=failing_upstream,
    )
    resp = proxy.handle_http_request("GET", f"{origin}/down", [("Host", "127.0.0.1:8080")])

    assert resp.status == 502
    assert proxy.metered_request_count == 1
    snap = policy.snapshot()
    assert snap.physical_request_count == 1
    assert snap.completed_request_count == 1
    assert snap.pending_dispatch_count == 0


def test_resolve_scoped_redirects_meters_every_hop_and_respects_policy_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = "http://127.0.0.1:8000"

    class _FakeResp:
        def __init__(self, status: int, location: str = "") -> None:
            self.status = status
            self.headers = {"Location": location} if location else {}

        def getcode(self) -> int:
            return self.status

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    opened_urls: list[str] = []
    responses = [_FakeResp(302, "/step2"), _FakeResp(302, "/final"), _FakeResp(200)]

    class _FakeOpener:
        def open(self, request: Request, timeout: float = 5) -> _FakeResp:
            _ = timeout
            opened_urls.append(request.full_url)
            return responses.pop(0)

    monkeypatch.setattr(browser, "build_opener", lambda *_handlers: _FakeOpener())

    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=5)
    dispatches: list[int] = []
    resolved, error = browser._resolve_scoped_redirects(
        f"{origin}/start",
        origin=origin,
        timeout_seconds=5,
        traffic_policy=policy,
        _on_metered_dispatch=lambda: dispatches.append(1),
    )

    assert error == ""
    assert resolved == f"{origin}/final"
    assert opened_urls == [f"{origin}/start", f"{origin}/step2", f"{origin}/final"]
    assert len(dispatches) == 3
    snap = policy.snapshot()
    assert snap.physical_request_count == 3
    assert snap.completed_request_count == 3
    assert snap.pending_dispatch_count == 0


def test_resolve_scoped_redirects_stops_immediately_on_traffic_policy_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = "http://127.0.0.1:8000"

    class _FakeResp:
        def __init__(self, status: int, location: str = "") -> None:
            self.status = status
            self.headers = {"Location": location} if location else {}

        def getcode(self) -> int:
            return self.status

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    opened_urls: list[str] = []
    responses = [_FakeResp(302, "/step2"), _FakeResp(200)]

    class _FakeOpener:
        def open(self, request: Request, timeout: float = 5) -> _FakeResp:
            _ = timeout
            opened_urls.append(request.full_url)
            return responses.pop(0)

    monkeypatch.setattr(browser, "build_opener", lambda *_handlers: _FakeOpener())

    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=1)
    resolved, error = browser._resolve_scoped_redirects(
        f"{origin}/start",
        origin=origin,
        timeout_seconds=5,
        traffic_policy=policy,
    )

    assert resolved == ""
    assert "traffic policy blocked redirect probe" in error
    assert "whole-run physical request limit reached" in error
    assert opened_urls == [f"{origin}/start"]
    snap = policy.snapshot()
    assert snap.physical_request_count == 1
    assert snap.completed_request_count == 1
    assert snap.blocked_count == 1


def test_resolve_scoped_redirects_blocks_non_destructive_query_before_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = "http://127.0.0.1:8000"
    called = False

    class _UnexpectedOpener:
        def open(self, *_args: object, **_kwargs: object) -> object:
            nonlocal called
            called = True
            raise AssertionError("opener must not be called when policy blocks intent")

    monkeypatch.setattr(browser, "build_opener", lambda *_handlers: _UnexpectedOpener())
    policy = _open_policy(
        tmp_path,
        target_url=origin,
        no_destructive_actions=True,
    )
    resolved, error = browser._resolve_scoped_redirects(
        f"{origin}/search?q=1",
        origin=origin,
        timeout_seconds=5,
        traffic_policy=policy,
    )
    assert called is False
    assert resolved == ""
    assert "traffic policy blocked redirect probe" in error
    assert policy.snapshot().physical_request_count == 0
    assert policy.snapshot().blocked_count == 1


def test_resolve_scoped_redirects_completes_lease_on_transport_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = "http://127.0.0.1:8000"

    class _FailingOpener:
        def open(self, *_args: object, **_kwargs: object) -> object:
            raise URLError("connection refused")

    monkeypatch.setattr(browser, "build_opener", lambda *_handlers: _FailingOpener())
    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=5)

    resolved, error = browser._resolve_scoped_redirects(
        f"{origin}/start",
        origin=origin,
        timeout_seconds=5,
        traffic_policy=policy,
    )
    assert resolved == f"{origin}/start"
    assert error == ""
    snap = policy.snapshot()
    assert snap.physical_request_count == 1
    assert snap.completed_request_count == 1
    assert snap.pending_dispatch_count == 0


def test_chrome_and_playwright_launch_args_include_proxy_and_loopback_bypass() -> None:
    unmetered_chrome = browser._chrome_launch_args(
        "/usr/bin/chrome",
        debugging_port=9222,
        user_data_dir="/tmp/profile",
    )
    assert "--remote-debugging-port=9222" in unmetered_chrome
    assert not any(arg.startswith("--proxy-server=") for arg in unmetered_chrome)
    assert "--proxy-bypass-list=<-loopback>" not in unmetered_chrome

    metered_chrome = browser._chrome_launch_args(
        "/usr/bin/chrome",
        debugging_port=9222,
        user_data_dir="/tmp/profile",
        proxy_url="http://127.0.0.1:43210",
    )
    assert "--remote-debugging-port=9222" in metered_chrome
    assert "--proxy-server=http://127.0.0.1:43210" in metered_chrome
    assert "--proxy-bypass-list=<-loopback>" in metered_chrome
    assert metered_chrome[-1] == "about:blank"

    unmetered_pw = browser._playwright_chromium_launch_args()
    assert not any(arg.startswith("--proxy-server=") for arg in unmetered_pw)
    assert "--proxy-bypass-list=<-loopback>" not in unmetered_pw

    metered_pw = browser._playwright_chromium_launch_args(proxy_url="http://127.0.0.1:43210")
    assert "--proxy-server=http://127.0.0.1:43210" in metered_pw
    assert "--proxy-bypass-list=<-loopback>" in metered_pw


def test_chrome_devtools_websocket_discovery_bypasses_ambient_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_handlers: list[object] = []

    class _FakeResp:
        def read(self) -> bytes:
            return json.dumps(
                {"webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/1"}
            ).encode()

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    class _FakeOpener:
        def open(self, request: Request, timeout: float = 1) -> _FakeResp:
            _ = timeout
            assert request.full_url.startswith("http://127.0.0.1:")
            return _FakeResp()

    def _fake_build_opener(*handlers: object) -> _FakeOpener:
        seen_handlers.extend(handlers)
        return _FakeOpener()

    monkeypatch.setattr(browser, "build_opener", _fake_build_opener)
    page = browser._ChromeDevToolsPage(
        "/usr/bin/chrome",
        timeout_seconds=2,
        proxy_url="http://127.0.0.1:55555",
    )
    ws_url = page._open_page_websocket_url()

    assert ws_url == "ws://127.0.0.1:9222/devtools/page/1"
    assert any(isinstance(h, ProxyHandler) and h.proxies == {} for h in seen_handlers)


def _install_fake_playwright(
    monkeypatch: pytest.MonkeyPatch,
    *,
    recorded_launch_args: list[list[str]],
    on_goto: object = None,
) -> None:
    class _FakePage:
        def __init__(self, proxy_url: str) -> None:
            self.url = ""
            self._proxy_url = proxy_url
            self._binding = None

        def expose_function(self, name: str, fn: object) -> None:
            if name == browser.EXEC_BINDING:
                self._binding = fn

        def on(self, _event: str, _handler: object) -> None:
            return None

        def goto(self, url: str, **_kwargs: object) -> None:
            self.url = url
            if callable(on_goto):
                on_goto(url, self._proxy_url)

        def set_content(self, _html: str, **_kwargs: object) -> None:
            return None

        def evaluate(self, _expr: str) -> None:
            return None

        def wait_for_load_state(self, _state: str, **_kwargs: object) -> None:
            return None

        def wait_for_timeout(self, _ms: int) -> None:
            return None

        def title(self) -> str:
            return "Test Page"

        def content(self) -> str:
            return "<html><body>rendered</body></html>"

    class _FakeContext:
        def __init__(self, proxy_url: str) -> None:
            self._proxy_url = proxy_url

        def add_cookies(self, _cookies: list[dict[str, object]]) -> None:
            return None

        def route(self, _pattern: str, _handler: object) -> None:
            return None

        def new_page(self) -> _FakePage:
            return _FakePage(self._proxy_url)

    class _FakeBrowser:
        def __init__(self, proxy_url: str) -> None:
            self._proxy_url = proxy_url

        def new_context(self, **_kwargs: object) -> _FakeContext:
            return _FakeContext(self._proxy_url)

        def close(self) -> None:
            return None

    class _FakeChromium:
        def launch(self, **kwargs: object) -> _FakeBrowser:
            args = list(kwargs.get("args") or [])  # type: ignore[arg-type]
            recorded_launch_args.append(args)
            proxy_url = next(
                (arg.split("=", 1)[1] for arg in args if arg.startswith("--proxy-server=")),
                "",
            )
            return _FakeBrowser(proxy_url)

    class _FakeManager:
        def __enter__(self) -> object:
            return types.SimpleNamespace(chromium=_FakeChromium())

        def __exit__(self, *_exc: object) -> None:
            return None

    fake_sync_api = types.ModuleType("playwright.sync_api")
    fake_sync_api.Error = RuntimeError  # type: ignore[attr-defined]
    fake_sync_api.TimeoutError = TimeoutError  # type: ignore[attr-defined]
    fake_sync_api.sync_playwright = lambda: _FakeManager()  # type: ignore[attr-defined]
    fake_playwright = types.ModuleType("playwright")
    fake_playwright.sync_api = fake_sync_api  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", fake_playwright)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)


def test_render_url_reports_honest_metering_metadata_for_metered_and_unmetered_runs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = "http://127.0.0.1:8080"
    recorded_upstream: list[dict[str, object]] = []
    active_proxies: list[browser._BrowserTrafficMeteringProxy] = []
    real_proxy_cls = browser._BrowserTrafficMeteringProxy

    class _CapturingProxy(real_proxy_cls):
        def __init__(self, **kwargs: object) -> None:
            kwargs["upstream_transport"] = _make_echo_upstream(recorded_upstream)
            super().__init__(**kwargs)  # type: ignore[arg-type]
            active_proxies.append(self)

    class _FakeRedirectResp:
        status = 200
        headers: dict[str, str] = {}

        def getcode(self) -> int:
            return 200

        def __enter__(self) -> _FakeRedirectResp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    class _FakeRedirectOpener:
        def open(self, *_args: object, **_kwargs: object) -> _FakeRedirectResp:
            return _FakeRedirectResp()

    monkeypatch.setattr(browser, "_BrowserTrafficMeteringProxy", _CapturingProxy)
    monkeypatch.setattr(browser, "build_opener", lambda *_handlers: _FakeRedirectOpener())

    launch_args_seen: list[list[str]] = []

    def _simulate_browser_fetch(url: str, proxy_url: str) -> None:
        if proxy_url and active_proxies:
            proxy = active_proxies[-1]
            assert proxy.proxy_url == proxy_url
            resp = proxy.handle_http_request("GET", url, [("Host", "127.0.0.1:8080")])
            assert resp.status == 200

    _install_fake_playwright(
        monkeypatch,
        recorded_launch_args=launch_args_seen,
        on_goto=_simulate_browser_fetch,
    )

    # 1) Unmetered run (traffic_policy=None) must honestly report lower_bound / False.
    unmetered = browser.render_url(
        f"{origin}/page",
        token="TOK",
        origin=origin,
        timeout_seconds=5,
    )
    assert unmetered.available is True
    assert unmetered.traffic_metered is False
    assert unmetered.metered_request_count == 0
    assert unmetered.browser_launched is True
    assert unmetered.http_request_count_status == "lower_bound"
    assert not any(arg.startswith("--proxy-server=") for arg in launch_args_seen[-1])

    # 2) Metered run (traffic_policy active) meters both redirect preflight + browser
    # request through policy and reports exact / True.
    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=10)
    metered = browser.render_url(
        f"{origin}/page?x=1",
        token="TOK",
        origin=origin,
        timeout_seconds=5,
        extra_headers={"Authorization": "Bearer secret_jwt_token_12345"},
        traffic_policy=policy,
    )
    assert metered.available is True
    assert metered.traffic_metered is True
    assert metered.browser_launched is True
    assert metered.http_request_count_status == "exact"
    # 1 redirect preflight GET + 1 proxied browser GET = 2 exact physical requests.
    assert metered.metered_request_count == 2
    assert policy.snapshot().physical_request_count == 2
    assert policy.snapshot().completed_request_count == 2
    assert any(arg.startswith("--proxy-server=http://127.0.0.1:") for arg in launch_args_seen[-1])
    assert "--proxy-bypass-list=<-loopback>" in launch_args_seen[-1]
    # Proxy shut down cleanly on exit.
    assert active_proxies[-1].port == 0

    payload = metered.to_json()
    assert payload["traffic_metered"] is True
    assert payload["metered_request_count"] == 2
    assert payload["browser_launched"] is True
    assert payload["http_request_count_status"] == "exact"
    assert "secret_jwt_token_12345" not in json.dumps(payload)


def test_render_url_chrome_devtools_fallback_passes_proxy_and_reports_honest_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = "http://127.0.0.1:8080"
    recorded_upstream: list[dict[str, object]] = []
    active_proxies: list[browser._BrowserTrafficMeteringProxy] = []
    real_proxy_cls = browser._BrowserTrafficMeteringProxy

    class _CapturingProxy(real_proxy_cls):
        def __init__(self, **kwargs: object) -> None:
            kwargs["upstream_transport"] = _make_echo_upstream(recorded_upstream)
            super().__init__(**kwargs)  # type: ignore[arg-type]
            active_proxies.append(self)

    class _FakeRedirectResp:
        status = 200
        headers: dict[str, str] = {}

        def getcode(self) -> int:
            return 200

        def __enter__(self) -> _FakeRedirectResp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    class _FakeRedirectOpener:
        def open(self, *_args: object, **_kwargs: object) -> _FakeRedirectResp:
            return _FakeRedirectResp()

    seen_proxy_urls: list[str | None] = []

    class _FakeCdpPage:
        def __init__(
            self,
            chrome_path: str,
            *,
            timeout_seconds: int,
            proxy_url: str | None = None,
        ) -> None:
            _ = chrome_path, timeout_seconds
            self.proxy_url = proxy_url
            self.launched = False
            seen_proxy_urls.append(proxy_url)

        def __enter__(self) -> _FakeCdpPage:
            self.launched = True
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def prepare(self) -> None:
            return None

        def navigate(self, url: str) -> None:
            if self.proxy_url and active_proxies:
                resp = active_proxies[-1].handle_http_request(
                    "GET", url, [("Host", "127.0.0.1:8080")]
                )
                assert resp.status == 200

        def wait_for_settle(self, _ms: int) -> None:
            return None

        def observation(
            self,
            *,
            url: str,
            token: str,
            origin: str,
            allow_remote_target: bool = False,
            in_scope: object = (),
            out_of_scope: object = (),
            traffic_metered: bool = False,
            metered_request_count: int = 0,
            browser_launched: bool = False,
            http_request_count_status: str = "lower_bound",
        ) -> browser.BrowserObservation:
            _ = token, origin, allow_remote_target, in_scope, out_of_scope
            return browser.BrowserObservation(
                available=True,
                url=url,
                final_url=url,
                traffic_metered=traffic_metered,
                metered_request_count=metered_request_count,
                browser_launched=browser_launched,
                http_request_count_status=http_request_count_status,
            )

    monkeypatch.setattr(browser, "_BrowserTrafficMeteringProxy", _CapturingProxy)
    monkeypatch.setattr(browser, "build_opener", lambda *_handlers: _FakeRedirectOpener())
    monkeypatch.setattr(
        browser,
        "_playwright_backend_status",
        lambda: browser.BrowserStatus(available=False, reason="playwright missing"),
    )
    monkeypatch.setattr(browser, "_chrome_executable", lambda: "/usr/bin/chrome")
    monkeypatch.setattr(browser, "_ChromeDevToolsPage", _FakeCdpPage)

    # Unmetered fallback
    unmetered = browser.render_url(
        f"{origin}/cdp",
        token="TOK",
        origin=origin,
        timeout_seconds=5,
    )
    assert seen_proxy_urls[-1] is None
    assert unmetered.traffic_metered is False
    assert unmetered.metered_request_count == 0
    assert unmetered.browser_launched is True
    assert unmetered.http_request_count_status == "lower_bound"

    # Metered fallback
    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=10)
    metered = browser.render_url(
        f"{origin}/cdp",
        token="TOK",
        origin=origin,
        timeout_seconds=5,
        traffic_policy=policy,
    )
    assert seen_proxy_urls[-1] is not None
    assert seen_proxy_urls[-1].startswith("http://127.0.0.1:")
    assert metered.traffic_metered is True
    assert metered.metered_request_count == 2
    assert metered.browser_launched is True
    assert metered.http_request_count_status == "exact"
    assert policy.snapshot().physical_request_count == 2
    assert active_proxies[-1].port == 0


def test_render_url_fails_closed_when_metering_proxy_cannot_start(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = "http://127.0.0.1:8080"
    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=5)
    launch_args_seen: list[list[str]] = []
    _install_fake_playwright(monkeypatch, recorded_launch_args=launch_args_seen)
    monkeypatch.setattr(browser, "_resolve_scoped_redirects", lambda u, **_kw: (u, ""))

    def _fail_start(self: object) -> None:
        _ = self
        raise OSError("cannot bind loopback port")

    monkeypatch.setattr(browser._BrowserTrafficMeteringProxy, "start", _fail_start)

    obs = browser.render_url(
        f"{origin}/test",
        token="TOK",
        origin=origin,
        traffic_policy=policy,
    )
    assert obs.browser_launched is False
    assert obs.traffic_metered is True
    assert obs.http_request_count_status == "exact"
    assert "metering proxy failed to start" in obs.error
    assert launch_args_seen == []


def test_render_url_reports_lower_bound_when_opaque_connect_tunnel_was_used(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    https_origin = "https://127.0.0.1:8443"
    policy = _open_policy(
        tmp_path,
        target_url=https_origin,
        mode=TrafficPolicyMode.OBSERVE,
    )
    active_proxies: list[browser._BrowserTrafficMeteringProxy] = []
    real_proxy_cls = browser._BrowserTrafficMeteringProxy

    def _in_process_connect(_host: str, _port: int, _timeout: float) -> socket.socket:
        sock_a, sock_b = socket.socketpair()
        sock_b.close()
        return sock_a

    class _CapturingProxy(real_proxy_cls):
        def __init__(self, **kwargs: object) -> None:
            kwargs["connect_opener"] = _in_process_connect
            super().__init__(**kwargs)  # type: ignore[arg-type]
            active_proxies.append(self)

    monkeypatch.setattr(browser, "_BrowserTrafficMeteringProxy", _CapturingProxy)
    launch_args_seen: list[list[str]] = []

    def _open_connect_tunnel(_url: str, _proxy_url: str) -> None:
        sock, err = active_proxies[-1].open_connect_tunnel("127.0.0.1:8443")
        assert err is None
        assert sock is not None
        sock.close()

    _install_fake_playwright(
        monkeypatch,
        recorded_launch_args=launch_args_seen,
        on_goto=_open_connect_tunnel,
    )
    monkeypatch.setattr(browser, "_resolve_scoped_redirects", lambda u, **_kw: (u, ""))

    obs = browser.render_url(
        f"{https_origin}/app",
        token="TOK",
        origin=https_origin,
        traffic_policy=policy,
    )
    assert obs.traffic_metered is True
    assert obs.browser_launched is True
    assert obs.metered_request_count == 1
    assert obs.http_request_count_status == "lower_bound"
    snap = policy.snapshot()
    assert snap.unmetered_action_count == 1
    assert snap.accounting_status == "lower_bound"


def test_render_request_post_meters_through_proxy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = "http://127.0.0.1:8080"
    recorded_upstream: list[dict[str, object]] = []
    active_proxies: list[browser._BrowserTrafficMeteringProxy] = []
    real_proxy_cls = browser._BrowserTrafficMeteringProxy

    class _CapturingProxy(real_proxy_cls):
        def __init__(self, **kwargs: object) -> None:
            kwargs["upstream_transport"] = _make_echo_upstream(recorded_upstream)
            super().__init__(**kwargs)  # type: ignore[arg-type]
            active_proxies.append(self)

    monkeypatch.setattr(browser, "_BrowserTrafficMeteringProxy", _CapturingProxy)
    launch_args_seen: list[list[str]] = []

    def _simulate_post_flow(start_url: str, proxy_url: str) -> None:
        proxy = active_proxies[-1]
        assert proxy.proxy_url == proxy_url
        r1 = proxy.handle_http_request("GET", start_url, [("Host", "127.0.0.1:8080")])
        assert r1.status == 200
        r2 = proxy.handle_http_request(
            "POST",
            f"{origin}/submit",
            [
                ("Host", "127.0.0.1:8080"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            b"q=1",
        )
        assert r2.status == 200

    _install_fake_playwright(
        monkeypatch,
        recorded_launch_args=launch_args_seen,
        on_goto=_simulate_post_flow,
    )
    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=10)

    obs = browser.render_request(
        f"{origin}/submit",
        method="POST",
        fields={"q": "1"},
        token="TOK",
        origin=origin,
        timeout_seconds=5,
        traffic_policy=policy,
    )
    assert obs.available is True
    assert obs.traffic_metered is True
    assert obs.browser_launched is True
    assert obs.metered_request_count == 2
    assert obs.http_request_count_status == "exact"
    assert policy.snapshot().physical_request_count == 2
    assert "--proxy-bypass-list=<-loopback>" in launch_args_seen[-1]
    assert active_proxies[-1].port == 0


def test_render_url_does_not_launch_browser_when_redirect_preflight_is_policy_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = "http://127.0.0.1:8080"
    launch_args_seen: list[list[str]] = []
    _install_fake_playwright(monkeypatch, recorded_launch_args=launch_args_seen)

    class _FakeResp:
        status = 302
        headers = {"Location": "/next"}

        def getcode(self) -> int:
            return 302

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    class _FakeOpener:
        def open(self, *_args: object, **_kwargs: object) -> _FakeResp:
            return _FakeResp()

    monkeypatch.setattr(browser, "build_opener", lambda *_handlers: _FakeOpener())
    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=1)

    obs = browser.render_url(
        f"{origin}/start",
        token="TOK",
        origin=origin,
        traffic_policy=policy,
    )
    assert obs.browser_launched is False
    assert obs.traffic_metered is True
    assert obs.metered_request_count == 1
    assert obs.http_request_count_status == "exact"
    assert "traffic policy blocked redirect probe" in obs.error
    assert launch_args_seen == []


def test_render_request_chrome_devtools_fallback_meters_post_via_proxy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = "http://127.0.0.1:8080"
    recorded_upstream: list[dict[str, object]] = []
    active_proxies: list[browser._BrowserTrafficMeteringProxy] = []
    real_proxy_cls = browser._BrowserTrafficMeteringProxy

    class _CapturingProxy(real_proxy_cls):
        def __init__(self, **kwargs: object) -> None:
            kwargs["upstream_transport"] = _make_echo_upstream(recorded_upstream)
            super().__init__(**kwargs)  # type: ignore[arg-type]
            active_proxies.append(self)

    class _FakeCdpPage:
        def __init__(
            self,
            chrome_path: str,
            *,
            timeout_seconds: int,
            proxy_url: str | None = None,
        ) -> None:
            _ = chrome_path, timeout_seconds
            self.proxy_url = proxy_url
            self.launched = False

        def __enter__(self) -> _FakeCdpPage:
            self.launched = True
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def prepare(self) -> None:
            return None

        def navigate(self, url: str) -> None:
            assert self.proxy_url and self.proxy_url.startswith("http://127.0.0.1:")
            resp = active_proxies[-1].handle_http_request("GET", url, [("Host", "127.0.0.1:8080")])
            assert resp.status == 200

        def submit_form(self, url: str, method: str, fields: dict[str, str]) -> None:
            body = "&".join(f"{k}={v}" for k, v in fields.items()).encode("utf-8")
            resp = active_proxies[-1].handle_http_request(
                method,
                url,
                [("Host", "127.0.0.1:8080"), ("Content-Type", "application/x-www-form-urlencoded")],
                body,
            )
            assert resp.status == 200

        def wait_for_settle(self, _ms: int) -> None:
            return None

        def observation(
            self,
            *,
            url: str,
            token: str,
            origin: str,
            allow_remote_target: bool = False,
            in_scope: object = (),
            out_of_scope: object = (),
            traffic_metered: bool = False,
            metered_request_count: int = 0,
            browser_launched: bool = False,
            http_request_count_status: str = "lower_bound",
        ) -> browser.BrowserObservation:
            _ = token, origin, allow_remote_target, in_scope, out_of_scope
            return browser.BrowserObservation(
                available=True,
                url=url,
                final_url=url,
                traffic_metered=traffic_metered,
                metered_request_count=metered_request_count,
                browser_launched=browser_launched,
                http_request_count_status=http_request_count_status,
            )

    monkeypatch.setattr(browser, "_BrowserTrafficMeteringProxy", _CapturingProxy)
    monkeypatch.setattr(
        browser,
        "_playwright_backend_status",
        lambda: browser.BrowserStatus(available=False, reason="playwright missing"),
    )
    monkeypatch.setattr(browser, "_chrome_executable", lambda: "/usr/bin/chrome")
    monkeypatch.setattr(browser, "_ChromeDevToolsPage", _FakeCdpPage)

    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=10)
    obs = browser.render_request(
        f"{origin}/submit",
        method="POST",
        fields={"msg": "hello"},
        token="TOK",
        origin=origin,
        timeout_seconds=5,
        traffic_policy=policy,
    )
    assert obs.available is True
    assert obs.traffic_metered is True
    assert obs.browser_launched is True
    assert obs.metered_request_count == 2
    assert obs.http_request_count_status == "exact"
    assert policy.snapshot().physical_request_count == 2
    assert active_proxies[-1].port == 0


def test_metering_proxy_head_request_sends_no_body_and_meters_once(tmp_path: Path) -> None:
    origin = "http://127.0.0.1:8080"
    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=5)

    def _head_upstream(
        method: str,
        target_url: str,
        headers: object,
        body: bytes,
        timeout: float,
    ) -> browser._ProxyUpstreamResponse:
        _ = target_url, headers, body, timeout
        assert method == "HEAD"
        return browser._ProxyUpstreamResponse(
            status=200,
            reason="OK",
            headers=(("Content-Type", "text/html"), ("Content-Length", "42")),
            body=b"",
        )

    with browser._BrowserTrafficMeteringProxy(
        origin=origin,
        traffic_policy=policy,
        upstream_transport=_head_upstream,
    ) as proxy:
        raw = _send_raw_via_handler(
            proxy,
            f"HEAD {origin}/health HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n".encode("ascii"),
        )
        status, headers, body = _parse_http_response(raw)
        assert status == 200
        assert body == b""
        assert dict((k.lower(), v) for k, v in headers).get("content-length") == "42"
        assert proxy.metered_request_count == 1
    assert policy.snapshot().physical_request_count == 1


def test_resolve_scoped_redirects_catches_http_exception_and_settles_lease(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = "http://127.0.0.1:8000"

    class _MalformedOpener:
        def open(self, *_args: object, **_kwargs: object) -> object:
            raise RemoteDisconnected("remote closed connection without response")

    monkeypatch.setattr(browser, "build_opener", lambda *_handlers: _MalformedOpener())
    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=5)

    resolved, error = browser._resolve_scoped_redirects(
        f"{origin}/flaky",
        origin=origin,
        timeout_seconds=5,
        traffic_policy=policy,
    )
    assert resolved == f"{origin}/flaky"
    assert error == ""
    snap = policy.snapshot()
    assert snap.physical_request_count == 1
    assert snap.completed_request_count == 1
    assert snap.pending_dispatch_count == 0


def test_metering_proxy_handler_sets_client_timeout_and_handles_slow_body_timeout(
    tmp_path: Path,
) -> None:
    origin = "http://127.0.0.1:8080"
    policy = _open_policy(tmp_path, target_url=origin, max_physical_requests=5)

    with browser._BrowserTrafficMeteringProxy(
        origin=origin,
        traffic_policy=policy,
        timeout_seconds=1,
    ) as proxy:
        assert proxy._server is not None
        client_sock, server_sock = socket.socketpair()
        client_sock.settimeout(3.0)
        observed_timeout: list[float | None] = []
        handler_errors: list[BaseException] = []

        class _InspectingHandler(browser._BrowserMeteringProxyHandler):
            def setup(self) -> None:
                super().setup()
                observed_timeout.append(self.connection.gettimeout())
                # Speed up the slow-body timeout test while verifying setup() applied 1.0s.
                self.connection.settimeout(0.05)

        def _run_handler() -> None:
            try:
                _InspectingHandler(server_sock, ("127.0.0.1", 12345), proxy._server)
            except BaseException as exc:  # noqa: BLE001
                handler_errors.append(exc)
            finally:
                with contextlib.suppress(OSError):
                    server_sock.close()

        worker = threading.Thread(target=_run_handler, daemon=True)
        worker.start()
        try:
            # Send POST headers claiming 100 bytes without sending the body.
            client_sock.sendall(
                f"POST {origin}/slow HTTP/1.1\r\n"
                "Host: 127.0.0.1:8080\r\n"
                "Content-Length: 100\r\n"
                "\r\n".encode("ascii")
            )
            chunks: list[bytes] = []
            while True:
                chunk = client_sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            with contextlib.suppress(OSError):
                client_sock.close()
            worker.join(timeout=3.0)

        assert not handler_errors
        assert observed_timeout == [1.0]
        status, _, body = _parse_http_response(b"".join(chunks))
        assert status == 408
        assert b"timed out" in body.lower()
        assert policy.snapshot().physical_request_count == 0


def test_is_loopback_host_covers_ipv4_range_and_ipv6_mapped() -> None:
    assert browser._is_loopback_host("127.0.0.1") is True
    assert browser._is_loopback_host("127.1.2.3") is True
    assert browser._is_loopback_host("::1") is True
    assert browser._is_loopback_host("[::1]") is True
    assert browser._is_loopback_host("::ffff:127.0.0.1") is True
    assert browser._is_loopback_host("localhost") is True
    assert browser._is_loopback_host("sub.localhost.") is True
    assert browser._is_loopback_host("192.168.1.10") is False
    assert browser._is_loopback_host("8.8.8.8") is False
    assert browser._is_loopback_host("example.com") is False


