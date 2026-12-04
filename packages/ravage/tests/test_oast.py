from __future__ import annotations

import http.client
import io
import json
import socket
import threading
import time
from collections.abc import Mapping

import pytest

from ravage.oast import (
    DEFAULT_MAX_POLL_RESPONSE_BYTES,
    ExternalOastConfig,
    ExternalOastProvider,
    HttpPollingOastProvider,
    LocalHttpOastServer,
    OastCallbackHit,
    OastSession,
    _build_callback_url_from_base,
    _default_http_fetch,
    _extract_token_from_request,
    _read_chunked_body,
)


def test_oast_session_token_generation_and_callback_url_builder() -> None:
    with OastSession(
        start_local_server=False,
        base_url="http://oast.local:8090/cb",
    ) as oast:
        token_a = oast.generate_token(label="ssrf probe!")
        token_b = oast.generate_token(label="xxe")
        assert token_a != token_b
        assert len(token_a) >= 12
        url_a = oast.build_callback_url(token_a, label="ssrf probe!")
        url_b = oast.build_callback_url(token_b)

        assert url_a == f"http://oast.local:8090/cb/{token_a}/ssrf-probe"
        assert url_b == f"http://oast.local:8090/cb/{token_b}/xxe"
        assert set(oast.registered_tokens()) == {token_a, token_b}
        assert oast.mode == "in_memory"


def test_oast_session_record_wait_and_thread_safety() -> None:
    with OastSession(
        start_local_server=False,
        base_url="http://127.0.0.1:9000/oast",
    ) as oast:
        token, _url = oast.new_callback(label="blind_ssrf")
        assert not oast.has_hit(token)

        def _deliver() -> None:
            time.sleep(0.05)
            oast.record_hit(
                OastCallbackHit(
                    token=token,
                    method="POST",
                    path=f"/oast/{token}/blind_ssrf",
                    remote_addr="10.0.0.5",
                    headers={"User-Agent": "target-worker/1.0"},
                    body_snippet="callback-body",
                )
            )

        worker = threading.Thread(target=_deliver, daemon=True)
        worker.start()
        hit = oast.wait_for_hit(token, timeout=2.0)
        worker.join(timeout=2.0)

        assert hit is not None
        assert hit.token == token
        assert hit.label == "blind_ssrf"
        assert hit.method == "POST"
        assert hit.body_snippet == "callback-body"
        assert oast.has_hit(token)
        assert len(oast.list_hits(token)) == 1
        assert oast.list_hits(token)[0].to_json()["token"] == token


def test_oast_session_strict_registered_tokens_and_bounded_memory() -> None:
    with OastSession(
        start_local_server=False,
        base_url="http://127.0.0.1:9000/oast",
        max_hits=5,
        max_hits_per_token=3,
        max_body_bytes=16,
    ) as oast:
        token = oast.generate_token(label="capped")
        unregistered = OastCallbackHit(token="unregistered_token_1234", path="/oast/x")
        assert oast.record_hit(unregistered) is False

        for idx in range(10):
            assert (
                oast.record_hit(
                    OastCallbackHit(
                        token=token,
                        path=f"/oast/{token}",
                        body_snippet=f"payload-{idx}-" + ("A" * 100),
                    )
                )
                is True
            )

        hits = oast.list_hits(token)
        assert len(hits) == 3
        assert len(oast.list_hits()) == 5
        assert all(len(hit.body_snippet.encode("utf-8")) <= 16 for hit in hits)
        assert all(hit.body_truncated for hit in hits)
        summary = oast.summary()
        assert summary["registered_tokens"] == 1
        assert summary["matched_tokens"] == 1
        assert int(summary["dropped_hits"]) > 0


def test_local_http_oast_server_synthetic_request_parsing_and_correlation() -> None:
    recorded: list[OastCallbackHit] = []
    tokens = {"tok_alpha123456"}
    server = LocalHttpOastServer(
        bind_host="127.0.0.1",
        port=8765,
        advertised_host="host.docker.internal",
        max_body_bytes=12,
        on_hit=recorded.append,
        token_lookup=lambda: tuple(tokens),
    )
    assert server.base_url == "http://host.docker.internal:8765/oast"

    # Unrelated path is ignored when token_lookup is active.
    assert server.handle_synthetic_request(method="GET", path="/favicon.ico") is None

    # Path-embedded token + label + oversized body truncation.
    hit = server.handle_synthetic_request(
        method="POST",
        path="/oast/tok_alpha123456/xxe-test?extra=1",
        headers={"Host": "host.docker.internal:8765", "X-Test": "yes"},
        body=b"0123456789ABCDEF",
        remote_addr="172.17.0.2",
    )
    assert hit is not None
    assert hit.token == "tok_alpha123456"
    assert hit.label == "xxe-test"
    assert hit.query == "extra=1"
    assert hit.body_snippet == "0123456789AB"
    assert hit.body_truncated is True
    assert hit.remote_addr == "172.17.0.2"
    assert len(recorded) == 1

    # Host-subdomain correlation also works cleanly.
    sub_hit = server.handle_synthetic_request(
        method="GET",
        path="/beacon",
        headers={"Host": "tok_alpha123456.oast.internal"},
    )
    assert sub_hit is not None
    assert sub_hit.token == "tok_alpha123456"


def test_external_http_polling_oast_provider_with_mocked_transport() -> None:
    poll_calls: list[tuple[str, dict[str, str]]] = []
    secret_token = "oast_secret_api_key_98765"
    config = ExternalOastConfig(
        base_url="https://oast.example.test/c",
        poll_url="https://oast.example.test/api/poll",
        auth_token=secret_token,
        allow_subdomain_tokens=True,
        max_body_bytes=32,
    )
    assert secret_token not in repr(config)

    responses: list[tuple[int, bytes]] = []

    def fake_fetch(url: str, headers: Mapping[str, str], _timeout: float) -> tuple[int, bytes]:
        poll_calls.append((url, dict(headers)))
        if responses:
            return responses.pop(0)
        return 200, b'{"hits": []}'

    provider = HttpPollingOastProvider(config, fetch_fn=fake_fetch)
    assert isinstance(provider, ExternalOastProvider)

    with OastSession(external_provider=provider) as oast:
        assert oast.mode == "external"
        token, callback_url = oast.new_callback(label="ssrf")
        assert callback_url.startswith("https://")
        assert ".oast.example.test/" in callback_url
        assert callback_url.endswith("/ssrf")

        responses.append(
            (
                200,
                json.dumps(
                    {
                        "hits": [
                            {
                                "id": "evt-1",
                                "protocol": "http",
                                "method": "GET",
                                "path": f"/c/{token}/ssrf",
                                "remote_addr": "203.0.113.10",
                                "headers": {"User-Agent": "curl/8.0"},
                                "body": "response-data-from-target",
                            }
                        ]
                    }
                ).encode("utf-8"),
            )
        )
        # Second poll returns the same event ID and should be deduplicated.
        responses.append(
            (
                200,
                json.dumps(
                    {
                        "hits": [
                            {
                                "id": "evt-1",
                                "protocol": "http",
                                "method": "GET",
                                "path": f"/c/{token}/ssrf",
                            }
                        ]
                    }
                ).encode("utf-8"),
            )
        )

        hit = oast.wait_for_hit(token, timeout=1.0, poll_interval=0.02)
        assert hit is not None
        assert hit.token == token
        assert hit.source == "external_poll"
        assert hit.remote_addr == "203.0.113.10"

        # Duplicate poll produces 0 additional recorded hits.
        assert oast.poll_external() == 0
        assert len(oast.list_hits(token)) == 1
        assert poll_calls[0][1]["Authorization"] == f"Bearer {secret_token}"
        assert secret_token not in json.dumps(oast.summary())


def test_oast_validation_rejects_bad_urls_and_tokens() -> None:
    with pytest.raises(ValueError, match="http or https"):
        ExternalOastConfig(base_url="ftp://oast.example.test")
    with pytest.raises(ValueError, match="embedded credentials"):
        ExternalOastConfig(base_url="https://user:pass@oast.example.test")
    with OastSession(start_local_server=False, base_url="http://127.0.0.1:9000") as oast:
        with pytest.raises(ValueError, match="correlation token"):
            oast.build_callback_url("bad")


def test_default_http_fetch_ignores_ambient_proxies_and_refuses_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorded_requests: list[tuple[str, str, dict[str, str]]] = []
    canned_responses: dict[str, bytes] = {
        "/ok": (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            b'Content-Length: 12\r\n\r\n{"hits": []}'
        ),
        "/redirect": (
            b"HTTP/1.1 302 Found\r\n"
            b"Location: http://evil.example/leaked\r\n"
            b"Content-Length: 0\r\n\r\n"
        ),
    }

    class _FakeSocket:
        def __init__(self, payload: bytes) -> None:
            self._payload = payload

        def makefile(self, _mode: str) -> io.BytesIO:
            return io.BytesIO(self._payload)

    class _FakeHTTPConnection(http.client.HTTPConnection):
        def __init__(self, host: str, port: int | None = None, **kwargs: object) -> None:
            super().__init__(host, port, **kwargs)
            self._last_url = ""

        def request(
            self,
            method: str,
            url: str,
            body: object = None,
            headers: Mapping[str, str] | None = None,
            *,
            encode_chunked: bool = False,
        ) -> None:
            _ = (method, body, encode_chunked)
            self._last_url = url
            recorded_requests.append((f"{self.host}:{self.port}", url, dict(headers or {})))

        def getresponse(self) -> http.client.HTTPResponse:
            raw = canned_responses.get(self._last_url)
            assert raw is not None, f"Unexpected request URL: {self._last_url}"
            response = http.client.HTTPResponse(_FakeSocket(raw))  # type: ignore[arg-type]
            response.begin()
            return response

        def close(self) -> None:
            return None

    monkeypatch.setattr(http.client, "HTTPConnection", _FakeHTTPConnection)
    # Point ambient proxy env vars at a bogus proxy; ProxyHandler({}) must ignore them.
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("http_proxy", "http://proxy.invalid:3128")
    monkeypatch.setenv("ALL_PROXY", "http://proxy.invalid:3128")

    status, body = _default_http_fetch(
        "http://127.0.0.1:8088/ok",
        {"Authorization": "Bearer loopback-secret"},
        2.0,
    )
    assert status == 200
    assert body == b'{"hits": []}'
    # Connected directly to 127.0.0.1:8088 (not proxy.invalid:3128) with origin path "/ok".
    assert recorded_requests[-1][0] == "127.0.0.1:8088"
    assert recorded_requests[-1][1] == "/ok"

    redirect_status, redirect_body = _default_http_fetch(
        "http://127.0.0.1:8088/redirect",
        {"Authorization": "Bearer must-not-leak"},
        2.0,
    )
    assert redirect_status == 302
    assert redirect_body == b""
    assert len(recorded_requests) == 2
    assert all("evil.example" not in host and "/leaked" not in url for host, url, _ in recorded_requests)


def test_cleartext_http_auth_token_rejected_for_non_loopback_unless_allowed() -> None:
    with pytest.raises(ValueError, match="cleartext http://"):
        ExternalOastConfig(
            base_url="http://oast.example.test",
            poll_url="http://oast.example.test/api/poll",
            auth_token="secret-key-1234",
        )
    with pytest.raises(ValueError, match="cleartext http://"):
        ExternalOastConfig(
            base_url="http://oast.example.test",
            poll_url="http://oast.example.test/api/poll",
            auth_token="secret-key-1234",
            auth_header="X-Custom-Auth",
        )
    with pytest.raises(ValueError, match="cleartext http://"):
        _default_http_fetch(
            "http://oast.example.test/api/poll",
            {"Authorization": "Bearer secret-key-1234"},
            1.0,
        )

    # Loopback hosts and explicit opt-in are accepted.
    for loopback_url in (
        "http://127.0.0.1:8080/poll",
        "http://localhost:8080/poll",
        "http://[::1]:8080/poll",
    ):
        cfg = ExternalOastConfig(
            base_url=loopback_url,
            poll_url=loopback_url,
            auth_token="secret-key-1234",
        )
        assert cfg.poll_url == loopback_url

    allowed_cfg = ExternalOastConfig(
        base_url="http://oast.example.test",
        poll_url="http://oast.example.test/api/poll",
        auth_token="secret-key-1234",
        allow_insecure_http_auth=True,
    )
    assert allowed_cfg.allow_insecure_http_auth is True


def test_strict_registered_tokens_false_accepts_unregistered_tokens_via_local_server() -> None:
    with OastSession(
        start_local_server=True,
        strict_registered_tokens=False,
        path_prefix="/oast",
    ) as oast:
        registered = oast.generate_token(label="known")
        assert oast.local_server is not None

        # Even with a registered token present, an unregistered token must reach record_hit().
        unregistered_hit = oast.local_server.handle_synthetic_request(
            method="GET",
            path="/oast/unregistered_tok_9876/probe",
        )
        assert unregistered_hit is not None
        assert unregistered_hit.token == "unregistered_tok_9876"
        assert unregistered_hit.label == "probe"
        assert oast.has_hit("unregistered_tok_9876")
        assert len(oast.list_hits("unregistered_tok_9876")) == 1

        # Registered tokens still correlate via query and subdomain too.
        query_hit = oast.local_server.handle_synthetic_request(
            method="GET",
            path="/other",
            headers={"Host": "127.0.0.1"},
        )
        assert query_hit is None
        matched_query = oast.local_server.handle_synthetic_request(
            method="GET",
            path=f"/other?cb={registered}",
        )
        assert matched_query is not None
        assert matched_query.token == registered
        assert oast.has_hit(registered)


def test_local_http_oast_server_rejects_https_enforces_timeout_and_handles_chunked() -> None:
    with pytest.raises(ValueError, match="HTTPS/TLS is not supported"):
        LocalHttpOastServer(scheme="https")
    with pytest.raises(ValueError, match="request_timeout_seconds"):
        LocalHttpOastServer(request_timeout_seconds=0)

    # Direct unit checks of bounded chunked decoding (including huge declared chunk size).
    huge_chunk_stream = io.BytesIO(b"ffffffff\r\n0123456789ABCDEF")
    data, complete = _read_chunked_body(huge_chunk_stream, max_bytes=12)
    assert data == b"0123456789ABC"
    assert complete is False

    recorded: list[OastCallbackHit] = []
    tokens = {"tok_chunked_12345"}
    with LocalHttpOastServer(
        bind_host="127.0.0.1",
        port=0,
        max_body_bytes=12,
        request_timeout_seconds=0.15,
        on_hit=recorded.append,
        token_lookup=lambda: tuple(tokens),
    ) as server:
        assert server.is_running
        assert server.port > 0
        assert server._server is not None
        handler_cls = server._server.RequestHandlerClass

        def _serve_socketpair(raw_request: bytes | None) -> tuple[bytes, float]:
            client_sock, server_sock = socket.socketpair()
            client_sock.settimeout(2.0)

            def _run_handler() -> None:
                try:
                    handler_cls(server_sock, ("127.0.0.1", 54321), server._server)
                finally:
                    server_sock.close()

            worker = threading.Thread(target=_run_handler, daemon=True)
            started = time.monotonic()
            worker.start()
            try:
                if raw_request is not None:
                    client_sock.sendall(raw_request)
                chunks: list[bytes] = []
                while True:
                    chunk = client_sock.recv(1024)
                    if not chunk:
                        break
                    chunks.append(chunk)
                elapsed = time.monotonic() - started
                return b"".join(chunks), elapsed
            finally:
                client_sock.close()
                worker.join(timeout=2.0)

        # 1) Stalled connection must be closed promptly by per-connection socket timeout.
        stalled_resp, elapsed = _serve_socketpair(None)
        assert stalled_resp == b""
        assert elapsed < 0.8

        # 2) Normal multi-chunk Transfer-Encoding: chunked body (with chunk extension).
        raw_chunked_ok = (
            b"POST /oast/tok_chunked_12345/chunk-ok HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: close\r\n"
            b"\r\n"
            b"5;ext=1\r\nhello\r\n"
            b"6\r\n world\r\n"
            b"0\r\n\r\n"
        )
        ok_resp, _ = _serve_socketpair(raw_chunked_ok)
        assert b"200 OK" in ok_resp
        assert len(recorded) == 1
        assert recorded[0].token == "tok_chunked_12345"
        assert recorded[0].label == "chunk-ok"
        assert recorded[0].body_snippet == "hello world"
        assert recorded[0].body_truncated is False

        # 3) Oversized chunked body is bounded by max_body_bytes without hanging.
        raw_chunked_big = (
            b"POST /oast/tok_chunked_12345/chunk-big HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: close\r\n"
            b"\r\n"
            b"8\r\n01234567\r\n"
            b"8\r\n89ABCDEF\r\n"
            b"0\r\n\r\n"
        )
        big_resp, _ = _serve_socketpair(raw_chunked_big)
        assert b"200 OK" in big_resp
        assert len(recorded) == 2
        assert recorded[1].label == "chunk-big"
        assert recorded[1].body_snippet == "0123456789AB"
        assert recorded[1].body_truncated is True


def test_http_polling_provider_oversized_response_oldest_first_and_missing_id_timestamp() -> None:
    token = "0123456789abcdef01234567"
    config = ExternalOastConfig(
        base_url="https://oast.example.test/api/v1/c",
        poll_url="https://oast.example.test/api/poll",
        allow_subdomain_tokens=True,
    )
    responses: list[tuple[int, bytes]] = []

    def fake_fetch(_url: str, _headers: Mapping[str, str], _timeout: float) -> tuple[int, bytes]:
        return responses.pop(0)

    provider = HttpPollingOastProvider(config, fetch_fn=fake_fetch)

    # 1) Oversized payload (> 1 MiB) is rejected before decoding rather than sliced mid-JSON.
    oversized_json = (
        b'{"hits":[{"id":"big","path":"/api/v1/c/'
        + token.encode("ascii")
        + b'","body":"'
        + (b"A" * (DEFAULT_MAX_POLL_RESPONSE_BYTES + 64))
        + b'"}]}'
    )
    assert len(oversized_json) > DEFAULT_MAX_POLL_RESPONSE_BYTES
    responses.append((200, oversized_json))
    assert provider.poll_hits((token,)) == ()

    # 2) Oldest-first endpoint with 300 hits retains the newest 256 (evt-44 .. evt-299).
    oldest_first_items = [
        {"id": f"evt-{idx}", "path": f"/api/v1/c/{token}/hit", "body": f"b-{idx}"}
        for idx in range(300)
    ]
    responses.append((200, json.dumps({"hits": oldest_first_items}).encode("utf-8")))
    first_batch = provider.poll_hits((token,))
    assert len(first_batch) == 256
    assert first_batch[0].hit_id == "evt-44"
    assert first_batch[-1].hit_id == "evt-299"

    # Re-polling the same 300 items yields 0 duplicates; appending evt-300 yields evt-300.
    responses.append((200, json.dumps({"hits": oldest_first_items}).encode("utf-8")))
    assert provider.poll_hits((token,)) == ()
    oldest_first_items.append({"id": "evt-300", "path": f"/api/v1/c/{token}/hit", "body": "b-300"})
    responses.append((200, json.dumps({"hits": oldest_first_items}).encode("utf-8")))
    delta_batch = provider.poll_hits((token,))
    assert [hit.hit_id for hit in delta_batch] == ["evt-300"]

    # 3) Item omitting BOTH id and timestamp must not be re-ingested on subsequent polls.
    stateless_item = {
        "protocol": "http",
        "method": "POST",
        "path": f"/api/v1/c/{token}/ssrf",
        "remote_addr": "198.51.100.7",
        "body": "exfil-payload",
    }
    responses.append((200, json.dumps({"hits": [stateless_item]}).encode("utf-8")))
    responses.append((200, json.dumps({"hits": [stateless_item]}).encode("utf-8")))
    first_stateless = provider.poll_hits((token,))
    assert len(first_stateless) == 1
    assert first_stateless[0].received_at
    time.sleep(0.01)
    assert provider.poll_hits((token,)) == ()


def test_token_normalization_prefix_extraction_and_longest_first_matching() -> None:
    # 1) Generated tokens are natively DNS-safe (no '_' or uppercase collisions).
    with OastSession(start_local_server=False, base_url="https://oast.example.test/c") as oast:
        generated = [oast.generate_token() for _ in range(32)]
        assert all(token == token.lower() and "_" not in token for token in generated)

    # 2) Distinct custom tokens differing only by '_' vs '-' do not collide as subdomains.
    tok_underscore = "tok_alpha123456"
    tok_hyphen = "tok-alpha123456"
    url_underscore = _build_callback_url_from_base(
        "https://oast.example.test/api/v1/c",
        tok_underscore,
        label="ssrf",
        allow_subdomain_tokens=True,
    )
    url_hyphen = _build_callback_url_from_base(
        "https://oast.example.test/api/v1/c",
        tok_hyphen,
        label="ssrf",
        allow_subdomain_tokens=True,
    )
    assert url_underscore != url_hyphen
    assert url_underscore.endswith("/api/v1/c/ssrf")
    assert url_hyphen.endswith("/api/v1/c/ssrf")

    host_underscore = url_underscore.split("://", 1)[1].split("/", 1)[0]
    host_hyphen = url_hyphen.split("://", 1)[1].split("/", 1)[0]
    candidates = {tok_underscore, tok_hyphen}

    # 3) base_url path prefixes are stripped before extracting subdomain labels.
    extracted_u, label_u = _extract_token_from_request(
        path="/api/v1/c/ssrf",
        query="",
        host_header=host_underscore,
        candidate_tokens=candidates,
        path_prefix="/api/v1/c",
    )
    assert (extracted_u, label_u) == (tok_underscore, "ssrf")

    extracted_h, label_h = _extract_token_from_request(
        path="/api/v1/c",
        query="",
        host_header=host_hyphen,
        candidate_tokens=candidates,
        path_prefix="/api/v1/c",
    )
    assert (extracted_h, label_h) == (tok_hyphen, "")

    # 4) Substring matching sorts candidates longest-first (query & external raw-request).
    short_tok = "tok_alpha"
    long_tok = "tok_alpha_extended"
    matched_q, _ = _extract_token_from_request(
        path="/callback",
        query=f"ref={long_tok}",
        host_header="oast.example.test",
        candidate_tokens=[short_tok, long_tok],
    )
    assert matched_q == long_tok

    config = ExternalOastConfig(
        base_url="https://oast.example.test/api/v1/c",
        poll_url="https://oast.example.test/api/poll",
        allow_subdomain_tokens=True,
    )
    payload = json.dumps(
        {
            "hits": [
                {
                    "id": "sub-1",
                    "host": host_underscore,
                    "path": "/api/v1/c/xxe",
                },
                {
                    "id": "raw-1",
                    "path": "/unrelated",
                    "raw-request": f"POST / HTTP/1.1\r\n\r\nmarker={long_tok}",
                },
            ]
        }
    ).encode("utf-8")
    provider = HttpPollingOastProvider(
        config,
        fetch_fn=lambda _u, _h, _t: (200, payload),
    )
    hits = provider.poll_hits((short_tok, long_tok, tok_underscore, tok_hyphen))
    assert len(hits) == 2
    assert (hits[0].token, hits[0].label) == (tok_underscore, "xxe")
    assert hits[1].token == long_tok


def test_eviction_accounting_does_not_double_count_when_both_queues_full() -> None:
    with OastSession(
        start_local_server=False,
        base_url="http://127.0.0.1:9000/oast",
        max_hits=3,
        max_hits_per_token=3,
    ) as oast:
        token = oast.generate_token(label="evict")
        for idx in range(5):
            assert oast.record_hit(OastCallbackHit(token=token, path=f"/oast/{token}/{idx}"))
        assert len(oast.list_hits(token)) == 3
        assert len(oast.list_hits()) == 3
        # Exactly 2 hits were evicted (not 4 from double-counting per-token + global queues).
        assert oast.summary()["dropped_hits"] == 2

    with OastSession(
        start_local_server=False,
        base_url="http://127.0.0.1:9000/oast",
        max_hits=5,
        max_hits_per_token=3,
    ) as oast:
        token = oast.generate_token(label="evict-asymmetric")
        for idx in range(10):
            assert oast.record_hit(OastCallbackHit(token=token, path=f"/oast/{token}/{idx}"))
        # 10 hits recorded into a 3-slot per-token / 5-slot global buffer -> 7 eviction events, not 12.
        assert oast.summary()["dropped_hits"] == 7
