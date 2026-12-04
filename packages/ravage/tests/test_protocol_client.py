"""Sandbox-safe unit tests for pure-Python network protocol codecs and clients.

All tests run strictly in-memory using mocked/stubbed transports (zero live sockets).
"""

from __future__ import annotations

import base64
import ssl
import struct
from http.cookiejar import Cookie
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from ravage.web_core import protocol_client as pc
from ravage.web_core.http_probe import ProbeResponse, ProbeSession
from ravage.web_core.protocol_client import (
    GRPC_FLAG_COMPRESSED,
    GRPC_FLAG_UNCOMPRESSED,
    GRPC_WEB_FLAG_TRAILERS,
    HTTP2_CLIENT_PREFACE,
    HTTP2_FLAG_ACK,
    HTTP2_FLAG_END_HEADERS,
    HTTP2_FLAG_END_STREAM,
    HTTP2_FRAME_DATA,
    HTTP2_FRAME_HEADERS,
    HTTP2_FRAME_PING,
    HTTP2_FRAME_SETTINGS,
    HTTP2_MAX_FRAME_PAYLOAD_LENGTH,
    HTTP2_MAX_STREAM_ID,
    WIRE_FIXED32,
    WIRE_FIXED64,
    WIRE_LENGTH_DELIMITED,
    WIRE_VARINT,
    WS_OPCODE_BINARY,
    WS_OPCODE_CLOSE,
    WS_OPCODE_CONTINUATION,
    WS_OPCODE_PING,
    WS_OPCODE_PONG,
    WS_OPCODE_TEXT,
    GrpcFrame,
    Http2Frame,
    ProtocolPolicyError,
    ScopedWebSocketClient,
    WebSocketFrame,
    WebSocketProtocolError,
    compute_ws_accept_key,
    decode_grpc_frame,
    decode_grpc_health_check_response,
    decode_grpc_reflection_list_services_response,
    decode_http2_frame,
    decode_http2_settings_payload,
    decode_varint,
    decode_wire_fields,
    decode_ws_frame,
    encode_grpc_frame,
    encode_grpc_health_check_request,
    encode_grpc_reflection_list_services_request,
    encode_http2_frame,
    encode_http2_settings_frame,
    encode_length_delimited,
    encode_varint,
    encode_varint_field,
    encode_ws_frame,
    http2_client_backend_status,
    inspect_http2_support,
    parse_grpc_web_trailers,
    probe_grpc_web_service,
    send_http2_request,
)

# ---------------------------------------------------------------------------
# In-memory test doubles (zero live sockets)
# ---------------------------------------------------------------------------


class _FakeRawSocket:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


class _FakeTlsSocket:
    """In-memory stand-in for ssl.SSLSocket used by inspect_http2_support."""

    def __init__(
        self,
        *,
        alpn: str | None = "h2",
        tls_version: str | None = "TLSv1.3",
        incoming: bytes = b"",
        chunk_size: int = 4096,
        recv_error: Exception | None = None,
    ) -> None:
        self._alpn = alpn
        self._tls_version = tls_version
        self._incoming = bytearray(incoming)
        self._chunk_size = max(1, chunk_size)
        self._recv_error = recv_error
        self.sent = bytearray()
        self.timeout: float | None = None
        self.closed = False

    def settimeout(self, value: float) -> None:
        self.timeout = value

    def selected_alpn_protocol(self) -> str | None:
        return self._alpn

    def version(self) -> str | None:
        return self._tls_version

    def sendall(self, data: bytes) -> None:
        self.sent.extend(data)

    def recv(self, bufsize: int) -> bytes:
        if self._recv_error is not None:
            raise self._recv_error
        if not self._incoming:
            return b""
        n = min(bufsize, self._chunk_size, len(self._incoming))
        chunk = bytes(self._incoming[:n])
        del self._incoming[:n]
        return chunk

    def close(self) -> None:
        self.closed = True


class _FakeSslContext:
    def __init__(
        self,
        tls_sock: _FakeTlsSocket | None = None,
        *,
        wrap_error: Exception | None = None,
    ) -> None:
        self.tls_sock = tls_sock
        self.wrap_error = wrap_error
        self.alpn_protocols: list[str] = []
        self.wrapped_hostname: str | None = None

    def set_alpn_protocols(self, protocols: list[str]) -> None:
        self.alpn_protocols = list(protocols)

    def wrap_socket(self, sock: object, *, server_hostname: str) -> _FakeTlsSocket:
        self.wrapped_hostname = server_hostname
        if self.wrap_error is not None:
            raise self.wrap_error
        assert self.tls_sock is not None
        return self.tls_sock


class _InMemoryWebSocketTransport:
    """Deterministic in-memory RFC 6455 peer implementing StreamTransport."""

    def __init__(
        self,
        *,
        server_frames: bytes = b"",
        handshake_status_line: str = "HTTP/1.1 101 Switching Protocols",
        extra_response_headers: dict[str, str] | None = None,
        override_accept: str | None = None,
        omit_upgrade: bool = False,
        omit_connection: bool = False,
        raw_handshake_response: bytes | None = None,
        combine_handshake_and_frames: bool = False,
        recv_chunk_size: int = 4096,
    ) -> None:
        self._server_frames = bytearray(server_frames)
        self._handshake_status_line = handshake_status_line
        self._extra_response_headers = dict(extra_response_headers or {})
        self._override_accept = override_accept
        self._omit_upgrade = omit_upgrade
        self._omit_connection = omit_connection
        self._raw_handshake_response = raw_handshake_response
        self._combine_handshake_and_frames = combine_handshake_and_frames
        self._recv_chunk_size = max(1, recv_chunk_size)

        self._handshake_done = False
        self._handshake_req_buf = bytearray()
        self.handshake_request: bytes = b""
        self.sent_frame_bytes = bytearray()
        self._outgoing = bytearray()
        self.closed = False

    def sendall(self, data: bytes) -> None:
        if not self._handshake_done:
            self._handshake_req_buf.extend(data)
            if b"\r\n\r\n" in self._handshake_req_buf:
                idx = self._handshake_req_buf.index(b"\r\n\r\n") + 4
                self.handshake_request = bytes(self._handshake_req_buf[:idx])
                remainder = bytes(self._handshake_req_buf[idx:])
                if remainder:
                    self.sent_frame_bytes.extend(remainder)
                self._handshake_done = True
                self._prepare_handshake_response()
            return
        self.sent_frame_bytes.extend(data)

    def _prepare_handshake_response(self) -> None:
        if self._raw_handshake_response is not None:
            self._outgoing.extend(self._raw_handshake_response)
            return
        ws_key = ""
        for line in self.handshake_request.decode("iso-8859-1").split("\r\n")[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                if name.strip().lower() == "sec-websocket-key":
                    ws_key = value.strip()
        accept = (
            self._override_accept
            if self._override_accept is not None
            else compute_ws_accept_key(ws_key)
        )
        lines = [self._handshake_status_line]
        if not self._omit_upgrade:
            lines.append("Upgrade: websocket")
        if not self._omit_connection:
            lines.append("Connection: keep-alive, Upgrade")
        lines.append(f"Sec-WebSocket-Accept: {accept}")
        for name, value in self._extra_response_headers.items():
            lines.append(f"{name}: {value}")
        lines.append("")
        lines.append("")
        self._outgoing.extend("\r\n".join(lines).encode("ascii"))
        if self._combine_handshake_and_frames and self._server_frames:
            self._outgoing.extend(self._server_frames)
            self._server_frames.clear()

    def recv(self, bufsize: int) -> bytes:
        if not self._outgoing and self._server_frames:
            self._outgoing.extend(self._server_frames)
            self._server_frames.clear()
        if not self._outgoing:
            return b""
        n = min(bufsize, self._recv_chunk_size, len(self._outgoing))
        chunk = bytes(self._outgoing[:n])
        del self._outgoing[:n]
        return chunk

    def close(self) -> None:
        self.closed = True


def _make_session(
    target_url: str = "https://app.example.test/",
    *,
    no_destructive_actions: bool = False,
    in_scope: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    default_headers: dict[str, str] | None = None,
) -> ProbeSession:
    return ProbeSession(
        target_url,
        allow_remote_target=True,
        no_destructive_actions=no_destructive_actions,
        in_scope=in_scope,
        out_of_scope=out_of_scope or (),
        default_headers=default_headers,
        resolver=lambda _host, _port: ("93.184.216.34",),
    )


# ===========================================================================
# 1. HTTP/2 Codec & Diagnostics Tests
# ===========================================================================


class TestHttp2FrameCodec:
    def test_encode_decode_roundtrip_and_json(self) -> None:
        payload = b"hello-h2"
        wire = encode_http2_frame(
            HTTP2_FRAME_DATA,
            payload,
            flags=HTTP2_FLAG_END_STREAM,
            stream_id=7,
        )
        assert len(wire) == 9 + len(payload)
        frame, next_offset = decode_http2_frame(wire)
        assert next_offset == len(wire)
        assert frame == Http2Frame(
            frame_type=HTTP2_FRAME_DATA,
            flags=HTTP2_FLAG_END_STREAM,
            stream_id=7,
            payload=payload,
        )
        assert frame.type_name == "DATA"
        assert frame.to_json() == {
            "frame_type": HTTP2_FRAME_DATA,
            "type_name": "DATA",
            "flags": HTTP2_FLAG_END_STREAM,
            "stream_id": 7,
            "payload_len": len(payload),
        }

    def test_decode_masks_reserved_high_bit_on_stream_id(self) -> None:
        raw_header = (4).to_bytes(3, "big") + struct.pack(
            "!BBI",
            HTTP2_FRAME_HEADERS,
            HTTP2_FLAG_END_HEADERS,
            0x80000005,
        )
        frame, end = decode_http2_frame(raw_header + b"abcd")
        assert end == 13
        assert frame.stream_id == 5
        assert frame.type_name == "HEADERS"
        assert frame.payload == b"abcd"

    def test_decode_unknown_frame_type_name(self) -> None:
        wire = encode_http2_frame(0xFE, b"\x01\x02", flags=0, stream_id=0)
        frame, _ = decode_http2_frame(wire)
        assert frame.type_name == "UNKNOWN(0xfe)"

    def test_sequential_frame_decoding_with_offset(self) -> None:
        f1 = encode_http2_frame(HTTP2_FRAME_PING, b"12345678", flags=0, stream_id=0)
        f2 = encode_http2_frame(HTTP2_FRAME_DATA, b"body", flags=HTTP2_FLAG_END_STREAM, stream_id=3)
        buf = f1 + f2
        dec1, off1 = decode_http2_frame(buf, offset=0)
        dec2, off2 = decode_http2_frame(buf, offset=off1)
        assert dec1.frame_type == HTTP2_FRAME_PING
        assert dec1.payload == b"12345678"
        assert dec2.frame_type == HTTP2_FRAME_DATA
        assert dec2.stream_id == 3
        assert dec2.payload == b"body"
        assert off2 == len(buf)

    @pytest.mark.parametrize(
        ("kwargs", "match"),
        [
            ({"frame_type": -1}, "frame_type"),
            ({"frame_type": 256}, "frame_type"),
            ({"frame_type": 0, "flags": -1}, "flags"),
            ({"frame_type": 0, "flags": 256}, "flags"),
            ({"frame_type": 0, "stream_id": -1}, "stream_id"),
            ({"frame_type": 0, "stream_id": HTTP2_MAX_STREAM_ID + 1}, "stream_id"),
        ],
    )
    def test_encode_validation_errors(self, kwargs: dict[str, int], match: str) -> None:
        with pytest.raises(ValueError, match=match):
            encode_http2_frame(**kwargs)

    def test_encode_payload_exceeds_24_bit_limit(self) -> None:
        oversized = bytes(HTTP2_MAX_FRAME_PAYLOAD_LENGTH + 1)
        with pytest.raises(ValueError, match="24-bit"):
            encode_http2_frame(HTTP2_FRAME_DATA, oversized)

    def test_decode_truncated_or_bad_offset(self) -> None:
        with pytest.raises(ValueError, match="truncated HTTP/2 frame header"):
            decode_http2_frame(b"\x00\x00\x00\x04")
        with pytest.raises(ValueError, match="truncated HTTP/2 frame header"):
            decode_http2_frame(b"\x00" * 9, offset=-1)
        header_claiming_ten = (10).to_bytes(3, "big") + struct.pack("!BBI", 0, 0, 1)
        with pytest.raises(ValueError, match="truncated HTTP/2 frame payload"):
            decode_http2_frame(header_claiming_ten + b"1234")


class TestHttp2SettingsCodec:
    def test_settings_encode_decode_roundtrip(self) -> None:
        settings = {0x1: 4096, 0x3: 100, 0x4: 65535}
        wire = encode_http2_settings_frame(settings)
        frame, end = decode_http2_frame(wire)
        assert end == len(wire)
        assert frame.frame_type == HTTP2_FRAME_SETTINGS
        assert frame.flags == 0
        assert frame.stream_id == 0
        assert decode_http2_settings_payload(frame.payload) == settings

    def test_settings_empty_and_ack(self) -> None:
        empty_wire = encode_http2_settings_frame()
        empty_frame, _ = decode_http2_frame(empty_wire)
        assert empty_frame.flags == 0
        assert decode_http2_settings_payload(empty_frame.payload) == {}

        ack_wire = encode_http2_settings_frame(ack=True)
        ack_frame, _ = decode_http2_frame(ack_wire)
        assert ack_frame.frame_type == HTTP2_FRAME_SETTINGS
        assert ack_frame.flags == HTTP2_FLAG_ACK
        assert ack_frame.payload == b""

    def test_settings_validation_errors(self) -> None:
        with pytest.raises(ValueError, match="empty payload"):
            encode_http2_settings_frame({1: 10}, ack=True)
        with pytest.raises(ValueError, match="identifier"):
            encode_http2_settings_frame({0x10000: 1})
        with pytest.raises(ValueError, match="value"):
            encode_http2_settings_frame({1: 0x100000000})
        with pytest.raises(ValueError, match="multiple of 6"):
            decode_http2_settings_payload(b"\x00\x01\x00\x00\x01")


class TestHttp2DiagnosticsAndClient:
    @pytest.mark.parametrize(
        ("has_httpx", "has_h2", "expected_backend"),
        [
            (True, True, "httpx"),
            (False, True, "h2"),
            (True, False, "unavailable"),
            (False, False, "unavailable"),
        ],
    )
    def test_http2_client_backend_status(
        self,
        monkeypatch: pytest.MonkeyPatch,
        has_httpx: bool,
        has_h2: bool,
        expected_backend: str,
    ) -> None:
        def fake_import(name: str) -> object | None:
            if name == "httpx":
                return object() if has_httpx else None
            if name == "h2":
                return object() if has_h2 else None
            return None

        monkeypatch.setattr(pc, "_try_import_optional", fake_import)
        assert http2_client_backend_status() == {
            "httpx_installed": has_httpx,
            "h2_installed": has_h2,
            "preferred_backend": expected_backend,
        }

    def test_inspect_http2_support_url_and_tls_validation(self) -> None:
        bad_scheme = inspect_http2_support("ftp://example.test/file")
        assert not bad_scheme.supports_h2
        assert "http or https" in bad_scheme.error

        cleartext = inspect_http2_support("http://example.test:8080/")
        assert not cleartext.supports_h2
        assert cleartext.port == 8080
        assert "cleartext HTTP" in cleartext.error

        bad_port = inspect_http2_support("https://example.test:99999/")
        assert not bad_port.supports_h2
        assert "invalid URL port" in bad_port.error

        missing_ca = inspect_http2_support(
            "https://example.test/",
            ca_bundle="/nonexistent/path/to/ca-bundle.pem",
        )
        assert not missing_ca.supports_h2
        assert "TLS context configuration error" in missing_ca.error

    def test_inspect_http2_support_alpn_and_settings_exchange(self) -> None:
        server_settings_frame = encode_http2_settings_frame({0x3: 128, 0x4: 65535})
        raw_sock = _FakeRawSocket()
        tls_sock = _FakeTlsSocket(
            alpn="h2",
            tls_version="TLSv1.3",
            incoming=server_settings_frame,
            chunk_size=3,
        )
        ssl_ctx = _FakeSslContext(tls_sock)
        connected_target: list[tuple[tuple[str, int], float]] = []

        def fake_connect(addr: tuple[str, int], timeout: float) -> _FakeRawSocket:
            connected_target.append((addr, timeout))
            return raw_sock

        report = inspect_http2_support(
            "https://api.example.test:8443/v1",
            timeout_seconds=3.0,
            verify_settings=True,
            socket_connector=fake_connect,  # type: ignore[arg-type]
            ssl_context_factory=lambda **_kw: ssl_ctx,  # type: ignore[arg-type,return-value]
        )

        assert connected_target == [(("api.example.test", 8443), 3.0)]
        assert ssl_ctx.alpn_protocols == ["h2", "http/1.1"]
        assert ssl_ctx.wrapped_hostname == "api.example.test"
        assert bytes(tls_sock.sent) == HTTP2_CLIENT_PREFACE + encode_http2_settings_frame({})
        assert tls_sock.closed is True
        assert report.supports_h2 is True
        assert report.alpn_protocol == "h2"
        assert report.tls_version == "TLSv1.3"
        assert report.settings_received is True
        assert report.server_settings == {3: 128, 4: 65535}
        assert report.error == ""
        assert report.to_json()["server_settings"] == {"3": 128, "4": 65535}

    def test_inspect_http2_support_http11_skips_settings_and_handles_wrap_error(self) -> None:
        tls_sock = _FakeTlsSocket(alpn="http/1.1", tls_version="TLSv1.2")
        ssl_ctx = _FakeSslContext(tls_sock)
        report = inspect_http2_support(
            "https://legacy.example.test/",
            verify_settings=True,
            socket_connector=lambda _addr, _t: _FakeRawSocket(),  # type: ignore[arg-type,return-value]
            ssl_context_factory=lambda **_kw: ssl_ctx,  # type: ignore[arg-type,return-value]
        )
        assert report.supports_h2 is False
        assert report.alpn_protocol == "http/1.1"
        assert report.settings_received is False
        assert bytes(tls_sock.sent) == b""
        assert tls_sock.closed is True

        # Ensure raw socket is closed when TLS handshake raises SSLError.
        raw_sock = _FakeRawSocket()
        failing_ctx = _FakeSslContext(wrap_error=ssl.SSLError("handshake failed"))
        err_report = inspect_http2_support(
            "https://broken.example.test/",
            socket_connector=lambda _addr, _t: raw_sock,  # type: ignore[arg-type,return-value]
            ssl_context_factory=lambda **_kw: failing_ctx,  # type: ignore[arg-type,return-value]
        )
        assert err_report.supports_h2 is False
        assert "handshake failed" in err_report.error
        assert raw_sock.closed is True

    def test_inspect_http2_support_rejects_oversized_settings_frame(self) -> None:
        oversized_header = (70_000).to_bytes(3, "big") + struct.pack(
            "!BBI",
            HTTP2_FRAME_SETTINGS,
            0,
            0,
        )
        tls_sock = _FakeTlsSocket(alpn="h2", incoming=oversized_header)
        ssl_ctx = _FakeSslContext(tls_sock)
        report = inspect_http2_support(
            "https://huge.example.test/",
            verify_settings=True,
            socket_connector=lambda _addr, _t: _FakeRawSocket(),  # type: ignore[arg-type,return-value]
            ssl_context_factory=lambda **_kw: ssl_ctx,  # type: ignore[arg-type,return-value]
        )
        assert report.supports_h2 is True
        assert report.settings_received is False
        assert "too large" in report.error
        assert tls_sock.closed is True

    def test_send_http2_request_graceful_fallback_and_policy(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(pc, "_try_import_optional", lambda _name: None)

        resp = send_http2_request("https://app.example.test/status")
        assert resp.backend == "unavailable"
        assert resp.status is None
        assert resp.ok is False
        assert "optional 'httpx[http2]' or 'h2'" in resp.error
        assert resp.to_json()["backend"] == "unavailable"

        # no_destructive_actions blocks POST, allows GET (which then falls back cleanly)
        readonly_session = _make_session(no_destructive_actions=True)
        blocked_post = send_http2_request("/items", method="POST", session=readonly_session)
        assert blocked_post.backend == "blocked"
        assert "no_destructive_actions" in blocked_post.error

        allowed_get = send_http2_request("/items", method="GET", session=readonly_session)
        assert allowed_get.backend == "unavailable"
        assert allowed_get.url == "https://app.example.test/items"

        # Scope enforcement blocks out-of-scope URLs
        scoped_session = _make_session(
            in_scope=["https://app.example.test"],
            out_of_scope=["https://app.example.test/admin"],
        )
        blocked_scope = send_http2_request(
            "https://other.example.test/data",
            session=scoped_session,
        )
        assert blocked_scope.backend == "blocked"
        assert "outside target scope" in blocked_scope.error

    def test_send_http2_request_via_mocked_httpx_and_header_scoping(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        captured: list[dict[str, object]] = []

        class _FakeHttpxClient:
            def __init__(self, **kwargs: object) -> None:
                self._init_kwargs = kwargs

            def __enter__(self) -> _FakeHttpxClient:
                return self

            def __exit__(self, *_exc: object) -> None:
                return None

            def request(
                self,
                method: str,
                url: str,
                *,
                headers: dict[str, str],
                content: bytes | None,
            ) -> SimpleNamespace:
                captured.append(
                    {
                        "init": self._init_kwargs,
                        "method": method,
                        "url": url,
                        "headers": headers,
                        "content": content,
                    }
                )
                return SimpleNamespace(
                    status_code=200,
                    http_version="HTTP/2",
                    headers={"Content-Type": "application/json", "X-Test": "1"},
                    content=b'{"ok":true}',
                )

        fake_httpx = SimpleNamespace(Client=_FakeHttpxClient)
        monkeypatch.setattr(
            pc,
            "_try_import_optional",
            lambda name: fake_httpx if name == "httpx" else object(),
        )

        session = _make_session(
            "https://app.example.test/",
            in_scope=["https://app.example.test", "https://cdn.example.test"],
            default_headers={"Authorization": "Bearer secret-token"},
        )
        same_resp = send_http2_request(
            "/api/me",
            method="GET",
            headers={"X-Custom": "yes"},
            session=session,
        )
        assert same_resp.ok is True
        assert same_resp.status == 200
        assert same_resp.http_version == "HTTP/2"
        assert same_resp.backend == "httpx"
        assert same_resp.headers == {"content-type": "application/json", "x-test": "1"}
        assert same_resp.text == '{"ok":true}'
        assert captured[0]["headers"] == {
            "Authorization": "Bearer secret-token",
            "X-Custom": "yes",
        }

        # Real ProbeSession enforces same-origin in in_scope().
        blocked_cross = send_http2_request("https://cdn.example.test/asset.js", session=session)
        assert blocked_cross.backend == "blocked"
        assert "outside target scope" in blocked_cross.error
        assert len(captured) == 1

        # Even if a custom session permits cross-origin in_scope(), default_headers must not leak.
        cross_session = SimpleNamespace(
            target_url="https://app.example.test/",
            default_headers={"Authorization": "Bearer secret-token"},
            no_destructive_actions=False,
            ca_bundle=None,
            absolute=lambda u: u,
            in_scope=lambda _u: True,
        )
        cross_resp = send_http2_request(
            "https://cdn.example.test/asset.js",
            session=cross_session,  # type: ignore[arg-type]
        )
        assert cross_resp.ok is True
        assert captured[1]["headers"] == {}

    def test_send_http2_request_raw_h2_rejects_cleartext(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(
            pc,
            "_try_import_optional",
            lambda name: object() if name == "h2" else None,
        )
        resp = send_http2_request("http://app.example.test/ping")
        assert resp.backend == "h2"
        assert resp.status is None
        assert "requires an https URL" in resp.error


# ===========================================================================
# 2. gRPC & Protobuf Wire Codec + gRPC-Web Tests
# ===========================================================================


class TestProtobufWireCodec:
    @pytest.mark.parametrize(
        ("value", "expected_bytes"),
        [
            (0, b"\x00"),
            (1, b"\x01"),
            (127, b"\x7f"),
            (128, b"\x80\x01"),
            (150, b"\x96\x01"),
            (300, b"\xac\x02"),
            (16384, b"\x80\x80\x01"),
            ((1 << 32) - 1, b"\xff\xff\xff\xff\x0f"),
            ((1 << 63) - 1, b"\xff\xff\xff\xff\xff\xff\xff\xff\x7f"),
            ((1 << 64) - 1, b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01"),
        ],
    )
    def test_varint_roundtrip(self, value: int, expected_bytes: bytes) -> None:
        encoded = encode_varint(value)
        assert encoded == expected_bytes
        decoded, end = decode_varint(encoded)
        assert decoded == value
        assert end == len(encoded)

    def test_varint_offset_and_error_cases(self) -> None:
        buf = encode_varint(42) + encode_varint(9999)
        v1, off1 = decode_varint(buf, 0)
        v2, off2 = decode_varint(buf, off1)
        assert (v1, v2, off2) == (42, 9999, len(buf))

        with pytest.raises(ValueError, match="non-negative"):
            encode_varint(-1)
        with pytest.raises(ValueError, match="truncated varint"):
            decode_varint(b"")
        with pytest.raises(ValueError, match="truncated varint"):
            decode_varint(b"\x80\x80")
        with pytest.raises(ValueError, match="truncated varint"):
            decode_varint(b"\x01", offset=-1)
        with pytest.raises(ValueError, match="64-bit wire limit"):
            decode_varint(b"\x80" * 10 + b"\x01")

    def test_encode_and_decode_wire_fields(self) -> None:
        fixed64_tag = encode_varint((3 << 3) | WIRE_FIXED64)
        fixed32_tag = encode_varint((4 << 3) | WIRE_FIXED32)
        blob = (
            encode_varint_field(1, 12345)
            + encode_length_delimited(2, b"proto-payload")
            + fixed64_tag
            + b"\x01\x02\x03\x04\x05\x06\x07\x08"
            + fixed32_tag
            + b"\xaa\xbb\xcc\xdd"
        )
        fields = decode_wire_fields(blob)
        assert fields == [
            (1, WIRE_VARINT, 12345),
            (2, WIRE_LENGTH_DELIMITED, b"proto-payload"),
            (3, WIRE_FIXED64, b"\x01\x02\x03\x04\x05\x06\x07\x08"),
            (4, WIRE_FIXED32, b"\xaa\xbb\xcc\xdd"),
        ]

    def test_wire_field_validation_errors(self) -> None:
        with pytest.raises(ValueError, match="positive"):
            encode_varint_field(0, 1)
        with pytest.raises(ValueError, match="positive"):
            encode_length_delimited(0, b"x")
        with pytest.raises(ValueError, match="invalid protobuf field number"):
            decode_wire_fields(encode_varint(0))
        with pytest.raises(ValueError, match="truncated fixed64"):
            decode_wire_fields(encode_varint((1 << 3) | WIRE_FIXED64) + b"\x00" * 4)
        with pytest.raises(ValueError, match="truncated length-delimited"):
            decode_wire_fields(encode_varint((1 << 3) | WIRE_LENGTH_DELIMITED) + b"\x05abc")
        with pytest.raises(ValueError, match="truncated fixed32"):
            decode_wire_fields(encode_varint((1 << 3) | WIRE_FIXED32) + b"\x00\x01")
        with pytest.raises(ValueError, match="unsupported protobuf wire type"):
            decode_wire_fields(encode_varint((1 << 3) | 3))


class TestGrpcFramingAndMessages:
    def test_grpc_frame_encode_decode_variants(self) -> None:
        msg_wire = encode_grpc_frame(b"hello", compressed=False)
        comp_wire = encode_grpc_frame(b"zipped", compressed=True)
        tr_wire = encode_grpc_frame(b"grpc-status: 0\r\n", trailers=True)
        comp_tr_wire = encode_grpc_frame(b"x", compressed=True, trailers=True)

        f1, off1 = decode_grpc_frame(msg_wire + comp_wire + tr_wire + comp_tr_wire, offset=0)
        f2, off2 = decode_grpc_frame(msg_wire + comp_wire + tr_wire + comp_tr_wire, offset=off1)
        f3, off3 = decode_grpc_frame(msg_wire + comp_wire + tr_wire + comp_tr_wire, offset=off2)
        f4, off4 = decode_grpc_frame(msg_wire + comp_wire + tr_wire + comp_tr_wire, offset=off3)

        assert f1 == GrpcFrame(compressed=False, payload=b"hello", flags=GRPC_FLAG_UNCOMPRESSED)
        assert f1.is_trailers is False
        assert f2 == GrpcFrame(compressed=True, payload=b"zipped", flags=GRPC_FLAG_COMPRESSED)
        assert f3.is_trailers is True
        assert f3.flags == GRPC_WEB_FLAG_TRAILERS
        assert f4.compressed is True and f4.is_trailers is True
        assert off4 == len(msg_wire + comp_wire + tr_wire + comp_tr_wire)

    def test_grpc_frame_truncation_errors(self) -> None:
        with pytest.raises(ValueError, match="truncated gRPC frame header"):
            decode_grpc_frame(b"\x00\x00\x00")
        with pytest.raises(ValueError, match="truncated gRPC frame header"):
            decode_grpc_frame(b"\x00\x00\x00\x00\x00", offset=-1)
        with pytest.raises(ValueError, match="truncated gRPC frame payload"):
            decode_grpc_frame(struct.pack("!BI", 0, 10) + b"short")

    def test_parse_grpc_web_trailers(self) -> None:
        raw = (
            b"Grpc-Status: 7\r\n"
            b"Grpc-Message: permission%20denied: scope\r\n"
            b"\r\n"
            b"malformed-line-without-colon\n"
            b"X-Custom-Trailer:  value-1  \n"
        )
        assert parse_grpc_web_trailers(raw) == {
            "grpc-status": "7",
            "grpc-message": "permission%20denied: scope",
            "x-custom-trailer": "value-1",
        }

    def test_grpc_health_check_codec(self) -> None:
        assert encode_grpc_health_check_request("") == b""
        req = encode_grpc_health_check_request("acme.billing.v1.BillingService")
        assert decode_wire_fields(req) == [
            (1, WIRE_LENGTH_DELIMITED, b"acme.billing.v1.BillingService")
        ]

        assert decode_grpc_health_check_response(b"") == {
            "status_code": 0,
            "status": "UNKNOWN",
        }
        assert decode_grpc_health_check_response(encode_varint_field(1, 1)) == {
            "status_code": 1,
            "status": "SERVING",
        }
        assert decode_grpc_health_check_response(encode_varint_field(1, 2)) == {
            "status_code": 2,
            "status": "NOT_SERVING",
        }
        assert decode_grpc_health_check_response(encode_varint_field(1, 3)) == {
            "status_code": 3,
            "status": "SERVICE_UNKNOWN",
        }
        assert decode_grpc_health_check_response(encode_varint_field(1, 99)) == {
            "status_code": 99,
            "status": "UNKNOWN(99)",
        }

    def test_grpc_reflection_list_services_codec(self) -> None:
        empty_req = encode_grpc_reflection_list_services_request()
        # Field 7 must still be serialized on the wire even when empty.
        assert decode_wire_fields(empty_req) == [(7, WIRE_LENGTH_DELIMITED, b"")]

        host_req = encode_grpc_reflection_list_services_request(
            host="rpc.example.test",
            list_services="*",
        )
        assert decode_wire_fields(host_req) == [
            (1, WIRE_LENGTH_DELIMITED, b"rpc.example.test"),
            (7, WIRE_LENGTH_DELIMITED, b"*"),
        ]

        svc_a = encode_length_delimited(1, b"grpc.health.v1.Health")
        svc_b = encode_length_delimited(1, b"acme.orders.v1.OrderService")
        list_resp = encode_length_delimited(1, svc_a) + encode_length_delimited(1, svc_b)
        full_resp = encode_length_delimited(1, b"ignored-host") + encode_length_delimited(
            6, list_resp
        )
        assert decode_grpc_reflection_list_services_response(full_resp) == [
            "grpc.health.v1.Health",
            "acme.orders.v1.OrderService",
        ]
        assert decode_grpc_reflection_list_services_response(b"") == []


class TestProbeGrpcWebService:
    def test_binary_mode_message_and_trailers_parsing(self) -> None:
        session = _make_session("https://rpc.example.test/api")
        health_resp_msg = encode_varint_field(1, 1)
        wire_resp = encode_grpc_frame(health_resp_msg) + encode_grpc_frame(
            b"grpc-status: 0\r\ngrpc-message: all%20good\r\n",
            trailers=True,
        )
        mock_request = MagicMock(
            return_value=ProbeResponse(
                "POST",
                "https://rpc.example.test/api/grpc.health.v1.Health/Check",
                200,
                "https://rpc.example.test/api/grpc.health.v1.Health/Check",
                12,
                headers={"Content-Type": "application/grpc-web+proto"},
                body_bytes=wire_resp,
            )
        )
        session.request = mock_request  # type: ignore[method-assign]

        req_payload = encode_grpc_health_check_request("orders")
        result = probe_grpc_web_service(
            session,
            "https://rpc.example.test/api",
            "/grpc.health.v1.Health/Check",
            req_payload,
            extra_headers={"X-Trace-Id": "abc-123"},
        )

        mock_request.assert_called_once()
        call_args, call_kwargs = mock_request.call_args
        assert call_args == ("POST", "https://rpc.example.test/api/grpc.health.v1.Health/Check")
        assert call_kwargs["data"] == encode_grpc_frame(req_payload)
        assert call_kwargs["headers"]["Content-Type"] == "application/grpc-web+proto"
        assert call_kwargs["headers"]["X-Grpc-Web"] == "1"
        assert call_kwargs["headers"]["X-Trace-Id"] == "abc-123"

        assert result.blocked is False
        assert result.error == ""
        assert result.http_status == 200
        assert result.grpc_status == 0
        assert result.grpc_message == "all good"
        assert result.is_grpc_response is True
        assert decode_grpc_health_check_response(result.response_payload) == {
            "status_code": 1,
            "status": "SERVING",
        }
        assert result.to_json()["is_grpc_response"] is True

    def test_text_mode_concatenated_base64_chunks_and_url_dedup(self) -> None:
        session = _make_session("https://rpc.example.test/")
        msg_frame = encode_grpc_frame(encode_varint_field(1, 2))
        trailer_frame = encode_grpc_frame(b"grpc-status: 0\r\n", trailers=True)
        # gRPC-Web-Text commonly concatenates independently base64-encoded chunks.
        text_wire = base64.b64encode(msg_frame) + base64.b64encode(trailer_frame)

        url_with_method = "https://rpc.example.test/grpc.health.v1.Health/Check"
        mock_request = MagicMock(
            return_value=ProbeResponse(
                "POST",
                url_with_method,
                200,
                url_with_method,
                8,
                headers={"Content-Type": "application/grpc-web-text"},
                body_bytes=text_wire,
            )
        )
        session.request = mock_request  # type: ignore[method-assign]

        result = probe_grpc_web_service(
            session,
            url_with_method,
            "grpc.health.v1.Health/Check",
            b"\x0a\x00",
            text_mode=True,
        )
        call_args, call_kwargs = mock_request.call_args
        assert call_args == ("POST", url_with_method)
        assert call_kwargs["headers"]["Content-Type"] == "application/grpc-web-text"
        assert call_kwargs["data"] == base64.b64encode(encode_grpc_frame(b"\x0a\x00"))
        assert result.grpc_status == 0
        assert decode_grpc_health_check_response(result.response_payload)["status"] == "NOT_SERVING"

    def test_text_mode_invalid_base64_and_header_trailers(self) -> None:
        session = _make_session("https://rpc.example.test/")
        session.request = MagicMock(  # type: ignore[method-assign]
            return_value=ProbeResponse(
                "POST",
                "https://rpc.example.test/svc/Op",
                200,
                "https://rpc.example.test/svc/Op",
                5,
                headers={"Content-Type": "application/grpc-web-text"},
                body_bytes=b"!!!not-valid-base64!!!",
            )
        )
        bad_b64 = probe_grpc_web_service(session, "/", "svc/Op", text_mode=True)
        assert bad_b64.is_grpc_response is False
        assert "invalid base64" in bad_b64.error

        # Trailers-only HTTP header response (no body frames)
        session.request = MagicMock(  # type: ignore[method-assign]
            return_value=ProbeResponse(
                "POST",
                "https://rpc.example.test/svc/Op",
                200,
                "https://rpc.example.test/svc/Op",
                5,
                headers={
                    "Content-Type": "application/grpc-web+proto",
                    "Grpc-Status": "12",
                    "Grpc-Message": "method%20unimplemented",
                },
                body_bytes=b"",
            )
        )
        header_only = probe_grpc_web_service(session, "/", "svc/Op")
        assert header_only.is_grpc_response is True
        assert header_only.grpc_status == 12
        assert header_only.grpc_message == "method unimplemented"

    def test_scope_check_and_no_destructive_actions_block(self) -> None:
        readonly_session = _make_session(
            "https://rpc.example.test/",
            no_destructive_actions=True,
        )
        readonly_mock = MagicMock()
        readonly_session.request = readonly_mock  # type: ignore[method-assign]

        blocked_policy = probe_grpc_web_service(
            readonly_session,
            "https://rpc.example.test/",
            "grpc.health.v1.Health/Check",
        )
        assert blocked_policy.blocked is True
        assert blocked_policy.is_grpc_response is False
        assert "no_destructive_actions" in blocked_policy.error
        readonly_mock.assert_not_called()

        scoped_session = _make_session(
            "https://rpc.example.test/",
            in_scope=["https://rpc.example.test"],
        )
        scope_mock = MagicMock()
        scoped_session.request = scope_mock  # type: ignore[method-assign]

        blocked_scope = probe_grpc_web_service(
            scoped_session,
            "https://outside.example.test/",
            "grpc.health.v1.Health/Check",
        )
        assert blocked_scope.blocked is True
        assert "outside target scope" in blocked_scope.error
        scope_mock.assert_not_called()

    def test_transport_error_and_non_grpc_response(self) -> None:
        session = _make_session("https://rpc.example.test/")
        session.request = MagicMock(  # type: ignore[method-assign]
            return_value=ProbeResponse(
                "POST",
                "https://rpc.example.test/svc/Op",
                None,
                "https://rpc.example.test/svc/Op",
                5,
                error="connection timed out",
            )
        )
        err_res = probe_grpc_web_service(session, "/", "svc/Op")
        assert err_res.error == "connection timed out"
        assert err_res.is_grpc_response is False

        session.request = MagicMock(  # type: ignore[method-assign]
            return_value=ProbeResponse(
                "POST",
                "https://rpc.example.test/svc/Op",
                404,
                "https://rpc.example.test/svc/Op",
                5,
                headers={"Content-Type": "text/html"},
                body_bytes=b"<html>Not Found</html>",
            )
        )
        html_res = probe_grpc_web_service(session, "/", "svc/Op")
        assert html_res.http_status == 404
        assert html_res.grpc_status is None
        assert html_res.is_grpc_response is False


# ===========================================================================
# 3. RFC 6455 WebSocket Codec & ScopedWebSocketClient Tests
# ===========================================================================


class TestWebSocketCodec:
    def test_compute_ws_accept_key_rfc6455_vector(self) -> None:
        # Official RFC 6455 Section 1.3 test vector.
        assert compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        assert (
            compute_ws_accept_key("  dGhlIHNhbXBsZSBub25jZQ== \r\n")
            == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        )

    def test_text_binary_masked_unmasked_roundtrip(self) -> None:
        mask = b"\x37\xfa\x21\x3d"
        masked_text_wire = encode_ws_frame("Hello", masked=True, mask_key=mask)
        # RFC 6455 Section 5.7 masked "Hello" example bytes
        assert masked_text_wire == b"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58"
        frame, end = decode_ws_frame(masked_text_wire)
        assert end == len(masked_text_wire)
        assert frame.fin is True
        assert frame.opcode == WS_OPCODE_TEXT
        assert frame.masked is True
        assert frame.mask_key == mask
        assert frame.text == "Hello"
        assert frame.is_control is False
        assert frame.to_json() == {
            "fin": True,
            "opcode": WS_OPCODE_TEXT,
            "masked": True,
            "payload_len": 5,
            "is_control": False,
        }

        unmasked_bin_wire = encode_ws_frame(
            b"\x00\x01\xff",
            masked=False,
            rsv1=True,
            rsv2=False,
            rsv3=True,
        )
        bin_frame, _ = decode_ws_frame(unmasked_bin_wire)
        assert bin_frame.opcode == WS_OPCODE_BINARY
        assert bin_frame.masked is False
        assert bin_frame.payload == b"\x00\x01\xff"
        assert (bin_frame.rsv1, bin_frame.rsv2, bin_frame.rsv3) == (True, False, True)

        # Random mask key generation when mask_key=None
        auto_masked = encode_ws_frame("auto", masked=True)
        auto_frame, _ = decode_ws_frame(auto_masked)
        assert auto_frame.masked is True
        assert len(auto_frame.mask_key) == 4
        assert auto_frame.text == "auto"

    @pytest.mark.parametrize(
        ("size", "expected_len_indicator", "header_overhead"),
        [
            (0, 0, 2),
            (125, 125, 2),
            (126, 126, 4),
            (1024, 126, 4),
            (65535, 126, 4),
            (65536, 127, 10),
        ],
    )
    def test_extended_length_encodings(
        self,
        size: int,
        expected_len_indicator: int,
        header_overhead: int,
    ) -> None:
        payload = bytes(idx % 251 for idx in range(size))
        unmasked_wire = encode_ws_frame(payload, masked=False)
        assert (unmasked_wire[1] & 0x7F) == expected_len_indicator
        assert len(unmasked_wire) == header_overhead + size
        decoded, end = decode_ws_frame(unmasked_wire)
        assert end == len(unmasked_wire)
        assert decoded.payload == payload

        masked_wire = encode_ws_frame(payload, masked=True, mask_key=b"\x11\x22\x33\x44")
        assert len(masked_wire) == header_overhead + 4 + size
        decoded_masked, _ = decode_ws_frame(masked_wire)
        assert decoded_masked.payload == payload

    def test_control_frames_ping_pong_close(self) -> None:
        ping_wire = encode_ws_frame(b"hb", opcode=WS_OPCODE_PING, masked=False)
        pong_wire = encode_ws_frame(b"hb", opcode=WS_OPCODE_PONG, masked=True, mask_key=b"ABCD")
        close_payload = struct.pack("!H", 1000) + b"normal closure"
        close_wire = encode_ws_frame(close_payload, opcode=WS_OPCODE_CLOSE, masked=False)

        buf = ping_wire + pong_wire + close_wire
        f1, o1 = decode_ws_frame(buf, offset=0)
        f2, o2 = decode_ws_frame(buf, offset=o1)
        f3, o3 = decode_ws_frame(buf, offset=o2)

        assert (f1.opcode, f1.is_control, f1.payload) == (WS_OPCODE_PING, True, b"hb")
        assert (f2.opcode, f2.is_control, f2.payload) == (WS_OPCODE_PONG, True, b"hb")
        assert (f3.opcode, f3.is_control, f3.payload) == (WS_OPCODE_CLOSE, True, close_payload)
        assert o3 == len(buf)

    def test_encode_and_decode_error_cases(self) -> None:
        with pytest.raises(ValueError, match="opcode"):
            encode_ws_frame(b"", opcode=16)
        with pytest.raises(ValueError, match="must not be fragmented"):
            encode_ws_frame(b"p", opcode=WS_OPCODE_PING, fin=False)
        with pytest.raises(ValueError, match="must not exceed 125 bytes"):
            encode_ws_frame(b"x" * 126, opcode=WS_OPCODE_PING)
        with pytest.raises(ValueError, match="exactly 4 bytes"):
            encode_ws_frame(b"hi", masked=True, mask_key=b"\x01\x02")

        with pytest.raises(ValueError, match="truncated WebSocket frame header"):
            decode_ws_frame(b"\x81")
        with pytest.raises(ValueError, match="truncated 16-bit"):
            decode_ws_frame(b"\x82\x7e\x00")
        with pytest.raises(ValueError, match="truncated 64-bit"):
            decode_ws_frame(b"\x82\x7f\x00\x00\x00")
        with pytest.raises(ValueError, match="invalid RFC 6455 control frame"):
            decode_ws_frame(b"\x09\x00")  # fragmented PING (fin=0)
        with pytest.raises(ValueError, match="invalid RFC 6455 control frame"):
            decode_ws_frame(b"\x89\x7e\x00\x7e" + b"a" * 126)  # PING len 126
        with pytest.raises(ValueError, match="exceeds limit"):
            decode_ws_frame(encode_ws_frame(b"0123456789", masked=False), max_payload_bytes=5)
        with pytest.raises(ValueError, match="truncated WebSocket mask key"):
            decode_ws_frame(b"\x81\x82\xaa\xbb")
        with pytest.raises(ValueError, match="truncated WebSocket payload"):
            decode_ws_frame(b"\x81\x05abc")


class TestScopedWebSocketClient:
    def test_handshake_headers_cookies_and_duplex_send_recv(self) -> None:
        session = _make_session(
            "https://app.example.test/",
            default_headers={"Authorization": "Bearer tok-123"},
        )
        # Add matching cookie and non-matching cookies to verify origin/path/secure filtering.
        session.cookies.set_cookie(
            Cookie(
                version=0,
                name="sid",
                value="session-xyz",
                port=None,
                port_specified=False,
                domain="app.example.test",
                domain_specified=True,
                domain_initial_dot=False,
                path="/ws",
                path_specified=True,
                secure=True,
                expires=None,
                discard=True,
                comment=None,
                comment_url=None,
                rest={},
                rfc2109=False,
            )
        )
        session.cookies.set_cookie(
            Cookie(
                version=0,
                name="other_path",
                value="skip",
                port=None,
                port_specified=False,
                domain="app.example.test",
                domain_specified=True,
                domain_initial_dot=False,
                path="/admin",
                path_specified=True,
                secure=True,
                expires=None,
                discard=True,
                comment=None,
                comment_url=None,
                rest={},
                rfc2109=False,
            )
        )

        # Combine first server frame directly after handshake headers to test buffer preservation.
        server_frames = (
            encode_ws_frame("welcome", masked=False)
            + encode_ws_frame(b"\xde\xad\xbe\xef", masked=False)
            + encode_ws_frame(b"x" * 300, opcode=WS_OPCODE_BINARY, masked=False)
        )
        transport = _InMemoryWebSocketTransport(
            server_frames=server_frames,
            extra_response_headers={"Sec-WebSocket-Protocol": "chat.v1"},
            combine_handshake_and_frames=True,
            recv_chunk_size=7,
        )

        with ScopedWebSocketClient(
            "/ws/events?room=42",
            session=session,
            subprotocols=("chat.v1", "chat.v2"),
            headers={"X-Client": "unit-test"},
            transport=transport,
        ) as ws:
            assert ws.connected is True
            assert ws.ws_url == "wss://app.example.test/ws/events?room=42"
            assert ws.handshake_status == 101
            assert ws.negotiated_subprotocol == "chat.v1"

            req_text = transport.handshake_request.decode("ascii")
            assert req_text.startswith("GET /ws/events?room=42 HTTP/1.1\r\n")
            assert "Host: app.example.test\r\n" in req_text
            assert "Upgrade: websocket\r\n" in req_text
            assert "Connection: Upgrade\r\n" in req_text
            assert "Sec-WebSocket-Version: 13\r\n" in req_text
            assert "Origin: https://app.example.test\r\n" in req_text
            assert "Sec-WebSocket-Protocol: chat.v1, chat.v2\r\n" in req_text
            assert "Authorization: Bearer tok-123\r\n" in req_text
            assert "Cookie: sid=session-xyz\r\n" in req_text
            assert "other_path" not in req_text
            assert "X-Client: unit-test\r\n" in req_text

            # Receive server frames (including trailing bytes from handshake chunk).
            f1 = ws.recv_frame()
            f2 = ws.recv_frame()
            f3 = ws.recv_frame()
            assert (f1.opcode, f1.text) == (WS_OPCODE_TEXT, "welcome")
            assert (f2.opcode, f2.payload) == (WS_OPCODE_BINARY, b"\xde\xad\xbe\xef")
            assert (f3.opcode, f3.payload) == (WS_OPCODE_BINARY, b"x" * 300)

            # Send text, binary, ping, pong, close and verify RFC 6455 client masking.
            ws.send_text("hello server")
            ws.send_binary(b"\x01\x02\x03")
            ws.send_ping(b"ping1")
            ws.send_pong(b"pong1")
            ws.send_close(1000, "bye")

        assert ws.connected is False
        assert transport.closed is True

        # Decode all 5 client frames from transport.sent_frame_bytes.
        raw_sent = bytes(transport.sent_frame_bytes)
        decoded_sent: list[WebSocketFrame] = []
        pos = 0
        while pos < len(raw_sent):
            frm, pos = decode_ws_frame(raw_sent, offset=pos)
            assert frm.masked is True  # RFC 6455 §5.1 requires client-to-server masking
            decoded_sent.append(frm)

        assert len(decoded_sent) == 5
        assert (decoded_sent[0].opcode, decoded_sent[0].text) == (WS_OPCODE_TEXT, "hello server")
        assert (decoded_sent[1].opcode, decoded_sent[1].payload) == (
            WS_OPCODE_BINARY,
            b"\x01\x02\x03",
        )
        assert (decoded_sent[2].opcode, decoded_sent[2].payload) == (WS_OPCODE_PING, b"ping1")
        assert (decoded_sent[3].opcode, decoded_sent[3].payload) == (WS_OPCODE_PONG, b"pong1")
        assert (decoded_sent[4].opcode, decoded_sent[4].payload) == (
            WS_OPCODE_CLOSE,
            struct.pack("!H", 1000) + b"bye",
        )

    def test_recv_message_fragmentation_and_interleaved_ping_auto_pong(self) -> None:
        server_frames = (
            encode_ws_frame("part1-", opcode=WS_OPCODE_TEXT, fin=False, masked=False)
            + encode_ws_frame(b"hb-mid", opcode=WS_OPCODE_PING, fin=True, masked=False)
            + encode_ws_frame("part2", opcode=WS_OPCODE_CONTINUATION, fin=True, masked=False)
            + encode_ws_frame(b"solo-ping", opcode=WS_OPCODE_PING, fin=True, masked=False)
            + encode_ws_frame(struct.pack("!H", 1000), opcode=WS_OPCODE_CLOSE, fin=True, masked=False)
        )
        transport = _InMemoryWebSocketTransport(server_frames=server_frames, recv_chunk_size=3)
        with ScopedWebSocketClient("ws://app.example.test/live", transport=transport) as ws:
            msg = ws.recv_message(auto_pong=True)
            assert msg.fin is True
            assert msg.opcode == WS_OPCODE_TEXT
            assert msg.text == "part1-part2"

            solo_ping = ws.recv_message(auto_pong=False)
            assert solo_ping.opcode == WS_OPCODE_PING
            assert solo_ping.payload == b"solo-ping"

            close_frame = ws.recv_message()
            assert close_frame.opcode == WS_OPCODE_CLOSE

        # Exactly one auto-PONG (for hb-mid) must have been sent; none for solo-ping.
        pong_frame, end = decode_ws_frame(bytes(transport.sent_frame_bytes))
        assert end == len(transport.sent_frame_bytes)
        assert pong_frame.opcode == WS_OPCODE_PONG
        assert pong_frame.payload == b"hb-mid"

    def test_recv_message_protocol_and_limit_errors(self) -> None:
        # Unexpected leading continuation frame
        t1 = _InMemoryWebSocketTransport(
            server_frames=encode_ws_frame(b"orphan", opcode=WS_OPCODE_CONTINUATION, masked=False)
        )
        with ScopedWebSocketClient("ws://app.example.test/ws", transport=t1) as ws:
            with pytest.raises(WebSocketProtocolError, match="unexpected WebSocket continuation"):
                ws.recv_message()

        # Non-continuation data frame mid-message
        t2 = _InMemoryWebSocketTransport(
            server_frames=(
                encode_ws_frame("a", opcode=WS_OPCODE_TEXT, fin=False, masked=False)
                + encode_ws_frame("b", opcode=WS_OPCODE_TEXT, fin=True, masked=False)
            )
        )
        with ScopedWebSocketClient("ws://app.example.test/ws", transport=t2) as ws:
            with pytest.raises(WebSocketProtocolError, match="expected WebSocket continuation"):
                ws.recv_message()

        # Exceeding max_fragments
        t3 = _InMemoryWebSocketTransport(
            server_frames=(
                encode_ws_frame("a", opcode=WS_OPCODE_TEXT, fin=False, masked=False)
                + encode_ws_frame("b", opcode=WS_OPCODE_CONTINUATION, fin=False, masked=False)
                + encode_ws_frame("c", opcode=WS_OPCODE_CONTINUATION, fin=True, masked=False)
            )
        )
        with ScopedWebSocketClient("ws://app.example.test/ws", transport=t3) as ws:
            with pytest.raises(WebSocketProtocolError, match="max_fragments"):
                ws.recv_message(max_fragments=2)

        # Exceeding max_payload_bytes in recv_frame
        t4 = _InMemoryWebSocketTransport(
            server_frames=encode_ws_frame(b"0123456789", masked=False)
        )
        with ScopedWebSocketClient("ws://app.example.test/ws", transport=t4) as ws:
            with pytest.raises(WebSocketProtocolError, match="exceeds limit"):
                ws.recv_frame(max_payload_bytes=4)

        # EOF while reading frame
        t5 = _InMemoryWebSocketTransport(server_frames=b"")
        with ScopedWebSocketClient("ws://app.example.test/ws", transport=t5) as ws:
            with pytest.raises(EOFError, match="connection closed"):
                ws.recv_frame()

    @pytest.mark.parametrize(
        ("transport_kwargs", "error_match"),
        [
            ({"handshake_status_line": "HTTP/1.1 403 Forbidden"}, "status 403"),
            ({"omit_upgrade": True}, "Upgrade: websocket"),
            ({"omit_connection": True}, "Connection: Upgrade"),
            ({"override_accept": "invalid-accept-value"}, "Sec-WebSocket-Accept mismatch"),
            ({"raw_handshake_response": b""}, "connection closed during WebSocket handshake"),
            ({"raw_handshake_response": b"NOT_HTTP\r\n\r\n"}, "invalid HTTP status line"),
        ],
    )
    def test_handshake_rejection_closes_transport(
        self,
        transport_kwargs: dict[str, object],
        error_match: str,
    ) -> None:
        transport = _InMemoryWebSocketTransport(**transport_kwargs)  # type: ignore[arg-type]
        client = ScopedWebSocketClient("ws://app.example.test/ws", transport=transport)
        with pytest.raises(WebSocketProtocolError, match=error_match):
            client.connect()
        assert client.connected is False
        assert transport.closed is True

    def test_policy_out_of_scope_no_destructive_and_origin_enforcement(self) -> None:
        # Out-of-scope rejection (transport must not be touched)
        scoped_session = _make_session(
            "https://app.example.test/",
            in_scope=["https://app.example.test"],
        )
        t_scope = _InMemoryWebSocketTransport()
        ws_out = ScopedWebSocketClient(
            "wss://evil.example.test/ws",
            session=scoped_session,
            origin="https://evil.example.test",
            transport=t_scope,
        )
        with pytest.raises(ProtocolPolicyError, match="outside scope"):
            ws_out.connect()
        assert t_scope.handshake_request == b""

        # no_destructive_actions rejection
        readonly_session = _make_session(
            "https://app.example.test/",
            no_destructive_actions=True,
        )
        ws_ro = ScopedWebSocketClient(
            "wss://app.example.test/ws",
            session=readonly_session,
            transport=_InMemoryWebSocketTransport(),
        )
        with pytest.raises(ProtocolPolicyError, match="no_destructive_actions"):
            ws_ro.connect()

        # Cross-origin Origin rejected by default, allowed when allow_cross_origin=True
        ws_xorigin = ScopedWebSocketClient(
            "wss://app.example.test/ws",
            origin="https://other.example.test",
            transport=_InMemoryWebSocketTransport(),
        )
        with pytest.raises(ProtocolPolicyError, match="does not match target origin"):
            ws_xorigin.connect()

        t_allowed = _InMemoryWebSocketTransport()
        ws_xorigin_ok = ScopedWebSocketClient(
            "wss://app.example.test/ws",
            origin="https://other.example.test",
            allow_cross_origin=True,
            transport=t_allowed,
        )
        info = ws_xorigin_ok.connect()
        assert info["status"] == 101
        assert b"Origin: https://other.example.test\r\n" in t_allowed.handshake_request
        ws_xorigin_ok.close()

    def test_url_header_and_disconnected_validation(self) -> None:
        with pytest.raises(ValueError, match="ws/wss/http/https"):
            ScopedWebSocketClient("ftp://app.example.test/ws")
        with pytest.raises(ValueError, match="userinfo"):
            ScopedWebSocketClient("ws://user:pass@app.example.test/ws")
        with pytest.raises(ValueError, match="include a host"):
            ScopedWebSocketClient("ws:///only-path")

        # CR/LF injection rejected during handshake construction
        ws_crlf = ScopedWebSocketClient(
            "ws://app.example.test/ws",
            headers={"X-Bad": "val\r\nInjected: 1"},
            transport=_InMemoryWebSocketTransport(),
        )
        with pytest.raises(ValueError, match="CR/LF"):
            ws_crlf.connect()

        # Sending before connect raises WebSocketProtocolError
        ws_unconn = ScopedWebSocketClient(
            "http://app.example.test/ws",
            transport=_InMemoryWebSocketTransport(),
        )
        assert ws_unconn.ws_url == "ws://app.example.test/ws"
        with pytest.raises(WebSocketProtocolError, match="not connected"):
            ws_unconn.send_text("hi")


class TestProtocolClientPolicyAndTransportControls:
    def test_inspect_http2_support_enforces_scope_remote_policy_and_dns_pins(
        self,
        tmp_path: object,
    ) -> None:
        from pathlib import Path
        from ravage.traffic.policy import TrafficPolicyConfig, TrafficPolicyController

        # Standalone remote target without allow_remote_target is rejected before socket connect
        blocked_remote = inspect_http2_support("https://remote.example.test/")
        assert not blocked_remote.supports_h2
        assert "allow_remote_target" in blocked_remote.error

        # Session scope + TrafficPolicyController + DNS pins are enforced
        controller = TrafficPolicyController.open(
            Path(str(tmp_path)) / "h2-policy.json",
            target_url="https://app.example.test/",
            config=TrafficPolicyConfig(mode="enforce", max_physical_requests=5),
        )
        session = ProbeSession(
            "https://app.example.test/",
            allow_remote_target=True,
            traffic_policy=controller,
            resolver=lambda _host, _port: ("93.184.216.34",),
        )

        # Out of scope rejected without consuming budget
        out_of_scope = inspect_http2_support("https://other.example.test/", session=session)
        assert "outside target scope" in out_of_scope.error
        assert controller.snapshot().physical_request_count == 0

        # In-scope connects to pinned IP and records physical dispatch in TrafficPolicyController
        connected_addrs: list[tuple[str, int]] = []
        tls_sock = _FakeTlsSocket(alpn="h2", tls_version="TLSv1.3")
        ssl_ctx = _FakeSslContext(tls_sock)

        def fake_connect(addr: tuple[str, int], _timeout: float) -> _FakeRawSocket:
            connected_addrs.append(addr)
            return _FakeRawSocket()

        report = inspect_http2_support(
            "https://app.example.test/",
            session=session,
            socket_connector=fake_connect,  # type: ignore[arg-type]
            ssl_context_factory=lambda **_kw: ssl_ctx,  # type: ignore[arg-type,return-value]
        )
        assert report.supports_h2 is True
        assert connected_addrs == [("93.184.216.34", 443)]
        assert ssl_ctx.wrapped_hostname == "app.example.test"
        assert controller.snapshot().physical_request_count == 1

        # upstream_proxy blocks raw socket ALPN bypass
        proxied_session = ProbeSession(
            "https://app.example.test/",
            allow_remote_target=True,
            upstream_proxy="http://proxy.internal:8080",
        )
        proxied_report = inspect_http2_support("https://app.example.test/", session=proxied_session)
        assert "upstream_proxy" in proxied_report.error

    def test_send_http2_request_and_websocket_route_through_traffic_policy_and_cookies(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: object,
    ) -> None:
        from pathlib import Path
        import ravage.probe_suite as probe_suite
        from ravage.traffic.policy import TrafficPolicyConfig, TrafficPolicyController

        controller = TrafficPolicyController.open(
            Path(str(tmp_path)) / "proto-policy.json",
            target_url="https://app.example.test/",
            config=TrafficPolicyConfig(mode="enforce", max_physical_requests=2),
        )
        session = ProbeSession(
            "https://app.example.test/",
            allow_remote_target=True,
            traffic_policy=controller,
            upstream_proxy="http://proxy.internal:8080",
        )
        session.cookies.set_cookie(
            Cookie(
                version=0,
                name="sid",
                value="h2-cookie-secret",
                port=None,
                port_specified=False,
                domain="app.example.test",
                domain_specified=True,
                domain_initial_dot=False,
                path="/api",
                path_specified=True,
                secure=True,
                expires=None,
                discard=True,
                comment=None,
                comment_url=None,
                rest={},
                rfc2109=False,
            )
        )

        captured_init: list[dict[str, object]] = []
        captured_headers: list[dict[str, str]] = []

        class _FakeClient:
            def __init__(self, **kwargs: object) -> None:
                captured_init.append(dict(kwargs))

            def __enter__(self) -> _FakeClient:
                return self

            def __exit__(self, *_exc: object) -> None:
                return None

            def request(
                self,
                _method: str,
                _url: str,
                *,
                headers: dict[str, str],
                content: bytes | None,
            ) -> SimpleNamespace:
                _ = content
                captured_headers.append(dict(headers))
                return SimpleNamespace(
                    status_code=200,
                    http_version="HTTP/2",
                    headers={"content-type": "application/json"},
                    content=b"{}",
                )

        fake_httpx = SimpleNamespace(Client=_FakeClient)
        monkeypatch.setattr(
            pc,
            "_try_import_optional",
            lambda name: fake_httpx if name == "httpx" else object(),
        )

        resp = send_http2_request("/api/items", session=session)
        assert resp.ok is True
        assert captured_init[0]["proxy"] == "http://proxy.internal:8080"
        assert captured_init[0]["trust_env"] is False
        assert captured_headers[0]["Cookie"] == "sid=h2-cookie-secret"
        assert controller.snapshot().physical_request_count == 1

        # WebSocket handshake routes through TrafficPolicyController too
        ws_session = ProbeSession(
            "https://app.example.test/",
            allow_remote_target=True,
            traffic_policy=controller,
            resolver=lambda _host, _port: ("93.184.216.34",),
        )
        ws_transport = _InMemoryWebSocketTransport()
        with ScopedWebSocketClient("/ws", session=ws_session, transport=ws_transport) as ws:
            assert ws.connected is True
        assert controller.snapshot().physical_request_count == 2

        # Budget exhausted (max_physical_requests=2) blocks next WebSocket handshake
        with pytest.raises(ProtocolPolicyError):
            ScopedWebSocketClient(
                "/ws",
                session=ws_session,
                transport=_InMemoryWebSocketTransport(),
            ).connect()

        # Raw WebSocket without injected transport blocks when upstream_proxy is set
        with pytest.raises(ProtocolPolicyError, match="upstream_proxy"):
            ScopedWebSocketClient("/ws", session=session).connect()

        # Authenticated runs exclude raw socket probes http2_framing and websocket_frames
        assert probe_suite.authenticated_probe_unavailability("http2_framing")
        assert probe_suite.authenticated_probe_unavailability("websocket_frames")
