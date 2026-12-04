"""Defensive protocol diagnostics and framing clients (HTTP/2, gRPC/gRPC-Web, WebSocket).

Zero external third-party dependencies are required; optional ``httpx`` or ``h2``
packages are used when installed for full HTTP/2 request transport, with graceful
diagnostics fallback otherwise.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import os
import re
import socket
import ssl
import struct
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Protocol
from urllib.parse import unquote, urlsplit, urlunsplit

from ravage.traffic.policy import TrafficOutcome, TrafficPolicyBlocked
from ravage.web_core.http_probe import (
    ControlledTransportRequest,
    ControlledTransportResult,
)
from ravage.web_core.scope_policy import is_local_url, same_origin

if TYPE_CHECKING:
    from ravage.web_core.http_probe import ProbeSession

# ---------------------------------------------------------------------------
# HTTP/2 (RFC 9113) constants & types
# ---------------------------------------------------------------------------

HTTP2_CLIENT_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
HTTP2_FRAME_HEADER_LEN = 9
HTTP2_MAX_FRAME_PAYLOAD_LENGTH = (1 << 24) - 1
HTTP2_MAX_STREAM_ID = 0x7FFFFFFF

HTTP2_FRAME_DATA = 0x0
HTTP2_FRAME_HEADERS = 0x1
HTTP2_FRAME_PRIORITY = 0x2
HTTP2_FRAME_RST_STREAM = 0x3
HTTP2_FRAME_SETTINGS = 0x4
HTTP2_FRAME_PUSH_PROMISE = 0x5
HTTP2_FRAME_PING = 0x6
HTTP2_FRAME_GOAWAY = 0x7
HTTP2_FRAME_WINDOW_UPDATE = 0x8
HTTP2_FRAME_CONTINUATION = 0x9

HTTP2_FLAG_END_STREAM = 0x1
HTTP2_FLAG_ACK = 0x1
HTTP2_FLAG_END_HEADERS = 0x4
HTTP2_FLAG_PADDED = 0x8
HTTP2_FLAG_PRIORITY = 0x20

HTTP2_FRAME_TYPE_NAMES: dict[int, str] = {
    HTTP2_FRAME_DATA: "DATA",
    HTTP2_FRAME_HEADERS: "HEADERS",
    HTTP2_FRAME_PRIORITY: "PRIORITY",
    HTTP2_FRAME_RST_STREAM: "RST_STREAM",
    HTTP2_FRAME_SETTINGS: "SETTINGS",
    HTTP2_FRAME_PUSH_PROMISE: "PUSH_PROMISE",
    HTTP2_FRAME_PING: "PING",
    HTTP2_FRAME_GOAWAY: "GOAWAY",
    HTTP2_FRAME_WINDOW_UPDATE: "WINDOW_UPDATE",
    HTTP2_FRAME_CONTINUATION: "CONTINUATION",
}

_SAFE_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# ---------------------------------------------------------------------------
# gRPC & Protobuf wire-format constants
# ---------------------------------------------------------------------------

GRPC_FLAG_UNCOMPRESSED = 0x00
GRPC_FLAG_COMPRESSED = 0x01
GRPC_WEB_FLAG_TRAILERS = 0x80
GRPC_FRAME_HEADER_LEN = 5

WIRE_VARINT = 0
WIRE_FIXED64 = 1
WIRE_LENGTH_DELIMITED = 2
WIRE_FIXED32 = 5

GRPC_HEALTH_STATUS_NAMES: dict[int, str] = {
    0: "UNKNOWN",
    1: "SERVING",
    2: "NOT_SERVING",
    3: "SERVICE_UNKNOWN",
}

# ---------------------------------------------------------------------------
# WebSocket (RFC 6455) constants
# ---------------------------------------------------------------------------

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_OPCODE_CONTINUATION = 0x0
WS_OPCODE_TEXT = 0x1
WS_OPCODE_BINARY = 0x2
WS_OPCODE_CLOSE = 0x8
WS_OPCODE_PING = 0x9
WS_OPCODE_PONG = 0xA
_WS_MAX_CONTROL_PAYLOAD = 125
_WS_MAX_HANDSHAKE_BYTES = 65_536
_WS_DEFAULT_MAX_PAYLOAD_BYTES = 1_048_576


class ProtocolPolicyError(ValueError):
    """Raised when a protocol operation violates engagement scope or safety policy."""


class WebSocketProtocolError(ValueError):
    """Raised when a WebSocket handshake or RFC 6455 frame is malformed."""


class StreamTransport(Protocol):
    """Minimal blocking stream interface for socket or deterministic in-memory transports."""

    def sendall(self, data: bytes) -> object: ...

    def recv(self, bufsize: int) -> bytes: ...

    def close(self) -> object: ...


# ---------------------------------------------------------------------------
# HTTP/2 ALPN & Framing Diagnostics
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Http2Frame:
    """Decoded RFC 9113 HTTP/2 frame."""

    frame_type: int
    flags: int
    stream_id: int
    payload: bytes

    @property
    def type_name(self) -> str:
        return HTTP2_FRAME_TYPE_NAMES.get(self.frame_type, f"UNKNOWN(0x{self.frame_type:02x})")

    def to_json(self) -> dict[str, object]:
        return {
            "frame_type": self.frame_type,
            "type_name": self.type_name,
            "flags": self.flags,
            "stream_id": self.stream_id,
            "payload_len": len(self.payload),
        }


@dataclass(frozen=True)
class Http2SupportReport:
    """Result of passive TLS ALPN & optional HTTP/2 SETTINGS inspection."""

    url: str
    scheme: str
    host: str
    port: int
    alpn_protocol: str | None
    supports_h2: bool
    tls_version: str | None = None
    settings_received: bool = False
    server_settings: dict[int, int] = field(default_factory=dict)
    error: str = ""

    def to_json(self) -> dict[str, object]:
        return {
            "url": self.url,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "alpn_protocol": self.alpn_protocol,
            "supports_h2": self.supports_h2,
            "tls_version": self.tls_version,
            "settings_received": self.settings_received,
            "server_settings": {str(k): v for k, v in self.server_settings.items()},
            "error": self.error,
        }


@dataclass(frozen=True)
class Http2Response:
    """Structured response from an optional HTTP/2 transport exchange."""

    method: str
    url: str
    status: int | None
    http_version: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    elapsed_ms: int = 0
    backend: str = "unavailable"
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 400 and not self.error

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def to_json(self) -> dict[str, object]:
        return {
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "http_version": self.http_version,
            "headers": dict(self.headers),
            "body_len": len(self.body),
            "elapsed_ms": self.elapsed_ms,
            "backend": self.backend,
            "error": self.error,
        }


def encode_http2_frame(
    frame_type: int,
    payload: bytes = b"",
    *,
    flags: int = 0,
    stream_id: int = 0,
) -> bytes:
    """Encode an RFC 9113 HTTP/2 binary frame."""
    if not 0 <= frame_type <= 0xFF:
        raise ValueError(f"HTTP/2 frame_type must be 0..255, got {frame_type}")
    if not 0 <= flags <= 0xFF:
        raise ValueError(f"HTTP/2 flags must be 0..255, got {flags}")
    if not 0 <= stream_id <= HTTP2_MAX_STREAM_ID:
        raise ValueError(f"HTTP/2 stream_id must be 0..{HTTP2_MAX_STREAM_ID}, got {stream_id}")
    length = len(payload)
    if length > HTTP2_MAX_FRAME_PAYLOAD_LENGTH:
        raise ValueError(f"HTTP/2 payload length exceeds 24-bit limit: {length}")
    length_bytes = length.to_bytes(3, "big")
    header = length_bytes + struct.pack("!BBI", frame_type, flags, stream_id & HTTP2_MAX_STREAM_ID)
    return header + payload


def decode_http2_frame(data: bytes, *, offset: int = 0) -> tuple[Http2Frame, int]:
    """Decode one RFC 9113 HTTP/2 binary frame from ``data`` starting at ``offset``."""
    if offset < 0 or offset + HTTP2_FRAME_HEADER_LEN > len(data):
        raise ValueError("truncated HTTP/2 frame header")
    length = int.from_bytes(data[offset : offset + 3], "big")
    frame_type, flags, raw_stream_id = struct.unpack(
        "!BBI",
        data[offset + 3 : offset + HTTP2_FRAME_HEADER_LEN],
    )
    stream_id = raw_stream_id & HTTP2_MAX_STREAM_ID
    payload_start = offset + HTTP2_FRAME_HEADER_LEN
    payload_end = payload_start + length
    if payload_end > len(data):
        raise ValueError(
            f"truncated HTTP/2 frame payload: need {length} bytes, have {len(data) - payload_start}"
        )
    frame = Http2Frame(
        frame_type=frame_type,
        flags=flags,
        stream_id=stream_id,
        payload=data[payload_start:payload_end],
    )
    return frame, payload_end


def encode_http2_settings_frame(
    settings: Mapping[int, int] | None = None,
    *,
    ack: bool = False,
) -> bytes:
    """Encode an HTTP/2 SETTINGS frame (empty or key-value pairs, or ACK)."""
    if ack:
        if settings:
            raise ValueError("HTTP/2 SETTINGS ACK frame must have an empty payload")
        return encode_http2_frame(HTTP2_FRAME_SETTINGS, b"", flags=HTTP2_FLAG_ACK, stream_id=0)
    chunks: list[bytes] = []
    for identifier, value in (settings or {}).items():
        if not 0 <= identifier <= 0xFFFF:
            raise ValueError(f"HTTP/2 SETTINGS identifier out of range: {identifier}")
        if not 0 <= value <= 0xFFFFFFFF:
            raise ValueError(f"HTTP/2 SETTINGS value out of range: {value}")
        chunks.append(struct.pack("!HI", identifier, value))
    return encode_http2_frame(HTTP2_FRAME_SETTINGS, b"".join(chunks), flags=0, stream_id=0)


def decode_http2_settings_payload(payload: bytes) -> dict[int, int]:
    """Decode an HTTP/2 SETTINGS frame payload into ``{identifier: value}``."""
    if len(payload) % 6 != 0:
        raise ValueError("HTTP/2 SETTINGS payload length must be a multiple of 6 bytes")
    parsed: dict[int, int] = {}
    for pos in range(0, len(payload), 6):
        identifier, value = struct.unpack("!HI", payload[pos : pos + 6])
        parsed[identifier] = value
    return parsed


def _build_tls_context(
    *,
    ca_bundle: str | Path | None = None,
    client_cert: str | Path | None = None,
    client_key: str | Path | None = None,
    alpn_protocols: Sequence[str] = (),
) -> ssl.SSLContext:
    if ca_bundle is not None:
        ca_path = Path(ca_bundle).expanduser()
        if ca_path.is_file():
            ctx = ssl.create_default_context(cafile=str(ca_path))
        elif ca_path.is_dir():
            ctx = ssl.create_default_context(capath=str(ca_path))
        else:
            raise ValueError(f"CA bundle path does not exist: {ca_path}")
    else:
        ctx = ssl.create_default_context()
    if client_key is not None and client_cert is None:
        raise ValueError("client_key requires client_cert")
    if client_cert is not None:
        cert_path = Path(client_cert).expanduser()
        if not cert_path.is_file():
            raise ValueError(f"client_cert path does not exist: {cert_path}")
        key_path_str: str | None = None
        if client_key is not None:
            key_path = Path(client_key).expanduser()
            if not key_path.is_file():
                raise ValueError(f"client_key path does not exist: {key_path}")
            key_path_str = str(key_path)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=key_path_str)
    if alpn_protocols and hasattr(ctx, "set_alpn_protocols"):
        ctx.set_alpn_protocols(list(alpn_protocols))
    return ctx


def _connect_pinned_socket(
    host: str,
    port: int,
    *,
    pins: Sequence[str] = (),
    timeout_seconds: float,
    connector: Callable[[tuple[str, int], float], socket.socket] | None = None,
) -> socket.socket:
    connect = connector or socket.create_connection
    if pins:
        last_error: OSError | None = None
        for pin in pins:
            try:
                return connect((pin, port), timeout_seconds)
            except OSError as exc:
                last_error = exc
        if last_error is not None:
            raise last_error
    return connect((host, port), timeout_seconds)


def _cookie_path_matches(request_path: str, cookie_path: str) -> bool:
    req = request_path or "/"
    cpath = cookie_path or "/"
    if req == cpath:
        return True
    if cpath.endswith("/"):
        return req.startswith(cpath)
    return req.startswith(f"{cpath}/")


def _recv_exact(transport: StreamTransport, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = transport.recv(remaining)
        if not chunk:
            raise EOFError("unexpected EOF while reading from stream")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def inspect_http2_support(  # noqa: PLR0913
    url: str,
    *,
    timeout_seconds: float = 5.0,
    ca_bundle: str | Path | None = None,
    client_cert: str | Path | None = None,
    client_key: str | Path | None = None,
    verify_settings: bool = False,
    session: ProbeSession | None = None,
    allow_remote_target: bool = False,
    socket_connector: Callable[[tuple[str, int], float], socket.socket] | None = None,
    ssl_context_factory: Callable[..., ssl.SSLContext] | None = None,
) -> Http2SupportReport:
    """Inspect TLS ALPN negotiation (``h2`` vs ``http/1.1``) and optional SETTINGS exchange.

    Enforces engagement scope, DNS pinning, mTLS, and TrafficPolicyController
    controls whenever ``session`` is provided.
    """
    target_url = session.absolute(url) if session is not None else url
    parsed = urlsplit(target_url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    if scheme not in {"http", "https"} or not host:
        return Http2SupportReport(
            url=target_url,
            scheme=scheme,
            host=host,
            port=0,
            alpn_protocol=None,
            supports_h2=False,
            error="URL must use http or https and include a host",
        )
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        return Http2SupportReport(
            url=target_url,
            scheme=scheme,
            host=host,
            port=0,
            alpn_protocol=None,
            supports_h2=False,
            error=f"invalid URL port: {exc}",
        )
    if session is not None:
        if not session.in_scope(target_url):
            return Http2SupportReport(
                url=target_url,
                scheme=scheme,
                host=host,
                port=port,
                alpn_protocol=None,
                supports_h2=False,
                error="URL is outside target scope",
            )
        if getattr(session, "upstream_proxy", None) is not None and socket_connector is None:
            return Http2SupportReport(
                url=target_url,
                scheme=scheme,
                host=host,
                port=port,
                alpn_protocol=None,
                supports_h2=False,
                error="upstream_proxy is not supported for direct TLS ALPN inspection",
            )
    if scheme != "https":
        return Http2SupportReport(
            url=target_url,
            scheme=scheme,
            host=host,
            port=port,
            alpn_protocol=None,
            supports_h2=False,
            error="cleartext HTTP target; TLS ALPN negotiation requires https",
        )

    effective_timeout = max(0.5, float(timeout_seconds))
    effective_ca = ca_bundle if ca_bundle is not None else getattr(session, "ca_bundle", None)
    effective_cert = (
        client_cert if client_cert is not None else getattr(session, "client_cert", None)
    )
    effective_key = client_key if client_key is not None else getattr(session, "client_key", None)
    try:
        if ssl_context_factory is not None:
            ctx = ssl_context_factory(ca_bundle=effective_ca)
            if hasattr(ctx, "set_alpn_protocols"):
                ctx.set_alpn_protocols(["h2", "http/1.1"])
        else:
            ctx = _build_tls_context(
                ca_bundle=effective_ca,
                client_cert=effective_cert,
                client_key=effective_key,
                alpn_protocols=["h2", "http/1.1"],
            )
    except (OSError, ValueError, ssl.SSLError) as exc:
        return Http2SupportReport(
            url=target_url,
            scheme=scheme,
            host=host,
            port=port,
            alpn_protocol=None,
            supports_h2=False,
            error=f"TLS context configuration error: {exc}",
        )

    if (
        session is None
        and socket_connector is None
        and not allow_remote_target
        and not is_local_url(target_url)
    ):
        return Http2SupportReport(
            url=target_url,
            scheme=scheme,
            host=host,
            port=port,
            alpn_protocol=None,
            supports_h2=False,
            error="remote target requires allow_remote_target=True or a scoped ProbeSession",
        )

    def _perform_inspection(
        pins: Sequence[str],
        connect_timeout: float,
    ) -> Http2SupportReport:
        raw_sock: socket.socket | None = None
        tls_sock: ssl.SSLSocket | None = None
        alpn: str | None = None
        tls_version: str | None = None
        supports_h2 = False
        try:
            raw_sock = _connect_pinned_socket(
                host,
                port,
                pins=pins,
                timeout_seconds=connect_timeout,
                connector=socket_connector,
            )
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            if hasattr(tls_sock, "settimeout"):
                tls_sock.settimeout(connect_timeout)
            alpn = tls_sock.selected_alpn_protocol()
            tls_version = tls_sock.version()
            supports_h2 = alpn == "h2"
            settings_received = False
            server_settings: dict[int, int] = {}
            if supports_h2 and verify_settings:
                tls_sock.sendall(HTTP2_CLIENT_PREFACE + encode_http2_settings_frame({}))
                header_bytes = _recv_exact(tls_sock, HTTP2_FRAME_HEADER_LEN)
                payload_len = int.from_bytes(header_bytes[:3], "big")
                if payload_len > 65_536:
                    raise ValueError(f"HTTP/2 SETTINGS inspection frame too large: {payload_len}")
                payload_bytes = _recv_exact(tls_sock, payload_len) if payload_len else b""
                frame, _ = decode_http2_frame(header_bytes + payload_bytes)
                if frame.frame_type == HTTP2_FRAME_SETTINGS and not (frame.flags & HTTP2_FLAG_ACK):
                    settings_received = True
                    server_settings = decode_http2_settings_payload(frame.payload)
            return Http2SupportReport(
                url=target_url,
                scheme=scheme,
                host=host,
                port=port,
                alpn_protocol=alpn,
                supports_h2=supports_h2,
                tls_version=tls_version,
                settings_received=settings_received,
                server_settings=server_settings,
            )
        except (OSError, EOFError, ValueError, ssl.SSLError) as exc:
            return Http2SupportReport(
                url=target_url,
                scheme=scheme,
                host=host,
                port=port,
                alpn_protocol=alpn,
                supports_h2=supports_h2,
                tls_version=tls_version,
                error=str(exc),
            )
        finally:
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except OSError:
                    pass
            elif raw_sock is not None:
                try:
                    raw_sock.close()
                except OSError:
                    pass

    if session is not None and callable(getattr(session, "run_external_transport", None)):
        captured_report: list[Http2SupportReport] = []

        def _controlled_alpn(req: ControlledTransportRequest) -> ControlledTransportResult:
            report = _perform_inspection(req.pins, req.timeout_seconds)
            captured_report.clear()
            captured_report.append(report)
            return ControlledTransportResult(
                response_bytes=b"",
                outcome=TrafficOutcome(status=None, transport_error=bool(report.error)),
            )

        try:
            session.run_external_transport(
                "HEAD",
                target_url,
                _controlled_alpn,
                timeout_seconds=effective_timeout,
                lane="http2_alpn",
            )
        except TrafficPolicyBlocked as exc:
            return Http2SupportReport(
                url=target_url,
                scheme=scheme,
                host=host,
                port=port,
                alpn_protocol=None,
                supports_h2=False,
                error=str(exc),
            )
        return captured_report[-1]

    return _perform_inspection((), effective_timeout)


def _try_import_optional(module_name: str) -> object | None:
    try:
        return importlib.import_module(module_name)
    except ImportError:
        return None


def http2_client_backend_status() -> dict[str, object]:
    """Report availability of optional HTTP/2 request backends (``httpx``, ``h2``)."""
    has_httpx = _try_import_optional("httpx") is not None
    has_h2 = _try_import_optional("h2") is not None
    preferred = "httpx" if (has_httpx and has_h2) else ("h2" if has_h2 else "unavailable")
    return {
        "httpx_installed": has_httpx,
        "h2_installed": has_h2,
        "preferred_backend": preferred,
    }


def send_http2_request(  # noqa: PLR0913
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    timeout_seconds: float = 10.0,
    ca_bundle: str | Path | None = None,
    client_cert: str | Path | None = None,
    client_key: str | Path | None = None,
    session: ProbeSession | None = None,
    allow_remote_target: bool = False,
) -> Http2Response:
    """Send an HTTP/2 request via optional ``httpx`` (with ``h2``) or raw ``h2``.

    Enforces scope, DNS pinning, mTLS, cookies, ``upstream_proxy``,
    ``TrafficPolicyController``, and ``no_destructive_actions`` whenever
    ``session`` is provided, and returns a structured ``Http2Response`` with
    graceful error reporting when optional HTTP/2 dependencies are not installed.
    """
    normalized_method = method.strip().upper() or "GET"
    target_url = session.absolute(url) if session is not None else url
    if session is not None:
        if getattr(session, "no_destructive_actions", False) and (
            normalized_method not in _SAFE_READ_METHODS
        ):
            return Http2Response(
                method=normalized_method,
                url=target_url,
                status=None,
                http_version="",
                backend="blocked",
                error="no_destructive_actions prohibits non-read HTTP/2 requests",
            )
        if not session.in_scope(target_url):
            return Http2Response(
                method=normalized_method,
                url=target_url,
                status=None,
                http_version="",
                backend="blocked",
                error="URL is outside target scope",
            )

    request_headers: dict[str, str] = {}
    if session is not None and same_origin(session.target_url, target_url):
        request_headers.update(session.default_headers)
        if getattr(session, "cookies", None) is not None:
            cookie_header = _session_cookie_header(session, target_url)
            if cookie_header and not any(k.lower() == "cookie" for k in request_headers):
                request_headers["Cookie"] = cookie_header
    if headers:
        request_headers.update({str(k): str(v) for k, v in headers.items()})

    effective_ca = ca_bundle if ca_bundle is not None else getattr(session, "ca_bundle", None)
    effective_cert = (
        client_cert if client_cert is not None else getattr(session, "client_cert", None)
    )
    effective_key = client_key if client_key is not None else getattr(session, "client_key", None)
    effective_proxy = getattr(session, "upstream_proxy", None) if session is not None else None

    httpx_mod = _try_import_optional("httpx")
    h2_mod = _try_import_optional("h2")
    if not (httpx_mod is not None and h2_mod is not None) and h2_mod is None:
        return Http2Response(
            method=normalized_method,
            url=target_url,
            status=None,
            http_version="",
            backend="unavailable",
            error="HTTP/2 transport requires optional 'httpx[http2]' or 'h2' package",
        )

    def _dispatch(pins: Sequence[str], effective_timeout: float) -> Http2Response:
        if httpx_mod is not None and h2_mod is not None:
            if session is None and not allow_remote_target and not is_local_url(target_url):
                return Http2Response(
                    method=normalized_method,
                    url=target_url,
                    status=None,
                    http_version="",
                    backend="blocked",
                    error="remote target requires allow_remote_target=True or a scoped ProbeSession",
                )
            return _send_via_httpx_h2(
                httpx_mod=httpx_mod,
                method=normalized_method,
                url=target_url,
                headers=request_headers,
                body=body,
                timeout_seconds=effective_timeout,
                ca_bundle=effective_ca,
                client_cert=effective_cert,
                client_key=effective_key,
                upstream_proxy=effective_proxy,
            )
        if effective_proxy is not None:
            return Http2Response(
                method=normalized_method,
                url=target_url,
                status=None,
                http_version="",
                backend="h2",
                error="upstream_proxy is not supported for raw h2 transport",
            )
        return _send_via_raw_h2(
            method=normalized_method,
            url=target_url,
            headers=request_headers,
            body=body,
            timeout_seconds=effective_timeout,
            ca_bundle=effective_ca,
            client_cert=effective_cert,
            client_key=effective_key,
            pins=pins,
            allow_remote_target=(session is not None) or allow_remote_target,
        )

    if session is not None and callable(getattr(session, "run_external_transport", None)):
        captured_response: list[Http2Response] = []

        def _controlled_h2(req: ControlledTransportRequest) -> ControlledTransportResult:
            resp = _dispatch(req.pins, req.timeout_seconds)
            captured_response.clear()
            captured_response.append(resp)
            return ControlledTransportResult(
                response_bytes=resp.body[:65_536],
                outcome=TrafficOutcome(
                    status=resp.status,
                    headers=resp.headers,
                    transport_error=bool(resp.error and resp.status is None),
                ),
            )

        try:
            session.run_external_transport(
                normalized_method,
                target_url,
                _controlled_h2,
                headers=request_headers,
                timeout_seconds=timeout_seconds,
                lane="http2",
            )
        except TrafficPolicyBlocked as exc:
            return Http2Response(
                method=normalized_method,
                url=target_url,
                status=None,
                http_version="",
                backend="blocked",
                error=str(exc),
            )
        return captured_response[-1]

    return _dispatch((), timeout_seconds)


def _send_via_httpx_h2(  # noqa: PLR0913
    *,
    httpx_mod: object,
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes | None,
    timeout_seconds: float,
    ca_bundle: str | Path | None,
    client_cert: str | Path | None = None,
    client_key: str | Path | None = None,
    upstream_proxy: str | None = None,
) -> Http2Response:
    started = time.monotonic()
    verify: bool | str = str(Path(ca_bundle).expanduser()) if ca_bundle is not None else True
    client_kwargs: dict[str, object] = {
        "http2": True,
        "verify": verify,
        "timeout": max(0.5, float(timeout_seconds)),
        "follow_redirects": False,
        "trust_env": False,
    }
    if upstream_proxy is not None:
        client_kwargs["proxy"] = upstream_proxy
    if client_cert is not None:
        cert_str = str(Path(client_cert).expanduser())
        client_kwargs["cert"] = (
            (cert_str, str(Path(client_key).expanduser()))
            if client_key is not None
            else cert_str
        )
    try:
        client_cls = getattr(httpx_mod, "Client")
        with client_cls(**client_kwargs) as client:
            resp = client.request(method, url, headers=dict(headers), content=body)
            elapsed_ms = int((time.monotonic() - started) * 1000)
            return Http2Response(
                method=method,
                url=url,
                status=int(resp.status_code),
                http_version=str(getattr(resp, "http_version", "HTTP/2")),
                headers={str(k).lower(): str(v) for k, v in resp.headers.items()},
                body=bytes(resp.content),
                elapsed_ms=elapsed_ms,
                backend="httpx",
            )
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = int((time.monotonic() - started) * 1000)
        return Http2Response(
            method=method,
            url=url,
            status=None,
            http_version="",
            elapsed_ms=elapsed_ms,
            backend="httpx",
            error=str(exc),
        )


def _send_via_raw_h2(  # noqa: PLR0913
    *,
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes | None,
    timeout_seconds: float,
    ca_bundle: str | Path | None,
    client_cert: str | Path | None = None,
    client_key: str | Path | None = None,
    pins: Sequence[str] = (),
    allow_remote_target: bool = True,
) -> Http2Response:
    started = time.monotonic()
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    if scheme != "https" or not host:
        return Http2Response(
            method=method,
            url=url,
            status=None,
            http_version="",
            backend="h2",
            error="raw h2 backend requires an https URL with a valid host",
        )
    if not allow_remote_target and not is_local_url(url):
        return Http2Response(
            method=method,
            url=url,
            status=None,
            http_version="",
            backend="blocked",
            error="remote target requires allow_remote_target=True or a scoped ProbeSession",
        )
    try:
        port = parsed.port or 443
    except ValueError as exc:
        return Http2Response(
            method=method,
            url=url,
            status=None,
            http_version="",
            backend="h2",
            error=f"invalid URL port: {exc}",
        )
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    h2_connection = importlib.import_module("h2.connection")
    h2_events = importlib.import_module("h2.events")
    raw_sock: socket.socket | None = None
    tls_sock: ssl.SSLSocket | None = None
    try:
        effective_timeout = max(0.5, float(timeout_seconds))
        ctx = _build_tls_context(
            ca_bundle=ca_bundle,
            client_cert=client_cert,
            client_key=client_key,
            alpn_protocols=["h2"],
        )
        raw_sock = _connect_pinned_socket(
            host,
            port,
            pins=pins,
            timeout_seconds=effective_timeout,
        )
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        tls_sock.settimeout(effective_timeout)
        if tls_sock.selected_alpn_protocol() != "h2":
            return Http2Response(
                method=method,
                url=url,
                status=None,
                http_version="HTTP/1.1",
                elapsed_ms=int((time.monotonic() - started) * 1000),
                backend="h2",
                error="server did not negotiate h2 via ALPN",
            )
        conn = h2_connection.H2Connection()
        conn.initiate_connection()
        tls_sock.sendall(conn.data_to_send())

        h2_headers: list[tuple[str, str]] = [
            (":method", method),
            (":authority", parsed.netloc),
            (":scheme", scheme),
            (":path", path),
        ]
        for key, value in headers.items():
            lowered = key.lower()
            if lowered in {"host", "connection", "transfer-encoding", "keep-alive", "upgrade"}:
                continue
            h2_headers.append((lowered, value))
        has_body = bool(body)
        conn.send_headers(1, h2_headers, end_stream=not has_body)
        if has_body and body is not None:
            conn.send_data(1, body, end_stream=True)
        tls_sock.sendall(conn.data_to_send())

        status: int | None = None
        resp_headers: dict[str, str] = {}
        body_chunks: list[bytes] = []
        stream_ended = False
        while not stream_ended:
            data = tls_sock.recv(65_535)
            if not data:
                break
            events = conn.receive_data(data)
            for event in events:
                if isinstance(event, h2_events.ResponseReceived):
                    for raw_name, raw_val in event.headers:
                        name = (
                            raw_name.decode("utf-8", errors="replace")
                            if isinstance(raw_name, bytes)
                            else str(raw_name)
                        ).lower()
                        val = (
                            raw_val.decode("utf-8", errors="replace")
                            if isinstance(raw_val, bytes)
                            else str(raw_val)
                        )
                        if name == ":status":
                            status = int(val)
                        else:
                            resp_headers[name] = val
                elif isinstance(event, h2_events.DataReceived):
                    body_chunks.append(bytes(event.data))
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, h2_events.StreamEnded):
                    stream_ended = True
            pending = conn.data_to_send()
            if pending:
                tls_sock.sendall(pending)
        conn.close_connection()
        pending = conn.data_to_send()
        if pending:
            tls_sock.sendall(pending)
        return Http2Response(
            method=method,
            url=url,
            status=status,
            http_version="HTTP/2",
            headers=resp_headers,
            body=b"".join(body_chunks),
            elapsed_ms=int((time.monotonic() - started) * 1000),
            backend="h2",
        )
    except Exception as exc:  # noqa: BLE001
        return Http2Response(
            method=method,
            url=url,
            status=None,
            http_version="",
            elapsed_ms=int((time.monotonic() - started) * 1000),
            backend="h2",
            error=str(exc),
        )
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except OSError:
                pass
        elif raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# gRPC Length-Prefixed Framing & Minimal Protobuf Wire Codec
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GrpcFrame:
    """Decoded gRPC / gRPC-Web length-prefixed frame."""

    compressed: bool
    payload: bytes
    flags: int = GRPC_FLAG_UNCOMPRESSED

    @property
    def is_trailers(self) -> bool:
        return bool(self.flags & GRPC_WEB_FLAG_TRAILERS)


def encode_grpc_frame(
    message: bytes,
    *,
    compressed: bool = False,
    trailers: bool = False,
) -> bytes:
    """Encode a gRPC / gRPC-Web length-prefixed message (1B flags + 4B big-endian length)."""
    flag = GRPC_FLAG_COMPRESSED if compressed else GRPC_FLAG_UNCOMPRESSED
    if trailers:
        flag |= GRPC_WEB_FLAG_TRAILERS
    return struct.pack("!BI", flag, len(message)) + message


def decode_grpc_frame(data: bytes, *, offset: int = 0) -> tuple[GrpcFrame, int]:
    """Decode one gRPC / gRPC-Web length-prefixed frame starting at ``offset``."""
    if offset < 0 or offset + GRPC_FRAME_HEADER_LEN > len(data):
        raise ValueError("truncated gRPC frame header")
    flags, length = struct.unpack("!BI", data[offset : offset + GRPC_FRAME_HEADER_LEN])
    start = offset + GRPC_FRAME_HEADER_LEN
    end = start + length
    if end > len(data):
        raise ValueError(
            f"truncated gRPC frame payload: need {length} bytes, have {len(data) - start}"
        )
    frame = GrpcFrame(
        compressed=bool(flags & GRPC_FLAG_COMPRESSED),
        payload=data[start:end],
        flags=flags,
    )
    return frame, end


def parse_grpc_web_trailers(payload: bytes) -> dict[str, str]:
    """Parse HTTP/1.1-style ``key: value`` lines inside a gRPC-Web trailers frame."""
    trailers: dict[str, str] = {}
    text = payload.decode("utf-8", errors="replace")
    for raw_line in text.replace("\r\n", "\n").split("\n"):
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        name, value = line.split(":", 1)
        trailers[name.strip().lower()] = value.strip()
    return trailers


def encode_varint(value: int) -> bytes:
    """Encode a non-negative integer in Protobuf base-128 varint format."""
    if value < 0:
        raise ValueError(f"varint value must be non-negative, got {value}")
    if value == 0:
        return b"\x00"
    out = bytearray()
    remaining = value
    while remaining > 0:
        byte = remaining & 0x7F
        remaining >>= 7
        if remaining:
            byte |= 0x80
        out.append(byte)
    return bytes(out)


def decode_varint(data: bytes, offset: int = 0) -> tuple[int, int]:
    """Decode a Protobuf base-128 varint starting at ``offset``."""
    if offset < 0 or offset >= len(data):
        raise ValueError("truncated varint")
    result = 0
    shift = 0
    pos = offset
    while pos < len(data):
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if shift >= 70:
            raise ValueError("varint exceeds 64-bit wire limit")
    raise ValueError("truncated varint")


def encode_varint_field(field_number: int, value: int) -> bytes:
    """Encode a Protobuf varint field (wire type 0)."""
    if field_number <= 0:
        raise ValueError("protobuf field_number must be positive")
    tag = (field_number << 3) | WIRE_VARINT
    return encode_varint(tag) + encode_varint(value)


def encode_length_delimited(field_number: int, payload: bytes) -> bytes:
    """Encode a Protobuf length-delimited field (wire type 2)."""
    if field_number <= 0:
        raise ValueError("protobuf field_number must be positive")
    tag = (field_number << 3) | WIRE_LENGTH_DELIMITED
    return encode_varint(tag) + encode_varint(len(payload)) + payload


def decode_wire_fields(data: bytes) -> list[tuple[int, int, int | bytes]]:
    """Decode top-level Protobuf wire fields into ``(field_number, wire_type, value)``."""
    fields: list[tuple[int, int, int | bytes]] = []
    pos = 0
    total = len(data)
    while pos < total:
        tag, pos = decode_varint(data, pos)
        field_number = tag >> 3
        wire_type = tag & 0x7
        if field_number <= 0:
            raise ValueError(f"invalid protobuf field number: {field_number}")
        if wire_type == WIRE_VARINT:
            val, pos = decode_varint(data, pos)
            fields.append((field_number, wire_type, val))
        elif wire_type == WIRE_FIXED64:
            if pos + 8 > total:
                raise ValueError("truncated fixed64 protobuf field")
            fields.append((field_number, wire_type, data[pos : pos + 8]))
            pos += 8
        elif wire_type == WIRE_LENGTH_DELIMITED:
            length, pos = decode_varint(data, pos)
            if pos + length > total:
                raise ValueError("truncated length-delimited protobuf field")
            fields.append((field_number, wire_type, data[pos : pos + length]))
            pos += length
        elif wire_type == WIRE_FIXED32:
            if pos + 4 > total:
                raise ValueError("truncated fixed32 protobuf field")
            fields.append((field_number, wire_type, data[pos : pos + 4]))
            pos += 4
        else:
            raise ValueError(f"unsupported protobuf wire type: {wire_type}")
    return fields


def encode_grpc_health_check_request(service: str = "") -> bytes:
    """Encode ``grpc.health.v1.HealthCheckRequest`` (field 1: ``string service``)."""
    if not service:
        return b""
    return encode_length_delimited(1, service.encode("utf-8"))


def decode_grpc_health_check_response(payload: bytes) -> dict[str, object]:
    """Decode ``grpc.health.v1.HealthCheckResponse`` (field 1: ``ServingStatus``)."""
    status_code = 0
    for field_number, wire_type, value in decode_wire_fields(payload):
        if field_number == 1 and wire_type == WIRE_VARINT and isinstance(value, int):
            status_code = value
    return {
        "status_code": status_code,
        "status": GRPC_HEALTH_STATUS_NAMES.get(status_code, f"UNKNOWN({status_code})"),
    }


def encode_grpc_reflection_list_services_request(
    *,
    host: str = "",
    list_services: str = "",
) -> bytes:
    """Encode ``grpc.reflection.v1alpha.ServerReflectionRequest`` with ``list_services``."""
    chunks: list[bytes] = []
    if host:
        chunks.append(encode_length_delimited(1, host.encode("utf-8")))
    # Field 7 is the `list_services` arm of oneof `message_request`; even an empty
    # string must be serialized on the wire so the server knows which oneof arm is set.
    chunks.append(encode_length_delimited(7, list_services.encode("utf-8")))
    return b"".join(chunks)


def decode_grpc_reflection_list_services_response(payload: bytes) -> list[str]:
    """Extract service names from ``grpc.reflection.v1alpha.ServerReflectionResponse``."""
    services: list[str] = []
    for field_number, wire_type, value in decode_wire_fields(payload):
        # Field 6 = ListServiceResponse list_services_response
        if field_number != 6 or wire_type != WIRE_LENGTH_DELIMITED or not isinstance(value, bytes):
            continue
        for svc_field, svc_wire, svc_val in decode_wire_fields(value):
            # Field 1 = repeated ServiceResponse service
            if svc_field != 1 or svc_wire != WIRE_LENGTH_DELIMITED or not isinstance(svc_val, bytes):
                continue
            for name_field, name_wire, name_val in decode_wire_fields(svc_val):
                # Field 1 = string name
                if (
                    name_field == 1
                    and name_wire == WIRE_LENGTH_DELIMITED
                    and isinstance(name_val, bytes)
                ):
                    services.append(name_val.decode("utf-8", errors="replace"))
    return services


@dataclass(frozen=True)
class GrpcWebProbeResult:
    """Structured result of a single gRPC-Web HTTP/1.1 POST inspection."""

    url: str
    service_method: str
    http_status: int | None
    content_type: str = ""
    grpc_status: int | None = None
    grpc_message: str = ""
    response_payload: bytes = b""
    trailers: dict[str, str] = field(default_factory=dict)
    blocked: bool = False
    error: str = ""

    @property
    def is_grpc_response(self) -> bool:
        return (
            not self.blocked
            and not self.error
            and (
                self.grpc_status is not None
                or "application/grpc" in self.content_type.lower()
            )
        )

    def to_json(self) -> dict[str, object]:
        return {
            "url": self.url,
            "service_method": self.service_method,
            "http_status": self.http_status,
            "content_type": self.content_type,
            "grpc_status": self.grpc_status,
            "grpc_message": self.grpc_message,
            "response_payload_len": len(self.response_payload),
            "trailers": dict(self.trailers),
            "is_grpc_response": self.is_grpc_response,
            "blocked": self.blocked,
            "error": self.error,
        }


def _resolve_grpc_web_url(session: ProbeSession, url: str, service_method: str) -> str:
    base_url = session.absolute(url)
    cleaned_method = service_method.strip().lstrip("/")
    if not cleaned_method:
        return base_url
    parsed = urlsplit(base_url)
    current_path = parsed.path or "/"
    if current_path.rstrip("/").endswith(f"/{cleaned_method}"):
        return base_url
    joined_path = f"{current_path.rstrip('/')}/{cleaned_method}"
    return urlunsplit((parsed.scheme, parsed.netloc, joined_path, parsed.query, ""))


_B64_CHUNK_RE = re.compile(rb"[A-Za-z0-9+/]+=*")


def _decode_grpc_web_text_body(raw_bytes: bytes) -> bytes:
    """Decode one or more concatenated padded base64 chunks per gRPC-Web-Text."""
    compact = b"".join(raw_bytes.split())
    if not compact:
        return b""
    decoded_parts: list[bytes] = []
    pos = 0
    for match in _B64_CHUNK_RE.finditer(compact):
        if match.start() != pos:
            raise ValueError("unexpected non-base64 byte in grpc-web-text payload")
        decoded_parts.append(base64.b64decode(match.group(0), validate=True))
        pos = match.end()
    if pos != len(compact):
        raise ValueError("unexpected trailing byte in grpc-web-text payload")
    return b"".join(decoded_parts)


def probe_grpc_web_service(  # noqa: PLR0913
    session: ProbeSession,
    url: str,
    service_method: str,
    payload_bytes: bytes = b"",
    *,
    text_mode: bool = False,
    extra_headers: Mapping[str, str] | None = None,
) -> GrpcWebProbeResult:
    """Send a scoped gRPC-Web HTTP/1.1 POST and parse ``grpc-status``/``grpc-message`` trailers.

    Respects ``session.no_destructive_actions`` and ``session.in_scope`` before sending.
    """
    target_url = _resolve_grpc_web_url(session, url, service_method)
    if getattr(session, "no_destructive_actions", False):
        return GrpcWebProbeResult(
            url=target_url,
            service_method=service_method,
            http_status=None,
            blocked=True,
            error="no_destructive_actions prohibits active gRPC-Web POST probes",
        )
    if not session.in_scope(target_url):
        return GrpcWebProbeResult(
            url=target_url,
            service_method=service_method,
            http_status=None,
            blocked=True,
            error="URL is outside target scope",
        )

    framed = encode_grpc_frame(payload_bytes, compressed=False)
    if text_mode:
        content_type = "application/grpc-web-text"
        wire_body = base64.b64encode(framed)
    else:
        content_type = "application/grpc-web+proto"
        wire_body = framed

    headers: dict[str, str] = {
        "Content-Type": content_type,
        "Accept": content_type,
        "X-Grpc-Web": "1",
    }
    if extra_headers:
        headers.update({str(k): str(v) for k, v in extra_headers.items()})

    response = session.request("POST", target_url, data=wire_body, headers=headers)
    lowered_headers = {k.lower(): v for k, v in response.headers.items()}
    resp_content_type = lowered_headers.get("content-type", "")
    if response.error:
        return GrpcWebProbeResult(
            url=target_url,
            service_method=service_method,
            http_status=response.status,
            content_type=resp_content_type,
            error=response.error,
        )

    raw_bytes = response.body_bytes
    if "application/grpc-web-text" in resp_content_type.lower() and raw_bytes:
        try:
            raw_bytes = _decode_grpc_web_text_body(raw_bytes)
        except ValueError as exc:
            return GrpcWebProbeResult(
                url=target_url,
                service_method=service_method,
                http_status=response.status,
                content_type=resp_content_type,
                error=f"invalid base64 in grpc-web-text response: {exc}",
            )

    trailers: dict[str, str] = {}
    for header_key in ("grpc-status", "grpc-message"):
        if header_key in lowered_headers:
            trailers[header_key] = lowered_headers[header_key]

    message_chunks: list[bytes] = []
    if raw_bytes and (
        "application/grpc" in resp_content_type.lower() or "grpc-status" in lowered_headers
    ):
        pos = 0
        while pos < len(raw_bytes):
            try:
                frame, pos = decode_grpc_frame(raw_bytes, offset=pos)
            except ValueError:
                break
            if frame.is_trailers:
                trailers.update(parse_grpc_web_trailers(frame.payload))
            else:
                message_chunks.append(frame.payload)

    grpc_status: int | None = None
    raw_status = trailers.get("grpc-status")
    if raw_status is not None:
        try:
            grpc_status = int(raw_status.strip())
        except ValueError:
            grpc_status = None
    grpc_message = unquote(trailers.get("grpc-message", ""))

    return GrpcWebProbeResult(
        url=target_url,
        service_method=service_method,
        http_status=response.status,
        content_type=resp_content_type,
        grpc_status=grpc_status,
        grpc_message=grpc_message,
        response_payload=b"".join(message_chunks),
        trailers=trailers,
    )


# ---------------------------------------------------------------------------
# RFC 6455 Full-Duplex WebSocket Frame Client
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WebSocketFrame:
    """RFC 6455 WebSocket wire frame."""

    fin: bool
    opcode: int
    payload: bytes
    masked: bool = False
    mask_key: bytes = b""
    rsv1: bool = False
    rsv2: bool = False
    rsv3: bool = False

    @property
    def is_control(self) -> bool:
        return bool(self.opcode & 0x8)

    @property
    def text(self) -> str:
        return self.payload.decode("utf-8", errors="replace")

    def to_json(self) -> dict[str, object]:
        return {
            "fin": self.fin,
            "opcode": self.opcode,
            "masked": self.masked,
            "payload_len": len(self.payload),
            "is_control": self.is_control,
        }


def compute_ws_accept_key(sec_websocket_key: str) -> str:
    """Compute the RFC 6455 §1.3 ``Sec-WebSocket-Accept`` header value."""
    digest = hashlib.sha1((sec_websocket_key.strip() + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _apply_ws_mask(payload: bytes, mask_key: bytes) -> bytes:
    if len(mask_key) != 4:
        raise ValueError("WebSocket mask key must be exactly 4 bytes")
    return bytes(byte ^ mask_key[idx & 3] for idx, byte in enumerate(payload))


def encode_ws_frame(  # noqa: PLR0913
    payload: bytes | str,
    *,
    opcode: int | None = None,
    fin: bool = True,
    masked: bool = True,
    mask_key: bytes | None = None,
    rsv1: bool = False,
    rsv2: bool = False,
    rsv3: bool = False,
) -> bytes:
    """Encode an RFC 6455 WebSocket frame (client frames are masked by default)."""
    if isinstance(payload, str):
        raw_payload = payload.encode("utf-8")
        effective_opcode = WS_OPCODE_TEXT if opcode is None else opcode
    else:
        raw_payload = bytes(payload)
        effective_opcode = WS_OPCODE_BINARY if opcode is None else opcode

    if not 0 <= effective_opcode <= 0xF:
        raise ValueError(f"WebSocket opcode must be 0..15, got {effective_opcode}")
    if effective_opcode & 0x8:
        if not fin:
            raise ValueError("RFC 6455 control frames must not be fragmented (fin=True required)")
        if len(raw_payload) > _WS_MAX_CONTROL_PAYLOAD:
            raise ValueError("RFC 6455 control frame payload must not exceed 125 bytes")

    first_byte = (
        (0x80 if fin else 0)
        | (0x40 if rsv1 else 0)
        | (0x20 if rsv2 else 0)
        | (0x10 if rsv3 else 0)
        | effective_opcode
    )
    mask_bit = 0x80 if masked else 0
    length = len(raw_payload)
    header = bytearray([first_byte])
    if length < 126:
        header.append(mask_bit | length)
    elif length <= 0xFFFF:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", length))

    if masked:
        key = os.urandom(4) if mask_key is None else bytes(mask_key)
        if len(key) != 4:
            raise ValueError("WebSocket mask key must be exactly 4 bytes")
        header.extend(key)
        return bytes(header) + _apply_ws_mask(raw_payload, key)
    return bytes(header) + raw_payload


def decode_ws_frame(
    data: bytes,
    *,
    offset: int = 0,
    max_payload_bytes: int = _WS_DEFAULT_MAX_PAYLOAD_BYTES,
) -> tuple[WebSocketFrame, int]:
    """Decode one RFC 6455 WebSocket frame from ``data`` starting at ``offset``."""
    if offset < 0 or offset + 2 > len(data):
        raise ValueError("truncated WebSocket frame header")
    b0 = data[offset]
    b1 = data[offset + 1]
    fin = bool(b0 & 0x80)
    rsv1 = bool(b0 & 0x40)
    rsv2 = bool(b0 & 0x20)
    rsv3 = bool(b0 & 0x10)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    payload_len = b1 & 0x7F
    pos = offset + 2

    if payload_len == 126:
        if pos + 2 > len(data):
            raise ValueError("truncated 16-bit WebSocket payload length")
        payload_len = struct.unpack("!H", data[pos : pos + 2])[0]
        pos += 2
    elif payload_len == 127:
        if pos + 8 > len(data):
            raise ValueError("truncated 64-bit WebSocket payload length")
        payload_len = struct.unpack("!Q", data[pos : pos + 8])[0]
        pos += 8

    if (opcode & 0x8) and (not fin or payload_len > _WS_MAX_CONTROL_PAYLOAD):
        raise ValueError("invalid RFC 6455 control frame")
    if payload_len > max_payload_bytes:
        raise ValueError(
            f"WebSocket payload length {payload_len} exceeds limit {max_payload_bytes}"
        )

    mask_key = b""
    if masked:
        if pos + 4 > len(data):
            raise ValueError("truncated WebSocket mask key")
        mask_key = data[pos : pos + 4]
        pos += 4

    end = pos + payload_len
    if end > len(data):
        raise ValueError(
            f"truncated WebSocket payload: need {payload_len} bytes, have {len(data) - pos}"
        )
    raw_payload = data[pos:end]
    payload = _apply_ws_mask(raw_payload, mask_key) if masked else raw_payload
    frame = WebSocketFrame(
        fin=fin,
        opcode=opcode,
        payload=payload,
        masked=masked,
        mask_key=mask_key,
        rsv1=rsv1,
        rsv2=rsv2,
        rsv3=rsv3,
    )
    return frame, end


def _normalize_ws_url(url: str) -> tuple[str, str, str, int, str]:
    """Return ``(ws_url, http_equiv_url, host, port, request_target)``."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme == "http":
        ws_scheme, http_scheme = "ws", "http"
    elif scheme == "https":
        ws_scheme, http_scheme = "wss", "https"
    elif scheme == "ws":
        ws_scheme, http_scheme = "ws", "http"
    elif scheme == "wss":
        ws_scheme, http_scheme = "wss", "https"
    else:
        raise ValueError(f"WebSocket URL must use ws/wss/http/https, got {scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("WebSocket URL must not contain userinfo")
    host = parsed.hostname
    if not host:
        raise ValueError("WebSocket URL must include a host")
    port = parsed.port or (443 if ws_scheme == "wss" else 80)
    path = parsed.path or "/"
    request_target = f"{path}?{parsed.query}" if parsed.query else path
    ws_url = urlunsplit((ws_scheme, parsed.netloc, path, parsed.query, ""))
    http_url = urlunsplit((http_scheme, parsed.netloc, path, parsed.query, ""))
    return ws_url, http_url, host, port, request_target


def _default_origin_for(http_url: str) -> str:
    parsed = urlsplit(http_url)
    return urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))


def _session_cookie_header(session: ProbeSession, http_url: str) -> str:
    """Serialize origin-matching cookies from ``session.cookies`` into a Cookie header."""
    if not same_origin(session.target_url, http_url):
        return ""
    parsed = urlsplit(http_url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    is_https = parsed.scheme.lower() == "https"
    pairs: list[str] = []
    for cookie in session.cookies:
        if cookie.secure and not is_https:
            continue
        cookie_domain = (cookie.domain or "").lstrip(".").lower()
        if cookie_domain and cookie_domain != host and not host.endswith(f".{cookie_domain}"):
            continue
        cookie_path = cookie.path or "/"
        if not _cookie_path_matches(path, cookie_path):
            continue
        pairs.append(f"{cookie.name}={cookie.value}")
    return "; ".join(pairs)


def _validate_header_token(name: str, value: str) -> None:
    if "\r" in name or "\n" in name or "\r" in value or "\n" in value:
        raise ValueError("CR/LF characters are forbidden in WebSocket handshake headers")


class ScopedWebSocketClient:
    """RFC 6455 full-duplex WebSocket client with scope, origin, and safety enforcement."""

    def __init__(  # noqa: PLR0913
        self,
        url: str,
        *,
        session: ProbeSession | None = None,
        origin: str | None = None,
        headers: Mapping[str, str] | None = None,
        subprotocols: Sequence[str] = (),
        timeout_seconds: float = 5.0,
        ca_bundle: str | Path | None = None,
        client_cert: str | Path | None = None,
        client_key: str | Path | None = None,
        transport: StreamTransport | None = None,
        allow_cross_origin: bool = False,
        allow_remote_target: bool = False,
    ) -> None:
        resolved_input = (
            session.absolute(url)
            if session is not None and not url.lower().startswith(("ws://", "wss://"))
            else url
        )
        self.ws_url, self.http_url, self.host, self.port, self.request_target = _normalize_ws_url(
            resolved_input
        )
        self._session = session
        self.origin = origin if origin is not None else (
            session.origin if session is not None else _default_origin_for(self.http_url)
        )
        self._extra_headers = dict(headers or {})
        self.subprotocols = tuple(str(p).strip() for p in subprotocols if str(p).strip())
        self.timeout_seconds = max(0.5, float(timeout_seconds))
        self.ca_bundle = ca_bundle if ca_bundle is not None else getattr(session, "ca_bundle", None)
        self.client_cert = (
            client_cert if client_cert is not None else getattr(session, "client_cert", None)
        )
        self.client_key = (
            client_key if client_key is not None else getattr(session, "client_key", None)
        )
        self._injected_transport = transport
        self._allow_cross_origin = allow_cross_origin
        self._allow_remote_target = allow_remote_target
        self._transport: StreamTransport | None = None
        self._buffer = bytearray()
        self.connected = False
        self.handshake_status: int | None = None
        self.handshake_headers: dict[str, str] = {}
        self.negotiated_subprotocol: str | None = None

    def _enforce_policy(self) -> None:
        if self._session is not None:
            if getattr(self._session, "no_destructive_actions", False):
                raise ProtocolPolicyError(
                    "no_destructive_actions prohibits interactive WebSocket connections"
                )
            if not self._session.in_scope(self.http_url):
                raise ProtocolPolicyError(f"WebSocket target is outside scope: {self.ws_url}")
            if (
                self._injected_transport is None
                and getattr(self._session, "upstream_proxy", None) is not None
            ):
                raise ProtocolPolicyError(
                    "upstream_proxy is not supported for direct WebSocket transport"
                )
        elif (
            self._injected_transport is None
            and not self._allow_remote_target
            and not is_local_url(self.http_url)
        ):
            raise ProtocolPolicyError(
                "remote WebSocket target requires allow_remote_target=True or a scoped ProbeSession"
            )
        if not self._allow_cross_origin and not same_origin(self.origin, self.http_url):
            raise ProtocolPolicyError(
                f"WebSocket Origin {self.origin!r} does not match target origin"
            )

    def _build_handshake_request(self, ws_key: str) -> bytes:
        parsed = urlsplit(self.http_url)
        host_header = parsed.netloc
        merged_headers: dict[str, str] = {}
        if self._session is not None and same_origin(self._session.target_url, self.http_url):
            for name, value in self._session.default_headers.items():
                if name.lower() not in {
                    "upgrade",
                    "connection",
                    "sec-websocket-key",
                    "sec-websocket-version",
                    "cookie",
                }:
                    merged_headers[name] = value
            cookie_header = _session_cookie_header(self._session, self.http_url)
            if cookie_header:
                merged_headers["Cookie"] = cookie_header
        for name, value in self._extra_headers.items():
            merged_headers[str(name)] = str(value)

        # Ensure mandatory RFC 6455 headers take precedence.
        effective_host = host_header
        for existing_name in list(merged_headers):
            if existing_name.lower() == "host":
                effective_host = merged_headers.pop(existing_name)
        header_lines: list[tuple[str, str]] = [
            ("Host", effective_host),
            ("Upgrade", "websocket"),
            ("Connection", "Upgrade"),
            ("Sec-WebSocket-Key", ws_key),
            ("Sec-WebSocket-Version", "13"),
            ("Origin", self.origin),
        ]
        if self.subprotocols:
            header_lines.append(("Sec-WebSocket-Protocol", ", ".join(self.subprotocols)))
        for name, value in merged_headers.items():
            if name.lower() in {
                "host",
                "upgrade",
                "connection",
                "sec-websocket-key",
                "sec-websocket-version",
                "origin",
                "sec-websocket-protocol",
            }:
                continue
            header_lines.append((name, value))

        lines = [f"GET {self.request_target} HTTP/1.1"]
        for name, value in header_lines:
            _validate_header_token(name, value)
            lines.append(f"{name}: {value}")
        lines.append("")
        lines.append("")
        return "\r\n".join(lines).encode("ascii")

    def _open_transport(self, *, pins: Sequence[str] = ()) -> StreamTransport:
        if self._injected_transport is not None:
            return self._injected_transport
        raw_sock = _connect_pinned_socket(
            self.host,
            self.port,
            pins=pins,
            timeout_seconds=self.timeout_seconds,
        )
        if self.ws_url.startswith("wss://"):
            try:
                ctx = _build_tls_context(
                    ca_bundle=self.ca_bundle,
                    client_cert=self.client_cert,
                    client_key=self.client_key,
                )
                tls_sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)
                tls_sock.settimeout(self.timeout_seconds)
                return tls_sock
            except Exception:
                raw_sock.close()
                raise
        raw_sock.settimeout(self.timeout_seconds)
        return raw_sock

    def connect(self) -> dict[str, object]:
        """Perform scoped RFC 6455 HTTP/1.1 Upgrade handshake."""
        self._enforce_policy()
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = compute_ws_accept_key(ws_key)
        handshake_request = self._build_handshake_request(ws_key)

        def _perform_handshake(pins: Sequence[str]) -> tuple[int, dict[str, str]]:
            transport = self._open_transport(pins=pins)
            self._transport = transport
            self._buffer.clear()
            transport.sendall(handshake_request)
            header_block = self._read_handshake_headers()
            return self._parse_handshake_response(header_block)

        try:
            if (
                self._session is not None
                and callable(getattr(self._session, "run_external_transport", None))
            ):
                captured_handshake: list[tuple[int, dict[str, str]]] = []

                def _controlled_ws(req: ControlledTransportRequest) -> ControlledTransportResult:
                    status_code, resp_headers = _perform_handshake(req.pins)
                    captured_handshake.clear()
                    captured_handshake.append((status_code, resp_headers))
                    return ControlledTransportResult(
                        response_bytes=b"",
                        outcome=TrafficOutcome(status=status_code, headers=resp_headers),
                    )

                try:
                    self._session.run_external_transport(
                        "GET",
                        self.http_url,
                        _controlled_ws,
                        headers=self._extra_headers or None,
                        timeout_seconds=self.timeout_seconds,
                        lane="websocket",
                    )
                except TrafficPolicyBlocked as exc:
                    raise ProtocolPolicyError(str(exc)) from exc
                status_code, resp_headers = captured_handshake[-1]
            else:
                status_code, resp_headers = _perform_handshake(())

            self.handshake_status = status_code
            self.handshake_headers = resp_headers
            if status_code != 101:
                raise WebSocketProtocolError(
                    f"WebSocket upgrade rejected with HTTP status {status_code}"
                )
            if resp_headers.get("upgrade", "").lower() != "websocket":
                raise WebSocketProtocolError("missing or invalid Upgrade: websocket header")
            connection_tokens = {
                token.strip().lower()
                for token in resp_headers.get("connection", "").split(",")
                if token.strip()
            }
            if "upgrade" not in connection_tokens:
                raise WebSocketProtocolError("missing Connection: Upgrade header")
            actual_accept = resp_headers.get("sec-websocket-accept", "")
            if actual_accept != expected_accept:
                raise WebSocketProtocolError("Sec-WebSocket-Accept mismatch")
            self.negotiated_subprotocol = resp_headers.get("sec-websocket-protocol")
            self.connected = True
            return {
                "url": self.ws_url,
                "status": status_code,
                "headers": dict(resp_headers),
                "subprotocol": self.negotiated_subprotocol,
            }
        except Exception:
            self.close()
            raise

    def _read_handshake_headers(self) -> bytes:
        assert self._transport is not None
        while b"\r\n\r\n" not in self._buffer:
            if len(self._buffer) > _WS_MAX_HANDSHAKE_BYTES:
                raise WebSocketProtocolError("WebSocket handshake response exceeded size limit")
            chunk = self._transport.recv(4096)
            if not chunk:
                raise WebSocketProtocolError("connection closed during WebSocket handshake")
            self._buffer.extend(chunk)
        delimiter_idx = self._buffer.index(b"\r\n\r\n")
        header_bytes = bytes(self._buffer[:delimiter_idx])
        del self._buffer[: delimiter_idx + 4]
        return header_bytes

    @staticmethod
    def _parse_handshake_response(header_block: bytes) -> tuple[int, dict[str, str]]:
        lines = header_block.decode("iso-8859-1", errors="replace").split("\r\n")
        if not lines or not lines[0].startswith("HTTP/"):
            raise WebSocketProtocolError("invalid HTTP status line in WebSocket handshake")
        parts = lines[0].split(" ", 2)
        if len(parts) < 2 or not parts[1].isdigit():
            raise WebSocketProtocolError(f"malformed HTTP status line: {lines[0]!r}")
        status_code = int(parts[1])
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" not in line:
                continue
            name, value = line.split(":", 1)
            key = name.strip().lower()
            val = value.strip()
            if key in headers:
                headers[key] = f"{headers[key]}, {val}"
            else:
                headers[key] = val
        return status_code, headers

    def _require_connected(self) -> StreamTransport:
        if not self.connected or self._transport is None:
            raise WebSocketProtocolError("WebSocket client is not connected")
        return self._transport

    def send_frame(self, frame: WebSocketFrame) -> None:
        """Send an RFC 6455 frame (always client-masked per RFC 6455 §5.1)."""
        transport = self._require_connected()
        wire = encode_ws_frame(
            frame.payload,
            opcode=frame.opcode,
            fin=frame.fin,
            masked=True,
            mask_key=frame.mask_key if len(frame.mask_key) == 4 else None,
            rsv1=frame.rsv1,
            rsv2=frame.rsv2,
            rsv3=frame.rsv3,
        )
        transport.sendall(wire)

    def send_text(self, text: str, *, fin: bool = True) -> None:
        self.send_frame(WebSocketFrame(fin=fin, opcode=WS_OPCODE_TEXT, payload=text.encode("utf-8")))

    def send_binary(self, data: bytes, *, fin: bool = True) -> None:
        self.send_frame(WebSocketFrame(fin=fin, opcode=WS_OPCODE_BINARY, payload=bytes(data)))

    def send_ping(self, payload: bytes = b"") -> None:
        self.send_frame(WebSocketFrame(fin=True, opcode=WS_OPCODE_PING, payload=bytes(payload)))

    def send_pong(self, payload: bytes = b"") -> None:
        self.send_frame(WebSocketFrame(fin=True, opcode=WS_OPCODE_PONG, payload=bytes(payload)))

    def send_close(self, code: int = 1000, reason: str = "") -> None:
        payload = struct.pack("!H", code) + reason.encode("utf-8")
        self.send_frame(WebSocketFrame(fin=True, opcode=WS_OPCODE_CLOSE, payload=payload))

    def _ensure_buffered(self, minimum_bytes: int) -> None:
        transport = self._require_connected()
        while len(self._buffer) < minimum_bytes:
            chunk = transport.recv(max(4096, minimum_bytes - len(self._buffer)))
            if not chunk:
                raise EOFError("connection closed while reading WebSocket frame")
            self._buffer.extend(chunk)

    def recv_frame(self, *, max_payload_bytes: int = _WS_DEFAULT_MAX_PAYLOAD_BYTES) -> WebSocketFrame:
        """Read and decode a single RFC 6455 frame from the stream."""
        self._ensure_buffered(2)
        b1 = self._buffer[1]
        masked = bool(b1 & 0x80)
        length_indicator = b1 & 0x7F
        header_len = 2
        if length_indicator == 126:
            header_len += 2
            self._ensure_buffered(header_len)
            payload_len = struct.unpack("!H", self._buffer[2:4])[0]
        elif length_indicator == 127:
            header_len += 8
            self._ensure_buffered(header_len)
            payload_len = struct.unpack("!Q", self._buffer[2:10])[0]
        else:
            payload_len = length_indicator
        if payload_len > max_payload_bytes:
            raise WebSocketProtocolError(
                f"WebSocket payload length {payload_len} exceeds limit {max_payload_bytes}"
            )
        if masked:
            header_len += 4
        total_len = header_len + payload_len
        self._ensure_buffered(total_len)
        frame, consumed = decode_ws_frame(
            bytes(self._buffer[:total_len]),
            offset=0,
            max_payload_bytes=max_payload_bytes,
        )
        del self._buffer[:consumed]
        return frame

    def recv_message(
        self,
        *,
        auto_pong: bool = True,
        max_fragments: int = 64,
        max_payload_bytes: int = _WS_DEFAULT_MAX_PAYLOAD_BYTES,
    ) -> WebSocketFrame:
        """Receive one complete logical message, reassembling fragmented continuation frames."""
        fragments: list[bytes] = []
        message_opcode: int | None = None
        total_bytes = 0
        fragment_count = 0

        while True:
            frame = self.recv_frame(max_payload_bytes=max_payload_bytes)
            if frame.opcode == WS_OPCODE_PING:
                if auto_pong:
                    self.send_pong(frame.payload)
                if message_opcode is None:
                    return frame
                continue
            if frame.opcode in {WS_OPCODE_PONG, WS_OPCODE_CLOSE}:
                if message_opcode is None or frame.opcode == WS_OPCODE_CLOSE:
                    return frame
                continue
            if message_opcode is None:
                if frame.opcode == WS_OPCODE_CONTINUATION:
                    raise WebSocketProtocolError("unexpected WebSocket continuation frame")
                message_opcode = frame.opcode
            elif frame.opcode != WS_OPCODE_CONTINUATION:
                raise WebSocketProtocolError("expected WebSocket continuation frame")

            fragment_count += 1
            if fragment_count > max_fragments:
                raise WebSocketProtocolError("WebSocket message exceeded max_fragments limit")
            total_bytes += len(frame.payload)
            if total_bytes > max_payload_bytes:
                raise WebSocketProtocolError("reassembled WebSocket message exceeded size limit")
            fragments.append(frame.payload)
            if frame.fin:
                return WebSocketFrame(
                    fin=True,
                    opcode=message_opcode,
                    payload=b"".join(fragments),
                    masked=frame.masked,
                )

    def close(self) -> None:
        self.connected = False
        transport = self._transport
        self._transport = None
        if transport is not None:
            try:
                transport.close()
            except OSError:
                pass

    def __enter__(self) -> ScopedWebSocketClient:
        self.connect()
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()


__all__ = [
    "GRPC_FLAG_COMPRESSED",
    "GRPC_FLAG_UNCOMPRESSED",
    "GRPC_FRAME_HEADER_LEN",
    "GRPC_HEALTH_STATUS_NAMES",
    "GRPC_WEB_FLAG_TRAILERS",
    "HTTP2_CLIENT_PREFACE",
    "HTTP2_FLAG_ACK",
    "HTTP2_FLAG_END_HEADERS",
    "HTTP2_FLAG_END_STREAM",
    "HTTP2_FLAG_PADDED",
    "HTTP2_FLAG_PRIORITY",
    "HTTP2_FRAME_CONTINUATION",
    "HTTP2_FRAME_DATA",
    "HTTP2_FRAME_GOAWAY",
    "HTTP2_FRAME_HEADERS",
    "HTTP2_FRAME_HEADER_LEN",
    "HTTP2_FRAME_PING",
    "HTTP2_FRAME_PRIORITY",
    "HTTP2_FRAME_PUSH_PROMISE",
    "HTTP2_FRAME_RST_STREAM",
    "HTTP2_FRAME_SETTINGS",
    "HTTP2_FRAME_TYPE_NAMES",
    "HTTP2_FRAME_WINDOW_UPDATE",
    "HTTP2_MAX_FRAME_PAYLOAD_LENGTH",
    "WIRE_FIXED32",
    "WIRE_FIXED64",
    "WIRE_LENGTH_DELIMITED",
    "WIRE_VARINT",
    "WS_GUID",
    "WS_OPCODE_BINARY",
    "WS_OPCODE_CLOSE",
    "WS_OPCODE_CONTINUATION",
    "WS_OPCODE_PING",
    "WS_OPCODE_PONG",
    "WS_OPCODE_TEXT",
    "GrpcFrame",
    "GrpcWebProbeResult",
    "Http2Frame",
    "Http2Response",
    "Http2SupportReport",
    "ProtocolPolicyError",
    "ScopedWebSocketClient",
    "StreamTransport",
    "WebSocketFrame",
    "WebSocketProtocolError",
    "compute_ws_accept_key",
    "decode_grpc_frame",
    "decode_grpc_health_check_response",
    "decode_grpc_reflection_list_services_response",
    "decode_http2_frame",
    "decode_http2_settings_payload",
    "decode_varint",
    "decode_wire_fields",
    "decode_ws_frame",
    "encode_grpc_frame",
    "encode_grpc_health_check_request",
    "encode_grpc_reflection_list_services_request",
    "encode_http2_frame",
    "encode_http2_settings_frame",
    "encode_length_delimited",
    "encode_varint",
    "encode_varint_field",
    "encode_ws_frame",
    "http2_client_backend_status",
    "inspect_http2_support",
    "parse_grpc_web_trailers",
    "probe_grpc_web_service",
    "send_http2_request",
]
