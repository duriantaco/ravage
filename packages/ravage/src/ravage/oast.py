"""Out-of-Band Application Security Testing (OAST) callback correlation engine.

Provides zero-dependency correlation token generation, bounded thread-safe hit
storage, an optional embedded local HTTP callback listener for local/LAN/Docker
assessments, and a pluggable external provider interface for remote assessments.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import secrets
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from typing import BinaryIO, Protocol, runtime_checkable
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

DEFAULT_MAX_HITS = 1_024
DEFAULT_MAX_HITS_PER_TOKEN = 64
DEFAULT_MAX_TOKENS = 4_096
DEFAULT_MAX_BODY_BYTES = 4_096
DEFAULT_MAX_POLL_RESPONSE_BYTES = 1_048_576
DEFAULT_REQUEST_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_HEADERS = 32
DEFAULT_MAX_HEADER_VALUE_CHARS = 512
DEFAULT_MAX_PATH_CHARS = 1_024
DEFAULT_MAX_QUERY_CHARS = 1_024
DEFAULT_TOKEN_BYTES = 12
_MAX_HITS_PER_POLL = 256
_MAX_CHUNK_LINE_BYTES = 8_192
_MAX_CHUNK_TRAILERS = 64
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HEX_CHUNK_SIZE_RE = re.compile(rb"^[0-9A-Fa-f]+$")
_LABEL_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_HTTP_SCHEMES = frozenset({"http", "https"})
_SENSITIVE_AUTH_HEADERS = frozenset({"authorization", "proxy-authorization", "x-api-key"})


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _clip_text(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    return value[:limit]


def _sanitize_label(label: str) -> str:
    cleaned = _LABEL_SAFE_RE.sub("-", label.strip()).strip("-.")
    return cleaned[:48]


def _validate_token(token: str) -> str:
    if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
        msg = "OAST correlation token must be 8-128 URL-safe characters"
        raise ValueError(msg)
    return token


def _validate_http_url(url: str, *, label: str) -> str:
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() not in _HTTP_SCHEMES or not parsed.hostname:
        msg = f"{label} must be an http or https URL with a host"
        raise ValueError(msg)
    if parsed.username is not None or parsed.password is not None:
        msg = f"{label} cannot contain embedded credentials"
        raise ValueError(msg)
    return urlunsplit(
        (
            parsed.scheme.lower(),
            parsed.netloc,
            parsed.path.rstrip("/"),
            parsed.query,
            "",
        )
    )


def _normalize_headers(
    headers: Mapping[str, str] | Sequence[tuple[str, str]] | None,
    *,
    max_headers: int = DEFAULT_MAX_HEADERS,
    max_value_chars: int = DEFAULT_MAX_HEADER_VALUE_CHARS,
) -> dict[str, str]:
    if headers is None:
        return {}
    items = headers.items() if isinstance(headers, Mapping) else headers
    normalized: dict[str, str] = {}
    for index, (raw_name, raw_value) in enumerate(items):
        if index >= max_headers:
            break
        name = str(raw_name).strip()
        if not name:
            continue
        normalized[name[:128]] = _clip_text(str(raw_value).strip(), max_value_chars)
    return normalized


def _truncate_body(body: bytes | str, *, max_bytes: int) -> tuple[str, bool]:
    if isinstance(body, str):
        raw = body.encode("utf-8", errors="replace")
    else:
        raw = bytes(body)
    limit = max(0, max_bytes)
    truncated = len(raw) > limit
    clipped = raw[:limit]
    return clipped.decode("utf-8", errors="replace"), truncated


def _is_loopback_host(hostname: str) -> bool:
    normalized = hostname.strip().lower().rstrip(".")
    if not normalized:
        return False
    if normalized == "localhost" or normalized.endswith(".localhost"):
        return True
    try:
        return ip_address(normalized.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def _dns_label_for_token(token: str) -> str:
    """Return a deterministic, collision-resistant DNS label for ``token``."""
    if _DNS_LABEL_RE.fullmatch(token):
        return token
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]
    cleaned = re.sub(r"[^a-z0-9-]", "-", token.lower()).strip("-")
    prefix = cleaned[: 63 - 1 - len(digest)].rstrip("-")
    if not prefix:
        return f"t-{digest}"
    return f"{prefix}-{digest}"


def _build_callback_url_from_base(
    base_url: str,
    token: str,
    *,
    label: str = "",
    allow_subdomain_tokens: bool = False,
) -> str:
    validated_base = _validate_http_url(base_url, label="OAST base_url")
    validated_token = _validate_token(token)
    safe_label = _sanitize_label(label)
    parsed = urlsplit(validated_base)
    prefix_parts = [part for part in parsed.path.split("/") if part]
    if allow_subdomain_tokens:
        host = parsed.hostname or ""
        # Subdomain labels must stay DNS-safe (alphanumeric/hyphen, <= 63 chars)
        # without collapsing distinct tokens such as '_' vs '-'.
        dns_token = _dns_label_for_token(validated_token)
        if dns_token and host and ":" not in host and not re.fullmatch(r"\d+(?:\.\d+){3}", host):
            netloc = f"{dns_token}.{host}"
            if parsed.port is not None:
                netloc = f"{netloc}:{parsed.port}"
            path_parts = [*prefix_parts, *([safe_label] if safe_label else [])]
            path = "/" + "/".join(quote(part, safe="") for part in path_parts) if path_parts else "/"
            return urlunsplit((parsed.scheme, netloc, path, "", ""))
    path_parts = [*prefix_parts, validated_token, *([safe_label] if safe_label else [])]
    path = "/" + "/".join(quote(part, safe="") for part in path_parts)
    return urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def _extract_token_from_request(
    *,
    path: str,
    query: str,
    host_header: str,
    candidate_tokens: Collection[str] | None = None,
    path_prefix: str = "",
    strict_candidates: bool = True,
) -> tuple[str, str]:
    """Extract ``(token, label)`` from path, query, or subdomain host.

    When ``candidate_tokens`` is provided, prefer an exact match against known
    registered tokens across path segments, query parameters, and Host labels.
    """
    segments = [segment for segment in path.split("/") if segment]
    prefix_segments = [segment for segment in path_prefix.strip("/").split("/") if segment]
    relative_segments = (
        segments[len(prefix_segments) :]
        if prefix_segments and segments[: len(prefix_segments)] == prefix_segments
        else segments
    )
    if candidate_tokens is not None:
        candidate_set = set(candidate_tokens)
        if candidate_set:
            ordered_tokens = sorted(candidate_set, key=lambda item: (-len(item), item))
            segment_lists = (
                (relative_segments, segments) if relative_segments is not segments else (segments,)
            )
            for segs in segment_lists:
                for index, segment in enumerate(segs):
                    if segment in candidate_set:
                        label = segs[index + 1] if index + 1 < len(segs) else ""
                        return segment, _sanitize_label(label)
            if query:
                for token in ordered_tokens:
                    if token in query:
                        return token, ""
            host_only = host_header.split(":", 1)[0].strip().lower()
            if host_only:
                first_label = host_only.split(".", 1)[0]
                label = relative_segments[0] if relative_segments else ""
                for token in ordered_tokens:
                    if first_label == token.lower():
                        return token, _sanitize_label(label)
                for token in ordered_tokens:
                    dns_token = _dns_label_for_token(token)
                    if dns_token and first_label == dns_token:
                        return token, _sanitize_label(label)
        if strict_candidates:
            return "", ""

    for index, segment in enumerate(relative_segments):
        if _TOKEN_RE.fullmatch(segment):
            label = relative_segments[index + 1] if index + 1 < len(relative_segments) else ""
            return segment, _sanitize_label(label)
    return "", ""


@dataclass(frozen=True, slots=True)
class OastCallbackHit:
    """Single correlated out-of-band callback observation."""

    token: str
    protocol: str = "http"
    method: str = "GET"
    path: str = "/"
    query: str = ""
    remote_addr: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body_snippet: str = ""
    body_truncated: bool = False
    label: str = ""
    received_at: str = field(default_factory=_utc_now_iso)
    monotonic_ts: float = field(default_factory=time.monotonic)
    source: str = "local_http"
    hit_id: str = ""

    def to_json(self) -> dict[str, object]:
        return {
            "token": self.token,
            "label": self.label,
            "protocol": self.protocol,
            "method": self.method,
            "path": self.path,
            "query": self.query,
            "remote_addr": self.remote_addr,
            "headers": dict(self.headers),
            "body_snippet": self.body_snippet,
            "body_truncated": self.body_truncated,
            "received_at": self.received_at,
            "source": self.source,
            "hit_id": self.hit_id,
        }


@dataclass(frozen=True, slots=True)
class ExternalOastConfig:
    """Configuration for an external OAST callback & polling backend."""

    base_url: str
    poll_url: str = ""
    auth_token: str = field(default="", repr=False)
    auth_header: str = "Authorization"
    auth_scheme: str = "Bearer"
    poll_interval_seconds: float = 0.5
    request_timeout_seconds: float = 5.0
    allow_subdomain_tokens: bool = False
    allow_insecure_http_auth: bool = False
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES

    def __post_init__(self) -> None:
        normalized_base = _validate_http_url(self.base_url, label="ExternalOastConfig.base_url")
        object.__setattr__(self, "base_url", normalized_base)
        if self.poll_url:
            normalized_poll = _validate_http_url(self.poll_url, label="ExternalOastConfig.poll_url")
            object.__setattr__(self, "poll_url", normalized_poll)
            if self.auth_token and not self.allow_insecure_http_auth:
                parsed_poll = urlsplit(normalized_poll)
                if parsed_poll.scheme == "http" and not _is_loopback_host(
                    parsed_poll.hostname or ""
                ):
                    msg = (
                        "ExternalOastConfig refuses to send auth_token over cleartext http:// "
                        "to a non-loopback host; use https:// or set allow_insecure_http_auth=True"
                    )
                    raise ValueError(msg)
        if self.poll_interval_seconds <= 0:
            raise ValueError("poll_interval_seconds must be positive")
        if self.request_timeout_seconds <= 0:
            raise ValueError("request_timeout_seconds must be positive")
        if self.max_body_bytes < 0:
            raise ValueError("max_body_bytes cannot be negative")


@runtime_checkable
class ExternalOastProvider(Protocol):
    """Pluggable provider protocol for remote OAST servers (e.g. Interactsh/webhook)."""

    def build_callback_url(self, token: str, *, label: str = "") -> str:
        """Build a callback URL embedding ``token``."""
        ...

    def poll_hits(self, tokens: Collection[str]) -> Sequence[OastCallbackHit]:
        """Fetch newly observed hits matching any of ``tokens``."""
        ...

    def close(self) -> None:
        """Release any resources held by the provider."""
        ...


ExternalFetchFn = Callable[[str, Mapping[str, str], float], tuple[int, bytes]]


class HttpPollingOastProvider:
    """HTTP JSON polling adapter for external OAST/webhook services."""

    def __init__(
        self,
        config: ExternalOastConfig,
        *,
        fetch_fn: ExternalFetchFn | None = None,
    ) -> None:
        self.config = config
        if fetch_fn is not None:
            self._fetch_fn: ExternalFetchFn = fetch_fn
        else:
            auth_headers = (config.auth_header,) if config.auth_token else ()
            self._fetch_fn = lambda url, headers, timeout: _default_http_fetch(
                url,
                headers,
                timeout,
                allow_insecure_http_auth=config.allow_insecure_http_auth,
                auth_header_names=auth_headers,
            )
        self._seen_fingerprints: deque[str] = deque(maxlen=4_096)
        self._seen_set: set[str] = set()
        self._lock = threading.Lock()

    def build_callback_url(self, token: str, *, label: str = "") -> str:
        return _build_callback_url_from_base(
            self.config.base_url,
            token,
            label=label,
            allow_subdomain_tokens=self.config.allow_subdomain_tokens,
        )

    def poll_hits(self, tokens: Collection[str]) -> Sequence[OastCallbackHit]:
        if not self.config.poll_url or not tokens:
            return ()
        headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": "ravage-oast/1.0",
        }
        if self.config.auth_token:
            scheme = self.config.auth_scheme.strip()
            headers[self.config.auth_header] = (
                f"{scheme} {self.config.auth_token}" if scheme else self.config.auth_token
            )
        try:
            status, payload_bytes = self._fetch_fn(
                self.config.poll_url,
                headers,
                self.config.request_timeout_seconds,
            )
        except Exception:  # noqa: BLE001 - transient poll errors must not crash scans.
            return ()
        if status < 200 or status >= 300 or not payload_bytes:
            return ()
        if len(payload_bytes) > DEFAULT_MAX_POLL_RESPONSE_BYTES:
            return ()
        try:
            decoded = json.loads(payload_bytes.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            return ()
        raw_items = _extract_external_hit_items(decoded)
        token_set = set(tokens)
        ordered_tokens = tuple(sorted(token_set, key=lambda item: (-len(item), item)))
        hits: deque[OastCallbackHit] = deque(maxlen=_MAX_HITS_PER_POLL)
        for item in raw_items:
            parsed_item = self._parse_external_item(
                item,
                token_set,
                ordered_tokens=ordered_tokens,
            )
            if parsed_item is None:
                continue
            hit, fingerprint = parsed_item
            with self._lock:
                if fingerprint in self._seen_set:
                    continue
                if len(self._seen_fingerprints) == self._seen_fingerprints.maxlen:
                    evicted = self._seen_fingerprints.popleft()
                    self._seen_set.discard(evicted)
                self._seen_fingerprints.append(fingerprint)
                self._seen_set.add(fingerprint)
            hits.append(hit)
        return tuple(hits)

    def close(self) -> None:
        return None

    def _parse_external_item(
        self,
        item: Mapping[str, object],
        token_set: set[str],
        *,
        ordered_tokens: Sequence[str] | None = None,
    ) -> tuple[OastCallbackHit, str] | None:
        raw_path = _clip_text(str(item.get("path") or item.get("url") or "/"), DEFAULT_MAX_PATH_CHARS)
        parsed_path = urlsplit(raw_path)
        path = parsed_path.path or "/"
        query = _clip_text(
            str(item.get("query") or parsed_path.query or ""),
            DEFAULT_MAX_QUERY_CHARS,
        )
        raw_headers = item.get("headers")
        headers = _normalize_headers(
            {str(k): str(v) for k, v in raw_headers.items()}
            if isinstance(raw_headers, Mapping)
            else None
        )
        host_header = str(
            item.get("host")
            or item.get("full-id")
            or next((v for k, v in headers.items() if k.lower() == "host"), "")
            or parsed_path.netloc
        )
        explicit_token = str(item.get("token") or item.get("unique-id") or "").strip()
        label = _sanitize_label(str(item.get("label") or ""))
        token = explicit_token if explicit_token in token_set else ""
        if not token:
            token, inferred_label = _extract_token_from_request(
                path=path,
                query=query,
                host_header=host_header,
                candidate_tokens=token_set,
                path_prefix=urlsplit(self.config.base_url).path,
            )
            if not label:
                label = inferred_label
        if not token:
            raw_request = str(item.get("raw-request") or item.get("body") or "")
            candidates = (
                ordered_tokens
                if ordered_tokens is not None
                else sorted(token_set, key=lambda candidate: (-len(candidate), candidate))
            )
            for candidate in candidates:
                if candidate in raw_request:
                    token = candidate
                    break
        if not token:
            return None
        body_source = item.get("body")
        if body_source is None:
            body_source = item.get("body_snippet") or item.get("raw-request") or ""
        body_snippet, body_truncated = _truncate_body(
            str(body_source),
            max_bytes=self.config.max_body_bytes,
        )
        protocol = str(item.get("protocol") or "http").strip().lower() or "http"
        method = str(item.get("method") or "GET").strip().upper() or "GET"
        clipped_path = _clip_text(path, DEFAULT_MAX_PATH_CHARS)
        remote_addr = _clip_text(
            str(item.get("remote_addr") or item.get("remote-address") or ""),
            128,
        )
        item_timestamp = str(item.get("received_at") or item.get("timestamp") or "").strip()
        hit_id = _clip_text(str(item.get("id") or item.get("hit_id") or ""), 128)
        hit = OastCallbackHit(
            token=token,
            label=label,
            protocol=protocol,
            method=method,
            path=clipped_path,
            query=query,
            remote_addr=remote_addr,
            headers=headers,
            body_snippet=body_snippet,
            body_truncated=body_truncated,
            received_at=item_timestamp or _utc_now_iso(),
            source="external_poll",
            hit_id=hit_id,
        )
        if hit_id:
            fingerprint = hit_id
        else:
            body_digest = hashlib.sha256(body_snippet.encode("utf-8")).hexdigest()[:16]
            fingerprint = (
                f"{token}|{protocol}|{method}|{clipped_path}|{query}|"
                f"{remote_addr}|{item_timestamp}|{body_digest}"
            )
        return hit, fingerprint


def _extract_external_hit_items(decoded: object) -> list[Mapping[str, object]]:
    if isinstance(decoded, list):
        return [item for item in decoded if isinstance(item, Mapping)]
    if isinstance(decoded, Mapping):
        for key in ("hits", "data", "interactions", "events"):
            candidate = decoded.get(key)
            if isinstance(candidate, list):
                return [item for item in candidate if isinstance(item, Mapping)]
    return []


class _NoRedirectHandler(HTTPRedirectHandler):
    """Refuse HTTP redirects so polling never follows or leaks auth headers."""

    def redirect_request(  # type: ignore[override]
        self,
        req: Request,
        fp: object,
        code: int,
        msg: str,
        headers: Mapping[str, str],
        newurl: str,
    ) -> Request | None:
        return None

    def http_error_302(  # type: ignore[override]
        self,
        req: Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
    ) -> object:
        raise HTTPError(req.full_url, code, msg, headers, fp)  # type: ignore[arg-type]

    http_error_301 = http_error_302
    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302


def _default_http_fetch(
    url: str,
    headers: Mapping[str, str],
    timeout_seconds: float,
    *,
    allow_insecure_http_auth: bool = False,
    auth_header_names: Collection[str] = (),
) -> tuple[int, bytes]:
    validated_url = _validate_http_url(url, label="OAST poll_url")
    parsed = urlsplit(validated_url)
    sensitive_names = _SENSITIVE_AUTH_HEADERS | {
        name.strip().lower() for name in auth_header_names if name.strip()
    }
    has_auth_header = any(
        str(name).strip().lower() in sensitive_names and str(value).strip()
        for name, value in headers.items()
    )
    if (
        has_auth_header
        and parsed.scheme == "http"
        and not _is_loopback_host(parsed.hostname or "")
        and not allow_insecure_http_auth
    ):
        msg = (
            "Refusing to send authentication header over cleartext http:// to non-loopback "
            "host; use https:// or set allow_insecure_http_auth=True"
        )
        raise ValueError(msg)
    opener = build_opener(ProxyHandler({}), _NoRedirectHandler())
    request = Request(validated_url, headers=dict(headers), method="GET")
    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            status = int(getattr(response, "status", response.getcode()))
            return status, response.read(DEFAULT_MAX_POLL_RESPONSE_BYTES + 1)
    except HTTPError as exc:
        with contextlib.suppress(Exception):
            exc.close()
        return int(exc.code), b""
    except (OSError, URLError):
        return 0, b""


def _read_chunked_body(rfile: BinaryIO, *, max_bytes: int) -> tuple[bytes, bool]:
    """Read an HTTP/1.1 chunked body bounded to ``max_bytes + 1`` bytes.

    Returns ``(data, complete)`` where ``complete`` is False when reading
    stopped early due to exceeding ``max_bytes`` or malformed framing.
    """
    capture_limit = max(0, max_bytes) + 1
    buf = bytearray()
    while True:
        size_line = rfile.readline(_MAX_CHUNK_LINE_BYTES)
        if not size_line or not size_line.endswith(b"\n"):
            return bytes(buf), False
        size_token = size_line.split(b";", 1)[0].strip()
        if not _HEX_CHUNK_SIZE_RE.fullmatch(size_token):
            return bytes(buf), False
        chunk_size = int(size_token, 16)
        if chunk_size == 0:
            for _ in range(_MAX_CHUNK_TRAILERS):
                trailer = rfile.readline(_MAX_CHUNK_LINE_BYTES)
                if trailer in {b"\r\n", b"\n", b""}:
                    return bytes(buf), True
                if not trailer.endswith(b"\n"):
                    return bytes(buf), False
            return bytes(buf), False

        remaining = chunk_size
        while remaining > 0:
            needed = capture_limit - len(buf)
            if needed <= 0:
                return bytes(buf), False
            chunk = rfile.read(min(remaining, needed))
            if not chunk:
                return bytes(buf), False
            buf.extend(chunk)
            remaining -= len(chunk)
            if len(buf) >= capture_limit:
                return bytes(buf), False

        terminator = rfile.readline(4)
        if terminator not in {b"\r\n", b"\n"}:
            return bytes(buf), False


class LocalHttpOastServer:
    """Embedded HTTP callback listener for local/LAN/Docker OAST correlation."""

    def __init__(
        self,
        *,
        bind_host: str = "127.0.0.1",
        port: int = 0,
        advertised_host: str = "",
        scheme: str = "http",
        path_prefix: str = "/oast",
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        request_timeout_seconds: float = DEFAULT_REQUEST_TIMEOUT_SECONDS,
        on_hit: Callable[[OastCallbackHit], None] | None = None,
        token_lookup: Callable[[], Collection[str]] | None = None,
        strict_tokens: bool = True,
    ) -> None:
        normalized_scheme = scheme.strip().lower()
        if normalized_scheme != "http":
            msg = (
                "LocalHttpOastServer only supports plain HTTP (scheme='http'); "
                "HTTPS/TLS is not supported"
            )
            raise ValueError(msg)
        if port < 0 or port > 65_535:
            raise ValueError("port must be between 0 and 65535")
        if max_body_bytes < 0:
            raise ValueError("max_body_bytes cannot be negative")
        if request_timeout_seconds <= 0:
            raise ValueError("request_timeout_seconds must be positive")
        self.bind_host = bind_host
        self._requested_port = port
        self.advertised_host = advertised_host.strip()
        self.scheme = normalized_scheme
        self.path_prefix = "/" + path_prefix.strip("/") if path_prefix.strip("/") else ""
        self.max_body_bytes = max_body_bytes
        self.request_timeout_seconds = request_timeout_seconds
        self._on_hit = on_hit
        self._token_lookup = token_lookup
        self._strict_tokens = strict_tokens
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.RLock()
        self._port: int = port

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._server is not None

    @property
    def port(self) -> int:
        with self._lock:
            return self._port

    @property
    def base_url(self) -> str:
        host = self.advertised_host or self.bind_host
        if host in {"0.0.0.0", "::"}:  # noqa: S104 - map wildcard bind to loopback when unadvertised.
            host = "127.0.0.1"
        formatted_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
        netloc = f"{formatted_host}:{self.port}" if self.port else formatted_host
        return f"{self.scheme}://{netloc}{self.path_prefix}"

    def start(self) -> str:
        with self._lock:
            if self._server is not None:
                return self.base_url
            owner = self

            class _CallbackHandler(BaseHTTPRequestHandler):
                timeout = owner.request_timeout_seconds

                def _handle(self) -> None:
                    transfer_encodings = [
                        encoding.strip().lower()
                        for raw in self.headers.get_all("Transfer-Encoding", ())
                        for encoding in raw.split(",")
                        if encoding.strip()
                    ]
                    if "chunked" in transfer_encodings:
                        body, complete = _read_chunked_body(
                            self.rfile,
                            max_bytes=owner.max_body_bytes,
                        )
                        if not complete:
                            self.close_connection = True
                    else:
                        content_length_raw = self.headers.get("Content-Length", "0")
                        try:
                            content_length = max(0, int(content_length_raw))
                        except ValueError:
                            content_length = 0
                        read_limit = min(content_length, owner.max_body_bytes + 1)
                        body = self.rfile.read(read_limit) if read_limit > 0 else b""
                        if content_length > read_limit:
                            self.close_connection = True
                    remote_addr = str(self.client_address[0]) if self.client_address else ""
                    owner.handle_synthetic_request(
                        method=self.command,
                        path=self.path,
                        headers=self.headers.items(),
                        body=body,
                        remote_addr=remote_addr,
                    )
                    response_body = b"ok\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(response_body)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(response_body)

                do_GET = _handle
                do_POST = _handle
                do_PUT = _handle
                do_PATCH = _handle
                do_DELETE = _handle
                do_HEAD = _handle
                do_OPTIONS = _handle

                def log_message(self, _format: str, *_args: object) -> None:
                    return

            server = ThreadingHTTPServer((self.bind_host, self._requested_port), _CallbackHandler)
            server.daemon_threads = True
            self._port = int(server.server_port)
            self._server = server
            thread = threading.Thread(
                target=server.serve_forever,
                name="ravage-oast-http",
                daemon=True,
            )
            self._thread = thread
            thread.start()
            return self.base_url

    def stop(self) -> None:
        with self._lock:
            server = self._server
            thread = self._thread
            self._server = None
            self._thread = None
        if server is not None:
            with contextlib.suppress(Exception):
                server.shutdown()
            with contextlib.suppress(Exception):
                server.server_close()
        if thread is not None:
            thread.join(timeout=3.0)

    def handle_synthetic_request(
        self,
        *,
        method: str,
        path: str,
        headers: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        body: bytes | str = b"",
        remote_addr: str = "127.0.0.1",
    ) -> OastCallbackHit | None:
        """Parse one incoming HTTP request into a correlated hit and dispatch it.

        Shared by the live HTTP handler and deterministic unit tests.
        """
        parsed = urlsplit(path or "/")
        normalized_path = _clip_text(parsed.path or "/", DEFAULT_MAX_PATH_CHARS)
        query = _clip_text(parsed.query, DEFAULT_MAX_QUERY_CHARS)
        normalized_headers = _normalize_headers(headers)
        host_header = next(
            (value for name, value in normalized_headers.items() if name.lower() == "host"),
            "",
        )
        known_tokens = self._token_lookup() if self._token_lookup is not None else None
        token, label = _extract_token_from_request(
            path=normalized_path,
            query=query,
            host_header=host_header,
            candidate_tokens=known_tokens,
            path_prefix=self.path_prefix,
            strict_candidates=self._strict_tokens,
        )
        if not token:
            return None
        body_snippet, body_truncated = _truncate_body(body, max_bytes=self.max_body_bytes)
        hit = OastCallbackHit(
            token=token,
            label=label,
            protocol=self.scheme,
            method=str(method or "GET").strip().upper() or "GET",
            path=normalized_path,
            query=query,
            remote_addr=_clip_text(remote_addr, 128),
            headers=normalized_headers,
            body_snippet=body_snippet,
            body_truncated=body_truncated,
            source="local_http",
            hit_id=secrets.token_hex(8),
        )
        if self._on_hit is not None:
            self._on_hit(hit)
        return hit

    def __enter__(self) -> LocalHttpOastServer:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


class OastSession:
    """Thread-safe OAST session coordinating token generation, callbacks, and hits."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        bind_host: str = "127.0.0.1",
        port: int = 0,
        advertised_host: str = "",
        path_prefix: str = "/oast",
        base_url: str = "",
        start_local_server: bool = True,
        external_config: ExternalOastConfig | None = None,
        external_provider: ExternalOastProvider | None = None,
        max_hits: int = DEFAULT_MAX_HITS,
        max_hits_per_token: int = DEFAULT_MAX_HITS_PER_TOKEN,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        strict_registered_tokens: bool = True,
    ) -> None:
        if external_config is not None and external_provider is not None:
            raise ValueError("external_config and external_provider are mutually exclusive")
        if max_hits <= 0 or max_hits_per_token <= 0 or max_tokens <= 0:
            raise ValueError("OAST capacity bounds must be positive")
        if max_body_bytes < 0:
            raise ValueError("max_body_bytes cannot be negative")
        if base_url:
            base_url = _validate_http_url(base_url, label="OastSession.base_url")

        self._max_hits = max_hits
        self._max_hits_per_token = max_hits_per_token
        self._max_tokens = max_tokens
        self._max_body_bytes = max_body_bytes
        self._strict_registered_tokens = strict_registered_tokens
        self._static_base_url = base_url
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._tokens: OrderedDict[str, str] = OrderedDict()
        self._hits_by_token: dict[str, deque[OastCallbackHit]] = {}
        self._all_hits: deque[OastCallbackHit] = deque(maxlen=max_hits)
        self._dropped_hits = 0
        self._closed = False

        self._external_provider: ExternalOastProvider | None = external_provider
        if self._external_provider is None and external_config is not None:
            self._external_provider = HttpPollingOastProvider(external_config)

        self._local_server: LocalHttpOastServer | None = None
        if self._external_provider is None and start_local_server:
            self._local_server = LocalHttpOastServer(
                bind_host=bind_host,
                port=port,
                advertised_host=advertised_host,
                path_prefix=path_prefix,
                max_body_bytes=max_body_bytes,
                on_hit=self.record_hit,
                token_lookup=self.registered_tokens,
                strict_tokens=strict_registered_tokens,
            )

    @property
    def mode(self) -> str:
        if self._external_provider is not None:
            return "external"
        if self._local_server is not None:
            return "local_http"
        return "in_memory"

    @property
    def local_server(self) -> LocalHttpOastServer | None:
        return self._local_server

    @property
    def base_url(self) -> str:
        if self._local_server is not None:
            return self._local_server.base_url
        if self._static_base_url:
            return self._static_base_url
        if isinstance(self._external_provider, HttpPollingOastProvider):
            return self._external_provider.config.base_url
        return ""

    def start(self) -> OastSession:
        """Start the embedded local listener if configured."""
        if self._local_server is not None and not self._local_server.is_running:
            self._local_server.start()
        return self

    def close(self) -> None:
        """Stop any listener and release provider resources."""
        with self._lock:
            self._closed = True
            self._condition.notify_all()
        if self._local_server is not None:
            self._local_server.stop()
        if self._external_provider is not None:
            with contextlib.suppress(Exception):
                self._external_provider.close()

    def __enter__(self) -> OastSession:
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def generate_token(self, *, label: str = "") -> str:
        """Generate and register a cryptographically random DNS-safe correlation token."""
        safe_label = _sanitize_label(label)
        with self._lock:
            token = secrets.token_hex(DEFAULT_TOKEN_BYTES)
            while token in self._tokens:
                token = secrets.token_hex(DEFAULT_TOKEN_BYTES)
            self._register_token_locked(token, label=safe_label)
            return token

    def register_token(self, token: str, *, label: str = "") -> str:
        """Register an existing valid correlation token."""
        validated = _validate_token(token)
        safe_label = _sanitize_label(label)
        with self._lock:
            self._register_token_locked(validated, label=safe_label)
            return validated

    def registered_tokens(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._tokens.keys())

    def build_callback_url(self, token: str, *, label: str = "") -> str:
        """Return a unique callback URL carrying ``token`` (and optional ``label``)."""
        validated = _validate_token(token)
        safe_label = _sanitize_label(label)
        with self._lock:
            effective_label = safe_label or self._tokens.get(validated, "")
            self._register_token_locked(validated, label=effective_label)
        if self._external_provider is not None:
            return self._external_provider.build_callback_url(validated, label=effective_label)
        base = self.base_url
        if not base:
            raise RuntimeError("OastSession has no configured callback base_url")
        return _build_callback_url_from_base(base, validated, label=effective_label)

    def new_callback(self, *, label: str = "") -> tuple[str, str]:
        """Generate a fresh correlation token and its callback URL."""
        token = self.generate_token(label=label)
        return token, self.build_callback_url(token, label=label)

    def record_hit(self, hit: OastCallbackHit) -> bool:
        """Record a callback hit in bounded memory and notify any waiters."""
        if not isinstance(hit, OastCallbackHit):
            raise TypeError("hit must be an OastCallbackHit")
        with self._lock:
            if self._strict_registered_tokens and hit.token not in self._tokens:
                self._dropped_hits += 1
                return False
            label = hit.label or self._tokens.get(hit.token, "")
            body_snippet, body_truncated = _truncate_body(
                hit.body_snippet,
                max_bytes=self._max_body_bytes,
            )
            bounded_hit = OastCallbackHit(
                token=hit.token,
                label=label,
                protocol=hit.protocol,
                method=hit.method,
                path=_clip_text(hit.path, DEFAULT_MAX_PATH_CHARS),
                query=_clip_text(hit.query, DEFAULT_MAX_QUERY_CHARS),
                remote_addr=_clip_text(hit.remote_addr, 128),
                headers=_normalize_headers(hit.headers),
                body_snippet=body_snippet,
                body_truncated=hit.body_truncated or body_truncated,
                received_at=hit.received_at,
                monotonic_ts=hit.monotonic_ts,
                source=hit.source,
                hit_id=hit.hit_id,
            )
            bucket = self._hits_by_token.setdefault(
                bounded_hit.token,
                deque(maxlen=self._max_hits_per_token),
            )
            if len(bucket) == bucket.maxlen or len(self._all_hits) == self._all_hits.maxlen:
                self._dropped_hits += 1
            bucket.append(bounded_hit)
            self._all_hits.append(bounded_hit)
            self._condition.notify_all()
            return True

    def poll_external(self) -> int:
        """Poll the external OAST provider (if any) and ingest new hits."""
        if self._external_provider is None:
            return 0
        tokens = self.registered_tokens()
        if not tokens:
            return 0
        hits = self._external_provider.poll_hits(tokens)
        recorded = 0
        for hit in hits:
            if self.record_hit(hit):
                recorded += 1
        return recorded

    def has_hit(self, token: str, *, poll: bool = False) -> bool:
        """Return whether at least one callback hit has been recorded for ``token``."""
        if poll and self._external_provider is not None:
            self.poll_external()
        with self._lock:
            return bool(self._hits_by_token.get(token))

    def list_hits(self, token: str | None = None, *, poll: bool = False) -> list[OastCallbackHit]:
        """Return recorded hits for ``token``, or all hits when ``token`` is None."""
        if poll and self._external_provider is not None:
            self.poll_external()
        with self._lock:
            if token is None:
                return list(self._all_hits)
            return list(self._hits_by_token.get(token, ()))

    def wait_for_hit(
        self,
        token: str,
        *,
        timeout: float = 5.0,
        poll_interval: float = 0.25,
    ) -> OastCallbackHit | None:
        """Block until a hit arrives for ``token`` or ``timeout`` seconds elapse."""
        deadline = time.monotonic() + max(0.0, timeout)
        interval = max(0.02, poll_interval)
        while True:
            with self._lock:
                bucket = self._hits_by_token.get(token)
                if bucket:
                    return bucket[-1]
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._closed:
                    return None
                if self._external_provider is None:
                    self._condition.wait(timeout=remaining)
                    continue
            self.poll_external()
            with self._lock:
                bucket = self._hits_by_token.get(token)
                if bucket:
                    return bucket[-1]
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._closed:
                    return None
                self._condition.wait(timeout=min(remaining, interval))

    def summary(self) -> dict[str, object]:
        """Return a JSON-safe, secret-free summary of session telemetry."""
        with self._lock:
            matched_tokens = sum(1 for bucket in self._hits_by_token.values() if bucket)
            return {
                "mode": self.mode,
                "base_url": self.base_url,
                "registered_tokens": len(self._tokens),
                "matched_tokens": matched_tokens,
                "total_hits": len(self._all_hits),
                "dropped_hits": self._dropped_hits,
            }

    def _register_token_locked(self, token: str, *, label: str) -> None:
        if token in self._tokens:
            if label and not self._tokens[token]:
                self._tokens[token] = label
            self._tokens.move_to_end(token)
            return
        while len(self._tokens) >= self._max_tokens:
            evicted, _ = self._tokens.popitem(last=False)
            self._hits_by_token.pop(evicted, None)
        self._tokens[token] = label


__all__ = [
    "DEFAULT_MAX_BODY_BYTES",
    "DEFAULT_MAX_HEADERS",
    "DEFAULT_MAX_HITS",
    "DEFAULT_MAX_HITS_PER_TOKEN",
    "DEFAULT_MAX_TOKENS",
    "ExternalOastConfig",
    "ExternalOastProvider",
    "HttpPollingOastProvider",
    "LocalHttpOastServer",
    "OastCallbackHit",
    "OastSession",
]
