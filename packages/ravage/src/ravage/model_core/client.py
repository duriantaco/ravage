from __future__ import annotations

import inspect
import json
import math
import os
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

from ravage.model_core.providers import (
    ANTHROPIC_EPHEMERAL_CACHE_WRITE_MULTIPLIER,
    DEFAULT_ROLE_TIERS,
    ModelRegistry,
    ModelTier,
    ResolvedModelRoute,
    abliteration_standard_token_prices,
    anthropic_standard_token_prices,
    model_route_transport_error,
    openai_standard_token_prices,
    resolve_ready_routes_for_tier,
    resolve_role_tier,
    route_is_nonbillable_local,
)

MODEL_TIMEOUT_PADDING_SECONDS = 10
SAFE_PRE_GENERATION_RETRY_HTTP_STATUSES: frozenset[int] = frozenset({429, 502, 503, 529})
PAID_ROUTE_TRANSIENT_HTTP_MAX_ATTEMPTS = 3
MAX_RETRY_AFTER_SECONDS = 10.0
_DEFAULT_TEMPERATURE_MODEL_PREFIXES = ("gpt-5", "o1", "o3", "o4")
_HTTP_REFUSAL_STATUS_CODES: frozenset[int] = frozenset({400, 403, 451})
_HTTP_REFUSAL_ERROR_CODES: frozenset[str] = frozenset(
    {
        "content_policy_violation",
        "content_filter",
        "safety_block",
        "moderation_blocked",
        "content_management_policy",
    }
)
_HTTP_REFUSAL_TEXT_MARKERS: tuple[str, ...] = (
    "content_policy_violation",
    "content policy",
    "content filtering",
    "content_filter",
    "safety policy",
    "usage policy",
    "blocked by content",
    "output blocked",
    "prompt was blocked",
    "violates our usage",
    "responsible ai policy",
    "safety system",
)
_LEADING_THINK_OPEN_RE = re.compile(
    r"\s*<think\b[^>]*>",
    flags=re.IGNORECASE,
)
_THINK_TAG_RE = re.compile(
    r"(?P<open><think\b[^>]*>)|(?P<close></think\s*>)",
    flags=re.IGNORECASE,
)
_MARKDOWN_FENCE_RE = re.compile(
    r"\A\s*```(?:json)?\s*(?P<body>.*?)\s*```\s*\Z",
    flags=re.DOTALL | re.IGNORECASE,
)
_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")
_STRINGIFIED_OBJECT_KEYS: frozenset[str] = frozenset(
    {
        "headers",
        "form",
        "args",
        "arguments",
        "finding",
        "payload",
        "objective",
        "hypothesis",
    }
)
_STRINGIFIED_LIST_KEYS: frozenset[str] = frozenset(
    {
        "steps",
        "evidence_refs",
        "hypotheses",
        "memory_updates",
        "exploit_steps",
    }
)
_STRINGIFIED_OBJECT_OR_LIST_KEYS: frozenset[str] = frozenset({"json"})
_JSON_PARSE_FAILED = object()


class _ModelHTTPStatusError(RuntimeError):
    """HTTP error raised by a model endpoint with parsed status and retry hints."""

    def __init__(
        self,
        *,
        status_code: int,
        detail: str,
        retry_after_seconds: float | None = None,
    ) -> None:
        super().__init__(f"model HTTP {status_code}: {detail}")
        self.status_code = status_code
        self.detail = detail
        self.retry_after_seconds = retry_after_seconds


@dataclass(frozen=True)
class RouteFailoverRecord:
    """Accountable record of a single route refusal failover attempt."""

    from_provider: str
    from_model: str
    to_provider: str
    to_model: str
    reason: str
    refused: bool = True
    input_tokens: int = 0
    cached_input_tokens: int = 0
    cache_creation_input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    usage_reported: bool | None = None
    cost_known: bool = True
    response_model: str | None = None
    response_id: str | None = None
    route: ResolvedModelRoute | None = None


class ModelRefusalError(RuntimeError):
    """Raised when a model provider refuses a request on content or safety grounds."""

    def __init__(
        self,
        message: str,
        *,
        refusal_reason: str,
        status_code: int | None = None,
        route: ResolvedModelRoute | None = None,
        failover_history: tuple[RouteFailoverRecord, ...] = (),
    ) -> None:
        super().__init__(message)
        self.refusal_reason = refusal_reason
        self.status_code = status_code
        self.route = route
        self.failover_history = tuple(failover_history)


@dataclass(frozen=True)
class ToolCall:
    """Normalized provider-native tool call returned by a chat completion."""

    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class ChatMessage:
    role: str
    content: str


@dataclass
class ModelReply:
    content: str
    input_tokens: int = 0
    cached_input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    usage_reported: bool | None = None
    cost_known: bool = True
    response_model: str | None = None
    response_id: str | None = None
    system_fingerprint: str | None = None
    service_tier: str | None = None
    route: object | None = None
    tool_calls: tuple[ToolCall, ...] = ()
    cache_creation_input_tokens: int = 0
    refused: bool = False
    refusal_reason: str | None = None
    route_failovers: int = 0
    failover_history: tuple[RouteFailoverRecord, ...] = ()

    @property
    def text(self) -> str:
        """Alias for ``content`` matching provider-agnostic response callers."""
        return self.content


ModelResponse = ModelReply


def detect_http_refusal_reason(status_code: int, detail: str) -> str | None:
    """Return a refusal reason when an HTTP 400/403/451 response is a policy refusal."""
    if status_code not in _HTTP_REFUSAL_STATUS_CODES:
        return None
    detail_text = str(detail or "")
    error_message = ""
    stripped = detail_text.strip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, Mapping):
            error_obj = parsed.get("error")
            if isinstance(error_obj, Mapping):
                for key in ("code", "type"):
                    raw_code = error_obj.get(key)
                    if isinstance(raw_code, str):
                        normalized_code = raw_code.strip().lower()
                        if normalized_code in _HTTP_REFUSAL_ERROR_CODES:
                            return normalized_code
                raw_msg = error_obj.get("message")
                if isinstance(raw_msg, str):
                    error_message = raw_msg
            for key in ("code", "type"):
                raw_code = parsed.get(key)
                if isinstance(raw_code, str):
                    normalized_code = raw_code.strip().lower()
                    if normalized_code in _HTTP_REFUSAL_ERROR_CODES:
                        return normalized_code

    lowered_message = error_message.lower()
    lowered_detail = detail_text.lower()
    for marker in _HTTP_REFUSAL_TEXT_MARKERS:
        if marker in lowered_message or marker in lowered_detail:
            return marker
    return None


def _detect_openai_refusal(data: Mapping[str, object]) -> tuple[bool, str | None]:
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        return (False, None)
    first_choice = choices[0]
    if not isinstance(first_choice, Mapping):
        return (False, None)
    message = first_choice.get("message")
    if isinstance(message, Mapping):
        raw_refusal = message.get("refusal")
        if isinstance(raw_refusal, str) and raw_refusal.strip():
            return (True, raw_refusal.strip())
    finish_reason = first_choice.get("finish_reason")
    if isinstance(finish_reason, str) and finish_reason.strip().lower() == "content_filter":
        return (True, "content_filter")
    return (False, None)


def _detect_anthropic_refusal(data: Mapping[str, object]) -> tuple[bool, str | None]:
    stop_reason = data.get("stop_reason")
    if isinstance(stop_reason, str) and stop_reason.strip().lower() == "refusal":
        return (True, "refusal")
    return (False, None)


def strip_think_blocks(text: str, *, strip_all: bool = False) -> str:
    """Strip ``<think>...</think>`` reasoning blocks emitted by open-weight models."""
    if not text:
        return text
    if not strip_all:
        pos = 0
        length = len(text)
        while pos < length:
            open_match = _LEADING_THINK_OPEN_RE.match(text, pos)
            if open_match is None:
                break
            depth = 1
            scan_pos = open_match.end()
            for tag_match in _THINK_TAG_RE.finditer(text, scan_pos):
                if tag_match.group("open") is not None:
                    depth += 1
                else:
                    depth -= 1
                    if depth == 0:
                        scan_pos = tag_match.end()
                        break
            if depth > 0:
                return ""
            pos = scan_pos
            while pos < length and text[pos].isspace():
                pos += 1
        return text[pos:]

    parts: list[str] = []
    depth = 0
    cursor = 0
    for tag_match in _THINK_TAG_RE.finditer(text):
        if tag_match.group("open") is not None:
            if depth == 0:
                parts.append(text[cursor : tag_match.start()])
            depth += 1
        elif depth > 0:
            depth -= 1
            if depth == 0:
                cursor = tag_match.end()
    if depth == 0:
        parts.append(text[cursor:])
    return "".join(parts).strip()


def format_openai_tools(tools: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Format canonical tool definitions into OpenAI function-calling payloads."""
    formatted: list[dict[str, Any]] = []
    for raw in tools:
        if raw.get("type") == "function" and isinstance(raw.get("function"), Mapping):
            fn = raw["function"]
            name = str(fn.get("name") or "").strip()
            if not name:
                continue
            description = str(fn.get("description") or "").strip()
            params = fn.get("parameters")
            schema = dict(params) if isinstance(params, Mapping) else {"type": "object", "properties": {}}
            formatted.append(
                {
                    "type": "function",
                    "function": {
                        "name": name,
                        "description": description,
                        "parameters": schema,
                    },
                }
            )
            continue
        name = str(raw.get("name") or "").strip()
        if not name:
            continue
        description = str(raw.get("description") or "").strip()
        raw_params = raw.get("parameters")
        if not isinstance(raw_params, Mapping):
            raw_params = raw.get("input_schema")
        schema = (
            dict(raw_params)
            if isinstance(raw_params, Mapping)
            else {"type": "object", "properties": {}}
        )
        formatted.append(
            {
                "type": "function",
                "function": {
                    "name": name,
                    "description": description,
                    "parameters": schema,
                },
            }
        )
    return formatted


def format_openai_tool_choice(tool_choice: str | Mapping[str, Any]) -> str | dict[str, Any]:
    """Normalize tool_choice for OpenAI-compatible chat completions."""
    if isinstance(tool_choice, str):
        normalized = tool_choice.strip().lower()
        if normalized == "any":
            return "required"
        return normalized or "auto"
    if tool_choice.get("type") == "any":
        return "required"
    if tool_choice.get("type") in {"auto", "none"}:
        return str(tool_choice["type"])
    if tool_choice.get("type") == "tool" and tool_choice.get("name"):
        return {
            "type": "function",
            "function": {"name": str(tool_choice["name"])},
        }
    return dict(tool_choice)


def format_anthropic_tools(tools: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Format canonical or OpenAI-style tool definitions for Anthropic Messages."""
    formatted: list[dict[str, Any]] = []
    for raw in tools:
        source: Mapping[str, Any] = raw
        if raw.get("type") == "function" and isinstance(raw.get("function"), Mapping):
            source = raw["function"]
        name = str(source.get("name") or "").strip()
        if not name:
            continue
        description = str(source.get("description") or "").strip()
        raw_schema = source.get("input_schema")
        if not isinstance(raw_schema, Mapping):
            raw_schema = source.get("parameters")
        input_schema = (
            dict(raw_schema)
            if isinstance(raw_schema, Mapping)
            else {"type": "object", "properties": {}}
        )
        formatted.append(
            {
                "name": name,
                "description": description,
                "input_schema": input_schema,
            }
        )
    return formatted


def format_anthropic_tool_choice(tool_choice: str | Mapping[str, Any]) -> dict[str, Any]:
    """Normalize tool_choice for Anthropic Messages API."""
    if isinstance(tool_choice, str):
        normalized = tool_choice.strip().lower()
        if normalized in {"required", "any"}:
            return {"type": "any"}
        if normalized == "none":
            return {"type": "none"}
        return {"type": "auto"}
    if tool_choice.get("type") == "function" and isinstance(tool_choice.get("function"), Mapping):
        name = str(tool_choice["function"].get("name") or "").strip()
        if name:
            return {"type": "tool", "name": name}
    if tool_choice.get("type") == "tool" and tool_choice.get("name"):
        return {"type": "tool", "name": str(tool_choice["name"])}
    return dict(tool_choice)


def parse_openai_tool_calls(data: Mapping[str, object]) -> tuple[ToolCall, ...]:
    """Extract provider-native tool calls from an OpenAI chat completion response."""
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        return ()
    first_choice = choices[0]
    if not isinstance(first_choice, Mapping):
        return ()
    message = first_choice.get("message")
    if not isinstance(message, Mapping):
        return ()
    raw_calls = message.get("tool_calls")
    if not isinstance(raw_calls, list) or not raw_calls:
        legacy = message.get("function_call")
        if isinstance(legacy, Mapping):
            name = str(legacy.get("name") or "").strip()
            if name:
                arguments = _parse_tool_arguments(legacy.get("arguments"))
                return (ToolCall(id="call_0", name=name, arguments=arguments),)
        return ()
    parsed: list[ToolCall] = []
    for index, entry in enumerate(raw_calls):
        if not isinstance(entry, Mapping):
            continue
        function = entry.get("function")
        if not isinstance(function, Mapping):
            continue
        name = str(function.get("name") or "").strip()
        if not name:
            continue
        call_id = str(entry.get("id") or f"call_{index}")
        arguments = _parse_tool_arguments(function.get("arguments"))
        parsed.append(ToolCall(id=call_id, name=name, arguments=arguments))
    return tuple(parsed)


def parse_anthropic_tool_calls(data: Mapping[str, object]) -> tuple[ToolCall, ...]:
    """Extract provider-native ``tool_use`` blocks from an Anthropic Messages response."""
    blocks = data.get("content")
    if not isinstance(blocks, list) or not blocks:
        return ()
    parsed: list[ToolCall] = []
    for index, block in enumerate(blocks):
        if not isinstance(block, Mapping):
            continue
        if block.get("type") != "tool_use":
            continue
        name = str(block.get("name") or "").strip()
        if not name:
            continue
        call_id = str(block.get("id") or f"toolu_{index}")
        raw_input = block.get("input")
        arguments = _parse_tool_arguments(raw_input)
        parsed.append(ToolCall(id=call_id, name=name, arguments=arguments))
    return tuple(parsed)


def _decode_tool_arguments_json(text: str) -> object:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    cleaned = strip_think_blocks(text, strip_all=True).strip()
    fenced = _MARKDOWN_FENCE_RE.fullmatch(cleaned)
    if fenced is not None:
        cleaned = fenced.group("body").strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass

    no_trailing_commas = _TRAILING_COMMA_RE.sub(r"\1", cleaned)
    try:
        return json.loads(no_trailing_commas)
    except json.JSONDecodeError:
        pass

    brace_idx = no_trailing_commas.find("{")
    if brace_idx != -1:
        try:
            decoded, _ = json.JSONDecoder().raw_decode(no_trailing_commas, brace_idx)
            return decoded
        except json.JSONDecodeError:
            pass
    return _JSON_PARSE_FAILED


def _coerce_nested_tool_arguments(args: dict[str, Any]) -> dict[str, Any]:
    coerced: dict[str, Any] = {}
    for key, value in args.items():
        if key == "body":
            coerced[key] = value
            continue
        if isinstance(value, str):
            stripped = value.strip()
            if key in _STRINGIFIED_OBJECT_KEYS and stripped.startswith("{"):
                parsed = _decode_tool_arguments_json(stripped)
                if isinstance(parsed, Mapping):
                    coerced[key] = _coerce_nested_tool_arguments(
                        {str(k): v for k, v in parsed.items()}
                    )
                    continue
            elif key in _STRINGIFIED_LIST_KEYS and stripped.startswith("["):
                parsed = _decode_tool_arguments_json(stripped)
                if isinstance(parsed, list):
                    coerced[key] = parsed
                    continue
            elif key in _STRINGIFIED_OBJECT_OR_LIST_KEYS and stripped[:1] in {"{", "["}:
                parsed = _decode_tool_arguments_json(stripped)
                if isinstance(parsed, Mapping):
                    coerced[key] = {str(k): v for k, v in parsed.items()}
                    continue
                if isinstance(parsed, list):
                    coerced[key] = parsed
                    continue
        elif isinstance(value, Mapping) and key in _STRINGIFIED_OBJECT_KEYS:
            coerced[key] = _coerce_nested_tool_arguments(
                {str(k): v for k, v in value.items()}
            )
            continue
        coerced[key] = value
    return coerced


def _parse_tool_arguments(raw: object) -> dict[str, Any]:
    if isinstance(raw, Mapping):
        return _coerce_nested_tool_arguments({str(k): v for k, v in raw.items()})
    if raw is None:
        return {}
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        decoded = _decode_tool_arguments_json(text)
        for _ in range(2):
            if not isinstance(decoded, str):
                break
            inner = decoded.strip()
            if not inner:
                return {}
            next_decoded = _decode_tool_arguments_json(inner)
            if next_decoded is _JSON_PARSE_FAILED:
                break
            decoded = next_decoded
        if isinstance(decoded, Mapping):
            return _coerce_nested_tool_arguments({str(k): v for k, v in decoded.items()})
        return {"_raw_arguments": text}
    return {}


def callable_accepts_kwarg(fn: Callable[..., Any], name: str) -> bool:
    """Return True when ``fn`` can safely receive keyword argument ``name``."""
    try:
        signature = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in signature.parameters.values():
        if param.kind is inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == name and param.kind in {
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        }:
            return True
    return False


def client_supports_native_tools(client: object) -> bool:
    """Check whether ``client`` opts into / supports native ``tools=`` kwargs."""
    explicit = getattr(client, "supports_native_tools", None)
    if explicit is False:
        return False
    complete = getattr(client, "complete", None)
    if callable(complete):
        return callable_accepts_kwarg(complete, "tools")
    chat = getattr(client, "chat", None)
    if callable(chat):
        return callable_accepts_kwarg(chat, "tools")
    return False


def route_has_paid_transport_risk(route: ResolvedModelRoute) -> bool:
    if route_is_nonbillable_local(route):
        return False
    if route.api_key_env is not None:
        return True
    if route.input_cost_per_1m_tokens is not None or route.output_cost_per_1m_tokens is not None:
        return True
    return route.provider not in {"custom_openai", "litellm"}


def _model_requires_default_temperature(model: str) -> bool:
    name = str(model).rsplit("/", maxsplit=1)[-1].casefold()
    return any(
        name == prefix or name.startswith((f"{prefix}.", f"{prefix}-"))
        for prefix in _DEFAULT_TEMPERATURE_MODEL_PREFIXES
    )


class ModelClient:
    """Direct HTTP client for OpenAI-compatible and Anthropic Messages endpoints."""

    supports_native_tools: bool = True

    def __init__(self, route: ResolvedModelRoute) -> None:
        self.route = route

    def complete(
        self,
        *,
        messages: Sequence[ChatMessage | Mapping[str, str]],
        route: ResolvedModelRoute | None = None,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: str | Mapping[str, Any] | None = None,
    ) -> ModelReply:
        target_client = self if route is None or route == self.route else ModelClient(route)
        payload = [
            (
                {"role": item.role, "content": item.content}
                if isinstance(item, ChatMessage)
                else {"role": str(item.get("role") or ""), "content": str(item.get("content") or "")}
            )
            for item in messages
        ]
        return target_client.chat(payload, tools=tools, tool_choice=tool_choice)

    def chat(
        self,
        messages: list[dict[str, str]],
        *,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: str | Mapping[str, Any] | None = None,
    ) -> ModelReply:
        transport_error = model_route_transport_error(self.route)
        if transport_error is not None:
            raise RuntimeError(f"model route transport is not callable: {transport_error}")
        if not self.route.ready:
            issues: list[str] = []
            if self.route.missing_env:
                issues.append(f"missing env: {', '.join(self.route.missing_env)}")
            if self.route.missing_pricing:
                issues.append(f"missing pricing: {', '.join(self.route.missing_pricing)}")
            detail = "; ".join(issues) or "route readiness requirements are not met"
            raise RuntimeError(f"model route is not ready: {detail}")
        last_error: Exception | None = None
        paid_transport_risk = route_has_paid_transport_risk(self.route)
        configured_attempts = 1 if paid_transport_risk else max(self.route.max_retries, 0) + 1
        transient_attempts = (
            configured_attempts if paid_transport_risk else max(configured_attempts, 6)
        )
        attempt = 0
        while True:
            retry_limit = configured_attempts
            retry_delay: float | None = None
            try:
                if self.route.provider == "anthropic":
                    return self._anthropic(messages, tools=tools, tool_choice=tool_choice)
                return self._openai_compatible(messages, tools=tools, tool_choice=tool_choice)
            except _ModelHTTPStatusError as exc:
                refusal_reason = detect_http_refusal_reason(exc.status_code, exc.detail)
                if refusal_reason is not None:
                    raise ModelRefusalError(
                        f"model route failed: {exc}",
                        refusal_reason=refusal_reason,
                        status_code=exc.status_code,
                        route=self.route,
                    ) from exc
                last_error = exc
                if exc.status_code in SAFE_PRE_GENERATION_RETRY_HTTP_STATUSES:
                    retry_limit = (
                        PAID_ROUTE_TRANSIENT_HTTP_MAX_ATTEMPTS
                        if paid_transport_risk
                        else transient_attempts
                    )
                    retry_delay = exc.retry_after_seconds
                else:
                    retry_limit = configured_attempts
            except urllib.error.HTTPError as exc:
                raw_detail = b""
                if exc.fp is not None:
                    try:
                        raw_detail = exc.read()
                    except Exception:  # noqa: BLE001
                        raw_detail = b""
                detail = (
                    raw_detail.decode("utf-8", errors="replace")
                    if isinstance(raw_detail, (bytes, bytearray))
                    else str(raw_detail or "")
                )
                if not detail.strip():
                    detail = str(getattr(exc, "reason", "") or exc)
                refusal_reason = detect_http_refusal_reason(exc.code, detail)
                if refusal_reason is not None:
                    raise ModelRefusalError(
                        f"model route failed: {exc}",
                        refusal_reason=refusal_reason,
                        status_code=exc.code,
                        route=self.route,
                    ) from exc
                last_error = exc
                if exc.code in SAFE_PRE_GENERATION_RETRY_HTTP_STATUSES:
                    retry_limit = (
                        PAID_ROUTE_TRANSIENT_HTTP_MAX_ATTEMPTS
                        if paid_transport_risk
                        else transient_attempts
                    )
                    retry_delay = _parse_retry_after_seconds(exc.headers)
                else:
                    retry_limit = configured_attempts
            except ModelRefusalError:
                raise
            except (urllib.error.URLError, TimeoutError) as exc:
                last_error = exc
                retry_limit = 1 if paid_transport_risk else transient_attempts
            except RuntimeError as exc:
                last_error = exc
                retry_limit = configured_attempts
            attempt += 1
            if attempt >= retry_limit:
                break
            time.sleep(_model_retry_delay(attempt) if retry_delay is None else retry_delay)
        raise RuntimeError(f"model route failed: {last_error}") from last_error

    def _openai_compatible(
        self,
        messages: list[dict[str, str]],
        *,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: str | Mapping[str, Any] | None = None,
    ) -> ModelReply:
        base_url = (self.route.base_url or "https://api.openai.com/v1").rstrip("/")
        formatted_tools = format_openai_tools(tools) if tools else []
        body: dict[str, object] = {
            "model": self.route.model,
            "messages": messages,
        }
        if formatted_tools:
            body["tools"] = formatted_tools
            if tool_choice is not None:
                body["tool_choice"] = format_openai_tool_choice(tool_choice)
        else:
            body["response_format"] = {"type": "json_object"}
        if not _model_requires_default_temperature(self.route.model):
            body["temperature"] = 0
        if self.route.provider == "openai" and self.route.base_url is None:
            body["service_tier"] = "default"
        if self.route.output_token_limit_parameter != "none":
            body[self.route.output_token_limit_parameter] = self.route.max_output_tokens
        if self.route.reasoning_effort is not None:
            body["reasoning_effort"] = self.route.reasoning_effort
        data = self._post_json(f"{base_url}/chat/completions", body)
        content = _openai_content(data)
        tool_calls = parse_openai_tool_calls(data)
        refused, refusal_reason = _detect_openai_refusal(data)
        usage = _usage_from_data(data)
        usage_reported = _usage_was_reported(data)
        response_model = _response_string(data, "model")
        service_tier = _response_string(data, "service_tier")
        cost_known = _response_cost_is_known(
            route=self.route,
            usage=usage,
            usage_reported=usage_reported,
            response_model=response_model,
            service_tier=service_tier,
        )
        return ModelReply(
            content=content,
            input_tokens=_usage_token_count(usage, "prompt_tokens"),
            cached_input_tokens=_openai_cached_input_tokens(usage),
            output_tokens=_usage_token_count(usage, "completion_tokens"),
            cost_usd=_estimate_cost(self.route, usage) if cost_known else 0.0,
            usage_reported=usage_reported,
            cost_known=cost_known,
            response_model=response_model,
            response_id=_response_string(data, "id"),
            system_fingerprint=_response_string(data, "system_fingerprint"),
            service_tier=service_tier,
            route=self.route,
            tool_calls=tool_calls,
            refused=refused,
            refusal_reason=refusal_reason,
        )

    def _anthropic(
        self,
        messages: list[dict[str, str]],
        *,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: str | Mapping[str, Any] | None = None,
    ) -> ModelReply:
        system = _anthropic_system_message(messages)
        user_messages = _anthropic_user_messages(messages)
        body: dict[str, object] = {
            "model": self.route.model,
            "messages": user_messages,
            "max_tokens": self.route.max_output_tokens,
        }
        if system.strip():
            body["system"] = [
                {
                    "type": "text",
                    "text": system,
                    "cache_control": {"type": "ephemeral"},
                }
            ]
        formatted_tools = format_anthropic_tools(tools) if tools else []
        if formatted_tools:
            cached_tools = [dict(tool) for tool in formatted_tools]
            cached_tools[-1] = {
                **cached_tools[-1],
                "cache_control": {"type": "ephemeral"},
            }
            body["tools"] = cached_tools
            if tool_choice is not None:
                body["tool_choice"] = format_anthropic_tool_choice(tool_choice)
        # Newer Claude models reject non-default sampling controls; omit them for compatibility.
        # https://platform.claude.com/docs/en/about-claude/model-deprecations
        base_url = (self.route.base_url or "https://api.anthropic.com").rstrip("/")
        data = self._post_json(f"{base_url}/v1/messages", body, anthropic=True)
        content = _anthropic_content(data)
        tool_calls = parse_anthropic_tool_calls(data)
        refused, refusal_reason = _detect_anthropic_refusal(data)
        usage = _usage_from_data(data)
        usage_reported = _usage_was_reported(data)
        response_model = _response_string(data, "model")
        cost_known = _response_cost_is_known(
            route=self.route,
            usage=usage,
            usage_reported=usage_reported,
            response_model=response_model,
        )
        return ModelReply(
            content=content,
            input_tokens=_usage_token_count(usage, "input_tokens"),
            cached_input_tokens=_usage_token_count(usage, "cache_read_input_tokens"),
            cache_creation_input_tokens=_usage_token_count(
                usage,
                "cache_creation_input_tokens",
            ),
            output_tokens=_usage_token_count(usage, "output_tokens"),
            cost_usd=_estimate_cost(self.route, usage) if cost_known else 0.0,
            usage_reported=usage_reported,
            cost_known=cost_known,
            response_model=response_model,
            response_id=_response_string(data, "id"),
            system_fingerprint=_response_string(data, "system_fingerprint"),
            service_tier=_response_string(data, "service_tier"),
            route=self.route,
            tool_calls=tool_calls,
            refused=refused,
            refusal_reason=refusal_reason,
        )

    def _post_json(
        self,
        url: str,
        body: Mapping[str, object],
        *,
        anthropic: bool = False,
    ) -> dict[str, object]:
        headers = {"content-type": "application/json"}
        api_key = os.environ.get(self.route.api_key_env or "") if self.route.api_key_env else None
        if anthropic:
            headers["anthropic-version"] = "2023-06-01"
            if api_key:
                headers["x-api-key"] = api_key
        elif api_key:
            headers["authorization"] = f"Bearer {api_key}"
        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        timeout = self.route.timeout_seconds + MODEL_TIMEOUT_PADDING_SECONDS
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
                raw = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            raw_detail = exc.read() if exc.fp is not None else b""
            detail = (
                raw_detail.decode("utf-8", errors="replace")
                if isinstance(raw_detail, (bytes, bytearray))
                else str(raw_detail or "")
            )
            retry_after = _parse_retry_after_seconds(exc.headers)
            raise _ModelHTTPStatusError(
                status_code=exc.code,
                detail=detail[:2000],
                retry_after_seconds=retry_after,
            ) from exc
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise RuntimeError("model response was not a JSON object")
        return data


ChatClient = ModelClient


class ProviderChatClient:
    """Stateless adapter that dispatches completions to a resolved model route."""

    supports_native_tools: bool = True

    def complete(
        self,
        *,
        messages: Sequence[ChatMessage | Mapping[str, str]],
        route: ResolvedModelRoute,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: str | Mapping[str, Any] | None = None,
    ) -> ModelReply:
        payload = [
            (
                {"role": item.role, "content": item.content}
                if isinstance(item, ChatMessage)
                else {"role": str(item.get("role") or ""), "content": str(item.get("content") or "")}
            )
            for item in messages
        ]
        return ModelClient(route).chat(payload, tools=tools, tool_choice=tool_choice)


class ModelRouter:
    """Role- and tier-aware model router with accountable refusal failover."""

    supports_native_tools: bool = True

    def __init__(
        self,
        *,
        registry: ModelRegistry | None = None,
        profile_name: str | None = None,
        default_tier: ModelTier = "mid",
        routes: Sequence[ResolvedModelRoute] | None = None,
        client_factory: Callable[[ResolvedModelRoute], Any] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.registry = registry
        self.profile_name = profile_name
        self.default_tier: ModelTier = default_tier
        self._explicit_routes: tuple[ResolvedModelRoute, ...] = (
            tuple(routes) if routes is not None else ()
        )
        self._client_factory: Callable[[ResolvedModelRoute], Any] = client_factory or ModelClient
        self._env = env

    def resolve_tier(
        self,
        *,
        role: str | None = None,
        tier: ModelTier | None = None,
    ) -> ModelTier:
        if tier is not None:
            return tier
        if self.registry is not None and self.profile_name is not None:
            profile = self.registry.profiles.get(self.profile_name)
            if profile is not None:
                return resolve_role_tier(profile, role, default_tier=self.default_tier)
        if role is not None:
            normalized = role.strip().lower()
            if normalized in DEFAULT_ROLE_TIERS:
                return DEFAULT_ROLE_TIERS[normalized]
        return self.default_tier

    def routes_for(
        self,
        *,
        role: str | None = None,
        tier: ModelTier | None = None,
        fallback_route: ResolvedModelRoute | None = None,
    ) -> tuple[ResolvedModelRoute, ...]:
        if self._explicit_routes:
            return self._explicit_routes
        if self.registry is not None and self.profile_name is not None:
            resolved_tier = self.resolve_tier(role=role, tier=tier)
            ready = resolve_ready_routes_for_tier(
                self.registry,
                profile_name=self.profile_name,
                tier=resolved_tier,
                fallback_tier=self.default_tier,
                env=self._env,
            )
            if ready:
                return ready
        if fallback_route is not None:
            return (fallback_route,)
        return ()

    def select_route(
        self,
        *,
        role: str | None = None,
        tier: ModelTier | None = None,
        fallback_route: ResolvedModelRoute | None = None,
    ) -> ResolvedModelRoute:
        candidates = self.routes_for(role=role, tier=tier, fallback_route=fallback_route)
        if not candidates:
            raise RuntimeError("no ready model route available")
        return candidates[0]

    def complete(
        self,
        *,
        messages: Sequence[ChatMessage | Mapping[str, str]],
        route: ResolvedModelRoute | None = None,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: str | Mapping[str, Any] | None = None,
        tier: ModelTier | None = None,
        role: str | None = None,
    ) -> ModelReply:
        candidates = list(self.routes_for(role=role, tier=tier, fallback_route=route))
        if route is not None:
            if route in candidates:
                idx = candidates.index(route)
                candidates = [route, *candidates[idx + 1 :]]
            elif role is None and tier is None:
                candidates = [route, *candidates]
        if not candidates:
            raise RuntimeError("no ready model route available")

        failover_history: list[RouteFailoverRecord] = []
        for index, candidate in enumerate(candidates):
            has_next = index + 1 < len(candidates)
            next_candidate = candidates[index + 1] if has_next else None
            try:
                reply = self._invoke_candidate(
                    candidate,
                    messages=messages,
                    tools=tools,
                    tool_choice=tool_choice,
                )
            except ModelRefusalError as exc:
                if has_next and next_candidate is not None:
                    failover_history.append(
                        RouteFailoverRecord(
                            from_provider=candidate.provider,
                            from_model=candidate.model,
                            to_provider=next_candidate.provider,
                            to_model=next_candidate.model,
                            reason=exc.refusal_reason or "refused",
                            refused=True,
                            route=exc.route or candidate,
                        )
                    )
                    continue
                if exc.route is None:
                    exc.route = candidate
                exc.failover_history = (*failover_history, *exc.failover_history)
                raise

            if reply.refused and has_next and next_candidate is not None:
                reply_route = (
                    reply.route if isinstance(reply.route, ResolvedModelRoute) else candidate
                )
                failover_history.append(
                    RouteFailoverRecord(
                        from_provider=candidate.provider,
                        from_model=candidate.model,
                        to_provider=next_candidate.provider,
                        to_model=next_candidate.model,
                        reason=reply.refusal_reason or "refused",
                        refused=True,
                        input_tokens=reply.input_tokens,
                        cached_input_tokens=reply.cached_input_tokens,
                        cache_creation_input_tokens=reply.cache_creation_input_tokens,
                        output_tokens=reply.output_tokens,
                        cost_usd=reply.cost_usd,
                        usage_reported=reply.usage_reported,
                        cost_known=reply.cost_known,
                        response_model=reply.response_model,
                        response_id=reply.response_id,
                        route=reply_route,
                    )
                )
                continue

            combined_history = (*failover_history, *reply.failover_history)
            return replace(
                reply,
                route=reply.route or candidate,
                route_failovers=len(combined_history),
                failover_history=combined_history,
            )

        raise RuntimeError("no ready model route available")  # pragma: no cover

    def _invoke_candidate(
        self,
        candidate: ResolvedModelRoute,
        *,
        messages: Sequence[ChatMessage | Mapping[str, str]],
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: str | Mapping[str, Any] | None = None,
    ) -> ModelReply:
        client = self._client_factory(candidate)
        complete_fn = getattr(client, "complete", None)
        if callable(complete_fn):
            kwargs: dict[str, Any] = {"messages": messages}
            if callable_accepts_kwarg(complete_fn, "route"):
                kwargs["route"] = candidate
            if tools is not None and callable_accepts_kwarg(complete_fn, "tools"):
                kwargs["tools"] = tools
            if tool_choice is not None and callable_accepts_kwarg(complete_fn, "tool_choice"):
                kwargs["tool_choice"] = tool_choice
            reply = complete_fn(**kwargs)
        else:
            chat_fn = getattr(client, "chat", None)
            if not callable(chat_fn):
                raise TypeError("model client must define complete(...) or chat(...)")
            payload = [
                (
                    {"role": item.role, "content": item.content}
                    if isinstance(item, ChatMessage)
                    else {
                        "role": str(item.get("role") or ""),
                        "content": str(item.get("content") or ""),
                    }
                )
                for item in messages
            ]
            chat_kwargs: dict[str, Any] = {}
            if tools is not None and callable_accepts_kwarg(chat_fn, "tools"):
                chat_kwargs["tools"] = tools
            if tool_choice is not None and callable_accepts_kwarg(chat_fn, "tool_choice"):
                chat_kwargs["tool_choice"] = tool_choice
            reply = chat_fn(payload, **chat_kwargs)
        if not isinstance(reply, ModelReply):
            raise TypeError("model client must return ModelReply")
        return reply


def _model_retry_delay(attempt: int) -> float:
    return float(min(8, 2 ** max(attempt - 1, 0)))


def _parse_retry_after_seconds(headers: Any) -> float | None:
    if headers is None or not hasattr(headers, "get"):
        return None
    raw = headers.get("Retry-After")
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        seconds = float(text)
    except ValueError:
        try:
            retry_at = parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError):
            return None
        if retry_at.tzinfo is None:
            retry_at = retry_at.replace(tzinfo=timezone.utc)
        seconds = (retry_at - datetime.now(timezone.utc)).total_seconds()
        if not math.isfinite(seconds):
            return None
        return float(min(MAX_RETRY_AFTER_SECONDS, max(0.0, seconds)))
    if not math.isfinite(seconds) or seconds < 0:
        return None
    return float(min(MAX_RETRY_AFTER_SECONDS, seconds))


def _openai_content(data: Mapping[str, object]) -> str:
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        raise RuntimeError("model response missing choices")

    first_choice = choices[0]
    if not isinstance(first_choice, dict):
        return ""

    message = first_choice.get("message")
    if not isinstance(message, dict):
        return ""

    raw_content = message.get("content")
    if isinstance(raw_content, list):
        parts: list[str] = []
        for part in raw_content:
            if isinstance(part, dict) and part.get("text"):
                parts.append(str(part["text"]))
        return "".join(parts)
    return str(raw_content or "")


def _anthropic_system_message(messages: list[dict[str, str]]) -> str:
    parts: list[str] = []
    for message in messages:
        if message.get("role") != "system":
            continue
        parts.append(message.get("content") or "")
    return "\n\n".join(parts)


def _anthropic_user_messages(messages: list[dict[str, str]]) -> list[dict[str, str]]:
    user_messages: list[dict[str, str]] = []
    for message in messages:
        if message.get("role") == "system":
            continue
        user_messages.append(dict(message))
    return user_messages


def _anthropic_content(data: Mapping[str, object]) -> str:
    parts = data.get("content")
    if not isinstance(parts, list):
        return ""

    text_parts: list[str] = []
    for part in parts:
        if not isinstance(part, dict):
            continue
        if part.get("type") == "tool_use":
            continue
        text = part.get("text")
        if text:
            text_parts.append(str(text))
    return "".join(text_parts)


def _usage_from_data(data: Mapping[str, object]) -> dict[str, object]:
    raw_usage = data.get("usage")
    if not isinstance(raw_usage, dict):
        return {}

    usage: dict[str, object] = {}
    for key, value in raw_usage.items():
        usage[str(key)] = value
    return usage


def _usage_was_reported(data: Mapping[str, object]) -> bool:
    return isinstance(data.get("usage"), dict)


def _response_string(data: Mapping[str, object], key: str) -> str | None:
    value = data.get(key)
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _usage_token_count(usage: Mapping[str, object], key: str) -> int:
    return _int_value(usage.get(key))


def _usage_token_count_any(usage: Mapping[str, object], keys: tuple[str, ...]) -> int:
    for key in keys:
        value = _usage_token_count(usage, key)
        if value:
            return value
    return 0


def _openai_cached_input_tokens(usage: Mapping[str, object]) -> int:
    details = usage.get("prompt_tokens_details")
    if not isinstance(details, dict):
        return 0
    return _usage_token_count(details, "cached_tokens")


def _response_cost_is_known(
    *,
    route: ResolvedModelRoute,
    usage: Mapping[str, object],
    usage_reported: bool,
    response_model: str | None = None,
    service_tier: str | None = None,
) -> bool:
    if not usage_reported or not _usage_has_billable_token_counts(usage):
        return False
    if route.input_cost_per_1m_tokens is None or route.output_cost_per_1m_tokens is None:
        return False
    if not _cache_usage_is_valid(route, usage):
        return False
    if route.provider == "openai" and route.base_url is None:
        if service_tier != "default" or not response_model:
            return False
        input_tokens = _usage_token_count_any(
            usage,
            ("prompt_tokens", "input_tokens"),
        )
        requested_prices = openai_standard_token_prices(
            route.model,
            input_tokens=input_tokens,
        )
        if requested_prices is None:
            if response_model != route.model:
                return False
        elif (
            openai_standard_token_prices(
                response_model,
                input_tokens=input_tokens,
            )
            != requested_prices
        ):
            return False
    if route.provider == "anthropic":
        if not response_model:
            return False
        requested_prices = anthropic_standard_token_prices(route.model)
        response_prices = anthropic_standard_token_prices(response_model)
        if requested_prices is None:
            if response_model != route.model:
                return False
        elif response_prices != requested_prices:
            return False
        if not _anthropic_cache_creation_usage_is_accountable(usage):
            return False
        cache_creation_tokens = _usage_token_count(usage, "cache_creation_input_tokens")
        if cache_creation_tokens != 0 and _anthropic_cache_creation_cost_per_1m(route) is None:
            return False
    if route.provider == "abliteration":
        if not response_model:
            return False
        requested_prices = abliteration_standard_token_prices(route.model)
        response_prices = abliteration_standard_token_prices(response_model)
        if requested_prices is None:
            if response_model != route.model:
                return False
        elif response_prices != requested_prices:
            return False
    cached_input_tokens = _cached_input_tokens(route, usage)
    return cached_input_tokens == 0 or route.cached_input_cost_per_1m_tokens is not None


def _anthropic_cache_creation_cost_per_1m(route: ResolvedModelRoute) -> float | None:
    if route.cache_creation_input_cost_per_1m_tokens is not None:
        return route.cache_creation_input_cost_per_1m_tokens
    standard_prices = anthropic_standard_token_prices(route.model)
    if standard_prices is None:
        return None
    if (
        route.input_cost_per_1m_tokens is not None
        and route.input_cost_per_1m_tokens != standard_prices.input_per_1m
    ):
        return None
    if standard_prices.cache_creation_input_per_1m is not None:
        return standard_prices.cache_creation_input_per_1m
    return standard_prices.input_per_1m * ANTHROPIC_EPHEMERAL_CACHE_WRITE_MULTIPLIER


def _anthropic_cache_creation_usage_is_accountable(usage: Mapping[str, object]) -> bool:
    cache_creation = usage.get("cache_creation")
    if cache_creation is None:
        return True
    if not isinstance(cache_creation, Mapping):
        return False
    total_creation_tokens = _usage_token_count(usage, "cache_creation_input_tokens")
    ephemeral_5m_tokens: int | None = None
    for tier_name, raw_count in cache_creation.items():
        if not _is_nonnegative_int_value(raw_count):
            return False
        count = int(str(raw_count))
        if tier_name == "ephemeral_5m_input_tokens":
            ephemeral_5m_tokens = count
        elif count != 0:
            return False
    return (ephemeral_5m_tokens or 0) == total_creation_tokens


def _is_nonnegative_int_value(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value >= 0
    if isinstance(value, str):
        try:
            return int(value) >= 0
        except ValueError:
            return False
    return False


def _cached_input_tokens(
    route: ResolvedModelRoute,
    usage: Mapping[str, object],
) -> int:
    if route.provider == "anthropic":
        return _usage_token_count(usage, "cache_read_input_tokens")
    return _openai_cached_input_tokens(usage)


def _cache_usage_is_valid(
    route: ResolvedModelRoute,
    usage: Mapping[str, object],
) -> bool:
    if route.provider == "anthropic":
        for key in ("cache_read_input_tokens", "cache_creation_input_tokens"):
            if key in usage and not _usage_has_nonnegative_int(usage, (key,)):
                return False
        return True
    details = usage.get("prompt_tokens_details")
    if not isinstance(details, dict) or "cached_tokens" not in details:
        return True
    return _usage_has_nonnegative_int(details, ("cached_tokens",))


def _usage_has_billable_token_counts(usage: Mapping[str, object]) -> bool:
    has_input = _usage_has_nonnegative_int(usage, ("prompt_tokens", "input_tokens"))
    has_output = _usage_has_nonnegative_int(usage, ("completion_tokens", "output_tokens"))
    return has_input and has_output


def _usage_has_nonnegative_int(usage: Mapping[str, object], keys: tuple[str, ...]) -> bool:
    for key in keys:
        if key not in usage:
            continue
        return _is_nonnegative_int_value(usage[key])
    return False


def _int_value(value: object) -> int:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return 0


def _estimate_cost(route: ResolvedModelRoute, usage: Mapping[str, object]) -> float:
    input_tokens = _usage_token_count_any(
        usage,
        ("prompt_tokens", "input_tokens"),
    )
    output_tokens = _usage_token_count_any(
        usage,
        ("completion_tokens", "output_tokens"),
    )
    input_cost = route.input_cost_per_1m_tokens
    cached_input_cost = route.cached_input_cost_per_1m_tokens
    output_cost = route.output_cost_per_1m_tokens
    if route.provider == "openai" and route.base_url is None:
        standard_prices = openai_standard_token_prices(
            route.model,
            input_tokens=input_tokens,
        )
        if standard_prices is not None:
            input_cost = standard_prices.input_per_1m
            cached_input_cost = standard_prices.cached_input_per_1m
            output_cost = standard_prices.output_per_1m
    if input_cost is None or output_cost is None:
        return 0.0
    cached_input_tokens = _cached_input_tokens(route, usage)
    cache_creation_tokens = 0
    cache_creation_cost: float | None = None
    if route.provider == "anthropic":
        uncached_input_tokens = input_tokens
        cache_creation_tokens = _usage_token_count(usage, "cache_creation_input_tokens")
        cache_creation_cost = _anthropic_cache_creation_cost_per_1m(route)
    else:
        cached_input_tokens = min(cached_input_tokens, input_tokens)
        uncached_input_tokens = max(input_tokens - cached_input_tokens, 0)
    if cached_input_cost is None:
        cached_input_cost = input_cost
    input_total = uncached_input_tokens / 1_000_000 * input_cost
    input_total += cached_input_tokens / 1_000_000 * cached_input_cost
    if cache_creation_tokens > 0 and cache_creation_cost is not None:
        input_total += cache_creation_tokens / 1_000_000 * cache_creation_cost
    output_total = output_tokens / 1_000_000 * output_cost
    return float(input_total + output_total)


__all__ = [
    "MAX_RETRY_AFTER_SECONDS",
    "MODEL_TIMEOUT_PADDING_SECONDS",
    "PAID_ROUTE_TRANSIENT_HTTP_MAX_ATTEMPTS",
    "SAFE_PRE_GENERATION_RETRY_HTTP_STATUSES",
    "ChatClient",
    "ChatMessage",
    "ModelClient",
    "ModelRefusalError",
    "ModelReply",
    "ModelResponse",
    "ModelRouter",
    "ProviderChatClient",
    "RouteFailoverRecord",
    "ToolCall",
    "callable_accepts_kwarg",
    "client_supports_native_tools",
    "detect_http_refusal_reason",
    "format_anthropic_tool_choice",
    "format_anthropic_tools",
    "format_openai_tool_choice",
    "format_openai_tools",
    "parse_anthropic_tool_calls",
    "parse_openai_tool_calls",
    "route_has_paid_transport_risk",
    "strip_think_blocks",
]
