from __future__ import annotations

import inspect
import json
import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ravage.model_core.providers import (
    ResolvedModelRoute,
    abliteration_standard_token_prices,
    anthropic_standard_token_prices,
    model_route_transport_error,
    openai_standard_token_prices,
    route_is_nonbillable_local,
)

MODEL_TIMEOUT_PADDING_SECONDS = 10
_DEFAULT_TEMPERATURE_MODEL_PREFIXES = ("gpt-5", "o1", "o3", "o4")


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

    @property
    def text(self) -> str:
        """Alias for ``content`` matching provider-agnostic response callers."""
        return self.content


ModelResponse = ModelReply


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
        arguments = (
            {str(k): v for k, v in raw_input.items()}
            if isinstance(raw_input, Mapping)
            else _parse_tool_arguments(raw_input)
        )
        parsed.append(ToolCall(id=call_id, name=name, arguments=arguments))
    return tuple(parsed)


def _parse_tool_arguments(raw: object) -> dict[str, Any]:
    if isinstance(raw, Mapping):
        return {str(k): v for k, v in raw.items()}
    if raw is None:
        return {}
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        try:
            decoded = json.loads(text)
        except json.JSONDecodeError:
            return {"_raw_arguments": text}
        if isinstance(decoded, Mapping):
            return {str(k): v for k, v in decoded.items()}
        return {"_raw_arguments": decoded}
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
        max_attempts = configured_attempts
        transient_attempts = (
            configured_attempts if paid_transport_risk else max(configured_attempts, 6)
        )
        attempt = 0
        while attempt < max_attempts:
            try:
                if self.route.provider == "anthropic":
                    return self._anthropic(messages, tools=tools, tool_choice=tool_choice)
                return self._openai_compatible(messages, tools=tools, tool_choice=tool_choice)
            except (urllib.error.URLError, TimeoutError) as exc:
                last_error = exc
                max_attempts = transient_attempts
            except RuntimeError as exc:
                last_error = exc
            attempt += 1
            if attempt >= max_attempts:
                break
            time.sleep(_model_retry_delay(attempt))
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
            tool_calls=tool_calls,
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
            "system": system,
            "messages": user_messages,
            "max_tokens": self.route.max_output_tokens,
        }
        formatted_tools = format_anthropic_tools(tools) if tools else []
        if formatted_tools:
            body["tools"] = formatted_tools
            if tool_choice is not None:
                body["tool_choice"] = format_anthropic_tool_choice(tool_choice)
        # Newer Claude models reject non-default sampling controls; omit them for compatibility.
        # https://platform.claude.com/docs/en/about-claude/model-deprecations
        base_url = (self.route.base_url or "https://api.anthropic.com").rstrip("/")
        data = self._post_json(f"{base_url}/v1/messages", body, anthropic=True)
        content = _anthropic_content(data)
        tool_calls = parse_anthropic_tool_calls(data)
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
            output_tokens=_usage_token_count(usage, "output_tokens"),
            cost_usd=_estimate_cost(self.route, usage) if cost_known else 0.0,
            usage_reported=usage_reported,
            cost_known=cost_known,
            response_model=response_model,
            response_id=_response_string(data, "id"),
            system_fingerprint=_response_string(data, "system_fingerprint"),
            service_tier=_response_string(data, "service_tier"),
            tool_calls=tool_calls,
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
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"model HTTP {exc.code}: {detail[:2000]}") from exc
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


def _model_retry_delay(attempt: int) -> float:
    return float(min(8, 2 ** max(attempt - 1, 0)))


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
        if _usage_token_count(usage, "cache_creation_input_tokens") != 0:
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
        try:
            return int(str(usage[key])) >= 0
        except (TypeError, ValueError):
            return False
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
    if route.provider == "anthropic":
        uncached_input_tokens = input_tokens
    else:
        cached_input_tokens = min(cached_input_tokens, input_tokens)
        uncached_input_tokens = max(input_tokens - cached_input_tokens, 0)
    if cached_input_cost is None:
        cached_input_cost = input_cost
    input_total = uncached_input_tokens / 1_000_000 * input_cost
    input_total += cached_input_tokens / 1_000_000 * cached_input_cost
    output_total = output_tokens / 1_000_000 * output_cost
    return float(input_total + output_total)


__all__ = [
    "MODEL_TIMEOUT_PADDING_SECONDS",
    "ChatClient",
    "ChatMessage",
    "ModelClient",
    "ModelReply",
    "ModelResponse",
    "ProviderChatClient",
    "ToolCall",
    "callable_accepts_kwarg",
    "client_supports_native_tools",
    "format_anthropic_tool_choice",
    "format_anthropic_tools",
    "format_openai_tool_choice",
    "format_openai_tools",
    "parse_anthropic_tool_calls",
    "parse_openai_tool_calls",
    "route_has_paid_transport_risk",
]
