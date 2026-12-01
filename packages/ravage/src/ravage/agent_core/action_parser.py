from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

from ravage.agent_core.source_context import (
    SOURCE_CONTEXT_ACTION,
    normalize_source_context_action,
    source_context_action_error,
)
from ravage.agent_core.tool_schemas import tool_call_to_action_dict
from ravage.model_core.client import ModelReply, ToolCall

VALID_ACTIONS = {
    "http_request",
    "run_command",
    "run_python",
    "run_probe",
    "validate_poc",
    "capture_flag",
    "final",
    "invalid",
}

_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"})
_BODYLESS_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_MAX_VALIDATE_POC_STEPS = 12
_EXECUTOR_OWNED_ACTION_FIELDS = frozenset({"source_informed"})

REQUIRED_TEXT_FIELDS = {
    "run_command": "command",
    "run_python": "code",
    "run_probe": "probe",
    "capture_flag": "flag",
}

_FINDING_TEXT_FIELDS = ("vuln_class", "severity", "hypothesis", "impact")
_FINDING_SEVERITIES = {"critical", "high", "medium", "low", "informational"}
_MAX_FINDING_FIELD_CHARS = 1_000
_VULN_CLASS_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")


def parse_tool_call_action(
    tool_call: ToolCall,
    *,
    allow_source_context: bool = False,
) -> dict[str, object]:
    """Normalize a provider-native ``ToolCall`` into a validated action dictionary."""
    if isinstance(tool_call.arguments, Mapping) and "_raw_arguments" in tool_call.arguments:
        action = str(tool_call.name or "").strip()
        raw = "" if action == SOURCE_CONTEXT_ACTION else str(tool_call.arguments["_raw_arguments"])
        return invalid_action("tool call arguments were not a valid JSON object", raw=raw)
    action_dict = tool_call_to_action_dict(tool_call)
    return normalize_action(action_dict, allow_source_context=allow_source_context)


def parse_action_reply(
    reply: ModelReply | str | object,
    *,
    allow_source_context: bool = False,
) -> dict[str, object]:
    """Parse a model reply, preferring native ``tool_calls[0]`` with text JSON fallback."""
    if isinstance(reply, str):
        return parse_action(reply, allow_source_context=allow_source_context)
    raw_tool_calls = getattr(reply, "tool_calls", ())
    if isinstance(raw_tool_calls, Sequence) and not isinstance(raw_tool_calls, (str, bytes)):
        for candidate in raw_tool_calls:
            if isinstance(candidate, ToolCall):
                return parse_tool_call_action(
                    candidate,
                    allow_source_context=allow_source_context,
                )
    content = getattr(reply, "content", None)
    if content is None:
        content = getattr(reply, "text", "")
    return parse_action(str(content or ""), allow_source_context=allow_source_context)


def parse_action(text: str, *, allow_source_context: bool = False) -> dict[str, object]:
    cleaned = _strip_fence(text.strip())
    try:
        payload = json.loads(cleaned)
    except json.JSONDecodeError:
        candidates = _json_object_candidates(cleaned)
        if not candidates:
            return invalid_action(
                "model response was not JSON",
                raw=_safe_source_context_raw(
                    cleaned,
                    allow_source_context=allow_source_context,
                ),
            )
        first_error = ""
        for candidate in candidates:
            try:
                payload = json.loads(candidate)
            except json.JSONDecodeError as exc:
                first_error = first_error or str(exc)
                continue
            if not isinstance(payload, dict):
                continue
            normalized = normalize_action(payload, allow_source_context=allow_source_context)
            if normalized.get("action") != "invalid":
                return normalized
            first_error = first_error or str(normalized.get("error") or "")
        return invalid_action(
            f"embedded JSON did not parse: {first_error or 'no valid action object'}",
            raw=_safe_source_context_raw(
                cleaned,
                allow_source_context=allow_source_context,
            ),
        )
    if not isinstance(payload, dict):
        return invalid_action("model response JSON was not an object")
    return normalize_action(payload, allow_source_context=allow_source_context)


def _unpack_action_payload(action: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    unpacked: dict[str, Any] = {str(key): value for key, value in payload.items()}
    if action == SOURCE_CONTEXT_ACTION:
        if "rationale" in unpacked and not str(unpacked.get("rationale") or "").strip():
            unpacked.pop("rationale", None)
        return unpacked
    nested_args = unpacked.get("args")
    if isinstance(nested_args, Mapping):
        merged: dict[str, Any] = {}
        for key, value in nested_args.items():
            key_str = str(key)
            if key_str == "action" or key_str in _EXECUTOR_OWNED_ACTION_FIELDS:
                continue
            merged[key_str] = value
        for key, value in unpacked.items():
            if key == "args":
                continue
            if key == "rationale" and not str(value or "").strip():
                continue
            merged[key] = value
        return merged
    return unpacked


def normalize_action(
    payload: dict[str, Any], *, allow_source_context: bool = False
) -> dict[str, object]:
    action = _action_name(payload)
    raw_payload = _raw_payload(payload)
    payload = _unpack_action_payload(action, payload)
    if action == SOURCE_CONTEXT_ACTION and allow_source_context:
        payload = normalize_source_context_action(payload)
    validation_error = _validation_error(
        action,
        payload,
        allow_source_context=allow_source_context,
    )
    if validation_error:
        return invalid_action(
            validation_error,
            raw="" if action == SOURCE_CONTEXT_ACTION else raw_payload,
        )

    normalized: dict[str, object] = {
        str(key): value
        for key, value in payload.items()
        if str(key) not in _EXECUTOR_OWNED_ACTION_FIELDS
    }
    normalized["action"] = action
    if action == "http_request":
        normalized["method"] = _canonical_http_method(payload.get("method"))
    elif action == "validate_poc":
        steps = payload.get("steps")
        assert isinstance(steps, list)
        normalized["steps"] = [
            {
                **{
                    str(key): value
                    for key, value in step.items()
                    if str(key) not in _EXECUTOR_OWNED_ACTION_FIELDS
                },
                "method": _canonical_http_method(step.get("method")),
            }
            for step in steps
            if isinstance(step, dict)
        ]
    return normalized


def invalid_action(error: str, *, raw: str = "") -> dict[str, object]:
    return {"action": "invalid", "error": error, "raw": raw[:2000]}


def _safe_source_context_raw(text: str, *, allow_source_context: bool) -> str:
    if allow_source_context and SOURCE_CONTEXT_ACTION in text:
        return ""
    return text


def _action_name(payload: dict[str, Any]) -> str:
    return str(payload.get("action") or "").strip()


def _canonical_http_method(value: object) -> str:
    return str(value or "GET").strip().upper()


def _validation_error(  # noqa: PLR0911 - action contracts fail fast by branch.
    action: str,
    payload: dict[str, Any],
    *,
    allow_source_context: bool = False,
) -> str:
    if action == SOURCE_CONTEXT_ACTION:
        if not allow_source_context:
            return f"invalid action: {action}"
        return source_context_action_error(payload)
    if action not in VALID_ACTIONS:
        return f"invalid action: {action}"
    required_text_field = REQUIRED_TEXT_FIELDS.get(action)
    if required_text_field and not _has_text(payload.get(required_text_field)):
        return f"{action} requires {required_text_field}"
    if action == "http_request":
        return _http_request_validation_error(payload)
    if action == "validate_poc":
        step_error = _validate_poc_steps_validation_error(payload.get("steps"))
        if step_error:
            return step_error
        if payload.get("finding") is not None:
            return _finding_validation_error(payload.get("finding"))
    return ""


def _http_request_validation_error(payload: dict[str, Any]) -> str:  # noqa: PLR0911
    if not (_has_text(payload.get("url")) or _has_text(payload.get("path"))):
        return "http_request requires url or path"
    method = _canonical_http_method(payload.get("method"))
    if method not in _HTTP_METHODS:
        return f"http_request method is not allowed: {method}"
    if payload.get("headers") is not None and not isinstance(payload.get("headers"), dict):
        return "http_request headers must be an object"
    body_fields = [name for name in ("body", "json", "form") if payload.get(name) is not None]
    if len(body_fields) > 1:
        return "http_request accepts only one of body, json, or form"
    if method in _BODYLESS_HTTP_METHODS and body_fields:
        return f"{method} http_request cannot include a body"
    if payload.get("form") is not None and not isinstance(payload.get("form"), dict):
        return "http_request form must be an object"
    if payload.get("json") is not None and not isinstance(payload.get("json"), (dict, list)):
        return "http_request json must be an object or list"
    if payload.get("body") is not None and not isinstance(payload.get("body"), str):
        return "http_request body must be a string"
    return ""


def _validate_poc_steps_validation_error(value: object) -> str:
    if not isinstance(value, list) or not value:
        return "validate_poc requires a non-empty steps list"
    if len(value) > _MAX_VALIDATE_POC_STEPS:
        return f"validate_poc accepts at most {_MAX_VALIDATE_POC_STEPS} steps"
    for index, step in enumerate(value, start=1):
        step_error = _validate_poc_step_validation_error(step)
        if step_error:
            return f"validate_poc step {index} {step_error}"
    return ""


def _validate_poc_step_validation_error(value: object) -> str:  # noqa: C901, PLR0911
    if not isinstance(value, dict):
        return "must be an object"
    for location_field in ("url", "path"):
        location = value.get(location_field)
        if location is not None and not isinstance(location, str):
            return f"{location_field} must be a string"
    if not (_has_text(value.get("url")) or _has_text(value.get("path"))):
        return "requires url or path"

    method = _canonical_http_method(value.get("method"))
    if method not in _HTTP_METHODS:
        return f"method is not allowed: {method}"
    if value.get("headers") is not None and not isinstance(value.get("headers"), dict):
        return "headers must be an object"
    if value.get("json") is not None:
        return "does not support json; encode JSON in body and set Content-Type"

    body_fields = [name for name in ("body", "form") if value.get(name) is not None]
    if len(body_fields) > 1:
        return "accepts only one of body or form"
    if method in _BODYLESS_HTTP_METHODS and body_fields:
        return f"{method} request cannot include a body"
    if value.get("form") is not None and not isinstance(value.get("form"), dict):
        return "form must be an object"
    if value.get("body") is not None and not isinstance(value.get("body"), str):
        return "body must be a string"
    return ""


def _finding_validation_error(value: object) -> str:
    if not isinstance(value, dict):
        return "validate_poc finding must be an object"
    for field in _FINDING_TEXT_FIELDS:
        field_value = value.get(field)
        if not _has_text(field_value):
            return f"validate_poc finding requires {field}"
        if len(str(field_value)) > _MAX_FINDING_FIELD_CHARS:
            return f"validate_poc finding {field} is too long"
    severity = str(value.get("severity") or "").strip().lower()
    if severity not in _FINDING_SEVERITIES:
        return "validate_poc finding severity must be critical, high, medium, low, or informational"
    vuln_class = str(value.get("vuln_class") or "").strip()
    if not _VULN_CLASS_RE.fullmatch(vuln_class):
        return "validate_poc finding vuln_class must be a canonical snake_case identifier"
    exploit_steps = value.get("exploit_steps")
    if not isinstance(exploit_steps, list) or not exploit_steps:
        return "validate_poc finding requires non-empty exploit_steps list"
    if any(not _has_text(item) for item in exploit_steps):
        return "validate_poc finding exploit_steps must contain non-empty text"
    if any(len(str(item)) > _MAX_FINDING_FIELD_CHARS for item in exploit_steps):
        return "validate_poc finding exploit_steps item is too long"
    forbidden = sorted({"endpoint", "proof", "provenance"}.intersection(value))
    if forbidden:
        return "validate_poc finding cannot provide executor-owned fields: " + ", ".join(forbidden)
    return ""


def _has_text(value: object) -> bool:
    return bool(str(value or "").strip())


def _raw_payload(payload: dict[str, Any]) -> str:
    return json.dumps(payload, default=str)


def _strip_fence(text: str) -> str:
    if not text.startswith("```"):
        return text
    text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
    return re.sub(r"\s*```$", "", text)


def _json_object_candidates(text: str) -> list[str]:
    candidates: list[str] = []
    depth = 0
    start: int | None = None
    in_string = False
    escaped = False
    for index, char in enumerate(text):
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
            continue
        if char == "{":
            if depth == 0:
                start = index
            depth += 1
            continue
        if char != "}" or depth == 0:
            continue
        depth -= 1
        if depth == 0 and start is not None:
            candidates.append(text[start : index + 1])
            start = None
    return candidates
