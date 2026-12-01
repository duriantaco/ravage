from __future__ import annotations

from collections.abc import Mapping, Sequence
from copy import deepcopy
from typing import Any

from ravage.agent_core.source_context import SOURCE_CONTEXT_ACTION
from ravage.model_core.client import ToolCall
from ravage.probe_suite import (
    available_probes,
    probe_is_passive,
    probe_requires_external_process,
)

_HTTP_METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"]
_FINDING_SEVERITIES = ["critical", "high", "medium", "low", "informational"]
_MAX_VALIDATE_POC_STEPS = 12
_EXECUTOR_OWNED_ACTION_FIELDS = frozenset({"source_informed"})
_GRAPH_ACTION_KINDS = frozenset(
    {"execute", "spawn", "message", "wait", "handoff", "finish", "submit_proof"}
)
_SOURCE_CONTEXT_OPERATIONS = ["list_files", "list_omissions", "search", "excerpt"]


def _common_planning_properties() -> dict[str, Any]:
    return {
        "task_id": {
            "type": "string",
            "maxLength": 256,
            "description": "Active task identifier associated with this step.",
        },
        "strategy": {
            "type": "string",
            "maxLength": 256,
            "description": "Evidence-derived vulnerability family or workflow.",
        },
        "notes": {
            "type": "string",
            "maxLength": 1000,
            "description": "Concise technical note describing what this step tests.",
        },
        "expected_signal": {
            "type": "string",
            "maxLength": 1000,
            "description": "Target observation that would advance or falsify the hypothesis.",
        },
        "fallback": {
            "type": "string",
            "maxLength": 512,
            "description": "Next material mutation if this step does not yield the expected signal.",
        },
        "rationale": {
            "type": "string",
            "maxLength": 1000,
            "description": "Brief rationale for choosing this action.",
        },
        "hypotheses": {
            "type": "array",
            "maxItems": 8,
            "items": {"type": "string", "maxLength": 512},
            "description": "Candidate hypotheses inferred from observed evidence.",
        },
        "memory_updates": {
            "type": "array",
            "maxItems": 8,
            "items": {"type": "string", "maxLength": 512},
            "description": "Short facts learned or updated working-memory notes.",
        },
    }


def _http_request_schema() -> dict[str, Any]:
    properties: dict[str, Any] = {
        "method": {
            "type": "string",
            "enum": _HTTP_METHODS,
            "description": "HTTP method (GET, HEAD, OPTIONS, POST, PUT, or PATCH).",
        },
        "url": {
            "type": "string",
            "maxLength": 2048,
            "description": "Exact same-origin URL or relative path observed on the target.",
        },
        "path": {
            "type": "string",
            "maxLength": 2048,
            "description": "Relative target path (alternative to url).",
        },
        "headers": {
            "type": "object",
            "additionalProperties": {"type": "string"},
            "description": "Optional non-auth HTTP request headers.",
        },
        "form": {
            "type": "object",
            "description": "URL-encoded form body fields (mutually exclusive with json and body).",
        },
        "json": {
            "anyOf": [
                {"type": "object"},
                {"type": "array", "items": {}},
            ],
            "description": "JSON object or array request body (mutually exclusive with form and body).",
        },
        "body": {
            "type": "string",
            "maxLength": 32768,
            "description": "Raw string request body (mutually exclusive with form and json).",
        },
        "timeout_seconds": {
            "type": "number",
            "minimum": 1,
            "maximum": 60,
            "description": "Request timeout in seconds.",
        },
        "vuln_class": {
            "type": "string",
            "maxLength": 64,
            "description": "Canonical snake_case vulnerability family when continuing a lead.",
        },
        **_common_planning_properties(),
    }
    return {
        "name": "http_request",
        "description": (
            "Send one scoped, stateful HTTP request to the target application. "
            "Provide url or path and at most one of form, json, or body."
        ),
        "parameters": {
            "type": "object",
            "properties": properties,
            "additionalProperties": False,
        },
    }


def _run_probe_schema(*, probe_names: Sequence[str] | None = None) -> dict[str, Any]:
    probe_prop: dict[str, Any] = {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "description": "Registered builtin security-check probe name to run on the scoped target.",
    }
    if probe_names:
        cleaned = sorted({str(name).strip() for name in probe_names if str(name).strip()})
        if cleaned:
            probe_prop["description"] = (
                "Registered builtin security-check probe name to run. Available: "
                + ", ".join(cleaned)
            )
    properties: dict[str, Any] = {
        "probe": probe_prop,
        "timeout_seconds": {
            "type": "number",
            "minimum": 1,
            "maximum": 120,
            "description": "Security-check execution timeout in seconds.",
        },
        **_common_planning_properties(),
    }
    return {
        "name": "run_probe",
        "description": "Run a registered builtin authorized security check on the scoped target.",
        "parameters": {
            "type": "object",
            "required": ["probe"],
            "properties": properties,
            "additionalProperties": False,
        },
    }


def _run_command_schema() -> dict[str, Any]:
    properties: dict[str, Any] = {
        "command": {
            "type": "string",
            "minLength": 1,
            "maxLength": 8192,
            "description": "Single bounded diagnostic command to run inside the authorized tool runtime.",
        },
        "timeout_seconds": {
            "type": "number",
            "minimum": 1,
            "maximum": 120,
            "description": "Command timeout in seconds.",
        },
        **_common_planning_properties(),
    }
    return {
        "name": "run_command",
        "description": (
            "Run one bounded diagnostic command in the authorized tool runtime when no builtin "
            "security check covers it."
        ),
        "parameters": {
            "type": "object",
            "required": ["command"],
            "properties": properties,
            "additionalProperties": False,
        },
    }


def _run_python_schema() -> dict[str, Any]:
    properties: dict[str, Any] = {
        "code": {
            "type": "string",
            "minLength": 1,
            "maxLength": 16384,
            "description": "Bounded Python verification snippet to run inside the authorized tool runtime.",
        },
        "timeout_seconds": {
            "type": "number",
            "minimum": 1,
            "maximum": 120,
            "description": "Execution timeout in seconds.",
        },
        **_common_planning_properties(),
    }
    return {
        "name": "run_python",
        "description": (
            "Run a bounded Python snippet in the authorized tool runtime for protocol inspection "
            "or response-parsing logic."
        ),
        "parameters": {
            "type": "object",
            "required": ["code"],
            "properties": properties,
            "additionalProperties": False,
        },
    }


def _finding_metadata_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "required": ["vuln_class", "severity", "hypothesis", "impact", "exploit_steps"],
        "properties": {
            "vuln_class": {
                "type": "string",
                "pattern": "^[a-z][a-z0-9_]{1,63}$",
                "description": "Canonical snake_case vulnerability identifier.",
            },
            "severity": {
                "type": "string",
                "enum": _FINDING_SEVERITIES,
                "description": "Finding severity level.",
            },
            "hypothesis": {
                "type": "string",
                "minLength": 1,
                "maxLength": 1000,
                "description": "Concise evidence-backed vulnerability statement.",
            },
            "impact": {
                "type": "string",
                "minLength": 1,
                "maxLength": 1000,
                "description": "Bounded security impact supported by the replay.",
            },
            "exploit_steps": {
                "type": "array",
                "minItems": 1,
                "maxItems": 12,
                "items": {"type": "string", "minLength": 1, "maxLength": 1000},
                "description": "Operator-readable reproduction steps.",
            },
        },
        "additionalProperties": False,
    }


def _validate_poc_step_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "evidence_role": {
                "type": "string",
                "enum": ["control", "exploit"],
                "description": "Role of this step in a paired differential replay.",
            },
            "method": {
                "type": "string",
                "enum": _HTTP_METHODS,
                "description": "HTTP method.",
            },
            "url": {
                "type": "string",
                "maxLength": 2048,
                "description": "Same-origin URL or path.",
            },
            "path": {
                "type": "string",
                "maxLength": 2048,
                "description": "Relative target path.",
            },
            "headers": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Optional HTTP headers.",
            },
            "form": {
                "type": "object",
                "description": "Form-encoded body fields (mutually exclusive with body).",
            },
            "body": {
                "type": "string",
                "maxLength": 32768,
                "description": "Raw string request body (mutually exclusive with form).",
            },
            "expect_status": {
                "type": "integer",
                "minimum": 100,
                "maximum": 599,
                "description": "Expected HTTP status code.",
            },
            "expect_contains": {
                "type": "string",
                "maxLength": 1000,
                "description": "Expected response substring proving the differential.",
            },
        },
        "additionalProperties": False,
    }


def _validate_poc_schema() -> dict[str, Any]:
    properties: dict[str, Any] = {
        "steps": {
            "type": "array",
            "minItems": 1,
            "maxItems": _MAX_VALIDATE_POC_STEPS,
            "items": _validate_poc_step_schema(),
            "description": (
                "Ordered HTTP replay steps (paired baseline control and verification test "
                "steps for confirmation)."
            ),
        },
        "finding": _finding_metadata_schema(),
        "timeout_seconds": {
            "type": "number",
            "minimum": 1,
            "maximum": 60,
            "description": "Per-step replay timeout in seconds.",
        },
        **_common_planning_properties(),
    }
    return {
        "name": "validate_poc",
        "description": (
            "Replay a minimal deterministic HTTP verification sequence to inspect a security "
            "boundary and optionally attach bounded finding metadata for executor-owned "
            "confirmation."
        ),
        "parameters": {
            "type": "object",
            "required": ["steps"],
            "properties": properties,
            "additionalProperties": False,
        },
    }


def _capture_flag_schema() -> dict[str, Any]:
    return {
        "name": "capture_flag",
        "description": "Submit an exact target proof string directly observed in live target output.",
        "parameters": {
            "type": "object",
            "required": ["flag"],
            "properties": {
                "flag": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 1024,
                    "description": "Exact target proof string copied from live target output.",
                },
                "evidence": {
                    "type": "string",
                    "maxLength": 1000,
                    "description": "Where the proof string appeared in target output.",
                },
                "task_id": {
                    "type": "string",
                    "maxLength": 256,
                    "description": "Active task identifier that produced the proof.",
                },
                "rationale": {
                    "type": "string",
                    "maxLength": 1000,
                    "description": "Brief rationale for proof submission.",
                },
                "memory_updates": {
                    "type": "array",
                    "maxItems": 8,
                    "items": {"type": "string", "maxLength": 512},
                },
            },
            "additionalProperties": False,
        },
    }


def _source_context_schema() -> dict[str, Any]:
    return {
        "name": SOURCE_CONTEXT_ACTION,
        "description": (
            "Bounded, read-only navigation over the immutable repository snapshot "
            "(list_files, list_omissions, search, or excerpt)."
        ),
        "parameters": {
            "type": "object",
            "required": ["operation", "args"],
            "properties": {
                "operation": {
                    "type": "string",
                    "enum": _SOURCE_CONTEXT_OPERATIONS,
                    "description": "Bounded repository inspection operation.",
                },
                "args": {
                    "type": "object",
                    "properties": {
                        "prefix": {"type": "string", "maxLength": 256},
                        "cursor": {"type": "integer", "minimum": 0},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                        "query": {"type": "string", "minLength": 1, "maxLength": 256},
                        "max_matches": {"type": "integer", "minimum": 1, "maximum": 20},
                        "path": {"type": "string", "minLength": 1, "maxLength": 1000},
                        "start_line": {"type": "integer", "minimum": 1},
                        "end_line": {"type": "integer", "minimum": 1},
                    },
                    "additionalProperties": False,
                    "description": "Flat operation-specific arguments.",
                },
                "task_id": {
                    "type": "string",
                    "maxLength": 256,
                    "description": "Active task identifier.",
                },
            },
            "additionalProperties": False,
        },
    }


def _final_schema() -> dict[str, Any]:
    return {
        "name": "final",
        "description": "Conclude the current assessment loop and summarize verified results.",
        "parameters": {
            "type": "object",
            "properties": {
                "summary": {
                    "type": "string",
                    "maxLength": 2000,
                    "description": "Concise summary of findings or why assessment branches are exhausted.",
                },
                "rationale": {
                    "type": "string",
                    "maxLength": 1000,
                    "description": "Brief rationale for concluding the run.",
                },
                "memory_updates": {
                    "type": "array",
                    "maxItems": 8,
                    "items": {"type": "string", "maxLength": 512},
                },
            },
            "additionalProperties": False,
        },
    }


CORE_TOOL_SCHEMAS: Mapping[str, dict[str, Any]] = {
    "http_request": _http_request_schema(),
    "run_probe": _run_probe_schema(),
    "run_command": _run_command_schema(),
    "run_python": _run_python_schema(),
    "validate_poc": _validate_poc_schema(),
    "capture_flag": _capture_flag_schema(),
    SOURCE_CONTEXT_ACTION: _source_context_schema(),
    "final": _final_schema(),
}


def _dynamic_probe_names(*, passive_only: bool, low_noise: bool) -> list[str]:
    names: list[str] = []
    for item in available_probes():
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        if passive_only and not probe_is_passive(name):
            continue
        if low_noise and probe_requires_external_process(name):
            continue
        names.append(name)
    return names


def build_agent_tool_schemas(
    *,
    allow_source_context: bool = False,
    flag_objective: bool = True,
    allow_external_exec: bool = True,
    passive_only: bool = False,
    low_noise: bool = False,
    probe_names: Sequence[str] | None = None,
) -> list[dict[str, Any]]:
    """Build the mode-appropriate list of bounded native tool schemas for the agent."""
    resolved_probes = (
        list(probe_names)
        if probe_names is not None
        else _dynamic_probe_names(passive_only=passive_only, low_noise=low_noise)
    )
    schemas: list[dict[str, Any]] = [
        _http_request_schema(),
        _run_probe_schema(probe_names=resolved_probes),
    ]
    if allow_external_exec and not passive_only and not low_noise:
        schemas.append(_run_command_schema())
        schemas.append(_run_python_schema())
    if not passive_only:
        schemas.append(_validate_poc_schema())
    if flag_objective and not passive_only:
        schemas.append(_capture_flag_schema())
    if allow_source_context:
        schemas.append(_source_context_schema())
    schemas.append(_final_schema())
    return schemas


GRAPH_TOOL_SCHEMAS: Mapping[str, dict[str, Any]] = {
    "execute": {
        "name": "execute",
        "description": "Run one scoped security-assessment tool action on the authorized target and record evidence.",
        "parameters": {
            "type": "object",
            "required": ["tool", "arguments", "expected_signal"],
            "properties": {
                "tool": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Tool name (e.g., http_request, run_probe, validate_poc).",
                },
                "arguments": {
                    "type": "object",
                    "description": "Tool-specific arguments object.",
                },
                "expected_signal": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 1000,
                    "description": "Expected target signal from this execution.",
                },
                "rationale": {"type": "string", "maxLength": 1000},
            },
            "additionalProperties": False,
        },
    },
    "spawn": {
        "name": "spawn",
        "description": "Spawn a specialist worker for a materially distinct objective.",
        "parameters": {
            "type": "object",
            "required": ["name", "objective"],
            "properties": {
                "name": {"type": "string", "minLength": 1, "maxLength": 128},
                "objective": {
                    "type": "object",
                    "properties": {
                        "family": {"type": "string", "maxLength": 128},
                        "instruction": {"type": "string", "maxLength": 1000},
                        "endpoint": {"type": "string", "maxLength": 2048},
                        "inputs": {"type": "array", "items": {"type": "string"}},
                        "strategy": {"type": "string", "maxLength": 256},
                        "expected_signal": {"type": "string", "maxLength": 1000},
                        "evidence_refs": {"type": "array", "items": {"type": "string"}},
                    },
                },
                "hypothesis": {"type": "object"},
                "lease_limit": {"type": "integer", "minimum": 1, "maximum": 12},
                "rationale": {"type": "string", "maxLength": 1000},
            },
            "additionalProperties": False,
        },
    },
    "message": {
        "name": "message",
        "description": "Send an evidence-bearing coordination message to another graph worker.",
        "parameters": {
            "type": "object",
            "required": ["target_id", "body"],
            "properties": {
                "target_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "message_kind": {
                    "type": "string",
                    "enum": [
                        "information",
                        "query",
                        "instruction",
                        "evidence",
                        "completion",
                        "crash",
                    ],
                },
                "body": {
                    "type": "object",
                    "description": "Structured coordination data object.",
                },
                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                "rationale": {"type": "string", "maxLength": 1000},
            },
            "additionalProperties": False,
        },
    },
    "wait": {
        "name": "wait",
        "description": "Wait while another active worker owns the needed closure.",
        "parameters": {
            "type": "object",
            "properties": {
                "timeout_seconds": {"type": "integer", "minimum": 0, "maximum": 60},
                "rationale": {"type": "string", "maxLength": 1000},
            },
            "additionalProperties": False,
        },
    },
    "handoff": {
        "name": "handoff",
        "description": "Hand off evidence and control to another graph worker.",
        "parameters": {
            "type": "object",
            "required": ["target_id", "body", "summary"],
            "properties": {
                "target_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "message_kind": {
                    "type": "string",
                    "enum": [
                        "information",
                        "query",
                        "instruction",
                        "evidence",
                        "completion",
                        "crash",
                    ],
                },
                "body": {
                    "type": "object",
                    "description": "Structured handoff data object.",
                },
                "summary": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 1000,
                    "description": "Concise summary of the handed-off work.",
                },
                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                "rationale": {"type": "string", "maxLength": 1000},
            },
            "additionalProperties": False,
        },
    },
    "finish": {
        "name": "finish",
        "description": "Finish this worker node with a concise summary and cited evidence refs.",
        "parameters": {
            "type": "object",
            "required": ["summary"],
            "properties": {
                "summary": {"type": "string", "minLength": 1, "maxLength": 2000},
                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                "rationale": {"type": "string", "maxLength": 1000},
            },
            "additionalProperties": False,
        },
    },
    "submit_proof": {
        "name": "submit_proof",
        "description": "Submit verified proof evidence references promptly.",
        "parameters": {
            "type": "object",
            "required": ["evidence_refs"],
            "properties": {
                "evidence_refs": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string"},
                },
                "summary": {"type": "string", "maxLength": 2000},
                "rationale": {"type": "string", "maxLength": 1000},
            },
            "additionalProperties": False,
        },
    },
}


def graph_worker_tool_schemas(
    *,
    flag_objective: bool = True,
    authenticated: bool = False,
    allowed_tools: Sequence[str] | None = None,
) -> list[dict[str, Any]]:
    """Build bounded native tool schemas for autonomous graph workers."""
    names = ["execute", "spawn", "message", "wait", "handoff", "finish"]
    if flag_objective:
        names.append("submit_proof")
    schemas = [deepcopy(GRAPH_TOOL_SCHEMAS[name]) for name in names]
    execute_schema = schemas[0]
    if allowed_tools is not None:
        cleaned_allowed = sorted(
            {
                str(tool).strip()
                for tool in allowed_tools
                if str(tool).strip() and (flag_objective or str(tool).strip() != "capture_flag")
            }
        )
        if cleaned_allowed:
            execute_schema["parameters"]["properties"]["tool"]["enum"] = cleaned_allowed
    elif authenticated:
        allowed = ["http_request", "capture_flag"] if flag_objective else ["http_request"]
        execute_schema["parameters"]["properties"]["tool"]["enum"] = allowed
    return schemas


def tool_call_to_action_dict(tool_call: ToolCall) -> dict[str, Any]:
    """Normalize a native ``ToolCall`` into ``{"action", "args", "rationale"}``.

    Executor-owned fields (such as ``source_informed``) are stripped so native
    tool calls obey the exact same trust boundary as text-parsed actions.
    """
    action = str(tool_call.name or "").strip()
    raw_args = tool_call.arguments if isinstance(tool_call.arguments, Mapping) else {}
    cleaned = {
        str(key): value
        for key, value in raw_args.items()
        if str(key) not in _EXECUTOR_OWNED_ACTION_FIELDS
    }
    rationale = str(cleaned.pop("rationale", "") or "").strip()
    if action == SOURCE_CONTEXT_ACTION:
        nested_args = cleaned.get("args")
        if isinstance(nested_args, Mapping):
            args_dict: dict[str, Any] = {str(k): v for k, v in nested_args.items()}
        else:
            args_dict = {
                key: value
                for key, value in cleaned.items()
                if key not in {"operation", "task_id"}
            }
        result: dict[str, Any] = {
            "action": SOURCE_CONTEXT_ACTION,
            "args": args_dict,
            "rationale": rationale,
        }
        if "operation" in cleaned:
            result["operation"] = cleaned["operation"]
        if "task_id" in cleaned:
            result["task_id"] = cleaned["task_id"]
        return result

    if isinstance(cleaned.get("args"), Mapping) and set(cleaned).issubset({"args", "action"}):
        nested = cleaned["args"]
        assert isinstance(nested, Mapping)
        cleaned = {
            str(key): value
            for key, value in nested.items()
            if str(key) not in _EXECUTOR_OWNED_ACTION_FIELDS
        }
    else:
        cleaned.pop("action", None)

    return {
        "action": action,
        "args": cleaned,
        "rationale": rationale,
    }


def tool_call_to_graph_action_dict(tool_call: ToolCall) -> dict[str, Any]:
    """Normalize a native ``ToolCall`` into a ``GraphWorkerAction`` JSON mapping."""
    name = str(tool_call.name or "").strip()
    raw_args = tool_call.arguments if isinstance(tool_call.arguments, Mapping) else {}
    if "_raw_arguments" in raw_args:
        return {
            "kind": "invalid",
            "payload": {
                "error": "tool call arguments were not a valid JSON object",
                "tool": name,
                "raw_arguments": str(raw_args["_raw_arguments"])[:2000],
            },
            "rationale": "",
        }
    cleaned = {
        str(key): value
        for key, value in raw_args.items()
        if str(key) not in _EXECUTOR_OWNED_ACTION_FIELDS
    }
    rationale = str(cleaned.pop("rationale", "") or "").strip()

    if name in _GRAPH_ACTION_KINDS:
        raw_payload = cleaned.get("payload")
        payload = (
            {str(k): v for k, v in raw_payload.items()}
            if isinstance(raw_payload, Mapping)
            else cleaned
        )
        return {
            "kind": name,
            "payload": payload,
            "rationale": rationale,
        }

    if name == "final":
        summary = str(cleaned.get("summary") or rationale or "completed").strip()
        evidence_refs = cleaned.get("evidence_refs")
        payload = {
            "summary": summary,
            "evidence_refs": list(evidence_refs) if isinstance(evidence_refs, list) else [],
        }
        return {
            "kind": "finish",
            "payload": payload,
            "rationale": rationale,
        }

    expected_signal = str(
        cleaned.pop("expected_signal", "") or cleaned.get("notes") or f"observe {name} result"
    ).strip()
    return {
        "kind": "execute",
        "payload": {
            "tool": name,
            "arguments": cleaned,
            "expected_signal": expected_signal,
        },
        "rationale": rationale,
    }


__all__ = [
    "CORE_TOOL_SCHEMAS",
    "GRAPH_TOOL_SCHEMAS",
    "build_agent_tool_schemas",
    "graph_worker_tool_schemas",
    "tool_call_to_action_dict",
    "tool_call_to_graph_action_dict",
]
