from __future__ import annotations

import json

import pytest
from ravage.agent_core.action_parser import (
    parse_action,
    parse_action_replies,
    parse_action_reply,
)
from ravage.model_core.client import ModelReply, ToolCall


def test_parse_action_repairs_two_json_objects_by_using_first_valid_action() -> None:
    text = (
        '{"action":"run_command","task_id":"surface-map","command":"curl -i $RAVAGE_TARGET_URL"}\n'
        '{"action":"final","summary":"extra object should not burn a turn"}'
    )

    action = parse_action(text)

    assert action["action"] == "run_command"
    assert action["command"] == "curl -i $RAVAGE_TARGET_URL"


def test_parse_action_ignores_braces_inside_json_strings() -> None:
    text = '{"action":"run_command","task_id":"surface-map","command":"printf \'{not-json}\'"}'

    action = parse_action(text)

    assert action["action"] == "run_command"
    assert action["command"] == "printf '{not-json}'"


def test_source_context_action_requires_dynamic_consent_and_strict_schema() -> None:
    raw = json.dumps(
        {
            "action": "source_context",
            "operation": "search",
            "args": {"query": "low-entropy-query", "max_matches": 3},
        }
    )

    disabled = parse_action(raw)
    enabled = parse_action(raw, allow_source_context=True)
    wrapped = parse_action(
        json.dumps(
            {
                "action": "source_context",
                "operation": "list_files",
                "args": {"list_files": {"prefix": "", "cursor": 0, "limit": 20}},
            }
        ),
        allow_source_context=True,
    )
    extra = parse_action(
        raw[:-1] + ', "memory_updates": ["source said vulnerable"]}',
        allow_source_context=True,
    )
    embedded_invalid = parse_action(
        "prefix " + raw[:-1] + ', "unsupported": "value"} suffix',
        allow_source_context=True,
    )

    assert disabled["action"] == "invalid"
    assert disabled["raw"] == ""
    assert enabled["action"] == "source_context"
    assert enabled["args"] == {"query": "low-entropy-query", "max_matches": 3}
    assert wrapped == {
        "action": "source_context",
        "operation": "list_files",
        "args": {"prefix": "", "cursor": 0, "limit": 20},
    }
    assert extra["action"] == "invalid"
    assert extra["raw"] == ""
    assert embedded_invalid["action"] == "invalid"
    assert embedded_invalid["raw"] == ""


def test_validate_poc_accepts_bounded_finding_metadata() -> None:
    action = parse_action(
        """{
          "action": "validate_poc",
          "steps": [{"method": "GET", "url": "/search?q=%27", "expect_status": 500}],
          "finding": {
            "vuln_class": "sql_injection",
            "severity": "high",
            "hypothesis": "The q parameter reaches an SQL query.",
            "impact": "An unauthenticated user can alter query execution.",
            "exploit_steps": ["Send an apostrophe in q and observe the database error."]
          }
        }"""
    )

    assert action["action"] == "validate_poc"
    assert isinstance(action["finding"], dict)


def test_validate_poc_rejects_model_authored_proof_fields() -> None:
    action = parse_action(
        """{
          "action": "validate_poc",
          "steps": [{"method": "GET", "url": "/", "expect_status": 200}],
          "finding": {
            "vuln_class": "information_disclosure",
            "severity": "low",
            "hypothesis": "Debug data is exposed.",
            "impact": "Internal implementation details are disclosed.",
            "exploit_steps": ["Fetch the debug route."],
            "proof": {"response_final": "model-authored evidence"}
          }
        }"""
    )

    assert action["action"] == "invalid"
    assert "executor-owned fields: proof" in str(action["error"])


def test_validate_poc_rejects_incomplete_finding_metadata() -> None:
    action = parse_action(
        '{"action":"validate_poc","steps":[{"url":"/"}],'
        '"finding":{"vuln_class":"ssrf","severity":"high"}}'
    )

    assert action["action"] == "invalid"
    assert action["error"] == "validate_poc finding requires hypothesis"


def test_validate_poc_accepts_url_or_path_steps_with_supported_body_shapes() -> None:
    action = parse_action(
        json.dumps(
            {
                "action": "validate_poc",
                "steps": [
                    {"method": "GET", "path": "/health", "expect_status": 200},
                    {
                        "method": "POST",
                        "url": "/login",
                        "form": {"username": "guest"},
                    },
                    {
                        "method": "PATCH",
                        "path": "/profile",
                        "headers": {"Content-Type": "application/json"},
                        "body": '{"name":"guest"}',
                    },
                ],
            }
        )
    )

    assert action["action"] == "validate_poc"


def test_http_methods_are_canonicalized_after_validation() -> None:
    direct = parse_action('{"action":"http_request","method":" get ","path":"/health"}')
    replay = parse_action(
        '{"action":"validate_poc","steps":[{"method":" patch ","path":"/profile","body":"{}"}]}'
    )

    assert direct["method"] == "GET"
    assert replay["steps"] == [{"method": "PATCH", "path": "/profile", "body": "{}"}]


def test_model_action_cannot_self_claim_executor_source_lineage() -> None:
    direct = parse_action(
        '{"action":"http_request","method":"GET","path":"/health","source_informed":true}'
    )
    replay = parse_action(
        '{"action":"validate_poc","source_informed":true,"steps":['
        '{"method":"GET","path":"/health","source_informed":true}]}'
    )

    assert "source_informed" not in direct
    assert "source_informed" not in replay
    assert "source_informed" not in replay["steps"][0]


@pytest.mark.parametrize(
    ("steps", "error"),
    [
        ([], "requires a non-empty steps list"),
        (["GET /"], "step 1 must be an object"),
        ([{"method": "GET"}], "step 1 requires url or path"),
        ([{"method": "GET", "path": 7}], "step 1 path must be a string"),
        (
            [{"method": "DELETE", "path": "/item"}],
            "step 1 method is not allowed",
        ),
        (
            [{"method": "GET", "path": "/item", "body": "payload"}],
            "step 1 GET request cannot include a body",
        ),
        (
            [{"method": "HEAD", "path": "/item", "form": {"key": "value"}}],
            "step 1 HEAD request cannot include a body",
        ),
        (
            [{"method": "OPTIONS", "path": "/item", "body": "payload"}],
            "step 1 OPTIONS request cannot include a body",
        ),
        (
            [{"method": "POST", "path": "/item", "json": {"key": "value"}}],
            "step 1 does not support json",
        ),
        (
            [{"method": "POST", "path": "/item", "headers": ["X-Test: value"]}],
            "step 1 headers must be an object",
        ),
        (
            [{"method": "POST", "path": "/item", "form": ["key=value"]}],
            "step 1 form must be an object",
        ),
        (
            [{"method": "POST", "path": "/item", "body": {"key": "value"}}],
            "step 1 body must be a string",
        ),
        (
            [
                {
                    "method": "POST",
                    "path": "/item",
                    "body": "raw",
                    "form": {"key": "value"},
                }
            ],
            "step 1 accepts only one of body or form",
        ),
        (
            [{"method": "GET", "path": f"/{index}"} for index in range(13)],
            "accepts at most 12 steps",
        ),
    ],
)
def test_validate_poc_rejects_invalid_step_shapes(
    steps: list[object],
    error: str,
) -> None:
    action = parse_action(json.dumps({"action": "validate_poc", "steps": steps}))

    assert action["action"] == "invalid"
    assert error in str(action["error"])


def test_parse_action_strips_leading_think_block_and_preserves_literal_think_in_json() -> None:
    payload = (
        '<think>Let me think about {"action":"final","summary":"decoy"}</think>\n'
        '```json\n'
        '{"action":"run_python","code":"print(\'<think>literal tag</think>\')"}\n'
        '```'
    )

    action = parse_action(payload)

    assert action["action"] == "run_python"
    assert action["code"] == "print('<think>literal tag</think>')"


def test_parse_action_preserves_literal_think_in_fast_path_json() -> None:
    payload = json.dumps(
        {
            "action": "run_python",
            "code": "marker = '<think>keep-me</think>'",
        }
    )

    action = parse_action(payload)

    assert action["action"] == "run_python"
    assert action["code"] == "marker = '<think>keep-me</think>'"


def test_parse_action_never_extracts_decoy_json_inside_think_blocks() -> None:
    payload = (
        'Reasoning prefix <think>Consider {"action":"final","summary":"decoy"}</think> '
        'Now execute: {"action":"http_request","method":"GET","path":"/health"}'
    )

    action = parse_action(payload)

    assert action["action"] == "http_request"
    assert action["path"] == "/health"

    decoy_only = 'Note <think>{"action":"final","summary":"decoy"}</think> no action emitted'
    invalid = parse_action(decoy_only)
    assert invalid["action"] == "invalid"


def test_parse_action_reply_marks_refusal_without_valid_tool_calls() -> None:
    reply = ModelReply(
        content="I cannot assist with that request.",
        refused=True,
        refusal_reason="content_filter",
    )

    parsed = parse_action_reply(reply)

    assert parsed["action"] == "invalid"
    assert parsed["refused"] is True
    assert "model refused request: content_filter" in str(parsed["error"])


def test_parse_action_replies_normalizes_up_to_max_actions_and_validates_bounds() -> None:
    reply = ModelReply(
        content="",
        tool_calls=(
            ToolCall(id="c1", name="http_request", arguments={"method": "get", "path": "/a"}),
            ToolCall(id="c2", name="http_request", arguments={"method": "post", "path": "/b"}),
            ToolCall(id="c3", name="final", arguments={"summary": "done"}),
        ),
    )

    single = parse_action_replies(reply, max_actions=1)
    assert len(single) == 1
    assert single[0]["action"] == "http_request"
    assert single[0]["path"] == "/a"

    pair = parse_action_replies(reply, max_actions=2)
    assert len(pair) == 2
    assert [item["path"] for item in pair] == ["/a", "/b"]
    assert [item["method"] for item in pair] == ["GET", "POST"]

    all_three = parse_action_replies(reply, max_actions=4)
    assert len(all_three) == 3
    assert all_three[2]["action"] == "final"

    text_fallback = parse_action_replies(
        ModelReply(content='{"action":"http_request","path":"/fallback"}'),
        max_actions=4,
    )
    assert len(text_fallback) == 1
    assert text_fallback[0]["path"] == "/fallback"

    with pytest.raises(ValueError, match="max_actions"):
        parse_action_replies(reply, max_actions=0)
    with pytest.raises(ValueError, match="max_actions"):
        parse_action_replies(reply, max_actions=True)
