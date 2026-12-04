from __future__ import annotations

import json
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from uuid import uuid4

import pytest

from ravage.agent_core.action_executor import execute_action
from ravage.agent_core.action_parser import (
    parse_action,
    parse_action_reply,
    parse_tool_call_action,
)
from ravage.agent_core.agent_state import AgentState
from ravage.agent_core.live_events import MASK, describe_action
from ravage.agent_core.tool_schemas import (
    CORE_TOOL_SCHEMAS,
    MAX_OAST_POLL_TIMEOUT_SECONDS,
    OAST_CALLBACK_ACTION,
    build_agent_tool_schemas,
    oast_callback_tool_schema,
    tool_call_to_action_dict,
)
from ravage.auth.redaction import AuthArtifactRedactor
from ravage.auth.secrets import SecretValue
from ravage.model_core.client import ModelReply, ToolCall
from ravage.oast import (
    ExternalOastConfig,
    HttpPollingOastProvider,
    OastCallbackHit,
    OastSession,
)
from ravage.run_data.audit import AuditStore
from ravage.run_data.workspace import AgentWorkspace
from ravage.runtime import NoProcessToolRuntime
from ravage.traffic.policy import TrafficPolicyConfig, TrafficPolicyController


class _RealRedactorAuth:
    """Auth test double backed by the real AuthArtifactRedactor."""

    identity = "analyst"

    def __init__(self, secret: str) -> None:
        self._redactor = AuthArtifactRedactor([SecretValue(secret)])
        self.redact_calls = 0

    def assert_traffic_policy(self, _policy: object) -> None:
        return None

    def redact_text(self, text: str) -> str:
        return self._redactor.redact_text(text)

    def redact(self, value: object) -> object:
        self.redact_calls += 1
        return self._redactor.redact(value)


def _audit_payloads(audit: AuditStore, engagement_id: object, action: str) -> list[dict[str, object]]:
    rows = audit._conn.execute(  # noqa: SLF001
        "SELECT payload_json FROM audit_log WHERE engagement_id = ? AND action = ?",
        (str(engagement_id), action),
    ).fetchall()
    return [json.loads(str(row[0])) for row in rows]


def _workspace_events(workspace: AgentWorkspace, kind: str) -> list[dict[str, object]]:
    lines = workspace.events_path.read_text().splitlines()
    return [
        event["payload"]
        for line in lines
        if (event := json.loads(line)).get("kind") == kind
    ]


# ---------------------------------------------------------------------------
# 1. tool_schemas.py contract & backward compatibility
# ---------------------------------------------------------------------------


def test_oast_tool_schema_gating_contract_and_neutral_wording() -> None:
    assert OAST_CALLBACK_ACTION not in CORE_TOOL_SCHEMAS

    default_names = [schema["name"] for schema in build_agent_tool_schemas()]
    assert OAST_CALLBACK_ACTION not in default_names
    assert default_names == [
        "http_request",
        "run_probe",
        "run_command",
        "run_python",
        "validate_poc",
        "capture_flag",
        "final",
    ]

    enabled_schemas = build_agent_tool_schemas(allow_oast=True)
    enabled_names = [schema["name"] for schema in enabled_schemas]
    assert OAST_CALLBACK_ACTION in enabled_names
    assert enabled_names == [
        "http_request",
        "run_probe",
        "run_command",
        "run_python",
        "validate_poc",
        "capture_flag",
        "oast_callback",
        "final",
    ]

    # Passive-only mode suppresses active OAST callbacks even when allow_oast=True.
    passive_names = [schema["name"] for schema in build_agent_tool_schemas(allow_oast=True, passive_only=True)]
    assert OAST_CALLBACK_ACTION not in passive_names

    schema = next(item for item in enabled_schemas if item["name"] == OAST_CALLBACK_ACTION)
    assert schema == oast_callback_tool_schema()
    params = schema["parameters"]
    assert params["required"] == ["operation"]
    assert params["additionalProperties"] is False
    props = params["properties"]
    assert props["operation"]["enum"] == ["allocate", "poll"]
    assert props["protocol"]["enum"] == ["http", "dns"]
    assert props["timeout_seconds"]["minimum"] == 0
    assert props["timeout_seconds"]["maximum"] == MAX_OAST_POLL_TIMEOUT_SECONDS

    # Neutral AppSec wording check across all schema descriptions.
    descriptions: list[str] = []

    def _collect(node: object) -> None:
        if isinstance(node, dict):
            desc = node.get("description")
            if isinstance(desc, str):
                descriptions.append(desc)
            for value in node.values():
                _collect(value)
        elif isinstance(node, list):
            for item in node:
                _collect(item)

    _collect(schema)
    disallowed = ("exploit", "attack", "pwn", "hack", "payload", "proof-of-concept")
    for text in descriptions:
        lowered = text.lower()
        for word in disallowed:
            assert word not in lowered, f"unexpected {word!r} in description {text!r}"

    # Native ToolCall normalization strips executor-owned fields.
    call = ToolCall(
        id="c_oast",
        name=OAST_CALLBACK_ACTION,
        arguments={
            "operation": "allocate",
            "protocol": "dns",
            "label": "blind-check",
            "rationale": "mint callback",
            "source_informed": True,
        },
    )
    assert tool_call_to_action_dict(call) == {
        "action": "oast_callback",
        "args": {"operation": "allocate", "protocol": "dns", "label": "blind-check"},
        "rationale": "mint callback",
    }


# ---------------------------------------------------------------------------
# 2. action_parser.py gating & validation
# ---------------------------------------------------------------------------


def test_action_parser_gates_and_validates_oast_callback() -> None:
    allocate_json = json.dumps(
        {
            "action": "oast_callback",
            "operation": "ALLOCATE",
            "protocol": "DNS",
            "label": "ssrf-check",
            "purpose": "verify async webhook",
        }
    )
    # Disabled by default -> rejected across text, native tool call, and reply parsers.
    blocked_text = parse_action(allocate_json, allow_oast=False)
    assert blocked_text["action"] == "invalid"
    assert "oast_callback" in str(blocked_text["error"])

    native_alloc = ToolCall(
        id="tc_1",
        name="oast_callback",
        arguments={"operation": "allocate", "label": "xxe"},
    )
    assert parse_tool_call_action(native_alloc, allow_oast=False)["action"] == "invalid"
    assert (
        parse_action_reply(ModelReply(content="", tool_calls=(native_alloc,)), allow_oast=False)[
            "action"
        ]
        == "invalid"
    )

    # Enabled -> normalized allocate and poll actions.
    parsed_alloc = parse_action(allocate_json, allow_oast=True)
    assert parsed_alloc["action"] == "oast_callback"
    assert parsed_alloc["operation"] == "allocate"
    assert parsed_alloc["protocol"] == "dns"
    assert parsed_alloc["label"] == "ssrf-check"
    assert parsed_alloc["purpose"] == "verify async webhook"

    parsed_native = parse_tool_call_action(native_alloc, allow_oast=True)
    assert parsed_native == {
        "action": "oast_callback",
        "operation": "allocate",
        "protocol": "http",
        "label": "xxe",
    }

    parsed_poll = parse_action(
        json.dumps(
            {
                "action": "oast_callback",
                "operation": "poll",
                "token": "0123456789abcdef01234567",
                "timeout_seconds": 99.5,
            }
        ),
        allow_oast=True,
    )
    assert parsed_poll["action"] == "oast_callback"
    assert parsed_poll["operation"] == "poll"
    assert parsed_poll["token"] == "0123456789abcdef01234567"
    assert parsed_poll["timeout_seconds"] == MAX_OAST_POLL_TIMEOUT_SECONDS

    parsed_all = parse_action(
        json.dumps({"action": "oast_callback", "operation": "poll", "all_tokens": True}),
        allow_oast=True,
    )
    assert parsed_all["action"] == "oast_callback"
    assert parsed_all["operation"] == "poll"
    assert parsed_all["all_tokens"] is True
    assert parsed_all["timeout_seconds"] == 0.0


@pytest.mark.parametrize(
    "payload",
    [
        {"action": "oast_callback"},
        {"action": "oast_callback", "operation": "delete"},
        {"action": "oast_callback", "operation": 123},
        {"action": "oast_callback", "operation": "allocate", "protocol": "ftp"},
        {"action": "oast_callback", "operation": "allocate", "label": "a" * 65},
        {"action": "oast_callback", "operation": "allocate", "label": "../escape"},
        {"action": "oast_callback", "operation": "allocate", "label": "line1\nline2"},
        {"action": "oast_callback", "operation": "allocate", "purpose": "p" * 257},
        {"action": "oast_callback", "operation": "allocate", "token": "0123456789abcdef"},
        {"action": "oast_callback", "operation": "allocate", "unexpected": "x"},
        {"action": "oast_callback", "operation": "poll"},
        {"action": "oast_callback", "operation": "poll", "token": ""},
        {"action": "oast_callback", "operation": "poll", "token": "short"},
        {"action": "oast_callback", "operation": "poll", "token": "bad token with spaces"},
        {
            "action": "oast_callback",
            "operation": "poll",
            "token": "0123456789abcdef",
            "all_tokens": True,
        },
        {
            "action": "oast_callback",
            "operation": "poll",
            "token": "0123456789abcdef",
            "timeout_seconds": -1,
        },
        {
            "action": "oast_callback",
            "operation": "poll",
            "token": "0123456789abcdef",
            "timeout_seconds": True,
        },
        {
            "action": "oast_callback",
            "operation": "poll",
            "token": "0123456789abcdef",
            "protocol": "http",
        },
        {"action": "oast_callback", "operation": "poll", "all_tokens": "yes"},
    ],
)
def test_action_parser_rejects_malformed_oast_actions(payload: dict[str, object]) -> None:
    parsed = parse_action(json.dumps(payload), allow_oast=True)
    assert parsed["action"] == "invalid"
    assert str(parsed["error"])


# ---------------------------------------------------------------------------
# 3. live_events.py describe_action masking
# ---------------------------------------------------------------------------


def test_describe_action_masks_oast_token_and_sensitive_metadata() -> None:
    alloc_desc = describe_action(
        {
            "action": "oast_callback",
            "operation": "allocate",
            "protocol": "dns",
            "label": "token=supersecret123",
            "purpose": "verify callback with password=hiddenpass",
        }
    )
    assert alloc_desc["summary"] == "OAST allocate"
    assert "supersecret123" not in json.dumps(alloc_desc)
    assert "hiddenpass" not in json.dumps(alloc_desc)
    assert alloc_desc["params"]["protocol"] == "dns"

    raw_token = "0123456789abcdef01234567"
    poll_desc = describe_action(
        {
            "action": "oast_callback",
            "operation": "poll",
            "token": raw_token,
            "timeout_seconds": 3.0,
        }
    )
    assert poll_desc["summary"] == "OAST poll"
    assert raw_token not in json.dumps(poll_desc)
    assert poll_desc["params"]["token"] == MASK
    assert poll_desc["params"]["timeout_seconds"] == 3.0

    poll_all_desc = describe_action(
        {"action": "oast_callback", "operation": "poll", "all_tokens": True}
    )
    assert poll_all_desc["summary"] == "OAST poll"
    assert poll_all_desc["detail"] == "all tokens"
    assert poll_all_desc["params"]["all_tokens"] is True


# ---------------------------------------------------------------------------
# 4. action_executor.py gating, durability, and real OastSession wiring
# ---------------------------------------------------------------------------


def test_execute_action_oast_unavailable_fails_closed_with_paired_event(tmp_path: Path) -> None:
    workspace = AgentWorkspace.open(tmp_path / "ws")
    audit = AuditStore(tmp_path / "audit.db")
    engagement_id = uuid4()
    try:
        result = execute_action(
            {"action": "oast_callback", "operation": "allocate", "protocol": "http"},
            target_url="http://127.0.0.1:8080/",
            runtime=NoProcessToolRuntime(),
            state=AgentState(),
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            repeat_count=1,
            max_observation_chars=4_000,
            max_transcript_chars=20_000,
            action_id="act-oast-missing",
            oast_client=None,
        )
        audit_events = _audit_payloads(audit, engagement_id, "tool_oast_callback")
    finally:
        audit.close()

    assert result.ok is False
    assert result.outcome == "blocked"
    obs = json.loads(result.observation)
    assert obs["error"] == "oast_unavailable"
    assert obs["action_id"] == "act-oast-missing"

    ws_events = _workspace_events(workspace, "tool_oast_callback")
    assert len(ws_events) == 1
    assert len(audit_events) == 1
    for payload in (ws_events[0], audit_events[0]):
        assert payload["ok"] is False
        assert payload["outcome"] == "blocked"
        assert payload["error"] == "oast_unavailable"
        assert payload["action_id"] == "act-oast-missing"
        assert payload["observation_id"]


def test_execute_action_oast_blocked_when_no_destructive_actions(tmp_path: Path) -> None:
    controller = TrafficPolicyController.open(
        tmp_path / "traffic.json",
        target_url="http://127.0.0.1:8080/",
        config=TrafficPolicyConfig(no_destructive_actions=True),
    )

    class _MustNotBeCalledOast:
        def new_callback(self, *, label: str = "") -> tuple[str, str]:
            pytest.fail(f"OAST client must not be invoked when no_destructive_actions=True ({label})")

    workspace = AgentWorkspace.open(tmp_path / "ws")
    audit = AuditStore(tmp_path / "audit.db")
    engagement_id = uuid4()
    try:
        result = execute_action(
            {"action": "oast_callback", "operation": "allocate", "label": "ssrf"},
            target_url="http://127.0.0.1:8080/",
            runtime=NoProcessToolRuntime(),
            state=AgentState(),
            workspace=workspace,
            audit=audit,
            engagement_id=engagement_id,
            repeat_count=1,
            max_observation_chars=4_000,
            max_transcript_chars=20_000,
            action_id="act-oast-policy-block",
            traffic_policy=controller,
            oast_client=_MustNotBeCalledOast(),
        )
        audit_blocks = _audit_payloads(audit, engagement_id, "traffic_policy_blocked")
    finally:
        audit.close()

    assert result.ok is False
    assert result.outcome == "blocked"
    assert controller.snapshot().blocked_count == 1
    ws_blocks = _workspace_events(workspace, "traffic_policy_blocked")
    assert len(ws_blocks) == 1
    assert len(audit_blocks) == 1
    for payload in (ws_blocks[0], audit_blocks[0]):
        assert payload["action_id"] == "act-oast-policy-block"
        assert payload["lane"] == "oast_callback"


def test_execute_action_oast_allocate_and_poll_with_real_oast_session(tmp_path: Path) -> None:
    workspace = AgentWorkspace.open(tmp_path / "ws")
    audit = AuditStore(tmp_path / "audit.db")
    engagement_id = uuid4()
    state = AgentState()
    state.surface["auth_epoch"] = 2

    with OastSession(
        start_local_server=False,
        base_url="https://oast.example.test/cb",
    ) as oast:
        try:
            # 1) Allocate DNS callback token.
            alloc_res = execute_action(
                {
                    "action": "oast_callback",
                    "operation": "allocate",
                    "protocol": "dns",
                    "label": "blind-ssrf",
                    "purpose": "test webhook fetcher",
                },
                target_url="http://127.0.0.1:8080/",
                runtime=NoProcessToolRuntime(),
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                repeat_count=1,
                max_observation_chars=4_000,
                max_transcript_chars=20_000,
                action_id="act-alloc-1",
                oast_client=oast,
            )
            assert alloc_res.ok is True
            assert alloc_res.outcome == "observed"
            alloc_obs = json.loads(alloc_res.observation)
            token = str(alloc_obs["token"])
            assert len(token) >= 12
            assert alloc_obs["callback_url"] == f"https://oast.example.test/cb/{token}/blind-ssrf"
            assert alloc_obs["callback_domain"] == f"{token}.oast.example.test"
            assert alloc_obs["protocol"] == "dns"
            assert alloc_obs["operation"] == "allocate"
            assert state.last_observation["source_kind"] == "tool_oast_callback"
            assert state.last_observation["observation_id"] == alloc_obs["observation_id"]

            # 2) Poll with 0 hits -> outcome="observed", no oast_callback_observed events.
            empty_poll = execute_action(
                {
                    "action": "oast_callback",
                    "operation": "poll",
                    "token": token,
                    "timeout_seconds": 0.0,
                },
                target_url="http://127.0.0.1:8080/",
                runtime=NoProcessToolRuntime(),
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                repeat_count=1,
                max_observation_chars=4_000,
                max_transcript_chars=20_000,
                action_id="act-poll-empty",
                oast_client=oast,
            )
            assert empty_poll.ok is True
            assert empty_poll.outcome == "observed"
            empty_obs = json.loads(empty_poll.observation)
            assert empty_obs["hit_count"] == 0
            assert empty_obs["hits"] == []

            # 3) Deliver a verified hit asynchronously while poll waits with bounded timeout.
            def _deliver() -> None:
                time.sleep(0.03)
                oast.record_hit(
                    OastCallbackHit(
                        token=token,
                        label="blind-ssrf",
                        protocol="http",
                        method="POST",
                        path=f"/cb/{token}/blind-ssrf",
                        query="step=1",
                        remote_addr="203.0.113.42",
                        headers={
                            "User-Agent": "target-fetcher/1.0",
                            "Authorization": "Bearer leaked_header_secret",
                        },
                        body_snippet="callback-confirmed",
                        received_at="2026-12-03T10:00:00Z",
                        source="local_http",
                        hit_id="hit-101",
                    )
                )

            worker = threading.Thread(target=_deliver, daemon=True)
            worker.start()
            hit_poll = execute_action(
                {
                    "action": "oast_callback",
                    "operation": "poll",
                    "token": token,
                    "timeout_seconds": 1.5,
                },
                target_url="http://127.0.0.1:8080/",
                runtime=NoProcessToolRuntime(),
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                repeat_count=1,
                max_observation_chars=4_000,
                max_transcript_chars=20_000,
                action_id="act-poll-hit",
                oast_client=oast,
            )
            worker.join(timeout=2.0)

            assert hit_poll.ok is True
            assert hit_poll.outcome == "confirmed_signal"
            hit_obs = json.loads(hit_poll.observation)
            assert hit_obs["hit_count"] == 1
            assert hit_obs["outcome"] == "confirmed_signal"
            assert "leaked_header_secret" not in hit_poll.observation

            audit_tool_events = _audit_payloads(audit, engagement_id, "tool_oast_callback")
            audit_hit_events = _audit_payloads(audit, engagement_id, "oast_callback_observed")
        finally:
            audit.close()

    ws_tool_events = _workspace_events(workspace, "tool_oast_callback")
    ws_hit_events = _workspace_events(workspace, "oast_callback_observed")
    assert len(ws_tool_events) == 3
    assert len(audit_tool_events) == 3
    assert len(ws_hit_events) == 1
    assert len(audit_hit_events) == 1

    # Verify durable allocate event fields.
    for alloc_event in (ws_tool_events[0], audit_tool_events[0]):
        assert alloc_event["action_id"] == "act-alloc-1"
        assert alloc_event["observation_id"]
        assert alloc_event["operation"] == "allocate"
        assert alloc_event["token"] == token
        assert alloc_event["callback_url"] == f"https://oast.example.test/cb/{token}/blind-ssrf"
        assert alloc_event["protocol"] == "dns"
        assert alloc_event["auth_epoch"] == 2

    # Verify durable oast_callback_observed hit fields.
    for hit_event in (ws_hit_events[0], audit_hit_events[0]):
        assert hit_event["action_id"] == "act-poll-hit"
        assert hit_event["observation_id"] == hit_obs["observation_id"]
        assert hit_event["token"] == token
        assert hit_event["protocol"] == "http"
        assert hit_event["remote_address"] == "203.0.113.42"
        assert hit_event["received_at"] == "2026-12-03T10:00:00Z"
        assert hit_event["body_snippet"] == "callback-confirmed"
        assert "leaked_header_secret" not in json.dumps(hit_event)


def test_execute_action_oast_external_provider_all_tokens_and_auth_redaction(
    tmp_path: Path,
) -> None:
    secret_marker = "corp_tenant_secret_9911"
    auth = _RealRedactorAuth(secret_marker)
    responses: list[tuple[int, bytes]] = []

    def fake_fetch(_url: str, _headers: Mapping[str, str], _timeout: float) -> tuple[int, bytes]:
        if responses:
            return responses.pop(0)
        return 200, b'{"hits": []}'

    provider = HttpPollingOastProvider(
        ExternalOastConfig(
            base_url="https://oast.example.test/c",
            poll_url="https://oast.example.test/api/poll",
            allow_subdomain_tokens=True,
        ),
        fetch_fn=fake_fetch,
    )

    workspace = AgentWorkspace.open(tmp_path / "ws")
    audit = AuditStore(tmp_path / "audit.db")
    engagement_id = uuid4()
    state = AgentState()

    with OastSession(external_provider=provider) as oast:
        try:
            alloc_res = execute_action(
                {
                    "action": "oast_callback",
                    "operation": "allocate",
                    "protocol": "http",
                    "label": f"probe-{secret_marker}",
                    "purpose": f"check {secret_marker}",
                },
                target_url="http://127.0.0.1:8080/",
                runtime=NoProcessToolRuntime(),
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                repeat_count=1,
                max_observation_chars=4_000,
                max_transcript_chars=20_000,
                action_id="act-auth-alloc",
                authentication=auth,  # type: ignore[arg-type]
                oast_client=oast,
            )
            assert alloc_res.ok is True
            alloc_obs = json.loads(alloc_res.observation)
            token = str(alloc_obs["token"])
            # Non-secret OAST correlation token survives real AuthArtifactRedactor,
            # while the configured auth secret is redacted everywhere!
            assert token != "[REDACTED]"
            assert len(token) >= 12
            assert secret_marker not in alloc_res.observation
            assert alloc_obs["session_mode"] == "identity:analyst"

            responses.append(
                (
                    200,
                    json.dumps(
                        {
                            "hits": [
                                {
                                    "id": "ext-hit-1",
                                    "protocol": "dns",
                                    "method": "QUERY",
                                    "path": f"/c/{token}/{secret_marker}",
                                    "remote_addr": "198.51.100.25",
                                    "received_at": "2026-12-03T10:05:00Z",
                                    "body": f"exfil {secret_marker}",
                                }
                            ]
                        }
                    ).encode("utf-8"),
                )
            )
            poll_res = execute_action(
                {
                    "action": "oast_callback",
                    "operation": "poll",
                    "all_tokens": True,
                    "timeout_seconds": 0.0,
                },
                target_url="http://127.0.0.1:8080/",
                runtime=NoProcessToolRuntime(),
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                repeat_count=1,
                max_observation_chars=4_000,
                max_transcript_chars=20_000,
                action_id="act-auth-poll",
                authentication=auth,  # type: ignore[arg-type]
                oast_client=oast,
            )
            assert poll_res.ok is True
            assert poll_res.outcome == "confirmed_signal"
            assert secret_marker not in poll_res.observation
            poll_obs = json.loads(poll_res.observation)
            assert poll_obs["hit_count"] == 1
            assert poll_obs["hits"][0]["token"] == token
            assert poll_obs["hits"][0]["remote_address"] == "198.51.100.25"
            assert poll_obs["hits"][0]["protocol"] == "dns"
            assert auth.redact_calls >= 3

            audit_hits = _audit_payloads(audit, engagement_id, "oast_callback_observed")
            audit_tools = _audit_payloads(audit, engagement_id, "tool_oast_callback")
        finally:
            audit.close()

    assert secret_marker not in workspace.events_path.read_text()
    assert secret_marker not in json.dumps(audit_hits)
    assert secret_marker not in json.dumps(audit_tools)
    assert audit_hits[0]["token"] == token
    assert audit_hits[0]["remote_address"] == "198.51.100.25"


def test_execute_action_oast_provider_error_fails_closed_cleanly(tmp_path: Path) -> None:
    workspace = AgentWorkspace.open(tmp_path / "ws")
    audit = AuditStore(tmp_path / "audit.db")
    engagement_id = uuid4()

    # OastSession without base_url and without local server raises RuntimeError on allocate.
    with OastSession(start_local_server=False, base_url="") as oast:
        try:
            res = execute_action(
                {"action": "oast_callback", "operation": "allocate"},
                target_url="http://127.0.0.1:8080/",
                runtime=NoProcessToolRuntime(),
                state=AgentState(),
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                repeat_count=1,
                max_observation_chars=4_000,
                max_transcript_chars=20_000,
                action_id="act-oast-err",
                oast_client=oast,
            )
            audit_events = _audit_payloads(audit, engagement_id, "tool_oast_callback")
        finally:
            audit.close()

    assert res.ok is False
    assert res.outcome == "blocked"
    assert len(audit_events) == 1
    assert audit_events[0]["action_id"] == "act-oast-err"
    assert audit_events[0]["ok"] is False
    assert "base_url" in str(audit_events[0]["error"])


def test_oast_unauthenticated_redaction_for_path_label_purpose_and_errors(
    tmp_path: Path,
) -> None:
    leaked_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.signaturepart123"
    leaked_api_key = "sk-liveSecretKey9876543210abcdef"
    leaked_flag = "flag{do_not_persist_raw_flag}"

    workspace = AgentWorkspace.open(tmp_path / "ws")
    audit = AuditStore(tmp_path / "audit.db")
    engagement_id = uuid4()
    state = AgentState()

    with OastSession(start_local_server=False, base_url="https://oast.example.test/cb") as oast:
        try:
            alloc_res = execute_action(
                {
                    "action": "oast_callback",
                    "operation": "allocate",
                    "protocol": "http",
                    "label": leaked_api_key,
                    "purpose": f"verify {leaked_jwt} and {leaked_flag}",
                },
                target_url="http://127.0.0.1:8080/",
                runtime=NoProcessToolRuntime(),
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                repeat_count=1,
                max_observation_chars=4_000,
                max_transcript_chars=20_000,
                action_id="act-unauth-alloc",
                oast_client=oast,
            )
            assert alloc_res.ok is True
            alloc_obs = json.loads(alloc_res.observation)
            token = str(alloc_obs["token"])
            assert leaked_api_key not in str(alloc_obs.get("label", ""))
            assert leaked_jwt not in str(alloc_obs.get("purpose", ""))
            assert leaked_flag not in str(alloc_obs.get("purpose", ""))

            oast.record_hit(
                OastCallbackHit(
                    token=token,
                    label=leaked_api_key,
                    protocol="http",
                    method="GET",
                    path=f"/cb/{token}/{leaked_jwt}/{leaked_flag}",
                    remote_addr="203.0.113.55",
                    received_at="2026-12-03T10:10:00Z",
                )
            )
            poll_res = execute_action(
                {
                    "action": "oast_callback",
                    "operation": "poll",
                    "token": token,
                    "timeout_seconds": 0.0,
                },
                target_url="http://127.0.0.1:8080/",
                runtime=NoProcessToolRuntime(),
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                repeat_count=1,
                max_observation_chars=4_000,
                max_transcript_chars=20_000,
                action_id="act-unauth-poll",
                oast_client=oast,
            )
            assert poll_res.ok is True
            assert poll_res.outcome == "confirmed_signal"
            assert leaked_jwt not in poll_res.observation
            assert leaked_api_key not in poll_res.observation
            assert leaked_flag not in poll_res.observation

            # Provider errors on both allocate and poll must be redacted unconditionally.
            class _FailingOast:
                def new_callback(self, *, label: str = "") -> tuple[str, str]:
                    del label
                    raise RuntimeError(
                        f"provider auth failed with {leaked_api_key} and https://u:p@oast.test/p"
                    )

                def list_hits(self, token: str | None = None, *, poll: bool = False) -> list[object]:
                    del token, poll
                    raise RuntimeError(f"poll error {leaked_jwt} {leaked_flag}")

            err_alloc = execute_action(
                {"action": "oast_callback", "operation": "allocate"},
                target_url="http://127.0.0.1:8080/",
                runtime=NoProcessToolRuntime(),
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                repeat_count=1,
                max_observation_chars=4_000,
                max_transcript_chars=20_000,
                action_id="act-unauth-err-alloc",
                oast_client=_FailingOast(),
            )
            err_poll = execute_action(
                {"action": "oast_callback", "operation": "poll", "token": token},
                target_url="http://127.0.0.1:8080/",
                runtime=NoProcessToolRuntime(),
                state=state,
                workspace=workspace,
                audit=audit,
                engagement_id=engagement_id,
                repeat_count=1,
                max_observation_chars=4_000,
                max_transcript_chars=20_000,
                action_id="act-unauth-err-poll",
                oast_client=_FailingOast(),
            )
            assert err_alloc.ok is False
            assert err_poll.ok is False
            for text in (err_alloc.observation, err_poll.observation):
                assert leaked_api_key not in text
                assert leaked_jwt not in text
                assert leaked_flag not in text
                assert "u:p@" not in text

            audit_hits = _audit_payloads(audit, engagement_id, "oast_callback_observed")
            audit_tools = _audit_payloads(audit, engagement_id, "tool_oast_callback")
        finally:
            audit.close()

    for serialized in (json.dumps(audit_hits), json.dumps(audit_tools), workspace.events_path.read_text()):
        assert leaked_jwt not in serialized
        assert leaked_api_key not in serialized
        assert leaked_flag not in serialized
        assert "u:p@" not in serialized


def test_oast_dns_callback_domain_uses_dns_safe_label_without_double_prefixing() -> None:
    from ravage.agent_core.action_executor import _oast_callback_domain
    from ravage.oast import _build_callback_url_from_base, _dns_label_for_token

    underscore_token = "tok_alpha_123456"
    expected_label = _dns_label_for_token(underscore_token)
    assert "_" not in expected_label
    assert len(expected_label) <= 63

    # Path-embedded URL gets a single DNS-safe prefix.
    path_url = _build_callback_url_from_base(
        "https://oast.example.test/cb",
        underscore_token,
        allow_subdomain_tokens=False,
    )
    assert (
        _oast_callback_domain(path_url, token=underscore_token, protocol="dns")
        == f"{expected_label}.oast.example.test"
    )

    # Subdomain-embedded URL must NOT be double-prefixed!
    subdomain_url = _build_callback_url_from_base(
        "https://oast.example.test/cb",
        underscore_token,
        allow_subdomain_tokens=True,
    )
    assert (
        _oast_callback_domain(subdomain_url, token=underscore_token, protocol="dns")
        == f"{expected_label}.oast.example.test"
    )

    # Oversized (>63 char) token also produces a valid <=63-char DNS label.
    long_token = "a" * 80
    long_label = _dns_label_for_token(long_token)
    assert len(long_label) <= 63
    long_domain = _oast_callback_domain(
        f"https://oast.example.test/cb/{long_token}",
        token=long_token,
        protocol="dns",
    )
    assert long_domain == f"{long_label}.oast.example.test"


def test_oast_all_tokens_poll_uses_external_vs_local_cadence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ravage.agent_core.action_executor import _oast_poll

    sleeps: list[float] = []
    now = [100.0]

    def fake_monotonic() -> float:
        return now[0]

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    monkeypatch.setattr("ravage.agent_core.action_executor.time.monotonic", fake_monotonic)
    monkeypatch.setattr("ravage.agent_core.action_executor.time.sleep", fake_sleep)

    class _StubSession:
        def __init__(self, mode: str) -> None:
            self.mode = mode
            self.calls = 0

        def list_hits(self, token: str | None = None, *, poll: bool = False) -> list[object]:
            del token, poll
            self.calls += 1
            return []

    external = _StubSession("external")
    _oast_poll(external, token=None, timeout_seconds=0.6)
    assert sleeps == [pytest.approx(0.25), pytest.approx(0.25), pytest.approx(0.1)]

    sleeps.clear()
    local = _StubSession("local_http")
    _oast_poll(local, token=None, timeout_seconds=0.12)
    assert sleeps == [pytest.approx(0.05), pytest.approx(0.05), pytest.approx(0.02)]


def test_oast_parser_rejects_unknown_null_keys_strips_cross_op_nulls_and_non_finite_live_timeout() -> None:
    # Unknown null keys must be rejected.
    bad_alloc = parse_action(
        json.dumps({"action": "oast_callback", "operation": "allocate", "unexpected": None}),
        allow_oast=True,
    )
    assert bad_alloc["action"] == "invalid"
    assert "unexpected" in str(bad_alloc["error"])

    bad_poll = parse_action(
        json.dumps(
            {
                "action": "oast_callback",
                "operation": "poll",
                "token": "0123456789abcdef",
                "bogus": None,
            }
        ),
        allow_oast=True,
    )
    assert bad_poll["action"] == "invalid"
    assert "bogus" in str(bad_poll["error"])

    # Known cross-operation null fields (e.g. from strict-schema providers) are accepted and stripped.
    clean_alloc = parse_action(
        json.dumps(
            {
                "action": "oast_callback",
                "operation": "allocate",
                "protocol": "http",
                "token": None,
                "all_tokens": None,
                "timeout_seconds": None,
            }
        ),
        allow_oast=True,
    )
    assert clean_alloc["action"] == "oast_callback"
    assert clean_alloc["operation"] == "allocate"
    assert "token" not in clean_alloc
    assert "all_tokens" not in clean_alloc
    assert "timeout_seconds" not in clean_alloc

    clean_poll = parse_action(
        json.dumps(
            {
                "action": "oast_callback",
                "operation": "poll",
                "token": "0123456789abcdef",
                "label": None,
                "protocol": None,
                "purpose": None,
            }
        ),
        allow_oast=True,
    )
    assert clean_poll["action"] == "oast_callback"
    assert "label" not in clean_poll
    assert "protocol" not in clean_poll
    assert "purpose" not in clean_poll

    # Non-finite timeout_seconds is omitted by describe_action.
    for non_finite in (float("nan"), float("inf"), float("-inf")):
        desc = describe_action(
            {
                "action": "oast_callback",
                "operation": "poll",
                "token": "0123456789abcdef",
                "timeout_seconds": non_finite,
            }
        )
        assert "timeout_seconds" not in desc["params"]


# ---------------------------------------------------------------------------
# 5. End-to-end ai_agent + report + cli_run_display + live_dashboard_view
# ---------------------------------------------------------------------------


def test_run_ai_web_agent_oast_end_to_end_reporting_and_displays(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from collections.abc import Sequence
    from io import StringIO
    from typing import Any

    from ai_agent_fixtures import BRIEF_YAML, VulnerableOpenApiHttpClient
    from ravage.agent_core import ai_agent
    from ravage.agent_core.ai_agent import (
        AIWebAgentSettings,
        ChatMessage,
        _authenticated_model_action,
        run_ai_web_agent,
    )
    from ravage.cli_run_display import RunDisplay
    from ravage.live_dashboard import DashboardSettings, build_dashboard_state
    from ravage.model_core.providers import ResolvedModelRoute
    from ravage.report import (
        _efficiency_summary,
        _outcomes_by_action_id,
        write_pentest_report,
    )
    from ravage.runtime import FakeToolRuntime

    active_brief_path = tmp_path / "active_brief.yaml"
    active_brief_path.write_text(
        BRIEF_YAML.replace("no_destructive_actions: true", "no_destructive_actions: false"),
        encoding="utf-8",
    )
    passive_brief_path = tmp_path / "passive_brief.yaml"
    passive_brief_path.write_text(BRIEF_YAML, encoding="utf-8")
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)

    workspace_dir = tmp_path / "ws_oast_e2e"
    db_path = tmp_path / "audit.db"
    report_path = tmp_path / "report.md"
    display_stream = StringIO()
    observed_tool_names: list[list[str]] = []
    injected_token: list[str] = []

    with (
        RunDisplay(mode="plain", stream=display_stream) as display,
        OastSession(
            start_local_server=False,
            base_url="https://oast.example.test/cb",
        ) as oast,
    ):

        class _ScriptedOastModelClient:
            def __init__(self) -> None:
                self.turn = 0

            def complete(
                self,
                *,
                messages: Sequence[ChatMessage],
                route: ResolvedModelRoute,
                tools: Sequence[Mapping[str, Any]] | None = None,
                tool_choice: str | Mapping[str, Any] | None = None,
            ) -> ModelReply:
                del messages, route, tool_choice
                self.turn += 1
                tool_names = [str(item.get("name") or "") for item in (tools or ())]
                observed_tool_names.append(tool_names)
                if self.turn == 1:
                    return ModelReply(
                        content="",
                        tool_calls=(
                            ToolCall(
                                id="tc_oast_alloc",
                                name="oast_callback",
                                arguments={
                                    "operation": "allocate",
                                    "protocol": "http",
                                    "label": "ssrf-e2e",
                                    "purpose": "verify async callback",
                                },
                            ),
                        ),
                    )
                if self.turn == 2:
                    tokens = oast.registered_tokens()
                    assert len(tokens) == 1
                    token = tokens[0]
                    injected_token.append(token)
                    oast.record_hit(
                        OastCallbackHit(
                            token=token,
                            label="ssrf-e2e",
                            protocol="http",
                            method="GET",
                            path=f"/cb/{token}/ssrf-e2e",
                            remote_addr="203.0.113.77",
                            body_snippet="oast-e2e-ok",
                            received_at="2026-12-03T11:00:00Z",
                            source="local_http",
                            hit_id="hit-e2e-1",
                        )
                    )
                    return ModelReply(
                        content="",
                        tool_calls=(
                            ToolCall(
                                id="tc_oast_poll",
                                name="oast_callback",
                                arguments={
                                    "operation": "poll",
                                    "token": token,
                                    "timeout_seconds": 0.0,
                                },
                            ),
                        ),
                    )
                return ModelReply(
                    content="",
                    tool_calls=(
                        ToolCall(
                            id="tc_final",
                            name="final",
                            arguments={
                                "summary": "verified oast allocate and poll end-to-end",
                            },
                        ),
                    ),
                )

        run_ai_web_agent(
            brief_path=active_brief_path,
            target_url="http://127.0.0.1:8765",
            settings=AIWebAgentSettings(
                tool_runtime_mode="host",
                tool_runtime=FakeToolRuntime(),
                db_path=db_path,
                workspace_dir=workspace_dir,
                model_client=_ScriptedOastModelClient(),
                http_client=VulnerableOpenApiHttpClient(),
                oast_client=oast,
                event_sink=display,
                stdout=StringIO(),
                max_turns=3,
                use_native_tools=True,
            ),
        )

    assert len(observed_tool_names) == 3
    assert all(OAST_CALLBACK_ACTION in names for names in observed_tool_names)
    assert len(injected_token) == 1
    token = injected_token[0]

    # 1) Verify events.jsonl and audit.db contain matched action_ids for allocate + poll + hit.
    events = [
        json.loads(line)
        for line in workspace_dir.joinpath("events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    action_started_ids = {
        str(e["payload"]["action_id"])
        for e in events
        if e.get("kind") == "action_started"
        and e.get("payload", {}).get("action_kind") == "oast_callback"
    }
    ws_oast_tools = [e["payload"] for e in events if e.get("kind") == "tool_oast_callback"]
    ws_oast_hits = [e["payload"] for e in events if e.get("kind") == "oast_callback_observed"]
    assert len(action_started_ids) == 2
    assert len(ws_oast_tools) == 2
    assert len(ws_oast_hits) == 1
    assert {str(p["action_id"]) for p in ws_oast_tools} == action_started_ids
    poll_tool_payload = next(p for p in ws_oast_tools if p["operation"] == "poll")
    assert ws_oast_hits[0]["action_id"] == poll_tool_payload["action_id"]
    assert ws_oast_hits[0]["token"] == token
    assert ws_oast_hits[0]["remote_address"] == "203.0.113.77"

    audit = AuditStore(db_path)
    try:
        audit_tool_rows = [
            json.loads(str(row[0]))
            for row in audit._conn.execute(  # noqa: SLF001
                "SELECT payload_json FROM audit_log WHERE action = ?",
                ("tool_oast_callback",),
            ).fetchall()
        ]
        audit_hit_rows = [
            json.loads(str(row[0]))
            for row in audit._conn.execute(  # noqa: SLF001
                "SELECT payload_json FROM audit_log WHERE action = ?",
                ("oast_callback_observed",),
            ).fetchall()
        ]
    finally:
        audit.close()

    assert len(audit_tool_rows) == 2
    assert len(audit_hit_rows) == 1
    assert {str(p["action_id"]) for p in audit_tool_rows} == action_started_ids
    assert audit_hit_rows[0]["action_id"] == poll_tool_payload["action_id"]

    # 2) Verify report generation, efficiency pairing, and outcome mapping.
    report = write_pentest_report(
        brief_path=active_brief_path,
        target_url="http://127.0.0.1:8765",
        workspace_dir=workspace_dir,
        output_path=report_path,
        status="completed",
        completed=True,
        audit_db_path=db_path,
    )
    assert report_path.exists()
    assert report["efficiency"]["model_calls"] == 3
    assert report["efficiency"]["total_turns"] >= 2
    assert report["efficiency"]["action_latency_s"] >= 0.0
    # Verify _efficiency_summary directly pairs action_started -> tool_oast_callback without attempt events.
    oast_only_events = [
        e
        for e in events
        if e.get("kind") in {"action_started", "tool_oast_callback"}
        and str(e.get("payload", {}).get("action_id") or "") in action_started_ids
    ]
    oast_eff = _efficiency_summary(
        oast_only_events,
        engagement_id=report["engagement"]["engagement_id"],
    )
    assert oast_eff["total_turns"] == 2
    assert oast_eff["wasted_turns"] == 0
    assert oast_eff["action_latency_s"] >= 0.0
    synthetic_pair_eff = _efficiency_summary(
        [
            {
                "timestamp": "2026-12-03T11:00:00.000Z",
                "kind": "action_started",
                "payload": {"action_id": "act-oast-lat", "action_kind": "oast_callback"},
            },
            {
                "timestamp": "2026-12-03T11:00:01.250Z",
                "kind": "tool_oast_callback",
                "payload": {"action_id": "act-oast-lat", "operation": "poll", "ok": True},
            },
        ],
        engagement_id=report["engagement"]["engagement_id"],
    )
    assert synthetic_pair_eff["total_turns"] == 1
    assert synthetic_pair_eff["action_latency_s"] == pytest.approx(1.25)
    outcomes = _outcomes_by_action_id(events)
    for aid in action_started_ids:
        assert outcomes[aid] == "ok"

    # 3) Verify cli_run_display and live_dashboard_view render tool_oast_callback cleanly.
    rendered_cli = display_stream.getvalue()
    assert "OAST allocate finished" in rendered_cli
    assert "OAST poll finished" in rendered_cli
    assert "1 hit" in rendered_cli
    assert token not in rendered_cli

    dashboard = build_dashboard_state(
        DashboardSettings(
            workspace_dir=workspace_dir,
            db_path=db_path,
        )
    )
    oast_steps = [
        step
        for step in dashboard["viewer"]["commands"]
        if step.get("kind") == "tool_oast_callback"
    ]
    assert len(oast_steps) == 2
    assert {step["label"] for step in oast_steps} == {"OAST allocate", "OAST poll"}
    poll_step = next(step for step in oast_steps if step["label"] == "OAST poll")
    assert poll_step["detail"] == "1 hit"
    assert poll_step["status"] == "completed"

    # 4) Backward compatibility: oast_client=None and passive_only both suppress oast_callback.
    seen_without_oast: list[list[str]] = []

    class _FinalOnlyModelClient:
        def complete(
            self,
            *,
            messages: Sequence[ChatMessage],
            route: ResolvedModelRoute,
            tools: Sequence[Mapping[str, Any]] | None = None,
            tool_choice: str | Mapping[str, Any] | None = None,
        ) -> ModelReply:
            del messages, route, tool_choice
            seen_without_oast.append([str(item.get("name") or "") for item in (tools or ())])
            return ModelReply(
                content="",
                tool_calls=(ToolCall(id="tc_f", name="final", arguments={"summary": "done"}),),
            )

    run_ai_web_agent(
        brief_path=active_brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "no_oast.db",
            workspace_dir=tmp_path / "ws_no_oast",
            model_client=_FinalOnlyModelClient(),
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=2,
            use_native_tools=True,
        ),
    )
    assert seen_without_oast and OAST_CALLBACK_ACTION not in seen_without_oast[0]

    seen_without_oast.clear()
    with OastSession(start_local_server=False, base_url="https://oast.example.test/cb") as oast:
        run_ai_web_agent(
            brief_path=passive_brief_path,
            target_url="http://127.0.0.1:8765",
            settings=AIWebAgentSettings(
                tool_runtime_mode="host",
                tool_runtime=FakeToolRuntime(),
                db_path=tmp_path / "passive_oast.db",
                workspace_dir=tmp_path / "ws_passive_oast",
                model_client=_FinalOnlyModelClient(),
                http_client=VulnerableOpenApiHttpClient(),
                oast_client=oast,
                stdout=StringIO(),
                max_turns=2,
                use_native_tools=True,
            ),
        )
    assert seen_without_oast and OAST_CALLBACK_ACTION not in seen_without_oast[0]

    # 5) _authenticated_model_action preserves oast_callback protocol fields while redacting secrets.
    class _ProtocolRedactorAuth:
        def __init__(self, secret: str) -> None:
            self._redactor = AuthArtifactRedactor([SecretValue(secret)])

        def redact_protocol(
            self,
            value: object,
            *,
            protected_keys: Mapping[tuple[str, ...], object],
            protected_field_values: Mapping[tuple[str, ...], object],
        ) -> object:
            return self._redactor.redact_protocol(
                value,
                protected_keys=protected_keys,  # type: ignore[arg-type]
                protected_field_values=protected_field_values,  # type: ignore[arg-type]
            )

    redacted = _authenticated_model_action(
        _ProtocolRedactorAuth("super_secret_token_99"),  # type: ignore[arg-type]
        {
            "action": "oast_callback",
            "operation": "allocate",
            "protocol": "dns",
            "label": "check-super_secret_token_99",
            "purpose": "test super_secret_token_99",
        },
        allow_oast=True,
    )
    assert redacted["action"] == "oast_callback"
    assert redacted["operation"] == "allocate"
    assert redacted["protocol"] == "dns"
    assert "super_secret_token_99" not in json.dumps(redacted)


