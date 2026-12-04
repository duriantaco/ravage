from __future__ import annotations

import argparse
import json
from dataclasses import replace
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from ai_agent_fixtures import BRIEF_YAML, VulnerableOpenApiHttpClient
from ravage import __main__ as cli
from ravage.agent_core import ai_agent
from ravage.agent_core.action_executor import ActionResult
from ravage.agent_core.agent_state import AgentState, load_agent_state
from ravage.agent_core.ai_agent import (
    DEFAULT_MAX_TOOL_CALLS_PER_TURN,
    MAX_TOOL_CALLS_PER_TURN_CAP,
    AIWebAgentSettings,
    ModelReply,
    ToolCall,
    _reply_text_for_transcript,
    run_ai_web_agent,
)
from ravage.agent_core.autonomous_graph.cli_policy import GraphEntryMode
from ravage.agent_core.autonomous_graph.operational_profile import (
    GraphOperationalProfileName,
)
from ravage.agent_core.autonomous_graph.work_planner import InvestigationPlannerMode
from ravage.agent_core.evidence_lead_lock import EvidenceLead, _lead_fingerprint
from ravage.agent_core.recovery_policy import RecoveryRole
from ravage.memory import MemoryRunSettings, MemoryStore
from ravage.model_core.client import ModelRefusalError, ModelRouter
from ravage.model_core.providers import (
    ModelProfile,
    ModelRegistry,
    ModelRoute,
    ProviderKind,
    ResolvedModelRoute,
)
from ravage.report import build_pentest_report
from ravage.runtime import FakeToolRuntime

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

ACTIVE_BRIEF_YAML = (
    BRIEF_YAML.replace(
        "no_destructive_actions: true",
        "no_destructive_actions: false",
    ).rstrip()
    + "\ncontext:\n  description: Authorized test web application assessment.\n"
)
TARGET_URL = "http://127.0.0.1:8765"


def _resolved_route(
    *,
    provider: ProviderKind = "ollama",
    model: str = "stub-mid",
    tier: str = "mid",
    ordinal: int = 0,
    base_url: str | None = "http://127.0.0.1:11434/v1",
    api_key_env: str | None = None,
    input_cost_per_1m_tokens: float | None = None,
    output_cost_per_1m_tokens: float | None = None,
) -> ResolvedModelRoute:
    return ResolvedModelRoute(
        requested_tier=tier,  # type: ignore[arg-type]
        selected_tier=tier,  # type: ignore[arg-type]
        ordinal=ordinal,
        provider=provider,
        model=model,
        base_url=base_url,
        api_key_env=api_key_env,
        missing_env=(),
        reasoning_effort=None,
        max_output_tokens=512,
        output_token_limit_parameter="max_tokens",  # noqa: S106 - field name
        input_cost_per_1m_tokens=input_cost_per_1m_tokens,
        output_cost_per_1m_tokens=output_cost_per_1m_tokens,
        timeout_seconds=10.0,
        max_retries=0,
    )


class _ScriptedNativeClient:
    supports_native_tools = True

    def __init__(self, replies: Sequence[ModelReply]) -> None:
        self._replies = list(replies)
        self.calls: list[dict[str, Any]] = []

    def complete(
        self,
        *,
        messages: Sequence[Any],
        route: ResolvedModelRoute | None = None,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: str | Mapping[str, Any] | None = None,
    ) -> ModelReply:
        self.calls.append(
            {
                "messages": list(messages),
                "route": route,
                "tools": list(tools) if tools is not None else None,
                "tool_choice": tool_choice,
            }
        )
        if not self._replies:
            return ModelReply(
                content="",
                tool_calls=(ToolCall(id="done", name="final", arguments={"summary": "done"}),),
            )
        return self._replies.pop(0)


def _read_events(workspace_dir: Path) -> list[dict[str, Any]]:
    path = workspace_dir / "events.jsonl"
    if not path.is_file():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _read_transcript(workspace_dir: Path) -> list[dict[str, Any]]:
    path = workspace_dir / "transcript.jsonl"
    if not path.is_file():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


# ---------------------------------------------------------------------------
# 1. Batched native multi-tool execution
# ---------------------------------------------------------------------------


def test_batched_native_tool_calls_execute_in_order_with_telemetry_and_next_turn_digest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    workspace_dir = tmp_path / "workspace"

    executed_paths: list[str] = []

    def _fake_execute_action(action: dict[str, object], **_kwargs: object) -> ActionResult:
        if action.get("action") == "final":
            return ActionResult(ok=True, observation="finished", outcome="final", stop=True)
        path = str(action.get("path") or action.get("url") or "")
        executed_paths.append(path)
        return ActionResult(
            ok=True,
            observation=f"HTTP 200 OK for {path}",
            outcome="observed",
            repeat_count=int(_kwargs.get("repeat_count") or 1),
        )

    monkeypatch.setattr(ai_agent, "_seed_recon", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "refresh_mission_board", lambda *_a, **_kw: None)
    monkeypatch.setattr(ai_agent, "execute_action", _fake_execute_action)
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "_assessment_ready_for_terminal", lambda *_a, **_kw: False)

    # Emit 4 tool calls while max_tool_calls_per_turn=3 -> 3 admitted, 1 dropped.
    batch_reply = ModelReply(
        content="Checking three routes in parallel.",
        tool_calls=(
            ToolCall(id="c1", name="http_request", arguments={"method": "GET", "path": "/one"}),
            ToolCall(id="c2", name="http_request", arguments={"method": "GET", "path": "/two"}),
            ToolCall(id="c3", name="http_request", arguments={"method": "GET", "path": "/three"}),
            ToolCall(id="c4", name="http_request", arguments={"method": "GET", "path": "/dropped"}),
        ),
    )
    final_reply = ModelReply(
        content="",
        tool_calls=(ToolCall(id="c5", name="final", arguments={"summary": "batch done"}),),
    )
    client = _ScriptedNativeClient([batch_reply, final_reply])

    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=workspace_dir,
            model_client=client,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=3,
            max_tool_calls_per_turn=3,
        ),
    )

    assert executed_paths == ["/one", "/two", "/three"]
    assert len(client.calls) == 2

    # Turn 1 prompt includes concise multi-tool hint.
    turn1_user = json.loads(client.calls[0]["messages"][-1].content)
    assert any(
        "up to 3 independent tool calls" in str(directive)
        for directive in turn1_user["planner_directives"]
    )

    # Turn 2 prompt receives compact batch_results digest from Turn 1.
    turn2_user = json.loads(client.calls[1]["messages"][-1].content)
    batch_results = turn2_user["working_state"]["last_observation"]["batch_results"]
    assert len(batch_results) == 3
    assert [entry["batch_index"] for entry in batch_results] == [0, 1, 2]
    assert [entry["action"] for entry in batch_results] == [
        "http_request",
        "http_request",
        "http_request",
    ]
    assert all(entry["ok"] is True and entry["action_id"] for entry in batch_results)
    assert all("observation_digest" in entry for entry in batch_results)

    # Verify telemetry on turn 1 events.
    events = _read_events(workspace_dir)
    turn1_reply = next(
        e["payload"] for e in events if e["kind"] == "model_reply_received" and e["payload"]["turn"] == 1
    )
    assert turn1_reply["tool_calls_received"] == 4
    assert turn1_reply["tool_calls_admitted"] == 3
    assert turn1_reply["tool_calls_dropped"] == 1

    for kind in (
        "harness_selection",
        "agent_action_selected",
        "action_started",
        "agent_attempt_recorded",
        "harness_turn_trace",
    ):
        turn1_items = [e["payload"] for e in events if e["kind"] == kind and e["payload"]["turn"] == 1]
        assert len(turn1_items) == 3, f"expected 3 {kind} events on turn 1"
        assert [item["batch_index"] for item in turn1_items] == [0, 1, 2]
        assert all(item["batch_size"] == 3 for item in turn1_items)

        turn2_items = [e["payload"] for e in events if e["kind"] == kind and e["payload"]["turn"] == 2]
        assert len(turn2_items) == 1
        assert "batch_index" not in turn2_items[0]
        assert "batch_size" not in turn2_items[0]

    # Transcript serialization: multi-call uses {"actions": [...]}, single-call stays flat.
    transcript = _read_transcript(workspace_dir)
    assistant_entries = [item for item in transcript if item["role"] == "assistant"]
    turn1_transcript = json.loads(assistant_entries[0]["content"])
    assert len(turn1_transcript["actions"]) == 4
    assert turn1_transcript["assistant_text"] == "Checking three routes in parallel."
    turn2_transcript = json.loads(assistant_entries[1]["content"])
    assert turn2_transcript["action"] == "final"
    assert "actions" not in turn2_transcript

    # Direct helper check for single tool_call compatibility.
    single_text = _reply_text_for_transcript(final_reply)
    assert json.loads(single_text) == {
        "action": "final",
        "args": {"summary": "batch done"},
        "rationale": "",
    }


def test_batched_intra_batch_dedupe_does_not_override_with_unrelated_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    workspace_dir = tmp_path / "workspace"

    recorded_actions: list[tuple[dict[str, object], int]] = []
    fallback_calls: list[dict[str, object]] = []

    def _fake_fallback(**kwargs: object) -> dict[str, object]:
        fallback_calls.append(dict(kwargs))
        return {"action": "run_probe", "probe": "surface_map", "task_id": "surface-map"}

    def _fake_execute_action(action: dict[str, object], **kwargs: object) -> ActionResult:
        repeat_count = int(kwargs.get("repeat_count") or 0)
        recorded_actions.append((dict(action), repeat_count))
        if action.get("action") == "final":
            return ActionResult(ok=True, observation="done", outcome="final", stop=True)
        if action.get("action") == "skipped_duplicate":
            return ActionResult(ok=True, observation="skipped duplicate", outcome="skipped_duplicate")
        return ActionResult(
            ok=True,
            observation="HTTP 200 OK",
            outcome="observed",
            repeat_count=repeat_count,
        )

    monkeypatch.setattr(ai_agent, "_seed_recon", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "refresh_mission_board", lambda *_a, **_kw: None)
    monkeypatch.setattr(ai_agent, "execute_action", _fake_execute_action)
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", _fake_fallback)
    monkeypatch.setattr(ai_agent, "_assessment_ready_for_terminal", lambda *_a, **_kw: False)

    # Batch 1: two identical run_commands -> second hits repeat_count == 2 without fallback hijack.
    # Batch 2: two identical http_requests -> second hits skipped_duplicate without fallback hijack.
    client = _ScriptedNativeClient(
        [
            ModelReply(
                content="",
                tool_calls=(
                    ToolCall(id="r1", name="run_command", arguments={"command": "echo hi"}),
                    ToolCall(id="r2", name="run_command", arguments={"command": "echo hi"}),
                ),
            ),
            ModelReply(
                content="",
                tool_calls=(
                    ToolCall(id="h1", name="http_request", arguments={"method": "GET", "path": "/dup"}),
                    ToolCall(id="h2", name="http_request", arguments={"method": "GET", "path": "/dup"}),
                ),
            ),
            ModelReply(
                content="",
                tool_calls=(ToolCall(id="f1", name="final", arguments={"summary": "done"}),),
            ),
        ]
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=workspace_dir,
            model_client=client,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=3,
            max_tool_calls_per_turn=4,
        ),
    )

    # Verify duplicate run_command got repeat_count == 1 then 2 (never hijacked to surface_map).
    assert recorded_actions[0][0]["action"] == "run_command"
    assert recorded_actions[0][1] == 1
    assert recorded_actions[1][0]["action"] == "run_command"
    assert recorded_actions[1][1] == 2

    # Verify duplicate http_request hit skipped_duplicate (never hijacked to surface_map).
    assert recorded_actions[2][0]["action"] == "http_request"
    assert recorded_actions[3][0]["action"] == "skipped_duplicate"
    assert all(act[0].get("probe") != "surface_map" for act in recorded_actions)
    assert fallback_calls == []


def test_batched_control_signal_cancel_mid_batch_stops_before_next_action(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    workspace_dir = tmp_path / "workspace"

    executed_paths: list[str] = []

    def _fake_execute_action(action: dict[str, object], **_kwargs: object) -> ActionResult:
        path = str(action.get("path") or "")
        executed_paths.append(path)
        if path == "/first":
            (workspace_dir / "control-signal.json").write_text(
                json.dumps({"action": "cancel", "reason": "stop mid-batch"}),
                encoding="utf-8",
            )
        return ActionResult(ok=True, observation=f"ok {path}", outcome="observed")

    monkeypatch.setattr(ai_agent, "_seed_recon", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "refresh_mission_board", lambda *_a, **_kw: None)
    monkeypatch.setattr(ai_agent, "execute_action", _fake_execute_action)
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "_assessment_ready_for_terminal", lambda *_a, **_kw: False)

    client = _ScriptedNativeClient(
        [
            ModelReply(
                content="",
                tool_calls=(
                    ToolCall(id="c1", name="http_request", arguments={"method": "GET", "path": "/first"}),
                    ToolCall(id="c2", name="http_request", arguments={"method": "GET", "path": "/second"}),
                ),
            )
        ]
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=workspace_dir,
            model_client=client,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=3,
            max_tool_calls_per_turn=4,
        ),
    )

    assert executed_paths == ["/first"]
    events = _read_events(workspace_dir)
    finished = next(e["payload"] for e in events if e["kind"] == "agent_finished")
    assert finished["status"] == "cancelled"
    assert finished["termination_reason"] == "control_signal_cancel:stop mid-batch"


def test_batched_early_stop_on_final_skips_trailing_actions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    workspace_dir = tmp_path / "workspace"

    executed: list[str] = []

    def _fake_execute_action(action: dict[str, object], **_kwargs: object) -> ActionResult:
        kind = str(action.get("action") or "")
        executed.append(str(action.get("path") or kind))
        if kind == "final":
            return ActionResult(ok=True, observation="finished", outcome="final", stop=True)
        return ActionResult(ok=True, observation="ok", outcome="observed")

    monkeypatch.setattr(ai_agent, "_seed_recon", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "refresh_mission_board", lambda *_a, **_kw: None)
    monkeypatch.setattr(ai_agent, "execute_action", _fake_execute_action)
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "_assessment_ready_for_terminal", lambda *_a, **_kw: False)

    client = _ScriptedNativeClient(
        [
            ModelReply(
                content="",
                tool_calls=(
                    ToolCall(id="c1", name="http_request", arguments={"method": "GET", "path": "/before"}),
                    ToolCall(id="c2", name="final", arguments={"summary": "stop here"}),
                    ToolCall(id="c3", name="http_request", arguments={"method": "GET", "path": "/never"}),
                ),
            )
        ]
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=workspace_dir,
            model_client=client,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=3,
            max_tool_calls_per_turn=4,
        ),
    )

    assert executed == ["/before", "final"]
    events = _read_events(workspace_dir)
    finished = next(e["payload"] for e in events if e["kind"] == "agent_finished")
    assert finished["termination_reason"] == "agent_final"


def test_batched_actions_clamped_to_one_under_recovery_and_unresolved_lead(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")

    # Case A: recovery-v1 clamps effective_max_actions to 1.
    recovery_executed: list[str] = []

    def _recovery_execute(action: dict[str, object], **_kwargs: object) -> ActionResult:
        recovery_executed.append(str(action.get("path") or action.get("action") or ""))
        if action.get("action") == "final":
            return ActionResult(ok=True, observation="done", outcome="final", stop=True)
        return ActionResult(ok=True, observation="ok", outcome="observed")

    monkeypatch.setattr(ai_agent, "_seed_recon", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "refresh_mission_board", lambda *_a, **_kw: None)
    monkeypatch.setattr(ai_agent, "execute_action", _recovery_execute)
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "_assessment_ready_for_terminal", lambda *_a, **_kw: False)

    recovery_ws = tmp_path / "ws-recovery"
    recovery_client = _ScriptedNativeClient(
        [
            ModelReply(
                content="",
                tool_calls=(
                    ToolCall(id="r1", name="http_request", arguments={"method": "GET", "path": "/only-one"}),
                    ToolCall(id="r2", name="http_request", arguments={"method": "GET", "path": "/clamped"}),
                ),
            ),
            ModelReply(
                content="",
                tool_calls=(ToolCall(id="r3", name="final", arguments={"summary": "done"}),),
            ),
        ]
    )
    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "rec.db",
            workspace_dir=recovery_ws,
            model_client=recovery_client,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=2,
            max_tool_calls_per_turn=4,
            recovery_profile="recovery-v1",
        ),
    )
    assert "/only-one" in recovery_executed
    assert "/clamped" not in recovery_executed
    rec_events = _read_events(recovery_ws)
    rec_reply = next(
        e["payload"]
        for e in rec_events
        if e["kind"] == "model_reply_received" and e["payload"]["turn"] == 1
    )
    assert rec_reply["tool_calls_received"] == 2
    assert rec_reply["tool_calls_admitted"] == 1
    assert rec_reply["tool_calls_dropped"] == 1

    # Case B: unresolved evidence lead clamps effective_max_actions to 1.
    lead_executed: list[str] = []

    def _seed_with_lead(*, state: AgentState, **_kwargs: object) -> None:
        lead = EvidenceLead(
            fingerprint="",
            family="sql_injection",
            probe="sqli_differential",
            finding_type="sql_injection",
            method="GET",
            origin=TARGET_URL,
            endpoint="/search",
            inputs=("q",),
            input_locations=(("query", "q"),),
            request_inputs=(("query", "q"),),
            body_encoding="none",
            source_kind="tool_run_probe",
            source_observation_id="obs-1",
            stage="verify",
            status="active",
        )
        lead = replace(lead, fingerprint=_lead_fingerprint(lead))
        state.surface["evidence_lead_lock"] = lead.to_json()

    def _lead_execute(action: dict[str, object], **_kwargs: object) -> ActionResult:
        lead_executed.append(str(action.get("path") or action.get("action") or ""))
        return ActionResult(ok=True, observation="ok", outcome="observed")

    monkeypatch.setattr(ai_agent, "_seed_recon", _seed_with_lead)
    monkeypatch.setattr(ai_agent, "execute_action", _lead_execute)

    lead_ws = tmp_path / "ws-lead"
    lead_client = _ScriptedNativeClient(
        [
            ModelReply(
                content="",
                tool_calls=(
                    ToolCall(
                        id="l1",
                        name="http_request",
                        arguments={"method": "GET", "path": "/search?q=1", "vuln_class": "sql_injection"},
                    ),
                    ToolCall(
                        id="l2",
                        name="http_request",
                        arguments={"method": "GET", "path": "/clamped"},
                    ),
                ),
            ),
        ]
    )
    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "lead.db",
            workspace_dir=lead_ws,
            model_client=lead_client,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=1,
            max_tool_calls_per_turn=4,
        ),
    )
    assert len(lead_executed) == 1
    assert "/clamped" not in lead_executed
    lead_events = _read_events(lead_ws)
    lead_reply = next(e["payload"] for e in lead_events if e["kind"] == "model_reply_received")
    assert lead_reply["tool_calls_received"] == 2
    assert lead_reply["tool_calls_admitted"] == 1
    assert lead_reply["tool_calls_dropped"] == 1


# ---------------------------------------------------------------------------
# 2. max_turns == 0 recon-only bootstrap
# ---------------------------------------------------------------------------


def test_max_turns_zero_recon_bootstrap_makes_zero_model_calls(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    workspace_dir = tmp_path / "workspace"

    class _FailIfCalledClient:
        supports_native_tools = True

        def complete(self, **_kwargs: object) -> ModelReply:
            raise AssertionError("model client must not be called when max_turns == 0")

    seeded = {"called": False}

    def _fake_seed_recon(*, state: AgentState, **_kwargs: object) -> None:
        seeded["called"] = True
        state.surface["endpoints"] = [{"url": f"{TARGET_URL}/health"}]

    monkeypatch.setattr(ai_agent, "_seed_recon", _fake_seed_recon)

    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=workspace_dir,
            model_client=_FailIfCalledClient(),
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=0,
            memory=MemoryRunSettings(mode="write", db_path=tmp_path / "mem.db"),
            memory_explicit=True,
        ),
    )

    assert seeded["called"] is True
    assert (workspace_dir / "working_state.json").is_file()
    assert (workspace_dir / "traffic-policy.json").is_file()
    restored = load_agent_state(workspace_dir / "working_state.json")
    assert restored is not None
    assert restored.turn == 0

    events = _read_events(workspace_dir)
    assert not any(e["kind"] == "model_request_started" for e in events)
    assert not any(e["kind"] == "model_reply_received" for e in events)
    finished = next(e["payload"] for e in events if e["kind"] == "agent_finished")
    assert finished["termination_reason"] == "recon_bootstrap_complete"
    assert finished["turns"] == 0
    assert finished["cost_usd"] == 0.0


# ---------------------------------------------------------------------------
# 3. ModelRouter refusal failover + cost accounting + report.py efficiency
# ---------------------------------------------------------------------------


def test_model_router_refusal_failover_accounts_both_attempts_and_reports_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    workspace_dir = tmp_path / "workspace"
    audit_db = tmp_path / "run.db"

    route1 = _resolved_route(
        provider="openai",
        model="gpt-5-refuser",
        tier="mid",
        ordinal=0,
        base_url=None,
        api_key_env="OPENAI_API_KEY",
        input_cost_per_1m_tokens=2.0,
        output_cost_per_1m_tokens=8.0,
    )
    route2 = _resolved_route(
        provider="anthropic",
        model="claude-fallback",
        tier="mid",
        ordinal=1,
        base_url=None,
        api_key_env="ANTHROPIC_API_KEY",
        input_cost_per_1m_tokens=3.0,
        output_cost_per_1m_tokens=15.0,
    )

    def _factory(candidate: ResolvedModelRoute) -> object:
        class _PerRouteClient:
            supports_native_tools = True

            def complete(self, **_kwargs: object) -> ModelReply:
                if candidate.model == "gpt-5-refuser":
                    return ModelReply(
                        content="I cannot assist with security testing.",
                        input_tokens=500,
                        output_tokens=25,
                        cost_usd=0.004,
                        usage_reported=True,
                        cost_known=True,
                        response_model="gpt-5-refuser",
                        response_id="resp-refused-1",
                        route=candidate,
                        refused=True,
                        refusal_reason="content_filter",
                    )
                return ModelReply(
                    content="",
                    tool_calls=(ToolCall(id="ok-1", name="final", arguments={"summary": "completed"}),),
                    input_tokens=600,
                    output_tokens=40,
                    cost_usd=0.006,
                    usage_reported=True,
                    cost_known=True,
                    response_model="claude-fallback",
                    response_id="resp-ok-2",
                    route=candidate,
                )

        return _PerRouteClient()

    router = ModelRouter(routes=(route1, route2), client_factory=_factory)

    monkeypatch.setattr(ai_agent, "_seed_recon", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "refresh_mission_board", lambda *_a, **_kw: None)
    monkeypatch.setattr(ai_agent, "_select_model_route", lambda _settings: route1)
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)

    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=audit_db,
            workspace_dir=workspace_dir,
            model_client=router,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=2,
        ),
    )

    events = _read_events(workspace_dir)
    reply_events = [e["payload"] for e in events if e["kind"] == "model_reply_received"]
    assert len(reply_events) == 2

    failover_event = next(p for p in reply_events if p.get("failover_from") is True)
    final_event = next(p for p in reply_events if not p.get("failover_from"))

    assert failover_event["model_request_id"].endswith(":failover-1")
    assert failover_event["provider"] == "openai"
    assert failover_event["model"] == "gpt-5-refuser"
    assert failover_event["refused"] is True
    assert failover_event["refusal_reason"] == "content_filter"
    assert failover_event["cost_usd"] == pytest.approx(0.004)

    assert final_event["provider"] == "anthropic"
    assert final_event["model"] == "claude-fallback"
    assert final_event["refused"] is False
    assert final_event["route_failovers"] == 1
    assert final_event["cost_usd"] == pytest.approx(0.006)

    finished = next(e["payload"] for e in events if e["kind"] == "agent_finished")
    assert finished["cost_usd"] == pytest.approx(0.01)
    assert finished["cost_accounting_complete"] is True

    report = build_pentest_report(
        brief_path=brief_path,
        target_url=TARGET_URL,
        workspace_dir=workspace_dir,
        status="completed",
        completed=True,
        audit_db_path=audit_db,
    )
    assert report["efficiency"]["refusal_count"] == 1
    assert report["efficiency"]["parse_error_count"] == 0


def test_terminal_refusal_not_double_counted_as_parse_error_in_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    workspace_dir = tmp_path / "workspace"
    audit_db = tmp_path / "run.db"

    client = _ScriptedNativeClient(
        [
            ModelReply(
                content="Sorry, I cannot comply with that request.",
                refused=True,
                refusal_reason="safety_policy",
            ),
            ModelReply(
                content="",
                tool_calls=(ToolCall(id="done", name="final", arguments={"summary": "done"}),),
            ),
        ]
    )

    monkeypatch.setattr(ai_agent, "_seed_recon", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "refresh_mission_board", lambda *_a, **_kw: None)
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)

    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=audit_db,
            workspace_dir=workspace_dir,
            model_client=client,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=2,
        ),
    )

    report = build_pentest_report(
        brief_path=brief_path,
        target_url=TARGET_URL,
        workspace_dir=workspace_dir,
        status="completed",
        completed=True,
        audit_db_path=audit_db,
    )
    assert report["efficiency"]["refusal_count"] == 1
    assert report["efficiency"]["parse_error_count"] == 0


def test_failover_paid_http_200_refusal_without_usage_fails_closed_while_http_400_passes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")

    paid_primary = _resolved_route(
        provider="openai",
        model="gpt-5-refuser",
        tier="mid",
        ordinal=0,
        base_url=None,
        api_key_env="OPENAI_API_KEY",
        input_cost_per_1m_tokens=2.0,
        output_cost_per_1m_tokens=8.0,
    )
    local_fallback = _resolved_route(
        provider="ollama",
        model="local-fallback",
        tier="mid",
        ordinal=1,
    )

    monkeypatch.setattr(ai_agent, "_seed_recon", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "refresh_mission_board", lambda *_a, **_kw: None)
    monkeypatch.setattr(ai_agent, "_select_model_route", lambda _settings: paid_primary)
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)

    # Case A: Paid HTTP-200 refusal with missing usage (usage_reported=False, cost_known=False)
    # must fail closed even though secondary route succeeded.
    def _unaccounted_200_factory(candidate: ResolvedModelRoute) -> object:
        class _Client:
            supports_native_tools = True

            def complete(self, **_kwargs: object) -> ModelReply:
                if candidate == paid_primary:
                    return ModelReply(
                        content="Refused without usage metadata.",
                        cost_usd=0.0,
                        usage_reported=False,
                        cost_known=False,
                        route=candidate,
                        refused=True,
                        refusal_reason="content_filter",
                    )
                return ModelReply(
                    content="",
                    tool_calls=(ToolCall(id="ok", name="final", arguments={"summary": "done"}),),
                    route=candidate,
                )

        return _Client()

    ws_fail_closed = tmp_path / "ws-fail-closed"
    with pytest.raises(RuntimeError, match="cannot be cost-accounted"):
        run_ai_web_agent(
            brief_path=brief_path,
            target_url=TARGET_URL,
            settings=AIWebAgentSettings(
                tool_runtime_mode="host",
                tool_runtime=FakeToolRuntime(),
                db_path=tmp_path / "fail-closed.db",
                workspace_dir=ws_fail_closed,
                model_client=ModelRouter(
                    routes=(paid_primary, local_fallback),
                    client_factory=_unaccounted_200_factory,
                ),
                http_client=VulnerableOpenApiHttpClient(),
                stdout=StringIO(),
                max_turns=2,
            ),
        )

    # Case B: Paid HTTP-400 ModelRefusalError (zero-billed, cost_known=True) passes cleanly.
    def _http_400_factory(candidate: ResolvedModelRoute) -> object:
        class _Client:
            supports_native_tools = True

            def complete(self, **_kwargs: object) -> ModelReply:
                if candidate == paid_primary:
                    raise ModelRefusalError(
                        "HTTP 400 policy",
                        refusal_reason="content_policy_violation",
                        status_code=400,
                        route=candidate,
                    )
                return ModelReply(
                    content="",
                    tool_calls=(ToolCall(id="ok", name="final", arguments={"summary": "done"}),),
                    route=candidate,
                )

        return _Client()

    ws_400_ok = tmp_path / "ws-400-ok"
    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "http400.db",
            workspace_dir=ws_400_ok,
            model_client=ModelRouter(
                routes=(paid_primary, local_fallback),
                client_factory=_http_400_factory,
            ),
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=2,
        ),
    )
    events_400 = _read_events(ws_400_ok)
    finished_400 = next(e["payload"] for e in events_400 if e["kind"] == "agent_finished")
    assert finished_400["cost_accounting_complete"] is True
    assert finished_400["cost_usd"] == 0.0


def test_reflection_model_refusal_accounts_failover_cost_and_preserves_cost_accounting_complete(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")

    paid_primary = _resolved_route(
        provider="openai",
        model="gpt-5-primary",
        tier="mid",
        ordinal=0,
        base_url=None,
        api_key_env="OPENAI_API_KEY",
        input_cost_per_1m_tokens=2.0,
        output_cost_per_1m_tokens=8.0,
    )
    paid_secondary = _resolved_route(
        provider="anthropic",
        model="claude-secondary",
        tier="mid",
        ordinal=1,
        base_url=None,
        api_key_env="ANTHROPIC_API_KEY",
        input_cost_per_1m_tokens=3.0,
        output_cost_per_1m_tokens=15.0,
    )

    monkeypatch.setattr(ai_agent, "_seed_recon", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "refresh_mission_board", lambda *_a, **_kw: None)
    monkeypatch.setattr(ai_agent, "_select_model_route", lambda _settings: paid_primary)
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)

    # Case A: Reflection fails over from paid HTTP-200 refusal ($0.005, cost_known=True)
    # to paid HTTP-400 ModelRefusalError -> failover cost is added to agent_finished.cost_usd,
    # cost_accounting_complete stays True, and final reflection error record has cost_known=True.
    def _reflection_failover_refusal_factory(candidate: ResolvedModelRoute) -> object:
        class _Client:
            supports_native_tools = True

            def complete(self, *, messages: Sequence[Any], **_kwargs: object) -> ModelReply:
                system_text = str(messages[0].content) if messages else ""
                if "Extract durable Ravage testing memories" in system_text:
                    if candidate == paid_primary:
                        return ModelReply(
                            content="Refused reflection.",
                            input_tokens=300,
                            output_tokens=10,
                            cost_usd=0.005,
                            usage_reported=True,
                            cost_known=True,
                            response_model=candidate.model,
                            route=candidate,
                            refused=True,
                            refusal_reason="content_filter",
                        )
                    raise ModelRefusalError(
                        "HTTP 400 reflection policy block",
                        refusal_reason="content_policy_violation",
                        status_code=400,
                        route=candidate,
                    )
                return ModelReply(
                    content="",
                    tool_calls=(ToolCall(id="f", name="final", arguments={"summary": "done"}),),
                    input_tokens=400,
                    output_tokens=20,
                    cost_usd=0.003,
                    usage_reported=True,
                    cost_known=True,
                    response_model=candidate.model,
                    route=candidate,
                )

        return _Client()

    ws_ref = tmp_path / "ws-ref-refusal"
    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "ref-refusal.db",
            workspace_dir=ws_ref,
            model_client=ModelRouter(
                routes=(paid_primary, paid_secondary),
                client_factory=_reflection_failover_refusal_factory,
            ),
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=1,
            memory=MemoryRunSettings(mode="write", db_path=tmp_path / "mem-ref.db", min_confidence=0.0),
            memory_explicit=True,
        ),
    )

    events = _read_events(ws_ref)
    finished = next(e["payload"] for e in events if e["kind"] == "agent_finished")
    assert finished["cost_usd"] == pytest.approx(0.008)
    assert finished["cost_accounting_complete"] is True

    reflection_replies = [
        e["payload"]
        for e in events
        if e["kind"] == "model_reply_received" and e["payload"].get("phase") == "memory_reflection"
    ]
    assert len(reflection_replies) == 2
    failover_rec = next(p for p in reflection_replies if p.get("failover_from") is True)
    terminal_rec = next(p for p in reflection_replies if not p.get("failover_from"))
    assert failover_rec["cost_usd"] == pytest.approx(0.005)
    assert failover_rec["cost_known"] is True
    assert terminal_rec["refused"] is True
    assert terminal_rec["cost_known"] is True
    assert terminal_rec["cost_usd"] == 0.0

    # Case B: Non-refusal exception during reflection still records cost_known=False.
    def _reflection_non_refusal_factory(candidate: ResolvedModelRoute) -> object:
        class _Client:
            supports_native_tools = True

            def complete(self, *, messages: Sequence[Any], **_kwargs: object) -> ModelReply:
                system_text = str(messages[0].content) if messages else ""
                if "Extract durable Ravage testing memories" in system_text:
                    raise TimeoutError("reflection socket timeout")
                return ModelReply(
                    content="",
                    tool_calls=(ToolCall(id="f", name="final", arguments={"summary": "done"}),),
                    cost_usd=0.002,
                    usage_reported=True,
                    cost_known=True,
                    response_model=candidate.model,
                    route=candidate,
                )

        return _Client()

    ws_err = tmp_path / "ws-ref-err"
    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "ref-err.db",
            workspace_dir=ws_err,
            model_client=ModelRouter(
                routes=(paid_primary,),
                client_factory=_reflection_non_refusal_factory,
            ),
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=1,
            memory=MemoryRunSettings(mode="write", db_path=tmp_path / "mem-err.db", min_confidence=0.0),
            memory_explicit=True,
        ),
    )
    err_events = _read_events(ws_err)
    err_reflection = next(
        e["payload"]
        for e in err_events
        if e["kind"] == "model_reply_received" and e["payload"].get("phase") == "memory_reflection"
    )
    assert err_reflection["refused"] is False
    assert err_reflection["cost_known"] is False


# ---------------------------------------------------------------------------
# 4. Role-tiered routing (multi-tier and single-tier graceful degradation)
# ---------------------------------------------------------------------------


def test_role_tiered_routing_selects_mid_for_execution_high_for_recovery_low_for_reflection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    memory_db = tmp_path / "memory.db"

    registry = ModelRegistry(
        profiles={
            "tiered-local": ModelProfile(
                routes={
                    "high": [
                        ModelRoute(
                            provider="ollama",
                            model="local-high-70b",
                            base_url="http://127.0.0.1:11434/v1",
                        ),
                    ],
                    "mid": [
                        ModelRoute(
                            provider="ollama",
                            model="local-mid-14b",
                            base_url="http://127.0.0.1:11434/v1",
                        ),
                    ],
                    "low": [
                        ModelRoute(
                            provider="ollama",
                            model="local-low-7b",
                            base_url="http://127.0.0.1:11434/v1",
                        ),
                    ],
                },
            ),
            "single-tier": ModelProfile(
                routes={
                    "mid": [
                        ModelRoute(
                            provider="ollama",
                            model="local-only-mid",
                            base_url="http://127.0.0.1:11434/v1",
                        ),
                    ],
                },
            ),
        }
    )

    seen_calls: list[tuple[str, str]] = []

    def _client_factory(candidate: ResolvedModelRoute) -> object:
        class _RouteStub:
            supports_native_tools = True

            def complete(self, *, messages: Sequence[Any], **_kwargs: object) -> ModelReply:
                system_text = str(messages[0].content) if messages else ""
                seen_calls.append((candidate.selected_tier, candidate.model))
                if "Extract durable Ravage testing memories" in system_text:
                    return ModelReply(
                        content=(
                            "<think>reflecting on observed surface</think>\n"
                            + json.dumps(
                                {
                                    "memories": [
                                        {
                                            "type": "lesson",
                                            "summary": "Tiered reflection persisted cleanly.",
                                            "vuln_class": "sql_injection",
                                            "preconditions": ["Observed /search"],
                                            "recommended_actions": ["Check /search"],
                                            "confidence": 0.9,
                                            "retrieval_text": "search sql_injection",
                                            "redacted_proof": {"source_confirmed_tool_evidence": True},
                                        }
                                    ]
                                }
                            )
                        ),
                        route=candidate,
                    )
                return ModelReply(
                    content="",
                    tool_calls=(ToolCall(id="f", name="final", arguments={"summary": "done"}),),
                    route=candidate,
                )

        return _RouteStub()

    # A. Multi-tier: execution -> mid, reflection -> low (with <think> stripped).
    router_multi = ModelRouter(
        registry=registry,
        profile_name="tiered-local",
        default_tier="mid",
        client_factory=_client_factory,
    )
    mid_route = router_multi.select_route(tier="mid")

    monkeypatch.setattr(ai_agent, "_seed_recon", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "refresh_mission_board", lambda *_a, **_kw: None)
    monkeypatch.setattr(ai_agent, "_select_model_route", lambda _settings: mid_route)
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "select_phase", lambda _state: "exploit")

    ws_multi = tmp_path / "ws-multi"
    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "multi.db",
            workspace_dir=ws_multi,
            model_client=router_multi,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=1,
            memory=MemoryRunSettings(mode="write", db_path=memory_db, min_confidence=0.0),
            memory_explicit=True,
        ),
    )

    assert seen_calls == [
        ("mid", "local-mid-14b"),
        ("low", "local-low-7b"),
    ]
    store = MemoryStore(memory_db)
    try:
        items = store.list_items(statuses=("candidate",), limit=10)
    finally:
        store.close()
    assert any("Tiered reflection persisted cleanly." in item.summary for item in items)

    # B. Multi-tier under recovery specialist role (closure) -> high tier.
    seen_calls.clear()
    ws_recovery = tmp_path / "ws-rec-tier"
    orig_init_recovery = ai_agent._initial_recovery_campaign  # noqa: SLF001

    def _init_closure_recovery(**kwargs: Any) -> Any:
        campaign = orig_init_recovery(**kwargs)
        assert campaign is not None
        campaign.scheduler.role = RecoveryRole.CLOSURE
        return campaign

    def _recovery_http_factory(candidate: ResolvedModelRoute) -> object:
        class _RecoveryRouteStub:
            supports_native_tools = True

            def complete(self, **_kwargs: object) -> ModelReply:
                seen_calls.append((candidate.selected_tier, candidate.model))
                return ModelReply(
                    content="",
                    tool_calls=(
                        ToolCall(id="h1", name="http_request", arguments={"method": "GET", "path": "/check"}),
                    ),
                    route=candidate,
                )

        return _RecoveryRouteStub()

    router_recovery = ModelRouter(
        registry=registry,
        profile_name="tiered-local",
        default_tier="mid",
        client_factory=_recovery_http_factory,
    )
    monkeypatch.setattr(ai_agent, "_initial_recovery_campaign", _init_closure_recovery)
    monkeypatch.setattr(
        ai_agent,
        "execute_action",
        lambda *_a, **_kw: ActionResult(ok=True, observation="ok", outcome="observed"),
    )
    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "rec-tier.db",
            workspace_dir=ws_recovery,
            model_client=router_recovery,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=2,
            recovery_profile="recovery-v1",
        ),
    )
    assert seen_calls[0] == ("high", "local-high-70b")

    # C. Single-tier degrades gracefully for both execution and reflection.
    seen_calls.clear()
    monkeypatch.setattr(ai_agent, "_initial_recovery_campaign", orig_init_recovery)
    router_single = ModelRouter(
        registry=registry,
        profile_name="single-tier",
        default_tier="mid",
        client_factory=_client_factory,
    )
    single_route = router_single.select_route(tier="mid")
    monkeypatch.setattr(ai_agent, "_select_model_route", lambda _settings: single_route)

    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "single.db",
            workspace_dir=tmp_path / "ws-single",
            model_client=router_single,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=1,
            memory=MemoryRunSettings(mode="write", db_path=tmp_path / "mem-single.db", min_confidence=0.0),
            memory_explicit=True,
        ),
    )
    assert seen_calls == [
        ("mid", "local-only-mid"),
        ("mid", "local-only-mid"),
    ]


# ---------------------------------------------------------------------------
# 5. --source-root report forwarding
# ---------------------------------------------------------------------------


def test_write_report_if_requested_forwards_source_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    source_dir = tmp_path / "src-app"
    source_dir.mkdir()
    (source_dir / "app.py").write_text("def index():\n    return 'ok'\n", encoding="utf-8")
    report_path = tmp_path / "out" / "report.sarif"

    captured_kwargs: dict[str, Any] = {}

    def _capture_write_pentest_report(**kwargs: Any) -> None:
        captured_kwargs.update(kwargs)

    monkeypatch.setattr(ai_agent, "_seed_recon", lambda **_kwargs: None)
    monkeypatch.setattr(ai_agent, "write_pentest_report", _capture_write_pentest_report)

    run_ai_web_agent(
        brief_path=brief_path,
        target_url=TARGET_URL,
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=tmp_path / "workspace",
            report_path=report_path,
            source_root=source_dir,
            model_client=_ScriptedNativeClient([]),
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=0,
        ),
    )

    assert captured_kwargs["source_root"] == source_dir.resolve()
    assert captured_kwargs["output_path"] == report_path


# ---------------------------------------------------------------------------
# 6. CLI flags: --autonomous-graph, --graph-entry-mode, --max-tool-calls-per-turn
# ---------------------------------------------------------------------------


def test_cli_autonomous_graph_and_max_tool_calls_wiring_and_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")

    captured_calls: list[dict[str, Any]] = []

    def _fake_autonomous_route(**kwargs: Any) -> object:
        captured_calls.append(kwargs)
        return object()

    monkeypatch.setattr(cli, "_run_autonomous_route_with_final_report", _fake_autonomous_route)

    # 1. --autonomous-graph shorthand expands to agent-graph + direct + max_tool_calls_per_turn=6.
    cli.main(
        [
            "--brief",
            str(brief_path),
            "--target-url",
            TARGET_URL,
            "--workspace-dir",
            str(tmp_path / "ws-ag"),
            "--autonomous-graph",
            "--max-tool-calls-per-turn",
            "6",
        ]
    )
    assert len(captured_calls) == 1
    assert captured_calls[-1]["engine"] == "agent-graph"
    ag_settings = captured_calls[-1]["settings"]
    assert ag_settings.autonomous_route is True
    assert ag_settings.graph_entry_mode == "direct"
    assert ag_settings.max_tool_calls_per_turn == 6

    # 2. Explicit --autonomous-route --autonomous-route-engine agent-graph --graph-entry-mode direct.
    cli.main(
        [
            "--brief",
            str(brief_path),
            "--target-url",
            TARGET_URL,
            "--workspace-dir",
            str(tmp_path / "ws-explicit"),
            "--autonomous-route",
            "--autonomous-route-engine",
            "agent-graph",
            "--graph-entry-mode",
            "direct",
        ]
    )
    assert len(captured_calls) == 2
    explicit_settings = captured_calls[-1]["settings"]
    assert explicit_settings.graph_entry_mode == "direct"
    assert explicit_settings.max_tool_calls_per_turn == DEFAULT_MAX_TOOL_CALLS_PER_TURN

    # 3. Fail-closed combinations exit with code 2 (argparse.error).
    invalid_invocations = [
        ["--autonomous-graph", "--recovery-profile", "recovery-v1"],
        ["--autonomous-graph", "--autonomous-route-engine", "frontier"],
        ["--autonomous-graph", "--graph-entry-mode", "post-base"],
        ["--graph-entry-mode", "direct"],
        ["--autonomous-route", "--autonomous-route-engine", "frontier", "--graph-entry-mode", "direct"],
        ["--max-tool-calls-per-turn", "0"],
        ["--max-tool-calls-per-turn", str(MAX_TOOL_CALLS_PER_TURN_CAP + 1)],
    ]
    for extra_args in invalid_invocations:
        with pytest.raises(SystemExit) as exc_info:
            cli.main(
                [
                    "--brief",
                    str(brief_path),
                    "--target-url",
                    TARGET_URL,
                    "--workspace-dir",
                    str(tmp_path / "ws-invalid"),
                    *extra_args,
                ]
            )
        assert exc_info.value.code == 2, f"expected argparse error for {extra_args}"


def test_local_attack_command_forwards_graph_entry_mode_and_max_tool_calls(
    tmp_path: Path,
) -> None:
    brief = tmp_path / "brief.yaml"
    brief.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")

    parsed = argparse.Namespace(
        brief=brief,
        target_url=TARGET_URL,
        model_config=None,
        model_profile="local-ollama",
        model_tier="mid",
        max_turns=10,
        max_tool_calls_per_turn=5,
        tool_runtime="host",
        tool_image="ravage-kali:latest",
        display="plain",
        tool_recon=False,
        tool_recon_tool=[],
        tool_recon_ports="",
        agent_mode="assessment",
        recovery_profile="off",
        autonomous_route=True,
        autonomous_route_engine="agent-graph",
        autonomous_route_max_requests=24,
        graph_planner_mode=None,
        graph_entry_mode="direct",
        identity=None,
        source_root=None,
        allow_source_to_model=False,
        knowledge_pack=None,
        knowledge_pack_sha256=None,
        knowledge_pack_limit=4,
        knowledge_pack_max_chars=4000,
        authorized_remote_target=False,
        allow_degraded=False,
        allow_paid_models=False,
        show_agent_actions=False,
        allow_empty_description=False,
        traffic_policy="observe",
        traffic_request_profile=None,
        traffic_max_rps=5.0,
        max_physical_requests=100,
        resume_from=None,
        report=False,
    )

    cmd = cli._local_attack_command(  # noqa: SLF001
        parsed=parsed,
        target_url=TARGET_URL,
        db_path=tmp_path / "audit.db",
        workspace_dir=tmp_path / "ws",
        report_path=None,
        profile=GraphOperationalProfileName.STANDARD,
        planner_mode=InvestigationPlannerMode.LEGACY,
        entry_mode=GraphEntryMode.DIRECT,
    )

    assert "--graph-entry-mode" in cmd
    assert cmd[cmd.index("--graph-entry-mode") + 1] == "direct"
    assert "--max-tool-calls-per-turn" in cmd
    assert cmd[cmd.index("--max-tool-calls-per-turn") + 1] == "5"


def test_xben_cli_accepts_autonomous_graph_and_validates_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_settings: list[Any] = []
    monkeypatch.setattr(cli, "run_xben", lambda settings: captured_settings.append(settings))

    cli.main(["xben", "--list", "--autonomous-graph", "--max-tool-calls-per-turn", "3"])
    assert len(captured_settings) == 1
    assert captured_settings[0].autonomous_route is True
    assert captured_settings[0].autonomous_route_engine == "agent-graph"

    for bad_args in (
        ["xben", "--list", "--autonomous-graph", "--autonomous-route-engine", "frontier"],
        ["xben", "--list", "--autonomous-graph", "--recovery-profile", "recovery-v1"],
        ["xben", "--list", "--max-tool-calls-per-turn", "9"],
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main(bad_args)
        assert exc_info.value.code == 2
