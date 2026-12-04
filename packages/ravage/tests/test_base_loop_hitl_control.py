from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from io import StringIO
from typing import TYPE_CHECKING

from ai_agent_fixtures import BRIEF_YAML, ScriptedModelClient, VulnerableOpenApiHttpClient
from ravage.agent_core import ai_agent
from ravage.agent_core.ai_agent import (
    AIWebAgentSettings,
    ChatMessage,
    ModelReply,
    run_ai_web_agent,
)
from ravage.live_dashboard import (
    CONTROL_SIGNAL_FILENAME,
    DashboardSettings,
    write_control_signal,
)
from ravage.run_data.run_manifest import STATUS_AGENT_RUNNING, RunManifest, write_manifest
from ravage.runtime import FakeToolRuntime

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    import pytest
    from ravage.model_core.providers import ResolvedModelRoute


ACTIVE_BRIEF_YAML = BRIEF_YAML.replace(
    "no_destructive_actions: true",
    "no_destructive_actions: false",
)


def _write_signal(workspace_dir: Path, action: str, *, reason: str = "operator_requested") -> None:
    workspace_dir.mkdir(parents=True, exist_ok=True)
    (workspace_dir / CONTROL_SIGNAL_FILENAME).write_text(
        json.dumps(
            {
                "action": action,
                "reason": reason,
                "updated_at": datetime.now(UTC).isoformat(),
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def _read_events(workspace_dir: Path) -> list[dict[str, object]]:
    return [
        json.loads(line)
        for line in (workspace_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _audit_actions(db_path: Path) -> list[str]:
    conn = sqlite3.connect(db_path)
    try:
        return [
            str(row[0])
            for row in conn.execute("SELECT action FROM audit_log ORDER BY id").fetchall()
        ]
    finally:
        conn.close()


class _CancelDuringModelClient(ScriptedModelClient):
    def __init__(self, responses: Sequence[dict[str, object]], *, workspace_dir: Path) -> None:
        super().__init__(responses)
        self._workspace_dir = workspace_dir

    def complete(
        self,
        *,
        messages: Sequence[ChatMessage],
        route: ResolvedModelRoute,
    ) -> ModelReply:
        reply = super().complete(messages=messages, route=route)
        _write_signal(self._workspace_dir, "cancel", reason="stop before action")
        return reply


def test_base_loop_honors_cancel_at_turn_start(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    db_path = tmp_path / "run.db"
    report_path = tmp_path / "report.json"
    _write_signal(workspace, "cancel", reason="operator stop")

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    model = ScriptedModelClient(
        [{"action": "discover_attack_surface", "args": {}, "rationale": "never called"}]
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=db_path,
            workspace_dir=workspace,
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=3,
            report_path=report_path,
        ),
    )

    assert len(model.messages_seen) == 0
    events = _read_events(workspace)
    kinds = [str(event["kind"]) for event in events]
    assert "agent_cancelled_by_operator" in kinds
    assert kinds.count("model_request_started") == kinds.count("model_reply_received") == 0
    assert kinds.count("action_started") == 0

    cancelled = next(e["payload"] for e in events if e["kind"] == "agent_cancelled_by_operator")
    assert cancelled["stage"] == "turn_start"
    assert cancelled["reason"] == "operator stop"

    finished = next(e["payload"] for e in events if e["kind"] == "agent_finished")
    assert finished["status"] == "cancelled"
    assert finished["termination_reason"] == "control_signal_cancel:operator stop"
    assert "agent_cancelled_by_operator" in _audit_actions(db_path)
    assert (workspace / "working_state.json").is_file()
    assert json.loads(report_path.read_text(encoding="utf-8"))["status"] == "cancelled"


def test_base_loop_honors_cancel_before_action_execution(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    db_path = tmp_path / "run.db"
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    model = _CancelDuringModelClient(
        [{"action": "discover_attack_surface", "args": {}, "rationale": "turn 1"}],
        workspace_dir=workspace,
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=db_path,
            workspace_dir=workspace,
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=3,
        ),
    )

    events = _read_events(workspace)
    kinds = [str(event["kind"]) for event in events]
    assert kinds.count("model_request_started") == 1
    assert kinds.count("model_reply_received") == 1
    assert kinds.count("action_started") == 0
    assert "agent_cancelled_by_operator" in kinds

    cancelled = next(e["payload"] for e in events if e["kind"] == "agent_cancelled_by_operator")
    assert cancelled["stage"] == "before_action"
    assert cancelled["reason"] == "stop before action"

    finished = next(e["payload"] for e in events if e["kind"] == "agent_finished")
    assert finished["status"] == "cancelled"
    assert finished["termination_reason"] == "control_signal_cancel:stop before action"
    assert "agent_cancelled_by_operator" in _audit_actions(db_path)
    assert (workspace / "working_state.json").is_file()


def test_base_loop_honors_pause_then_resume_cleanly(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    db_path = tmp_path / "run.db"
    _write_signal(workspace, "pause", reason="operator inspecting")

    polls = 0

    def _fake_sleep(_seconds: float) -> None:
        nonlocal polls
        polls += 1
        if polls >= 2:
            _write_signal(workspace, "resume", reason="operator resumed")

    monkeypatch.setattr(ai_agent, "CONTROL_SIGNAL_POLL_INTERVAL_SECONDS", 0.005)
    monkeypatch.setattr(ai_agent.time, "sleep", _fake_sleep)
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    model = ScriptedModelClient(
        [{"action": "final", "args": {"summary": "done after resume"}, "rationale": "done"}]
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=db_path,
            workspace_dir=workspace,
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=1,
        ),
    )

    assert polls == 2
    events = _read_events(workspace)
    kinds = [str(event["kind"]) for event in events]
    assert "agent_paused_by_operator" in kinds
    assert "agent_resumed_by_operator" in kinds
    assert "agent_cancelled_by_operator" not in kinds
    assert kinds.index("agent_paused_by_operator") < kinds.index("agent_resumed_by_operator")
    assert kinds.index("agent_resumed_by_operator") < kinds.index("model_request_started")
    assert kinds.count("model_request_started") == kinds.count("model_reply_received") == 1
    assert kinds.count("action_started") == 1

    audit_actions = _audit_actions(db_path)
    assert "agent_paused_by_operator" in audit_actions
    assert "agent_resumed_by_operator" in audit_actions
    assert (workspace / "working_state.json").is_file()


def test_base_loop_honors_cancel_while_paused(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    db_path = tmp_path / "run.db"
    _write_signal(workspace, "pause", reason="hold")

    polls = 0

    def _fake_sleep(_seconds: float) -> None:
        nonlocal polls
        polls += 1
        if polls >= 2:
            _write_signal(workspace, "cancel", reason="abort while paused")

    monkeypatch.setattr(ai_agent, "CONTROL_SIGNAL_POLL_INTERVAL_SECONDS", 0.005)
    monkeypatch.setattr(ai_agent.time, "sleep", _fake_sleep)

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    model = ScriptedModelClient(
        [{"action": "discover_attack_surface", "args": {}, "rationale": "never called"}]
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=db_path,
            workspace_dir=workspace,
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=2,
        ),
    )

    events = _read_events(workspace)
    kinds = [str(event["kind"]) for event in events]
    assert "agent_paused_by_operator" in kinds
    assert "agent_cancelled_by_operator" in kinds
    assert "agent_resumed_by_operator" not in kinds
    assert kinds.count("model_request_started") == 0
    assert kinds.count("action_started") == 0
    finished = next(e["payload"] for e in events if e["kind"] == "agent_finished")
    assert finished["status"] == "cancelled"
    assert finished["termination_reason"] == "control_signal_cancel:abort while paused"


def test_base_loop_pause_timeout_exits_cleanly(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    db_path = tmp_path / "run.db"
    _write_signal(workspace, "pause", reason="forgotten pause")

    monkeypatch.setattr(ai_agent, "CONTROL_SIGNAL_POLL_INTERVAL_SECONDS", 0.005)
    monkeypatch.setattr(ai_agent, "CONTROL_SIGNAL_MAX_PAUSE_SECONDS", 0.015)

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    model = ScriptedModelClient(
        [{"action": "discover_attack_surface", "args": {}, "rationale": "never called"}]
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=db_path,
            workspace_dir=workspace,
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=2,
        ),
    )

    events = _read_events(workspace)
    kinds = [str(event["kind"]) for event in events]
    assert "agent_paused_by_operator" in kinds
    assert "agent_cancelled_by_operator" in kinds
    assert kinds.count("model_request_started") == 0
    assert kinds.count("action_started") == 0
    finished = next(e["payload"] for e in events if e["kind"] == "agent_finished")
    assert finished["status"] == "cancelled"
    assert finished["termination_reason"] == "control_signal_pause_timeout"


def test_base_loop_matches_live_dashboard_write_control_signal_schema(tmp_path: Path) -> None:
    run_dir = tmp_path / "run-hitl"
    workspace = run_dir / "workspace"
    workspace.mkdir(parents=True)
    write_manifest(
        run_dir,
        RunManifest(
            run_id="run-hitl",
            status=STATUS_AGENT_RUNNING,
            target_url="http://127.0.0.1:8765",
        ),
    )
    receipt = write_control_signal(
        DashboardSettings(workspace_dir=workspace),
        "cancel",
        reason="cockpit cancel button",
    )
    assert receipt["ok"] is True

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    model = ScriptedModelClient(
        [{"action": "discover_attack_surface", "args": {}, "rationale": "never called"}]
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=run_dir / "audit.db",
            workspace_dir=workspace,
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=2,
        ),
    )

    events = _read_events(workspace)
    finished = next(e["payload"] for e in events if e["kind"] == "agent_finished")
    assert finished["status"] == "cancelled"
    assert finished["termination_reason"] == "control_signal_cancel:cockpit cancel button"


def test_base_loop_before_action_cancel_closes_pending_recovery_request(tmp_path: Path) -> None:
    from ravage.agent_core.recovery_runtime import RecoveryCampaign

    workspace = tmp_path / "workspace"
    db_path = tmp_path / "run.db"
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    model = _CancelDuringModelClient(
        [{"action": "discover_attack_surface", "args": {}, "rationale": "turn 1"}],
        workspace_dir=workspace,
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=db_path,
            workspace_dir=workspace,
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=4,
            recovery_profile="recovery-v1",
        ),
    )

    recovery_path = workspace / "recovery-state.json"
    assert recovery_path.is_file()
    reloaded = RecoveryCampaign.from_json(
        json.loads(recovery_path.read_text(encoding="utf-8")),
        target_url="http://127.0.0.1:8765",
        max_model_requests=4,
    )
    assert reloaded.has_pending_model_request is False
    assert reloaded.interrupted_model_requests == 1
    assert reloaded.scheduler.total_model_requests == 1

    events = _read_events(workspace)
    kinds = [str(event["kind"]) for event in events]
    assert kinds.count("model_request_started") == 1
    assert kinds.count("model_reply_received") == 1
    assert kinds.count("action_started") == 0
    assert "agent_cancelled_by_operator" in kinds
    finished = next(e["payload"] for e in events if e["kind"] == "agent_finished")
    assert finished["status"] == "cancelled"
    assert finished["termination_reason"] == "control_signal_cancel:stop before action"
    assert finished["interrupted_model_requests"] == 1
    assert finished["global_model_requests"] == 1
