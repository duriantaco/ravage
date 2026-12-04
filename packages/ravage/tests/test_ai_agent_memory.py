from __future__ import annotations

import json
import sqlite3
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
from ravage.memory import MemoryItem, MemoryRunSettings, MemoryStore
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


class _CostlyScriptedModelClient(ScriptedModelClient):
    def complete(
        self,
        *,
        messages: Sequence[ChatMessage],
        route: ResolvedModelRoute,
    ) -> ModelReply:
        reply = super().complete(messages=messages, route=route)
        return ModelReply(content=reply.content, cost_usd=1.0)


def test_ai_web_memory_read_injects_only_verified_or_promoted_memories(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    memory_db = tmp_path / "memory.db"
    store = MemoryStore(memory_db)
    try:
        store.add_item(
            MemoryItem.new(
                type="lesson",
                status="candidate",
                summary="Candidate hint should not be injected",
                confidence=0.99,
            )
        )
        verified_id = store.add_item(
            MemoryItem.new(
                type="playbook",
                status="verified",
                summary="When /api/admin appears, test JWT tampering with tool evidence.",
                vuln_class="jwt",
                target_fingerprint={"objectives": ["sql_injection"]},
                recommended_actions=["Use test_jwt_tamper only after a JWT is observed."],
                confidence=0.8,
            )
        )
    finally:
        store.close()

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    model = ScriptedModelClient(
        [{"action": "final", "args": {"summary": "done"}, "rationale": "done"}]
    )
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=tmp_path / "workspace",
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            memory=MemoryRunSettings(mode="read", db_path=memory_db, min_confidence=0.0),
            memory_explicit=True,
            max_turns=1,
        ),
    )

    events = [
        json.loads(line)
        for line in (tmp_path / "workspace" / "events.jsonl").read_text().splitlines()
    ]
    finished = next(event["payload"] for event in events if event["kind"] == "agent_finished")
    assert finished["finding_count"] == 0
    assert finished["finding_record_path"] == str(
        tmp_path / "workspace" / "events.jsonl"
    )
    assert finished["audit_path"] == str(tmp_path / "run.db")
    assert finished["flag_objective"] is False
    assert finished["status"] == "incomplete"
    assert finished["termination_reason"] == "max_turns_reached"
    assert "report_path" not in finished

    first_request_text = "\n".join(message.content for message in model.messages_seen[0])
    assert "MEMORY_HINTS" in first_request_text
    assert verified_id in first_request_text
    assert "Candidate hint should not be injected" not in first_request_text


def test_ai_web_memory_write_stores_reflection_candidates_after_confirmed_evidence(
    tmp_path: Path,
) -> None:
    memory_db = tmp_path / "memory.db"
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(BRIEF_YAML, encoding="utf-8")
    model = ScriptedModelClient(
        [
            {"action": "discover_attack_surface", "args": {}, "rationale": "map routes"},
            {
                "action": "test_sqli_param",
                "args": {
                    "path": "/search",
                    "method": "GET",
                    "param": "q",
                    "location": "query",
                },
                "rationale": "probe q",
            },
            {
                "action": "report_sqli",
                "args": {"path": "/search", "param": "q"},
                "rationale": "confirmed",
            },
            {
                "memories": [
                    {
                        "type": "playbook",
                        "summary": (
                            "When /search has q, confirm SQL injection with typed tool evidence."
                        ),
                        "vuln_class": "sql_injection",
                        "target_fingerprint": {
                            "objectives": ["sql_injection"],
                            "route_names": ["/search"],
                            "parameter_names": ["q"],
                        },
                        "preconditions": ["A /search route exposes a q parameter."],
                        "recommended_actions": ["Run test_sqli_param on /search q."],
                        "negative_actions": ["Do not report before confirmed=true."],
                        "evidence_requirements": ["tool_test_sqli_param confirmed=true"],
                        "confidence": 0.8,
                        "retrieval_text": "/search q sql_injection test_sqli_param",
                        "redacted_proof": {
                            "source_confirmed_tool_evidence": True,
                            "flag": "flag{raw_should_be_redacted}",
                        },
                        "replay_command": None,
                        "expires_at": None,
                    }
                ]
            },
        ]
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=tmp_path / "workspace",
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            memory=MemoryRunSettings(mode="write", db_path=memory_db, min_confidence=0.0),
            memory_explicit=True,
            max_turns=3,
        ),
    )

    store = MemoryStore(memory_db)
    try:
        candidates = store.list_items(statuses=("candidate",), limit=10)
        exported = json.dumps(store.export_redacted(), sort_keys=True)
    finally:
        store.close()

    assert len(candidates) == 1
    assert candidates[0].type == "playbook"
    assert "raw_should_be_redacted" not in exported
    assert "flag{REDACTED}" in exported


def test_retrieved_memory_cannot_bypass_evidence_gate(tmp_path: Path) -> None:
    memory_db = tmp_path / "memory.db"
    store = MemoryStore(memory_db)
    try:
        memory_id = store.add_item(
            MemoryItem.new(
                type="playbook",
                status="promoted",
                summary="Advisory memory says /search q may be injectable.",
                vuln_class="sql_injection",
                target_fingerprint={"objectives": ["sql_injection"]},
                recommended_actions=["Use report_sqli only after test_sqli_param confirms."],
                confidence=0.9,
                redacted_proof={
                    "source_confirmed_tool_evidence": True,
                    "replay_passed": True,
                },
            )
        )
    finally:
        store.close()

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(BRIEF_YAML, encoding="utf-8")
    db_path = tmp_path / "run.db"
    model = ScriptedModelClient(
        [
            {
                "action": "report_sqli",
                "args": {"path": "/search", "param": "q"},
                "rationale": "try from memory",
            },
        ]
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=db_path,
            workspace_dir=tmp_path / "workspace",
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            memory=MemoryRunSettings(mode="read", db_path=memory_db, min_confidence=0.0),
            memory_explicit=True,
            max_turns=1,
        ),
    )

    conn = sqlite3.connect(db_path)
    try:
        finding_count = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    finally:
        conn.close()
    store = MemoryStore(memory_db)
    try:
        memory = store.get_item(memory_id)
    finally:
        store.close()

    assert finding_count == 0
    assert memory is not None
    assert memory.failure_count == 1


def test_ai_web_memory_records_model_provenance(tmp_path: Path) -> None:
    memory_db = tmp_path / "memory.db"
    store = MemoryStore(memory_db)
    try:
        injected_id = store.add_item(
            MemoryItem.new(
                type="lesson",
                status="verified",
                summary="Use confirmed tool evidence before reporting.",
                target_fingerprint={"objectives": ["sql_injection"]},
                confidence=0.8,
            )
        )
    finally:
        store.close()

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    model = ScriptedModelClient(
        [
            {"action": "discover_attack_surface", "args": {}, "rationale": "map routes"},
            {
                "action": "test_sqli_param",
                "args": {
                    "path": "/search",
                    "method": "GET",
                    "param": "q",
                    "location": "query",
                },
                "rationale": "probe q",
            },
            {
                "action": "report_sqli",
                "args": {"path": "/search", "param": "q"},
                "rationale": "confirmed",
            },
            {
                "memories": [
                    {
                        "type": "playbook",
                        "summary": "When /search has q, run test_sqli_param before report_sqli.",
                        "vuln_class": "sql_injection",
                        "target_fingerprint": {
                            "objectives": ["sql_injection"],
                            "route_names": ["/search"],
                            "parameter_names": ["q"],
                        },
                        "preconditions": ["A /search route exposes q."],
                        "recommended_actions": ["Run test_sqli_param on /search q."],
                        "negative_actions": ["Do not report before confirmed=true."],
                        "evidence_requirements": ["tool_test_sqli_param confirmed=true"],
                        "confidence": 0.8,
                        "retrieval_text": "/search q sql_injection",
                        "redacted_proof": {"source_confirmed_tool_evidence": True},
                        "replay_command": None,
                        "expires_at": None,
                    }
                ]
            },
        ]
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=tmp_path / "workspace",
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            memory=MemoryRunSettings(mode="learn", db_path=memory_db, min_confidence=0.0),
            memory_explicit=True,
            max_turns=3,
        ),
    )

    conn = sqlite3.connect(memory_db)
    try:
        produced = conn.execute(
            """
            SELECT producer_profile, producer_tier, producer_provider, producer_model
            FROM memory_items
            WHERE type = 'playbook'
            """
        ).fetchone()
        source = conn.execute(
            """
            SELECT producer_profile, producer_tier, producer_provider, producer_model
            FROM memory_sources
            WHERE source_type = 'audit_db'
            """
        ).fetchone()
        usage = conn.execute(
            """
            SELECT consumer_profile, consumer_tier, consumer_provider, consumer_model
            FROM memory_usage
            WHERE memory_id = ? AND phase = 'retrieval'
            """,
            (injected_id,),
        ).fetchone()
    finally:
        conn.close()

    assert produced == ("local-ollama", "mid", "ollama", "qwen2.5-coder:14b")
    assert source == ("local-ollama", "mid", "ollama", "qwen2.5-coder:14b")
    assert usage == ("local-ollama", "mid", "ollama", "qwen2.5-coder:14b")


def test_agent_finished_reports_max_turns_as_incomplete(tmp_path: Path) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(BRIEF_YAML, encoding="utf-8")
    model = ScriptedModelClient(
        [{"action": "discover_attack_surface", "args": {}, "rationale": "map routes"}]
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=tmp_path / "workspace",
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=1,
            report_path=tmp_path / "report.json",
        ),
    )

    events = [
        json.loads(line)
        for line in (tmp_path / "workspace" / "events.jsonl").read_text().splitlines()
    ]
    started = next(event["payload"] for event in events if event["kind"] == "agent_started")
    finished = next(event["payload"] for event in events if event["kind"] == "agent_finished")
    saved = json.loads((tmp_path / "workspace" / "working_state.json").read_text())

    assert started["flag_objective"] is False
    assert finished["status"] == "incomplete"
    assert finished["termination_reason"] == "max_turns_reached"
    assert json.loads((tmp_path / "report.json").read_text())["status"] == "incomplete"
    assert saved["state"]["surface"]["flag_objective"] is False
    assert all(
        task["id"] != "flag-and-secret-sweep" for task in saved["state"]["tasks"]
    )


def test_agent_finished_reports_cost_budget_as_incomplete(tmp_path: Path) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(BRIEF_YAML, encoding="utf-8")
    model = _CostlyScriptedModelClient(
        [{"action": "discover_attack_surface", "args": {}, "rationale": "map routes"}]
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=tmp_path / "workspace",
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            max_turns=2,
            report_path=tmp_path / "report.json",
        ),
    )

    events = [
        json.loads(line)
        for line in (tmp_path / "workspace" / "events.jsonl").read_text().splitlines()
    ]
    finished = next(event["payload"] for event in events if event["kind"] == "agent_finished")

    assert any(event["kind"] == "cost_budget_exhausted" for event in events)
    assert finished["status"] == "incomplete"
    assert finished["termination_reason"] == "cost_budget_exhausted"
    assert json.loads((tmp_path / "report.json").read_text())["status"] == "incomplete"


def test_target_memory_fingerprint_extracts_sanitized_signals_without_secrets() -> None:
    from ravage.agent_core.agent_state import AgentState

    jwt_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0In0.sig123456"  # noqa: S105
    state = AgentState(
        phase="exploit",
        surface={
            "authenticated": True,
            "pages": [
                {
                    "url": f"http://127.0.0.1:8765/api/users/42?token={jwt_token}&flag=flag{{top_secret}}",
                    "headers": {
                        "Server": "Werkzeug/3.0.1 Python/3.12",
                        "X-Powered-By": "Flask",
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {jwt_token}",
                        "WWW-Authenticate": 'Bearer realm="api"',
                    },
                    "query_parameter_names": ["q", "sort"],
                },
                {
                    "url": f"http://127.0.0.1:8765/reset/{jwt_token}",
                    "headers": {"Server": "nginx/1.25.0"},
                },
            ],
            "endpoints": [
                {"url": "http://127.0.0.1:8765/graphql", "hints": ["api", "graphql"]},
                {"url": "http://127.0.0.1:8765/login", "hints": ["auth"]},
            ],
            "forms": [
                {
                    "action": "http://127.0.0.1:8765/login",
                    "categories": ["auth"],
                    "inputs": [{"name": "username", "type": "text"}, {"name": "password", "type": "password"}],
                    "file_fields": [],
                }
            ],
            "cookies": [{"name": "session_jwt", "value": jwt_token, "hints": ["jwt"]}],
            "technologies": [{"name": "python", "evidence": "Werkzeug"}],
        },
    )

    fp = ai_agent._target_memory_fingerprint(  # noqa: SLF001
        state,
        target_url="http://127.0.0.1:8765",
        objectives=["sql_injection"],
    )
    rendered = json.dumps(fp, sort_keys=True)

    assert "/api/users/{id}" in fp["route_names"]
    assert "/graphql" in fp["route_names"]
    assert "/api" in fp["route_prefixes"]
    assert "q" in fp["parameter_names"]
    assert "werkzeug" in fp["servers"]
    assert "nginx" in fp["servers"]
    assert "flask" in fp["technologies"]
    assert "graphql" in fp["technologies"]
    assert {"api", "auth_form", "authenticated", "cookies", "forms", "graphql", "json_api", "jwt"}.issubset(
        set(fp["signals"])  # type: ignore[arg-type]
    )
    assert fp["objectives"] == ["sql_injection"]
    assert jwt_token not in rendered
    assert "top_secret" not in rendered
    assert "sig123456" not in rendered


def test_ai_web_memory_retrieval_boosts_matching_target_uses_real_run_id_and_deduplicates_usage(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    memory_db = tmp_path / "memory.db"
    store = MemoryStore(memory_db)
    try:
        unrelated_id = store.add_item(
            MemoryItem.new(
                type="lesson",
                status="verified",
                summary="Unrelated WordPress XMLRPC note",
                vuln_class="misconfiguration",
                target_fingerprint={
                    "technologies": ["wordpress"],
                    "route_names": ["/xmlrpc.php"],
                },
                confidence=0.99,
            )
        )
        matching_id = store.add_item(
            MemoryItem.new(
                type="playbook",
                status="verified",
                summary="SQL injection playbook for /search q parameter",
                vuln_class="sql_injection",
                target_fingerprint={
                    "objectives": ["sql_injection"],
                    "route_names": ["/search"],
                    "parameter_names": ["q"],
                },
                recommended_actions=["Probe /search q with differential SQLi checks."],
                confidence=0.60,
            )
        )
    finally:
        store.close()

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    model = ScriptedModelClient(
        [
            {"action": "discover_attack_surface", "args": {}, "rationale": "turn 1"},
            {"action": "discover_attack_surface", "args": {}, "rationale": "turn 2"},
            {"action": "discover_attack_surface", "args": {}, "rationale": "turn 3"},
        ]
    )
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)

    open_count = 0
    original_init = MemoryStore.__init__

    def _counting_init(self: MemoryStore, path: Path) -> None:
        nonlocal open_count
        if path == memory_db:
            open_count += 1
        original_init(self, path)

    monkeypatch.setattr(MemoryStore, "__init__", _counting_init)

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=tmp_path / "workspace",
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            memory=MemoryRunSettings(mode="read", db_path=memory_db, min_confidence=0.0),
            memory_explicit=True,
            max_turns=3,
        ),
    )

    user_payload = json.loads(model.messages_seen[0][-1].content)
    hint_ids = [item["memory_id"] for item in user_payload["memory_hints"]["items"]]
    assert hint_ids[0] == matching_id
    assert unrelated_id in hint_ids

    conn = sqlite3.connect(memory_db)
    try:
        retrieval_rows = conn.execute(
            """
            SELECT memory_id, run_id, COUNT(*)
            FROM memory_usage
            WHERE phase = 'retrieval'
            GROUP BY memory_id, run_id
            """
        ).fetchall()
    finally:
        conn.close()

    assert retrieval_rows
    for _mem_id, run_id, count in retrieval_rows:
        assert run_id == "77777777-7777-4777-8777-777777777777"
        assert run_id != "agent-run"
        assert count == 1
    # 3 turns with unchanged (fingerprint, phase) open MemoryStore once for retrieval + once for end-of-run feedback.
    assert open_count <= 2


def test_production_reflection_runs_when_settings_model_client_is_none_with_structured_prompt(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    memory_db = tmp_path / "memory.db"
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")

    live_client = ScriptedModelClient(
        [
            {"action": "final", "args": {"summary": "assessed"}, "rationale": "done"},
            {
                "memories": [
                    {
                        "type": "playbook",
                        "summary": "Production reflection memory persisted via live client.",
                        "vuln_class": "sql_injection",
                        "preconditions": ["Observed /search endpoint"],
                        "recommended_actions": ["Test /search with differential queries."],
                        "confidence": 0.85,
                        "retrieval_text": "search sql_injection differential",
                        "redacted_proof": {"source_confirmed_tool_evidence": True},
                    }
                ]
            },
        ]
    )
    monkeypatch.setattr(ai_agent, "ChatClient", lambda _route: live_client)
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=tmp_path / "workspace",
            model_client=None,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            memory=MemoryRunSettings(mode="write", db_path=memory_db, min_confidence=0.0),
            memory_explicit=True,
            max_turns=1,
        ),
    )

    assert len(live_client.messages_seen) == 2
    reflection_messages = live_client.messages_seen[1]
    reflection_user = json.loads(reflection_messages[-1].content)
    assert reflection_user["run_id"] == "77777777-7777-4777-8777-777777777777"
    assert reflection_user["objectives"] == ["sql_injection"]
    assert "target_fingerprint" in reflection_user
    assert "observed_surface" in reflection_user
    assert "confirmed_findings" in reflection_user
    assert "completed_tasks" in reflection_user
    assert reflection_user["captured_flags_count"] == 0

    store = MemoryStore(memory_db)
    try:
        candidates = store.list_items(statuses=("candidate",), limit=10)
    finally:
        store.close()
    assert len(candidates) == 1
    assert candidates[0].summary == "Production reflection memory persisted via live client."

    conn = sqlite3.connect(memory_db)
    try:
        source_run_id = conn.execute(
            "SELECT source_run_id FROM memory_sources WHERE memory_id = ?",
            (candidates[0].memory_id,),
        ).fetchone()[0]
    finally:
        conn.close()
    assert source_run_id == "77777777-7777-4777-8777-777777777777"


def test_reflection_respects_cost_budget_and_skips_when_exhausted(tmp_path: Path) -> None:
    memory_db = tmp_path / "memory.db"
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(BRIEF_YAML, encoding="utf-8")
    model = _CostlyScriptedModelClient(
        [
            {"action": "discover_attack_surface", "args": {}, "rationale": "hit budget"},
            {"memories": [{"type": "lesson", "summary": "Should never be written"}]},
        ]
    )

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=tmp_path / "workspace",
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            memory=MemoryRunSettings(mode="write", db_path=memory_db, min_confidence=0.0),
            memory_explicit=True,
            max_turns=2,
        ),
    )

    assert len(model.messages_seen) == 1
    assert not memory_db.exists()


def test_reflection_redacts_prompt_when_authenticated(tmp_path: Path) -> None:
    from ravage.agent_core.agent_state import AgentState
    from ravage.model_core.providers import ResolvedModelRoute

    class _FakeAuth:
        def __init__(self) -> None:
            self.prompt_calls = 0
            self.text_calls = 0
            self.redact_calls = 0

        def redact(self, value: object) -> object:
            self.redact_calls += 1
            serialized = json.dumps(value, sort_keys=True).replace("SECRET_TOKEN", "[REDACTED]")
            return json.loads(serialized)

        def redact_prompt_text(self, text: str) -> str:
            self.text_calls += 1
            return text.replace("SECRET_TOKEN", "[REDACTED]")

        def redact_prompt(self, value: object) -> object:
            self.prompt_calls += 1
            serialized = json.dumps(value, sort_keys=True).replace("SECRET_TOKEN", "[REDACTED]")
            return json.loads(serialized)

    auth = _FakeAuth()
    client = ScriptedModelClient(
        [
            {
                "memories": [
                    {
                        "type": "lesson",
                        "summary": "Authenticated workflow lesson using SECRET_TOKEN",
                        "preconditions": ["Cookie contains SECRET_TOKEN"],
                        "target_fingerprint": {"route_names": ["/admin"], "note": "SECRET_TOKEN"},
                        "confidence": 0.75,
                    }
                ]
            }
        ]
    )
    route = ResolvedModelRoute(
        requested_tier="mid",
        selected_tier="mid",
        ordinal=0,
        provider="ollama",
        model="qwen2.5-coder:14b",
        base_url="http://127.0.0.1:11434/v1",
        api_key_env=None,
        missing_env=(),
        reasoning_effort=None,
        max_output_tokens=2048,
        output_token_limit_parameter="max_tokens",
        input_cost_per_1m_tokens=None,
        output_cost_per_1m_tokens=None,
        timeout_seconds=30,
        max_retries=1,
    )
    memory_db = tmp_path / "memory.db"
    state = AgentState(
        turn=2,
        flags=["flag{never_expose_me}"],
        surface={"candidate_workflows": [{"name": "auth workflow SECRET_TOKEN"}]},
        tasks=[{"id": "auth-check", "status": "done"}],
    )
    settings = AIWebAgentSettings(
        memory=MemoryRunSettings(mode="write", db_path=memory_db, min_confidence=0.0),
        authentication=auth,  # type: ignore[arg-type]
    )

    ai_agent._write_reflection_memories(  # noqa: SLF001
        settings=settings,
        route=route,
        client=client,
        db_path=memory_db,
        audit_db_path=tmp_path / "audit.db",
        run_id="run-auth-1",
        state=state,
    )

    assert auth.text_calls == 1
    assert auth.prompt_calls == 1
    assert auth.redact_calls == 1
    sent_user = client.messages_seen[0][-1].content
    assert "SECRET_TOKEN" not in sent_user
    assert "never_expose_me" not in sent_user
    assert '"captured_flags_count":1' in sent_user

    store = MemoryStore(memory_db)
    try:
        items = store.list_items(statuses=("candidate",), limit=5)
    finally:
        store.close()
    assert len(items) == 1
    stored_text = json.dumps(
        {
            "summary": items[0].summary,
            "preconditions": items[0].preconditions,
            "target_fingerprint": items[0].target_fingerprint,
        },
        sort_keys=True,
    )
    assert "SECRET_TOKEN" not in stored_text
    assert "[REDACTED]" in stored_text


def test_reflection_findings_scoped_to_engagement_and_filters_unsafe_param_names(
    tmp_path: Path,
) -> None:
    from uuid import UUID

    from ravage.run_data.audit import AuditStore

    audit_db = tmp_path / "shared-audit.db"
    eng_a = UUID("11111111-1111-4111-8111-111111111111")
    eng_b = UUID("22222222-2222-4222-8222-222222222222")
    jwt_param = "eyJhbGciOiJIUzI1NiJ9.eyJhIjoiYiJ9.sig123456"  # noqa: S105

    audit = AuditStore(audit_db)
    try:
        audit.record_finding_payload(
            finding_id="f-a",
            engagement_id=eng_a,
            vuln_class="sql_injection",
            status="confirmed",
            validator_vote="confirm",
            payload={
                "finding_id": "f-a",
                "engagement_id": str(eng_a),
                "vuln_class": "sql_injection",
                "endpoint": {
                    "url": "http://127.0.0.1:8765/search",
                    "method": "GET",
                    "params": [
                        {"name": "q", "location": "query"},
                        {"name": jwt_param, "location": "query"},
                        {"name": "invalid param name!", "location": "query"},
                    ],
                },
                "exploit_steps": [
                    {
                        "http_request": "GET /search?q=test HTTP/1.1",
                        "response_snippet": "syntax error",
                        "indicator": "error_marker",
                    }
                ],
                "proof": {
                    "http_request_final": "GET /search?q=test HTTP/1.1",
                    "response_final": "syntax error",
                    "impact_description": "Confirmed issue on /search",
                },
                "status": "confirmed",
                "validator_vote": "confirm",
            },
        )
        audit.record_finding_payload(
            finding_id="f-b",
            engagement_id=eng_b,
            vuln_class="ssrf",
            status="confirmed",
            validator_vote="confirm",
            payload={
                "finding_id": "f-b",
                "engagement_id": str(eng_b),
                "vuln_class": "ssrf",
                "endpoint": {
                    "url": "http://127.0.0.1:8765/other-tenant",
                    "method": "POST",
                    "params": [{"name": "url", "location": "body"}],
                },
                "exploit_steps": [
                    {
                        "http_request": "POST /other-tenant HTTP/1.1",
                        "response_snippet": "fetched",
                        "indicator": "fetch_marker",
                    }
                ],
                "proof": {
                    "http_request_final": "POST /other-tenant HTTP/1.1",
                    "response_final": "fetched",
                    "impact_description": "Other engagement finding",
                },
                "status": "confirmed",
                "validator_vote": "confirm",
            },
        )
    finally:
        audit.close()

    scoped = ai_agent._confirmed_findings_summary_for_reflection(  # noqa: SLF001
        audit_db,
        engagement_id=str(eng_a),
    )
    assert len(scoped) == 1
    assert scoped[0]["vuln_class"] == "sql_injection"
    assert scoped[0]["endpoint"]["param_names"] == ["q"]
    assert "other-tenant" not in json.dumps(scoped)


def test_reflection_cost_reconciles_into_agent_finished_and_learn_mode_records_feedback(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    memory_db = tmp_path / "memory.db"
    store = MemoryStore(memory_db)
    try:
        seeded_id = store.add_item(
            MemoryItem.new(
                type="lesson",
                status="verified",
                summary="Check /search q parameter",
                target_fingerprint={"objectives": ["sql_injection"]},
                confidence=0.8,
            )
        )
    finally:
        store.close()

    class _MeteredScriptedClient(ScriptedModelClient):
        def __init__(self, responses: Sequence[dict[str, object]], costs: Sequence[float]) -> None:
            super().__init__(responses)
            self._costs = list(costs)

        def complete(
            self,
            *,
            messages: Sequence[ChatMessage],
            route: ResolvedModelRoute,
        ) -> ModelReply:
            reply = super().complete(messages=messages, route=route)
            cost = self._costs.pop(0)
            return ModelReply(
                content=reply.content,
                input_tokens=100,
                cached_input_tokens=20,
                cache_creation_input_tokens=32,
                output_tokens=40,
                cost_usd=cost,
                usage_reported=True,
                cost_known=True,
            )

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    model = _MeteredScriptedClient(
        [
            {"action": "final", "args": {"summary": "done"}, "rationale": "done"},
            {
                "memories": [
                    {
                        "type": "playbook",
                        "summary": "Learned playbook with metered cost",
                        "confidence": 0.8,
                    }
                ]
            },
        ],
        costs=[0.12, 0.05],
    )
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=tmp_path / "workspace",
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            memory=MemoryRunSettings(mode="learn", db_path=memory_db, min_confidence=0.0),
            memory_explicit=True,
            max_turns=1,
        ),
    )

    events = [
        json.loads(line)
        for line in (tmp_path / "workspace" / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    kinds = [event["kind"] for event in events]
    assert kinds.count("model_request_started") == 2
    assert kinds.count("model_reply_received") == 2
    reply_events = [event["payload"] for event in events if event["kind"] == "model_reply_received"]
    reflection_reply_index = next(
        idx
        for idx, event in enumerate(events)
        if event["kind"] == "model_reply_received"
        and event["payload"].get("phase") == "memory_reflection"
    )
    finished_index = kinds.index("agent_finished")
    assert reflection_reply_index < finished_index
    assert reply_events[1]["cache_creation_input_tokens"] == 32

    finished = events[finished_index]["payload"]
    assert finished["cost_usd"] == 0.17
    assert finished["cost_accounting_complete"] is True

    # Learn mode closes feedback loop on retrieved memories as well.
    conn = sqlite3.connect(memory_db)
    try:
        phases = {
            row[0]
            for row in conn.execute(
                "SELECT phase FROM memory_usage WHERE memory_id = ?",
                (seeded_id,),
            ).fetchall()
        }
    finally:
        conn.close()
    assert {"retrieval", "feedback"}.issubset(phases)


def test_paid_reflection_unaccountable_reply_marks_accounting_incomplete(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from ravage.model_core.providers import ResolvedModelRoute

    paid_route = ResolvedModelRoute(
        requested_tier="mid",
        selected_tier="mid",
        ordinal=0,
        provider="openai",
        model="gpt-5.4",
        base_url="https://api.openai.com/v1",
        api_key_env="OPENAI_API_KEY",
        missing_env=(),
        reasoning_effort=None,
        max_output_tokens=2048,
        output_token_limit_parameter="max_completion_tokens",
        input_cost_per_1m_tokens=2.5,
        output_cost_per_1m_tokens=10.0,
        timeout_seconds=30,
        max_retries=1,
    )

    class _UnaccountableReflectionClient(ScriptedModelClient):
        def __init__(self, responses: Sequence[dict[str, object]]) -> None:
            super().__init__(responses)
            self._calls = 0

        def complete(
            self,
            *,
            messages: Sequence[ChatMessage],
            route: ResolvedModelRoute,
        ) -> ModelReply:
            reply = super().complete(messages=messages, route=route)
            self._calls += 1
            if self._calls == 1:
                return ModelReply(
                    content=reply.content,
                    input_tokens=50,
                    output_tokens=20,
                    cost_usd=0.01,
                    usage_reported=True,
                    cost_known=True,
                )
            return ModelReply(
                content=reply.content,
                input_tokens=0,
                output_tokens=0,
                cost_usd=0.0,
                usage_reported=False,
                cost_known=False,
            )

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(ACTIVE_BRIEF_YAML, encoding="utf-8")
    model = _UnaccountableReflectionClient(
        [
            {"action": "final", "args": {"summary": "done"}, "rationale": "done"},
            {"memories": [{"type": "lesson", "summary": "Should not corrupt finish"}]},
        ]
    )
    monkeypatch.setattr(ai_agent, "_select_model_route", lambda _settings: paid_route)
    monkeypatch.setattr(ai_agent, "_deterministic_harness_fallback", lambda **_kwargs: None)

    run_ai_web_agent(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        settings=AIWebAgentSettings(
            tool_runtime_mode="host",
            tool_runtime=FakeToolRuntime(),
            db_path=tmp_path / "run.db",
            workspace_dir=tmp_path / "workspace",
            model_client=model,
            http_client=VulnerableOpenApiHttpClient(),
            stdout=StringIO(),
            memory=MemoryRunSettings(
                mode="write", db_path=tmp_path / "memory.db", min_confidence=0.0
            ),
            memory_explicit=True,
            max_turns=1,
        ),
    )

    events = [
        json.loads(line)
        for line in (tmp_path / "workspace" / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    kinds = [event["kind"] for event in events]
    assert "memory_reflection_failed" in kinds
    assert "agent_finished" in kinds
    finished = next(event["payload"] for event in events if event["kind"] == "agent_finished")
    assert finished["cost_accounting_complete"] is False
    assert finished["cost_usd"] == 0.01
