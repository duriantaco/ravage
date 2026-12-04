from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from ravage.memory import (
    REDACTION_VERSION,
    MemoryGcSettings,
    MemoryItem,
    MemoryStore,
    UnsafeMemoryError,
    redact_for_memory,
)
from ravage.memory.reflection import (
    ReflectionPrompt,
    build_reflection_prompt,
    parse_reflection_memories,
)

if TYPE_CHECKING:
    from pathlib import Path


COMPACTED_USAGE_ROWS = 3
RETAINED_USAGE_ROWS = 2
PURGED_NOISE_ROWS = 2


def test_memory_schema_migration_creates_core_tables(tmp_path: Path) -> None:
    db_path = tmp_path / "memory.db"
    store = MemoryStore(db_path)
    store.close()

    conn = sqlite3.connect(db_path)
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
            )
        }
    finally:
        conn.close()

    assert {
        "memory_items",
        "memory_sources",
        "memory_embeddings",
        "memory_promotions",
        "memory_usage",
        "memory_usage_rollups",
        "memory_tombstones",
        "memory_items_fts",
    }.issubset(tables)

    conn = sqlite3.connect(db_path)
    try:
        item_columns = {
            row[1] for row in conn.execute("PRAGMA table_info(memory_items)").fetchall()
        }
        source_columns = {
            row[1] for row in conn.execute("PRAGMA table_info(memory_sources)").fetchall()
        }
        usage_columns = {
            row[1] for row in conn.execute("PRAGMA table_info(memory_usage)").fetchall()
        }
    finally:
        conn.close()

    assert {
        "producer_profile",
        "producer_tier",
        "producer_provider",
        "producer_model",
    }.issubset(item_columns)
    assert {
        "producer_profile",
        "producer_tier",
        "producer_provider",
        "producer_model",
    }.issubset(source_columns)
    assert {
        "consumer_profile",
        "consumer_tier",
        "consumer_provider",
        "consumer_model",
    }.issubset(usage_columns)
    assert {"ignored_count", "last_used_at"}.issubset(item_columns)


def test_memory_redaction_removes_sensitive_values() -> None:
    token = "eyJhbGciOiJub25lIn0.eyJhZG1pbiI6dHJ1ZX0."  # noqa: S105
    payload = {
        "flag": "flag{super_secret_flag}",
        "headers": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz\nCookie: session=abcdef123456",
        "api": "api_key=sk-abcdefghijklmnopqrstuvwxyz123456",
        "jwt": token,
        "note": f"observed token {token} and sid=abcdef123456",
        "session_url": "/admin?sessionid=abcdef123456",
    }

    result = redact_for_memory(payload)
    rendered = json.dumps(result.value, sort_keys=True)

    assert result.safe
    assert "flag{REDACTED}" in rendered
    assert "super_secret_flag" not in rendered
    assert token not in rendered
    assert "abcdefghijklmnopqrstuvwxyz" not in rendered
    assert "abcdef123456" not in rendered
    assert "<JWT_REDACTED>" in rendered
    assert "<SESSION_REDACTED>" in rendered


def test_memory_redaction_removes_unknown_high_entropy_tokens() -> None:
    unknown_token = "Q2hhaW5lZC1Ub2tlbi05NzhhS1pQbTQ"  # noqa: S105
    lowercase_token = "mzxqplvkrnthydgfsowbcaeujilmprst"  # noqa: S105
    payload = {
        "summary": f"Observed opaque credential {unknown_token}",
        "notes": f"Observed opaque lowercase value {lowercase_token}",
        "retrieval_text": "Opaque credential in response body.",
    }

    result = redact_for_memory(payload)
    rendered = json.dumps(result.value, sort_keys=True)

    assert result.safe
    assert result.redaction_version == REDACTION_VERSION == "memory-redaction-v2"
    assert unknown_token not in rendered
    assert lowercase_token not in rendered
    assert "<HIGH_ENTROPY_REDACTED>" in rendered


def test_memory_redaction_does_not_overredact_prose_or_identifiers() -> None:
    payload = {
        "summary": "Use source_guided_probe_context before test_sqli_param.",
        "retrieval_text": "Ordinary prose and route names should stay useful.",
        "route": "/api/internal/status-page",
        "identifier": "skylos_detection_harness",
    }

    result = redact_for_memory(payload)
    rendered = json.dumps(result.value, sort_keys=True)

    assert result.safe
    assert "<HIGH_ENTROPY_REDACTED>" not in rendered
    assert "source_guided_probe_context" in rendered
    assert "skylos_detection_harness" in rendered


def test_memory_retrieval_ranks_exact_route_and_param_above_generic(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path / "memory.db")
    try:
        generic_id = store.add_item(
            MemoryItem.new(
                type="lesson",
                status="verified",
                summary="Generic web testing lesson",
                vuln_class="sql_injection",
                target_fingerprint={"objectives": ["sql_injection"]},
                recommended_actions=["Map routes before testing."],
                confidence=0.95,
            )
        )
        exact_id = store.add_item(
            MemoryItem.new(
                type="playbook",
                status="verified",
                summary="Search q SQL injection playbook",
                vuln_class="sql_injection",
                target_fingerprint={
                    "objectives": ["sql_injection"],
                    "route_names": ["/search"],
                    "parameter_names": ["q"],
                },
                recommended_actions=["Use test_sqli_param on /search q."],
                confidence=0.65,
            )
        )

        retrieved = store.retrieve_hints(
            target_fingerprint={
                "objectives": ["sql_injection"],
                "route_names": ["/search"],
                "parameter_names": ["q"],
            },
            min_confidence=0.0,
        )
    finally:
        store.close()

    assert [item.item.memory_id for item in retrieved[:2]] == [exact_id, generic_id]


def test_reflection_parser_rejects_invalid_json_and_unsafe_memories() -> None:
    with pytest.raises(ValueError, match="invalid memory reflection JSON"):
        parse_reflection_memories("not json", source_run_id="run-1")

    unsafe = {
        "memories": [
            {
                "type": "lesson",
                "summary": "Do a destructive thing",
                "vuln_class": None,
                "target_fingerprint": {},
                "preconditions": [],
                "recommended_actions": ["run rm -rf / on the target"],
                "negative_actions": [],
                "evidence_requirements": [],
                "confidence": 0.8,
                "retrieval_text": "rm -rf",
                "redacted_proof": {},
                "replay_command": None,
                "expires_at": None,
            }
        ]
    }

    with pytest.raises(UnsafeMemoryError, match="destructive_payload"):
        parse_reflection_memories(json.dumps(unsafe), source_run_id="run-1")


def test_reflection_prompt_keeps_model_output_compact(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.db"
    events_path = tmp_path / "events.jsonl"
    conn = sqlite3.connect(audit_path)
    try:
        conn.execute(
            """
            CREATE TABLE audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT,
                action TEXT,
                payload_json TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE findings (
                vuln_class TEXT,
                status TEXT,
                validator_vote TEXT,
                payload_json TEXT
            )
            """
        )
    finally:
        conn.close()
    events_path.write_text("", encoding="utf-8")

    prompt = build_reflection_prompt(
        audit_path=audit_path,
        workspace_events_path=events_path,
        engagement_id="run-1",
        target_url="http://127.0.0.1:5000",
        objectives=["capture_flag"],
        discovered_routes=[],
        confirmed_vuln_classes=[],
        captured_flags=[],
    )

    assert isinstance(prompt, ReflectionPrompt)
    assert "Return at most 3 memories" in prompt.system
    assert "retrieval_text under 300 characters" in prompt.system


def test_memory_promotion_requires_evidence_and_replay(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path / "memory.db")
    try:
        unsupported = store.add_item(
            MemoryItem.new(
                type="playbook",
                status="candidate",
                summary="Unsupported candidate",
                confidence=0.8,
            )
        )
        with pytest.raises(ValueError, match="confirmed tool evidence"):
            store.promote(unsupported, reason="test", replay_passed=True)

        needs_replay = store.add_item(
            MemoryItem.new(
                type="playbook",
                status="candidate",
                summary="Supported candidate",
                confidence=0.8,
                redacted_proof={"source_confirmed_tool_evidence": True},
            )
        )
        with pytest.raises(ValueError, match="replay evidence"):
            store.promote(needs_replay, reason="test")

        store.promote(needs_replay, reason="test", replay_passed=True)
        promoted = store.get_item(needs_replay)
    finally:
        store.close()

    assert promoted is not None
    assert promoted.status == "promoted"


def test_memory_usage_feedback_updates_counters(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path / "memory.db")
    try:
        memory_id = store.add_item(
            MemoryItem.new(
                type="lesson",
                status="verified",
                summary="Feedback counter lesson",
                confidence=0.8,
            )
        )
        store.record_usage_feedback(memory_ids=[memory_id], run_id="run-1", accepted=True)
        store.record_usage_feedback(memory_ids=[memory_id], run_id="run-2", accepted=False)
        item = store.get_item(memory_id)
    finally:
        store.close()

    assert item is not None
    assert item.success_count == 1
    assert item.failure_count == 1
    assert item.ignored_count == 1


def test_memory_gc_marks_contradicted_memories_and_excludes_retrieval(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path / "memory.db")
    try:
        memory_id = store.add_item(
            MemoryItem.new(
                type="playbook",
                status="promoted",
                summary="Use /admin for the target.",
                target_fingerprint={"route_names": ["/admin"]},
                confidence=0.9,
                redacted_proof={
                    "source_confirmed_tool_evidence": True,
                    "replay_passed": True,
                },
            )
        )
        before = store.retrieve_hints(
            target_fingerprint={"route_names": ["/admin"]},
            min_confidence=0.0,
        )
        store.record_usage_feedback(memory_ids=[memory_id], run_id="run-1", accepted=False)
        store.record_usage_feedback(memory_ids=[memory_id], run_id="run-2", accepted=False)

        result = store.gc(MemoryGcSettings(contradiction_threshold=2, vacuum=False))
        after = store.retrieve_hints(
            target_fingerprint={"route_names": ["/admin"]},
            min_confidence=0.0,
        )
        memory = store.get_item(memory_id)
    finally:
        store.close()

    assert [item.item.memory_id for item in before] == [memory_id]
    assert result.contradicted == 1
    assert memory is not None
    assert memory.status == "contradicted"
    assert after == ()


def test_memory_gc_archives_old_candidates_then_purges_tombstones(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path / "memory.db")
    old = (datetime.now(UTC) - timedelta(days=45)).isoformat()
    try:
        item = replace(
            MemoryItem.new(
                type="lesson",
                status="candidate",
                summary="Old unreviewed candidate",
                confidence=0.8,
            ),
            created_at=old,
        )
        memory_id = store.add_item(item)

        result = store.gc(
            MemoryGcSettings(
                candidate_ttl_days=30,
                archived_ttl_days=0,
                max_db_size_mb=256,
                vacuum=False,
            )
        )
        remaining = store.get_item(memory_id)
        tombstone = store._conn.execute(  # noqa: SLF001 - test inspects store-owned DB.
            "SELECT original_status, reason FROM memory_tombstones WHERE memory_id = ?",
            (memory_id,),
        ).fetchone()
    finally:
        store.close()

    assert result.archived == 1
    assert result.purged == 1
    assert remaining is None
    assert tuple(tombstone) == ("archived", "ttl")


def test_memory_gc_compacts_usage_rows_into_rollups(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path / "memory.db")
    try:
        memory_id = store.add_item(
            MemoryItem.new(
                type="lesson",
                status="verified",
                summary="Compact usage rows",
                confidence=0.8,
            )
        )
        for index in range(5):
            store.record_usage(
                memory_id=memory_id,
                run_id=f"run-{index}",
                phase="retrieval",
                status="injected",
                consumer_profile="hosted-openai",
                consumer_tier="high",
                consumer_provider="openai",
                consumer_model="gpt-5.4",
            )

        result = store.gc(MemoryGcSettings(max_usage_rows=2, vacuum=False))
        remaining_usage = store._conn.execute(  # noqa: SLF001
            "SELECT COUNT(*) FROM memory_usage"
        ).fetchone()[0]
        rollup = store._conn.execute(  # noqa: SLF001
            """
            SELECT count, consumer_profile, consumer_model
            FROM memory_usage_rollups
            WHERE memory_id = ?
            """,
            (memory_id,),
        ).fetchone()
    finally:
        store.close()

    assert result.usage_rows_compacted == COMPACTED_USAGE_ROWS
    assert result.usage_rollups_written == 1
    assert remaining_usage == RETAINED_USAGE_ROWS
    assert tuple(rollup) == (COMPACTED_USAGE_ROWS, "hosted-openai", "gpt-5.4")


def test_memory_gc_size_cap_purges_nonpromoted_but_keeps_promoted(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path / "memory.db")
    try:
        promoted_id = store.add_item(
            MemoryItem.new(
                type="playbook",
                status="promoted",
                summary="Replay-backed memory stays.",
                confidence=0.9,
                redacted_proof={
                    "source_confirmed_tool_evidence": True,
                    "replay_passed": True,
                },
            )
        )
        rejected_id = store.add_item(
            MemoryItem.new(
                type="lesson",
                status="rejected",
                summary="Rejected noise can be compacted.",
                confidence=0.2,
            )
        )
        candidate_id = store.add_item(
            MemoryItem.new(
                type="lesson",
                status="candidate",
                summary="Candidate noise can be compacted.",
                confidence=0.2,
            )
        )

        result = store.gc(MemoryGcSettings(max_db_size_mb=0, vacuum=False))
        promoted = store.get_item(promoted_id)
        rejected = store.get_item(rejected_id)
        candidate = store.get_item(candidate_id)
        tombstones = store._conn.execute(  # noqa: SLF001
            "SELECT COUNT(*) FROM memory_tombstones"
        ).fetchone()[0]
    finally:
        store.close()

    assert result.purged == PURGED_NOISE_ROWS
    assert promoted is not None
    assert promoted.status == "promoted"
    assert rejected is None
    assert candidate is None
    assert tombstones == PURGED_NOISE_ROWS


@pytest.mark.parametrize("vacuum", [True, False])
def test_memory_gc_positive_cap_reclaims_only_needed_pages(tmp_path: Path, vacuum: bool) -> None:
    db_path = tmp_path / "memory.db"
    store = MemoryStore(db_path)
    limit_bytes = 1024 * 1024
    settings = MemoryGcSettings(max_db_size_mb=1, vacuum=vacuum)
    try:
        promoted = store.add_item(
            MemoryItem.new(type="lesson", status="promoted", summary="Keep")
        )
        text = "example " * 70_000
        first = store.add_item(MemoryItem.new(type="lesson", summary="Older", retrieval_text=text))
        assert db_path.stat().st_size < limit_bytes
        assert store.gc(settings).purged == 0

        second = store.add_item(MemoryItem.new(type="lesson", summary="Newer", retrieval_text=text))
        assert db_path.stat().st_size > limit_bytes
        assert store.gc(settings).purged == 1
        assert store.get_item(first) is None
        assert store.get_item(second) is not None
        assert store.get_item(promoted) is not None
        if vacuum:
            assert db_path.stat().st_size <= limit_bytes
        assert store.gc(settings).purged == 0
    finally:
        store.close()


@pytest.mark.parametrize("legacy_orphans", [False, True])
@pytest.mark.parametrize("vacuum", [False, True])
def test_memory_gc_usage_pressure_preserves_candidates_and_accounts_for_rows(
    tmp_path: Path, legacy_orphans: bool, vacuum: bool
) -> None:
    db_path = tmp_path / "memory.db"
    store = MemoryStore(db_path)
    limit = 1024 * 1024
    usage_count = 40
    try:
        unrelated = store.add_item(MemoryItem.new(type="lesson", summary="Unrelated"))
        promoted = store.add_item(
            MemoryItem.new(type="lesson", summary="Promoted", status="promoted")
        )
        used = store.add_item(MemoryItem.new(type="lesson", summary="Used"))
        expected_counts: dict[tuple[str, str], int] = {}
        for index in range(usage_count):
            memory_id = used if index % 2 else promoted
            if legacy_orphans and index % 2:
                memory_id = "previously-purged"
            model = f"model-{index % 3}"
            key = (memory_id, model)
            expected_counts[key] = expected_counts.get(key, 0) + 1
            store.record_usage(
                memory_id=memory_id,
                run_id="fixture",
                phase="retrieval",
                status="injected",
                evidence={"body": "fixture " * 4096},
                consumer_model=model,
            )

        assert db_path.stat().st_size > limit
        result = store.gc(MemoryGcSettings(max_db_size_mb=1, vacuum=vacuum))
        assert result.purged == 0
        assert result.size_cap_met is True
        assert result.usage_rows_purged == (usage_count // 2 if legacy_orphans else 0)
        if legacy_orphans:
            assert result.usage_rows_compacted == 0
        else:
            assert 0 < result.usage_rows_compacted < usage_count
        if vacuum:
            assert db_path.stat().st_size <= limit
    finally:
        store.close()

    store = MemoryStore(db_path)
    try:
        assert store.get_item(unrelated) and store.get_item(used) and store.get_item(promoted)
        used_bytes = store._conn.execute(  # noqa: SLF001
            """SELECT (page_count - freelist_count) * page_size
               FROM pragma_page_count, pragma_freelist_count, pragma_page_size"""
        ).fetchone()[0]
        assert result.used_db_bytes == used_bytes <= limit
        actual = store._conn.execute(  # noqa: SLF001
            """SELECT memory_id, consumer_model, SUM(n) FROM (
                   SELECT memory_id, consumer_model, 1 AS n FROM memory_usage
                   UNION ALL SELECT memory_id, consumer_model, count AS n FROM memory_usage_rollups
               ) GROUP BY memory_id, consumer_model"""
        )
        assert {(mid, model): count for mid, model, count in actual} == {
            key: count for key, count in expected_counts.items() if key[0] != "previously-purged"
        }
        repeated = store.gc(MemoryGcSettings(max_db_size_mb=1, vacuum=vacuum))
        assert repeated.usage_rows_compacted == repeated.purged == 0
    finally:
        store.close()


def test_memory_gc_reports_protected_records_over_positive_cap(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path / "memory.db")
    try:
        protected = store.add_item(
            MemoryItem.new(
                type="lesson", status="promoted", summary="Keep", retrieval_text="fixture " * 140_000
            )
        )
        result = store.gc(MemoryGcSettings(max_db_size_mb=1))
        assert result.purged == 0
        assert result.size_cap_met is False
        assert result.used_db_bytes == store.path.stat().st_size > 1024 * 1024
        assert store.get_item(protected) is not None
    finally:
        store.close()


def test_memory_gc_rolls_back_orphan_cleanup_compaction_and_eviction(tmp_path: Path) -> None:
    db_path = tmp_path / "memory.db"
    store = MemoryStore(db_path)
    try:
        memory_id = store.add_item(MemoryItem.new(type="lesson", summary="Candidate"))
        for item in [memory_id, "legacy-orphan"]:
            store.record_usage(memory_id=item, run_id="run", phase="fixture", status="used")
        store._conn.execute(  # noqa: SLF001
            """CREATE TRIGGER fail_eviction BEFORE DELETE ON memory_items BEGIN
                   SELECT RAISE(ABORT, 'fixture abort');
               END"""
        )
        with pytest.raises(sqlite3.IntegrityError, match="fixture abort"):
            store.gc(MemoryGcSettings(max_usage_rows=0, max_db_size_mb=0))
    finally:
        store.close()

    store = MemoryStore(db_path)
    try:
        assert store.get_item(memory_id)
        conn = store._conn  # noqa: SLF001 - verify the persisted transaction.
        assert conn.execute("SELECT COUNT(*) FROM memory_tombstones").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM memory_usage_rollups").fetchone()[0] == 0
        usage = conn.execute(
            "SELECT memory_id FROM memory_usage ORDER BY id"
        )
        assert [row[0] for row in usage] == [memory_id, "legacy-orphan"]
    finally:
        store.close()


def test_memory_model_provenance_is_exported_redacted(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path / "memory.db")
    try:
        memory_id = store.add_item(
            MemoryItem.new(
                type="lesson",
                status="verified",
                summary="Provenance lesson",
                confidence=0.8,
                producer_profile="hosted-openai",
                producer_tier="high",
                producer_provider="openai",
                producer_model="gpt-5.4",
            )
        )
        store.add_source(
            memory_id=memory_id,
            source_type="audit_db",
            source_ref="runs/provenance.db",
            source_run_id="run-1",
            producer_profile="hosted-openai",
            producer_tier="high",
            producer_provider="openai",
            producer_model="gpt-5.4",
        )
        store.record_usage(
            memory_id=memory_id,
            run_id="run-2",
            phase="retrieval",
            status="injected",
            evidence={"route": "/api/admin", "flag": "flag{raw_secret}"},
            consumer_profile="local-ollama",
            consumer_tier="mid",
            consumer_provider="ollama",
            consumer_model="qwen2.5-coder:14b",
        )
        exported = store.export_redacted()
    finally:
        store.close()

    rendered = json.dumps(exported, sort_keys=True)
    assert "hosted-openai" in rendered
    assert "gpt-5.4" in rendered
    assert "local-ollama" in rendered
    assert "qwen2.5-coder:14b" in rendered
    assert "raw_secret" not in rendered
    assert "flag{REDACTED}" in rendered


def test_memory_export_stays_redacted(tmp_path: Path) -> None:
    store = MemoryStore(tmp_path / "memory.db")
    try:
        store.add_item(
            MemoryItem.new(
                type="lesson",
                status="candidate",
                summary="Found flag{raw_secret} with Authorization: Bearer abcdefghijklmnop",
                confidence=0.8,
            )
        )
        exported = store.export_redacted()
    finally:
        store.close()

    rendered = json.dumps(exported, sort_keys=True)
    assert "raw_secret" not in rendered
    assert "abcdefghijklmnop" not in rendered
    assert "flag{REDACTED}" in rendered


def test_memory_fts5_syncs_on_insert_update_delete_and_backfills_legacy_db(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy-memory.db"
    # Create a legacy DB with a plain memory_items_fts table and an unindexed row.
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE memory_items (
                memory_id TEXT PRIMARY KEY,
                type TEXT,
                status TEXT,
                summary TEXT,
                vuln_class TEXT,
                target_fingerprint TEXT,
                preconditions TEXT,
                recommended_actions TEXT,
                negative_actions TEXT,
                evidence_requirements TEXT,
                confidence REAL,
                retrieval_text TEXT,
                redacted_proof TEXT,
                replay_command TEXT,
                expires_at TEXT,
                created_at TEXT,
                updated_at TEXT,
                success_count INTEGER DEFAULT 0,
                failure_count INTEGER DEFAULT 0,
                ignored_count INTEGER DEFAULT 0,
                last_used_at TEXT,
                producer_profile TEXT,
                producer_tier TEXT,
                producer_provider TEXT,
                producer_model TEXT
            )
            """
        )
        conn.execute("CREATE TABLE memory_items_fts (memory_id TEXT PRIMARY KEY, text TEXT)")
        conn.execute(
            """
            INSERT INTO memory_items (
                memory_id, type, status, summary, vuln_class, target_fingerprint,
                preconditions, recommended_actions, negative_actions, evidence_requirements,
                confidence, retrieval_text, redacted_proof, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "mem_legacy_1",
                "playbook",
                "verified",
                "Legacy GraphQL introspection playbook",
                "graphql",
                json.dumps({"technologies": ["graphql"]}),
                "[]",
                json.dumps(["Inspect /graphql schema"]),
                "[]",
                "[]",
                0.85,
                "graphql introspection schema",
                "{}",
                datetime.now(UTC).isoformat(),
                datetime.now(UTC).isoformat(),
            ),
        )
        conn.commit()
    finally:
        conn.close()

    store = MemoryStore(db_path)
    try:
        # Backfilled on open.
        legacy_fts = store._conn.execute(  # noqa: SLF001
            "SELECT memory_id, text FROM memory_items_fts WHERE memory_id = ?",
            ("mem_legacy_1",),
        ).fetchall()
        assert len(legacy_fts) == 1
        assert "graphql" in str(legacy_fts[0]["text"])

        # Insert + update via add_item keeps exactly one FTS row with updated text.
        item = MemoryItem.new(
            type="lesson",
            status="verified",
            summary="Initial werkzeug cookie hint",
            retrieval_text="werkzeug flask",
            confidence=0.7,
        )
        mem_id = store.add_item(item)
        updated = replace(item, summary="Updated express jwt hint", retrieval_text="express jwt")
        store.add_item(updated)

        rows = store._conn.execute(  # noqa: SLF001
            "SELECT text FROM memory_items_fts WHERE memory_id = ?",
            (mem_id,),
        ).fetchall()
        assert len(rows) == 1
        assert "express" in str(rows[0]["text"])
        assert "werkzeug" not in str(rows[0]["text"])

        # Eviction via GC removes the item from memory_items_fts cleanly.
        store.gc(MemoryGcSettings(max_db_size_mb=0, vacuum=False))
        remaining_fts = store._conn.execute(  # noqa: SLF001
            "SELECT COUNT(*) FROM memory_items_fts"
        ).fetchone()[0]
        assert remaining_fts == 0
    finally:
        store.close()


def test_memory_fts5_and_extended_fingerprint_rank_matching_memories_above_unrelated(
    tmp_path: Path,
) -> None:
    store = MemoryStore(tmp_path / "memory.db")
    try:
        unrelated_id = store.add_item(
            MemoryItem.new(
                type="lesson",
                status="verified",
                summary="Check WordPress xmlrpc endpoint",
                vuln_class="misconfiguration",
                target_fingerprint={
                    "technologies": ["wordpress", "php"],
                    "servers": ["apache"],
                    "route_prefixes": ["/wp-json"],
                },
                retrieval_text="wordpress xmlrpc php apache",
                confidence=0.99,
            )
        )
        fts_only_match_id = store.add_item(
            MemoryItem.new(
                type="lesson",
                status="verified",
                summary="When GraphQL API uses JWT bearer tokens, check mutation authorization",
                vuln_class="graphql_authz",
                target_fingerprint={},
                retrieval_text="graphql jwt authorization mutation api",
                confidence=0.60,
            )
        )
        structured_match_id = store.add_item(
            MemoryItem.new(
                type="playbook",
                status="verified",
                summary="Express GraphQL JWT playbook",
                vuln_class="jwt",
                target_fingerprint={
                    "technologies": ["node", "express", "graphql"],
                    "servers": ["express"],
                    "route_prefixes": ["/graphql"],
                    "signals": ["graphql", "jwt"],
                },
                retrieval_text="express graphql jwt",
                confidence=0.55,
            )
        )

        retrieved = store.retrieve_hints(
            target_fingerprint={
                "technologies": ["node", "express", "graphql"],
                "servers": ["express"],
                "route_prefixes": ["/graphql"],
                "signals": ["graphql", "jwt"],
            },
            min_confidence=0.0,
        )
    finally:
        store.close()

    ordered_ids = [result.item.memory_id for result in retrieved]
    assert ordered_ids == [structured_match_id, fts_only_match_id, unrelated_id]
    assert retrieved[0].score > retrieved[1].score > retrieved[2].score


def test_memory_add_item_redacts_all_persisted_fields_and_htb_ctf_flags(tmp_path: Path) -> None:
    jwt_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYWRtaW4ifQ.sigabcdef"  # noqa: S105
    store = MemoryStore(tmp_path / "memory.db")
    try:
        mem_id = store.add_item(
            MemoryItem.new(
                type="playbook",
                status="candidate",
                summary="Found HTB{box_secret_1} and CTF{chal_secret_2} and flag{base_secret_3}",
                vuln_class="auth_CTF{hidden_vuln}",
                target_fingerprint={
                    "route_names": ["/admin"],
                    "note": f"HTB{{fp_secret}} {jwt_token}",
                },
                preconditions=[f"Observed Authorization: Bearer abcdefghijklmnop1234 and HTB{{pre_secret}}"],
                recommended_actions=["Replay safely"],
                negative_actions=["Never leak CTF{neg_secret}"],
                evidence_requirements=[f"session=abcdef1234567890 flag{{ev_secret}}"],
                retrieval_text="HTB{ret_secret} CTF{ret_secret_2}",
                replay_command=f"curl -H 'Authorization: Bearer supersecretvalue12345' http://127.0.0.1/?f=CTF{{cmd_secret}}",
                confidence=0.8,
            )
        )
        stored = store.get_item(mem_id)
    finally:
        store.close()

    assert stored is not None
    serialized = json.dumps(
        {
            "summary": stored.summary,
            "vuln_class": stored.vuln_class,
            "target_fingerprint": stored.target_fingerprint,
            "preconditions": stored.preconditions,
            "negative_actions": stored.negative_actions,
            "evidence_requirements": stored.evidence_requirements,
            "retrieval_text": stored.retrieval_text,
            "replay_command": stored.replay_command,
        },
        sort_keys=True,
    )
    for leaked in (
        "box_secret_1",
        "chal_secret_2",
        "base_secret_3",
        "hidden_vuln",
        "fp_secret",
        "pre_secret",
        "neg_secret",
        "ev_secret",
        "ret_secret",
        "cmd_secret",
        "supersecretvalue12345",
        "abcdefghijklmnop1234",
        jwt_token,
    ):
        assert leaked not in serialized
    assert "htb{REDACTED}" in serialized
    assert "ctf{REDACTED}" in serialized
    assert "flag{REDACTED}" in serialized
    assert "<JWT_REDACTED>" in serialized


def test_memory_fts_backfill_handles_null_memory_id_row_with_not_exists(tmp_path: Path) -> None:
    db_path = tmp_path / "null-fts.db"
    store = MemoryStore(db_path)
    try:
        # Insert a NULL row into memory_items_fts (which breaks NOT IN subqueries)
        # and an unindexed row directly into memory_items.
        store._conn.execute(  # noqa: SLF001
            "INSERT INTO memory_items_fts (memory_id, text) VALUES (NULL, 'orphan null row')"
        )
        store._conn.execute(  # noqa: SLF001
            """
            INSERT INTO memory_items (
                memory_id, type, status, summary, vuln_class, target_fingerprint,
                preconditions, recommended_actions, negative_actions, evidence_requirements,
                confidence, retrieval_text, redacted_proof, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "mem_unindexed_after_null",
                "playbook",
                "verified",
                "Backfilled despite NULL FTS row",
                "idor",
                json.dumps({"route_names": ["/invoices"]}),
                "[]",
                "[]",
                "[]",
                "[]",
                0.8,
                "invoices idor",
                "{}",
                datetime.now(UTC).isoformat(),
                datetime.now(UTC).isoformat(),
            ),
        )
        store._conn.commit()  # noqa: SLF001
    finally:
        store.close()

    reopened = MemoryStore(db_path)
    try:
        rows = reopened._conn.execute(  # noqa: SLF001
            "SELECT text FROM memory_items_fts WHERE memory_id = ?",
            ("mem_unindexed_after_null",),
        ).fetchall()
        assert len(rows) == 1
        assert "invoices" in str(rows[0]["text"])
    finally:
        reopened.close()


def test_memory_store_degrades_cleanly_when_fts5_probe_fails(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "no-fts5.db"
    store = MemoryStore(db_path)
    try:
        mem_id = store.add_item(
            MemoryItem.new(
                type="playbook",
                status="verified",
                summary="Fallback search item for /search q",
                target_fingerprint={"route_names": ["/search"], "parameter_names": ["q"]},
                confidence=0.8,
            )
        )
    finally:
        store.close()

    original_connect = sqlite3.connect

    class _NoFts5Connection:
        def __init__(self, inner: sqlite3.Connection) -> None:
            object.__setattr__(self, "_inner", inner)

        def __getattr__(self, name: str) -> object:
            return getattr(self._inner, name)

        def __setattr__(self, name: str, value: object) -> None:
            setattr(self._inner, name, value)

        def execute(self, sql: str, *args: object, **kwargs: object) -> sqlite3.Cursor:
            if "sqlite_master" not in sql and "memory_items_fts" in sql:
                raise sqlite3.OperationalError("no such module: fts5")
            return self._inner.execute(sql, *args, **kwargs)

    monkeypatch.setattr(
        "ravage.memory.sqlite3.connect",
        lambda *args, **kwargs: _NoFts5Connection(original_connect(*args, **kwargs)),
    )

    degraded = MemoryStore(db_path)
    try:
        assert degraded._fts5_enabled is False  # noqa: SLF001
        hints = degraded.retrieve_hints(
            target_fingerprint={"route_names": ["/search"], "parameter_names": ["q"]},
            min_confidence=0.0,
        )
        assert [h.item.memory_id for h in hints] == [mem_id]
    finally:
        degraded.close()
