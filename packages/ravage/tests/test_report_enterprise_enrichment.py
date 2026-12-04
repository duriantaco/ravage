from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest
from ravage.report import (
    _REMEDIATIONS,
    VULNERABILITY_METADATA,
    build_pentest_report,
    calculate_cvss_v3_base_score,
    render_markdown_report,
)
from ravage.report_sarif import sarif_from_report
from ravage.run_data.workspace import AgentWorkspace

if TYPE_CHECKING:
    from pathlib import Path

BRIEF_YAML = """
engagement_id: "88888888-8888-4888-8888-888888888888"
scope:
  in_scope:
    - "http://127.0.0.1:8765"
  out_of_scope: []
roe:
  max_rps: 5
  no_destructive_actions: true
  data_handling: "redacted"
objectives:
  - "web_application_assessment"
budget:
  max_cost_usd: 1.0
  max_runtime_min: 10
context:
  description: "Enterprise reporting enrichment test."
""".lstrip()

REQUIRED_VULN_CLASSES = (
    "sqli",
    "sql_injection",
    "blind_sqli",
    "xss",
    "dom_xss",
    "ssrf",
    "ssti",
    "xxe",
    "idor",
    "bola",
    "bfla",
    "auth_bypass",
    "command_injection",
    "rce",
    "path_traversal",
    "lfi",
    "file_upload",
    "jwt",
    "csrf",
    "graphql",
    "insecure_deserialization",
    "information_disclosure",
    "business_logic",
    "http_request_smuggling",
    "race_condition",
    "open_redirect",
    "cors",
)


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", 8.1),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", 8.6),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L", 8.6),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", 6.5),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:C/C:H/I:H/A:H", 7.2),
    ],
)
def test_cvss_v3_1_base_score_matches_first_org_specification(
    vector: str,
    expected: float,
) -> None:
    assert calculate_cvss_v3_base_score(vector) == expected


@pytest.mark.parametrize(
    "invalid_vector",
    [
        "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
        "CVSS:3.1/AV:N/AC:L",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ],
)
def test_cvss_v3_1_rejects_invalid_vectors(invalid_vector: str) -> None:
    with pytest.raises(ValueError):
        calculate_cvss_v3_base_score(invalid_vector)


@pytest.mark.parametrize("vuln_class", REQUIRED_VULN_CLASSES)
def test_every_supported_vuln_class_has_complete_metadata_and_remediation(
    vuln_class: str,
) -> None:
    assert vuln_class in VULNERABILITY_METADATA
    assert vuln_class in _REMEDIATIONS
    meta = VULNERABILITY_METADATA[vuln_class]
    assert meta.cwe_number > 0
    assert meta.cwe_name
    assert meta.owasp_top_10_2021.startswith("A")
    assert meta.cvss_v3_vector.startswith("CVSS:3.1/")
    score = meta.cvss_v3_score
    assert 0.0 < score <= 10.0
    assert len(_REMEDIATIONS[vuln_class]) > 25


def test_report_and_sarif_attach_cwe_owasp_cvss_and_markdown_fields(tmp_path: Path) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(BRIEF_YAML, encoding="utf-8")
    workspace = AgentWorkspace.open(tmp_path / "run" / "workspace")
    for idx, vuln_class in enumerate(("idor", "ssrf", "csrf", "race_condition"), start=1):
        workspace.record_event(
            kind="finding_confirmed",
            payload={
                "finding_id": f"finding-{idx}",
                "engagement_id": "88888888-8888-4888-8888-888888888888",
                "vuln_class": vuln_class,
                "endpoint": {
                    "url": f"http://127.0.0.1:8765/api/resource/{idx}",
                    "method": "POST",
                    "params": [{"name": "id", "location": "body"}],
                },
                "hypothesis": f"Confirmed {vuln_class}.",
                "exploit_steps": [{"indicator": "differential response"}],
                "proof": {
                    "http_request_final": f"POST /api/resource/{idx} HTTP/1.1",
                    "response_final": "200 OK",
                    "impact_description": f"Confirmed {vuln_class} impact.",
                },
                "status": "confirmed",
                "validator_vote": "confirm",
            },
        )

    report = build_pentest_report(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        workspace_dir=workspace.root,
        status="completed",
        completed=True,
    )
    by_class = {item["vuln_class"]: item for item in report["findings"]}

    idor = by_class["idor"]
    assert idor["cwe"]["id"] == "CWE-639"
    assert "A01:2021 - Broken Access Control" in idor["owasp"]
    assert "API1:2023 - Broken Object Level Authorization" in idor["owasp"]
    assert idor["cvss_v3_score"] == 8.1
    assert idor["cvss_v3_vector"].startswith("CVSS:3.1/")

    csrf = by_class["csrf"]
    assert csrf["cwe"]["id"] == "CWE-352"
    assert csrf["cvss_v3_score"] == 6.5
    assert "CSRF" in csrf["recommendation"]

    markdown = render_markdown_report(report)
    assert "- CWE: CWE-639" in markdown
    assert "- OWASP: A01:2021 - Broken Access Control, API1:2023" in markdown
    assert "- CVSS v3.1: 8.1 (CVSS:3.1/" in markdown

    sarif = sarif_from_report(report)
    run = sarif["runs"][0]
    rules_by_id = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
    idor_rule = rules_by_id["ravage/idor"]
    assert idor_rule["helpUri"] == "https://cwe.mitre.org/data/definitions/639.html"
    assert idor_rule["properties"]["security-severity"] == "8.1"
    assert idor_rule["properties"]["tags"] == [
        "external/cwe/cwe-639",
        "external/owasp/a01-2021",
        "external/owasp-api/api1-2023",
    ]
    ssrf_rule = rules_by_id["ravage/ssrf"]
    assert ssrf_rule["properties"]["security-severity"] == "8.6"
    assert "external/owasp-api/api7-2023" in ssrf_rule["properties"]["tags"]

    results_by_rule = {result["ruleId"]: result for result in run["results"]}
    assert results_by_rule["ravage/idor"]["properties"]["cwe"] == "CWE-639"
    assert results_by_rule["ravage/idor"]["properties"]["cvss_v3_score"] == 8.1
    assert json.dumps(sarif)  # JSON-serializable


def test_caller_supplied_cvss_vector_overrides_default_and_computes_score(
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(BRIEF_YAML, encoding="utf-8")
    workspace = AgentWorkspace.open(tmp_path / "run" / "workspace")
    custom_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    workspace.record_event(
        kind="finding_confirmed",
        payload={
            "finding_id": "custom-cvss",
            "engagement_id": "88888888-8888-4888-8888-888888888888",
            "vuln_class": "xss",
            "cvss_v3_vector": custom_vector,
            "endpoint": {"url": "http://127.0.0.1:8765/app", "method": "GET", "params": []},
            "hypothesis": "Stored XSS with full admin takeover.",
            "exploit_steps": [{"indicator": "script executed"}],
            "proof": {
                "http_request_final": "GET /app HTTP/1.1",
                "response_final": "200 OK",
                "impact_description": "Full account compromise.",
            },
            "status": "confirmed",
            "validator_vote": "confirm",
        },
    )

    report = build_pentest_report(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        workspace_dir=workspace.root,
        status="completed",
        completed=True,
    )
    finding = report["findings"][0]
    assert finding["cvss_v3_vector"] == custom_vector
    assert finding["cvss_v3_score"] == 9.8
    sarif = sarif_from_report(report)
    assert sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"] == "9.8"


def test_normalized_findings_populate_and_preserve_remediation(tmp_path: Path) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(BRIEF_YAML, encoding="utf-8")
    workspace = AgentWorkspace.open(tmp_path / "run" / "workspace")
    custom_remediation = "Replace string concatenation in CatalogRepository.search with bound SQL parameters."
    cases = [
        ("missing-remediation", "sql_injection", {}),
        ("null-remediation", "ssrf", {"remediation": None}),
        ("empty-remediation", "idor", {"remediation": "   "}),
        ("caller-remediation", "sql_injection", {"remediation": custom_remediation}),
    ]
    for idx, (finding_id, vuln_class, extra) in enumerate(cases, start=1):
        workspace.record_event(
            kind="finding_confirmed",
            payload={
                "finding_id": finding_id,
                "engagement_id": "88888888-8888-4888-8888-888888888888",
                "vuln_class": vuln_class,
                "endpoint": {
                    "url": f"http://127.0.0.1:8765/api/items/{idx}",
                    "method": "GET",
                    "params": [{"name": "q", "location": "query"}],
                },
                "hypothesis": f"Confirmed {vuln_class}.",
                "exploit_steps": [{"indicator": "differential response"}],
                "proof": {
                    "http_request_final": f"GET /api/items/{idx}?q=test HTTP/1.1",
                    "response_final": "200 OK",
                    "impact_description": f"Confirmed {vuln_class} impact.",
                },
                "status": "confirmed",
                "validator_vote": "confirm",
                **extra,
            },
        )

    report = build_pentest_report(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        workspace_dir=workspace.root,
        status="completed",
        completed=True,
    )
    by_id = {item["finding_id"]: item for item in report["findings"]}

    assert by_id["missing-remediation"]["remediation"] == _REMEDIATIONS["sql_injection"]
    assert by_id["missing-remediation"]["recommendation"] == _REMEDIATIONS["sql_injection"]
    assert by_id["null-remediation"]["remediation"] == _REMEDIATIONS["ssrf"]
    assert by_id["empty-remediation"]["remediation"] == _REMEDIATIONS["idor"]
    assert by_id["caller-remediation"]["remediation"] == custom_remediation
    assert by_id["caller-remediation"]["recommendation"] == custom_remediation
    assert custom_remediation in report["recommendations"]


def test_redact_sensitive_masks_extended_credentials_tokens_cookies_urls_and_keys() -> None:
    from ravage.run_data.redaction import redact_sensitive

    pem_key = (
        "-----BEGIN " + "PRIVATE KEY-----\n"
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n"
        "-----END " + "PRIVATE KEY-----"
    )
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    gh_token = "ghp_" + "1234567890abcdef1234567890abcdef"
    stripe_sk = "sk_live_" + "51H1234567890abcdef"
    stripe_rk = "rk_live_" + "51H1234567890abcdef"
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"

    samples = [
        ("access_token=abc123", "abc123"),
        ('{"refresh_token": "ref_secret_1"}', "ref_secret_1"),
        ("auth_token=tok_val_2", "tok_val_2"),
        ("session_token=sess_val_3", "sess_val_3"),
        ("csrf_token=csrf_val_4", "csrf_val_4"),
        ('{"client_secret": "csec_val_5"}', "csec_val_5"),
        ("jwt_secret=jsec_val_6", "jsec_val_6"),
        ("user_password=upass_val_7", "upass_val_7"),
        ('{"my_api_key": "mapi_val_8"}', "mapi_val_8"),
        ("Cookie: sid=cookie_val_9; csrf=other_cookie", "cookie_val_9"),
        ("Set-Cookie: session=setcookie_val_10; HttpOnly", "setcookie_val_10"),
        ('{"Set-Cookie": "session=json_cookie_11; Secure", "ok": true}', "json_cookie_11"),
        (f"token header {jwt} end", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
        ("Bearer standalone_bearer_secret_12", "standalone_bearer_secret_12"),
        ("Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="),
        ("Authorization=auth_eq_secret_13", "auth_eq_secret_13"),
        ("https://alice:hunter2@internal.example/api", "hunter2"),
        (f"key material:\n{pem_key}\nafter", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ"),
        (f"aws={aws_key}", aws_key),
        (f"github={gh_token}", gh_token),
        (f"stripe={stripe_sk} {stripe_rk}", stripe_sk),
        (f"stripe={stripe_sk} {stripe_rk}", stripe_rk),
        ("flags HTB{h_secret} CTF{c_secret} XBEN{x_secret}", "h_secret"),
        ("flags HTB{h_secret} CTF{c_secret} XBEN{x_secret}", "c_secret"),
        ("flags HTB{h_secret} CTF{c_secret} XBEN{x_secret}", "x_secret"),
    ]
    for text, secret in samples:
        redacted = redact_sensitive(text)
        assert secret not in redacted, f"failed to redact {secret!r} from {text!r} -> {redacted!r}"
        assert redact_sensitive(redacted) == redacted  # Idempotent

    # Normal auth prose is not corrupted.
    assert redact_sensitive("basic authentication required") == "basic authentication required"
    assert redact_sensitive("The Basic Auth challenge failed") == "The Basic Auth challenge failed"
    assert (
        redact_sensitive("bearer authentication requires secret_refs.token")
        == "bearer authentication requires secret_refs.token"
    )
    assert redact_sensitive('{"Set-Cookie": "sid=abc", "ok": true}') == (
        '{"Set-Cookie": "<SECRET_REDACTED>", "ok": true}'
    )


def test_sarif_from_report_includes_schema_version_and_handles_sparse_fields() -> None:
    from ravage import package_version

    sparse_report = {
        "status": "completed",
        "completed": True,
        "error": "",
        "source_quality": {"status": "complete"},
        "scan_coverage": {"status": "complete", "summary": None},
        "findings": [
            {
                "finding_id": "f-1",
                "vuln_class": "sql_injection",
                "status": "confirmed",
                "severity": "high",
                "remediation": "Use parameterized queries everywhere.",
                "recommendation": "Legacy generic recommendation.",
                "endpoint": {"url": "http://127.0.0.1:8765/items", "method": "post"},
            },
            {
                "finding_id": "f-2",
                "vuln_class": "idor",
                "status": "confirmed",
                "severity": "mystery-level",
                "recommendation": "Enforce object ownership checks.",
                # Missing endpoint entirely
            },
        ],
    }

    sarif = sarif_from_report(sparse_report)

    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "Ravage"
    assert driver["version"] == package_version()

    rules_by_id = {rule["id"]: rule for rule in driver["rules"]}
    assert rules_by_id["ravage/sql_injection"]["help"]["text"] == (
        "Use parameterized queries everywhere."
    )
    assert rules_by_id["ravage/idor"]["help"]["text"] == "Enforce object ownership checks."

    results = sarif["runs"][0]["results"]
    assert results[0]["level"] == "error"
    assert results[0]["properties"]["method"] == "POST"
    assert results[1]["level"] == "warning"
    assert "locations" not in results[1]
    assert "method" not in results[1]["properties"]
    assert "completedProbeCount" not in sarif["runs"][0]["properties"]


def test_remote_autonomous_graph_finished_drives_lifecycle_and_telemetry(
    tmp_path: Path,
) -> None:
    from uuid import UUID

    from ravage.report import (
        _REPORT_LIFECYCLE_KINDS,
        _RUN_TERMINAL_KINDS,
        _run_telemetry_summary,
    )
    from ravage.run_data.audit import AuditStore

    assert "remote_autonomous_graph_finished" in _REPORT_LIFECYCLE_KINDS
    assert "remote_autonomous_graph_finished" in _RUN_TERMINAL_KINDS

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(BRIEF_YAML, encoding="utf-8")
    workspace = AgentWorkspace.open(tmp_path / "run" / "workspace")
    audit_db = tmp_path / "run" / "audit.db"
    engagement_id = UUID("88888888-8888-4888-8888-888888888888")
    audit = AuditStore(audit_db)
    try:
        audit.record(
            engagement_id=engagement_id,
            actor="agent",
            action="remote_autonomous_graph_started",
            payload={"graph_id": "remote-1"},
        )
        audit.record(
            engagement_id=engagement_id,
            actor="agent",
            action="remote_autonomous_graph_finished",
            payload={
                "graph_id": "remote-1",
                "status": "completed",
                "reason": "all_nodes_settled",
                "cost_usd": 0.42,
                "elapsed_seconds": 18.5,
            },
        )
    finally:
        audit.close()

    report = build_pentest_report(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        workspace_dir=workspace.root,
        status=None,
        completed=False,
        audit_db_path=audit_db,
    )

    assert report["status"] == "completed"
    assert report["completed"] is True
    assert report["cost_usd"] == 0.42
    assert report["elapsed_seconds"] == 18.5
    assert report["run"]["cost_usd"] == 0.42
    assert report["run"]["elapsed_seconds"] == 18.5

    direct = _run_telemetry_summary(
        [
            {
                "timestamp": "2026-12-01T00:00:00+00:00",
                "kind": "remote_autonomous_graph_started",
                "payload": {},
            },
            {
                "timestamp": "2026-12-01T00:00:12+00:00",
                "kind": "remote_autonomous_graph_finished",
                "payload": {"status": "completed", "cost_usd": 0.25},
            },
        ]
    )
    assert direct["cost_usd"] == 0.25
    assert direct["elapsed_seconds"] == 12.0


def test_run_telemetry_dedupes_model_replies_by_model_request_id_before_event_id() -> None:
    from ravage.report import _run_telemetry_summary

    summary = _run_telemetry_summary(
        [
            {
                "event_id": "evt-ws-1",
                "kind": "model_request_started",
                "payload": {"model_request_id": "req-1"},
            },
            {
                "event_id": "evt-ws-2",
                "kind": "model_reply_received",
                "payload": {"model_request_id": "req-1", "cost_usd": 0.10, "cost_known": True},
            },
            {
                "event_id": "evt-ws-3",
                "kind": "model_reply_received",
                "payload": {"cost_usd": 0.05, "cost_known": True},
            },
        ],
        lifecycle_events=[
            {
                "event_id": "evt-audit-1",
                "kind": "model_request_started",
                "payload": {"model_request_id": "req-1"},
            },
            {
                "event_id": "evt-audit-2",
                "kind": "model_reply_received",
                "payload": {"model_request_id": "req-1", "cost_usd": 0.10, "cost_known": True},
            },
            {
                "event_id": "evt-ws-3",
                "kind": "model_reply_received",
                "payload": {"cost_usd": 0.05, "cost_known": True},
            },
        ],
    )

    assert summary["cost_usd"] == 0.15
    assert summary["turns"] == 2
    assert summary["cost_accounting_complete"] is True


def test_audit_findings_backfills_missing_finding_id_and_rejects_mismatch(
    tmp_path: Path,
) -> None:
    from uuid import UUID

    from ravage.run_data.audit import AuditStore

    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(BRIEF_YAML, encoding="utf-8")
    workspace = AgentWorkspace.open(tmp_path / "run" / "workspace")
    audit_db = tmp_path / "run" / "audit.db"
    engagement_id = UUID("88888888-8888-4888-8888-888888888888")
    base_payload = {
        "vuln_class": "idor",
        "endpoint": {
            "url": "http://127.0.0.1:8765/api/orders/42",
            "method": "GET",
            "params": [],
        },
        "hypothesis": "Cross-tenant order read confirmed.",
        "exploit_steps": [{"indicator": "other user order returned"}],
        "proof": {
            "http_request_final": "GET /api/orders/42 HTTP/1.1",
            "response_final": "200 OK",
            "impact_description": "Unauthorized access to another user's order.",
        },
        "status": "confirmed",
        "validator_vote": "confirm",
    }

    import sqlite3

    audit = AuditStore(audit_db)
    audit.close()
    with sqlite3.connect(audit_db) as conn:
        conn.execute(
            """
            INSERT INTO findings (
                finding_id, engagement_id, vuln_class, status, validator_vote, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                "db-finding-backfill",
                str(engagement_id),
                "idor",
                "confirmed",
                "confirm",
                json.dumps(base_payload),  # omits finding_id and engagement_id
            ),
        )
        conn.execute(
            """
            INSERT INTO findings (
                finding_id, engagement_id, vuln_class, status, validator_vote, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                "db-finding-expected",
                str(engagement_id),
                "idor",
                "confirmed",
                "confirm",
                json.dumps({**base_payload, "finding_id": "db-finding-wrong"}),
            ),
        )
        conn.commit()

    report = build_pentest_report(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        workspace_dir=workspace.root,
        status="completed",
        completed=True,
        audit_db_path=audit_db,
    )

    assert len(report["findings"]) == 1
    assert report["findings"][0]["finding_id"] == "db-finding-backfill"
    assert report["source_quality"]["audit_source"]["rejected_rows"] == 1


def test_finding_cvss_clears_or_falls_back_on_invalid_vectors() -> None:
    from ravage.report import _finding_cvss

    idor_meta = VULNERABILITY_METADATA["idor"]

    # Invalid vector without score -> falls back to metadata score & vector.
    score, vector = _finding_cvss({"cvss_v3_vector": "NOT_A_CVSS_VECTOR"}, idor_meta)
    assert score == idor_meta.cvss_v3_score
    assert vector == idor_meta.cvss_v3_vector

    # Invalid vector with explicit score -> keeps valid score, clears malformed vector.
    score, vector = _finding_cvss(
        {"cvss_v3_score": 7.4, "cvss_v3_vector": "CVSS:3.1/AV:INVALID"},
        idor_meta,
    )
    assert score == 7.4
    assert vector == ""

    # Invalid vector without score or metadata -> clears malformed vector.
    score, vector = _finding_cvss({"cvss_v3_vector": "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P"}, None)
    assert score is None
    assert vector == ""
