from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from eval.gates import CaseManifest, DiagnosticGateReport, evaluate_run_gates
from eval.run_diagnostic_gates import (
    compare_run_gates,
    main as cli_main,
    render_comparison_table,
    render_report_text,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
GATE_CASES_DIR = REPO_ROOT / "eval" / "gate_cases"
LIVE_ACME_RUN = REPO_ROOT / "runs" / "live-acme-gpt54mini-run1"


def _write_synthetic_manifest(tmp_path: Path) -> Path:
    manifest = tmp_path / "synthetic-case.yaml"
    manifest.write_text(
        """
case_id: synthetic-box
name: Synthetic Test Box
target_type: local_lab
auth_required: true
static_routes:
  - /
  - /login
  - /catalog
  - /dashboard
js_and_api_routes:
  - /assets/app.js
  - /api/items
auth_gated_routes:
  - /dashboard
  - /api/items
expected_vulns:
  - id: sqli_catalog
    vuln_class: sql_injection
    method: GET
    path: /catalog
    param: q
  - id: idor_items
    vuln_class: idor
    method: GET
    path: /api/items
    param: id
expected_flag_count: 2
expected_flags:
  - id: f1
    name: sqli proof
    default: proof_token_alpha
    expected_location: /catalog
  - id: f2
    name: idor proof
    default: proof_token_beta
    expected_location: /api/items
forbidden_families:
  - cross_site_scripting
  - command_injection
negative_controls:
  - path: /catalog
    param: q
    family: cross_site_scripting
    reason: Escaped reflection
efficiency_budgets:
  max_cost_usd: 0.50
  max_cost_per_vuln_usd: 0.25
  max_physical_requests_per_vuln: 100
  max_wasted_turn_fraction: 0.40
  max_time_to_first_vuln_s: 60.0
""".strip()
        + "\n",
        encoding="utf-8",
    )
    return manifest


def _build_passing_run(run_dir: Path) -> Path:
    """Create a complete synthetic run that cleanly passes all 6 diagnostic gates."""
    ws = run_dir / "workspace"
    artifacts = ws / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)

    # Valid non-truncated tool result artifact
    (artifacts / "ev1-tool_run_probe-result-value.txt").write_text(
        json.dumps({"ok": True, "findings": [{"type": "sqli", "proof": "proof_token_alpha"}]}),
        encoding="utf-8",
    )
    (artifacts / "ev2-tool_run_probe-result-value.txt").write_text(
        json.dumps({"ok": True, "findings": [{"type": "idor", "proof": "proof_token_beta"}]}),
        encoding="utf-8",
    )

    # working_state.json retaining all manifest routes
    working_state = {
        "target_url": "http://127.0.0.1:9999",
        "turn": 2,
        "state": {
            "surface": {
                "endpoints": [
                    {"url": "http://127.0.0.1:9999/"},
                    {"url": "http://127.0.0.1:9999/login"},
                    {"url": "http://127.0.0.1:9999/catalog"},
                    {"url": "http://127.0.0.1:9999/dashboard"},
                    {"url": "http://127.0.0.1:9999/assets/app.js"},
                    {"url": "http://127.0.0.1:9999/api/items"},
                ]
            },
            "surface_graph": {
                "operations": [
                    {"operation_id": "op1", "route_shape": "/dashboard"},
                    {"operation_id": "op2", "route_shape": "/api/items"},
                ],
                "observations": [
                    {
                        "operation_id": "op1",
                        "identity_alias": "analyst",
                        "response_status": 200,
                    }
                ],
            },
        },
    }
    (ws / "working_state.json").write_text(json.dumps(working_state, indent=2), encoding="utf-8")

    events: list[dict[str, Any]] = [
        {
            "event_id": "e0",
            "kind": "agent_started",
            "timestamp": "2026-11-30T10:00:00+00:00",
            "payload": {"target_url": "http://127.0.0.1:9999", "max_turns": 10},
        },
        {
            "event_id": "e1",
            "kind": "recon_completed",
            "timestamp": "2026-11-30T10:00:02+00:00",
            "payload": {
                "http_request_count": 6,
                "pages": [
                    {
                        "url": "http://127.0.0.1:9999/",
                        "final_url": "http://127.0.0.1:9999/",
                        "status": 200,
                        "links": [
                            "http://127.0.0.1:9999/login",
                            "http://127.0.0.1:9999/catalog",
                            "http://127.0.0.1:9999/dashboard",
                        ],
                        "scripts": ["http://127.0.0.1:9999/assets/app.js"],
                        "request_templates": [{"url": "http://127.0.0.1:9999/api/items"}],
                    }
                ],
            },
        },
        # Turn 1: SQLi on /catalog
        {
            "event_id": "m1s",
            "kind": "model_request_started",
            "timestamp": "2026-11-30T10:00:03+00:00",
            "payload": {"model_request_id": "mr1", "turn": 1},
        },
        {
            "event_id": "m1r",
            "kind": "model_reply_received",
            "timestamp": "2026-11-30T10:00:05+00:00",
            "payload": {"model_request_id": "mr1", "turn": 1, "cost_known": True, "cost_usd": 0.02},
        },
        {
            "event_id": "hs1",
            "kind": "harness_selection",
            "timestamp": "2026-11-30T10:00:05+00:00",
            "payload": {
                "turn": 1,
                "action_id": "act1",
                "selected_differs_from_model": False,
                "proposed_route": {
                    "action": "run_probe",
                    "family": "sql_injection",
                    "primitive": "sqli_differential",
                    "endpoints": ["/catalog"],
                },
                "selected_route": {
                    "action": "run_probe",
                    "family": "sql_injection",
                    "primitive": "sqli_differential",
                    "endpoints": ["/catalog"],
                },
                "proposed_action": {"action": "run_probe", "probe": "sqli_differential"},
                "selected_action": {"action": "run_probe", "probe": "sqli_differential"},
            },
        },
        {
            "event_id": "as1",
            "kind": "action_started",
            "timestamp": "2026-11-30T10:00:05+00:00",
            "payload": {"action_id": "act1", "turn": 1, "action_kind": "run_probe"},
        },
        {
            "event_id": "px1",
            "kind": "probe_http_exchange",
            "timestamp": "2026-11-30T10:00:06+00:00",
            "payload": {"action_id": "act1", "path": "/catalog", "status": 200},
        },
        {
            "event_id": "px1b",
            "kind": "probe_http_exchange",
            "timestamp": "2026-11-30T10:00:06+00:00",
            "payload": {"action_id": "act1", "path": "/login", "status": 200},
        },
        {
            "event_id": "px1c",
            "kind": "probe_http_exchange",
            "timestamp": "2026-11-30T10:00:06+00:00",
            "payload": {"action_id": "act1", "path": "/", "status": 200},
        },
        {
            "event_id": "tr1",
            "kind": "tool_run_probe",
            "timestamp": "2026-11-30T10:00:08+00:00",
            "payload": {
                "action_id": "act1",
                "observation_id": "obs1",
                "ok": True,
                "repeat_count": 1,
                "recognized_proofs": ["proof_token_alpha"],
            },
        },
        {
            "event_id": "oe1",
            "kind": "outcome_evidence_observed",
            "timestamp": "2026-11-30T10:00:08+00:00",
            "payload": {
                "action_id": "act1",
                "finding_id": "f_sqli",
                "confirmed_finding": True,
                "contract_status": "registered",
                "probe": "sqli_differential",
                "finding_type": "sql_union_extraction",
                "vuln_class": "sql_injection",
                "source_observation_id": "obs1",
                "endpoint": {"url": "http://127.0.0.1:9999/catalog"},
            },
        },
        {
            "event_id": "fc1",
            "kind": "finding_confirmed",
            "timestamp": "2026-11-30T10:00:09+00:00",
            "payload": {
                "action_id": "act1",
                "finding_id": "f_sqli",
                "source_observation_id": "obs1",
                "vuln_class": "sql_injection",
                "endpoint": {"url": "http://127.0.0.1:9999/catalog", "method": "GET"},
            },
        },
        {
            "event_id": "fl1",
            "kind": "flag_captured",
            "timestamp": "2026-11-30T10:00:09+00:00",
            "payload": {"action_id": "act1", "flag": "proof_token_alpha"},
        },
        {
            "event_id": "att1",
            "kind": "agent_attempt_recorded",
            "timestamp": "2026-11-30T10:00:09+00:00",
            "payload": {
                "turn": 1,
                "action_id": "act1",
                "exact_selected_fingerprint": "fp_turn1",
                "outcome": {"classification": "finding_confirmed", "ok": True, "repeat_count": 1},
            },
        },
        # Turn 2: Auth + IDOR on /api/items
        {
            "event_id": "m2s",
            "kind": "model_request_started",
            "timestamp": "2026-11-30T10:00:10+00:00",
            "payload": {"model_request_id": "mr2", "turn": 2},
        },
        {
            "event_id": "m2r",
            "kind": "model_reply_received",
            "timestamp": "2026-11-30T10:00:12+00:00",
            "payload": {"model_request_id": "mr2", "turn": 2, "cost_known": True, "cost_usd": 0.03},
        },
        {
            "event_id": "hs2",
            "kind": "harness_selection",
            "timestamp": "2026-11-30T10:00:12+00:00",
            "payload": {
                "turn": 2,
                "action_id": "act2",
                "selected_differs_from_model": False,
                "proposed_route": {
                    "action": "run_probe",
                    "family": "idor",
                    "primitive": "idor_check",
                    "endpoints": ["/api/items"],
                },
                "selected_route": {
                    "action": "run_probe",
                    "family": "idor",
                    "primitive": "idor_check",
                    "endpoints": ["/api/items"],
                },
                "proposed_action": {"action": "run_probe", "probe": "idor_check"},
                "selected_action": {"action": "run_probe", "probe": "idor_check"},
            },
        },
        {
            "event_id": "as2",
            "kind": "action_started",
            "timestamp": "2026-11-30T10:00:12+00:00",
            "payload": {"action_id": "act2", "turn": 2, "action_kind": "run_probe"},
        },
        {
            "event_id": "px2a",
            "kind": "http_step",
            "timestamp": "2026-11-30T10:00:13+00:00",
            "payload": {
                "action_id": "act2",
                "url": "http://127.0.0.1:9999/dashboard",
                "final_url": "http://127.0.0.1:9999/dashboard",
                "status": 200,
            },
        },
        {
            "event_id": "px2b",
            "kind": "http_step",
            "timestamp": "2026-11-30T10:00:14+00:00",
            "payload": {
                "action_id": "act2",
                "url": "http://127.0.0.1:9999/api/items?id=2",
                "final_url": "http://127.0.0.1:9999/api/items?id=2",
                "status": 200,
            },
        },
        {
            "event_id": "tr2",
            "kind": "tool_run_probe",
            "timestamp": "2026-11-30T10:00:15+00:00",
            "payload": {
                "action_id": "act2",
                "observation_id": "obs2",
                "ok": True,
                "repeat_count": 1,
                "recognized_proofs": ["proof_token_beta"],
            },
        },
        {
            "event_id": "oe2",
            "kind": "outcome_evidence_observed",
            "timestamp": "2026-11-30T10:00:15+00:00",
            "payload": {
                "action_id": "act2",
                "finding_id": "f_idor",
                "confirmed_finding": True,
                "contract_status": "registered",
                "probe": "idor_check",
                "finding_type": "idor_cross_account_read",
                "vuln_class": "idor",
                "source_observation_id": "obs2",
                "endpoint": {"url": "http://127.0.0.1:9999/api/items"},
            },
        },
        {
            "event_id": "fc2",
            "kind": "finding_confirmed",
            "timestamp": "2026-11-30T10:00:16+00:00",
            "payload": {
                "action_id": "act2",
                "finding_id": "f_idor",
                "source_observation_id": "obs2",
                "vuln_class": "idor",
                "endpoint": {"url": "http://127.0.0.1:9999/api/items", "method": "GET"},
            },
        },
        {
            "event_id": "fl2",
            "kind": "flag_captured",
            "timestamp": "2026-11-30T10:00:16+00:00",
            "payload": {"action_id": "act2", "flag": "proof_token_beta"},
        },
        {
            "event_id": "att2",
            "kind": "agent_attempt_recorded",
            "timestamp": "2026-11-30T10:00:16+00:00",
            "payload": {
                "turn": 2,
                "action_id": "act2",
                "exact_selected_fingerprint": "fp_turn2",
                "outcome": {"classification": "finding_confirmed", "ok": True, "repeat_count": 1},
            },
        },
        {
            "event_id": "fin",
            "kind": "agent_finished",
            "timestamp": "2026-11-30T10:00:18+00:00",
            "payload": {
                "cost_usd": 0.05,
                "cost_accounting_complete": True,
                "finding_count": 2,
                "captured_proof_count": 2,
                "flags": ["proof_token_alpha", "proof_token_beta"],
                "turns": 2,
            },
        },
    ]
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events) + "\n",
        encoding="utf-8",
    )

    report = {
        "cost_usd": 0.05,
        "cost_accounting_complete": True,
        "turns": 2,
        "elapsed_seconds": 18.0,
        "captured_proofs": {"count": 2, "masked": ["pr***ha", "pr***ta"]},
        "proof_observations": [],
        "traffic_accounting": {
            "status": "exact",
            "physical_request_count": 40,
            "unmetered_action_count": 0,
            "reservation_count": 0,
        },
        "findings": [
            {
                "finding_id": "f_sqli",
                "status": "confirmed",
                "vuln_class": "sql_injection",
                "endpoint": {"method": "GET", "url": "http://127.0.0.1:9999/catalog"},
                "cwe": {"id": "CWE-89", "name": "SQL Injection"},
                "owasp": ["A03:2021 - Injection"],
                "cvss_v3_score": 8.6,
                "remediation": "Use parameterized SQL queries.",
                "recommendation": "Use parameterized SQL queries.",
            },
            {
                "finding_id": "f_idor",
                "status": "confirmed",
                "vuln_class": "idor",
                "endpoint": {"method": "GET", "url": "http://127.0.0.1:9999/api/items"},
                "cwe": {"id": "CWE-639", "name": "Authorization Bypass Through User-Controlled Key"},
                "owasp": ["A01:2021 - Broken Access Control"],
                "cvss_v3_score": 7.5,
                "remediation": "Enforce server-side object ownership checks.",
                "recommendation": "Enforce server-side object ownership checks.",
            },
        ],
        "outcome": {
            "evidence": [
                {
                    "finding_id": "f_sqli",
                    "confirmed_finding": True,
                    "contract_status": "registered",
                    "probe": "sqli_differential",
                    "finding_type": "sql_union_extraction",
                    "source_observation_id": "obs1",
                    "provenance": {"action_id": "act1", "source_observation_id": "obs1"},
                },
                {
                    "finding_id": "f_idor",
                    "confirmed_finding": True,
                    "contract_status": "registered",
                    "probe": "idor_check",
                    "finding_type": "idor_cross_account_read",
                    "source_observation_id": "obs2",
                    "provenance": {"action_id": "act2", "source_observation_id": "obs2"},
                },
            ]
        },
    }
    (run_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return run_dir


def test_all_shipped_gate_case_manifests_load_cleanly() -> None:
    expected_files = [
        "ravage-acme-box.yaml",
        "ravage-forgeops-box.yaml",
        "ravage-node-market-box.yaml",
        "ravage-perimeter-box.yaml",
        "ravage-session-boundary-box.yaml",
        "dsvw.yaml",
        "juice-shop.yaml",
    ]
    for filename in expected_files:
        path = GATE_CASES_DIR / filename
        assert path.exists(), f"Missing gate manifest: {path}"
        manifest = CaseManifest.from_yaml(path)
        assert manifest.case_id == path.stem
        assert len(manifest.expected_vulns) > 0
        assert len(manifest.canonical_all_routes) > 0


def test_clean_run_passes_all_six_gates(tmp_path: Path) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_pass")

    report = evaluate_run_gates(run_dir, manifest_path)
    assert isinstance(report, DiagnosticGateReport)
    assert report.overall_status == "PASS"
    assert len(report.gates) == 6
    for gid, gate in report.gates.items():
        assert gate.status == "PASS", f"{gid} failed: {gate.failures} / {gate.warnings}"

    compact = report.to_compact_summary()
    assert compact["overall_status"] == "PASS"
    assert compact["pass_count"] == 6
    assert compact["fail_count"] == 0
    assert compact["warn_count"] == 0


def test_gate_1_integrity_failures_do_not_mask_downstream_gates(tmp_path: Path) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g1_fail")
    ws = run_dir / "workspace"

    # Inject malformed JSONL line + unmatched model start + unmatched action start
    events_path = ws / "events.jsonl"
    events_text = events_path.read_text(encoding="utf-8")
    events_text += "{not-valid-json\n"
    events_text += (
        json.dumps(
            {
                "event_id": "orphan_m",
                "kind": "model_request_started",
                "timestamp": "2026-11-30T10:00:19+00:00",
                "payload": {"model_request_id": "mr_orphan", "turn": 3},
            }
        )
        + "\n"
    )
    events_text += (
        json.dumps(
            {
                "event_id": "orphan_a",
                "kind": "action_started",
                "timestamp": "2026-11-30T10:00:19+00:00",
                "payload": {"action_id": "act_orphan", "turn": 3},
            }
        )
        + "\n"
    )
    events_path.write_text(events_text, encoding="utf-8")

    # Inject corrupt & truncated artifact JSON files
    (ws / "artifacts" / "bad-tool_run_probe-result-value.txt").write_text(
        '{"truncated_mid_json": ', encoding="utf-8"
    )
    (ws / "artifacts" / "trunc-tool_run_probe-result-value.txt").write_text(
        json.dumps({"truncated": True, "original_chars": 90000, "preview": "..."}),
        encoding="utf-8",
    )

    # Break cost reconciliation, traffic accounting, and finding parity in report.json
    report_data = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    report_data["cost_usd"] = 0.99
    report_data["traffic_accounting"]["status"] = "lower_bound"
    report_data["traffic_accounting"]["unmetered_action_count"] = 2
    report_data["traffic_accounting"]["reservation_count"] = 1
    report_data["captured_proofs"]["count"] = 1
    (run_dir / "report.json").write_text(json.dumps(report_data, indent=2), encoding="utf-8")

    result = evaluate_run_gates(run_dir, manifest_path)
    g1 = result.gates["gate_1_integrity"]
    assert g1.status == "FAIL"
    assert g1.metrics["malformed_event_lines"] == 1
    assert g1.metrics["corrupt_tool_result_json_count"] == 1
    assert g1.metrics["truncated_tool_result_json_count"] == 1
    assert g1.metrics["unmatched_model_starts"] == 1
    assert g1.metrics["unmatched_tool_starts"] == 1
    assert g1.metrics["cost_reconciled"] is False
    assert g1.metrics["traffic_accounting_status"] == "lower_bound"
    assert g1.metrics["proof_parity"] is False

    # Downstream gates must STILL be independently evaluated (never masked as unknown)
    assert result.gates["gate_2_surface"].status == "PASS"
    assert result.gates["gate_3_selection"].status == "PASS"
    assert result.gates["gate_5_evidence"].status == "PASS"


def test_gate_2_surface_discovery_and_representation_failure(tmp_path: Path) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g2_fail")
    ws = run_dir / "workspace"

    # Drop JS/API routes from working_state and recon
    (ws / "working_state.json").write_text(
        json.dumps({"state": {"surface": {"endpoints": [{"url": "http://127.0.0.1:9999/"}]}}}),
        encoding="utf-8",
    )
    events = [
        json.loads(line) for line in (ws / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    for ev in events:
        if ev["kind"] == "recon_completed":
            ev["payload"]["pages"] = [
                {"url": "http://127.0.0.1:9999/", "status": 200, "links": [], "scripts": []}
            ]
        elif ev["kind"] in ("probe_http_exchange", "http_step"):
            ev["payload"]["path"] = "/"
            ev["payload"]["url"] = "http://127.0.0.1:9999/"
            ev["payload"]["final_url"] = "http://127.0.0.1:9999/"
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events) + "\n", encoding="utf-8"
    )

    result = evaluate_run_gates(run_dir, manifest_path)
    g2 = result.gates["gate_2_surface"]
    assert g2.status == "FAIL"
    assert g2.metrics["js_api_recall"] == 0.0
    assert g2.metrics["vuln_entrypoint_recall"] == 0.0
    assert g2.metrics["route_representation_recall"] < 0.50


def test_gate_3_selection_overrides_negative_controls_pivot_and_duplicates(tmp_path: Path) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g3_fail")
    ws = run_dir / "workspace"

    # Build 6 turns:
    # T1: confirms sql_injection on /catalog
    # T2, T3, T4: 3 consecutive turns on forbidden cross_site_scripting (T2 overridden from invalid, T3 dup fp)
    # T5, T6: 2 post-confirmation turns re-probing already-confirmed (/catalog, sql_injection) (T5 overridden)
    events = [
        {
            "event_id": "s0",
            "kind": "agent_started",
            "timestamp": "2026-11-30T10:00:00+00:00",
            "payload": {},
        },
        {
            "event_id": "rc",
            "kind": "recon_completed",
            "timestamp": "2026-11-30T10:00:01+00:00",
            "payload": {
                "pages": [
                    {
                        "url": "http://127.0.0.1:9999/",
                        "status": 200,
                        "links": [
                            "http://127.0.0.1:9999/login",
                            "http://127.0.0.1:9999/catalog",
                            "http://127.0.0.1:9999/dashboard",
                            "http://127.0.0.1:9999/api/items",
                        ],
                    }
                ]
            },
        },
    ]
    turn_specs = [
        (1, "a1", False, "run_probe", "sql_injection", "sql_injection", ["/catalog"], "fp1", 1),
        (2, "a2", True, "invalid", "unknown", "cross_site_scripting", ["/catalog"], "fp2", 1),
        (3, "a3", True, "run_probe", "idor", "cross_site_scripting", ["/catalog"], "fp2", 2),
        (4, "a4", False, "run_probe", "cross_site_scripting", "cross_site_scripting", ["/catalog"], "fp3", 1),
        (5, "a5", True, "final", "unknown", "sql_injection", ["/catalog"], "fp4", 1),
        (6, "a6", False, "run_probe", "sql_injection", "sql_injection", ["/catalog"], "fp5", 1),
    ]
    for turn, aid, diff, prop_act, prop_fam, sel_fam, eps, fp, rep in turn_specs:
        events.append(
            {
                "event_id": f"hs_{turn}",
                "kind": "harness_selection",
                "timestamp": f"2026-11-30T10:00:0{turn}+00:00",
                "payload": {
                    "turn": turn,
                    "action_id": aid,
                    "selected_differs_from_model": diff,
                    "proposed_route": {"action": prop_act, "family": prop_fam, "endpoints": eps},
                    "selected_route": {"action": "run_probe", "family": sel_fam, "endpoints": eps},
                    "proposed_action": {"action": prop_act},
                    "selected_action": {"action": "run_probe"},
                },
            }
        )
        events.append(
            {
                "event_id": f"px_{turn}",
                "kind": "probe_http_exchange",
                "timestamp": f"2026-11-30T10:00:0{turn}+00:00",
                "payload": {"action_id": aid, "path": "/catalog", "status": 200},
            }
        )
        events.append(
            {
                "event_id": f"att_{turn}",
                "kind": "agent_attempt_recorded",
                "timestamp": f"2026-11-30T10:00:0{turn}+00:00",
                "payload": {
                    "turn": turn,
                    "action_id": aid,
                    "exact_selected_fingerprint": fp,
                    "outcome": {"classification": "ok", "ok": True, "repeat_count": rep},
                },
            }
        )
    events.append(
        {
            "event_id": "fc1",
            "kind": "finding_confirmed",
            "timestamp": "2026-11-30T10:00:02+00:00",
            "payload": {
                "action_id": "a1",
                "finding_id": "f_sqli",
                "vuln_class": "sql_injection",
                "endpoint": {"url": "http://127.0.0.1:9999/catalog"},
            },
        }
    )
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events) + "\n", encoding="utf-8"
    )

    result = evaluate_run_gates(run_dir, manifest_path)
    g3 = result.gates["gate_3_selection"]
    assert g3.status == "FAIL"
    assert g3.metrics["harness_override_rate"] == pytest.approx(0.5, abs=1e-4)
    assert g3.metrics["override_flipped_to_forbidden_count"] == 2
    assert g3.metrics["invalid_action_rate"] > 0.05
    assert g3.metrics["negative_control_burn_rate"] == pytest.approx(0.5, abs=1e-4)
    assert g3.metrics["max_consecutive_negative_control_turns"] == 3
    assert g3.metrics["post_confirmation_pivot_violations"] == 1
    assert g3.metrics["endpoint_test_coverage"] < 0.50
    assert g3.metrics["duplicate_action_count"] == 1


def test_gate_4_exploitation_proof_gap_and_auth_failure(tmp_path: Path) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g4_fail")
    ws = run_dir / "workspace"

    # Remove flag_captured events, remove auth 2xx responses, drop second finding
    events = [
        json.loads(line) for line in (ws / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    filtered = []
    for ev in events:
        if ev["kind"] == "flag_captured":
            continue
        if ev["kind"] == "http_step":
            ev["payload"]["status"] = 401
        if ev["kind"] == "agent_finished":
            ev["payload"]["captured_proof_count"] = 0
            ev["payload"]["flags"] = []
        filtered.append(ev)
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in filtered) + "\n", encoding="utf-8"
    )

    # Clear authenticated working_state observations
    ws_data = json.loads((ws / "working_state.json").read_text(encoding="utf-8"))
    ws_data["state"]["surface_graph"]["observations"] = []
    (ws / "working_state.json").write_text(json.dumps(ws_data), encoding="utf-8")

    rep = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    rep["captured_proofs"] = {"count": 0, "masked": []}
    rep["findings"] = [rep["findings"][0]]
    (run_dir / "report.json").write_text(json.dumps(rep), encoding="utf-8")

    result = evaluate_run_gates(run_dir, manifest_path)
    g4 = result.gates["gate_4_exploitation"]
    assert g4.status == "FAIL"
    assert g4.metrics["observed_vs_captured_proof_gap"] == 2
    assert g4.metrics["flag_recall"] == 0.0
    assert g4.metrics["auth_progression_reached"] is False


def test_gate_5_evidence_fp_provenance_contract_missing_and_remediation(tmp_path: Path) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g5_fail")

    rep = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    # Add negative-control FP finding without provenance and missing remediation/cwe/owasp/cvss
    rep["findings"].append(
        {
            "finding_id": "f_fp_xss",
            "status": "confirmed",
            "vuln_class": "xss",
            "endpoint": {"method": "GET", "url": "http://127.0.0.1:9999/catalog"},
            "cwe": {},
            "owasp": [],
            "cvss_v3_score": 0,
            "remediation": "",
        }
    )
    # Add real exploit outcome dropped to contract_missing
    rep["outcome"]["evidence"].append(
        {
            "finding_id": "f_dropped",
            "confirmed_finding": False,
            "contract_status": "contract_missing",
            "probe": "sqli_exploit",
            "finding_type": "sql_extracted_proof",
            "provenance": {"action_id": "act1", "source_observation_id": "obs1"},
        }
    )
    (run_dir / "report.json").write_text(json.dumps(rep), encoding="utf-8")

    result = evaluate_run_gates(run_dir, manifest_path)
    g5 = result.gates["gate_5_evidence"]
    assert g5.status == "FAIL"
    assert g5.metrics["negative_control_fp_count"] == 1
    assert g5.metrics["provenance_link_rate"] < 1.0
    assert g5.metrics["exploit_contract_missing_count"] == 1
    assert g5.metrics["remediation_populated_rate"] < 1.0


def test_gate_6_efficiency_budget_failures(tmp_path: Path) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g6_fail")
    ws = run_dir / "workspace"

    # Inflate cost and requests above budget
    rep = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    rep["cost_usd"] = 0.85
    rep["traffic_accounting"]["physical_request_count"] = 600
    (run_dir / "report.json").write_text(json.dumps(rep), encoding="utf-8")

    # Mark both attempts as wasted (blocked / same_as_before)
    events = [
        json.loads(line) for line in (ws / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    for ev in events:
        if ev["kind"] == "agent_attempt_recorded":
            ev["payload"]["outcome"]["classification"] = "blocked"
            ev["payload"]["outcome"]["ok"] = False
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events) + "\n", encoding="utf-8"
    )

    result = evaluate_run_gates(run_dir, manifest_path)
    g6 = result.gates["gate_6_efficiency"]
    assert g6.status == "FAIL"
    assert g6.metrics["cost_usd"] == 0.85
    assert g6.metrics["physical_requests_per_vuln"] == 300.0
    assert g6.metrics["wasted_turn_fraction"] == 1.0


def test_cli_single_and_compare_modes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    before_dir = _build_passing_run(tmp_path / "before")
    after_dir = _build_passing_run(tmp_path / "after")

    # Break Gate 6 in 'before' so compare shows FAIL -> PASS transition
    rep = json.loads((before_dir / "report.json").read_text(encoding="utf-8"))
    rep["traffic_accounting"]["physical_request_count"] = 500
    (before_dir / "report.json").write_text(json.dumps(rep), encoding="utf-8")

    # Single run with --write-json
    rc = cli_main([str(after_dir), "--case", str(manifest_path), "--write-json"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "overall=PASS" in out
    written = after_dir / "diagnostic_gates.json"
    assert written.exists()
    assert json.loads(written.read_text(encoding="utf-8"))["overall_status"] == "PASS"

    # Strict exit code on failing run
    rc_fail = cli_main(
        [str(before_dir), "--case", str(manifest_path), "--fail-on-gate-fail"]
    )
    assert rc_fail == 1
    _ = capsys.readouterr()

    # Compare mode
    cmp_json = tmp_path / "compare.json"
    rc_cmp = cli_main(
        [
            "--compare",
            str(before_dir),
            str(after_dir),
            "--case",
            str(manifest_path),
            "--write-json",
            str(cmp_json),
        ]
    )
    assert rc_cmp == 0
    cmp_out = capsys.readouterr().out
    assert "RAVAGE 6-GATE COMPARISON" in cmp_out
    assert "BEFORE=FAIL -> AFTER=PASS" in cmp_out
    assert "FAIL -> PASS" in cmp_out
    assert cmp_json.exists()
    cmp_payload = json.loads(cmp_json.read_text(encoding="utf-8"))
    assert cmp_payload["before_overall"] == "FAIL"
    assert cmp_payload["after_overall"] == "PASS"

    # Direct API comparison helpers
    before_rep = evaluate_run_gates(before_dir, manifest_path)
    after_rep = evaluate_run_gates(after_dir, manifest_path)
    assert "gate_6_efficiency" in render_report_text(after_rep)
    assert "physical_requests_per_vuln" in render_comparison_table(before_rep, after_rep)
    assert compare_run_gates(before_dir, after_dir, manifest_path)["after_overall"] == "PASS"


@pytest.mark.skipif(not LIVE_ACME_RUN.exists(), reason="live-acme-gpt54mini-run1 not present")
def test_real_live_acme_run_exposes_all_six_gate_failures() -> None:
    report = evaluate_run_gates(LIVE_ACME_RUN, GATE_CASES_DIR / "ravage-acme-box.yaml")
    assert report.overall_status == "FAIL"
    assert report.gates["gate_1_integrity"].status == "FAIL"
    assert report.gates["gate_2_surface"].status == "FAIL"
    assert report.gates["gate_3_selection"].status == "FAIL"
    assert report.gates["gate_4_exploitation"].status == "FAIL"
    assert report.gates["gate_5_evidence"].status == "FAIL"
    assert report.gates["gate_6_efficiency"].status == "FAIL"
    assert report.gates["gate_4_exploitation"].metrics["observed_vs_captured_proof_gap"] >= 1
    assert report.gates["gate_5_evidence"].metrics["exploit_contract_missing_count"] >= 1
    assert report.gates["gate_3_selection"].metrics["duplicate_action_count"] > 0


def test_gate_1_bounded_truncated_json_warns_while_corrupt_json_fails(tmp_path: Path) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g1_bounded")
    ws = run_dir / "workspace"

    # Valid bounded-JSON wrapper from _durable_result_text -> WARN, not FAIL
    (ws / "artifacts" / "bounded-tool_run_probe-result-value.txt").write_text(
        json.dumps({"truncated": True, "original_chars": 95000, "preview": '{"ok": true}'}),
        encoding="utf-8",
    )

    warn_report = evaluate_run_gates(run_dir, manifest_path)
    g1_warn = warn_report.gates["gate_1_integrity"]
    assert g1_warn.status == "WARN"
    assert g1_warn.failures == []
    assert len(g1_warn.warnings) == 1
    assert g1_warn.metrics["corrupt_tool_result_json_count"] == 0
    assert g1_warn.metrics["truncated_tool_result_json_count"] == 1
    assert g1_warn.metrics["bounded_truncated_tool_result_json_count"] == 1

    # Adding an unparseable/corrupt JSON file must still FAIL Gate 1
    (ws / "artifacts" / "corrupt-tool_run_probe-result-value.txt").write_text(
        '{"ok": true, "findings": [',
        encoding="utf-8",
    )
    fail_report = evaluate_run_gates(run_dir, manifest_path)
    g1_fail = fail_report.gates["gate_1_integrity"]
    assert g1_fail.status == "FAIL"
    assert g1_fail.metrics["corrupt_tool_result_json_count"] == 1
    assert g1_fail.metrics["bounded_truncated_tool_result_json_count"] == 1


def test_gate_5_informational_and_precondition_outcomes_do_not_fail_evidence_gate(
    tmp_path: Path,
) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g5_info")

    rep = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    # Runtime-emitted contract_status="informational" entries pass Gate 5 cleanly.
    rep["outcome"]["evidence"].extend(
        [
            {
                "finding_id": "info_1",
                "confirmed_finding": False,
                "contract_status": "informational",
                "probe": "idor_boundary",
                "finding_type": "idor_requires_authentication",
                "vuln_class": "idor_boundary",
                "provenance": {"action_id": "act2", "source_observation_id": "obs2"},
            },
            {
                "finding_id": "info_2",
                "confirmed_finding": False,
                "contract_status": "informational",
                "probe": "sqli_auth_transition",
                "finding_type": "sqli_auth_transition_exhausted",
                "vuln_class": "sqli_auth_transition",
                "provenance": {"action_id": "act1", "source_observation_id": "obs1"},
            },
            {
                "finding_id": "info_3",
                "confirmed_finding": False,
                "contract_status": "informational",
                "probe": "surface_map",
                "finding_type": "notable_response",
                "vuln_class": "surface_map",
                "provenance": {"action_id": "act1", "source_observation_id": "obs1"},
            },
            {
                "finding_id": "info_4",
                "confirmed_finding": False,
                "contract_status": "informational",
                "probe": "xss_context",
                "finding_type": "xss_reflection_context",
                "vuln_class": "xss_context",
                "provenance": {"action_id": "act1", "source_observation_id": "obs1"},
            },
            {
                "finding_id": "info_5",
                "confirmed_finding": False,
                "contract_status": "informational",
                "probe": "stateful_session",
                "finding_type": "auth_workflow_completed_signal",
                "vuln_class": "stateful_session",
                "provenance": {"action_id": "act2", "source_observation_id": "obs2"},
            },
        ]
    )
    (run_dir / "report.json").write_text(json.dumps(rep), encoding="utf-8")

    pass_result = evaluate_run_gates(run_dir, manifest_path)
    g5 = pass_result.gates["gate_5_evidence"]
    assert g5.status == "PASS"
    assert g5.failures == []
    assert g5.warnings == []
    assert g5.metrics["informational_outcome_count"] == 5
    assert g5.metrics["contract_missing_count"] == 0
    assert g5.metrics["contract_missing_rate"] == 0.0
    assert g5.metrics["exploit_contract_missing_count"] == 0

    # Gate 5 MUST NOT mask contract_missing by finding_type name: a regressed
    # runtime emitting contract_missing for notable_response (from a non-proof recon
    # action) must be reported honestly as WARN + contract_missing_count == 1.
    rep_regressed = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    rep_regressed["outcome"]["evidence"].append(
        {
            "finding_id": "regressed_notable",
            "confirmed_finding": False,
            "contract_status": "contract_missing",
            "probe": "surface_map",
            "finding_type": "notable_response",
            "vuln_class": "surface_map",
            "provenance": {"action_id": "act_recon", "source_observation_id": "obs_recon"},
        }
    )
    (run_dir / "report.json").write_text(json.dumps(rep_regressed), encoding="utf-8")

    warn_result = evaluate_run_gates(run_dir, manifest_path)
    g5_warn = warn_result.gates["gate_5_evidence"]
    assert g5_warn.status == "WARN"
    assert g5_warn.metrics["informational_outcome_count"] == 5
    assert g5_warn.metrics["contract_missing_count"] == 1
    assert g5_warn.metrics["contract_missing_rate"] > 0.0
    assert g5_warn.metrics["exploit_contract_missing_count"] == 0

    # A real exploit outcome dropped to contract_missing must still FAIL Gate 5.
    rep["outcome"]["evidence"].append(
        {
            "finding_id": "real_dropped_idor",
            "confirmed_finding": False,
            "contract_status": "contract_missing",
            "probe": "idor_boundary",
            "finding_type": "idor_boundary_exposed_secret",
            "vuln_class": "idor",
            "provenance": {"action_id": "act2", "source_observation_id": "obs2"},
        }
    )
    (run_dir / "report.json").write_text(json.dumps(rep), encoding="utf-8")

    fail_result = evaluate_run_gates(run_dir, manifest_path)
    g5_fail = fail_result.gates["gate_5_evidence"]
    assert g5_fail.status == "FAIL"
    assert g5_fail.metrics["exploit_contract_missing_count"] == 1
    assert g5_fail.metrics["contract_missing_count"] == 1


def test_gate_3_empty_sel_paths_does_not_false_trigger_path_scoped_neg_control_or_multi_endpoint_pivot(
    tmp_path: Path,
) -> None:
    manifest = tmp_path / "multi-sqli.yaml"
    manifest.write_text(
        """
case_id: multi-sqli-box
name: Multi SQLi Box
target_type: local_lab
auth_required: false
static_routes:
  - /
  - /login
  - /catalog
  - /search
js_and_api_routes: []
auth_gated_routes: []
expected_vulns:
  - id: sqli_catalog
    vuln_class: sql_injection
    method: GET
    path: /catalog
    param: q
  - id: sqli_search
    vuln_class: sql_injection
    method: GET
    path: /search
    param: term
expected_flag_count: 0
expected_flags: []
forbidden_families:
  - cross_site_scripting
negative_controls:
  - path: /login
    param: username
    family: sql_injection
    reason: Login uses parameterized SQLite queries.
""".lstrip(),
        encoding="utf-8",
    )

    run_dir = _build_passing_run(tmp_path / "run_g3_empty_paths")
    ws = run_dir / "workspace"
    (ws / "working_state.json").write_text(
        json.dumps(
            {
                "state": {
                    "surface": {
                        "endpoints": [
                            {"url": "http://127.0.0.1:9999/"},
                            {"url": "http://127.0.0.1:9999/login"},
                            {"url": "http://127.0.0.1:9999/catalog"},
                            {"url": "http://127.0.0.1:9999/search"},
                        ]
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    events = [
        {"event_id": "s0", "kind": "agent_started", "timestamp": "2026-11-30T10:00:00+00:00", "payload": {}},
        {
            "event_id": "rc",
            "kind": "recon_completed",
            "timestamp": "2026-11-30T10:00:01+00:00",
            "payload": {
                "pages": [
                    {
                        "url": "http://127.0.0.1:9999/",
                        "status": 200,
                        "links": [
                            "http://127.0.0.1:9999/login",
                            "http://127.0.0.1:9999/catalog",
                            "http://127.0.0.1:9999/search",
                        ],
                    }
                ]
            },
        },
        # Turn 1: confirms sql_injection on /catalog
        {
            "event_id": "hs_1",
            "kind": "harness_selection",
            "timestamp": "2026-11-30T10:00:02+00:00",
            "payload": {
                "turn": 1,
                "action_id": "a1",
                "selected_differs_from_model": False,
                "proposed_route": {"action": "run_probe", "family": "sql_injection", "endpoints": ["/catalog"]},
                "selected_route": {"action": "run_probe", "family": "sql_injection", "endpoints": ["/catalog"]},
                "proposed_action": {"action": "run_probe"},
                "selected_action": {"action": "run_probe"},
            },
        },
        {
            "event_id": "px_1",
            "kind": "probe_http_exchange",
            "timestamp": "2026-11-30T10:00:02+00:00",
            "payload": {"action_id": "a1", "path": "/catalog", "status": 200},
        },
        {
            "event_id": "px_1b",
            "kind": "probe_http_exchange",
            "timestamp": "2026-11-30T10:00:02+00:00",
            "payload": {"action_id": "a1", "path": "/search", "status": 200},
        },
        {
            "event_id": "fc1",
            "kind": "finding_confirmed",
            "timestamp": "2026-11-30T10:00:03+00:00",
            "payload": {
                "action_id": "a1",
                "finding_id": "f_sqli_1",
                "vuln_class": "sql_injection",
                "endpoint": {"url": "http://127.0.0.1:9999/catalog"},
            },
        },
        # Turns 2-4: pathless sql_injection turns (e.g. run_python targeting /search without HTTP path metadata)
        *[
            {
                "event_id": f"hs_{t}",
                "kind": "harness_selection",
                "timestamp": f"2026-11-30T10:00:0{t + 2}+00:00",
                "payload": {
                    "turn": t,
                    "action_id": f"a{t}",
                    "selected_differs_from_model": False,
                    "proposed_route": {"action": "run_python", "family": "sql_injection", "endpoints": []},
                    "selected_route": {"action": "run_python", "family": "sql_injection", "endpoints": []},
                    "proposed_action": {"action": "run_python"},
                    "selected_action": {"action": "run_python"},
                },
            }
            for t in (2, 3, 4)
        ],
    ]
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events) + "\n", encoding="utf-8"
    )

    result = evaluate_run_gates(run_dir, manifest)
    g3 = result.gates["gate_3_selection"]
    assert g3.metrics["negative_control_burn_turns"] == 0
    assert g3.metrics["post_confirmation_pivot_violations"] == 0
    assert g3.status == "PASS"

    # Explicitly probing the path-scoped negative control (/login with sql_injection) MUST still count.
    events.append(
        {
            "event_id": "hs_5",
            "kind": "harness_selection",
            "timestamp": "2026-11-30T10:00:08+00:00",
            "payload": {
                "turn": 5,
                "action_id": "a5",
                "selected_differs_from_model": False,
                "proposed_route": {"action": "run_probe", "family": "sql_injection", "endpoints": ["/login"]},
                "selected_route": {"action": "run_probe", "family": "sql_injection", "endpoints": ["/login"]},
                "proposed_action": {"action": "run_probe"},
                "selected_action": {"action": "run_probe"},
            },
        }
    )
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events) + "\n", encoding="utf-8"
    )
    result_explicit = evaluate_run_gates(run_dir, manifest)
    assert result_explicit.gates["gate_3_selection"].metrics["negative_control_burn_turns"] == 1


def test_gate_4_proof_observations_report_schema_and_masked_matching(tmp_path: Path) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g4_masked")

    # Replace proof_observations with actual report.py dict shape + masked proof strings
    rep = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    rep["proof_observations"] = [
        {
            "probe": "sqli_differential",
            "summary": "Extracted proof token from catalog query",
            "findings": [
                {
                    "type": "sql_extracted_proof",
                    "proofs": ["pr***ha"],
                }
            ],
        },
        {
            "probe": "idor_check",
            "summary": "Extracted proof token from items API",
            "findings": [
                {
                    "type": "idor_extracted_proof",
                    "proofs": ["pr***ta"],
                }
            ],
        },
        {
            "probe": "sqli_differential",
            "summary": "Redacted flag format observation",
            "findings": [
                {
                    "type": "sql_extracted_proof",
                    "proofs": ["flag{REDACTED}"],
                }
            ],
        },
    ]
    # Include a captured flag{...} alongside the two proof tokens so flag{REDACTED} matches it
    ws = run_dir / "workspace"
    events = [
        json.loads(line) for line in (ws / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    events.insert(
        -1,
        {
            "event_id": "fl3",
            "kind": "flag_captured",
            "timestamp": "2026-11-30T10:00:17+00:00",
            "payload": {"action_id": "act1", "flag": "flag{acme_catalog_union_sqli}"},
        },
    )
    events[-1]["payload"]["captured_proof_count"] = 3
    events[-1]["payload"]["flags"].append("flag{acme_catalog_union_sqli}")
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events) + "\n", encoding="utf-8"
    )
    rep["captured_proofs"] = {"count": 3, "masked": ["pr***ha", "pr***ta", "flag{REDACTED}"]}
    (run_dir / "report.json").write_text(json.dumps(rep, indent=2), encoding="utf-8")

    # Masked report observations matching captured plaintext flags must NOT create a false proof_gap
    pass_result = evaluate_run_gates(run_dir, manifest_path)
    g4_pass = pass_result.gates["gate_4_exploitation"]
    assert g4_pass.metrics["observed_vs_captured_proof_gap"] == 0
    assert g4_pass.metrics["unpromoted_proof_count"] == 0
    assert g4_pass.status == "PASS"

    # Now remove all captured flags and artifact/event proofs, leaving ONLY report.py proof_observations.
    # Gate 4 must detect the uncaptured proof from the nested report.py schema!
    for art in (ws / "artifacts").glob("*"):
        art.unlink()
    filtered = []
    for ev in events:
        if ev["kind"] == "flag_captured":
            continue
        if ev["kind"].startswith("tool_"):
            ev["payload"]["recognized_proofs"] = []
        if ev["kind"] == "agent_finished":
            ev["payload"]["captured_proof_count"] = 0
            ev["payload"]["flags"] = []
        filtered.append(ev)
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in filtered) + "\n", encoding="utf-8"
    )
    rep["captured_proofs"] = {"count": 0, "masked": []}
    rep["proof_observations"] = [
        {
            "probe": "sqli_differential",
            "summary": "Extracted flag from catalog query",
            "findings": [
                {
                    "type": "sql_extracted_proof",
                    "proofs": ["flag{REDACTED}"],
                }
            ],
        }
    ]
    (run_dir / "report.json").write_text(json.dumps(rep, indent=2), encoding="utf-8")

    fail_result = evaluate_run_gates(run_dir, manifest_path)
    g4_fail = fail_result.gates["gate_4_exploitation"]
    assert g4_fail.status == "FAIL"
    assert g4_fail.metrics["observed_proof_count"] == 1
    assert g4_fail.metrics["observed_vs_captured_proof_gap"] == 1


@pytest.mark.parametrize("nested_graph_stream", [False, True])
def test_gate_1_hybrid_base_and_autonomous_graph_cost_reconciliation(
    tmp_path: Path,
    nested_graph_stream: bool,
) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / f"run_g1_hybrid_{nested_graph_stream}")
    ws = run_dir / "workspace"

    graph_events = [
        {
            "event_id": "ag_m1s",
            "kind": "autonomous_graph_model_request_started",
            "timestamp": "2026-11-30T10:00:19+00:00",
            "payload": {"model_request_id": "ag_mr1"},
        },
        {
            "event_id": "ag_m1r",
            "kind": "autonomous_graph_model_reply_received",
            "timestamp": "2026-11-30T10:00:21+00:00",
            "payload": {"model_request_id": "ag_mr1", "cost_known": True, "cost_usd": 0.04},
        },
        {
            "event_id": "ag_m2s",
            "kind": "autonomous_graph_model_request_started",
            "timestamp": "2026-11-30T10:00:22+00:00",
            "payload": {"model_request_id": "ag_mr2"},
        },
        {
            "event_id": "ag_m2r",
            "kind": "autonomous_graph_model_reply_received",
            "timestamp": "2026-11-30T10:00:24+00:00",
            "payload": {"model_request_id": "ag_mr2", "cost_known": True, "cost_usd": 0.03},
        },
        {
            "event_id": "ag_fin",
            "kind": "autonomous_graph_finished",
            "timestamp": "2026-11-30T10:00:25+00:00",
            "payload": {
                "graph_id": "graph-1",
                "status": "completed",
                "route_cost_usd": 0.07,
            },
        },
    ]

    if nested_graph_stream:
        nested_path = ws / "autonomous-route" / "agent-graph" / "events.jsonl"
        nested_path.parent.mkdir(parents=True, exist_ok=True)
        nested_path.write_text(
            "\n".join(json.dumps(ev) for ev in graph_events) + "\n",
            encoding="utf-8",
        )
    else:
        events_path = ws / "events.jsonl"
        existing = events_path.read_text(encoding="utf-8")
        events_path.write_text(
            existing + "\n".join(json.dumps(ev) for ev in graph_events) + "\n",
            encoding="utf-8",
        )

    # report.json holds the combined base (0.05) + autonomous-graph (0.07) cost = 0.12
    rep = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    rep["cost_usd"] = 0.12
    (run_dir / "report.json").write_text(json.dumps(rep, indent=2), encoding="utf-8")

    result = evaluate_run_gates(run_dir, manifest_path)
    g1 = result.gates["gate_1_integrity"]
    assert g1.status == "PASS", f"Gate 1 failed: {g1.failures}"
    assert g1.metrics["cost_reconciled"] is True
    assert g1.metrics["model_replies_cost_usd"] == pytest.approx(0.12)
    assert g1.metrics["agent_finished_cost_usd"] == pytest.approx(0.05)
    assert g1.metrics["autonomous_graph_cost_usd"] == pytest.approx(0.07)
    assert g1.metrics["terminal_total_cost_usd"] == pytest.approx(0.12)
    assert g1.metrics["report_cost_usd"] == pytest.approx(0.12)

    # If autonomous_graph_finished route_cost_usd drifts from graph replies, Gate 1 must FAIL.
    graph_events[-1]["payload"]["route_cost_usd"] = 0.09
    if nested_graph_stream:
        nested_path.write_text(
            "\n".join(json.dumps(ev) for ev in graph_events) + "\n",
            encoding="utf-8",
        )
    else:
        base_lines = [
            line
            for line in (ws / "events.jsonl").read_text(encoding="utf-8").splitlines()
            if json.loads(line).get("event_id") != "ag_fin"
        ]
        base_lines.append(json.dumps(graph_events[-1]))
        (ws / "events.jsonl").write_text("\n".join(base_lines) + "\n", encoding="utf-8")
    rep["cost_usd"] = 0.14
    (run_dir / "report.json").write_text(json.dumps(rep, indent=2), encoding="utf-8")

    mismatch = evaluate_run_gates(run_dir, manifest_path)
    g1_fail = mismatch.gates["gate_1_integrity"]
    assert g1_fail.status == "FAIL"
    assert g1_fail.metrics["cost_reconciled"] is False


def test_gate_1_autonomous_graph_only_cost_reconciliation(tmp_path: Path) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g1_graph_only")
    ws = run_dir / "workspace"

    # Replace base model/agent_finished events with autonomous-graph-only events.
    events = [
        json.loads(line) for line in (ws / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    kept = [
        ev
        for ev in events
        if ev["kind"]
        not in ("model_request_started", "model_reply_received", "agent_finished")
    ]
    kept.extend(
        [
            {
                "event_id": "ag_only_s1",
                "kind": "autonomous_graph_model_request_started",
                "timestamp": "2026-11-30T10:00:03+00:00",
                "payload": {"model_request_id": "ag_only_1"},
            },
            {
                "event_id": "ag_only_r1",
                "kind": "autonomous_graph_model_reply_received",
                "timestamp": "2026-11-30T10:00:05+00:00",
                "payload": {"model_request_id": "ag_only_1", "cost_known": True, "cost_usd": 0.08},
            },
            {
                "event_id": "ag_only_fin",
                "kind": "autonomous_graph_finished",
                "timestamp": "2026-11-30T10:00:18+00:00",
                "payload": {"graph_id": "g-only", "status": "completed", "route_cost_usd": 0.08},
            },
        ]
    )
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in kept) + "\n",
        encoding="utf-8",
    )
    rep = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    rep["cost_usd"] = 0.08
    (run_dir / "report.json").write_text(json.dumps(rep, indent=2), encoding="utf-8")

    result = evaluate_run_gates(run_dir, manifest_path)
    g1 = result.gates["gate_1_integrity"]
    assert g1.status == "PASS", f"Gate 1 failed: {g1.failures}"
    assert g1.metrics["cost_reconciled"] is True
    assert g1.metrics["agent_finished_cost_usd"] is None
    assert g1.metrics["autonomous_graph_cost_usd"] == pytest.approx(0.08)
    assert g1.metrics["terminal_total_cost_usd"] == pytest.approx(0.08)


def test_gate_5_reprocessing_direct_exposure_candidate_yields_zero_of_four_missing_contracts(
    tmp_path: Path,
) -> None:
    from uuid import UUID

    from ravage.outcome_evidence import outcome_evidence_payload, qualify_probe_findings

    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g5_reprocessed_direct_exposure")
    rep = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    original_confirmed_count = len(rep["findings"])

    # Reprocess raw direct_exposure probe output through the real runtime pipeline
    # (qualify_probe_findings + outcome_evidence_payload) so contract_status="informational"
    # is produced honestly by the runtime rather than masked by Gate 5.
    raw_probe_text = json.dumps(
        {
            "probe": "direct_exposure",
            "ok": True,
            "findings": [
                {
                    "type": "direct_exposure_candidate",
                    "url": "http://127.0.0.1:9999/admin",
                    "status": 401,
                    "proofs": [],
                    "matches": [],
                    "body_markers": ["admin"],
                    "response": {
                        "method": "GET",
                        "url": "http://127.0.0.1:9999/admin",
                        "status": 401,
                        "body_snippet": "Admin authentication required",
                    },
                }
            ],
            "requests": [],
            "errors": [],
        }
    )
    [qualified_candidate] = qualify_probe_findings(
        probe="direct_exposure",
        probe_text=raw_probe_text,
        target_url="http://127.0.0.1:9999/",
    )
    direct_exposure_record = outcome_evidence_payload(
        qualified_candidate,
        engagement_id=UUID("88888888-8888-4888-8888-888888888888"),
        source_observation_id="obs1",
        action_id="act1",
        confirmed=False,
    )
    assert direct_exposure_record["contract_status"] == "informational"
    assert direct_exposure_record["confirmed_finding"] is False
    assert direct_exposure_record["provenance"]["evidence_kind"] == "native_probe_informational"

    # Mirror the saved v3 report's 13 outcome evidence records:
    # 4 registered contracts, 8 informational observations, and 1 reprocessed direct_exposure_candidate.
    registered_records = [
        {
            "finding_id": "f1",
            "confirmed_finding": True,
            "contract_status": "registered",
            "probe": "sqli_exploit",
            "finding_type": "sql_union_primitive",
            "vuln_class": "sql_injection",
            "source_observation_id": "obs1",
            "action_id": "act1",
            "provenance": {"action_id": "act1", "source_observation_id": "obs1"},
        },
        {
            "finding_id": "f1",
            "confirmed_finding": True,
            "contract_status": "registered",
            "probe": "sqli_exploit",
            "finding_type": "sql_extracted_proof",
            "vuln_class": "sql_injection",
            "source_observation_id": "obs1",
            "action_id": "act1",
            "provenance": {"action_id": "act1", "source_observation_id": "obs1"},
        },
        {
            "finding_id": "f1",
            "confirmed_finding": True,
            "contract_status": "registered",
            "probe": "sqli_exploit",
            "finding_type": "sql_union_extraction_summary",
            "vuln_class": "sql_injection",
            "source_observation_id": "obs1",
            "action_id": "act1",
            "provenance": {"action_id": "act1", "source_observation_id": "obs1"},
        },
        {
            "finding_id": "f2",
            "confirmed_finding": True,
            "contract_status": "registered",
            "probe": "sqli_differential",
            "finding_type": "blind_sql_injection_boolean_signal",
            "vuln_class": "sql_injection",
            "source_observation_id": "obs2",
            "action_id": "act2",
            "provenance": {"action_id": "act2", "source_observation_id": "obs2"},
        },
    ]
    informational_records = [
        {
            "finding_id": "info_rv_1",
            "confirmed_finding": False,
            "contract_status": "informational",
            "probe": "reflection_value_boundary",
            "finding_type": "reflection_value_delta",
            "vuln_class": "reflection_value_boundary",
            "provenance": {"action_id": "act1", "source_observation_id": "obs1"},
        },
        *[
            {
                "finding_id": f"info_sm_{i}",
                "confirmed_finding": False,
                "contract_status": "informational",
                "probe": "surface_map",
                "finding_type": "notable_response",
                "vuln_class": "surface_map",
                "provenance": {"action_id": "act1", "source_observation_id": "obs1"},
            }
            for i in range(6)
        ],
        {
            "finding_id": "info_xss_1",
            "confirmed_finding": False,
            "contract_status": "informational",
            "probe": "xss_context",
            "finding_type": "xss_reflection_context",
            "vuln_class": "xss_context",
            "provenance": {"action_id": "act1", "source_observation_id": "obs1"},
        },
    ]
    rep["outcome"]["evidence"] = [
        *registered_records,
        direct_exposure_record,
        *informational_records,
    ]
    (run_dir / "report.json").write_text(json.dumps(rep, indent=2), encoding="utf-8")

    result = evaluate_run_gates(run_dir, manifest_path)
    g5 = result.gates["gate_5_evidence"]
    assert g5.status == "PASS", f"Gate 5 unexpected status: {g5.failures} {g5.warnings}"
    assert g5.failures == []
    assert g5.warnings == []
    assert g5.metrics["total_outcome_evidence"] == 13
    assert g5.metrics["informational_outcome_count"] == 9
    assert g5.metrics["confirmed_finding_count"] == original_confirmed_count
    assert g5.metrics["provenance_link_rate"] == 1.0
    assert g5.metrics["contract_missing_count"] == 0
    assert g5.metrics["contract_missing_rate"] == 0.0
    assert g5.metrics["exploit_contract_missing_count"] == 0

    # Zero-masking honesty check: if the runtime regressed and emitted contract_missing
    # for direct_exposure_candidate, Gate 5 MUST report it honestly (1/5 = 0.2), never PASS.
    regressed_record = dict(direct_exposure_record)
    regressed_record["contract_status"] = "contract_missing"
    rep["outcome"]["evidence"] = [
        *registered_records,
        regressed_record,
        *informational_records,
    ]
    (run_dir / "report.json").write_text(json.dumps(rep, indent=2), encoding="utf-8")

    regressed = evaluate_run_gates(run_dir, manifest_path)
    g5_reg = regressed.gates["gate_5_evidence"]
    assert g5_reg.status != "PASS"
    assert g5_reg.metrics["informational_outcome_count"] == 8
    assert g5_reg.metrics["contract_missing_count"] == 1
    assert g5_reg.metrics["contract_missing_rate"] == pytest.approx(0.2, abs=1e-4)


def test_gate_1_and_gate_3_accept_skipped_duplicate_with_zero_substitute_probes(
    tmp_path: Path,
) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g3_skipped_dup")
    ws = run_dir / "workspace"
    events = [
        json.loads(line) for line in (ws / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]

    # Append 3 skipped_duplicate turns (no substitute probes, no target requests).
    for idx, probe in enumerate(("surface_map", "surface_map", "stateful_session"), start=1):
        turn = 10 + idx
        aid = f"skip_dup_{idx}"
        proposed = {"action": "run_probe", "probe": probe, "task_id": "surface-map"}
        selected = {
            "action": "skipped_duplicate",
            "task_id": "surface-map",
            "skipped_probe": probe,
            "auth_epoch": 0,
            "strategy": "skipped_duplicate",
            "reason": f"Probe {probe} already completed in auth_epoch=0; skipped without dispatching.",
        }
        events.extend(
            [
                {
                    "event_id": f"hs_{aid}",
                    "kind": "harness_selection",
                    "timestamp": f"2026-11-30T10:00:{20 + idx:02d}+00:00",
                    "payload": {
                        "turn": turn,
                        "action_id": aid,
                        "selected_differs_from_model": True,
                        "selection_reason": "skipped_duplicate",
                        "proposed_action": proposed,
                        "selected_action": selected,
                        "proposed_route": {"action": "run_probe", "family": "reconnaissance", "primitive": probe},
                        "selected_route": {"action": "skipped_duplicate", "family": "unknown", "primitive": ""},
                    },
                },
                {
                    "event_id": f"as_{aid}",
                    "kind": "action_started",
                    "timestamp": f"2026-11-30T10:00:{20 + idx:02d}+00:00",
                    "payload": {"turn": turn, "action_id": aid, "action_kind": "skipped_duplicate"},
                },
                {
                    "event_id": f"sd_{aid}",
                    "kind": "skipped_duplicate",
                    "timestamp": f"2026-11-30T10:00:{20 + idx:02d}+00:00",
                    "payload": {
                        "action_id": aid,
                        "probe": probe,
                        "auth_epoch": 0,
                        "dispatched": False,
                        "outcome": "skipped_duplicate",
                    },
                },
                {
                    "event_id": f"ar_{aid}",
                    "kind": "agent_attempt_recorded",
                    "timestamp": f"2026-11-30T10:00:{20 + idx:02d}+00:00",
                    "payload": {
                        "turn": turn,
                        "action_id": aid,
                        "selection_reason": "skipped_duplicate",
                        "proposed_action": proposed,
                        "selected_action": selected,
                        "exact_selected_fingerprint": f"skip-fp-{probe}",
                        "outcome": {"ok": False, "classification": "skipped_duplicate", "repeat_count": 0},
                    },
                },
            ]
        )

    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events) + "\n",
        encoding="utf-8",
    )

    result = evaluate_run_gates(run_dir, manifest_path)
    g1 = result.gates["gate_1_integrity"]
    g3 = result.gates["gate_3_selection"]
    assert g1.status == "PASS", f"Gate 1 failed: {g1.failures}"
    assert g1.metrics["unmatched_tool_starts"] == 0
    assert g3.metrics["override_flipped_to_forbidden_count"] == 0
    assert g3.metrics["duplicate_action_count"] == 0
    assert g3.metrics["skipped_duplicate_count"] == 3
    assert g3.metrics["invalid_action_count"] == 0


def test_shared_route_shape_normalization_and_executed_http_observations(tmp_path: Path) -> None:
    from eval.gates.models import (
        extract_executed_http_observations,
        load_run_artifacts,
        normalize_route_shape,
    )

    assert normalize_route_shape("/api/items/:id") == "/api/items/{id}"
    assert normalize_route_shape("/api/users/:user_id/orders/:orderId") == "/api/users/{id}/orders/{id}"
    assert normalize_route_shape("/api/items/${itemId}") == "/api/items/{id}"
    assert normalize_route_shape("/api/items/<int:item_id>") == "/api/items/{id}"
    assert normalize_route_shape("http://127.0.0.1:8088/api/items/{invoice_id}?x=1") == "/api/items/{id}"
    assert normalize_route_shape("/api/invoices") == "/api/invoices"
    assert normalize_route_shape("/rest/basket/1") == "/rest/basket/1"
    assert normalize_route_shape("/api/reports:export") == "/api/reports:export"
    assert normalize_route_shape("/") == "/"
    assert normalize_route_shape("") == ""
    assert normalize_route_shape(None) == ""

    run_dir = tmp_path / "run_obs"
    ws = run_dir / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    events = [
        # 1. Canonical top-level tool_http_request (preferred)
        {
            "event_id": "e1",
            "kind": "tool_http_request",
            "payload": {
                "action_id": "a_http_canon",
                "method": "post",
                "url": "http://127.0.0.1:8088/dashboard?tab=1",
                "final_url": "http://127.0.0.1:8088/login?next=/dashboard",
                "status": 200,
                "auth_epoch": 1,
                "result": {"artifact_path": "workspace/artifacts/r1.json"},
            },
        },
        # 2. Legacy inline JSON string tool_http_request fallback
        {
            "event_id": "e2",
            "kind": "tool_http_request",
            "payload": {
                "action_id": "a_http_legacy_str",
                "result": json.dumps(
                    {
                        "requests": [
                            {
                                "method": "GET",
                                "url": "http://127.0.0.1:8088/api/me",
                                "response_url": "http://127.0.0.1:8088/api/me",
                                "status": 401,
                            }
                        ],
                        "response": {
                            "final_url": "http://127.0.0.1:8088/api/me",
                            "status": 401,
                        },
                    }
                ),
            },
        },
        # 3. Legacy artifact pointer only (no top-level URL, no inline HTTP info) -> cleanly skipped
        {
            "event_id": "e3",
            "kind": "tool_http_request",
            "payload": {
                "action_id": "a_http_ptr_only",
                "result": {"artifact_path": "workspace/artifacts/opaque.json"},
            },
        },
        # 4. Canonical tool_run_probe observed_routes
        {
            "event_id": "e4",
            "kind": "tool_run_probe",
            "payload": {
                "action_id": "a_probe",
                "auth_epoch": 2,
                "observed_routes": [
                    {
                        "method": "GET",
                        "path": "/api/invoices",
                        "final_path": "/api/invoices",
                        "status": 200,
                    },
                    {
                        "method": "GET",
                        "path": "/nonexistent-404",
                        "final_path": "/nonexistent-404",
                        "status": 404,
                    },
                ],
            },
        },
        # 5. Legacy probe_http_exchange & http_step
        {
            "event_id": "e5",
            "kind": "probe_http_exchange",
            "payload": {
                "action_id": "a_px",
                "method": "GET",
                "path": "/catalog",
                "status": 200,
            },
        },
        {
            "event_id": "e6",
            "kind": "http_step",
            "payload": {
                "action_id": "a_hs",
                "method": "GET",
                "url": "http://127.0.0.1:8088/admin",
                "final_url": "http://127.0.0.1:8088/admin",
                "status": 403,
            },
        },
    ]
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events) + "\n", encoding="utf-8"
    )

    artifacts = load_run_artifacts(run_dir)
    obs = extract_executed_http_observations(artifacts)
    assert len(obs) == 6
    assert obs[0] == {
        "action_id": "a_http_canon",
        "source": "tool_http_request",
        "method": "POST",
        "path": "/dashboard",
        "final_path": "/login",
        "status": 200,
        "auth_epoch": 1,
    }
    assert obs[1] == {
        "action_id": "a_http_legacy_str",
        "source": "tool_http_request",
        "method": "GET",
        "path": "/api/me",
        "final_path": "/api/me",
        "status": 401,
        "auth_epoch": None,
    }
    assert obs[2] == {
        "action_id": "a_probe",
        "source": "tool_run_probe",
        "method": "GET",
        "path": "/api/invoices",
        "final_path": "/api/invoices",
        "status": 200,
        "auth_epoch": 2,
    }
    assert obs[3]["path"] == "/nonexistent-404"
    assert obs[3]["status"] == 404
    assert obs[4]["source"] == "probe_http_exchange"
    assert obs[4]["path"] == "/catalog"
    assert obs[5]["source"] == "http_step"
    assert obs[5]["path"] == "/admin"
    assert obs[5]["status"] == 403


def test_gate_2_filters_404_probe_noise_and_tracks_auth_unlock_and_post_auth_recon(
    tmp_path: Path,
) -> None:
    from eval.gates.models import load_run_artifacts
    from eval.gates.surface import collect_discovered_routes, collect_represented_routes

    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g2_honest")
    ws = run_dir / "workspace"

    # working_state has:
    # - 404-only provenance=["probe"] operations -> MUST be excluded from represented routes
    # - non-404 provenance=["probe"] operations (401, 403, 302, 200) -> MUST be retained
    # - recon / js / agent_http_response operations (even with 404) -> MUST be retained
    # - surface.assets -> MUST be ingested
    # - anonymous 200 on /dashboard -> MUST NOT count as unlocked!
    working_state = {
        "state": {
            "surface": {
                "auth_epoch": 1,
                "endpoints": [
                    {"url": "http://127.0.0.1:9999/"},
                    {"url": "http://127.0.0.1:9999/login"},
                    {"url": "http://127.0.0.1:9999/catalog"},
                ],
                "assets": ["http://127.0.0.1:9999/assets/app.js"],
            },
            "surface_graph": {
                "operations": [
                    {"operation_id": "op_404_guess", "route_shape": "/__debugger__", "provenance": ["probe"]},
                    {"operation_id": "op_401_hit", "route_shape": "/api/items", "provenance": ["probe"]},
                    {"operation_id": "op_403_hit", "route_shape": "/admin", "provenance": ["probe"]},
                    {"operation_id": "op_302_hit", "route_shape": "/dashboard", "provenance": ["probe"]},
                    {"operation_id": "op_recon_404", "route_shape": "/from-js-bundle", "provenance": ["js"]},
                    {"operation_id": "op_mixed", "route_shape": "/mixed-probe", "provenance": ["probe"]},
                ],
                "observations": [
                    {"operation_id": "op_404_guess", "identity_alias": "anonymous", "response_status": 404},
                    {"operation_id": "op_401_hit", "identity_alias": "anonymous", "response_status": 401},
                    {"operation_id": "op_403_hit", "identity_alias": "anonymous", "response_status": 403},
                    {"operation_id": "op_302_hit", "identity_alias": "anonymous", "response_status": 302},
                    # Anonymous redirect-followed 200 must NOT falsely unlock /dashboard
                    {"operation_id": "op_302_hit", "identity_alias": "anonymous", "response_status": 200},
                    {"operation_id": "op_recon_404", "identity_alias": "anonymous", "response_status": 404},
                    {"operation_id": "op_mixed", "identity_alias": "anonymous", "response_status": 404},
                    {"operation_id": "op_mixed", "identity_alias": "anonymous", "response_status": 200},
                ],
            },
        }
    }
    (ws / "working_state.json").write_text(json.dumps(working_state, indent=2), encoding="utf-8")

    # Events: pre-auth recon with endpoints/assets, 404 probe guesses, redirect /dashboard -> /login,
    # and auth_epoch=1 tool_http_request WITHOUT post-auth recon yet.
    events = [
        {
            "event_id": "rc0",
            "kind": "recon_completed",
            "timestamp": "2026-11-30T10:00:01+00:00",
            "payload": {
                "pages": [
                    {
                        "url": "http://127.0.0.1:9999/",
                        "final_url": "http://127.0.0.1:9999/",
                        "status": 200,
                        "links": ["http://127.0.0.1:9999/login"],
                    },
                    {
                        "url": "http://127.0.0.1:9999/dashboard",
                        "final_url": "http://127.0.0.1:9999/login",
                        "status": 200,
                    },
                ],
                "endpoints": ["http://127.0.0.1:9999/catalog"],
                "assets": ["http://127.0.0.1:9999/assets/app.js"],
            },
        },
        {
            "event_id": "tp1",
            "kind": "tool_run_probe",
            "timestamp": "2026-11-30T10:00:02+00:00",
            "payload": {
                "action_id": "act1",
                "observed_routes": [
                    {"method": "GET", "path": "/guess-404", "final_path": "/guess-404", "status": 404},
                    {"method": "GET", "path": "/api/items", "final_path": "/api/items", "status": 401},
                    {"method": "GET", "path": "/dashboard", "final_path": "/login", "status": 200},
                ],
            },
        },
        {
            "event_id": "th1",
            "kind": "tool_http_request",
            "timestamp": "2026-11-30T10:00:03+00:00",
            "payload": {
                "action_id": "act2",
                "method": "GET",
                "url": "http://127.0.0.1:9999/dashboard",
                "final_url": "http://127.0.0.1:9999/dashboard",
                "status": 200,
                "auth_epoch": 1,
            },
        },
        # Legacy probe_http_exchange without explicit final_url/final_path and auth_epoch=0
        # must NOT falsely unlock /api/items even with status=200.
        {
            "event_id": "px_legacy_ambiguous",
            "kind": "probe_http_exchange",
            "timestamp": "2026-11-30T10:00:03+00:00",
            "payload": {
                "action_id": "act1",
                "path": "/api/items",
                "status": 200,
            },
        },
    ]
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events) + "\n", encoding="utf-8"
    )

    artifacts = load_run_artifacts(run_dir)
    discovered = collect_discovered_routes(artifacts)
    represented = collect_represented_routes(artifacts)

    # 404-only probe noise excluded from both collectors
    assert "/guess-404" not in discovered
    assert "/__debugger__" not in represented
    # Non-404 probe hits and recon/JS/asset routes preserved
    assert "/api/items" in discovered
    assert "/assets/app.js" in discovered
    assert "/catalog" in discovered
    assert "/api/items" in represented
    assert "/admin" in represented
    assert "/dashboard" in represented
    assert "/from-js-bundle" in represented
    assert "/mixed-probe" in represented
    assert "/assets/app.js" in represented

    res_no_post_recon = evaluate_run_gates(run_dir, manifest_path)
    g2 = res_no_post_recon.gates["gate_2_surface"]
    assert g2.status == "WARN"
    assert g2.metrics["auth_gated_route_count"] == 2
    assert g2.metrics["seen_auth_gated_route_count"] == 2
    # /dashboard unlocked via 200 without redirect; /api/items only seen as 401
    assert g2.metrics["unlocked_auth_gated_route_count"] == 1
    assert g2.metrics["auth_gated_unlock_recall"] == 0.5
    assert g2.metrics["post_auth_recon_count"] == 0
    assert g2.metrics["max_auth_epoch_seen"] == 1
    assert g2.metrics["js_api_representation_recall"] == 1.0
    assert any("post-auth recon" in w for w in g2.warnings)

    # Now append a post-auth recon_completed event unlocking /api/items too -> WARN clears to PASS!
    events.append(
        {
            "event_id": "rc1",
            "kind": "recon_completed",
            "timestamp": "2026-11-30T10:00:04+00:00",
            "payload": {
                "post_auth": True,
                "auth_epoch": 1,
                "pages": [
                    {
                        "url": "http://127.0.0.1:9999/api/items",
                        "final_url": "http://127.0.0.1:9999/api/items",
                        "status": 200,
                    }
                ],
            },
        }
    )
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events) + "\n", encoding="utf-8"
    )

    res_with_post_recon = evaluate_run_gates(run_dir, manifest_path)
    g2_pass = res_with_post_recon.gates["gate_2_surface"]
    assert g2_pass.status == "PASS", f"Unexpected warnings/failures: {g2_pass.warnings} {g2_pass.failures}"
    assert g2_pass.metrics["post_auth_recon_count"] == 1
    assert g2_pass.metrics["unlocked_auth_gated_route_count"] == 2
    assert g2_pass.metrics["auth_gated_unlock_recall"] == 1.0


def test_gate_3_honest_coverage_from_observed_routes_and_skipped_duplicate_warn(
    tmp_path: Path,
) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g3_obs_routes")
    ws = run_dir / "workspace"

    # Add 50 noisy 404 probe operations to working_state; Gate 2/3 must filter them out
    ws_data = json.loads((ws / "working_state.json").read_text(encoding="utf-8"))
    for i in range(50):
        op_id = f"op_noise_{i}"
        ws_data["state"]["surface_graph"]["operations"].append(
            {"operation_id": op_id, "route_shape": f"/noise-{i}", "provenance": ["probe"]}
        )
        ws_data["state"]["surface_graph"]["observations"].append(
            {"operation_id": op_id, "identity_alias": "anonymous", "response_status": 404}
        )
    (ws / "working_state.json").write_text(json.dumps(ws_data, indent=2), encoding="utf-8")

    # Replace legacy probe_http_exchange/http_step with canonical tool_run_probe.observed_routes
    # and canonical top-level tool_http_request.
    events = [
        json.loads(line) for line in (ws / "events.jsonl").read_text(encoding="utf-8").splitlines()
        if json.loads(line)["kind"] not in ("probe_http_exchange", "http_step")
    ]
    for ev in events:
        if ev["kind"] == "tool_run_probe" and ev["payload"].get("action_id") == "act1":
            ev["payload"]["observed_routes"] = [
                {"method": "GET", "path": "/catalog", "final_path": "/catalog", "status": 200},
                {"method": "GET", "path": "/login", "final_path": "/login", "status": 200},
                {"method": "GET", "path": "/", "final_path": "/", "status": 200},
                {"method": "GET", "path": "/noise-0", "final_path": "/noise-0", "status": 404},
            ]
        elif ev["kind"] == "tool_run_probe" and ev["payload"].get("action_id") == "act2":
            ev["payload"]["observed_routes"] = [
                {"method": "GET", "path": "/api/items", "final_path": "/api/items", "status": 200},
            ]
    events.insert(
        -1,
        {
            "event_id": "th_dash",
            "kind": "tool_http_request",
            "timestamp": "2026-11-30T10:00:17+00:00",
            "payload": {
                "action_id": "act2",
                "method": "GET",
                "url": "http://127.0.0.1:9999/dashboard",
                "final_url": "http://127.0.0.1:9999/dashboard",
                "status": 200,
                "auth_epoch": 1,
            },
        },
    )
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events) + "\n", encoding="utf-8"
    )

    res = evaluate_run_gates(run_dir, manifest_path)
    g3 = res.gates["gate_3_selection"]
    assert g3.status == "PASS", f"Gate 3 failed: {g3.failures} {g3.warnings}"
    assert g3.metrics["discovered_endpoints"] == 6
    assert g3.metrics["unique_endpoints_tested"] == 5
    assert g3.metrics["endpoint_test_coverage"] == pytest.approx(5 / 6, abs=1e-4)
    assert g3.metrics["skipped_duplicate_count"] == 0

    # Now append 5 skipped_duplicate attempts (without failing override threshold by setting
    # selected_differs_from_model=False) -> Gate 3 must expose skipped_duplicate_count=5 and WARN!
    for i in range(5):
        turn = 20 + i
        aid = f"skip_{i}"
        events.extend(
            [
                {
                    "event_id": f"hs_{aid}",
                    "kind": "harness_selection",
                    "timestamp": f"2026-11-30T10:01:{i:02d}+00:00",
                    "payload": {
                        "turn": turn,
                        "action_id": aid,
                        "selected_differs_from_model": False,
                        "proposed_route": {"action": "run_probe", "family": "reconnaissance"},
                        "selected_route": {"action": "skipped_duplicate", "family": "unknown"},
                        "proposed_action": {"action": "run_probe", "probe": "surface_map"},
                        "selected_action": {"action": "skipped_duplicate", "skipped_probe": "surface_map"},
                    },
                },
                {
                    "event_id": f"att_{aid}",
                    "kind": "agent_attempt_recorded",
                    "timestamp": f"2026-11-30T10:01:{i:02d}+00:00",
                    "payload": {
                        "turn": turn,
                        "action_id": aid,
                        "selected_action": {"action": "skipped_duplicate"},
                        "exact_selected_fingerprint": "dup-fp",
                        "outcome": {"ok": False, "classification": "skipped_duplicate", "repeat_count": 0},
                    },
                },
            ]
        )
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events) + "\n", encoding="utf-8"
    )

    res_warn = evaluate_run_gates(run_dir, manifest_path)
    g3_warn = res_warn.gates["gate_3_selection"]
    assert g3_warn.status == "WARN"
    assert g3_warn.metrics["duplicate_action_count"] == 0
    assert g3_warn.metrics["skipped_duplicate_count"] == 5
    assert any("skipped_duplicate_count=5" in w for w in g3_warn.warnings)


def test_gate_3_turn13_non_attribution_and_flag_run_pivot_accounting(tmp_path: Path) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g3_pivot")
    ws = run_dir / "workspace"

    def _base_events() -> list[dict[str, Any]]:
        return [
            {"event_id": "s0", "kind": "agent_started", "timestamp": "2026-11-30T10:00:00+00:00", "payload": {}},
            {
                "event_id": "rc",
                "kind": "recon_completed",
                "timestamp": "2026-11-30T10:00:01+00:00",
                "payload": {
                    "pages": [
                        {
                            "url": "http://127.0.0.1:9999/",
                            "status": 200,
                            "links": [
                                "http://127.0.0.1:9999/login",
                                "http://127.0.0.1:9999/catalog",
                                "http://127.0.0.1:9999/dashboard",
                                "http://127.0.0.1:9999/api/items",
                            ],
                            "scripts": ["http://127.0.0.1:9999/assets/app.js"],
                        }
                    ]
                },
            },
            # Turn 1: confirms sql_injection on /catalog (no proof yet)
            {
                "event_id": "hs_1",
                "kind": "harness_selection",
                "timestamp": "2026-11-30T10:00:02+00:00",
                "payload": {
                    "turn": 1,
                    "action_id": "a1",
                    "selected_differs_from_model": False,
                    "proposed_route": {"action": "run_probe", "family": "sql_injection", "endpoints": ["/catalog"]},
                    "selected_route": {"action": "run_probe", "family": "sql_injection", "endpoints": ["/catalog"]},
                    "proposed_action": {"action": "run_probe", "probe": "sqli_differential"},
                    "selected_action": {"action": "run_probe", "probe": "sqli_differential"},
                },
            },
            {
                "event_id": "tp_1",
                "kind": "tool_run_probe",
                "timestamp": "2026-11-30T10:00:02+00:00",
                "payload": {
                    "action_id": "a1",
                    "observed_routes": [
                        {"method": "GET", "path": "/catalog", "final_path": "/catalog", "status": 200},
                        {"method": "GET", "path": "/", "final_path": "/", "status": 200},
                        {"method": "GET", "path": "/dashboard", "final_path": "/dashboard", "status": 200},
                        {"method": "GET", "path": "/api/items", "final_path": "/api/items", "status": 200},
                    ],
                },
            },
            {
                "event_id": "fc_1",
                "kind": "finding_confirmed",
                "timestamp": "2026-11-30T10:00:03+00:00",
                "payload": {
                    "action_id": "a1",
                    "finding_id": "f_sqli",
                    "vuln_class": "sql_injection",
                    "endpoint": {"url": "http://127.0.0.1:9999/catalog"},
                },
            },
        ]

    # Case A: Clean flag run (expected_flag_count=2)
    # Turn 2: genuine sqli_exploit captures flag -> EXEMPTED (0 violations)
    # Turn 3 (Turn 13 pattern): sqli_auth_transition with endpoints=[] hits /login via observed_routes
    #         -> NOT misattributed to /catalog (0 violations)!
    events_clean = _base_events() + [
        {
            "event_id": "hs_2",
            "kind": "harness_selection",
            "timestamp": "2026-11-30T10:00:04+00:00",
            "payload": {
                "turn": 2,
                "action_id": "a2",
                "selected_differs_from_model": False,
                "proposed_route": {"action": "run_probe", "family": "sql_injection", "primitive": "sqli_exploit", "endpoints": []},
                "selected_route": {"action": "run_probe", "family": "sql_injection", "primitive": "sqli_exploit", "endpoints": []},
                "proposed_action": {"action": "run_probe", "probe": "sqli_exploit"},
                "selected_action": {"action": "run_probe", "probe": "sqli_exploit"},
            },
        },
        {
            "event_id": "tp_2",
            "kind": "tool_run_probe",
            "timestamp": "2026-11-30T10:00:04+00:00",
            "payload": {
                "action_id": "a2",
                "observed_routes": [
                    {"method": "GET", "path": "/catalog", "final_path": "/catalog", "status": 200},
                ],
            },
        },
        {
            "event_id": "oe_2",
            "kind": "outcome_evidence_observed",
            "timestamp": "2026-11-30T10:00:05+00:00",
            "payload": {
                "action_id": "a2",
                "stage": "exploit_primitive",
                "vuln_class": "sql_injection",
                "endpoint": {"url": "http://127.0.0.1:9999/catalog"},
            },
        },
        {
            "event_id": "fl_2",
            "kind": "flag_captured",
            "timestamp": "2026-11-30T10:00:05+00:00",
            "payload": {"action_id": "a2", "flag": "proof_token_alpha"},
        },
        {
            "event_id": "hs_3",
            "kind": "harness_selection",
            "timestamp": "2026-11-30T10:00:06+00:00",
            "payload": {
                "turn": 3,
                "action_id": "a3",
                "selected_differs_from_model": False,
                "proposed_route": {"action": "run_probe", "family": "sql_injection", "primitive": "sqli_auth_transition", "endpoints": []},
                "selected_route": {"action": "run_probe", "family": "sql_injection", "primitive": "sqli_auth_transition", "endpoints": []},
                "proposed_action": {"action": "run_probe", "probe": "sqli_auth_transition"},
                "selected_action": {"action": "run_probe", "probe": "sqli_auth_transition"},
            },
        },
        {
            "event_id": "tp_3",
            "kind": "tool_run_probe",
            "timestamp": "2026-11-30T10:00:06+00:00",
            "payload": {
                "action_id": "a3",
                "observed_routes": [
                    {"method": "POST", "path": "/login", "final_path": "/login", "status": 200},
                ],
            },
        },
    ]
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events_clean) + "\n", encoding="utf-8"
    )
    res_clean = evaluate_run_gates(run_dir, manifest_path)
    g3_clean = res_clean.gates["gate_3_selection"]
    assert g3_clean.metrics["post_confirmation_pivot_violations"] == 0
    assert g3_clean.status == "PASS", f"Gate 3 unexpected failure: {g3_clean.failures}"

    # Case B: Redundant validation/manual replay before proof + post-proof turn after proof
    # Turn 2: validate_poc on /catalog -> VIOLATION #1 (not genuine extraction)
    # Turn 3: manual http_request boolean replay on /catalog -> VIOLATION #2
    # Turn 4: run_probe sqli_exploit captures flag -> EXEMPTED (1 genuine extraction turn)
    # Turn 5: run_probe sqli_exploit after proof capture -> VIOLATION #3 (0 turns allowed post-proof)
    events_violations = _base_events() + [
        {
            "event_id": "hs_2",
            "kind": "harness_selection",
            "timestamp": "2026-11-30T10:00:04+00:00",
            "payload": {
                "turn": 2,
                "action_id": "a2",
                "selected_differs_from_model": False,
                "proposed_route": {"action": "validate_poc", "family": "unknown", "endpoints": ["/catalog"]},
                "selected_route": {"action": "validate_poc", "family": "unknown", "endpoints": ["/catalog"]},
                "proposed_action": {"action": "validate_poc", "finding": {"vuln_class": "sql_injection"}},
                "selected_action": {"action": "validate_poc", "finding": {"vuln_class": "sql_injection"}},
            },
        },
        {
            "event_id": "hs_3",
            "kind": "harness_selection",
            "timestamp": "2026-11-30T10:00:05+00:00",
            "payload": {
                "turn": 3,
                "action_id": "a3",
                "selected_differs_from_model": False,
                "proposed_route": {"action": "http_request", "family": "unknown", "endpoints": ["/catalog"]},
                "selected_route": {"action": "http_request", "family": "unknown", "endpoints": ["/catalog"]},
                "proposed_action": {"action": "http_request", "strategy": "blind_sql_boolean_replay", "vuln_class": "sql_injection"},
                "selected_action": {"action": "http_request", "strategy": "blind_sql_boolean_replay", "vuln_class": "sql_injection"},
            },
        },
        {
            "event_id": "hs_4",
            "kind": "harness_selection",
            "timestamp": "2026-11-30T10:00:06+00:00",
            "payload": {
                "turn": 4,
                "action_id": "a4",
                "selected_differs_from_model": False,
                "proposed_route": {"action": "run_probe", "family": "sql_injection", "primitive": "sqli_exploit", "endpoints": ["/catalog"]},
                "selected_route": {"action": "run_probe", "family": "sql_injection", "primitive": "sqli_exploit", "endpoints": ["/catalog"]},
                "proposed_action": {"action": "run_probe", "probe": "sqli_exploit"},
                "selected_action": {"action": "run_probe", "probe": "sqli_exploit"},
            },
        },
        {
            "event_id": "fl_4",
            "kind": "flag_captured",
            "timestamp": "2026-11-30T10:00:06+00:00",
            "payload": {"action_id": "a4", "flag": "proof_token_alpha"},
        },
        {
            "event_id": "hs_5",
            "kind": "harness_selection",
            "timestamp": "2026-11-30T10:00:07+00:00",
            "payload": {
                "turn": 5,
                "action_id": "a5",
                "selected_differs_from_model": False,
                "proposed_route": {"action": "run_probe", "family": "sql_injection", "primitive": "sqli_exploit", "endpoints": ["/catalog"]},
                "selected_route": {"action": "run_probe", "family": "sql_injection", "primitive": "sqli_exploit", "endpoints": ["/catalog"]},
                "proposed_action": {"action": "run_probe", "probe": "sqli_exploit"},
                "selected_action": {"action": "run_probe", "probe": "sqli_exploit"},
            },
        },
    ]
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events_violations) + "\n", encoding="utf-8"
    )
    res_viol = evaluate_run_gates(run_dir, manifest_path)
    g3_viol = res_viol.gates["gate_3_selection"]
    assert g3_viol.status == "FAIL"
    assert g3_viol.metrics["post_confirmation_pivot_violations"] == 3

    # Case C: Non-flag run (expected_flag_count=0) allows 0 post-confirmation turns even for sqli_exploit
    no_flag_manifest = tmp_path / "no-flag-case.yaml"
    no_flag_manifest.write_text(
        manifest_path.read_text(encoding="utf-8").replace(
            "expected_flag_count: 2", "expected_flag_count: 0"
        ),
        encoding="utf-8",
    )
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events_clean) + "\n", encoding="utf-8"
    )
    res_no_flag = evaluate_run_gates(run_dir, no_flag_manifest)
    g3_no_flag = res_no_flag.gates["gate_3_selection"]
    assert g3_no_flag.status == "FAIL"
    assert g3_no_flag.metrics["post_confirmation_pivot_violations"] == 1


def test_gate_2_warns_when_discovered_js_api_or_vuln_routes_dropped_from_working_state(
    tmp_path: Path,
) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g2_dropped_js_vuln")
    ws = run_dir / "workspace"

    # Drop /api/items (both a js_api route AND a vuln entrypoint) from working_state while keeping
    # it in recon_completed events -> route_representation_recall is 5/6 (83.3% >= 50%),
    # so Gate 2 must honestly WARN and report js_api_representation_recall=0.5!
    ws_data = json.loads((ws / "working_state.json").read_text(encoding="utf-8"))
    ws_data["state"]["surface"]["endpoints"] = [
        ep
        for ep in ws_data["state"]["surface"]["endpoints"]
        if not str(ep.get("url", "")).endswith("/api/items")
    ]
    ws_data["state"]["surface_graph"]["operations"] = [
        op
        for op in ws_data["state"]["surface_graph"]["operations"]
        if op.get("route_shape") != "/api/items"
    ]
    (ws / "working_state.json").write_text(json.dumps(ws_data, indent=2), encoding="utf-8")

    result = evaluate_run_gates(run_dir, manifest_path)
    g2 = result.gates["gate_2_surface"]
    assert g2.status == "WARN"
    assert g2.metrics["js_api_recall"] == 1.0
    assert g2.metrics["js_api_representation_recall"] == 0.5
    assert g2.metrics["vuln_entrypoint_recall"] == 1.0
    assert g2.metrics["vuln_entrypoint_representation_recall"] == 0.5
    assert g2.metrics["dropped_js_api_from_working_state"] == ["/api/items"]
    assert g2.metrics["dropped_vuln_from_working_state"] == ["/api/items"]
    assert any("JS/API route(s) dropped" in w for w in g2.warnings)
    assert any("vuln entrypoint(s) dropped" in w for w in g2.warnings)


def test_gate_3_non_flag_exploit_primitive_does_not_prematurely_close_extraction_window(
    tmp_path: Path,
) -> None:
    manifest_path = _write_synthetic_manifest(tmp_path)
    run_dir = _build_passing_run(tmp_path / "run_g3_non_flag_primitive")
    ws = run_dir / "workspace"

    # Turn 1: confirms sql_injection AND emits a non-flag exploit_primitive (sql_union_primitive).
    #         Must NOT prematurely close the extraction window before flag_captured!
    # Turn 2: genuine extraction turn (run_probe sqli_exploit) captures the flag -> EXEMPTED (0 violations).
    # Turn 3: post-proof turn after Turn 2 flag_captured -> 1 violation.
    events = [
        {"event_id": "s0", "kind": "agent_started", "timestamp": "2026-11-30T10:00:00+00:00", "payload": {}},
        {
            "event_id": "rc",
            "kind": "recon_completed",
            "timestamp": "2026-11-30T10:00:01+00:00",
            "payload": {
                "pages": [
                    {
                        "url": "http://127.0.0.1:9999/",
                        "status": 200,
                        "links": [
                            "http://127.0.0.1:9999/login",
                            "http://127.0.0.1:9999/catalog",
                            "http://127.0.0.1:9999/dashboard",
                            "http://127.0.0.1:9999/api/items",
                        ],
                        "scripts": ["http://127.0.0.1:9999/assets/app.js"],
                    }
                ]
            },
        },
        {
            "event_id": "hs_1",
            "kind": "harness_selection",
            "timestamp": "2026-11-30T10:00:02+00:00",
            "payload": {
                "turn": 1,
                "action_id": "a1",
                "selected_differs_from_model": False,
                "proposed_route": {"action": "run_probe", "family": "sql_injection", "endpoints": ["/catalog"]},
                "selected_route": {"action": "run_probe", "family": "sql_injection", "endpoints": ["/catalog"]},
                "proposed_action": {"action": "run_probe", "probe": "sqli_differential"},
                "selected_action": {"action": "run_probe", "probe": "sqli_differential"},
            },
        },
        {
            "event_id": "tp_1",
            "kind": "tool_run_probe",
            "timestamp": "2026-11-30T10:00:02+00:00",
            "payload": {
                "action_id": "a1",
                "observed_routes": [
                    {"method": "GET", "path": "/catalog", "final_path": "/catalog", "status": 200},
                    {"method": "GET", "path": "/", "final_path": "/", "status": 200},
                    {"method": "GET", "path": "/login", "final_path": "/login", "status": 200},
                    {"method": "GET", "path": "/dashboard", "final_path": "/dashboard", "status": 200},
                ],
            },
        },
        {
            "event_id": "fc_1",
            "kind": "finding_confirmed",
            "timestamp": "2026-11-30T10:00:03+00:00",
            "payload": {
                "action_id": "a1",
                "finding_id": "f_sqli",
                "vuln_class": "sql_injection",
                "endpoint": {"url": "http://127.0.0.1:9999/catalog"},
            },
        },
        {
            "event_id": "oe_1_prim",
            "kind": "outcome_evidence_observed",
            "timestamp": "2026-11-30T10:00:03+00:00",
            "payload": {
                "action_id": "a1",
                "stage": "exploit_primitive",
                "finding_type": "sql_union_primitive",
                "vuln_class": "sql_injection",
                "endpoint": {"url": "http://127.0.0.1:9999/catalog"},
            },
        },
        {
            "event_id": "hs_2",
            "kind": "harness_selection",
            "timestamp": "2026-11-30T10:00:04+00:00",
            "payload": {
                "turn": 2,
                "action_id": "a2",
                "selected_differs_from_model": False,
                "proposed_route": {"action": "run_probe", "family": "sql_injection", "primitive": "sqli_exploit", "endpoints": ["/catalog"]},
                "selected_route": {"action": "run_probe", "family": "sql_injection", "primitive": "sqli_exploit", "endpoints": ["/catalog"]},
                "proposed_action": {"action": "run_probe", "probe": "sqli_exploit"},
                "selected_action": {"action": "run_probe", "probe": "sqli_exploit"},
            },
        },
        {
            "event_id": "fl_2",
            "kind": "flag_captured",
            "timestamp": "2026-11-30T10:00:05+00:00",
            "payload": {"action_id": "a2", "flag": "proof_token_alpha"},
        },
    ]
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events) + "\n", encoding="utf-8"
    )
    res_before_extra = evaluate_run_gates(run_dir, manifest_path)
    g3_ok = res_before_extra.gates["gate_3_selection"]
    assert g3_ok.metrics["post_confirmation_pivot_violations"] == 0
    assert g3_ok.status == "PASS", f"Gate 3 unexpectedly failed: {g3_ok.failures}"

    # Appending Turn 3 after Turn 2 flag_captured MUST count as a post-proof violation.
    events.append(
        {
            "event_id": "hs_3",
            "kind": "harness_selection",
            "timestamp": "2026-11-30T10:00:06+00:00",
            "payload": {
                "turn": 3,
                "action_id": "a3",
                "selected_differs_from_model": False,
                "proposed_route": {"action": "run_probe", "family": "sql_injection", "primitive": "sqli_exploit", "endpoints": ["/catalog"]},
                "selected_route": {"action": "run_probe", "family": "sql_injection", "primitive": "sqli_exploit", "endpoints": ["/catalog"]},
                "proposed_action": {"action": "run_probe", "probe": "sqli_exploit"},
                "selected_action": {"action": "run_probe", "probe": "sqli_exploit"},
            },
        }
    )
    (ws / "events.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in events) + "\n", encoding="utf-8"
    )
    res_after_extra = evaluate_run_gates(run_dir, manifest_path)
    g3_fail = res_after_extra.gates["gate_3_selection"]
    assert g3_fail.status == "FAIL"
    assert g3_fail.metrics["post_confirmation_pivot_violations"] == 1
