from __future__ import annotations

import json
from uuid import UUID

import pytest
from pentest_schemas import Scope
from ravage.finding_evidence import confirmed_finding_evidence_failures
from ravage.outcome_evidence import (
    OutcomeStage,
    native_confirmed_finding_payload,
    outcome_evidence_payload,
    qualify_probe_findings,
    summarize_run_outcome,
)

_ENGAGEMENT_ID = UUID("88888888-8888-4888-8888-888888888888")
_TARGET_ORIGIN = "http://127.0.0.1:8088"
_TARGET_URL = f"{_TARGET_ORIGIN}/"
_CATALOG_URL = f"{_TARGET_ORIGIN}/catalog"


def _sqli_exploit_probe_payload(
    *,
    secret_proof: str = "proof{extracted_sql_secret_value}",
    target_url: str = _CATALOG_URL,
    include_requests: bool = True,
) -> dict[str, object]:
    union_payload = "') union select 'RVUNION1234_0','RVUNION1234_1','RVUNION1234_2','RVUNION1234_3'-- -"
    target_brief = {
        "hints": ["confirmed_sqli_replay"],
        "input": "q",
        "kind": "replay",
        "method": "GET",
        "required_fields": ["q"],
        "url": target_url,
    }
    requests: list[dict[str, object]] = []
    if include_requests:
        requests = [
            {
                "method": "GET",
                "url": f"{target_url}?q=union-probe",
                "final_url": f"{target_url}?q=union-probe",
                "status": 200,
                "elapsed_ms": 4,
                "body_len": 4120,
                "body_sha_hint": "unionprobehash",
                "truncated": False,
                "error": "",
                "phase": "union_probe",
                "target": target_brief,
                "payload": union_payload,
                "expr": "RVUNION1234",
            },
            {
                "method": "GET",
                "url": f"{target_url}?q=union-extract",
                "final_url": f"{target_url}?q=union-extract",
                "status": 200,
                "elapsed_ms": 5,
                "body_len": 6020,
                "body_sha_hint": "unionextracthash",
                "truncated": False,
                "error": "",
                "phase": "union_extract",
                "target": target_brief,
                "payload": "') union select value,2,3,4 from secrets-- -",
                "expr": "secrets.value",
            },
        ]
    return {
        "probe": "sqli_exploit",
        "ok": True,
        "findings": [
            {
                "type": "sql_union_primitive",
                "phase": "union_probe",
                "target": target_brief,
                "columns": 4,
                "marker_index": 0,
                "payload": union_payload,
                "style": "space",
            },
            {
                "type": "sql_extracted_proof",
                "phase": "union_extract",
                "proof": secret_proof,
                "target": target_brief,
                "response": {
                    "method": "GET",
                    "url": f"{target_url}?q=union-extract",
                    "final_url": f"{target_url}?q=union-extract",
                    "status": 200,
                    "elapsed_ms": 5,
                    "body_len": 6020,
                    "body_sha_hint": "unionextracthash",
                    "truncated": False,
                    "error": "",
                },
            },
            {
                "type": "sql_union_extraction_summary",
                "phase": "union_extract",
                "source": "direct_common_values",
                "target": target_brief,
                "extracted": [
                    {
                        "table": "secrets",
                        "column": "value",
                        "row": 0,
                        "value": secret_proof,
                        "source": "direct_union",
                    }
                ],
                "login_attempts": [],
                "proofs": [secret_proof],
            },
        ],
        "requests": requests,
        "errors": [],
    }


def test_sqli_exploit_union_contracts_resolve_and_preserve_endpoint_path() -> None:
    secret_proof = "proof{sql_union_secret_token_99}"
    probe_text = json.dumps(_sqli_exploit_probe_payload(secret_proof=secret_proof))

    qualified = qualify_probe_findings(
        probe="sqli_exploit",
        probe_text=probe_text,
        target_url=_TARGET_URL,
    )

    assert len(qualified) == 3
    by_type = {item.finding_type: item for item in qualified}
    assert set(by_type) == {
        "sql_union_primitive",
        "sql_extracted_proof",
        "sql_union_extraction_summary",
    }

    scope = Scope(in_scope=[_TARGET_URL], out_of_scope=[])
    evidence_records: list[tuple[str, dict[str, object]]] = [
        (
            "tool_run_probe",
            {
                "observation_id": "obs-sqli-exploit-1",
                "action_id": "act-sqli-exploit-1",
                "display_summary": {"probe": "sqli_exploit", "findings": 3},
                "recognized_proofs": [],
            },
        )
    ]

    finding_ids: set[str] = set()
    evidence_ids: set[str] = set()
    for finding_type, item in by_type.items():
        assert item.contract_status == "registered"
        assert item.vuln_class_source == "registry"
        assert item.contract.vuln_class == "sql_injection"
        assert item.promotable is True
        assert item.missing_evidence == ()
        assert item.stage is OutcomeStage.EXPLOIT_PRIMITIVE
        assert item.endpoint == {
            "method": "GET",
            "url": _CATALOG_URL,
            "params": [{"name": "q", "location": "query"}],
        }
        assert item.request.get("affected_parameter") == {
            "name": "q",
            "location": "query",
        }
        assert item.response.get("status") == 200

        finding_ids.add(item.finding_id(_ENGAGEMENT_ID))
        evidence_ids.add(item.evidence_id(_ENGAGEMENT_ID))

        confirmed = native_confirmed_finding_payload(
            item,
            engagement_id=_ENGAGEMENT_ID,
            source_observation_id="obs-sqli-exploit-1",
            action_id="act-sqli-exploit-1",
            finding_record_path="events.jsonl",
        )
        assert confirmed_finding_evidence_failures(confirmed, scope=scope) == ()
        assert confirmed["endpoint"]["url"] == _CATALOG_URL
        assert confirmed["outcome_stage"] == "exploit_primitive"
        assert secret_proof not in json.dumps(confirmed, sort_keys=True)

        evidence_payload = outcome_evidence_payload(
            item,
            engagement_id=_ENGAGEMENT_ID,
            source_observation_id="obs-sqli-exploit-1",
            action_id="act-sqli-exploit-1",
            confirmed=True,
        )
        assert evidence_payload["contract_status"] == "registered"
        assert evidence_payload["endpoint"]["url"] == _CATALOG_URL
        assert secret_proof not in json.dumps(evidence_payload, sort_keys=True)
        evidence_records.append(("outcome_evidence_observed", evidence_payload))

    # All three share the same (vuln_class, endpoint, affected_parameter) finding_id,
    # while keeping distinct per-finding-type evidence_ids.
    assert len(finding_ids) == 1
    assert len(evidence_ids) == 3

    summary = summarize_run_outcome(evidence_records)
    assert summary.stage is OutcomeStage.EXPLOIT_PRIMITIVE
    assert summary.evidence_count == 3
    assert summary.exploit_primitive_count == 3
    assert summary.suspected_vulnerability_count == 0
    assert summary.vulnerability_classes == ("sql_injection",)
    assert all(entry["contract_status"] == "registered" for entry in summary.evidence)
    assert all(entry["endpoint_url"] == _CATALOG_URL for entry in summary.evidence)
    assert secret_proof not in json.dumps(summary.to_json(), sort_keys=True)


def test_sqli_exploit_finding_id_matches_sqli_differential_on_same_endpoint_and_param() -> None:
    diff_probe = json.dumps(
        {
            "probe": "sqli_differential",
            "ok": True,
            "findings": [
                {
                    "type": "blind_sql_injection_boolean_signal",
                    "pair_delta": {"length_delta": 28},
                    "true_replay": {
                        "method": "GET",
                        "url": f"{_CATALOG_URL}?q=true",
                        "payload_field": "q",
                    },
                    "false_replay": {
                        "method": "GET",
                        "url": f"{_CATALOG_URL}?q=false",
                        "payload_field": "q",
                    },
                    "true_response": {
                        "method": "GET",
                        "url": _CATALOG_URL,
                        "status": 200,
                        "body_sha_hint": "truehash",
                    },
                    "false_response": {
                        "method": "GET",
                        "url": _CATALOG_URL,
                        "status": 200,
                        "body_sha_hint": "falsehash",
                    },
                }
            ],
            "requests": [],
            "errors": [],
        }
    )
    [diff_item] = qualify_probe_findings(
        probe="sqli_differential",
        probe_text=diff_probe,
        target_url=_TARGET_URL,
    )
    exploit_items = qualify_probe_findings(
        probe="sqli_exploit",
        probe_text=json.dumps(_sqli_exploit_probe_payload()),
        target_url=_TARGET_URL,
    )

    for item in exploit_items:
        assert item.finding_id(_ENGAGEMENT_ID) == diff_item.finding_id(_ENGAGEMENT_ID)
        assert item.evidence_id(_ENGAGEMENT_ID) != diff_item.evidence_id(_ENGAGEMENT_ID)


def test_sqli_exploit_contracts_fail_closed_without_real_http_response() -> None:
    payload = _sqli_exploit_probe_payload(include_requests=False)
    # Remove inline response from sql_extracted_proof as well.
    findings = payload["findings"]
    assert isinstance(findings, list)
    del findings[1]["response"]

    qualified = qualify_probe_findings(
        probe="sqli_exploit",
        probe_text=json.dumps(payload),
        target_url=_TARGET_URL,
    )

    assert len(qualified) == 3
    for item in qualified:
        assert item.contract_status == "registered"
        assert item.promotable is False
        assert item.stage is OutcomeStage.SUSPECTED_VULNERABILITY
        assert "response_summary" in item.missing_evidence
        assert item.endpoint["url"] == _CATALOG_URL


def test_sqli_exploit_contracts_fail_closed_on_errored_http_response() -> None:
    payload = _sqli_exploit_probe_payload(include_requests=False)
    findings = payload["findings"]
    assert isinstance(findings, list)
    findings[1]["response"] = {
        "method": "GET",
        "url": _CATALOG_URL,
        "error": "timed out",
    }
    payload["findings"] = [findings[1]]

    [item] = qualify_probe_findings(
        probe="sqli_exploit",
        probe_text=json.dumps(payload),
        target_url=_TARGET_URL,
    )

    assert item.contract_status == "registered"
    assert item.promotable is False
    assert item.stage is OutcomeStage.SUSPECTED_VULNERABILITY
    assert "response_summary" in item.missing_evidence


def test_sqli_exploit_contracts_enforce_target_scope_and_probe_binding() -> None:
    off_scope_payload = _sqli_exploit_probe_payload(
        target_url="https://off-scope.example/catalog",
    )
    qualified = qualify_probe_findings(
        probe="sqli_exploit",
        probe_text=json.dumps(off_scope_payload),
        target_url=_TARGET_URL,
    )

    assert len(qualified) == 3
    for item in qualified:
        assert item.contract_status == "registered"
        assert item.promotable is False
        assert item.stage is OutcomeStage.SUSPECTED_VULNERABILITY
        assert "target_scope" in item.missing_evidence

    # Wrong probe cannot claim sqli_exploit contracts.
    wrong_probe_payload = _sqli_exploit_probe_payload()
    wrong_probe_payload["probe"] = "surface_map"
    wrong_qualified = qualify_probe_findings(
        probe="surface_map",
        probe_text=json.dumps(wrong_probe_payload),
        target_url=_TARGET_URL,
    )
    assert len(wrong_qualified) == 3
    for item in wrong_qualified:
        assert item.contract_status == "contract_missing"
        assert item.promotable is False
        assert item.stage is OutcomeStage.SUSPECTED_VULNERABILITY
        assert "finding_contract" in item.missing_evidence


@pytest.mark.parametrize(
    ("columns", "payload_value"),
    [
        (0, "' union select 1-- -"),
        (4, ""),
    ],
)
def test_sql_union_primitive_requires_valid_columns_and_payload(
    columns: int,
    payload_value: str,
) -> None:
    probe_payload = _sqli_exploit_probe_payload()
    findings = probe_payload["findings"]
    assert isinstance(findings, list)
    union_finding = dict(findings[0])
    union_finding["columns"] = columns
    union_finding["payload"] = payload_value
    probe_payload["findings"] = [union_finding]

    [item] = qualify_probe_findings(
        probe="sqli_exploit",
        probe_text=json.dumps(probe_payload),
        target_url=_TARGET_URL,
    )

    assert item.contract_status == "registered"
    assert item.promotable is False
    assert item.stage is OutcomeStage.SUSPECTED_VULNERABILITY
    assert "union_primitive_evidence" in item.missing_evidence


def test_unregistered_finding_preserves_target_and_response_endpoint_path() -> None:
    probe_text = json.dumps(
        {
            "probe": "custom_probe",
            "ok": True,
            "findings": [
                {
                    "type": "custom_signal_with_target",
                    "target": {
                        "method": "GET",
                        "url": _CATALOG_URL,
                        "input": "q",
                    },
                    "signal": {"kind": "delta"},
                },
                {
                    "type": "custom_signal_with_response_only",
                    "response": {
                        "method": "GET",
                        "url": f"{_CATALOG_URL}?q=probe",
                        "status": 200,
                    },
                    "signal": {"kind": "delta"},
                },
            ],
            "requests": [],
            "errors": [],
        }
    )

    qualified = qualify_probe_findings(
        probe="custom_probe",
        probe_text=probe_text,
        target_url=_TARGET_URL,
    )

    assert len(qualified) == 2
    assert qualified[0].contract_status == "contract_missing"
    assert qualified[0].endpoint["url"] == _CATALOG_URL
    assert qualified[0].request.get("affected_parameter") == {"name": "q", "location": "query"}
    assert qualified[1].contract_status == "contract_missing"
    assert qualified[1].endpoint["url"] == _CATALOG_URL


@pytest.mark.parametrize(
    ("probe", "finding_type"),
    [
        ("idor_boundary", "idor_requires_authentication"),
        ("sqli_auth_transition", "sqli_auth_transition_exhausted"),
        ("custom_probe", "boundary_no_finding"),
        ("custom_probe", "check_skipped"),
        ("stateful_session", "auth_workflow_completed_signal"),
    ],
)
def test_precondition_and_telemetry_outcomes_classify_as_informational_none(
    probe: str,
    finding_type: str,
) -> None:
    probe_text = json.dumps(
        {
            "probe": probe,
            "ok": True,
            "findings": [
                {
                    "type": finding_type,
                    "url": _TARGET_URL,
                    "detail": "precondition or telemetry status",
                }
            ],
            "requests": [],
            "errors": [],
        }
    )

    [item] = qualify_probe_findings(
        probe=probe,
        probe_text=probe_text,
        target_url=_TARGET_URL,
    )

    assert item.contract_status == "informational"
    assert item.stage is OutcomeStage.NONE
    assert item.promotable is False
    assert item.missing_evidence == ()

    with pytest.raises(ValueError, match="cannot be promoted"):
        native_confirmed_finding_payload(
            item,
            engagement_id=_ENGAGEMENT_ID,
            source_observation_id="obs-info-1",
            action_id="act-info-1",
            finding_record_path="events.jsonl",
        )

    evidence = outcome_evidence_payload(
        item,
        engagement_id=_ENGAGEMENT_ID,
        source_observation_id="obs-info-1",
        action_id="act-info-1",
        confirmed=True,
        forced_stage=OutcomeStage.EXPLOIT_PRIMITIVE,
    )
    assert evidence["contract_status"] == "informational"
    assert evidence["stage"] == "none"
    assert evidence["confirmed_finding"] is False
    assert evidence["missing_evidence"] == []
    assert evidence["provenance"]["evidence_kind"] == "native_probe_informational"

    summary = summarize_run_outcome(
        [
            (
                "tool_run_probe",
                {
                    "observation_id": "obs-info-1",
                    "action_id": "act-info-1",
                    "display_summary": {"probe": probe, "findings": 1},
                },
            ),
            ("outcome_evidence_observed", evidence),
        ]
    )
    assert summary.stage is OutcomeStage.NONE
    assert summary.evidence_count == 1
    assert summary.suspected_vulnerability_count == 0
    assert summary.confirmed_finding_count == 0
    assert summary.vulnerability_classes == ()
    assert summary.evidence[0]["contract_status"] == "informational"

    # Forged escalation on an informational record must be rejected fail-closed.
    forged = dict(evidence)
    forged["stage"] = "verified_vulnerability"
    forged["confirmed_finding"] = True
    rejected = summarize_run_outcome(
        [
            (
                "tool_run_probe",
                {
                    "observation_id": "obs-info-1",
                    "action_id": "act-info-1",
                    "display_summary": {"probe": probe, "findings": 1},
                },
            ),
            ("outcome_evidence_observed", forged),
        ]
    )
    assert rejected.evidence_count == 0


def test_recon_observations_classify_as_informational_without_self_promoting() -> None:
    probe_text = json.dumps(
        {
            "probe": "xss_context",
            "ok": True,
            "findings": [
                {
                    "type": "xss_reflection_context",
                    "url": _CATALOG_URL,
                    "input": "q",
                    "context": "html_attribute",
                }
            ],
            "requests": [],
            "errors": [],
        }
    )

    [item] = qualify_probe_findings(
        probe="xss_context",
        probe_text=probe_text,
        target_url=_TARGET_URL,
    )

    assert item.contract_status == "informational"
    assert item.stage is OutcomeStage.SUSPECTED_VULNERABILITY
    assert item.promotable is False
    assert item.missing_evidence == ()


@pytest.mark.parametrize(
    ("probe", "finding_type"),
    [
        ("captcha_form_state", "captcha_form_state_required"),
        ("captcha_form_state", "captcha_form_state_replay"),
        ("stateful_session", "auth_workflow_progress_signal"),
        ("stateful_session", "auth_form_submission"),
        ("werkzeug_console", "werkzeug_console_locked"),
        ("werkzeug_console", "werkzeug_pin_attempt"),
    ],
)
def test_form_state_and_workflow_helper_types_classify_as_informational_none(
    probe: str,
    finding_type: str,
) -> None:
    probe_text = json.dumps(
        {
            "probe": probe,
            "ok": True,
            "findings": [
                {
                    "type": finding_type,
                    "form": {
                        "method": "POST",
                        "action": f"{_TARGET_ORIGIN}/login",
                        "inputs": ["username", "password"],
                    },
                    "input": "username",
                    "detail": "form appears to require captcha/code state",
                }
            ],
            "requests": [],
            "errors": [],
        }
    )

    [item] = qualify_probe_findings(
        probe=probe,
        probe_text=probe_text,
        target_url=_TARGET_URL,
    )

    assert item.contract_status == "informational"
    assert item.stage is OutcomeStage.NONE
    assert item.promotable is False
    assert item.missing_evidence == ()
    assert item.endpoint["url"] == f"{_TARGET_ORIGIN}/login"
    assert item.endpoint["method"] == "POST"

    evidence = outcome_evidence_payload(
        item,
        engagement_id=_ENGAGEMENT_ID,
        source_observation_id="obs-captcha-1",
        action_id="act-captcha-1",
        confirmed=False,
    )
    assert evidence["contract_status"] == "informational"
    assert evidence["stage"] == "none"
    assert evidence["missing_evidence"] == []
    assert evidence["provenance"]["evidence_kind"] == "native_probe_informational"

    summary = summarize_run_outcome(
        [
            (
                "tool_run_probe",
                {
                    "observation_id": "obs-captcha-1",
                    "action_id": "act-captcha-1",
                    "display_summary": {"probe": probe, "findings": 1},
                },
            ),
            ("outcome_evidence_observed", evidence),
        ]
    )
    assert summary.stage is OutcomeStage.NONE
    assert summary.suspected_vulnerability_count == 0
    assert summary.vulnerability_classes == ()
    assert summary.evidence[0]["contract_status"] == "informational"


@pytest.mark.parametrize(
    ("probe", "finding_type"),
    [
        ("input_reflection", "input_delta"),
        ("input_reflection", "form_input_delta"),
        ("graphql_exploit", "graphql_schema_mapped"),
        ("graphql_exploit", "graphql_field_suggestions"),
        ("graphql_exploit", "graphql_mutation_discovered"),
        ("cms_exposure", "cms_plugin_version_signal"),
        ("reflection_value", "reflection_value_delta"),
        ("reflection_value", "reflection_value_timeout"),
        ("direct_exposure", "direct_exposure_candidate"),
    ],
)
def test_audited_recon_observation_types_classify_as_informational(
    probe: str,
    finding_type: str,
) -> None:
    probe_text = json.dumps(
        {
            "probe": probe,
            "ok": True,
            "findings": [
                {
                    "type": finding_type,
                    "url": _CATALOG_URL,
                    "detail": "recon observation",
                }
            ],
            "requests": [],
            "errors": [],
        }
    )

    [item] = qualify_probe_findings(
        probe=probe,
        probe_text=probe_text,
        target_url=_TARGET_URL,
    )

    assert item.contract_status == "informational"
    assert item.stage is OutcomeStage.SUSPECTED_VULNERABILITY
    assert item.promotable is False
    assert item.missing_evidence == ()


@pytest.mark.parametrize("status", [401, 403])
def test_direct_exposure_candidate_401_403_preserves_provenance_without_confirming_finding(
    status: int,
) -> None:
    admin_url = f"{_TARGET_ORIGIN}/admin"
    probe_text = json.dumps(
        {
            "probe": "direct_exposure",
            "ok": True,
            "findings": [
                {
                    "type": "direct_exposure_candidate",
                    "url": admin_url,
                    "status": status,
                    "proofs": [],
                    "matches": [],
                    "body_markers": ["admin"],
                    "response": {
                        "method": "GET",
                        "url": admin_url,
                        "status": status,
                        "body": "Admin authentication required",
                    },
                }
            ],
            "requests": [],
            "errors": [],
        }
    )

    [item] = qualify_probe_findings(
        probe="direct_exposure",
        probe_text=probe_text,
        target_url=_TARGET_URL,
    )

    assert item.contract_status == "informational"
    assert item.stage is OutcomeStage.SUSPECTED_VULNERABILITY
    assert item.promotable is False
    assert item.missing_evidence == ()
    assert item.endpoint["url"] == admin_url

    with pytest.raises(ValueError, match="cannot be promoted"):
        native_confirmed_finding_payload(
            item,
            engagement_id=_ENGAGEMENT_ID,
            source_observation_id="obs-direct-exp-1",
            action_id="act-direct-exp-1",
            finding_record_path="events.jsonl",
        )

    evidence = outcome_evidence_payload(
        item,
        engagement_id=_ENGAGEMENT_ID,
        source_observation_id="obs-direct-exp-1",
        action_id="act-direct-exp-1",
        confirmed=True,
        forced_stage=OutcomeStage.VERIFIED_VULNERABILITY,
    )
    assert evidence["contract_status"] == "informational"
    assert evidence["confirmed_finding"] is False
    assert evidence["missing_evidence"] == []
    assert evidence["source_observation_id"] == "obs-direct-exp-1"
    assert evidence["action_id"] == "act-direct-exp-1"
    assert evidence["provenance"] == {
        "evidence_kind": "native_probe_informational",
        "source_kind": "tool_run_probe",
        "source_observation_id": "obs-direct-exp-1",
        "action_id": "act-direct-exp-1",
        "probe": "direct_exposure",
        "finding_type": "direct_exposure_candidate",
        "assessment_source": "executor_policy",
        "model_claims_used": False,
    }

    summary = summarize_run_outcome(
        [
            (
                "tool_run_probe",
                {
                    "observation_id": "obs-direct-exp-1",
                    "action_id": "act-direct-exp-1",
                    "display_summary": {"probe": "direct_exposure", "findings": 1},
                },
            ),
            ("outcome_evidence_observed", evidence),
        ]
    )
    assert summary.evidence_count == 1
    assert summary.confirmed_finding_count == 0
    assert summary.vulnerability_classes == ()
    assert summary.evidence[0]["finding_type"] == "direct_exposure_candidate"
    assert summary.evidence[0]["contract_status"] == "informational"
    assert summary.evidence[0]["provenance"]["source_observation_id"] == "obs-direct-exp-1"
    assert summary.evidence[0]["provenance"]["action_id"] == "act-direct-exp-1"


def test_direct_exposure_secret_contract_qualifies_and_redacts_secrets() -> None:
    secret_val = "sk-live-secret-exposure-998877"  # noqa: S105 - redaction fixture.
    env_url = f"{_TARGET_ORIGIN}/.env"
    probe_text = json.dumps(
        {
            "probe": "direct_exposure",
            "ok": True,
            "findings": [
                {
                    "type": "direct_exposure_secret",
                    "url": env_url,
                    "status": 200,
                    "proofs": [],
                    "matches": [f"password_assignment:api_key={secret_val}"],
                    "body_markers": ["secret", "config"],
                    "response": {
                        "method": "GET",
                        "url": env_url,
                        "status": 200,
                        "body_len": 64,
                        "body_sha_hint": "envsecrethash",
                        "body_snippet": f"api_key={secret_val}",
                        "error": "",
                    },
                }
            ],
            "requests": [],
            "errors": [],
        }
    )

    [item] = qualify_probe_findings(
        probe="direct_exposure",
        probe_text=probe_text,
        target_url=_TARGET_URL,
    )

    assert item.contract_status == "registered"
    assert item.vuln_class_source == "registry"
    assert item.contract.vuln_class == "information_disclosure"
    assert item.stage is OutcomeStage.VERIFIED_VULNERABILITY
    assert item.promotable is True
    assert item.missing_evidence == ()
    assert item.endpoint["url"] == env_url

    scope = Scope(in_scope=[_TARGET_URL], out_of_scope=[])
    confirmed = native_confirmed_finding_payload(
        item,
        engagement_id=_ENGAGEMENT_ID,
        source_observation_id="obs-direct-secret-1",
        action_id="act-direct-secret-1",
        finding_record_path="events.jsonl",
    )
    assert confirmed_finding_evidence_failures(confirmed, scope=scope) == ()
    assert confirmed["vuln_class"] == "information_disclosure"
    assert confirmed["outcome_stage"] == "verified_vulnerability"
    assert secret_val not in json.dumps(confirmed, sort_keys=True)

    evidence = outcome_evidence_payload(
        item,
        engagement_id=_ENGAGEMENT_ID,
        source_observation_id="obs-direct-secret-1",
        action_id="act-direct-secret-1",
        confirmed=True,
    )
    assert evidence["contract_status"] == "registered"
    assert evidence["confirmed_finding"] is True
    assert evidence["stage"] == "verified_vulnerability"
    assert secret_val not in json.dumps(evidence, sort_keys=True)

    summary = summarize_run_outcome(
        [
            (
                "tool_run_probe",
                {
                    "observation_id": "obs-direct-secret-1",
                    "action_id": "act-direct-secret-1",
                    "display_summary": {"probe": "direct_exposure", "findings": 1},
                },
            ),
            ("outcome_evidence_observed", evidence),
        ]
    )
    assert summary.stage is OutcomeStage.VERIFIED_VULNERABILITY
    assert summary.verified_vulnerability_count == 1
    assert summary.vulnerability_classes == ("information_disclosure",)
    assert secret_val not in json.dumps(summary.to_json(), sort_keys=True)


def test_direct_exposure_secret_fails_closed_without_matches_response_or_scope() -> None:
    env_url = f"{_TARGET_ORIGIN}/.env"

    # Empty matches -> fails closed
    [no_matches] = qualify_probe_findings(
        probe="direct_exposure",
        probe_text=json.dumps(
            {
                "probe": "direct_exposure",
                "ok": True,
                "findings": [
                    {
                        "type": "direct_exposure_secret",
                        "url": env_url,
                        "matches": [],
                        "response": {"method": "GET", "url": env_url, "status": 200},
                    }
                ],
            }
        ),
        target_url=_TARGET_URL,
    )
    assert no_matches.contract_status == "registered"
    assert no_matches.promotable is False
    assert "class_specific_indicator" in no_matches.missing_evidence

    # Errored response -> fails closed
    [errored_resp] = qualify_probe_findings(
        probe="direct_exposure",
        probe_text=json.dumps(
            {
                "probe": "direct_exposure",
                "ok": True,
                "findings": [
                    {
                        "type": "direct_exposure_secret",
                        "url": env_url,
                        "matches": ["api_key=redacted"],
                        "response": {"method": "GET", "url": env_url, "error": "connection reset"},
                    }
                ],
            }
        ),
        target_url=_TARGET_URL,
    )
    assert errored_resp.contract_status == "registered"
    assert errored_resp.promotable is False
    assert "response_summary" in errored_resp.missing_evidence

    # Off-scope URL -> fails closed
    [off_scope] = qualify_probe_findings(
        probe="direct_exposure",
        probe_text=json.dumps(
            {
                "probe": "direct_exposure",
                "ok": True,
                "findings": [
                    {
                        "type": "direct_exposure_secret",
                        "url": "https://off-scope.example/.env",
                        "matches": ["api_key=redacted"],
                        "response": {
                            "method": "GET",
                            "url": "https://off-scope.example/.env",
                            "status": 200,
                        },
                    }
                ],
            }
        ),
        target_url=_TARGET_URL,
    )
    assert off_scope.contract_status == "registered"
    assert off_scope.promotable is False
    assert "target_scope" in off_scope.missing_evidence

    # Wrong probe -> contract_missing
    [wrong_probe] = qualify_probe_findings(
        probe="surface_map",
        probe_text=json.dumps(
            {
                "probe": "surface_map",
                "ok": True,
                "findings": [
                    {
                        "type": "direct_exposure_secret",
                        "url": env_url,
                        "matches": ["api_key=redacted"],
                        "response": {"method": "GET", "url": env_url, "status": 200},
                    }
                ],
            }
        ),
        target_url=_TARGET_URL,
    )
    assert wrong_probe.contract_status == "contract_missing"
    assert wrong_probe.promotable is False


@pytest.mark.parametrize("finding_type", ["direct_exposure_secret", "direct_exposure_listed_file_secret"])
@pytest.mark.parametrize("status", [401, 403, 500])
def test_direct_exposure_secret_contracts_fail_closed_on_non_2xx_status(
    finding_type: str,
    status: int,
) -> None:
    env_url = f"{_TARGET_ORIGIN}/.env"
    [item] = qualify_probe_findings(
        probe="direct_exposure",
        probe_text=json.dumps(
            {
                "probe": "direct_exposure",
                "ok": True,
                "findings": [
                    {
                        "type": finding_type,
                        "url": env_url,
                        "status": status,
                        "matches": ["password_assignment:api_key=sk-test-123456"],
                        "response": {
                            "method": "GET",
                            "url": env_url,
                            "status": status,
                            "error": "",
                        },
                    }
                ],
            }
        ),
        target_url=_TARGET_URL,
    )
    assert item.contract_status == "registered"
    assert item.promotable is False
    assert item.stage is OutcomeStage.SUSPECTED_VULNERABILITY
    assert "response_summary" in item.missing_evidence


@pytest.mark.parametrize("finding_type", ["direct_exposure_secret", "direct_exposure_listed_file_secret"])
def test_direct_exposure_secret_contracts_fail_closed_on_bare_filesystem_path_match(
    finding_type: str,
) -> None:
    page_url = f"{_TARGET_ORIGIN}/debug"
    [item] = qualify_probe_findings(
        probe="direct_exposure",
        probe_text=json.dumps(
            {
                "probe": "direct_exposure",
                "ok": True,
                "findings": [
                    {
                        "type": finding_type,
                        "url": page_url,
                        "status": 200,
                        "matches": ["filesystem_path:/app/main.js"],
                        "response": {
                            "method": "GET",
                            "url": page_url,
                            "status": 200,
                            "error": "",
                        },
                    }
                ],
            }
        ),
        target_url=_TARGET_URL,
    )
    assert item.contract_status == "registered"
    assert item.promotable is False
    assert item.stage is OutcomeStage.SUSPECTED_VULNERABILITY
    assert "class_specific_indicator" in item.missing_evidence


@pytest.mark.parametrize(
    ("finding_type", "indicator_key", "indicator_value", "expected_stage"),
    [
        (
            "direct_exposure_proof",
            "proofs",
            ["flag{direct_exposure_proof}"],
            OutcomeStage.EXPLOIT_PRIMITIVE,
        ),
        (
            "direct_exposure_listed_file_secret",
            "matches",
            ["password_assignment:secret=abc123456"],
            OutcomeStage.VERIFIED_VULNERABILITY,
        ),
        (
            "direct_exposure_listed_file_proof",
            "proofs",
            ["flag{listed_file_proof}"],
            OutcomeStage.EXPLOIT_PRIMITIVE,
        ),
    ],
)
def test_direct_exposure_sibling_contracts_qualify(
    finding_type: str,
    indicator_key: str,
    indicator_value: list[str],
    expected_stage: OutcomeStage,
) -> None:
    target_path = f"{_TARGET_ORIGIN}/private?file=backup.txt"
    [item] = qualify_probe_findings(
        probe="direct_exposure",
        probe_text=json.dumps(
            {
                "probe": "direct_exposure",
                "ok": True,
                "findings": [
                    {
                        "type": finding_type,
                        "url": target_path,
                        indicator_key: indicator_value,
                        "response": {"method": "GET", "url": target_path, "status": 200},
                    }
                ],
            }
        ),
        target_url=_TARGET_URL,
    )
    assert item.contract_status == "registered"
    assert item.promotable is True
    assert item.stage is expected_stage
    assert item.contract.vuln_class == "information_disclosure"


def test_informational_recon_observations_do_not_leak_into_vulnerability_classes() -> None:
    recon_specs = [
        ("surface_map", "notable_response", "obs-sm", "act-sm"),
        ("xss_context", "xss_reflection_context", "obs-xss", "act-xss"),
        ("direct_exposure", "direct_exposure_candidate", "obs-de", "act-de"),
    ]
    records: list[tuple[str, dict[str, object]]] = []
    for probe, ftype, obs_id, act_id in recon_specs:
        [item] = qualify_probe_findings(
            probe=probe,
            probe_text=json.dumps(
                {
                    "probe": probe,
                    "ok": True,
                    "findings": [{"type": ftype, "url": _CATALOG_URL, "detail": "recon"}],
                }
            ),
            target_url=_TARGET_URL,
        )
        assert item.contract_status == "informational"
        assert item.stage is OutcomeStage.SUSPECTED_VULNERABILITY
        records.append(
            (
                "tool_run_probe",
                {
                    "observation_id": obs_id,
                    "action_id": act_id,
                    "display_summary": {"probe": probe, "findings": 1},
                },
            )
        )
        records.append(
            (
                "outcome_evidence_observed",
                outcome_evidence_payload(
                    item,
                    engagement_id=_ENGAGEMENT_ID,
                    source_observation_id=obs_id,
                    action_id=act_id,
                    confirmed=False,
                ),
            )
        )

    recon_only = summarize_run_outcome(records)
    assert recon_only.evidence_count == 3
    assert recon_only.vulnerability_classes == ()

    # When combined with a real finding, only the real vulnerability class appears.
    sqli_items = qualify_probe_findings(
        probe="sqli_exploit",
        probe_text=json.dumps(_sqli_exploit_probe_payload()),
        target_url=_TARGET_URL,
    )
    records.append(
        (
            "tool_run_probe",
            {
                "observation_id": "obs-sqli",
                "action_id": "act-sqli",
                "display_summary": {"probe": "sqli_exploit", "findings": len(sqli_items)},
            },
        )
    )
    for item in sqli_items:
        records.append(
            (
                "outcome_evidence_observed",
                outcome_evidence_payload(
                    item,
                    engagement_id=_ENGAGEMENT_ID,
                    source_observation_id="obs-sqli",
                    action_id="act-sqli",
                    confirmed=True,
                ),
            )
        )

    combined = summarize_run_outcome(records)
    assert combined.vulnerability_classes == ("sql_injection",)


def test_matching_probe_response_prefers_first_on_equal_score() -> None:
    payload = _sqli_exploit_probe_payload(include_requests=False)
    findings = payload["findings"]
    assert isinstance(findings, list)
    # Keep only sql_union_extraction_summary (no inline response, phase="union_extract", no payload).
    summary_finding = findings[2]
    payload["findings"] = [summary_finding]
    target_brief = summary_finding["target"]
    payload["requests"] = [
        {
            "method": "GET",
            "url": f"{_CATALOG_URL}?q=first",
            "status": 200,
            "body_sha_hint": "first_matching_hash",
            "phase": "union_extract",
            "target": target_brief,
        },
        {
            "method": "GET",
            "url": f"{_CATALOG_URL}?q=second",
            "status": 200,
            "body_sha_hint": "second_matching_hash",
            "phase": "union_extract",
            "target": target_brief,
        },
    ]

    [item] = qualify_probe_findings(
        probe="sqli_exploit",
        probe_text=json.dumps(payload),
        target_url=_TARGET_URL,
    )
    assert item.response.get("body_sha_hint") == "first_matching_hash"
