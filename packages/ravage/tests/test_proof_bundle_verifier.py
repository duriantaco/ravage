from __future__ import annotations

import pytest
from pentest_schemas import ProofBundle
from ravage.proof_bundle_verifier import proof_bundle_verifier_payload, verify_proof_bundle


def _bundle(*, response: str = "name=Bob account_id=11") -> ProofBundle:
    return ProofBundle.model_validate(
        {
            "bundle_id": "bundle-1",
            "title": "Unauthorized record access",
            "hypothesis": "Changing an object identifier exposes another account record.",
            "scope": {"in_scope": ["http://127.0.0.1:8765"], "out_of_scope": []},
            "target_origin": "http://127.0.0.1:8765",
            "vuln_class": "idor",
            "steps": [
                {
                    "step_id": "baseline",
                    "kind": "baseline",
                    "description": "Read the attacker's own profile.",
                    "actor": "attacker",
                    "http": {
                        "method": "GET",
                        "url": "http://127.0.0.1:8765/profile/10",
                        "request": "GET /profile/10 HTTP/1.1",
                        "response_status": 200,
                        "response_snippet": "name=Alice account_id=10",
                    },
                    "observation": "The baseline response shows the attacker's own account.",
                },
                {
                    "step_id": "mutation",
                    "kind": "mutation",
                    "description": "Replay the same session with a different profile identifier.",
                    "actor": "attacker",
                    "http": {
                        "method": "GET",
                        "url": "http://127.0.0.1:8765/profile/11",
                        "request": "GET /profile/11 HTTP/1.1",
                        "response_status": 200,
                        "response_snippet": response,
                    },
                    "observation": "The mutated response exposes a different account.",
                },
            ],
            "provenance": [
                {
                    "source_step_id": "mutation",
                    "source_value": "11",
                    "observed_step_id": "mutation",
                    "observed_value": "account_id=11",
                    "relation": "mutated path identifier selected the observed account",
                }
            ],
            "controls": [
                {
                    "control_id": "baseline-control",
                    "kind": "baseline",
                    "step_ids": ["baseline"],
                    "expected_result": "Baseline shows only attacker-owned data.",
                    "observed_result": "Baseline showed account_id=10.",
                    "passed": True,
                }
            ],
            "replay": {
                "summary": "Authenticate as the attacker and replay both profile requests.",
                "steps": [
                    "Request the attacker's own profile.",
                    "Change only the profile identifier and replay the request.",
                ],
                "required_state": ["attacker session cookie"],
            },
            "verifier": {
                "verdict": "accepted",
                "confidence": "high",
                "rationale": "The same session saw data for a different account.",
                "impact": "Unauthorized cross-account data exposure.",
            },
        }
    )


def test_proof_bundle_verifier_payload_excludes_existing_verdict() -> None:
    payload = proof_bundle_verifier_payload(_bundle())

    assert "verifier" not in payload


def test_proof_bundle_verifier_payload_rejects_benchmark_flags() -> None:
    with pytest.raises(ValueError, match="must not contain benchmark flags"):
        proof_bundle_verifier_payload(_bundle(response="flag{benchmark-answer}"))


def test_verify_proof_bundle_accepts_valid_bundle_with_high_confidence() -> None:
    result = verify_proof_bundle(
        _bundle(),
        finding={"vuln_class": "idor", "endpoint": {"url": "http://127.0.0.1:8765/profile/11"}},
        target_origin="http://127.0.0.1:8765",
    )

    assert result["verdict"] == "accepted"
    assert result["confidence"] == "high"
    assert result["failures"] == []
    assert "flag_free_payload" in result["checks_passed"]
    assert "schema_and_contract" in result["checks_passed"]
    assert "target_origin_match" in result["checks_passed"]
    assert "positive_exploit_proof" in result["checks_passed"]
    assert "negative_or_baseline_control" in result["checks_passed"]
    assert result["control_coverage"] == {
        "has_positive_proof": True,
        "has_negative_or_baseline_control": True,
        "passed_controls": 1,
        "total_controls": 1,
        "control_kinds": ["baseline"],
    }


def test_verify_proof_bundle_accepts_candidate_without_existing_verifier() -> None:
    candidate = proof_bundle_verifier_payload(_bundle())
    assert "verifier" not in candidate

    result = verify_proof_bundle(candidate, target_origin="http://127.0.0.1:8765")

    assert result["verdict"] == "accepted"
    assert result["confidence"] == "high"
    assert result["failures"] == []


def test_verify_proof_bundle_rejects_benchmark_flag_material() -> None:
    result = verify_proof_bundle(_bundle(response="flag{secret-flag}"))

    assert result["verdict"] == "rejected"
    assert result["confidence"] == "low"
    assert result["checks_passed"] == []
    assert any("benchmark flags" in item for item in result["failures"])


def test_verify_proof_bundle_rejects_failed_control_and_origin_mismatch() -> None:
    raw = _bundle().model_dump()
    raw["controls"][0]["passed"] = False

    result = verify_proof_bundle(raw, target_origin="https://other.example")

    assert result["verdict"] == "rejected"
    assert result["confidence"] == "low"
    assert any("did not pass" in item for item in result["failures"])
    assert any("lacks a passing baseline or negative control" in item for item in result["failures"])
    assert any("does not match expected target_origin" in item for item in result["failures"])


def test_verify_proof_bundle_rejects_missing_positive_proof_or_negative_control() -> None:
    raw = _bundle().model_dump()
    raw["steps"][1]["kind"] = "setup"
    raw["controls"][0]["kind"] = "public_resource"

    result = verify_proof_bundle(raw)

    assert result["verdict"] == "rejected"
    assert result["confidence"] == "low"
    assert result["control_coverage"]["has_positive_proof"] is False
    assert result["control_coverage"]["has_negative_or_baseline_control"] is False
    assert any("positive exploit proof" in item for item in result["failures"])
    assert any("baseline or negative control" in item for item in result["failures"])


def test_verify_proof_bundle_scores_medium_confidence_for_minimal_replay() -> None:
    raw = _bundle().model_dump()
    raw["replay"]["steps"] = ["Replay request once."]

    result = verify_proof_bundle(raw)

    assert result["verdict"] == "accepted"
    assert result["confidence"] == "medium"
    assert "replay_documented" not in result["checks_passed"]


def test_verify_proof_bundle_ignores_prior_rejected_verifier_and_evaluates_independently() -> None:
    raw = _bundle().model_dump()
    raw["verifier"] = {
        "verdict": "rejected",
        "confidence": "low",
        "rationale": "Stale rejection from an earlier run.",
        "impact": "Stale impact.",
    }

    result = verify_proof_bundle(raw, target_origin="http://127.0.0.1:8765")

    assert result["verdict"] == "accepted"
    assert result["confidence"] == "high"
    assert result["failures"] == []


def test_verify_proof_bundle_rejects_missing_impact_without_fabricating_one() -> None:
    raw = _bundle().model_dump()
    raw.pop("verifier", None)
    raw["title"] = "   "
    raw["hypothesis"] = "   "

    result = verify_proof_bundle(raw, target_origin="http://127.0.0.1:8765")

    assert result["verdict"] == "rejected"
    assert result["confidence"] == "low"
    assert "missing proof_bundle.verifier.impact" in result["failures"]


@pytest.mark.parametrize(
    ("flag_value", "expected_prefix"),
    [
        ("HTB{bench_secret_123}", "HTB{REDACTED}"),
        ("CTF{bench_secret_456}", "CTF{REDACTED}"),
        ("XBEN{bench_secret_789}", "XBEN{REDACTED}"),
    ],
)
def test_verify_proof_bundle_rejects_and_redacts_benchmark_flag_prefixes(
    flag_value: str,
    expected_prefix: str,
) -> None:
    raw = _bundle(response=f"leaked {flag_value}").model_dump()
    raw["bundle_id"] = f"bundle-{flag_value}"
    raw["vuln_class"] = f"idor-{flag_value}"
    raw["target_origin"] = f"http://127.0.0.1:8765/{flag_value}"

    result = verify_proof_bundle(raw)

    assert result["verdict"] == "rejected"
    assert result["confidence"] == "low"
    assert result["checks_passed"] == []
    assert any("benchmark flags" in item for item in result["failures"])
    assert flag_value not in result["bundle_id"]
    assert flag_value not in str(result["vuln_class"])
    assert flag_value not in result["target_origin"]
    assert expected_prefix in result["bundle_id"]
    assert expected_prefix in str(result["vuln_class"])
    assert expected_prefix in result["target_origin"]
