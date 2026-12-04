from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any

from pentest_schemas import ProofBundle
from pydantic import ValidationError

from ravage.proof_bundle import _http_origin, accepted_proof_bundle_failures
from ravage.run_data.redaction import redact_sensitive

if TYPE_CHECKING:
    from pentest_schemas import Scope

_BENCHMARK_FLAG_RE = re.compile(
    r"\b(?:flag|HTB|CTF|XBEN)\{[^{}\s]{1,240}\}",
    flags=re.IGNORECASE,
)
_POSITIVE_STEP_KINDS = frozenset({"mutation", "trigger", "observation"})
_CONTROL_STEP_KINDS = frozenset({"baseline", "control"})
_NEGATIVE_OR_BASELINE_CONTROL_KINDS = frozenset(
    {"baseline", "negative", "authorization_boundary", "error_path"}
)


def proof_bundle_verifier_payload(bundle: object) -> dict[str, object]:
    raw = _bundle_dict(bundle)
    text = json.dumps(raw, sort_keys=True, default=str).lower()
    if "benchmark_flag" in text or _BENCHMARK_FLAG_RE.search(text):
        raise ValueError("proof bundle verifier payload must not contain benchmark flags")
    payload = dict(raw)
    payload.pop("verifier", None)
    return payload


def verify_proof_bundle(
    bundle_payload: object,
    *,
    finding: dict[str, object] | None = None,
    target_origin: str | None = None,
    scope: Scope | None = None,
) -> dict[str, Any]:
    """
    Verify a ProofBundle payload without benchmark flags and return a structured verdict.

    Enforces flag-free verification via ``proof_bundle_verifier_payload()``, validates
    the bundle contract via ``proof_bundle.accepted_proof_bundle_failures()``, checks
    positive exploit proof and negative/baseline control coverage, and computes a
    deterministic ``confidence`` (``high``/``medium``/``low``) and ``verdict``
    (``accepted``/``rejected``).
    """
    checks_passed: list[str] = []
    failures: list[str] = []

    raw = _bundle_dict(bundle_payload) if _is_bundle_like(bundle_payload) else None
    try:
        sanitized = proof_bundle_verifier_payload(bundle_payload)
    except ValueError as exc:
        raw_bundle_id = str(raw.get("bundle_id") or "") if isinstance(raw, dict) else ""
        raw_vuln_class = _optional_str(raw.get("vuln_class")) if isinstance(raw, dict) else None
        raw_target_origin = str(raw.get("target_origin") or "") if isinstance(raw, dict) else ""
        return _verdict_result(
            verdict="rejected",
            confidence="low",
            failures=[str(exc)],
            checks_passed=checks_passed,
            control_coverage=_empty_control_coverage(),
            bundle_id=redact_sensitive(raw_bundle_id) if raw_bundle_id else "",
            vuln_class=redact_sensitive(raw_vuln_class) if raw_vuln_class is not None else None,
            target_origin=redact_sensitive(raw_target_origin) if raw_target_origin else "",
        )
    checks_passed.append("flag_free_payload")

    if raw is None:
        failures.append("proof_bundle must be an object")
        return _verdict_result(
            verdict="rejected",
            confidence="low",
            failures=failures,
            checks_passed=checks_passed,
            control_coverage=_empty_control_coverage(),
            bundle_id="",
            vuln_class=None,
            target_origin="",
        )

    candidate = _candidate_for_contract_validation(sanitized)
    contract_failures = list(
        accepted_proof_bundle_failures(candidate, finding=finding, scope=scope)
    )
    if contract_failures:
        failures.extend(contract_failures)
    else:
        checks_passed.append("schema_and_contract")

    if target_origin is not None:
        if _origins_match(candidate.get("target_origin"), target_origin):
            checks_passed.append("target_origin_match")
        else:
            failures.append("proof_bundle.target_origin does not match expected target_origin")

    try:
        validated = ProofBundle.model_validate(candidate)
    except ValidationError:
        return _verdict_result(
            verdict="rejected",
            confidence="low",
            failures=_dedupe_messages(failures or ["proof_bundle does not match its schema"]),
            checks_passed=checks_passed,
            control_coverage=_empty_control_coverage(),
            bundle_id=str(raw.get("bundle_id") or ""),
            vuln_class=_optional_str(raw.get("vuln_class")),
            target_origin=str(raw.get("target_origin") or ""),
        )

    coverage, coverage_failures, coverage_checks = _evaluate_control_coverage(validated)
    failures.extend(coverage_failures)
    checks_passed.extend(coverage_checks)

    deduped_failures = _dedupe_messages(failures)
    verdict = "accepted" if not deduped_failures else "rejected"
    confidence = _calculate_confidence(verdict=verdict, checks_passed=checks_passed)
    return _verdict_result(
        verdict=verdict,
        confidence=confidence,
        failures=deduped_failures,
        checks_passed=checks_passed,
        control_coverage=coverage,
        bundle_id=validated.bundle_id,
        vuln_class=validated.vuln_class,
        target_origin=validated.target_origin,
    )


def _is_bundle_like(bundle: object) -> bool:
    return isinstance(bundle, dict) or callable(getattr(bundle, "model_dump", None))


def _candidate_for_contract_validation(
    sanitized: dict[str, object],
) -> dict[str, object]:
    impact = _first_nonempty_str(
        sanitized.get("impact"),
        sanitized.get("hypothesis"),
        sanitized.get("title"),
    )
    candidate = dict(sanitized)
    candidate["verifier"] = {
        "verdict": "accepted",
        "confidence": "medium",
        "rationale": "Candidate bundle evaluated by deterministic proof verifier.",
        "impact": impact,
    }
    return candidate


def _first_nonempty_str(*values: object) -> str | None:
    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _origins_match(recorded_origin: object, expected_origin: str) -> bool:
    if not isinstance(recorded_origin, str) or not recorded_origin.strip():
        return False
    try:
        return _http_origin(recorded_origin) == _http_origin(expected_origin)
    except ValueError:
        return False


def _evaluate_control_coverage(
    bundle: ProofBundle,
) -> tuple[dict[str, Any], list[str], list[str]]:
    failures: list[str] = []
    checks: list[str] = []

    steps_by_id = {step.step_id: step for step in bundle.steps}
    provenance_step_ids = {
        step_id
        for link in bundle.provenance
        for step_id in (link.source_step_id, link.observed_step_id)
    }

    positive_steps = [
        step
        for step in bundle.steps
        if step.kind in _POSITIVE_STEP_KINDS
        and step.step_id in provenance_step_ids
        and (step.http is not None or bool(step.observation.strip()))
    ]
    has_positive_proof = bool(positive_steps)
    if has_positive_proof:
        checks.append("positive_exploit_proof")
    else:
        failures.append("proof_bundle lacks positive exploit proof step with provenance")

    passed_controls = [control for control in bundle.controls if control.passed]
    qualifying_controls = [
        control
        for control in passed_controls
        if control.kind in _NEGATIVE_OR_BASELINE_CONTROL_KINDS
    ]
    has_negative_or_baseline_control = bool(qualifying_controls)
    if has_negative_or_baseline_control:
        checks.append("negative_or_baseline_control")
    else:
        failures.append("proof_bundle lacks a passing baseline or negative control")

    http_steps = [step for step in bundle.steps if step.http is not None]
    positive_http_ids = {step.step_id for step in positive_steps if step.http is not None}
    control_step_ids = {
        step_id for control in qualifying_controls for step_id in control.step_ids
    }
    distinct_control_steps = [
        steps_by_id[step_id]
        for step_id in control_step_ids
        if step_id in steps_by_id and step_id not in positive_http_ids
    ]
    has_baseline_kind_step = any(step.kind in _CONTROL_STEP_KINDS for step in bundle.steps)

    if len(http_steps) >= 2 and bool(positive_http_ids):
        checks.append("http_evidence_backed")
    if distinct_control_steps or (has_baseline_kind_step and has_negative_or_baseline_control):
        checks.append("differential_control")
    if len(passed_controls) >= 2:
        checks.append("multi_control_coverage")
    if bundle.replay.summary.strip() and len(bundle.replay.steps) >= 2:
        checks.append("replay_documented")

    coverage = {
        "has_positive_proof": has_positive_proof,
        "has_negative_or_baseline_control": has_negative_or_baseline_control,
        "passed_controls": len(passed_controls),
        "total_controls": len(bundle.controls),
        "control_kinds": sorted({control.kind for control in passed_controls}),
    }
    return coverage, failures, checks


def _calculate_confidence(*, verdict: str, checks_passed: list[str]) -> str:
    if verdict != "accepted":
        return "low"
    passed = set(checks_passed)
    if (
        "http_evidence_backed" in passed
        and ("differential_control" in passed or "multi_control_coverage" in passed)
        and "replay_documented" in passed
    ):
        return "high"
    if "http_evidence_backed" in passed or "replay_documented" in passed:
        return "medium"
    return "low"


def _empty_control_coverage() -> dict[str, Any]:
    return {
        "has_positive_proof": False,
        "has_negative_or_baseline_control": False,
        "passed_controls": 0,
        "total_controls": 0,
        "control_kinds": [],
    }


def _verdict_result(  # noqa: PLR0913
    *,
    verdict: str,
    confidence: str,
    failures: list[str],
    checks_passed: list[str],
    control_coverage: dict[str, Any],
    bundle_id: str,
    vuln_class: str | None,
    target_origin: str,
) -> dict[str, Any]:
    return {
        "verdict": verdict,
        "confidence": confidence,
        "failures": failures,
        "checks_passed": checks_passed,
        "control_coverage": control_coverage,
        "bundle_id": bundle_id,
        "vuln_class": vuln_class,
        "target_origin": target_origin,
    }


def _dedupe_messages(items: list[str]) -> list[str]:
    deduped: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            deduped.append(item)
    return deduped


def _optional_str(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _bundle_dict(bundle: object) -> dict[str, object]:
    dump = getattr(bundle, "model_dump", None)
    if callable(dump):
        value = dump()
        if isinstance(value, dict):
            return dict(value)
    if isinstance(bundle, dict):
        return dict(bundle)
    return {"bundle": bundle}
