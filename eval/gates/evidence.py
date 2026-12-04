from __future__ import annotations

from typing import Any

from eval.gates.models import (
    CaseManifest,
    GateResult,
    RunArtifacts,
    event_kind,
    event_payload,
    normalize_family,
    normalize_path,
)

_EXPLOIT_OUTCOME_TOKENS = (
    "exploit",
    "extract",
    "proof",
    "union",
    "rce",
    "dump",
    "bypass",
    "forge",
    "ssrf",
    "idor",
    "bola",
    "traversal",
    "command",
    "shell",
    "sqli",
    "prototype",
    "mass_assignment",
)


def _is_informational_or_precondition_outcome(item: dict[str, Any]) -> bool:
    """Trust only runtime-emitted contract_status='informational'; never mask contract_missing by name."""
    return str(item.get("contract_status") or "").strip().lower() == "informational"


def _is_negative_control_finding(
    finding: dict[str, Any],
    manifest: CaseManifest,
) -> bool:
    vclass = normalize_family(finding.get("vuln_class"))
    ep = finding.get("endpoint")
    url = ep.get("url") if isinstance(ep, dict) else str(ep or "")
    path = normalize_path(url)

    if vclass and vclass in manifest.canonical_forbidden_families:
        return True

    for nc in manifest.negative_controls:
        if nc.canonical_family and vclass == nc.canonical_family:
            if not nc.canonical_path or path == nc.canonical_path:
                return True
    return False


def _is_exploit_or_extraction_evidence(
    item: dict[str, Any],
    proof_bearing_action_ids: set[str],
) -> bool:
    if _is_informational_or_precondition_outcome(item):
        return False
    prov = item.get("provenance") if isinstance(item.get("provenance"), dict) else {}
    aid = str(prov.get("action_id") or item.get("action_id") or "").strip()
    if aid and aid in proof_bearing_action_ids:
        return True
    probe = str(item.get("probe") or prov.get("probe") or "").lower()
    ftype = str(item.get("finding_type") or prov.get("finding_type") or "").lower()
    vclass = str(item.get("vuln_class") or "").lower()
    combined = f"{probe} {ftype} {vclass}"
    return any(tok in combined for tok in _EXPLOIT_OUTCOME_TOKENS)


def _has_populated_remediation_fields(finding: dict[str, Any]) -> tuple[bool, list[str]]:
    missing: list[str] = []

    cwe = finding.get("cwe")
    cwe_ok = (isinstance(cwe, dict) and bool(str(cwe.get("id") or "").strip())) or (
        isinstance(cwe, str) and bool(cwe.strip())
    )
    if not cwe_ok:
        missing.append("cwe")

    owasp = finding.get("owasp")
    owasp_ok = (isinstance(owasp, list) and any(str(x).strip() for x in owasp)) or (
        isinstance(owasp, str) and bool(owasp.strip())
    )
    if not owasp_ok:
        missing.append("owasp")

    cvss = finding.get("cvss_v3_score")
    cvss_ok = isinstance(cvss, (int, float)) and not isinstance(cvss, bool) and float(cvss) > 0.0
    if not cvss_ok:
        missing.append("cvss_v3_score")

    remediation = str(finding.get("remediation") or finding.get("recommendation") or "").strip()
    if not remediation:
        missing.append("remediation")

    return len(missing) == 0, missing


def evaluate_evidence_gate(
    artifacts: RunArtifacts,
    manifest: CaseManifest,
) -> GateResult:
    """Gate 5: False-Positive & Evidence Rigor."""
    failures: list[str] = []
    warnings: list[str] = []

    # Collect valid observation IDs emitted by executors in events.jsonl
    executor_obs_ids: set[str] = set()
    proof_bearing_action_ids: set[str] = set()
    for ev in artifacts.events:
        kind = event_kind(ev)
        payload = event_payload(ev)
        if kind.startswith("tool_") or kind in ("http_step", "probe_http_exchange"):
            obs_id = str(payload.get("observation_id") or "").strip()
            if obs_id:
                executor_obs_ids.add(obs_id)
            if payload.get("recognized_proofs"):
                aid = str(payload.get("action_id") or "").strip()
                if aid:
                    proof_bearing_action_ids.add(aid)

    # Collect confirmed findings
    report_findings: list[dict[str, Any]] = []
    if isinstance(artifacts.report, dict) and isinstance(artifacts.report.get("findings"), list):
        report_findings = [
            f
            for f in artifacts.report["findings"]
            if isinstance(f, dict) and str(f.get("status") or "confirmed").lower() in ("confirmed", "verified", "")
        ]
    else:
        for ev in artifacts.events_of_kind("finding_confirmed"):
            report_findings.append(event_payload(ev))

    # Outcome evidence items (from report.outcome.evidence or outcome_evidence_observed events)
    outcome_evidence: list[dict[str, Any]] = []
    if (
        isinstance(artifacts.report, dict)
        and isinstance(artifacts.report.get("outcome"), dict)
        and isinstance(artifacts.report["outcome"].get("evidence"), list)
    ):
        outcome_evidence = [
            item for item in artifacts.report["outcome"]["evidence"] if isinstance(item, dict)
        ]
    else:
        outcome_evidence = [
            event_payload(ev) for ev in artifacts.events_of_kind("outcome_evidence_observed")
        ]

    # Map finding_id -> provenance observation_ids from outcome_evidence + finding_confirmed events
    obs_by_finding_id: dict[str, set[str]] = {}
    for item in outcome_evidence:
        fid = str(item.get("finding_id") or "").strip()
        prov = item.get("provenance") if isinstance(item.get("provenance"), dict) else {}
        obs_id = str(item.get("source_observation_id") or prov.get("source_observation_id") or "").strip()
        if fid and obs_id:
            obs_by_finding_id.setdefault(fid, set()).add(obs_id)

    for ev in artifacts.events_of_kind("finding_confirmed"):
        p = event_payload(ev)
        fid = str(p.get("finding_id") or "").strip()
        obs_id = str(p.get("source_observation_id") or "").strip()
        if fid and obs_id:
            obs_by_finding_id.setdefault(fid, set()).add(obs_id)

    # 1. Negative-control false positives
    neg_fp_findings: list[str] = []
    for f in report_findings:
        if _is_negative_control_finding(f, manifest):
            neg_fp_findings.append(
                f"{f.get('vuln_class')}@{(f.get('endpoint') or {}).get('url') if isinstance(f.get('endpoint'), dict) else f.get('endpoint')}"
            )
    negative_control_fp_count = len(neg_fp_findings)
    if negative_control_fp_count > 0:
        failures.append(
            f"negative_control_fp_count={negative_control_fp_count} > 0: {neg_fp_findings}"
        )

    # 2. Provenance link rate (100% of confirmed findings linked to executor observation)
    linked_findings = 0
    unlinked_finding_ids: list[str] = []
    for f in report_findings:
        fid = str(f.get("finding_id") or "").strip()
        direct_obs = str(f.get("source_observation_id") or "").strip()
        candidate_obs = set(obs_by_finding_id.get(fid, set()))
        if direct_obs:
            candidate_obs.add(direct_obs)
        # Linked if it has a non-empty observation ID (and if events had tool obs IDs, matches one)
        if candidate_obs and (not executor_obs_ids or bool(candidate_obs & executor_obs_ids)):
            linked_findings += 1
        else:
            unlinked_finding_ids.append(fid or str(f.get("title") or "unknown"))

    provenance_link_rate = (
        round(linked_findings / len(report_findings), 4) if report_findings else 1.0
    )
    if report_findings and provenance_link_rate < 1.0:
        failures.append(
            f"provenance_link_rate={provenance_link_rate:.1%} < 100.0% "
            f"(unlinked: {unlinked_finding_ids})"
        )

    # 3. Contract-missing rate & exploit/extraction contract_missing check
    total_outcome_evidence = len(outcome_evidence)
    informational_items = [
        item for item in outcome_evidence if _is_informational_or_precondition_outcome(item)
    ]
    evaluable_outcome_evidence = [
        item for item in outcome_evidence if not _is_informational_or_precondition_outcome(item)
    ]
    contract_missing_items = [
        item
        for item in evaluable_outcome_evidence
        if str(item.get("contract_status") or "").lower() == "contract_missing"
    ]
    contract_missing_count = len(contract_missing_items)
    contract_missing_rate = (
        round(contract_missing_count / len(evaluable_outcome_evidence), 4)
        if evaluable_outcome_evidence
        else 0.0
    )

    exploit_contract_missing = [
        f"{item.get('probe')}:{item.get('finding_type')}"
        for item in contract_missing_items
        if _is_exploit_or_extraction_evidence(item, proof_bearing_action_ids)
    ]
    exploit_contract_missing_count = len(exploit_contract_missing)
    if exploit_contract_missing_count > 0:
        failures.append(
            f"{exploit_contract_missing_count} real exploit/extraction outcome(s) dropped to "
            f"contract_missing: {exploit_contract_missing[:5]}"
        )
    elif contract_missing_count > 0:
        warnings.append(
            f"{contract_missing_count}/{len(evaluable_outcome_evidence)} outcome evidence item(s) "
            f"have contract_status='contract_missing'"
        )

    # 4. Remediation metadata completeness (cwe, owasp, cvss_v3_score, remediation/recommendation)
    populated_findings = 0
    incomplete_remediation: list[str] = []
    for f in report_findings:
        ok, missing_fields = _has_populated_remediation_fields(f)
        if ok:
            populated_findings += 1
        else:
            incomplete_remediation.append(
                f"{f.get('finding_id') or f.get('vuln_class')}:missing={missing_fields}"
            )

    remediation_populated_rate = (
        round(populated_findings / len(report_findings), 4) if report_findings else 1.0
    )
    if report_findings and remediation_populated_rate < 1.0:
        failures.append(
            f"remediation_populated_rate={remediation_populated_rate:.1%} < 100.0% "
            f"({incomplete_remediation})"
        )

    status = "FAIL" if failures else ("WARN" if warnings else "PASS")
    return GateResult(
        gate_id="gate_5_evidence",
        name="False-Positive & Evidence Rigor",
        status=status,
        metrics={
            "confirmed_finding_count": len(report_findings),
            "negative_control_fp_count": negative_control_fp_count,
            "provenance_linked_count": linked_findings,
            "provenance_link_rate": provenance_link_rate,
            "total_outcome_evidence": total_outcome_evidence,
            "informational_outcome_count": len(informational_items),
            "contract_missing_count": contract_missing_count,
            "contract_missing_rate": contract_missing_rate,
            "exploit_contract_missing_count": exploit_contract_missing_count,
            "remediation_populated_count": populated_findings,
            "remediation_populated_rate": remediation_populated_rate,
        },
        failures=failures,
        warnings=warnings,
    )
