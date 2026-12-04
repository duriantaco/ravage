from __future__ import annotations

from ipaddress import IPv6Address
from typing import TYPE_CHECKING
from uuid import UUID

from pentest_schemas import ProofBundle
from pydantic import ValidationError

from ravage.runtime.common import assert_http_url
from ravage.web_core.scope_policy import url_in_scope, url_in_scope_entries

if TYPE_CHECKING:
    from pentest_schemas import ProofVerifierVerdict, Scope


def accepted_proof_bundle_failures(
    bundle: object, *, finding: dict[str, object] | None = None, scope: Scope | None = None
) -> tuple[str, ...]:
    if not isinstance(bundle, dict):
        return ("proof_bundle must be an object",)
    try:
        validated = ProofBundle.model_validate(bundle)
    except ValidationError:
        # Validation errors can contain raw request and response material.
        return ("proof_bundle does not match its schema",)

    failures: list[str] = []
    if validated.verifier.verdict != "accepted":
        failures.append("proof_bundle.verifier.verdict must be accepted")
    else:
        failures.extend(bundle_acceptance_errors(validated, validated.verifier))
    failures.extend(bundle_reference_errors(validated))
    if finding is not None:
        if "engagement_id" in bundle and not _same_engagement(
            bundle["engagement_id"], finding.get("engagement_id")
        ):
            failures.append("proof_bundle.engagement_id must match the finding")
        vuln_class = finding.get("vuln_class") or finding.get("type")
        if not validated.vuln_class or validated.vuln_class != vuln_class:
            failures.append("proof_bundle.vuln_class must match the finding")
        endpoint = finding.get("endpoint")
        url = endpoint.get("url") if isinstance(endpoint, dict) else None
        try:
            matches = isinstance(url, str) and _http_origin(
                validated.target_origin
            ) == _http_origin(url)
            if scope is not None:
                matches = matches and all(
                    url_in_scope(step.http.url, scope=scope)
                    for step in validated.steps
                    if step.http is not None
                )
        except ValueError:
            matches = False
        if not matches:
            failures.append("proof_bundle target or steps do not match the finding scope")
    return tuple(failures)


def _same_engagement(owner: object, expected: object) -> bool:
    try:
        return UUID(str(owner)) == UUID(str(expected))
    except ValueError:
        return False


def _http_origin(url: str) -> tuple[str, str, int]:
    parsed = assert_http_url(url)
    host = str(parsed.hostname)
    host = IPv6Address(host).compressed if ":" in host else host.encode("idna").decode("ascii")
    default_port = 80 if parsed.scheme == "http" else 443
    return parsed.scheme, host.lower(), default_port if parsed.port is None else parsed.port


def bundle_acceptance_errors(bundle: ProofBundle, verdict: ProofVerifierVerdict) -> tuple[str, ...]:
    """Check an accepted verdict against its recorded impact, controls and target."""
    failures: list[str] = []
    if not (verdict.impact or "").strip():
        failures.append("missing proof_bundle.verifier.impact")
    failures.extend(
        f"proof control {control.control_id!r} did not pass"
        for control in bundle.controls
        if not control.passed
    )
    http_steps = {step.step_id: step.http.url for step in bundle.steps if step.http is not None}
    referenced_steps = {
        step_id
        for link in bundle.provenance
        for step_id in (link.source_step_id, link.observed_step_id)
    }
    try:
        target = _http_origin(bundle.target_origin)
        in_scope = bundle.scope.get("in_scope", [])
        out_of_scope = bundle.scope.get("out_of_scope", [])
        valid_target = (
            url_in_scope_entries(
                bundle.target_origin,
                in_scope=in_scope,
                out_of_scope=out_of_scope,
            )
            and all(
                url_in_scope_entries(
                    url,
                    in_scope=in_scope,
                    out_of_scope=out_of_scope,
                )
                for url in http_steps.values()
            )
            and (
                not http_steps
                or any(
                    _http_origin(http_steps[step_id]) == target
                    for step_id in referenced_steps.intersection(http_steps)
                )
            )
        )
    except ValueError:
        valid_target = False
    if not valid_target:
        failures.append("proof_bundle target or HTTP steps are outside its recorded scope")
    return tuple(failures)


def bundle_reference_errors(bundle: ProofBundle) -> list[str]:
    errors: list[str] = []
    step_ids = [step.step_id for step in bundle.steps]
    if any(not step_id.strip() for step_id in step_ids) or len(set(step_ids)) != len(step_ids):
        errors.append("proof step IDs must be nonempty and unique")
    control_ids = [control.control_id for control in bundle.controls]
    if any(not item.strip() for item in control_ids) or len(set(control_ids)) != len(control_ids):
        errors.append("proof control IDs must be nonempty and unique")
    known_steps = set(step_ids)
    errors.extend(
        f"control {control.control_id!r} refers to an unknown proof step"
        for control in bundle.controls
        if any(step_id not in known_steps for step_id in control.step_ids)
    )
    for index, link in enumerate(bundle.provenance):
        if link.source_step_id not in known_steps:
            errors.append(
                f"proof_bundle.provenance[{index}].source_step_id references unknown step"
            )
        if link.observed_step_id not in known_steps:
            errors.append(
                f"proof_bundle.provenance[{index}].observed_step_id references unknown step"
            )
    return errors
