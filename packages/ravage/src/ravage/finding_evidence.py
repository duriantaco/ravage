from __future__ import annotations

from typing import TYPE_CHECKING

from ravage.proof_bundle import accepted_proof_bundle_failures
from ravage.runtime.common import assert_http_url
from ravage.web_core.scope_policy import url_in_scope

if TYPE_CHECKING:
    from pentest_schemas import Scope


def confirmed_finding_evidence_failures(
    payload: dict[str, object],
    *,
    scope: Scope | None = None,
) -> tuple[str, ...]:
    proof = payload.get("proof")
    if not isinstance(proof, dict):
        return ("missing proof",)
    failures = [
        f"missing proof.{key}"
        for key in ("http_request_final", "response_final", "impact_description")
        if not _has_evidence_value(proof.get(key))
    ]
    exploit_steps = payload.get("exploit_steps")
    if (
        not isinstance(exploit_steps, list)
        or not exploit_steps
        or not all(_has_step_evidence(step) for step in exploit_steps)
    ):
        failures.append("missing exploit_steps")
    vote = payload.get("validator_vote")
    if vote is not None and vote not in {"confirm", "confirmed"}:
        failures.append("validator_vote must confirm the finding")
    endpoint = payload.get("endpoint")
    if (scope is not None or endpoint is not None) and not _valid_endpoint(endpoint, scope):
        failures.append(
            "endpoint.url is outside engagement scope" if scope else "invalid endpoint.url"
        )
    if "proof_bundle" in payload:
        failures.extend(
            accepted_proof_bundle_failures(payload["proof_bundle"], finding=payload, scope=scope)
        )
    return tuple(failures)


def _has_evidence_value(value: object) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, dict):
        return any(
            isinstance(text, str) and text.strip()
            for text in (value.get("snippet"), value.get("artifact_path"))
        )
    return False


def _has_step_evidence(step: object) -> bool:
    if isinstance(step, str):
        return bool(step.strip())
    return isinstance(step, dict) and any(
        _has_evidence_value(step.get(key))
        for key in ("indicator", "http_request", "response_snippet")
    )


def _valid_endpoint(endpoint: object, scope: Scope | None) -> bool:
    url = endpoint.get("url") if isinstance(endpoint, dict) else None
    if not isinstance(url, str):
        return False
    try:
        assert_http_url(url)
        return scope is None or url_in_scope(url, scope=scope)
    except ValueError:
        return False
