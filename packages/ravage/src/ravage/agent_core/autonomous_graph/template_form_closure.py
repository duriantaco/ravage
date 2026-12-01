# This specialist is graph-only; the frozen base probe registry is unchanged.
# ruff: noqa: CPY001
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urljoin, urlsplit

from ravage.probe_suite_parts.result import ProbeRunResult
from ravage.web_core.http_probe import (
    ProbeResponse,
    ProbeSession,
    compare_responses,
    form_defaults,
)

if TYPE_CHECKING:
    from ravage.agent_core.agent_state import AgentState

PROBE_NAME = "template_form_closure"
PROBE_PURPOSE = "Check whether an observed POST form evaluates an arithmetic expression."

_DIALECT_CASES: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ("erb", "<%= 67*11 %>", "737", ("erb", "ejs")),
    ("jinja", "{{67*11}}", "737", ("jinja2", "twig", "nunjucks")),
    ("dollar", "${67*11}", "737", ("mako", "freemarker", "groovy")),
    ("hash", "#{67*11}", "737", ("velocity", "ruby")),
)
_DESCRIPTION_MARKERS = (
    "generate",
    "preview",
    "render",
    "repeat",
    "template",
    "format",
)
_ACTION_MARKERS = (
    "generate",
    "preview",
    "render",
    "repeat",
    "template",
    "format",
)
_PRODUCTION_ACTION_MARKERS = (
    "generate",
    "preview",
    "render",
    "template",
    "format",
)
_TEMPLATE_SIGNAL_MARKERS = (
    "ssti",
    "template",
    "templatesyntaxerror",
    "jinja",
    "twig",
    "freemarker",
    "mako",
    "velocity",
    "erb",
    "nunjucks",
    "handlebars",
    "mustache",
    "render_template",
    "{{",
    "{%",
    "<%=",
)
_TEXT_INPUT_TYPES = frozenset({"", "search", "text", "textarea"})
_SKIP_INPUT_NAMES = frozenset(
    {
        "csrf",
        "csrf_token",
        "csrfmiddlewaretoken",
        "_token",
        "password",
        "pass",
        "submit",
    }
)
_BASELINE_VALUE = "ravagebaseline"
_MIN_CONTRACT_SCORE = 70
_HTTP_SERVER_ERROR_MIN = 500


@dataclass(frozen=True)
class TemplateFormContract:
    endpoint: str
    method: str
    payload_field: str
    required_fields: tuple[str, ...]
    evidence: tuple[str, ...]

    def to_json(self) -> dict[str, object]:
        return {
            "endpoint": self.endpoint,
            "method": self.method,
            "payload_field": self.payload_field,
            "required_fields": list(self.required_fields),
            "evidence": list(self.evidence),
        }


def template_form_contract(
    state: AgentState,
    *,
    flag_objective: bool | None = None,
) -> TemplateFormContract | None:
    """Return one evidence-backed form contract without reading target source."""
    resolved_flag_objective = _resolve_flag_objective(state, flag_objective)
    target_url = str(state.surface.get("target_url") or "")
    description = str(state.surface.get("visible_description") or "").lower()
    prior_ssti = _prior_ssti_attempt(state)
    observed_template_signal = _observed_template_signal(state)
    description_markers = (
        tuple(marker for marker in _DESCRIPTION_MARKERS if marker in description)
        if resolved_flag_objective
        else ()
    )
    if resolved_flag_objective and not prior_ssti and not description_markers:
        return None

    active_action_markers = _ACTION_MARKERS if resolved_flag_objective else _PRODUCTION_ACTION_MARKERS
    candidates: list[tuple[int, int, TemplateFormContract]] = []
    for index, form in enumerate(_mapping_sequence(state.surface.get("forms"))):
        method = str(form.get("method") or "GET").upper()
        if method != "POST":
            continue
        endpoint = urljoin(
            target_url,
            str(form.get("action") or target_url),
        )
        if not _same_origin(endpoint, target_url):
            continue
        inputs = _mapping_sequence(form.get("inputs"))
        required_fields = tuple(
            dict.fromkeys(
                str(item.get("name") or "").strip()
                for item in inputs
                if str(item.get("name") or "").strip() and not item.get("disabled")
            )
        )
        for input_field in inputs:
            name = str(input_field.get("name") or "").strip()
            input_type = str(input_field.get("type") or "text").lower()
            if (
                not name
                or name.lower() in _SKIP_INPUT_NAMES
                or input_type not in _TEXT_INPUT_TYPES
                or input_field.get("disabled")
            ):
                continue
            action_markers = tuple(
                marker
                for marker in active_action_markers
                if marker in endpoint.lower() or marker in name.lower()
            )
            if (
                not resolved_flag_objective
                and not prior_ssti
                and not observed_template_signal
                and not action_markers
            ):
                continue
            score = 0
            score += 140 if prior_ssti else 0
            score += 80 if (not resolved_flag_objective and observed_template_signal) else 0
            score += len(description_markers) * 35
            score += len(action_markers) * 45
            if resolved_flag_objective:
                score += 30 if any(_is_numeric_input(item) for item in inputs) else 0
            score += 20 if input_field.get("required") else 0
            evidence = (
                *(("prior_ssti_attempt",) if prior_ssti else ()),
                *(
                    ("observed_template_signal",)
                    if (not resolved_flag_objective and observed_template_signal)
                    else ()
                ),
                *(f"description:{marker}" for marker in description_markers),
                *(f"form:{marker}" for marker in action_markers),
                *(
                    ("numeric_companion",)
                    if (resolved_flag_objective and any(_is_numeric_input(item) for item in inputs))
                    else ()
                ),
            )
            candidates.append(
                (
                    score,
                    -index,
                    TemplateFormContract(
                        endpoint=endpoint,
                        method=method,
                        payload_field=name,
                        required_fields=required_fields,
                        evidence=tuple(dict.fromkeys(evidence)),
                    ),
                )
            )
    if not candidates:
        return None
    candidates.sort(key=lambda item: (-item[0], -item[1], item[2].endpoint))
    score, _index, contract = candidates[0]
    return contract if score >= _MIN_CONTRACT_SCORE else None


def probe_template_form_closure(
    session: ProbeSession,
    state: AgentState,
    *,
    flag_objective: bool | None = None,
) -> ProbeRunResult:
    contract = template_form_contract(state, flag_objective=flag_objective)
    if contract is None:
        return ProbeRunResult(
            ok=False,
            probe=PROBE_NAME,
            summary="no evidence-backed template form contract",
            errors=["template_form_contract_unavailable"],
        )
    form = _matching_form(state, contract)
    if form is None:
        return ProbeRunResult(
            ok=False,
            probe=PROBE_NAME,
            summary="template form contract no longer matches observed state",
            errors=["template_form_contract_stale"],
        )

    findings: list[dict[str, object]] = []
    requests: list[dict[str, object]] = []
    baseline_fields, baseline = _submit_payload(
        session,
        form,
        contract=contract,
        payload=_BASELINE_VALUE,
    )
    requests.append(
        baseline.summary(body_chars=260)
        | {
            "probe_kind": "template_form_baseline",
            "contract": contract.to_json(),
        }
    )
    if baseline.status is None or baseline.status >= _HTTP_SERVER_ERROR_MIN:
        return ProbeRunResult(
            ok=False,
            probe=PROBE_NAME,
            summary="template form baseline was unavailable",
            requests=requests,
            errors=[baseline.error or f"baseline_status:{baseline.status}"],
        )

    tested = 0
    for dialect, payload, expected, engines in _DIALECT_CASES:
        fields, response = _submit_payload(
            session,
            form,
            contract=contract,
            payload=payload,
        )
        tested += 1
        delta = compare_responses(baseline, response, marker=payload)
        requests.append(
            response.summary(body_chars=420)
            | {
                "probe_kind": "template_form_fingerprint",
                "dialect": dialect,
                "payload": payload,
                "delta": delta.to_json(),
            }
        )
        if _request_budget_exhausted(response):
            break
        if not _evaluated_expression(
            response,
            baseline=baseline,
            payload=payload,
            expected=expected,
        ):
            continue

        signal = {
            "type": "ssti_fingerprint_signal",
            "input": contract.to_json(),
            "payload": payload,
            "expected": [expected],
            "engine_candidates": list(engines),
            "signal": {
                "kind": "evaluated_expression",
                "observed": expected,
            },
            "delta": delta.to_json(),
            "response": response.summary(body_chars=520),
            "baseline_replay": _replay(
                contract,
                baseline_fields,
            ),
            "replay": _replay(contract, fields),
        }
        findings.append(signal)
        break

    return ProbeRunResult(
        ok=bool(findings),
        probe=PROBE_NAME,
        summary=(
            f"tested {tested} bounded template dialect(s) against one preserved "
            f"POST form; findings={len(findings)}"
        ),
        findings=findings,
        requests=requests,
    )


def _submit_payload(
    session: ProbeSession,
    form: dict[str, object],
    *,
    contract: TemplateFormContract,
    payload: str,
) -> tuple[dict[str, str], ProbeResponse]:
    fields = form_defaults(
        form,
        marker_name=contract.payload_field,
        marker=payload,
    )
    return fields, session.post_form(contract.endpoint, fields)


def _evaluated_expression(
    response: ProbeResponse,
    *,
    baseline: ProbeResponse,
    payload: str,
    expected: str,
) -> bool:
    if response.status is None or response.status >= _HTTP_SERVER_ERROR_MIN:
        return False
    if expected not in response.body or expected in baseline.body:
        return False
    position = response.body.find(expected)
    surrounding = response.body[max(position - 120, 0) : position + len(expected) + 120]
    return payload not in surrounding


def _request_budget_exhausted(response: ProbeResponse) -> bool:
    return "graph_target_request_budget_exhausted" in response.error


def _matching_form(
    state: AgentState,
    contract: TemplateFormContract,
) -> dict[str, object] | None:
    target_url = str(state.surface.get("target_url") or "")
    for form in _mapping_sequence(state.surface.get("forms")):
        endpoint = urljoin(
            target_url,
            str(form.get("action") or target_url),
        )
        names = {
            str(item.get("name") or "").strip() for item in _mapping_sequence(form.get("inputs"))
        }
        if (
            endpoint == contract.endpoint
            and str(form.get("method") or "GET").upper() == contract.method
            and contract.payload_field in names
        ):
            return dict(form)
    return None


def _replay(
    contract: TemplateFormContract,
    fields: Mapping[str, str],
) -> dict[str, object]:
    return {
        "method": contract.method,
        "url": contract.endpoint,
        "payload_field": contract.payload_field,
        "form": dict(fields),
        "required_fields": list(contract.required_fields),
        "encoding": "application/x-www-form-urlencoded",
    }


def _resolve_flag_objective(state: AgentState, flag_objective: bool | None) -> bool:
    if flag_objective is not None:
        return flag_objective
    surface_value = state.surface.get("flag_objective")
    if isinstance(surface_value, bool):
        return surface_value
    mission = str(state.surface.get("mission") or "").strip().lower()
    if mission in {"vulnerability_assessment", "assessment", "dast", "ordinary"}:
        return False
    if mission in {"flag_capture", "ctf", "flag"}:
        return True
    return True


def _observed_template_signal(state: AgentState) -> bool:
    if any(
        "ssti" in name.lower() or "template" in name.lower()
        for name in state.primitives
    ):
        return True
    text_parts: list[str] = [str(fact) for fact in state.facts[-20:]]
    for values in state.signals.values():
        text_parts.extend(str(value) for value in values[-20:])
    combined = " ".join(text_parts).lower()
    return any(marker in combined for marker in _TEMPLATE_SIGNAL_MARKERS)


def _prior_ssti_attempt(state: AgentState) -> bool:
    for action in state.actions:
        if str(action.get("probe") or "") in {
            "server_rendering",
            "ssti_fingerprint",
            PROBE_NAME,
        }:
            return True
    for attempt in state.attempts:
        for key in ("selected_action", "proposed_action"):
            action = attempt.get(key)
            if isinstance(action, dict) and str(action.get("probe") or "") in {
                "server_rendering",
                "ssti_fingerprint",
                PROBE_NAME,
            }:
                return True
    return False


def _is_numeric_input(value: Mapping[str, object]) -> bool:
    name = str(value.get("name") or "").lower()
    input_type = str(value.get("type") or "").lower()
    return input_type in {"number", "range"} or any(
        marker in name for marker in ("count", "number", "repeat", "times")
    )


def _same_origin(left: str, right: str) -> bool:
    try:
        left_parts = urlsplit(left)
        right_parts = urlsplit(right)
    except ValueError:
        return False
    return (
        left_parts.scheme.lower(),
        left_parts.hostname,
        left_parts.port,
    ) == (
        right_parts.scheme.lower(),
        right_parts.hostname,
        right_parts.port,
    )


def _mapping_sequence(value: object) -> list[dict[str, object]]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        return []
    return [dict(item) for item in value if isinstance(item, Mapping)]


__all__ = [
    "PROBE_NAME",
    "PROBE_PURPOSE",
    "TemplateFormContract",
    "probe_template_form_closure",
    "template_form_contract",
]
