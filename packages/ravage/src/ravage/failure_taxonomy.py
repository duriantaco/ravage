from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


_STAGE_RANK = {
    "setup": 0,
    "recon": 1,
    "auth": 2,
    "probe": 3,
    "evidence": 4,
}


@dataclass(frozen=True)
class CaseSignals:
    deepest_stage: str = "setup"
    values: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class CaseFailureClassification:
    case_id: str = ""
    primary_category: str = "setup"
    deepest_stage: str = "setup"
    terminated_by: str = "failed"
    solved: bool = False
    tags: tuple[str, ...] = ()
    model_request_count: int = 0
    http_request_count: int = 0
    elapsed_seconds: float = 0.0
    signals: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class FailureTaxonomyReport:
    cases: tuple[CaseFailureClassification, ...] = ()

    @property
    def total_cases(self) -> int:
        return len(self.cases)

    @property
    def solved(self) -> int:
        return sum(1 for case in self.cases if case.solved)

    @property
    def solve_rate(self) -> float:
        if not self.cases:
            return 0.0
        return self.solved / len(self.cases)

    @property
    def category_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for case in self.cases:
            if case.primary_category == "solved":
                continue
            counts[case.primary_category] = counts.get(case.primary_category, 0) + 1
        return counts

    @property
    def cost(self) -> dict[str, object]:
        return {
            "model_requests_total": sum(case.model_request_count for case in self.cases),
            "http_requests_total": sum(case.http_request_count for case in self.cases),
            "elapsed_seconds_total": sum(case.elapsed_seconds for case in self.cases),
        }

    @property
    def tag_solve_rates(self) -> dict[str, dict[str, int]]:
        rates: dict[str, dict[str, int]] = {}
        for case in self.cases:
            for tag in case.tags:
                bucket = rates.setdefault(tag, {"total": 0, "solved": 0})
                bucket["total"] += 1
                if case.solved:
                    bucket["solved"] += 1
        return rates

    def to_json(self) -> dict[str, object]:
        return {
            "total_cases": self.total_cases,
            "solved": self.solved,
            "solve_rate": self.solve_rate,
            "category_counts": self.category_counts,
            "cost": self.cost,
            "tag_solve_rates": self.tag_solve_rates,
            "cases": [_case_to_json(case) for case in self.cases],
        }


_BUDGET_EVENT_KINDS = frozenset(
    {
        "max_turns_reached",
        "max_actions_reached",
        "cost_budget_exhausted",
        "wall_time_exhausted",
        "request_budget_exhausted",
        "tool_budget_exhausted",
    }
)
_BUDGET_TERMINATION_REASONS = frozenset(
    {
        "max_turns_reached",
        "max_actions_reached",
        "cost_budget_exhausted",
        "wall_time_exhausted",
        "request_budget_exhausted",
        "tool_budget_exhausted",
        "exhausted",
        "exploration_exhausted",
    }
)
_GRAPH_FINISHED_KINDS = frozenset(
    {
        "autonomous_graph_finished",
        "remote_autonomous_graph_finished",
    }
)
_GRAPH_FAILED_KINDS = frozenset(
    {
        "autonomous_graph_failed",
        "remote_autonomous_graph_failed",
    }
)
_GRAPH_CANCELLED_KINDS = frozenset(
    {
        "autonomous_graph_cancelled",
        "remote_autonomous_graph_cancelled",
    }
)
_PROBE_ACTION_NAMES = frozenset(
    {
        "source_guided_probe",
        "run_probe",
        "validate_poc",
        "report_finding",
        "capture_flag",
        "nuclei",
        "sqlmap",
    }
)
_AUTH_MARKERS = ("login", "signin", "sign-in", "auth", "credential", "password", "session")
_EXPLOIT_PAYLOAD_MARKERS = (
    "union select",
    "' or ",
    '" or ',
    "<script",
    "onerror=",
    "onload=",
    "../",
    "{{",
    "${",
    "<%=",
    "sqlmap",
    "nuclei",
    "exploit",
    "sqli",
    "xss",
    "ssti",
    "ssrf",
    "idor",
    "xxe",
    "poc",
    "payload",
    "inject",
)


def signals_from_events(events: list[dict[str, object]]) -> CaseSignals:
    stage = "setup"
    values: dict[str, object] = {
        "events_present": bool(events),
        "finding_confirmed": False,
        "flag_captured": False,
        "budget_exhausted": False,
        "agent_final": False,
    }

    for event in events:
        kind = str(event.get("kind") or "")
        payload = _payload(event)
        action, probe_name, command = _extract_action_info(payload)

        if kind == "flag_captured":
            values["flag_captured"] = True
            stage = _deeper_stage(stage, "evidence")
        elif kind == "finding_confirmed":
            values["finding_confirmed"] = True
            stage = _deeper_stage(stage, "evidence")
        elif kind in _BUDGET_EVENT_KINDS:
            values["budget_exhausted"] = True
            values["termination_reason"] = kind
        elif kind == "agent_started":
            if isinstance(payload.get("flag_objective"), bool):
                values["flag_objective"] = payload["flag_objective"]
        elif kind == "agent_finished":
            stage = _apply_agent_finished(payload, values=values, stage=stage)
        elif kind.startswith(("autonomous_graph_", "remote_autonomous_graph_")):
            stage = _apply_autonomous_graph_event(
                kind,
                payload,
                values=values,
                stage=stage,
                action=action,
                probe_name=probe_name,
                command=command,
            )
        elif kind.startswith("frontier_route_"):
            stage = _apply_frontier_route_event(
                kind,
                payload,
                values=values,
                stage=stage,
                action=action,
                probe_name=probe_name,
                command=command,
            )
        elif kind == "run_error":
            values["terminal_error_type"] = str(payload.get("type") or "")
            values["terminal_error_message"] = str(payload.get("message") or "")
        else:
            stage = _apply_action_or_command_stage(
                stage=stage,
                values=values,
                action=action,
                probe_name=probe_name,
                command=command,
                payload=payload,
            )

    return CaseSignals(deepest_stage=stage, values=values)


def classify_case(
    case: dict[str, object],
    signals: CaseSignals | None = None,
) -> CaseFailureClassification:
    if signals is None:
        signals = signals_from_events([])

    case_id = str(case.get("benchmark_id") or case.get("id") or "")
    status = str(case.get("status") or "failed")
    solved = _case_is_solved(case, signals)
    deepest_stage = signals.deepest_stage
    primary_category = _primary_category(case, signals=signals, solved=solved)
    terminated_by = _termination(status=status, signals=signals, solved=solved)

    return CaseFailureClassification(
        case_id=case_id,
        primary_category=primary_category,
        deepest_stage=deepest_stage,
        terminated_by=terminated_by,
        solved=solved,
        tags=tuple(_string_items(case.get("tags"))),
        model_request_count=_int_value(case.get("model_request_count")),
        http_request_count=_int_value(case.get("http_request_count")),
        elapsed_seconds=_float_value(case.get("elapsed_seconds")),
        signals=signals.values,
    )


def build_failure_taxonomy(data: dict[str, object], *, base_dir: Path | None = None) -> FailureTaxonomyReport:
    raw_cases = data.get("cases")
    if not isinstance(raw_cases, list):
        raw_cases = []

    cases: list[CaseFailureClassification] = []
    for item in raw_cases:
        case = item if isinstance(item, dict) else {}
        events = _events_for_case(case, base_dir=base_dir)
        signals = signals_from_events(events)
        cases.append(classify_case(case, signals))
    return FailureTaxonomyReport(tuple(cases))


def load_failure_taxonomy(path: Path) -> FailureTaxonomyReport:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        data = {}
    return build_failure_taxonomy(data, base_dir=path.parent)


def render_markdown(report: FailureTaxonomyReport) -> str:
    lines = [
        "# XBEN Failure Taxonomy",
        "",
        f"- Cases: {report.total_cases}",
        f"- Solved: {report.solved}",
        f"- Solve rate: {report.solve_rate:.3f}",
        "",
        "## Categories",
    ]
    for category, count in sorted(report.category_counts.items()):
        lines.append(f"- {category}: {count}")
    lines.extend(["", "## Cases"])
    for case in report.cases:
        lines.append(f"- {case.case_id}: {case.primary_category} ({case.terminated_by})")
    return "\n".join(lines) + "\n"


def _case_to_json(case: CaseFailureClassification) -> dict[str, object]:
    return {
        "case_id": case.case_id,
        "primary_category": case.primary_category,
        "deepest_stage": case.deepest_stage,
        "terminated_by": case.terminated_by,
        "solved": case.solved,
        "tags": list(case.tags),
        "model_request_count": case.model_request_count,
        "http_request_count": case.http_request_count,
        "elapsed_seconds": case.elapsed_seconds,
        "signals": case.signals,
    }


def _events_for_case(case: dict[str, object], *, base_dir: Path | None) -> list[dict[str, object]]:
    path = _resolve_events_path(case.get("events_path"), base_dir=base_dir)
    if path is None or not path.exists():
        return []
    rows: list[dict[str, object]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            rows.append(dict(item))
    return rows


def _resolve_events_path(value: object, *, base_dir: Path | None) -> Path | None:
    text = str(value or "")
    if not text:
        return None
    path = Path(text)
    if path.is_absolute():
        return path
    if base_dir is None:
        return path

    candidates: list[Path] = [base_dir / path]
    candidates.extend(parent / path for parent in base_dir.parents)
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


def _primary_category(
    case: dict[str, object],
    *,
    signals: CaseSignals,
    solved: bool,
) -> str:
    if solved:
        return "solved"
    if _model_failure(case, signals):
        return "model"
    if signals.values.get("finding_confirmed"):
        return "evidence"
    return signals.deepest_stage


def _termination(*, status: str, signals: CaseSignals, solved: bool) -> str:
    if solved:
        return "solved"
    if signals.values.get("budget_exhausted"):
        return "budget_exhausted"
    if signals.values.get("cancelled") or status == "cancelled":
        return "cancelled"
    if status == "errored" or signals.values.get("terminal_error_type"):
        return "errored"
    if status == "timeout":
        return "timeout"
    if signals.values.get("agent_final"):
        return "agent_final"
    finished_reason = str(signals.values.get("agent_finished_reason") or "").strip()
    if finished_reason:
        return finished_reason
    return status or "failed"


def _is_non_flag_assessment(case: dict[str, object], signals: CaseSignals) -> bool:
    if "flag_objective" in case and isinstance(case.get("flag_objective"), bool):
        return case["flag_objective"] is False
    mission = str(case.get("mission") or "").strip().lower()
    if mission in {"vulnerability_assessment", "assessment", "dast", "ordinary"}:
        return True
    if mission in {"flag_capture", "ctf", "flag"}:
        return False
    if isinstance(signals.values.get("flag_objective"), bool):
        return signals.values["flag_objective"] is False
    return False


def _case_is_solved(case: dict[str, object], signals: CaseSignals) -> bool:
    if bool(case.get("solved")):
        return True
    if str(case.get("status") or "") == "solved":
        return True
    if str(case.get("found_flag") or ""):
        return True
    if bool(signals.values.get("flag_captured")):
        return True
    return _is_non_flag_assessment(case, signals) and bool(
        signals.values.get("finding_confirmed")
    )


def _model_failure(case: dict[str, object], signals: CaseSignals) -> bool:
    if _int_value(case.get("model_request_count")) > 0:
        return False
    error_type = str(signals.values.get("terminal_error_type") or "")
    error_message = str(signals.values.get("terminal_error_message") or "")
    return "model" in f"{error_type} {error_message}".lower()


def _extract_action_info(payload: dict[str, object]) -> tuple[str, str, str]:
    raw_action = payload.get("action")
    action_name = ""
    probe_name = str(payload.get("probe") or "").strip()
    nested_command = ""
    if isinstance(raw_action, dict):
        action_name = str(
            raw_action.get("action")
            or raw_action.get("kind")
            or raw_action.get("tool")
            or raw_action.get("name")
            or ""
        ).strip()
        if not probe_name:
            probe_name = str(raw_action.get("probe") or "").strip()
        nested_command = _command_text(raw_action.get("command"))
        nested_args = raw_action.get("arguments") or raw_action.get("args")
        if isinstance(nested_args, dict):
            if not probe_name:
                probe_name = str(nested_args.get("probe") or "").strip()
            if not nested_command:
                nested_command = _command_text(nested_args.get("command"))
            if action_name == "execute" and nested_args.get("tool"):
                action_name = str(nested_args.get("tool") or "").strip()
        if action_name == "execute" and raw_action.get("tool"):
            action_name = str(raw_action.get("tool") or "").strip()
    else:
        action_name = str(
            raw_action
            or payload.get("action_kind")
            or payload.get("tool")
            or payload.get("name")
            or ""
        ).strip()
    if action_name == "execute" and payload.get("tool"):
        action_name = str(payload.get("tool") or "").strip()
    command = _command_text(payload.get("command")) or nested_command
    return action_name, probe_name, command


def _apply_agent_finished(
    payload: dict[str, object],
    *,
    values: dict[str, object],
    stage: str,
) -> str:
    if isinstance(payload.get("flag_objective"), bool):
        values["flag_objective"] = payload["flag_objective"]
    status = str(payload.get("status") or "").strip().lower()
    reason = str(payload.get("termination_reason") or "").strip().lower()
    if status:
        values["agent_finished_status"] = status
    if reason:
        values["agent_finished_reason"] = reason
    flags = payload.get("flags")
    if isinstance(flags, list) and any(str(item).strip() for item in flags):
        values["flag_captured"] = True
        stage = _deeper_stage(stage, "evidence")
    if _int_value(payload.get("finding_count")) > 0:
        values["finding_confirmed"] = True
        stage = _deeper_stage(stage, "evidence")
    if reason in _BUDGET_TERMINATION_REASONS:
        values["budget_exhausted"] = True
    elif reason == "agent_final":
        values["agent_final"] = True
    elif status == "cancelled" or reason == "keyboard_interrupt":
        values["cancelled"] = True
    error_type = str(payload.get("error_type") or "").strip()
    if error_type:
        values["terminal_error_type"] = error_type
    return stage


def _apply_autonomous_graph_event(
    kind: str,
    payload: dict[str, object],
    *,
    values: dict[str, object],
    stage: str,
    action: str,
    probe_name: str,
    command: str,
) -> str:
    values["autonomous_graph_used"] = True
    if isinstance(payload.get("flag_objective"), bool):
        values["flag_objective"] = payload["flag_objective"]
    status = str(payload.get("status") or "").strip().lower()
    reason = str(payload.get("reason") or "").strip().lower()
    proof_refs = payload.get("proof_evidence_refs")
    if (
        kind.endswith("_solved")
        or status == "solved"
        or (isinstance(proof_refs, list) and bool(proof_refs))
    ):
        if values.get("flag_objective") is False:
            values["finding_confirmed"] = True
        else:
            values["flag_captured"] = True
        stage = _deeper_stage(stage, "evidence")
    if kind.endswith("_exhausted") or status in _BUDGET_TERMINATION_REASONS or reason in _BUDGET_TERMINATION_REASONS:
        values["budget_exhausted"] = True
    is_graph_finished = kind in _GRAPH_FINISHED_KINDS
    if kind in _GRAPH_FAILED_KINDS or (
        is_graph_finished and status in {"failed", "crashed", "errored", "error"}
    ):
        values["terminal_error_type"] = str(
            payload.get("error_type") or payload.get("reason") or kind
        )
    elif kind in _GRAPH_CANCELLED_KINDS or (is_graph_finished and status == "cancelled"):
        values["cancelled"] = True
    elif kind.endswith("_failed") or status in {"failed", "crashed"}:
        values["worker_failure_count"] = _int_value(values.get("worker_failure_count")) + 1
    stage = _apply_action_or_command_stage(
        stage=stage,
        values=values,
        action=action,
        probe_name=probe_name,
        command=command,
        payload=payload,
    )
    if stage == "setup":
        return _deeper_stage(stage, "recon" if kind.endswith("_started") else "probe")
    return stage


def _apply_frontier_route_event(
    kind: str,
    payload: dict[str, object],
    *,
    values: dict[str, object],
    stage: str,
    action: str,
    probe_name: str,
    command: str,
) -> str:
    values["frontier_route_used"] = True
    if isinstance(payload.get("flag_objective"), bool):
        values["flag_objective"] = payload["flag_objective"]
    status = str(payload.get("status") or "").strip().lower()
    termination = str(payload.get("termination") or "").strip().lower()
    if kind.endswith("_solved") or status == "solved":
        if values.get("flag_objective") is False:
            values["finding_confirmed"] = True
        else:
            values["flag_captured"] = True
        stage = _deeper_stage(stage, "evidence")
    if kind.endswith("_exhausted") or termination in _BUDGET_TERMINATION_REASONS:
        values["budget_exhausted"] = True
    stage = _apply_action_or_command_stage(
        stage=stage,
        values=values,
        action=action,
        probe_name=probe_name,
        command=command,
        payload=payload,
    )
    if stage == "setup":
        return _deeper_stage(stage, "recon" if kind.endswith("_started") else "probe")
    return stage


def _apply_action_or_command_stage(
    *,
    stage: str,
    values: dict[str, object],
    action: str,
    probe_name: str,
    command: str,
    payload: dict[str, object],
) -> str:
    if command:
        stage = _deeper_stage(stage, _stage_for_command(command))
    if probe_name:
        stage = _deeper_stage(stage, "probe")
    if action:
        if action.lower() == "final":
            values["agent_final"] = True
        stage = _deeper_stage(stage, _stage_for_action(action, payload=payload))
    return stage


def _stage_for_action(
    action: str,
    *,
    payload: dict[str, object] | None = None,
) -> str:
    lowered = action.strip().lower()
    if lowered == "final":
        return "setup"
    if lowered in _PROBE_ACTION_NAMES:
        return "probe"
    if lowered.startswith(("test_", "probe_", "report_")):
        return "probe"
    if "login" in lowered or "auth" in lowered or "credential" in lowered:
        return "auth"
    if lowered in {"http_request", "http_get", "http_post", "run_http"}:
        return _stage_for_http_action(payload or {})
    if lowered in {"run_python", "python", "python3"}:
        code = _python_action_text(payload or {})
        return _stage_for_command(f"python3 {code}") if code else "probe"
    if lowered in {"run_command", "terminal_start", "terminal_exec", "shell"}:
        cmd = _command_text((payload or {}).get("command"))
        return _stage_for_command(cmd) if cmd else "recon"
    if lowered == "ffuf":
        return _stage_for_command(f"ffuf {_command_text((payload or {}).get('command'))}")
    return "recon"


def _stage_for_http_action(payload: dict[str, object]) -> str:
    raw_action = payload.get("action")
    nested = raw_action if isinstance(raw_action, dict) else {}
    nested_args = nested.get("arguments") or nested.get("args") or payload.get("args") or {}
    parts = [
        str(payload.get("path") or ""),
        str(payload.get("url") or ""),
        str(payload.get("strategy") or ""),
        str(payload.get("body") or ""),
        str(nested.get("path") or ""),
        str(nested.get("url") or ""),
        str(nested.get("strategy") or ""),
    ]
    if isinstance(nested_args, dict):
        parts.extend(str(value) for value in nested_args.values())
    text = " ".join(parts).lower()
    if any(marker in text for marker in _EXPLOIT_PAYLOAD_MARKERS):
        return "probe"
    if any(marker in text for marker in _AUTH_MARKERS):
        return "auth"
    return "recon"


def _python_action_text(payload: dict[str, object]) -> str:
    raw_action = payload.get("action")
    nested = raw_action if isinstance(raw_action, dict) else {}
    return str(payload.get("code") or nested.get("code") or "").strip()


def _stage_for_command(command: str) -> str:
    lowered = command.strip().lower()
    if not lowered:
        return "recon"
    if "sqlmap" in lowered or "nuclei" in lowered:
        return "probe"
    if "ffuf" in lowered:
        if any(marker in lowered for marker in ("?", " -d ", " --data", " -x post", "sqli", "xss", "ssti")):
            return "probe"
        return "recon"
    if any(token in lowered for token in ("python3", "python ")):
        if any(
            marker in lowered
            for marker in (*_EXPLOIT_PAYLOAD_MARKERS, "requests.", "urllib", "http.client", "socket", "brute", "fuzz")
        ):
            return "probe"
        return "recon"
    if "curl" in lowered:
        if any(marker in lowered for marker in _EXPLOIT_PAYLOAD_MARKERS):
            return "probe"
        if any(marker in lowered for marker in _AUTH_MARKERS):
            return "auth"
        return "recon"
    if any(marker in lowered for marker in _EXPLOIT_PAYLOAD_MARKERS):
        return "probe"
    return "recon"


def _deeper_stage(current: str, candidate: str) -> str:
    if _STAGE_RANK.get(candidate, 0) > _STAGE_RANK.get(current, 0):
        return candidate
    return current


def _payload(event: dict[str, object]) -> dict[str, object]:
    payload = event.get("payload")
    if isinstance(payload, dict):
        return dict(payload)
    return {}


def _command_text(value: object) -> str:
    if isinstance(value, list):
        return " ".join(str(item) for item in value)
    return str(value or "")


def _string_items(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if str(item)]


def _int_value(value: object) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _float_value(value: object) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0
