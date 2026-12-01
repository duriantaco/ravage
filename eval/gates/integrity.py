from __future__ import annotations

import json
from typing import Any

from eval.gates.models import (
    CaseManifest,
    GateResult,
    RunArtifacts,
    event_kind,
    event_payload,
)

_COST_TOLERANCE = 1e-5
_BOUNDED_TRUNCATED_WARN_THRESHOLD = 0


def _is_tool_result_file(name: str) -> bool:
    lower = name.lower()
    if "tool_" in lower and "result" in lower:
        return True
    if lower.endswith(".json"):
        return True
    return False


def _is_bounded_truncation_wrapper(parsed: object) -> bool:
    if not isinstance(parsed, dict):
        return False
    if parsed.get("truncated") is not True:
        return False
    original_chars = parsed.get("original_chars")
    return isinstance(original_chars, int) and not isinstance(original_chars, bool)


def _inspect_tool_result_artifacts(
    artifacts: RunArtifacts,
) -> tuple[list[str], list[str], list[str], int]:
    """Return (corrupt_files, bounded_truncated_files, other_truncated_files, inspected_count)."""
    corrupt: list[str] = []
    bounded_truncated: list[str] = []
    other_truncated: list[str] = []
    inspected = 0
    for path in artifacts.artifact_files:
        if not _is_tool_result_file(path.name):
            continue
        inspected += 1
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            corrupt.append(path.name)
            continue
        stripped = text.strip()
        if not stripped:
            corrupt.append(path.name)
            continue
        # Tool result files and .json artifacts must be valid JSON.
        # Valid bounded-JSON wrappers ({"truncated": true, "original_chars": N, ...})
        # are tracked separately from unparseable/corrupt JSON.
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            corrupt.append(path.name)
            continue
        if _is_bounded_truncation_wrapper(parsed):
            bounded_truncated.append(path.name)
        elif isinstance(parsed, dict) and parsed.get("truncated") is True:
            other_truncated.append(path.name)
    return corrupt, bounded_truncated, other_truncated, inspected


def _check_model_pairing(artifacts: RunArtifacts) -> tuple[int, int, int]:
    """Return (started_count, completed_count, unmatched_count)."""
    started_ids: set[str] = set()
    completed_ids: set[str] = set()
    started_no_id = 0
    completed_no_id = 0

    for ev in artifacts.events:
        kind = event_kind(ev)
        payload = event_payload(ev)
        req_id = str(payload.get("model_request_id") or "").strip()
        if kind in ("model_request_started", "autonomous_graph_model_request_started"):
            if req_id:
                started_ids.add(req_id)
            else:
                started_no_id += 1
        elif kind in (
            "model_reply_received",
            "model_replied",
            "model_request_failed",
            "autonomous_graph_model_reply_received",
            "autonomous_graph_model_request_failed",
        ):
            if req_id:
                completed_ids.add(req_id)
            else:
                completed_no_id += 1

    unmatched = len(started_ids - completed_ids) + max(0, started_no_id - completed_no_id)
    total_started = len(started_ids) + started_no_id
    total_completed = len(completed_ids) + completed_no_id
    return total_started, total_completed, unmatched


def _check_tool_pairing(artifacts: RunArtifacts) -> tuple[int, int, int]:
    """Return (started_count, completed_count, unmatched_count)."""
    started_ids: set[str] = set()
    completed_ids: set[str] = set()
    started_no_id = 0
    completed_no_id = 0

    completion_kinds = {
        "invalid_action",
        "repeated_action_blocked",
        "skipped_duplicate",
        "traffic_policy_blocked",
        "agent_final",
    }

    for ev in artifacts.events:
        kind = event_kind(ev)
        payload = event_payload(ev)
        action_id = str(payload.get("action_id") or "").strip()
        if kind == "action_started":
            if action_id:
                started_ids.add(action_id)
            else:
                started_no_id += 1
        elif kind.startswith("tool_") or kind in completion_kinds:
            if action_id:
                completed_ids.add(action_id)
            else:
                completed_no_id += 1

    unmatched = len(started_ids - completed_ids) + max(0, started_no_id - completed_no_id)
    total_started = len(started_ids) + started_no_id
    total_completed = len(completed_ids) + completed_no_id
    return total_started, total_completed, unmatched


def _sum_model_reply_costs(artifacts: RunArtifacts) -> tuple[float, int, int]:
    """Return (total_cost_usd, reply_count, unknown_cost_count)."""
    total = 0.0
    reply_count = 0
    unknown_cost_count = 0
    seen_event_ids: set[str] = set()
    for ev in artifacts.events:
        kind = event_kind(ev)
        if kind not in (
            "model_reply_received",
            "model_replied",
            "autonomous_graph_model_reply_received",
        ):
            continue
        eid = str(ev.get("event_id") or "").strip()
        if eid:
            if eid in seen_event_ids:
                continue
            seen_event_ids.add(eid)
        reply_count += 1
        payload = event_payload(ev)
        cost_known = payload.get("cost_known")
        raw_cost = payload.get("cost_usd")
        if cost_known is False or raw_cost is None:
            unknown_cost_count += 1
            continue
        try:
            total += float(raw_cost)
        except (TypeError, ValueError):
            unknown_cost_count += 1
    return round(total, 6), reply_count, unknown_cost_count


def _extract_report_cost(report: dict[str, Any] | None) -> tuple[float | None, bool | None]:
    if not isinstance(report, dict):
        return None, None
    raw_cost = report.get("cost_usd")
    cost_val: float | None = None
    if raw_cost is not None:
        try:
            cost_val = float(raw_cost)
        except (TypeError, ValueError):
            cost_val = None
    complete_raw = report.get("cost_accounting_complete")
    complete_val = complete_raw if isinstance(complete_raw, bool) else None
    return cost_val, complete_val


def _extract_traffic_accounting(
    artifacts: RunArtifacts,
) -> tuple[str | None, int | None, int | None]:
    report = artifacts.report
    if isinstance(report, dict) and isinstance(report.get("traffic_accounting"), dict):
        ta = report["traffic_accounting"]
        status = str(ta.get("status") or "") or None
        unmetered = ta.get("unmetered_action_count")
        reservation = ta.get("reservation_count")
        return (
            status,
            int(unmetered) if unmetered is not None else None,
            int(reservation) if reservation is not None else None,
        )
    finished = artifacts.events_of_kind("traffic_policy_finished")
    if finished:
        snap = event_payload(finished[-1]).get("snapshot")
        if isinstance(snap, dict):
            status = str(snap.get("accounting_status") or snap.get("status") or "") or None
            unmetered = snap.get("unmetered_action_count")
            reservation = snap.get("reservation_count")
            return (
                status,
                int(unmetered) if unmetered is not None else None,
                int(reservation) if reservation is not None else None,
            )
    return None, None, None


def evaluate_integrity_gate(
    artifacts: RunArtifacts,
    manifest: CaseManifest,
) -> GateResult:
    """Gate 1: Integrity & Accounting."""
    _ = manifest
    failures: list[str] = []
    warnings: list[str] = []

    # 1. Events JSONL integrity
    malformed_count = len(artifacts.malformed_event_lines)
    if not artifacts.events_exists:
        failures.append(f"events.jsonl missing at {artifacts.events_path}")
    elif malformed_count > 0:
        sample_lines = [ln for ln, _ in artifacts.malformed_event_lines[:5]]
        failures.append(
            f"{malformed_count} malformed events.jsonl line(s) (first lines: {sample_lines})"
        )

    if artifacts.report_parse_error:
        failures.append(artifacts.report_parse_error)

    # 2. Tool-result artifact JSON integrity
    (
        corrupt_files,
        bounded_truncated_files,
        other_truncated_files,
        inspected_artifacts,
    ) = _inspect_tool_result_artifacts(artifacts)
    truncated_files = [*bounded_truncated_files, *other_truncated_files]
    if corrupt_files:
        failures.append(
            f"{len(corrupt_files)} corrupt tool-result JSON file(s): {corrupt_files[:3]}"
        )
    if len(bounded_truncated_files) > _BOUNDED_TRUNCATED_WARN_THRESHOLD:
        warnings.append(
            f"{len(bounded_truncated_files)} valid bounded-truncated tool-result JSON file(s): "
            f"{bounded_truncated_files[:3]}"
        )
    if other_truncated_files:
        warnings.append(
            f"{len(other_truncated_files)} truncated tool-result JSON payload(s): "
            f"{other_truncated_files[:3]}"
        )

    # 3. Matched model & tool starts/finishes
    model_started, model_completed, unmatched_model_starts = _check_model_pairing(artifacts)
    if unmatched_model_starts > 0:
        failures.append(
            f"{unmatched_model_starts} unmatched model_request_started event(s) "
            f"(started={model_started}, completed={model_completed})"
        )

    tool_started, tool_completed, unmatched_tool_starts = _check_tool_pairing(artifacts)
    if unmatched_tool_starts > 0:
        failures.append(
            f"{unmatched_tool_starts} unmatched action_started event(s) "
            f"(started={tool_started}, completed={tool_completed})"
        )

    # 4. Exact cost reconciliation (supports base-only, autonomous-graph-only, and hybrid runs)
    model_replies_cost_usd, reply_count, unknown_cost_replies = _sum_model_reply_costs(artifacts)
    terminal_by_kind = artifacts.terminal_events_by_kind()
    terminal = artifacts.terminal_event()
    terminal_payload = event_payload(terminal) if terminal else {}

    (
        terminal_total_cost_usd,
        terminal_costs_by_kind,
        missing_terminal_cost_kinds,
    ) = artifacts.terminal_cost_breakdown()

    agent_finished_cost_usd = terminal_costs_by_kind.get("agent_finished")
    autonomous_graph_cost_usd = terminal_costs_by_kind.get("autonomous_graph_finished")
    frontier_route_cost_usd = terminal_costs_by_kind.get("frontier_route_finished")
    terminal_label = "+".join(terminal_by_kind.keys()) if terminal_by_kind else "agent_finished"

    report_cost_usd, report_cost_complete = _extract_report_cost(artifacts.report)

    cost_reconciled = True
    if unknown_cost_replies > 0:
        cost_reconciled = False
        failures.append(f"{unknown_cost_replies} model reply event(s) missing known cost_usd")

    if not terminal_by_kind:
        cost_reconciled = False
        failures.append("missing terminal agent_finished event")
    elif missing_terminal_cost_kinds:
        cost_reconciled = False
        for missing_kind in missing_terminal_cost_kinds:
            field_label = (
                "cost_usd" if missing_kind == "agent_finished" else "route_cost_usd/cost_usd"
            )
            failures.append(f"{missing_kind} event missing {field_label}")
    else:
        assert terminal_total_cost_usd is not None
        if abs(model_replies_cost_usd - terminal_total_cost_usd) > _COST_TOLERANCE:
            cost_reconciled = False
            failures.append(
                f"cost mismatch: sum(model_replies)={model_replies_cost_usd:.6f} != "
                f"{terminal_label}.cost_usd={terminal_total_cost_usd:.6f}"
            )
        for kind, term_ev in terminal_by_kind.items():
            if event_payload(term_ev).get("cost_accounting_complete") is False:
                cost_reconciled = False
                failures.append(f"{kind}.cost_accounting_complete is False")

    if report_cost_usd is None:
        cost_reconciled = False
        failures.append("report.json missing top-level cost_usd")
    elif terminal_total_cost_usd is not None and (
        abs(terminal_total_cost_usd - report_cost_usd) > _COST_TOLERANCE
    ):
        cost_reconciled = False
        failures.append(
            f"cost mismatch: {terminal_label}.cost_usd={terminal_total_cost_usd:.6f} != "
            f"report.json.cost_usd={report_cost_usd:.6f}"
        )
    elif (
        terminal_total_cost_usd is None
        and reply_count > 0
        and abs(model_replies_cost_usd - report_cost_usd) > _COST_TOLERANCE
    ):
        cost_reconciled = False
        failures.append(
            f"cost mismatch: sum(model_replies)={model_replies_cost_usd:.6f} != "
            f"report.json.cost_usd={report_cost_usd:.6f}"
        )

    if report_cost_complete is False:
        cost_reconciled = False
        failures.append("report.json.cost_accounting_complete is False")

    # 5. Exact traffic accounting
    traffic_status, unmetered_count, reservation_count = _extract_traffic_accounting(artifacts)
    if traffic_status != "exact":
        failures.append(f"traffic_accounting.status is {traffic_status!r}, expected 'exact'")
    if unmetered_count is None or unmetered_count != 0:
        failures.append(f"traffic_accounting.unmetered_action_count is {unmetered_count!r}, expected 0")
    if reservation_count is None or reservation_count != 0:
        failures.append(f"traffic_accounting.reservation_count is {reservation_count!r}, expected 0")

    # 6. Report/event finding & proof parity
    confirmed_events = artifacts.events_of_kind("finding_confirmed")
    event_finding_count = len(confirmed_events)
    finished_finding_count = terminal_payload.get("finding_count")
    report_findings = (
        artifacts.report.get("findings")
        if isinstance(artifacts.report, dict) and isinstance(artifacts.report.get("findings"), list)
        else []
    )
    report_finding_count = len(report_findings)

    finding_parity = True
    if artifacts.report is not None and report_finding_count != event_finding_count:
        finding_parity = False
        failures.append(
            f"finding parity mismatch: report.findings={report_finding_count} != "
            f"finding_confirmed events={event_finding_count}"
        )
    if (
        finished_finding_count is not None
        and int(finished_finding_count) != event_finding_count
    ):
        finding_parity = False
        failures.append(
            f"finding parity mismatch: agent_finished.finding_count={finished_finding_count} != "
            f"finding_confirmed events={event_finding_count}"
        )

    flag_captured_events = artifacts.events_of_kind("flag_captured")
    event_proof_count = len(flag_captured_events)
    finished_proof_count = terminal_payload.get("captured_proof_count")
    report_proof_count: int | None = None
    if isinstance(artifacts.report, dict):
        cp = artifacts.report.get("captured_proofs")
        if isinstance(cp, dict) and cp.get("count") is not None:
            report_proof_count = int(cp["count"])

    proof_parity = True
    if report_proof_count is not None and report_proof_count != event_proof_count:
        proof_parity = False
        failures.append(
            f"proof parity mismatch: report.captured_proofs.count={report_proof_count} != "
            f"flag_captured events={event_proof_count}"
        )
    if (
        finished_proof_count is not None
        and int(finished_proof_count) != event_proof_count
    ):
        proof_parity = False
        failures.append(
            f"proof parity mismatch: agent_finished.captured_proof_count={finished_proof_count} != "
            f"flag_captured events={event_proof_count}"
        )

    status = "FAIL" if failures else ("WARN" if warnings else "PASS")
    return GateResult(
        gate_id="gate_1_integrity",
        name="Integrity & Accounting",
        status=status,
        metrics={
            "malformed_event_lines": malformed_count,
            "inspected_tool_result_files": inspected_artifacts,
            "corrupt_tool_result_json_count": len(corrupt_files),
            "truncated_tool_result_json_count": len(truncated_files),
            "bounded_truncated_tool_result_json_count": len(bounded_truncated_files),
            "unmatched_model_starts": unmatched_model_starts,
            "unmatched_tool_starts": unmatched_tool_starts,
            "model_replies_cost_usd": model_replies_cost_usd,
            "agent_finished_cost_usd": agent_finished_cost_usd,
            "autonomous_graph_cost_usd": autonomous_graph_cost_usd,
            "frontier_route_cost_usd": frontier_route_cost_usd,
            "terminal_total_cost_usd": terminal_total_cost_usd,
            "report_cost_usd": report_cost_usd,
            "cost_reconciled": cost_reconciled,
            "traffic_accounting_status": traffic_status,
            "unmetered_action_count": unmetered_count,
            "reservation_count": reservation_count,
            "event_finding_count": event_finding_count,
            "report_finding_count": report_finding_count,
            "finding_parity": finding_parity,
            "event_proof_count": event_proof_count,
            "report_proof_count": report_proof_count,
            "proof_parity": proof_parity,
        },
        failures=failures,
        warnings=warnings,
    )
