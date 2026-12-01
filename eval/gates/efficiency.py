from __future__ import annotations

from typing import Any

from eval.gates.models import (
    CaseManifest,
    GateResult,
    RunArtifacts,
    event_kind,
    event_payload,
    parse_iso_timestamp,
)

_WASTED_CLASSIFICATIONS = {
    "blocked",
    "same_as_before",
    "skipped_duplicate",
    "invalid",
    "error",
    "timeout",
    "no_change",
    "duplicate",
    "rejected",
    "exhausted",
}


def _resolve_cost_usd(artifacts: RunArtifacts) -> float | None:
    if isinstance(artifacts.report, dict) and artifacts.report.get("cost_usd") is not None:
        try:
            return round(float(artifacts.report["cost_usd"]), 6)
        except (TypeError, ValueError):
            pass

    terminal = artifacts.terminal_event()
    if terminal is not None:
        raw = event_payload(terminal).get("cost_usd")
        if raw is not None:
            try:
                return round(float(raw), 6)
            except (TypeError, ValueError):
                pass

    reply_costs = []
    for ev in artifacts.events:
        if event_kind(ev) in (
            "model_reply_received",
            "model_replied",
            "autonomous_graph_model_reply_received",
        ):
            raw = event_payload(ev).get("cost_usd")
            if raw is not None:
                try:
                    reply_costs.append(float(raw))
                except (TypeError, ValueError):
                    pass
    if reply_costs:
        return round(sum(reply_costs), 6)
    return None


def _resolve_physical_requests(artifacts: RunArtifacts) -> int:
    if isinstance(artifacts.report, dict) and isinstance(
        artifacts.report.get("traffic_accounting"), dict
    ):
        raw = artifacts.report["traffic_accounting"].get("physical_request_count")
        if raw is not None:
            try:
                return int(raw)
            except (TypeError, ValueError):
                pass

    finished = artifacts.events_of_kind("traffic_policy_finished")
    if finished:
        snap = event_payload(finished[-1]).get("snapshot")
        if isinstance(snap, dict) and snap.get("physical_request_count") is not None:
            try:
                return int(snap["physical_request_count"])
            except (TypeError, ValueError):
                pass

    # Fallback: count direct HTTP exchange events + recon requests
    count = 0
    for ev in artifacts.events:
        kind = event_kind(ev)
        if kind in ("probe_http_exchange", "http_step", "tool_http_request"):
            count += 1
        elif kind == "recon_completed":
            count += int(event_payload(ev).get("http_request_count") or 0)
    return count


def _resolve_confirmed_vuln_count(artifacts: RunArtifacts) -> int:
    if isinstance(artifacts.report, dict) and isinstance(artifacts.report.get("findings"), list):
        return sum(
            1
            for f in artifacts.report["findings"]
            if isinstance(f, dict)
            and str(f.get("status") or "confirmed").lower() in ("confirmed", "verified", "")
        )
    return len(artifacts.events_of_kind("finding_confirmed"))


def _compute_wasted_turns(artifacts: RunArtifacts) -> tuple[int, int]:
    """Return (wasted_turns, total_turns)."""
    attempts = artifacts.events_of_kind("agent_attempt_recorded")
    if attempts:
        seen_fps: set[str] = set()
        wasted = 0
        for ev in attempts:
            p = event_payload(ev)
            outcome = p.get("outcome") if isinstance(p.get("outcome"), dict) else {}
            classification = str(outcome.get("classification") or "").lower()
            ok = outcome.get("ok")
            repeat_count = int(outcome.get("repeat_count") or 1)
            fp = str(p.get("exact_selected_fingerprint") or "").strip()
            is_dup = bool(fp and fp in seen_fps)
            if fp:
                seen_fps.add(fp)

            if (
                classification in _WASTED_CLASSIFICATIONS
                or ok is False
                or repeat_count > 1
                or is_dup
            ):
                wasted += 1
        return wasted, len(attempts)

    # Fallback: tool_* + invalid_action events
    tool_events = [
        ev
        for ev in artifacts.events
        if event_kind(ev).startswith("tool_") or event_kind(ev) == "invalid_action"
    ]
    if not tool_events:
        return 0, 0
    wasted = 0
    for ev in tool_events:
        kind = event_kind(ev)
        p = event_payload(ev)
        if kind == "invalid_action" or p.get("ok") is False or int(p.get("repeat_count") or 1) > 1:
            wasted += 1
    return wasted, len(tool_events)


def _compute_timings(artifacts: RunArtifacts) -> tuple[float | None, float | None]:
    """Return (time_to_first_confirmed_vuln_s, elapsed_seconds)."""
    start_ts = None
    for ev in artifacts.events:
        kind = event_kind(ev)
        if kind in ("agent_started", "autonomous_graph_started", "frontier_route_started"):
            start_ts = parse_iso_timestamp(ev.get("timestamp"))
            if start_ts is not None:
                break
    if start_ts is None and artifacts.events:
        for ev in artifacts.events:
            start_ts = parse_iso_timestamp(ev.get("timestamp"))
            if start_ts is not None:
                break

    first_finding_ts = None
    for ev in artifacts.events_of_kind("finding_confirmed"):
        ts = parse_iso_timestamp(ev.get("timestamp"))
        if ts is not None:
            first_finding_ts = ts
            break

    ttfv: float | None = None
    if start_ts is not None and first_finding_ts is not None:
        ttfv = round(max(0.0, (first_finding_ts - start_ts).total_seconds()), 3)

    elapsed: float | None = None
    if isinstance(artifacts.report, dict) and artifacts.report.get("elapsed_seconds") is not None:
        try:
            elapsed = round(float(artifacts.report["elapsed_seconds"]), 3)
        except (TypeError, ValueError):
            elapsed = None
    if elapsed is None and start_ts is not None:
        end_ts = None
        terminal = artifacts.terminal_event()
        if terminal is not None:
            end_ts = parse_iso_timestamp(terminal.get("timestamp"))
        if end_ts is None:
            for ev in reversed(artifacts.events):
                end_ts = parse_iso_timestamp(ev.get("timestamp"))
                if end_ts is not None:
                    break
        if end_ts is not None:
            elapsed = round(max(0.0, (end_ts - start_ts).total_seconds()), 3)

    return ttfv, elapsed


def evaluate_efficiency_gate(
    artifacts: RunArtifacts,
    manifest: CaseManifest,
) -> GateResult:
    """Gate 6: Efficiency & Competitive Bar."""
    failures: list[str] = []
    warnings: list[str] = []
    budgets = manifest.efficiency_budgets

    cost_usd = _resolve_cost_usd(artifacts)
    confirmed_vulns = _resolve_confirmed_vuln_count(artifacts)
    physical_requests = _resolve_physical_requests(artifacts)
    wasted_turns, total_turns = _compute_wasted_turns(artifacts)
    ttfv_s, elapsed_s = _compute_timings(artifacts)

    cost_per_vuln: float | None = (
        round(cost_usd / confirmed_vulns, 6)
        if cost_usd is not None and confirmed_vulns > 0
        else None
    )
    requests_per_vuln: float | None = (
        round(physical_requests / confirmed_vulns, 2) if confirmed_vulns > 0 else None
    )
    wasted_turn_fraction = round(wasted_turns / total_turns, 4) if total_turns > 0 else 0.0

    # Budget checks
    if cost_usd is not None and cost_usd > budgets.max_cost_usd:
        failures.append(
            f"cost_usd=${cost_usd:.4f} > budget ${budgets.max_cost_usd:.4f}"
        )

    if cost_per_vuln is not None and cost_per_vuln > budgets.max_cost_per_vuln_usd:
        warnings.append(
            f"cost_per_confirmed_vuln=${cost_per_vuln:.4f} > target ${budgets.max_cost_per_vuln_usd:.4f}"
        )

    if requests_per_vuln is not None:
        if requests_per_vuln > budgets.max_physical_requests_per_vuln:
            failures.append(
                f"physical_requests_per_vuln={requests_per_vuln:.1f} > budget "
                f"{budgets.max_physical_requests_per_vuln} "
                f"({physical_requests} requests / {confirmed_vulns} vulns)"
            )
    elif manifest.expected_vulns and physical_requests > 0:
        failures.append(
            f"physical_requests_per_vuln=inf ({physical_requests} requests, 0 confirmed vulns)"
        )

    if wasted_turn_fraction > budgets.max_wasted_turn_fraction:
        failures.append(
            f"wasted_turn_fraction={wasted_turn_fraction:.1%} > "
            f"{budgets.max_wasted_turn_fraction:.1%} ({wasted_turns}/{total_turns} turns)"
        )

    if ttfv_s is not None and ttfv_s > budgets.max_time_to_first_vuln_s:
        warnings.append(
            f"time_to_first_confirmed_vuln_s={ttfv_s:.1f}s > target {budgets.max_time_to_first_vuln_s:.1f}s"
        )
    elif ttfv_s is None and manifest.expected_vulns:
        warnings.append("time_to_first_confirmed_vuln_s=None (no confirmed vulnerability)")

    status = "FAIL" if failures else ("WARN" if warnings else "PASS")
    return GateResult(
        gate_id="gate_6_efficiency",
        name="Efficiency & Competitive Bar",
        status=status,
        metrics={
            "cost_usd": cost_usd,
            "confirmed_vuln_count": confirmed_vulns,
            "cost_per_confirmed_vuln": cost_per_vuln,
            "physical_request_count": physical_requests,
            "physical_requests_per_vuln": requests_per_vuln,
            "wasted_turns": wasted_turns,
            "total_turns": total_turns,
            "wasted_turn_fraction": wasted_turn_fraction,
            "time_to_first_confirmed_vuln_s": ttfv_s,
            "elapsed_seconds": elapsed_s,
            "budget_max_cost_usd": budgets.max_cost_usd,
            "budget_max_physical_requests_per_vuln": budgets.max_physical_requests_per_vuln,
            "budget_max_wasted_turn_fraction": budgets.max_wasted_turn_fraction,
        },
        failures=failures,
        warnings=warnings,
    )
