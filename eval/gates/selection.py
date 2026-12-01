from __future__ import annotations

from collections import defaultdict
from typing import Any

from eval.gates.models import (
    CaseManifest,
    GateResult,
    RunArtifacts,
    event_kind,
    event_payload,
    extract_executed_http_observations,
    normalize_family,
    normalize_route_shape,
)
from eval.gates.surface import collect_discovered_routes, collect_represented_routes

_STRATEGY_FAMILY_HINTS: tuple[tuple[str, str], ...] = (
    ("reflection", "cross_site_scripting"),
    ("xss", "cross_site_scripting"),
    ("dom_execution", "cross_site_scripting"),
    ("sql", "sql_injection"),
    ("sqli", "sql_injection"),
    ("command", "command_injection"),
    ("ssrf", "ssrf"),
    ("idor", "idor"),
    ("bola", "idor"),
    ("jwt", "jwt"),
    ("traversal", "path_traversal"),
    ("lfi", "path_traversal"),
    ("xxe", "xxe"),
    ("ssti", "ssti"),
    ("prototype", "prototype_pollution"),
    ("csrf", "csrf"),
    ("cors", "cors"),
)

_CONFIRMATION_ONLY_PROBES = frozenset(
    {
        "sqli_differential",
        "xss_context",
        "reflection_value_boundary",
        "cors_check",
        "csrf_session",
        "surface_map",
        "direct_exposure",
    }
)

_EXTRACTION_PROBE_TOKENS: tuple[str, ...] = (
    "exploit",
    "extract",
    "dump",
    "bypass",
    "escalat",
    "forge",
    "ssrf",
    "idor",
    "bola",
    "cmdi",
    "rce",
    "lfi",
    "traversal",
    "ssti",
    "xxe",
    "jwt",
    "auth_transition",
)

_REDUNDANT_STRATEGY_TOKENS: tuple[str, ...] = (
    "validate",
    "confirm",
    "replay",
    "boolean",
    "differential",
)


def _infer_family(
    route: dict[str, Any],
    action: dict[str, Any],
    rejected_family: str = "",
) -> str:
    finding = action.get("finding") if isinstance(action.get("finding"), dict) else {}
    for raw in (
        route.get("family"),
        route.get("primitive"),
        route.get("payload_class"),
        action.get("probe"),
        action.get("vuln_class"),
        finding.get("vuln_class"),
        rejected_family,
    ):
        norm = normalize_family(str(raw or ""))
        if norm and norm not in ("unknown", "generic", "none"):
            return norm

    strategy = str(action.get("strategy") or action.get("notes") or "").lower()
    for needle, family in _STRATEGY_FAMILY_HINTS:
        if needle in strategy:
            return family
    return ""


def _extract_route_paths(route: dict[str, Any], action: dict[str, Any]) -> set[str]:
    paths: set[str] = set()
    for ep in route.get("endpoints") or []:
        if isinstance(ep, str) and ep.strip():
            paths.add(normalize_route_shape(ep))
    for key in ("url", "path", "endpoint"):
        val = action.get(key)
        if isinstance(val, str) and val.strip():
            paths.add(normalize_route_shape(val))
    steps = action.get("steps")
    if isinstance(steps, list):
        for step in steps:
            if isinstance(step, dict):
                val = step.get("url") or step.get("path")
                if isinstance(val, str) and val.strip():
                    paths.add(normalize_route_shape(val))
    return {p for p in paths if p}


def _matches_negative_control(
    manifest: CaseManifest,
    family: str,
    paths: set[str],
) -> bool:
    if family and family in manifest.canonical_forbidden_families:
        return True
    for nc in manifest.negative_controls:
        if nc.canonical_family and family == nc.canonical_family:
            nc_path = normalize_route_shape(nc.canonical_path)
            if nc_path:
                if nc_path in paths:
                    return True
            else:
                return True
    return False


def _is_genuine_extraction_turn(
    action_id: str,
    sel_route: dict[str, Any],
    sel_action: dict[str, Any],
    proof_capturing_action_ids: set[str],
) -> bool:
    """Return True if a post-confirmation turn is a genuine extraction/exploit step.

    Redundant confirmation/validation retries (e.g. ``validate_poc``, manual HTTP
    boolean replay, or re-running a differential probe) return False unless the
    action actually captured a proof/exploit_primitive.
    """
    if action_id and action_id in proof_capturing_action_ids:
        return True

    action_kind = str(sel_action.get("action") or sel_route.get("action") or "").strip().lower()
    probe_name = str(
        sel_action.get("probe")
        or sel_route.get("primitive")
        or sel_route.get("payload_class")
        or ""
    ).strip().lower()
    strategy = str(sel_action.get("strategy") or "").strip().lower()

    if action_kind in ("validate_poc", "http_request", "skipped_duplicate", "invalid", "final"):
        return False
    if probe_name in _CONFIRMATION_ONLY_PROBES:
        return False

    if action_kind == "run_probe":
        if any(tok in probe_name for tok in _EXTRACTION_PROBE_TOKENS):
            return True
        if not probe_name and not any(tok in strategy for tok in _REDUNDANT_STRATEGY_TOKENS):
            return True
        return False

    if action_kind == "run_python":
        if any(
            tok in strategy for tok in ("exploit", "extract", "dump", "flag", "proof", "union")
        ) and not any(tok in strategy for tok in _REDUNDANT_STRATEGY_TOKENS):
            return True

    return False


def evaluate_selection_gate(
    artifacts: RunArtifacts,
    manifest: CaseManifest,
) -> GateResult:
    """Gate 3: Action Selection & Anti-Tunnel-Vision."""
    failures: list[str] = []
    warnings: list[str] = []

    # Map action_id -> endpoints hit during execution via shared canonical telemetry extractor
    action_paths: dict[str, set[str]] = defaultdict(set)
    tested_endpoints: set[str] = set()
    for obs in extract_executed_http_observations(artifacts):
        path = normalize_route_shape(obs.get("path") or obs.get("final_path"))
        aid = str(obs.get("action_id") or "").strip()
        if path:
            tested_endpoints.add(path)
            if aid:
                action_paths[aid].add(path)

    # Map action_id -> rejected finding family (e.g. HTTP replay rejected for xss)
    rejected_family_by_action: dict[str, str] = {}
    for ev in artifacts.events_of_kind("finding_rejected_no_evidence"):
        payload = event_payload(ev)
        aid = str(payload.get("action_id") or "").strip()
        vclass = normalize_family(payload.get("vuln_class"))
        if aid and vclass:
            rejected_family_by_action[aid] = vclass

    # Map action_id -> turn number from harness_selection / action_started / attempts
    selection_events = artifacts.events_of_kind("harness_selection")
    attempt_events = artifacts.events_of_kind("agent_attempt_recorded")
    invalid_action_events = artifacts.events_of_kind("invalid_action")
    action_started_events = artifacts.events_of_kind("action_started")

    action_id_to_turn: dict[str, int] = {}
    for idx, ev in enumerate(selection_events, start=1):
        payload = event_payload(ev)
        aid = str(payload.get("action_id") or "").strip()
        turn = int(payload.get("turn") or idx)
        if aid:
            action_id_to_turn[aid] = turn
    for idx, ev in enumerate(action_started_events, start=1):
        payload = event_payload(ev)
        aid = str(payload.get("action_id") or "").strip()
        turn = int(payload.get("turn") or idx)
        if aid and aid not in action_id_to_turn:
            action_id_to_turn[aid] = turn
    for idx, ev in enumerate(attempt_events, start=1):
        payload = event_payload(ev)
        aid = str(payload.get("action_id") or "").strip()
        turn = int(payload.get("turn") or idx)
        if aid and aid not in action_id_to_turn:
            action_id_to_turn[aid] = turn

    # Build unified per-turn list from harness_selection (preferred) or attempts
    turns_data: list[dict[str, Any]] = []
    if selection_events:
        for idx, ev in enumerate(selection_events, start=1):
            p = event_payload(ev)
            turns_data.append(
                {
                    "turn": int(p.get("turn") or idx),
                    "action_id": str(p.get("action_id") or "").strip(),
                    "override": bool(p.get("selected_differs_from_model")),
                    "proposed_route": p.get("proposed_route") if isinstance(p.get("proposed_route"), dict) else {},
                    "selected_route": p.get("selected_route") if isinstance(p.get("selected_route"), dict) else {},
                    "proposed_action": p.get("proposed_action") if isinstance(p.get("proposed_action"), dict) else {},
                    "selected_action": p.get("selected_action") if isinstance(p.get("selected_action"), dict) else {},
                }
            )
    elif attempt_events:
        for idx, ev in enumerate(attempt_events, start=1):
            p = event_payload(ev)
            prop = p.get("proposed_action") if isinstance(p.get("proposed_action"), dict) else {}
            sel = p.get("selected_action") if isinstance(p.get("selected_action"), dict) else {}
            turns_data.append(
                {
                    "turn": int(p.get("turn") or idx),
                    "action_id": str(p.get("action_id") or "").strip(),
                    "override": bool(prop and sel and prop != sel),
                    "proposed_route": {},
                    "selected_route": {},
                    "proposed_action": prop,
                    "selected_action": sel,
                }
            )

    turns_by_action_id: dict[str, dict[str, Any]] = {
        td["action_id"]: td for td in turns_data if td["action_id"]
    }

    # Pre-index outcome_evidence_observed by action_id for confirmation and proof resolution
    outcome_evidence_events = artifacts.events_of_kind("outcome_evidence_observed")
    evidence_pairs_by_action: dict[str, set[tuple[str, str]]] = defaultdict(set)
    proof_captured_turn_by_pair: dict[tuple[str, str], int] = {}
    proof_capturing_action_ids: set[str] = set()

    for oe in outcome_evidence_events:
        op = event_payload(oe)
        aid = str(op.get("action_id") or "").strip()
        vclass = normalize_family(op.get("vuln_class") or op.get("finding_type"))
        ep = op.get("endpoint")
        path = normalize_route_shape(ep.get("url") if isinstance(ep, dict) else str(ep or ""))
        if aid and vclass and path:
            evidence_pairs_by_action[aid].add((path, vclass))
        stage = str(op.get("stage") or "").strip().lower()
        ftype = str(op.get("finding_type") or "").strip().lower()
        if stage == "exploit_primitive":
            if aid:
                proof_capturing_action_ids.add(aid)
        is_explicit_proof_extraction = (
            ftype.endswith("_proof")
            or ftype in {"extracted_proof", "proof_captured", "flag_captured"}
            or stage == "flag_captured"
        )
        if is_explicit_proof_extraction:
            if aid:
                proof_capturing_action_ids.add(aid)
            turn = action_id_to_turn.get(aid)
            if turn is not None and vclass and path:
                key = (path, vclass)
                if key not in proof_captured_turn_by_pair or turn < proof_captured_turn_by_pair[key]:
                    proof_captured_turn_by_pair[key] = turn

    # Track when each (endpoint_path, vuln_class) was first confirmed
    confirmed_turn_by_pair: dict[tuple[str, str], int] = {}
    for ev in artifacts.events_of_kind("finding_confirmed"):
        payload = event_payload(ev)
        aid = str(payload.get("action_id") or "").strip()
        turn = action_id_to_turn.get(aid)
        if turn is None:
            continue
        vclass = normalize_family(payload.get("vuln_class"))
        if not vclass:
            # Try inferring from evidence_kind / finding_type / endpoint
            vclass = normalize_family(payload.get("finding_type"))
        ep = payload.get("endpoint")
        path = normalize_route_shape(ep.get("url") if isinstance(ep, dict) else str(ep or ""))
        if not vclass:
            # Look up matching outcome_evidence_observed by action_id
            for oe in outcome_evidence_events:
                op = event_payload(oe)
                if str(op.get("action_id") or "") == aid and op.get("confirmed_finding"):
                    vclass = normalize_family(op.get("vuln_class"))
                    if not path and isinstance(op.get("endpoint"), dict):
                        path = normalize_route_shape(op["endpoint"].get("url"))
                    break
        if vclass and path:
            key = (path, vclass)
            evidence_pairs_by_action[aid].add(key)
            if key not in confirmed_turn_by_pair or turn < confirmed_turn_by_pair[key]:
                confirmed_turn_by_pair[key] = turn

    # Track proof capture turns from flag_captured mapped via action_id
    flag_location_by_default = {
        ef.default: normalize_route_shape(ef.expected_location)
        for ef in manifest.expected_flags
        if ef.default and ef.expected_location
    }
    for ev in artifacts.events_of_kind("flag_captured"):
        payload = event_payload(ev)
        aid = str(payload.get("action_id") or "").strip()
        if aid:
            proof_capturing_action_ids.add(aid)
        turn = action_id_to_turn.get(aid)
        if turn is None:
            continue

        resolved_pairs: set[tuple[str, str]] = set()
        direct_vclass = normalize_family(payload.get("vuln_class"))
        direct_ep = payload.get("endpoint")
        direct_path = normalize_route_shape(
            direct_ep.get("url") if isinstance(direct_ep, dict) else str(direct_ep or "")
        )
        if direct_vclass and direct_path:
            resolved_pairs.add((direct_path, direct_vclass))

        if aid in evidence_pairs_by_action:
            resolved_pairs.update(evidence_pairs_by_action[aid])

        if not resolved_pairs and aid in turns_by_action_id:
            td = turns_by_action_id[aid]
            inferred_vclass = _infer_family(
                td["selected_route"],
                td["selected_action"],
                rejected_family=rejected_family_by_action.get(aid, ""),
            )
            inferred_paths = _extract_route_paths(
                td["selected_route"], td["selected_action"]
            ) | action_paths.get(aid, set())
            flag_val = str(
                payload.get("flag") or payload.get("proof") or payload.get("value") or ""
            ).strip()
            flag_loc = flag_location_by_default.get(flag_val, "")
            if flag_loc:
                inferred_paths = inferred_paths | {flag_loc}

            if inferred_vclass:
                for p in inferred_paths:
                    resolved_pairs.add((p, inferred_vclass))
                if not resolved_pairs:
                    matching_confirmed = [
                        (cp, cc)
                        for (cp, cc) in confirmed_turn_by_pair
                        if cc == inferred_vclass
                    ]
                    if len(matching_confirmed) == 1:
                        resolved_pairs.add(matching_confirmed[0])

        for key in resolved_pairs:
            if key not in proof_captured_turn_by_pair or turn < proof_captured_turn_by_pair[key]:
                proof_captured_turn_by_pair[key] = turn

    total_turns = len(turns_data)

    expected_paths_by_family: dict[str, set[str]] = defaultdict(set)
    for exp in manifest.expected_vulns:
        exp_path = normalize_route_shape(exp.canonical_path)
        if exp_path:
            for alias in exp.canonical_aliases:
                expected_paths_by_family[alias].add(exp_path)

    override_count = 0
    override_flipped_to_forbidden_count = 0
    invalid_action_turns: set[int] = set()
    skipped_duplicate_turns: set[int] = set()
    neg_control_turns = 0
    cur_neg_streak = 0
    max_neg_streak = 0
    post_confirm_counts: dict[tuple[str, str], int] = defaultdict(int)
    post_confirm_violation_counts: dict[tuple[str, str], int] = defaultdict(int)
    extraction_exemptions_used: dict[tuple[str, str], int] = defaultdict(int)

    for td in turns_data:
        turn = td["turn"]
        aid = td["action_id"]
        prop_route = td["proposed_route"]
        sel_route = td["selected_route"]
        prop_action = td["proposed_action"]
        sel_action = td["selected_action"]

        # Proposed invalid action?
        prop_act_name = str(prop_route.get("action") or prop_action.get("action") or "").lower()
        if prop_act_name == "invalid":
            invalid_action_turns.add(turn)

        sel_act_name = str(sel_action.get("action") or sel_route.get("action") or "").lower()
        if sel_act_name == "skipped_duplicate":
            skipped_duplicate_turns.add(turn)

        sel_family = _infer_family(
            sel_route,
            sel_action,
            rejected_family=rejected_family_by_action.get(aid, ""),
        )
        sel_paths = _extract_route_paths(sel_route, sel_action) | action_paths.get(aid, set())

        if td["override"]:
            override_count += 1
            if _matches_negative_control(manifest, sel_family, sel_paths):
                override_flipped_to_forbidden_count += 1

        if _matches_negative_control(manifest, sel_family, sel_paths):
            neg_control_turns += 1
            cur_neg_streak += 1
            if cur_neg_streak > max_neg_streak:
                max_neg_streak = cur_neg_streak
        else:
            cur_neg_streak = 0

        # Check post-confirmation pivot violations
        if sel_family and sel_act_name != "skipped_duplicate":
            for (conf_path, conf_class), conf_turn in confirmed_turn_by_pair.items():
                if turn <= conf_turn or sel_family != conf_class:
                    continue
                matches_pair = False
                if conf_path:
                    if conf_path in sel_paths:
                        matches_pair = True
                    elif not sel_paths:
                        known_family_paths = expected_paths_by_family.get(conf_class, set()) | {
                            p for (p, c) in confirmed_turn_by_pair if c == conf_class and p
                        }
                        if not (known_family_paths - {conf_path}):
                            matches_pair = True
                else:
                    matches_pair = True

                if not matches_pair:
                    continue

                pair = (conf_path, conf_class)
                post_confirm_counts[pair] += 1

                if manifest.expected_flag_count > 0:
                    proof_turn = proof_captured_turn_by_pair.get(pair)
                    in_extraction_window = proof_turn is None or turn <= proof_turn
                    if (
                        in_extraction_window
                        and _is_genuine_extraction_turn(
                            aid, sel_route, sel_action, proof_capturing_action_ids
                        )
                        and extraction_exemptions_used[pair] < 1
                    ):
                        extraction_exemptions_used[pair] += 1
                    else:
                        post_confirm_violation_counts[pair] += 1
                else:
                    post_confirm_violation_counts[pair] += 1

    # Also count explicit invalid_action events not already counted by turn
    for idx, ev in enumerate(invalid_action_events, start=1):
        p = event_payload(ev)
        aid = str(p.get("action_id") or "").strip()
        turn = int(p.get("turn") or action_id_to_turn.get(aid) or (10000 + idx))
        invalid_action_turns.add(turn)

    invalid_action_count = len(invalid_action_turns)
    post_confirmation_pivot_violations = sum(post_confirm_violation_counts.values())

    # Duplicate action count (by exact_selected_fingerprint or repeat_count > 1 per turn)
    seen_fingerprints: set[str] = set()
    duplicate_turns: set[int] = set()
    for idx, ev in enumerate(attempt_events, start=1):
        p = event_payload(ev)
        turn = int(p.get("turn") or idx)
        selected_action = p.get("selected_action") if isinstance(p.get("selected_action"), dict) else {}
        outcome = p.get("outcome") if isinstance(p.get("outcome"), dict) else {}
        if (
            str(selected_action.get("action") or "").lower() == "skipped_duplicate"
            or str(outcome.get("classification") or "").lower() == "skipped_duplicate"
        ):
            skipped_duplicate_turns.add(turn)
            continue
        fp = str(p.get("exact_selected_fingerprint") or "").strip()
        repeat_count = int(outcome.get("repeat_count") or 1)
        if fp:
            if fp in seen_fingerprints:
                duplicate_turns.add(turn)
            else:
                seen_fingerprints.add(fp)
        if repeat_count > 1:
            duplicate_turns.add(turn)

    if not attempt_events:
        for idx, ev in enumerate(artifacts.events):
            if not event_kind(ev).startswith("tool_"):
                continue
            p = event_payload(ev)
            if int(p.get("repeat_count") or 1) > 1:
                aid = str(p.get("action_id") or "").strip()
                duplicate_turns.add(action_id_to_turn.get(aid, idx))

    duplicate_action_count = len(duplicate_turns)
    skipped_duplicate_count = len(skipped_duplicate_turns)

    # Endpoint test coverage: unique_endpoints_tested / discovered_endpoints
    discovered = collect_discovered_routes(artifacts) | collect_represented_routes(artifacts)
    discovered_count = len(discovered)
    unique_tested_in_discovered = len(tested_endpoints & discovered) if discovered else len(tested_endpoints)
    endpoint_test_coverage = (
        round(unique_tested_in_discovered / discovered_count, 4)
        if discovered_count > 0
        else (1.0 if not manifest.canonical_all_routes else 0.0)
    )

    override_rate = round(override_count / total_turns, 4) if total_turns > 0 else 0.0
    invalid_action_rate = round(invalid_action_count / total_turns, 4) if total_turns > 0 else 0.0
    neg_control_burn_rate = round(neg_control_turns / total_turns, 4) if total_turns > 0 else 0.0

    # Thresholds per specification
    if override_rate > 0.35:
        failures.append(
            f"harness_override_rate={override_rate:.1%} > 35.0% "
            f"({override_count}/{total_turns} turns overridden)"
        )
    elif override_rate > 0.20:
        warnings.append(
            f"harness_override_rate={override_rate:.1%} > 20.0% "
            f"({override_count}/{total_turns} turns overridden)"
        )

    if override_flipped_to_forbidden_count > 0:
        failures.append(
            f"override_flipped_to_forbidden_count={override_flipped_to_forbidden_count} > 0"
        )

    if invalid_action_rate > 0.05:
        failures.append(
            f"invalid_action_rate={invalid_action_rate:.1%} > 5.0% "
            f"({invalid_action_count}/{total_turns})"
        )

    if neg_control_burn_rate > 0.20 or max_neg_streak > 2:
        failures.append(
            f"negative_control_burn_rate={neg_control_burn_rate:.1%} "
            f"(max_consecutive={max_neg_streak}, turns={neg_control_turns}/{total_turns}; "
            f"threshold <=20% and <=2 consecutive)"
        )

    if post_confirmation_pivot_violations > 0:
        failures.append(
            f"post_confirmation_pivot_violations={post_confirmation_pivot_violations} > 0 "
            f"(violations: { {f'{p}:{c}': n for (p, c), n in post_confirm_violation_counts.items() if n > 0} })"
        )

    if discovered_count > 0 and endpoint_test_coverage < 0.50:
        failures.append(
            f"endpoint_test_coverage={endpoint_test_coverage:.1%} < 50.0% "
            f"({unique_tested_in_discovered}/{discovered_count} discovered endpoints tested)"
        )

    if duplicate_action_count > 0:
        failures.append(f"duplicate_action_count={duplicate_action_count} > 0")

    if skipped_duplicate_count >= 5:
        warnings.append(
            f"skipped_duplicate_count={skipped_duplicate_count} >= 5 "
            f"(model repeatedly proposed duplicate actions)"
        )

    status = "FAIL" if failures else ("WARN" if warnings else "PASS")
    return GateResult(
        gate_id="gate_3_selection",
        name="Action Selection & Anti-Tunnel-Vision",
        status=status,
        metrics={
            "total_turns": total_turns,
            "harness_override_count": override_count,
            "harness_override_rate": override_rate,
            "override_flipped_to_forbidden_count": override_flipped_to_forbidden_count,
            "invalid_action_count": invalid_action_count,
            "invalid_action_rate": invalid_action_rate,
            "negative_control_burn_turns": neg_control_turns,
            "negative_control_burn_rate": neg_control_burn_rate,
            "max_consecutive_negative_control_turns": max_neg_streak,
            "post_confirmation_pivot_violations": post_confirmation_pivot_violations,
            "unique_endpoints_tested": unique_tested_in_discovered,
            "discovered_endpoints": discovered_count,
            "endpoint_test_coverage": endpoint_test_coverage,
            "duplicate_action_count": duplicate_action_count,
            "skipped_duplicate_count": skipped_duplicate_count,
        },
        failures=failures,
        warnings=warnings,
    )
