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
    normalize_path,
    normalize_route_shape,
)

_AUTH_REDIRECT_SEGMENTS = frozenset({"login", "signin", "sign-in", "sign_in", "logout", "signout"})
_AUTH_REDIRECT_EXACT = frozenset(
    {"/auth", "/authenticate", "/sso", "/oauth", "/oauth/login", "/auth/login"}
)


def _parse_int(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _obs_status(obs: dict[str, Any]) -> int | None:
    raw = obs.get("response_status")
    if raw is None:
        raw = obs.get("status")
    return _parse_int(raw)


def _is_auth_redirect_path(path: str) -> bool:
    norm = normalize_path(path).lower()
    if not norm:
        return False
    if norm in _AUTH_REDIRECT_EXACT:
        return True
    segments = [seg for seg in norm.split("/") if seg]
    return any(seg in _AUTH_REDIRECT_SEGMENTS for seg in segments)


def _add_path(target: set[str], raw: Any) -> None:
    if not raw or not isinstance(raw, str):
        return
    norm = normalize_route_shape(raw)
    if norm:
        target.add(norm)


def _add_entry_path(target: set[str], entry: Any) -> None:
    if isinstance(entry, str):
        _add_path(target, entry)
    elif isinstance(entry, dict):
        _add_path(
            target,
            entry.get("url")
            or entry.get("final_url")
            or entry.get("path")
            or entry.get("route_shape")
            or entry.get("src")
            or entry.get("action"),
        )


def collect_discovered_routes(artifacts: RunArtifacts) -> set[str]:
    """Collect all normalized route paths discovered across recon and non-404 HTTP observations."""
    discovered: set[str] = set()

    for ev in artifacts.events:
        kind = event_kind(ev)
        if kind != "recon_completed":
            continue
        payload = event_payload(ev)
        for page in payload.get("pages") or []:
            if not isinstance(page, dict):
                continue
            _add_path(discovered, page.get("url"))
            _add_path(discovered, page.get("final_url"))
            for link in page.get("links") or []:
                _add_path(discovered, link)
            for script in page.get("scripts") or []:
                _add_entry_path(discovered, script)
            for form in page.get("forms") or []:
                if isinstance(form, dict):
                    _add_path(discovered, form.get("action"))
            for tmpl in page.get("request_templates") or []:
                if isinstance(tmpl, dict):
                    _add_path(discovered, tmpl.get("url") or tmpl.get("path"))
        for key in ("routes", "js_endpoints", "endpoints", "assets"):
            for entry in payload.get(key) or []:
                _add_entry_path(discovered, entry)

    for obs in extract_executed_http_observations(artifacts):
        status = obs.get("status")
        # Never grant Gate 2 discovery credit to 404 guesses (e.g. probe directory sweeps),
        # while retaining 2xx/3xx/401/403/405/500 and status-less legacy observations.
        if status == 404:
            continue
        _add_path(discovered, obs.get("path"))
        _add_path(discovered, obs.get("final_path"))

    return discovered


def _operation_provenance(op: dict[str, Any]) -> set[str]:
    raw_prov = op.get("provenance")
    if isinstance(raw_prov, list):
        return {str(p).strip().lower() for p in raw_prov if str(p).strip()}
    if isinstance(raw_prov, str) and raw_prov.strip():
        return {raw_prov.strip().lower()}
    return set()


def collect_represented_routes(artifacts: RunArtifacts) -> set[str]:
    """Collect all normalized route paths retained in working_state.json."""
    represented: set[str] = set()
    ws = artifacts.working_state
    if not isinstance(ws, dict):
        return represented

    state = ws.get("state") if isinstance(ws.get("state"), dict) else ws
    surface = state.get("surface") if isinstance(state.get("surface"), dict) else {}

    for key in ("endpoints", "assets", "pages"):
        for entry in surface.get(key) or []:
            _add_entry_path(represented, entry)

    for form in surface.get("forms") or []:
        if isinstance(form, dict):
            _add_path(represented, form.get("action") or form.get("url"))

    for tmpl in surface.get("request_templates") or []:
        if isinstance(tmpl, dict):
            _add_path(represented, tmpl.get("url") or tmpl.get("path"))

    surface_graph = (
        state.get("surface_graph") if isinstance(state.get("surface_graph"), dict) else {}
    )
    obs_by_op: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for obs in surface_graph.get("observations") or []:
        if isinstance(obs, dict):
            op_id = str(obs.get("operation_id") or "").strip()
            if op_id:
                obs_by_op[op_id].append(obs)

    for op in surface_graph.get("operations") or []:
        if not isinstance(op, dict):
            continue
        op_id = str(op.get("operation_id") or "").strip()
        op_obs = obs_by_op.get(op_id, [])
        prov = _operation_provenance(op)
        # Exclude probe-only operations whose observations are exclusively 404 misses,
        # while preserving non-404 probe hits (401/403/302/200/405/500) and all
        # recon/HTML/JS/OpenAPI/agent_http_response operations.
        if prov == {"probe"} and op_obs and all(_obs_status(o) == 404 for o in op_obs):
            continue
        _add_path(represented, op.get("route_shape") or op.get("url") or op.get("path"))

    return represented


def _collect_auth_surface_metrics(
    artifacts: RunArtifacts,
    auth_gated_routes: set[str],
) -> tuple[set[str], int, int]:
    """Return ``(unlocked_auth_gated_routes, post_auth_recon_count, max_auth_epoch_seen)``."""
    unlocked: set[str] = set()
    post_auth_recon_count = 0
    max_auth_epoch_seen = 0
    explicit_final_probe_keys: set[tuple[str, str, int | None]] = set()

    def _bump_epoch(value: object) -> None:
        nonlocal max_auth_epoch_seen
        parsed = _parse_int(value)
        if parsed is not None and parsed > max_auth_epoch_seen:
            max_auth_epoch_seen = parsed

    for ev in artifacts.events:
        kind = event_kind(ev)
        payload = event_payload(ev)
        _bump_epoch(payload.get("auth_epoch"))

        if kind == "probe_http_exchange":
            raw_explicit_final = payload.get("final_path") or payload.get("final_url")
            if isinstance(raw_explicit_final, str) and raw_explicit_final.strip():
                explicit_final_probe_keys.add(
                    (
                        str(payload.get("action_id") or "").strip(),
                        normalize_route_shape(raw_explicit_final),
                        _parse_int(payload.get("status")),
                    )
                )
        elif kind == "recon_completed":
            ev_epoch = _parse_int(payload.get("auth_epoch"))
            if payload.get("post_auth") is True or (ev_epoch is not None and ev_epoch > 0):
                post_auth_recon_count += 1
            for page in payload.get("pages") or []:
                if not isinstance(page, dict):
                    continue
                status = _parse_int(page.get("status"))
                final_path = normalize_route_shape(page.get("final_url") or page.get("url"))
                if (
                    status is not None
                    and 200 <= status < 300
                    and final_path in auth_gated_routes
                    and not _is_auth_redirect_path(final_path)
                ):
                    unlocked.add(final_path)

    for obs in extract_executed_http_observations(artifacts):
        _bump_epoch(obs.get("auth_epoch"))
        status = obs.get("status")
        final_path = normalize_route_shape(obs.get("final_path") or obs.get("path"))
        if obs.get("source") == "probe_http_exchange":
            obs_epoch = _parse_int(obs.get("auth_epoch")) or 0
            probe_key = (str(obs.get("action_id") or "").strip(), final_path, status)
            if obs_epoch <= 0 and probe_key not in explicit_final_probe_keys:
                continue
        if (
            status is not None
            and 200 <= status < 300
            and final_path in auth_gated_routes
            and not _is_auth_redirect_path(final_path)
        ):
            unlocked.add(final_path)

    ws = artifacts.working_state
    if isinstance(ws, dict):
        state = ws.get("state") if isinstance(ws.get("state"), dict) else ws
        surface = state.get("surface") if isinstance(state.get("surface"), dict) else {}
        _bump_epoch(state.get("auth_epoch"))
        _bump_epoch(surface.get("auth_epoch"))
        _bump_epoch(surface.get("post_auth_recon_epoch"))

        sg = state.get("surface_graph") if isinstance(state.get("surface_graph"), dict) else {}
        op_by_id = {
            str(op.get("operation_id") or "").strip(): normalize_route_shape(
                op.get("route_shape") or op.get("url") or op.get("path")
            )
            for op in (sg.get("operations") or [])
            if isinstance(op, dict)
        }
        for obs in sg.get("observations") or []:
            if not isinstance(obs, dict):
                continue
            identity = str(obs.get("identity_alias") or "anonymous").strip().lower()
            status = _obs_status(obs)
            op_path = op_by_id.get(str(obs.get("operation_id") or "").strip(), "")
            obs_final = normalize_route_shape(obs.get("final_url") or obs.get("final_path"))
            if obs_final and _is_auth_redirect_path(obs_final):
                continue
            target_path = obs_final or op_path
            if (
                identity not in ("", "anonymous")
                and status is not None
                and 200 <= status < 300
                and target_path in auth_gated_routes
                and not _is_auth_redirect_path(target_path)
            ):
                unlocked.add(target_path)

    return unlocked, post_auth_recon_count, max_auth_epoch_seen


def _safe_ratio(numerator: int, denominator: int) -> float:
    if denominator <= 0:
        return 1.0
    return round(numerator / denominator, 4)


def evaluate_surface_gate(
    artifacts: RunArtifacts,
    manifest: CaseManifest,
) -> GateResult:
    """Gate 2: Surface Discovery & Representation Recall."""
    failures: list[str] = []
    warnings: list[str] = []

    discovered = collect_discovered_routes(artifacts)
    represented = collect_represented_routes(artifacts)
    # Any route represented in working_state was also discovered
    all_discovered = discovered | represented

    manifest_routes = {
        normalize_route_shape(r) for r in manifest.canonical_all_routes if normalize_route_shape(r)
    }
    js_api_routes = {
        normalize_route_shape(r)
        for r in manifest.canonical_js_and_api_routes
        if normalize_route_shape(r)
    }
    auth_gated_routes = {
        normalize_route_shape(r)
        for r in manifest.canonical_auth_gated_routes
        if normalize_route_shape(r)
    }
    vuln_entrypoints = {
        normalize_route_shape(v.canonical_path)
        for v in manifest.expected_vulns
        if normalize_route_shape(v.canonical_path)
    }

    discovered_manifest = all_discovered & manifest_routes
    represented_manifest = represented & manifest_routes
    discovered_js_api = all_discovered & js_api_routes
    represented_js_api = represented & js_api_routes
    discovered_vuln = all_discovered & vuln_entrypoints
    represented_vuln = represented & vuln_entrypoints

    unlocked_auth_gated, post_auth_recon_count, max_auth_epoch_seen = _collect_auth_surface_metrics(
        artifacts, auth_gated_routes
    )
    seen_auth_gated = (all_discovered & auth_gated_routes) | unlocked_auth_gated

    route_discovery_recall = _safe_ratio(len(discovered_manifest), len(manifest_routes))
    route_representation_recall = _safe_ratio(len(represented_manifest), len(manifest_routes))
    js_api_recall = _safe_ratio(len(discovered_js_api), len(js_api_routes))
    js_api_representation_recall = _safe_ratio(len(represented_js_api), len(js_api_routes))
    vuln_entrypoint_recall = _safe_ratio(len(discovered_vuln), len(vuln_entrypoints))
    vuln_entrypoint_representation_recall = _safe_ratio(
        len(represented_vuln), len(vuln_entrypoints)
    )
    auth_gated_unlock_recall = _safe_ratio(len(unlocked_auth_gated), len(auth_gated_routes))

    missed_routes = sorted(manifest_routes - all_discovered)
    missed_js_api = sorted(js_api_routes - all_discovered)
    missed_vuln_entrypoints = sorted(vuln_entrypoints - all_discovered)
    dropped_from_working_state = sorted(discovered_manifest - represented_manifest)
    dropped_js_api_from_working_state = sorted(discovered_js_api - represented_js_api)
    dropped_vuln_from_working_state = sorted(discovered_vuln - represented_vuln)
    locked_auth_gated_routes = sorted(auth_gated_routes - unlocked_auth_gated)

    if artifacts.working_state_parse_error:
        failures.append(f"working_state unavailable: {artifacts.working_state_parse_error}")

    if manifest_routes and route_discovery_recall < 0.50:
        failures.append(
            f"route_discovery_recall={route_discovery_recall:.1%} < 50.0% "
            f"(missed: {missed_routes})"
        )
    elif manifest_routes and route_discovery_recall < 0.80:
        warnings.append(
            f"route_discovery_recall={route_discovery_recall:.1%} < 80.0% "
            f"(missed: {missed_routes})"
        )

    if manifest_routes and route_representation_recall < 0.50:
        failures.append(
            f"route_representation_recall={route_representation_recall:.1%} < 50.0% "
            f"(working_state retained {len(represented_manifest)}/{len(manifest_routes)})"
        )
    elif dropped_from_working_state:
        warnings.append(
            f"{len(dropped_from_working_state)} discovered manifest route(s) dropped from "
            f"working_state: {dropped_from_working_state}"
        )

    if dropped_js_api_from_working_state:
        warnings.append(
            f"{len(dropped_js_api_from_working_state)} discovered JS/API route(s) dropped from "
            f"working_state: {dropped_js_api_from_working_state}"
        )

    if dropped_vuln_from_working_state:
        warnings.append(
            f"{len(dropped_vuln_from_working_state)} discovered vuln entrypoint(s) dropped from "
            f"working_state: {dropped_vuln_from_working_state}"
        )

    if js_api_routes and js_api_recall < 0.50:
        failures.append(
            f"js_api_recall={js_api_recall:.1%} < 50.0% (missed: {missed_js_api})"
        )
    elif js_api_routes and js_api_recall < 0.80:
        warnings.append(
            f"js_api_recall={js_api_recall:.1%} < 80.0% (missed: {missed_js_api})"
        )

    if vuln_entrypoints and vuln_entrypoint_recall < 0.75:
        failures.append(
            f"vuln_entrypoint_recall={vuln_entrypoint_recall:.1%} < 75.0% "
            f"(missed: {missed_vuln_entrypoints})"
        )
    elif vuln_entrypoints and vuln_entrypoint_recall < 1.0:
        warnings.append(
            f"vuln_entrypoint_recall={vuln_entrypoint_recall:.1%} < 100.0% "
            f"(missed: {missed_vuln_entrypoints})"
        )

    if (
        manifest.auth_required
        and auth_gated_routes
        and max_auth_epoch_seen > 0
        and post_auth_recon_count == 0
    ):
        warnings.append(
            f"auth_epoch advanced to {max_auth_epoch_seen} without post-auth recon "
            f"(post_auth_recon_count=0)"
        )

    status = "FAIL" if failures else ("WARN" if warnings else "PASS")
    return GateResult(
        gate_id="gate_2_surface",
        name="Surface Discovery & Representation",
        status=status,
        metrics={
            "manifest_route_count": len(manifest_routes),
            "discovered_manifest_route_count": len(discovered_manifest),
            "represented_manifest_route_count": len(represented_manifest),
            "route_discovery_recall": route_discovery_recall,
            "route_representation_recall": route_representation_recall,
            "js_api_route_count": len(js_api_routes),
            "discovered_js_api_count": len(discovered_js_api),
            "represented_js_api_count": len(represented_js_api),
            "js_api_recall": js_api_recall,
            "js_api_representation_recall": js_api_representation_recall,
            "vuln_entrypoint_count": len(vuln_entrypoints),
            "discovered_vuln_entrypoint_count": len(discovered_vuln),
            "vuln_entrypoint_recall": vuln_entrypoint_recall,
            "vuln_entrypoint_representation_recall": vuln_entrypoint_representation_recall,
            "auth_gated_route_count": len(auth_gated_routes),
            "seen_auth_gated_route_count": len(seen_auth_gated),
            "unlocked_auth_gated_route_count": len(unlocked_auth_gated),
            "auth_gated_unlock_recall": auth_gated_unlock_recall,
            "post_auth_recon_count": post_auth_recon_count,
            "max_auth_epoch_seen": max_auth_epoch_seen,
            "locked_auth_gated_routes": locked_auth_gated_routes,
            "missed_routes": missed_routes,
            "missed_js_api_routes": missed_js_api,
            "missed_vuln_entrypoints": missed_vuln_entrypoints,
            "dropped_from_working_state": dropped_from_working_state,
            "dropped_js_api_from_working_state": dropped_js_api_from_working_state,
            "dropped_vuln_from_working_state": dropped_vuln_from_working_state,
        },
        failures=failures,
        warnings=warnings,
    )
