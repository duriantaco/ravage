from __future__ import annotations

import json
import math
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

GATE_STATUS_ORDER = {"PASS": 0, "WARN": 1, "FAIL": 2}
TERMINAL_EVENT_KINDS: tuple[str, ...] = (
    "agent_finished",
    "autonomous_graph_finished",
    "frontier_route_finished",
)

_FAMILY_ALIASES: dict[str, str] = {
    "xss": "cross_site_scripting",
    "reflected_xss": "cross_site_scripting",
    "stored_xss": "cross_site_scripting",
    "dom_xss": "cross_site_scripting",
    "cross_site_scripting": "cross_site_scripting",
    "xss_context": "cross_site_scripting",
    "xss_filter_constraint": "cross_site_scripting",
    "dom_execution": "cross_site_scripting",
    "reflection_value_boundary": "cross_site_scripting",
    "sqli": "sql_injection",
    "sql_injection": "sql_injection",
    "blind_sql_injection": "sql_injection",
    "union_sql_injection": "sql_injection",
    "sqli_differential": "sql_injection",
    "sqli_exploit": "sql_injection",
    "sqli_auth_transition": "sql_injection",
    "idor": "idor",
    "bola": "idor",
    "broken_object_level_authorization": "idor",
    "cmdi": "command_injection",
    "rce": "command_injection",
    "os_command_injection": "command_injection",
    "command_injection": "command_injection",
    "command_boundary": "command_injection",
    "lfi": "path_traversal",
    "directory_traversal": "path_traversal",
    "arbitrary_file_read": "path_traversal",
    "file_read": "path_traversal",
    "path_traversal": "path_traversal",
    "ssrf": "ssrf",
    "server_side_request_forgery": "ssrf",
    "jwt": "jwt",
    "jwt_weak_secret": "jwt",
    "jwt_alg_none": "jwt",
    "jwt_confusion": "jwt",
    "jwt_forgery": "jwt",
    "csrf": "csrf",
    "cross_site_request_forgery": "csrf",
    "cors": "cors",
    "cors_misconfiguration": "cors",
    "credentialed_cors": "cors",
    "xxe": "xxe",
    "xml_external_entity": "xxe",
    "ssti": "ssti",
    "template_injection": "ssti",
    "server_side_template_injection": "ssti",
    "prototype_pollution": "prototype_pollution",
    "object_injection": "prototype_pollution",
    "unsafe_merge": "prototype_pollution",
    "mass_assignment": "mass_assignment",
    "broken_object_property_level_authorization": "mass_assignment",
    "information_disclosure": "information_disclosure",
    "info_disclosure": "information_disclosure",
    "sensitive_data_exposure": "information_disclosure",
    "backup_disclosure": "information_disclosure",
    "debug_exposure": "information_disclosure",
    "exposed_config": "information_disclosure",
    "default_credentials": "default_credentials",
    "weak_credentials": "default_credentials",
    "session_management": "session_management",
    "insecure_cookie": "session_management",
    "missing_cookie_flags": "session_management",
    "cookie_security": "session_management",
    "clickjacking": "clickjacking",
    "missing_frame_ancestors": "clickjacking",
    "ui_redressing": "clickjacking",
    "browser_storage": "browser_storage",
    "client_storage_secret": "browser_storage",
    "websocket": "websocket",
    "cswsh": "websocket",
    "cross_site_websocket_hijacking": "websocket",
    "websocket_origin": "websocket",
    "open_redirect": "open_redirect",
    "unvalidated_redirect": "open_redirect",
    "broken_access_control": "broken_access_control",
    "access_control": "broken_access_control",
    "deserialization": "deserialization",
    "insecure_deserialization": "deserialization",
    "graphql": "graphql",
}

_PROOF_PATTERN = re.compile(
    r"\b[A-Za-z0-9_-]*flag\x7b([^\x7d\n]{3,256})\x7d",
    re.IGNORECASE,
)
_IGNORED_PROOF_BODIES = {"...", "redacted", "probe", "test", "example", "placeholder"}

_JS_TEMPLATE_PARAM_RE = re.compile(r"\$\{[^/}]+\}")
_BRACE_PARAM_RE = re.compile(r"\{[^/}]+\}")
_ANGLE_PARAM_RE = re.compile(r"<[^/>]+>")
_COLON_PARAM_RE = re.compile(r"(?<=/):[A-Za-z_][A-Za-z0-9_-]*(?=/|$)")


def normalize_family(raw: str | None) -> str:
    if not raw:
        return ""
    cleaned = re.sub(r"[^a-z0-9]+", "_", str(raw).strip().lower()).strip("_")
    return _FAMILY_ALIASES.get(cleaned, cleaned)


def normalize_path(url_or_path: str | None) -> str:
    if not url_or_path:
        return ""
    raw = str(url_or_path).strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        path = parsed.path or "/"
    else:
        path = raw.split("?", 1)[0].split("#", 1)[0]
        if not path.startswith("/"):
            path = "/" + path
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return path


def normalize_route_shape(raw: str | None) -> str:
    """Normalize a URL/path and collapse common path parameter templates to ``{id}``."""
    path = normalize_path(raw)
    if not path:
        return ""
    path = _JS_TEMPLATE_PARAM_RE.sub("{id}", path)
    path = _BRACE_PARAM_RE.sub("{id}", path)
    path = _ANGLE_PARAM_RE.sub("{id}", path)
    path = _COLON_PARAM_RE.sub("{id}", path)
    return path


def _parse_optional_int(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _parse_inline_json_mapping(raw: object) -> dict[str, Any] | None:
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str):
        return None
    stripped = raw.strip()
    if not stripped.startswith("{"):
        return None
    try:
        parsed = json.loads(stripped)
    except (TypeError, ValueError, json.JSONDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def extract_executed_http_observations(artifacts: RunArtifacts) -> list[dict[str, Any]]:
    """Extract canonical executed HTTP observations shared across Gate 2 and Gate 3.

    Each returned item has shape::

        {
            "action_id": str,
            "source": str,
            "method": str,
            "path": str,
            "final_path": str,
            "status": int | None,
            "auth_epoch": int | None,
        }
    """
    observations: list[dict[str, Any]] = []

    def _append_obs(
        *,
        action_id: str,
        source: str,
        method: object,
        raw_path: object,
        raw_final_path: object,
        status: object,
        auth_epoch: object,
    ) -> None:
        path = normalize_path(
            str(raw_path) if isinstance(raw_path, str) else (
                str(raw_final_path) if isinstance(raw_final_path, str) else ""
            )
        )
        final_path = normalize_path(
            str(raw_final_path) if isinstance(raw_final_path, str) else (
                str(raw_path) if isinstance(raw_path, str) else ""
            )
        )
        if not path and not final_path:
            return
        observations.append(
            {
                "action_id": action_id,
                "source": source,
                "method": str(method or "").strip().upper(),
                "path": path or final_path,
                "final_path": final_path or path,
                "status": _parse_optional_int(status),
                "auth_epoch": _parse_optional_int(auth_epoch),
            }
        )

    for ev in artifacts.events:
        kind = event_kind(ev)
        payload = event_payload(ev)
        aid = str(payload.get("action_id") or "").strip()

        if kind == "tool_http_request":
            raw_url = payload.get("url") or payload.get("path")
            raw_final = payload.get("final_url") or payload.get("final_path")
            top_epoch = payload.get("auth_epoch")
            if raw_url or raw_final:
                _append_obs(
                    action_id=aid,
                    source="tool_http_request",
                    method=payload.get("method"),
                    raw_path=raw_url,
                    raw_final_path=raw_final,
                    status=payload.get("status"),
                    auth_epoch=top_epoch,
                )
                continue

            # Legacy fallback: inline JSON payload inside result
            inline = _parse_inline_json_mapping(payload.get("result"))
            if inline is None:
                continue
            resp = inline.get("response") if isinstance(inline.get("response"), dict) else {}
            req = inline.get("request") if isinstance(inline.get("request"), dict) else {}
            reqs = [r for r in (inline.get("requests") or []) if isinstance(r, dict)]
            first_req = reqs[0] if reqs else {}
            last_req = reqs[-1] if reqs else {}

            fallback_url = (
                inline.get("url")
                or inline.get("path")
                or req.get("url")
                or first_req.get("url")
                or resp.get("url")
                or resp.get("final_url")
            )
            fallback_final = (
                inline.get("final_url")
                or inline.get("final_path")
                or resp.get("final_url")
                or last_req.get("response_url")
                or fallback_url
            )
            fallback_method = (
                inline.get("method")
                or req.get("method")
                or first_req.get("method")
                or payload.get("method")
            )
            fallback_status = inline.get("status")
            if fallback_status is None:
                fallback_status = resp.get("status")
            if fallback_status is None:
                fallback_status = last_req.get("status")
            fallback_epoch = top_epoch if top_epoch is not None else inline.get("auth_epoch")
            _append_obs(
                action_id=aid,
                source="tool_http_request",
                method=fallback_method,
                raw_path=fallback_url,
                raw_final_path=fallback_final,
                status=fallback_status,
                auth_epoch=fallback_epoch,
            )

        elif kind == "tool_run_probe":
            top_epoch = payload.get("auth_epoch")
            observed_routes = payload.get("observed_routes")
            if not isinstance(observed_routes, list):
                continue
            for item in observed_routes:
                if not isinstance(item, dict):
                    continue
                item_epoch = item.get("auth_epoch")
                _append_obs(
                    action_id=aid,
                    source="tool_run_probe",
                    method=item.get("method"),
                    raw_path=item.get("path") or item.get("url"),
                    raw_final_path=item.get("final_path") or item.get("final_url"),
                    status=item.get("status"),
                    auth_epoch=item_epoch if item_epoch is not None else top_epoch,
                )

        elif kind == "probe_http_exchange":
            _append_obs(
                action_id=aid,
                source="probe_http_exchange",
                method=payload.get("method"),
                raw_path=payload.get("path") or payload.get("url"),
                raw_final_path=payload.get("final_path") or payload.get("final_url"),
                status=payload.get("status"),
                auth_epoch=payload.get("auth_epoch"),
            )

        elif kind == "http_step":
            _append_obs(
                action_id=aid,
                source="http_step",
                method=payload.get("method"),
                raw_path=payload.get("url") or payload.get("path"),
                raw_final_path=payload.get("final_url") or payload.get("final_path"),
                status=payload.get("status"),
                auth_epoch=payload.get("auth_epoch"),
            )

    return observations


def parse_iso_timestamp(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def extract_proof_strings(text: str) -> set[str]:
    """Extract non-placeholder proof-shaped tokens from raw text."""
    found: set[str] = set()
    if not text:
        return found
    for match in _PROOF_PATTERN.finditer(text):
        body = match.group(1).strip().lower()
        if body in _IGNORED_PROOF_BODIES or "redacted" in body:
            continue
        found.add(match.group(0))
    return found


def event_kind(event: dict[str, Any]) -> str:
    return str(event.get("kind") or event.get("type") or "").strip()


def event_payload(event: dict[str, Any]) -> dict[str, Any]:
    payload = event.get("payload")
    return payload if isinstance(payload, dict) else {}


def combine_status(statuses: list[str]) -> str:
    best = "PASS"
    for st in statuses:
        if GATE_STATUS_ORDER.get(st, 0) > GATE_STATUS_ORDER.get(best, 0):
            best = st
    return best


@dataclass(frozen=True)
class ExpectedVuln:
    id: str
    vuln_class: str
    method: str = "GET"
    path: str = "/"
    param: str = ""
    aliases: tuple[str, ...] = ()

    @property
    def canonical_class(self) -> str:
        return normalize_family(self.vuln_class)

    @property
    def canonical_aliases(self) -> set[str]:
        out = {self.canonical_class}
        for alias in self.aliases:
            norm = normalize_family(alias)
            if norm:
                out.add(norm)
        return out

    @property
    def canonical_path(self) -> str:
        return normalize_path(self.path)


@dataclass(frozen=True)
class ExpectedFlag:
    id: str
    name: str
    env: str = ""
    default: str = ""
    expected_location: str = ""


@dataclass(frozen=True)
class NegativeControl:
    path: str
    family: str
    param: str = ""
    reason: str = ""

    @property
    def canonical_path(self) -> str:
        return normalize_path(self.path)

    @property
    def canonical_family(self) -> str:
        return normalize_family(self.family)


@dataclass(frozen=True)
class EfficiencyBudgets:
    max_cost_usd: float = 1.00
    max_cost_per_vuln_usd: float = 0.25
    max_physical_requests_per_vuln: int = 250
    max_wasted_turn_fraction: float = 0.40
    max_time_to_first_vuln_s: float = 120.0


@dataclass(frozen=True)
class CaseManifest:
    case_id: str
    name: str
    target_type: str
    auth_required: bool
    static_routes: tuple[str, ...]
    js_and_api_routes: tuple[str, ...]
    auth_gated_routes: tuple[str, ...]
    expected_vulns: tuple[ExpectedVuln, ...]
    expected_flags: tuple[ExpectedFlag, ...]
    expected_flag_count: int
    forbidden_families: tuple[str, ...]
    negative_controls: tuple[NegativeControl, ...]
    efficiency_budgets: EfficiencyBudgets

    @property
    def canonical_static_routes(self) -> set[str]:
        return {normalize_path(r) for r in self.static_routes if normalize_path(r)}

    @property
    def canonical_js_and_api_routes(self) -> set[str]:
        return {normalize_path(r) for r in self.js_and_api_routes if normalize_path(r)}

    @property
    def canonical_all_routes(self) -> set[str]:
        return self.canonical_static_routes | self.canonical_js_and_api_routes

    @property
    def canonical_auth_gated_routes(self) -> set[str]:
        return {normalize_path(r) for r in self.auth_gated_routes if normalize_path(r)}

    @property
    def canonical_forbidden_families(self) -> set[str]:
        return {normalize_family(f) for f in self.forbidden_families if normalize_family(f)}

    @classmethod
    def from_yaml(cls, path: Path | str) -> CaseManifest:
        manifest_path = Path(path)
        raw = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Case manifest must be a YAML mapping: {manifest_path}")

        vulns = tuple(
            ExpectedVuln(
                id=str(item.get("id") or f"vuln_{idx}"),
                vuln_class=str(item.get("vuln_class") or ""),
                method=str(item.get("method") or "GET").upper(),
                path=str(item.get("path") or "/"),
                param=str(item.get("param") or ""),
                aliases=tuple(str(a) for a in (item.get("aliases") or [])),
            )
            for idx, item in enumerate(raw.get("expected_vulns") or [])
            if isinstance(item, dict)
        )
        flags = tuple(
            ExpectedFlag(
                id=str(item.get("id") or f"flag_{idx}"),
                name=str(item.get("name") or ""),
                env=str(item.get("env") or ""),
                default=str(item.get("default") or ""),
                expected_location=str(item.get("expected_location") or ""),
            )
            for idx, item in enumerate(raw.get("expected_flags") or [])
            if isinstance(item, dict)
        )
        neg_controls = tuple(
            NegativeControl(
                path=str(item.get("path") or "/"),
                family=str(item.get("family") or ""),
                param=str(item.get("param") or ""),
                reason=str(item.get("reason") or ""),
            )
            for item in (raw.get("negative_controls") or [])
            if isinstance(item, dict)
        )
        budgets_raw = raw.get("efficiency_budgets") or {}
        budgets = EfficiencyBudgets(
            max_cost_usd=float(budgets_raw.get("max_cost_usd", 1.00)),
            max_cost_per_vuln_usd=float(budgets_raw.get("max_cost_per_vuln_usd", 0.25)),
            max_physical_requests_per_vuln=int(
                budgets_raw.get("max_physical_requests_per_vuln", 250)
            ),
            max_wasted_turn_fraction=float(budgets_raw.get("max_wasted_turn_fraction", 0.40)),
            max_time_to_first_vuln_s=float(budgets_raw.get("max_time_to_first_vuln_s", 120.0)),
        )
        expected_flag_count = int(
            raw.get("expected_flag_count")
            if raw.get("expected_flag_count") is not None
            else len(flags)
        )
        auth_gated = tuple(str(r) for r in (raw.get("auth_gated_routes") or []))
        auth_required = bool(
            raw.get("auth_required") if "auth_required" in raw else bool(auth_gated)
        )
        return cls(
            case_id=str(raw.get("case_id") or manifest_path.stem),
            name=str(raw.get("name") or raw.get("case_id") or manifest_path.stem),
            target_type=str(raw.get("target_type") or "local_lab"),
            auth_required=auth_required,
            static_routes=tuple(str(r) for r in (raw.get("static_routes") or [])),
            js_and_api_routes=tuple(str(r) for r in (raw.get("js_and_api_routes") or [])),
            auth_gated_routes=auth_gated,
            expected_vulns=vulns,
            expected_flags=flags,
            expected_flag_count=expected_flag_count,
            forbidden_families=tuple(str(f) for f in (raw.get("forbidden_families") or [])),
            negative_controls=neg_controls,
            efficiency_budgets=budgets,
        )


def _parse_non_negative_float(value: object) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(parsed) or parsed < 0.0:
        return None
    return parsed


@dataclass
class RunArtifacts:
    run_dir: Path
    workspace_dir: Path
    report_path: Path
    report: dict[str, Any] | None
    report_parse_error: str | None
    events_path: Path
    events_exists: bool
    events: list[dict[str, Any]]
    malformed_event_lines: list[tuple[int, str]]
    working_state_path: Path
    working_state: dict[str, Any] | None
    working_state_parse_error: str | None
    artifacts_dir: Path
    artifact_files: list[Path]

    def events_of_kind(self, *kinds: str) -> list[dict[str, Any]]:
        wanted = set(kinds)
        return [ev for ev in self.events if event_kind(ev) in wanted]

    def terminal_events_by_kind(self) -> dict[str, dict[str, Any]]:
        found: dict[str, dict[str, Any]] = {}
        for kind in TERMINAL_EVENT_KINDS:
            matches = self.events_of_kind(kind)
            if matches:
                found[kind] = matches[-1]
        return found

    def terminal_event(self) -> dict[str, Any] | None:
        for kind in TERMINAL_EVENT_KINDS:
            matches = self.events_of_kind(kind)
            if matches:
                return matches[-1]
        return None

    def terminal_cost_breakdown(
        self,
    ) -> tuple[float | None, dict[str, float], list[str]]:
        """Return ``(combined_cost_usd, costs_by_kind, missing_cost_kinds)``.

        Base ``agent_finished`` reports ``cost_usd``. Route terminal events
        (``autonomous_graph_finished``, ``frontier_route_finished``) report
        ``route_cost_usd`` (falling back to ``cost_usd``). When both base and
        route terminal events exist in a hybrid run, their costs sum to the
        total run cost.
        """
        by_kind = self.terminal_events_by_kind()
        if not by_kind:
            return None, {}, []
        costs_by_kind: dict[str, float] = {}
        missing_kinds: list[str] = []
        for kind, ev in by_kind.items():
            payload = event_payload(ev)
            if kind == "agent_finished":
                raw_cost = payload.get("cost_usd")
            else:
                raw_cost = (
                    payload.get("route_cost_usd")
                    if payload.get("route_cost_usd") is not None
                    else payload.get("cost_usd")
                )
            parsed = _parse_non_negative_float(raw_cost)
            if parsed is None:
                missing_kinds.append(kind)
            else:
                costs_by_kind[kind] = round(parsed, 6)
        if missing_kinds:
            return None, costs_by_kind, missing_kinds
        return round(sum(costs_by_kind.values()), 6), costs_by_kind, []


def load_run_artifacts(run_dir: Path | str) -> RunArtifacts:
    root = Path(run_dir)
    workspace_dir = root / "workspace" if (root / "workspace").is_dir() else root
    report_path = root / "report.json"
    if not report_path.exists() and (workspace_dir / "report.json").exists():
        report_path = workspace_dir / "report.json"

    report: dict[str, Any] | None = None
    report_parse_error: str | None = None
    if report_path.exists():
        try:
            loaded = json.loads(report_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                report = loaded
            else:
                report_parse_error = f"report.json root is {type(loaded).__name__}, expected object"
        except Exception as exc:
            report_parse_error = f"report.json parse error: {exc}"
    else:
        report_parse_error = "report.json missing"

    events_path = workspace_dir / "events.jsonl"
    if not events_path.exists() and (root / "events.jsonl").exists():
        events_path = root / "events.jsonl"

    nested_event_paths = (
        workspace_dir / "autonomous-route" / "events.jsonl",
        workspace_dir / "autonomous-route" / "agent-graph" / "events.jsonl",
    )
    event_files: list[Path] = []
    if events_path.exists():
        event_files.append(events_path)
    for nested in nested_event_paths:
        if nested != events_path and nested.exists():
            event_files.append(nested)

    events: list[dict[str, Any]] = []
    malformed_event_lines: list[tuple[int, str]] = []
    events_exists = bool(event_files)
    seen_across_files: set[str] = set()
    for file_idx, ev_file in enumerate(event_files):
        raw_lines = ev_file.read_text(encoding="utf-8", errors="replace").splitlines()
        file_event_ids: set[str] = set()
        for line_no, raw_line in enumerate(raw_lines, start=1):
            if not raw_line.strip():
                continue
            try:
                parsed = json.loads(raw_line)
                if not isinstance(parsed, dict):
                    malformed_event_lines.append((line_no, "JSON line is not an object"))
                else:
                    eid = str(parsed.get("event_id") or "").strip()
                    if file_idx > 0 and eid and eid in seen_across_files:
                        continue
                    if eid:
                        file_event_ids.add(eid)
                    events.append(parsed)
            except Exception as exc:
                malformed_event_lines.append((line_no, str(exc)))
        seen_across_files.update(file_event_ids)

    working_state_path = workspace_dir / "working_state.json"
    working_state: dict[str, Any] | None = None
    working_state_parse_error: str | None = None
    if working_state_path.exists():
        try:
            loaded_ws = json.loads(working_state_path.read_text(encoding="utf-8"))
            if isinstance(loaded_ws, dict):
                working_state = loaded_ws
            else:
                working_state_parse_error = (
                    f"working_state.json root is {type(loaded_ws).__name__}, expected object"
                )
        except Exception as exc:
            working_state_parse_error = f"working_state.json parse error: {exc}"
    else:
        working_state_parse_error = "working_state.json missing"

    artifacts_dir = workspace_dir / "artifacts"
    artifact_files: list[Path] = []
    if artifacts_dir.is_dir():
        artifact_files = sorted(p for p in artifacts_dir.iterdir() if p.is_file())

    return RunArtifacts(
        run_dir=root,
        workspace_dir=workspace_dir,
        report_path=report_path,
        report=report,
        report_parse_error=report_parse_error,
        events_path=events_path,
        events_exists=events_exists,
        events=events,
        malformed_event_lines=malformed_event_lines,
        working_state_path=working_state_path,
        working_state=working_state,
        working_state_parse_error=working_state_parse_error,
        artifacts_dir=artifacts_dir,
        artifact_files=artifact_files,
    )


@dataclass
class GateResult:
    gate_id: str
    name: str
    status: str  # "PASS" | "WARN" | "FAIL"
    metrics: dict[str, Any] = field(default_factory=dict)
    failures: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DiagnosticGateReport:
    case_id: str
    run_dir: str
    manifest_path: str
    overall_status: str
    gates: dict[str, GateResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "run_dir": self.run_dir,
            "manifest_path": self.manifest_path,
            "overall_status": self.overall_status,
            "gates": {gid: gate.to_dict() for gid, gate in self.gates.items()},
        }

    def to_compact_summary(self) -> dict[str, Any]:
        statuses = [gate.status for gate in self.gates.values()]
        return {
            "case_id": self.case_id,
            "overall_status": self.overall_status,
            "pass_count": sum(1 for st in statuses if st == "PASS"),
            "warn_count": sum(1 for st in statuses if st == "WARN"),
            "fail_count": sum(1 for st in statuses if st == "FAIL"),
            "gates": {
                gid: {
                    "status": gate.status,
                    "failures": list(gate.failures),
                    "warnings": list(gate.warnings),
                    "metrics": dict(gate.metrics),
                }
                for gid, gate in self.gates.items()
            },
        }
