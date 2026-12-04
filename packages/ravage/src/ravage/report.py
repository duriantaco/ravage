from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import stat
from collections import Counter
from collections.abc import Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from importlib import import_module
from typing import TYPE_CHECKING, Any, Literal, Self, cast
from urllib.parse import unquote, urlsplit, urlunsplit

from ravage.finding_evidence import confirmed_finding_evidence_failures
from ravage.hosting_layer import HOSTING_LAYER_EVENT_KIND, run_configured_hosting_layer_agent
from ravage.outcome_evidence import load_run_outcome, load_validated_captured_flags
from ravage.report_io import atomic_write_private_report
from ravage.report_sarif import (
    VULNERABILITY_METADATA,  # noqa: F401 - re-exported for callers
    VulnerabilityMetadata,
    build_source_location_index,
    calculate_cvss_v3_base_score,
    sarif_from_report,
    validate_source_location,
    vulnerability_metadata_for,
)
from ravage.run_data.brief import load_engagement_brief
from ravage.run_data.redaction import redact_sensitive
from ravage.run_data.run_manifest import read_manifest
from ravage.scan_coverage import MAX_PROBE_RECORDS, ProbeDisposition
from ravage.traffic.manifest import (
    TrafficRunError,
    TrafficRunManifest,
    read_traffic_manifest,
    resolve_workspaces,
)
from ravage.traffic.policy import TrafficPolicyError, load_traffic_policy_snapshot
from ravage.traffic.provenance import TrafficProvenanceError, load_traffic_provenance
from ravage.traffic.redaction import REDACTED_URL, sanitize_url
from ravage.traffic.store import TrafficStore, TrafficStoreError

if TYPE_CHECKING:
    from pathlib import Path
    from uuid import UUID

    from pentest_schemas import EngagementBrief, Scope

    from ravage.traffic.policy import TrafficPolicyController
    from ravage.traffic.provenance import AgentHttpEvidenceLink

REPORT_SCHEMA_VERSION = "2026-09-05"
PRO_REPORT_MODULE = "ravage_pro.report"
PRO_REPORT_SUFFIXES = frozenset({".pdf", ".docx"})
CORE_REPORT_SUFFIXES = frozenset({"", ".md", ".json", ".sarif"})

_PATH_SEPARATOR_RE = re.compile(r"([/\\\\]+)")
_GRAPH_MARKER_MAX_BYTES = 262_144
_EVENT_WORKSPACE_MARKERS = (
    "working_state.json",
    "transcript.jsonl",
    "scan-summary.json",
    "graph-state.json",
    "remote-graph-state.json",
)
type _ExpectedTrafficBoundary = tuple[
    str,
    str | None,
    str,
    tuple[str, ...],
    tuple[str, ...],
]

_SEVERITY_ORDER = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
    "Informational": 0,
}

FAIL_ON_EXIT_CODE = 1
FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "info", "informational")
FAIL_ON_SEVERITY_ALIASES = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
    "informational": "Informational",
}
_SOURCE_CANDIDATE_ID_RE = re.compile(r"^src-[0-9a-f]{24}$")
_MIN_TIMESTAMPS_FOR_ELAPSED = 2
_MAX_CVSS_SCORE = 10.0


@dataclass(frozen=True, slots=True)
class FailOnGateResult:
    """Deterministic result of evaluating a CI --fail-on severity threshold."""

    threshold: str
    triggered: bool
    matched_count: int
    highest_severity: str | None
    matched_finding_ids: tuple[str, ...]


def normalize_fail_on_severity(value: str) -> str:
    """Normalize a --fail-on severity token or raise ValueError/TypeError."""
    if not isinstance(value, str):
        msg = f"unsupported --fail-on severity: {value!r}"
        raise TypeError(msg)
    cleaned = value.strip().casefold()
    canonical = FAIL_ON_SEVERITY_ALIASES.get(cleaned)
    if canonical is None:
        choices = ", ".join(FAIL_ON_CHOICES)
        msg = f"unsupported --fail-on severity {value!r}; expected one of: {choices}"
        raise ValueError(msg)
    return canonical


def evaluate_fail_on_gate(
    findings: Sequence[Mapping[str, Any]],
    *,
    threshold: str,
) -> FailOnGateResult:
    """Evaluate confirmed findings against a CI severity gate threshold."""
    canonical_threshold = normalize_fail_on_severity(threshold)
    threshold_rank = _SEVERITY_ORDER[canonical_threshold]
    matched_count = 0
    highest_severity: str | None = None
    highest_rank = -1
    matched_ids: list[str] = []

    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        if str(finding.get("status") or "").strip().lower() != "confirmed":
            continue
        raw_sev = str(finding.get("severity") or "").strip().casefold()
        canonical_sev = FAIL_ON_SEVERITY_ALIASES.get(raw_sev, "Informational")
        rank = _SEVERITY_ORDER.get(canonical_sev, 0)
        if rank >= threshold_rank:
            matched_count += 1
            if rank > highest_rank:
                highest_rank = rank
                highest_severity = canonical_sev
            finding_id = str(finding.get("finding_id") or "").strip()
            if finding_id:
                matched_ids.append(finding_id)

    return FailOnGateResult(
        threshold=canonical_threshold,
        triggered=matched_count > 0,
        matched_count=matched_count,
        highest_severity=highest_severity,
        matched_finding_ids=tuple(matched_ids),
    )

_VULN_SEVERITY = {
    "auth_bypass": "Critical",
    "command_injection": "Critical",
    "rce": "Critical",
    "ssti": "Critical",
    "insecure_deserialization": "Critical",
    "sqli": "High",
    "sql_injection": "High",
    "blind_sqli": "High",
    "nosql_injection": "High",
    "file_upload": "High",
    "idor": "High",
    "bola": "High",
    "bfla": "High",
    "jwt": "High",
    "lfi": "High",
    "path_traversal": "High",
    "ssrf": "High",
    "xxe": "High",
    "mass_assignment": "High",
    "prototype_pollution": "High",
    "business_logic": "Medium",
    "cors": "Medium",
    "csrf": "Medium",
    "graphql": "Medium",
    "http_request_smuggling": "Medium",
    "open_redirect": "Medium",
    "race_condition": "Medium",
    "xss": "Medium",
    "dom_xss": "Medium",
    "information_disclosure": "Low",
}

_REMEDIATIONS = {
    "auth_bypass": (
        "Enforce server-side authorization checks on every protected action and "
        "remove trust in client-controlled identity signals."
    ),
    "bfla": (
        "Enforce explicit role and permission checks server-side on every administrative "
        "and privileged API endpoint using deny-by-default authorization policies."
    ),
    "blind_sqli": (
        "Use parameterized queries or safe ORM bindings for every database call, validate "
        "expected input types, and avoid exposing query timing or boolean state differences."
    ),
    "bola": (
        "Authorize every object access against the authenticated principal and tenant "
        "boundary before returning or mutating data."
    ),
    "business_logic": (
        "Enforce workflow invariants, state-machine transitions, and pricing or quota "
        "checks authoritatively on the server rather than trusting client-supplied state."
    ),
    "command_injection": (
        "Avoid shell execution for user-controlled input; use allowlisted arguments, "
        "structured APIs, and strict escaping where execution is unavoidable."
    ),
    "cors": (
        "Configure Access-Control-Allow-Origin with a strict allowlist of trusted origins, "
        "never reflect arbitrary Origin headers, and avoid combining wildcards with credentials."
    ),
    "csrf": (
        "Enforce synchronizer or double-submit anti-CSRF tokens on all state-changing "
        "requests, set SameSite=Lax or Strict on session cookies, and validate Origin headers."
    ),
    "dom_xss": (
        "Avoid dangerous DOM sinks such as innerHTML and eval with untrusted input; use "
        "textContent, safe templating APIs, DOM sanitization, and a strict Content Security Policy."
    ),
    "file_upload": (
        "Validate uploaded file type and content, store uploads outside the web root, "
        "randomize names, and disable script execution in upload paths."
    ),
    "graphql": (
        "Disable introspection in production where unnecessary, enforce query depth and "
        "complexity limits, and apply per-field authorization checks on every resolver."
    ),
    "http_request_smuggling": (
        "Normalize HTTP framing across reverse proxies and backends, reject ambiguous "
        "Content-Length and Transfer-Encoding combinations, and prefer end-to-end HTTP/2."
    ),
    "idor": (
        "Authorize every object access against the authenticated principal before "
        "returning or mutating data."
    ),
    "information_disclosure": (
        "Remove sensitive internals, stack traces, debug endpoints, and secret material "
        "from responses, and return minimal structured error messages."
    ),
    "insecure_deserialization": (
        "Avoid deserializing untrusted native object graphs; use safe data-only formats "
        "such as JSON with strict schema validation and cryptographic integrity checks."
    ),
    "jwt": (
        "Use strong signing keys, reject algorithm confusion, validate all claims, "
        "and rotate exposed secrets."
    ),
    "lfi": (
        "Normalize paths, enforce an allowlist of readable files, and keep user input "
        "out of filesystem joins."
    ),
    "mass_assignment": (
        "Bind request payloads to explicit allowlisted DTO fields rather than directly "
        "updating internal model attributes or privileged properties."
    ),
    "nosql_injection": (
        "Reject untrusted query operator objects, coerce and validate parameter types "
        "strictly, and construct database queries with explicit field bindings."
    ),
    "open_redirect": (
        "Restrict redirect targets to relative application paths or an explicit allowlist "
        "of trusted destinations, and reject protocol-relative or external URLs."
    ),
    "path_traversal": (
        "Normalize and constrain requested paths to an allowlisted base directory "
        "before file access."
    ),
    "prototype_pollution": (
        "Reject __proto__, constructor, and prototype keys during recursive object merges, "
        "use null-prototype maps for untrusted dictionaries, and validate input schemas."
    ),
    "race_condition": (
        "Enforce atomic database transactions, row-level locking or unique idempotency "
        "constraints, and serializable state checks around concurrent sensitive operations."
    ),
    "rce": (
        "Eliminate dynamic code evaluation and unsafe command execution on untrusted input; "
        "enforce strict input allowlists and run services with least-privilege sandboxing."
    ),
    "sqli": (
        "Use parameterized queries or safe ORM bindings for every database call and "
        "remove string-concatenated SQL."
    ),
    "sql_injection": (
        "Use parameterized queries or safe ORM bindings for every database call and "
        "remove string-concatenated SQL."
    ),
    "ssrf": (
        "Validate outbound destinations with allowlists, block private/link-local "
        "ranges, and isolate metadata or internal services."
    ),
    "ssti": (
        "Do not render user input as templates; sandbox the engine and pass untrusted "
        "data only as escaped variables."
    ),
    "xss": (
        "Apply context-aware output encoding, sanitize HTML input, and enforce a "
        "restrictive Content Security Policy."
    ),
    "xxe": "Disable external entity resolution and DTD processing in XML parsers.",
}


@dataclass(frozen=True)
class _AuditSourceHealth:
    status: Literal["not_requested", "available", "missing", "unreadable", "invalid_records"]
    rows_loaded: int = 0
    rejected_rows: int = 0

    @property
    def complete(self) -> bool:
        return self.status in {"not_requested", "available"}

    def to_json(self) -> dict[str, Any]:
        return {
            "expected": self.status != "not_requested",
            "status": self.status,
            "rows_loaded": self.rows_loaded,
            "rejected_rows": self.rejected_rows,
        }


@dataclass(frozen=True)
class _AuditFindingsSource(_AuditSourceHealth):
    findings: list[dict[str, Any]] = field(default_factory=list)
    finding_ids: set[str] = field(default_factory=set)

    def to_json(self) -> dict[str, Any]:
        return {
            "expected": self.status != "not_requested",
            "status": self.status,
            "confirmed_rows_loaded": self.rows_loaded,
            "accepted_findings": len(self.findings),
            "rejected_rows": self.rejected_rows,
        }


@dataclass(frozen=True)
class _AuditLogSource(_AuditSourceHealth):
    lifecycle_events: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class _EventSourceHealth:
    path: Path
    status: Literal["not_requested", "available", "missing", "unreadable", "invalid_records"]
    events: list[dict[str, Any]] = field(default_factory=list)
    parse_errors: int = 0

    @property
    def complete(self) -> bool:
        return self.status in {"not_requested", "available"}

    def to_json(self) -> dict[str, Any]:
        return {
            "events_path": str(self.path),
            "expected": self.status != "not_requested",
            "status": self.status,
            "events_loaded": len(self.events),
            "parse_errors": self.parse_errors,
        }


class ProFeatureRequiredError(RuntimeError):
    """Raised when a report output requires a separately licensed Pro package."""

    def __init__(
        self,
        message: str = (
            ".pdf/.docx professional report export requires Ravage Pro. "
            "Install the proprietary ravage-pro package or write .md/.json/.sarif from core."
        ),
    ) -> None:
        super().__init__(message)

    @classmethod
    def package_missing(cls) -> Self:
        msg = "professional report export requires the proprietary ravage-pro package"
        return cls(msg)

    @classmethod
    def missing_writer(cls) -> Self:
        msg = f"{PRO_REPORT_MODULE}.write_professional_report is not available"
        return cls(msg)


def write_pentest_report(  # noqa: PLR0913
    *,
    brief_path: Path,
    target_url: str,
    workspace_dir: Path,
    output_path: Path,
    status: str | None,
    completed: bool,
    audit_db_path: Path | None = None,
    error: str | None = None,
    source_root: Path | None = None,
) -> dict[str, Any]:
    """
    Build and write a deterministic pentest report for a completed run.

    The primary output is selected by ``output_path``:
    - ``.md`` or no suffix writes Markdown and a sibling JSON summary.
    - ``.json`` writes JSON and a sibling Markdown report.
    - ``.sarif`` exports confirmed findings directly from saved evidence.
    - ``.pdf``/``.docx`` delegates to the optional Ravage Pro report package.
    """
    ensure_report_output_supported(output_path)
    suffix = output_path.suffix.lower()
    report = build_pentest_report(
        brief_path=brief_path,
        target_url=target_url,
        workspace_dir=workspace_dir,
        status=status,
        completed=completed,
        audit_db_path=audit_db_path,
        error=error,
        source_root=source_root,
    )
    if suffix == ".sarif":
        report["artifacts"] = redact_report_payload({"sarif_report_path": str(output_path)})
        sarif = sarif_from_report(report)
        atomic_write_private_report(output_path, json.dumps(sarif, indent=2) + "\n")
        return report
    output_path.parent.mkdir(parents=True, exist_ok=True)
    json_path = output_path.with_suffix(".json")
    markdown_path = output_path.with_suffix(".md")
    pro_path: Path | None = None

    if suffix == ".json":
        json_path = output_path
    elif suffix in PRO_REPORT_SUFFIXES:
        pro_path = output_path
    else:
        markdown_path = output_path if suffix in {"", ".md"} else output_path.with_suffix(".md")

    report["artifacts"] = {
        "json_report_path": str(json_path),
        "markdown_report_path": str(markdown_path),
        "professional_report_path": str(pro_path) if pro_path else "",
    }
    report = redact_report_payload(report)
    markdown = render_markdown_report(report)
    atomic_write_private_report(markdown_path, markdown)
    if pro_path is not None:
        report["artifacts"].update(
            _write_professional_report(report=report, markdown=markdown, output_path=pro_path)
        )
    report = redact_report_payload(report)
    atomic_write_private_report(json_path, json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def ensure_report_output_supported(output_path: Path) -> None:
    suffix = output_path.suffix.lower()
    if suffix in CORE_REPORT_SUFFIXES:
        return
    if suffix not in PRO_REPORT_SUFFIXES:
        msg = (
            f"unsupported report output suffix {suffix!r}; use .md/.json/.sarif in core "
            "or .pdf/.docx with Ravage Pro"
        )
        raise ValueError(msg)
    if pro_report_available():
        return
    raise ProFeatureRequiredError


def pro_report_available() -> bool:
    return _load_pro_report_module() is not None


def collect_live_report_hosting(  # noqa: PLR0913
    *,
    brief: EngagementBrief,
    target_url: str,
    workspace_dir: Path,
    traffic_policy: TrafficPolicyController,
    report_path: Path | None,
    allow_remote_target: bool,
    managed_identity: bool,
) -> None:
    """Collect optional hosting evidence during a live run, before terminal accounting."""
    if not allow_remote_target or managed_identity or report_path is None:
        return
    if report_path.suffix.lower() != ".sarif":
        _run_hosting_layer_report_agent(
            brief=brief,
            target_url=target_url,
            workspace_dir=workspace_dir,
            traffic_policy=traffic_policy,
        )


def _run_hosting_layer_report_agent(
    *,
    brief: EngagementBrief,
    target_url: str,
    workspace_dir: Path,
    traffic_policy: TrafficPolicyController,
) -> None:
    try:
        run_configured_hosting_layer_agent(
            brief=brief,
            target_url=target_url,
            workspace_dir=workspace_dir,
            traffic_policy=traffic_policy,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        # Hosting checks are an informational report appendage; never let DNS,
        # curl, or filesystem failures block the primary localhost assessment report.
        return


def _write_professional_report(
    *,
    report: dict[str, Any],
    markdown: str,
    output_path: Path,
) -> dict[str, str]:
    module = _load_pro_report_module()
    if module is None:
        raise ProFeatureRequiredError.package_missing()
    writer = getattr(module, "write_professional_report", None)
    if not callable(writer):
        raise ProFeatureRequiredError.missing_writer()
    result = writer(report=report, markdown=markdown, output_path=output_path)
    if isinstance(result, dict):
        return {str(key): str(value) for key, value in result.items()}
    return {"professional_report_path": str(output_path)}


def _load_pro_report_module() -> object | None:
    try:
        return import_module(PRO_REPORT_MODULE)
    except ModuleNotFoundError as exc:
        missing = str(exc.name or "")
        if missing == "ravage_pro" or missing.startswith("ravage_pro."):
            return None
        raise


def _attach_finding_source_locations(
    findings: list[dict[str, Any]],
    *,
    source_root: Path | None,
    workspace_dir: Path,
) -> None:
    source_map_artifact = workspace_dir / "artifacts" / "source-map.json"
    if not findings or (source_root is None and not source_map_artifact.is_file()):
        return
    location_index = build_source_location_index(
        source_root=source_root,
        workspace_dir=workspace_dir,
    )
    for finding in findings:
        if source_root is None and not (
            finding.get("source_candidate_ids") or finding.get("source_location")
        ):
            continue
        resolved_loc = location_index.resolve(finding)
        if resolved_loc is not None:
            finding["source_location"] = resolved_loc.to_json()
        elif source_root is not None:
            finding.pop("source_location", None)


def _apply_untracked_hosting_checks(
    traffic_accounting: dict[str, Any],
    scan_coverage: dict[str, Any],
    events: list[dict[str, Any]],
) -> None:
    if traffic_accounting.get("status") == "exact":
        # Older runs collected hosting checks after the final ledger snapshot.
        # Events may be mirrored in multiple evidence streams.
        known_hosting_checks = max(
            (
                len(_list(_dict(event.get("payload")).get("checks")))
                for event in events
                if event.get("kind") == HOSTING_LAYER_EVENT_KIND
            ),
            default=0,
        )
        if known_hosting_checks:
            traffic_accounting.update(
                status="lower_bound",
                unmetered_action_count=known_hosting_checks,
                untracked_hosting_checks=True,
            )
    if traffic_accounting.get("untracked_hosting_checks") and scan_coverage["status"] in {
        "complete",
        "partial",
    }:
        scan_coverage["status"] = "partial"
        scan_coverage["limitations"] = _dedupe_strings(
            [*scan_coverage["limitations"], "untracked_hosting_checks"]
        )
        scan_traffic = scan_coverage.setdefault("traffic", {})
        if scan_traffic.get("accounting_status") != "unavailable":
            scan_traffic["accounting_status"] = "lower_bound"
        scan_traffic["unmetered_action_count"] = traffic_accounting["unmetered_action_count"]


def build_pentest_report(  # noqa: PLR0913
    *,
    brief_path: Path,
    target_url: str,
    workspace_dir: Path,
    status: str | None,
    completed: bool,
    audit_db_path: Path | None = None,
    error: str | None = None,
    source_root: Path | None = None,
) -> dict[str, Any]:
    brief = load_engagement_brief(brief_path)
    event_sources = _load_run_events(workspace_dir, audit_requested=audit_db_path is not None)
    event_streams = [
        _engagement_events(source.events, brief.engagement_id) for source in event_sources
    ]
    events = [event for stream in event_streams for event in stream]
    audit_log_source = _audit_log_health(audit_db_path, engagement_id=brief.engagement_id)
    lifecycle_streams = [*event_streams, audit_log_source.lifecycle_events]
    if status is None:
        latest = _latest_lifecycle_events(lifecycle_streams, _REPORT_LIFECYCLE_KINDS)
        states = {_event_report_status(event) for event in latest}
        status, completed = states.pop() if len(states) == 1 else ("incomplete", False)
    parse_errors = sum(source.parse_errors for source in event_sources)
    event_paths = [
        source.path for source in event_sources if source.status in {"available", "invalid_records"}
    ]
    manifest = read_manifest(workspace_dir.parent)
    flags = load_validated_captured_flags(
        db_path=audit_db_path,
        workspace_path=workspace_dir,
        engagement_id=brief.engagement_id,
    )
    audit_source = _audit_findings(
        audit_db_path,
        scope=brief.scope,
        engagement_id=brief.engagement_id,
    )
    findings = list(audit_source.findings)
    event_findings, rejected_confirmed_events = _confirmed_findings(
        events,
        scope=brief.scope,
        engagement_id=brief.engagement_id,
    )
    findings.extend(
        item for item in event_findings if item["finding_id"] not in audit_source.finding_ids
    )
    findings = _dedupe_findings(findings)
    _attach_finding_source_locations(
        findings,
        source_root=source_root,
        workspace_dir=workspace_dir,
    )
    outcome = load_run_outcome(
        db_path=audit_db_path,
        workspace_path=workspace_dir,
        engagement_id=brief.engagement_id,
    ).to_json()
    work = _work_performed(events)
    recon = _recon_summary(events)
    hosting_layer = _hosting_layer_summary(events)
    proof_observations = _proof_observations(events)
    severity_counts = _severity_counts(findings)
    telemetry = _run_telemetry_summary(
        events,
        lifecycle_events=audit_log_source.lifecycle_events,
    )
    efficiency = _efficiency_summary(
        events,
        lifecycle_events=audit_log_source.lifecycle_events,
        engagement_id=brief.engagement_id,
        scope=brief.scope,
        fallback_turns=telemetry["turns"],
    )
    evidence_complete = (
        audit_source.complete
        and audit_log_source.complete
        and all(source.complete for source in event_sources)
        and rejected_confirmed_events == 0
    )
    recommendations = _recommendations(findings=findings, flags=flags)

    generated_at = datetime.now(UTC).isoformat()
    target = target_url or _target_from_events(events) or (manifest.target_url if manifest else "")
    agent_http_evidence = _agent_http_evidence_summary(
        workspace_dir,
        target_url=target,
        scope=brief.scope,
    )
    traffic_accounting = _traffic_accounting_summary(
        workspace_dir,
        events=events,
        target_url=target,
        scope=brief.scope,
    )
    scan_events = _latest_lifecycle_events(
        lifecycle_streams, {"scan_completed", "scan_started", "scan_failed", "scan_cancelled"}
    )
    scan_coverage = _scan_coverage_summary(workspace_dir, scan_events=scan_events)
    _apply_untracked_hosting_checks(traffic_accounting, scan_coverage, events)
    coverage_limited = scan_coverage["status"] in {"partial", "unavailable"}
    overall_risk = _overall_risk(
        findings=findings,
        flags=flags,
        status=status,
        evidence_complete=evidence_complete and not coverage_limited,
    )
    report = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": generated_at,
        "status": status,
        "completed": completed,
        "error": redact_sensitive(error or ""),
        "cost_usd": telemetry["cost_usd"],
        "cost_accounting_complete": telemetry["cost_accounting_complete"],
        "turns": telemetry["turns"],
        "elapsed_seconds": telemetry["elapsed_seconds"],
        "efficiency": efficiency,
        "run": {
            "workspace_dir": str(workspace_dir),
            "manifest_path": str(workspace_dir.parent / "run.json") if manifest else "",
            "run_id": manifest.run_id if manifest else "",
            "flag_found": bool(flags),
            "manifest_flag_found": bool(manifest.flag_found if manifest else False),
            "cost_usd": telemetry["cost_usd"],
            "cost_accounting_complete": telemetry["cost_accounting_complete"],
            "turns": telemetry["turns"],
            "elapsed_seconds": telemetry["elapsed_seconds"],
        },
        "engagement": _engagement_payload(brief, brief_path=brief_path, target_url=target),
        "executive_summary": {
            "overall_risk": overall_risk,
            "finding_count": len(findings),
            "captured_proof_count": len(flags),
            "outcome_stage": outcome["stage"],
            "outcome_evidence_count": outcome["evidence_count"],
            "summary": _executive_summary_text(
                status=status,
                completed=completed,
                overall_risk=overall_risk,
                finding_count=len(findings),
                flag_count=len(flags),
                error=error,
                evidence_complete=evidence_complete,
                coverage_limited=coverage_limited,
            ),
        },
        "reconnaissance": recon,
        "hosting_layer": hosting_layer,
        "findings": findings,
        "outcome": outcome,
        "severity_counts": severity_counts,
        "captured_proofs": {
            "count": len(flags),
            "masked": [_mask_proof(flag) for flag in flags],
            "handling": (
                "Exact proof strings and secret-shaped values are redacted from report artifacts."
            ),
        },
        "proof_observations": proof_observations,
        "traffic_accounting": traffic_accounting,
        "scan_coverage": scan_coverage,
        "agent_http_evidence": agent_http_evidence,
        "work_performed": work,
        "methodology": _methodology(work, recon),
        "recommendations": recommendations,
        "limitations": _limitations(brief),
        "evidence_handling": [
            "Report artifacts redact target proof strings and common secret formats.",
            "Evidence is derived from workspace events and the audit database when available.",
            "The report does not expand truncated artifacts into full response bodies.",
        ],
        "source_quality": {
            "status": "complete" if evidence_complete else "incomplete",
            "audit_source": audit_source.to_json(),
            "audit_log_source": audit_log_source.to_json(),
            "event_sources": [source.to_json() for source in event_sources],
            "events_path": str(workspace_dir / "events.jsonl"),
            "event_paths": [str(path) for path in event_paths],
            "events_loaded": len(events),
            "event_parse_errors": parse_errors,
            "rejected_confirmed_events": rejected_confirmed_events,
            "audit_db_path": str(audit_db_path) if audit_db_path else "",
        },
    }
    return redact_report_payload(report)


def canonical_report_status(status: str) -> tuple[str, bool]:
    if status in {"completed", "solved"}:
        return "completed", True
    if status in {"failed", "error"}:
        return "error", False
    if status in {"cancelled", "interrupted"}:
        return "interrupted", False
    return "incomplete", False


_FIXED_REPORT_STATUS = {
    "agent_started": "incomplete",
    "scan_started": "incomplete",
    "frontier_route_started": "incomplete",
    "autonomous_graph_started": "incomplete",
    "remote_autonomous_graph_started": "incomplete",
    "scan_completed": "completed",
    "scan_failed": "failed",
    "agent_failed": "failed",
    "frontier_route_failed": "failed",
    "autonomous_graph_failed": "failed",
    "scan_cancelled": "cancelled",
    "agent_cancelled": "cancelled",
    "frontier_route_cancelled": "cancelled",
    "autonomous_graph_cancelled": "cancelled",
}
_REPORT_LIFECYCLE_KINDS = _FIXED_REPORT_STATUS.keys() | {
    "agent_finished",
    "frontier_route_finished",
    "autonomous_graph_finished",
    "remote_autonomous_graph_finished",
}


def _event_report_status(event: dict[str, Any]) -> tuple[str, bool]:
    kind = event.get("kind")
    status = _FIXED_REPORT_STATUS.get(
        str(kind), str(_dict(event.get("payload")).get("status") or "")
    )
    return canonical_report_status(status)


def _engagement_events(
    events: list[dict[str, Any]], engagement_id: UUID | str
) -> list[dict[str, Any]]:
    selected = []
    expected = str(engagement_id)
    active = ""
    for event in events:
        outer = event.get("engagement_id")
        inner = _dict(event.get("payload")).get("engagement_id")
        owner = str(outer or inner or "")
        if event.get("kind") in _REPORT_LIFECYCLE_KINDS and str(event["kind"]).endswith("_started"):
            active = owner
        if outer and inner and outer != inner:
            continue
        if (owner or active or expected) == expected:
            selected.append(event)
    return selected


def _event_time(event: dict[str, Any]) -> datetime | None:
    try:
        timestamp = datetime.fromisoformat(str(event.get("timestamp") or ""))
    except ValueError:
        return None
    return timestamp if timestamp.tzinfo is not None else None


def _latest_lifecycle_events(
    streams: list[list[dict[str, Any]]], kinds: set[str]
) -> list[dict[str, Any]]:
    # Appended events within one stream are ordered, including legacy undated records.
    # Between streams, use recorded time. An ambiguous completion must stay incomplete.
    candidates = []
    for stream in streams:
        for event in reversed(stream):
            if isinstance(event.get("kind"), str) and event["kind"] in kinds:
                candidates.append(event)
                break
    dated = [(timestamp, event) for event in candidates if (timestamp := _event_time(event))]
    latest_time = max((timestamp for timestamp, _ in dated), default=None)
    return [event for event in candidates if _event_time(event) in (None, latest_time)]


_MODEL_REPLY_KINDS = frozenset({"model_reply_received", "model_replied"})
_EFFICIENCY_MODEL_REQUEST_KINDS = frozenset(
    {
        "model_request_started",
        "frontier_model_request_started",
        "autonomous_graph_model_request_started",
    }
)
_EFFICIENCY_MODEL_REPLY_KINDS = frozenset(
    {
        "model_reply_received",
        "model_replied",
        "frontier_model_reply_received",
        "autonomous_graph_model_reply_received",
    }
)
_ACTION_COMPLETION_KINDS = frozenset(
    {
        "tool_run_probe",
        "tool_http_request",
        "tool_run_command",
        "tool_run_python",
        "tool_validate_poc",
        "tool_oast_callback",
        "invalid_action",
    }
)
_WASTED_TURN_CLASSIFICATIONS = frozenset(
    {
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
)
_RUN_STARTED_KINDS = frozenset(
    {
        "agent_started",
        "scan_started",
        "frontier_route_started",
        "autonomous_graph_started",
        "remote_autonomous_graph_started",
    }
)
_RUN_TERMINAL_KINDS = frozenset(
    {
        "agent_finished",
        "agent_failed",
        "agent_cancelled",
        "frontier_route_finished",
        "frontier_route_failed",
        "frontier_route_cancelled",
        "autonomous_graph_finished",
        "autonomous_graph_failed",
        "autonomous_graph_cancelled",
        "remote_autonomous_graph_finished",
        "scan_completed",
        "scan_failed",
        "scan_cancelled",
    }
)
_TURN_EVENT_KINDS = frozenset(
    {
        "model_reply_received",
        "model_replied",
        "action_started",
        "agent_action_selected",
        "agent_attempt_recorded",
        "harness_turn_trace",
    }
)


def _non_negative_float(value: object) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        parsed = float(value)
        if math.isfinite(parsed) and parsed >= 0.0:
            return parsed
    return None


def _non_negative_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 0:
        return value
    return None


_ROUTE_FINISHED_KINDS = frozenset(
    {
        "frontier_route_finished",
        "autonomous_graph_finished",
        "remote_autonomous_graph_finished",
    }
)


@dataclass(slots=True)
class _TelemetryAccumulator:
    seen_reply_keys: set[str] = field(default_factory=set)
    reply_cost_sum: float = 0.0
    replies_count: int = 0
    replies_with_cost: int = 0
    replies_missing_or_unknown: int = 0
    seen_request_keys: set[str] = field(default_factory=set)
    request_started_count: int = 0
    latest_agent_finished: dict[str, Any] | None = None
    latest_route_costs: dict[str, float] = field(default_factory=dict)
    explicit_elapsed: float | None = None
    max_observed_turn: int = 0


def _telemetry_dedupe_key(event: dict[str, Any], payload: dict[str, Any]) -> str:
    return str(payload.get("model_request_id") or event.get("event_id") or "").strip()


def _record_model_reply_telemetry(
    acc: _TelemetryAccumulator,
    event: dict[str, Any],
    payload: dict[str, Any],
) -> bool:
    dedupe_key = _telemetry_dedupe_key(event, payload)
    if dedupe_key:
        if dedupe_key in acc.seen_reply_keys:
            return False
        acc.seen_reply_keys.add(dedupe_key)
    acc.replies_count += 1
    cost_val = _non_negative_float(payload.get("cost_usd"))
    cost_known = payload.get("cost_known")
    if cost_val is not None:
        acc.reply_cost_sum += cost_val
        acc.replies_with_cost += 1
    if cost_val is None or cost_known is False:
        acc.replies_missing_or_unknown += 1
    return True


def _record_model_request_telemetry(
    acc: _TelemetryAccumulator,
    event: dict[str, Any],
    payload: dict[str, Any],
) -> bool:
    dedupe_key = _telemetry_dedupe_key(event, payload)
    if dedupe_key:
        if dedupe_key in acc.seen_request_keys:
            return False
        acc.seen_request_keys.add(dedupe_key)
    acc.request_started_count += 1
    return True


def _record_route_cost_telemetry(
    acc: _TelemetryAccumulator,
    kind: str,
    payload: dict[str, Any],
) -> None:
    raw_cost = (
        payload.get("route_cost_usd")
        if payload.get("route_cost_usd") is not None
        else payload.get("cost_usd")
    )
    route_cost = _non_negative_float(raw_cost)
    if route_cost is not None:
        acc.latest_route_costs[kind] = route_cost


def _update_telemetry_progress(
    acc: _TelemetryAccumulator,
    kind: str,
    payload: dict[str, Any],
) -> None:
    if kind in _RUN_TERMINAL_KINDS:
        elapsed_val = _non_negative_float(payload.get("elapsed_seconds"))
        if elapsed_val is not None:
            acc.explicit_elapsed = round(elapsed_val, 3)
    if kind in _TURN_EVENT_KINDS:
        turn_val = _non_negative_int(payload.get("turn"))
        if turn_val is not None and turn_val > acc.max_observed_turn:
            acc.max_observed_turn = turn_val


def _record_run_telemetry_event(
    acc: _TelemetryAccumulator,
    event: dict[str, Any],
) -> None:
    kind = str(event.get("kind") or "")
    payload = _dict(event.get("payload"))
    if kind in _MODEL_REPLY_KINDS:
        if not _record_model_reply_telemetry(acc, event, payload):
            return
    elif kind == "model_request_started":
        if not _record_model_request_telemetry(acc, event, payload):
            return
    elif kind == "agent_finished":
        acc.latest_agent_finished = payload
    elif kind in _ROUTE_FINISHED_KINDS:
        _record_route_cost_telemetry(acc, kind, payload)
    _update_telemetry_progress(acc, kind, payload)


def _resolve_telemetry_cost(acc: _TelemetryAccumulator) -> float | None:
    finished_cost = (
        _non_negative_float(acc.latest_agent_finished.get("cost_usd"))
        if acc.latest_agent_finished is not None
        else None
    )
    route_has_cost = bool(acc.latest_route_costs)
    route_cost_total = sum(acc.latest_route_costs.values())
    if finished_cost is not None:
        combined_finished = finished_cost + (route_cost_total if route_has_cost else 0.0)
        if acc.replies_with_cost > 0 and (
            (combined_finished == 0.0 and acc.reply_cost_sum > 0.0)
            or acc.reply_cost_sum > combined_finished + 1e-5
        ):
            return round(acc.reply_cost_sum, 6)
        return round(combined_finished, 6)
    if acc.replies_with_cost > 0:
        return round(acc.reply_cost_sum, 6)
    if route_has_cost:
        return round(route_cost_total, 6)
    return None


def _resolve_telemetry_cost_complete(acc: _TelemetryAccumulator) -> bool:
    finished_complete = (
        acc.latest_agent_finished.get("cost_accounting_complete")
        if acc.latest_agent_finished is not None
        else None
    )
    if isinstance(finished_complete, bool):
        return finished_complete and acc.replies_missing_or_unknown == 0
    if acc.replies_count > 0:
        return acc.replies_missing_or_unknown == 0 and (
            acc.request_started_count == 0 or acc.replies_count >= acc.request_started_count
        )
    return False


def _resolve_telemetry_turns(acc: _TelemetryAccumulator) -> int:
    finished_turns = (
        _non_negative_int(acc.latest_agent_finished.get("turns"))
        if acc.latest_agent_finished is not None
        else None
    )
    if finished_turns is not None:
        return finished_turns
    if acc.max_observed_turn > 0:
        return acc.max_observed_turn
    return acc.replies_count


def _run_telemetry_summary(
    events: list[dict[str, Any]],
    *,
    lifecycle_events: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    all_events = [*events, *(lifecycle_events or [])]
    acc = _TelemetryAccumulator()
    for event in all_events:
        _record_run_telemetry_event(acc, event)
    elapsed_seconds = acc.explicit_elapsed
    if elapsed_seconds is None:
        elapsed_seconds = _elapsed_seconds_from_events(all_events)
    return {
        "cost_usd": _resolve_telemetry_cost(acc),
        "cost_accounting_complete": _resolve_telemetry_cost_complete(acc),
        "turns": _resolve_telemetry_turns(acc),
        "elapsed_seconds": elapsed_seconds,
    }


def _elapsed_seconds_from_events(events: list[dict[str, Any]]) -> float | None:
    started_times: list[datetime] = []
    terminal_times: list[datetime] = []
    all_times: list[datetime] = []
    for event in events:
        timestamp = _event_time(event)
        if timestamp is None:
            continue
        all_times.append(timestamp)
        kind = str(event.get("kind") or "")
        if kind in _RUN_STARTED_KINDS:
            started_times.append(timestamp)
        elif kind in _RUN_TERMINAL_KINDS:
            terminal_times.append(timestamp)
    if started_times and terminal_times:
        delta = (max(terminal_times) - min(started_times)).total_seconds()
        if delta >= 0.0:
            return round(delta, 3)
    if len(all_times) >= _MIN_TIMESTAMPS_FOR_ELAPSED:
        delta = (max(all_times) - min(all_times)).total_seconds()
        if delta >= 0.0:
            return round(delta, 3)
    return None


def _efficiency_summary(  # noqa: C901, PLR0912, PLR0915
    events: list[dict[str, Any]],
    *,
    lifecycle_events: list[dict[str, Any]] | None = None,
    engagement_id: UUID | str,
    scope: Scope | None = None,
    fallback_turns: int = 0,
) -> dict[str, Any]:
    all_events = [*events, *(lifecycle_events or [])]
    request_start_times: dict[str, datetime] = {}
    reply_end_times: dict[str, datetime] = {}
    reply_records: list[tuple[str, datetime | None, float | None]] = []
    seen_reply_keys: set[str] = set()
    input_tokens = 0
    cached_input_tokens = 0
    cache_creation_input_tokens = 0
    output_tokens = 0
    rate_cached_tokens = 0
    cache_denominator_tokens = 0
    model_calls = 0
    refusal_count = 0
    raw_refusal_failure_keys: set[str] = set()
    unkeyed_refusal_failures = 0
    parse_error_keys: set[str] = set()
    refusal_parse_exclusions: set[str] = set()

    action_start_times: dict[str, datetime] = {}
    action_attempt_end_times: dict[str, datetime] = {}
    action_tool_end_times: dict[str, datetime] = {}

    seen_attempt_ids: set[str] = set()
    attempts: list[dict[str, Any]] = []
    seen_tool_event_ids: set[str] = set()
    tool_events: list[dict[str, Any]] = []

    run_start_times: list[datetime] = []
    all_event_times: list[datetime] = []
    confirmed_finding_times: list[datetime] = []

    for event_idx, event in enumerate(all_events):
        kind = str(event.get("kind") or "")
        payload = _dict(event.get("payload"))
        timestamp = _event_time(event)
        if timestamp is not None:
            all_event_times.append(timestamp)
            if kind in _RUN_STARTED_KINDS:
                run_start_times.append(timestamp)

        if kind in {"invalid_action", "invalid_model_action"}:
            inv_action_id = str(payload.get("action_id") or "").strip()
            inv_req_id = str(payload.get("model_request_id") or "").strip()
            inv_event_id = str(event.get("event_id") or "").strip()
            inv_key = (
                f"action:{inv_action_id}"
                if inv_action_id
                else (
                    f"req:{inv_req_id}"
                    if inv_req_id
                    else (f"event:{inv_event_id}" if inv_event_id else f"idx:{event_idx}")
                )
            )
            error_text = str(payload.get("error") or "").strip().lower()
            if payload.get("refused") is True or error_text.startswith("model refused request"):
                if inv_action_id:
                    refusal_parse_exclusions.add(f"action:{inv_action_id}")
                if inv_req_id:
                    refusal_parse_exclusions.add(f"req:{inv_req_id}")
            else:
                parse_error_keys.add(inv_key)

        if kind in _EFFICIENCY_MODEL_REQUEST_KINDS:
            req_id = str(payload.get("model_request_id") or "").strip()
            if req_id and timestamp is not None:
                prev_start = request_start_times.get(req_id)
                if prev_start is None or timestamp < prev_start:
                    request_start_times[req_id] = timestamp
        elif kind in _EFFICIENCY_MODEL_REPLY_KINDS:
            req_id = str(payload.get("model_request_id") or "").strip()
            if req_id and timestamp is not None:
                prev_reply = reply_end_times.get(req_id)
                if prev_reply is None or timestamp < prev_reply:
                    reply_end_times[req_id] = timestamp
            dedupe_key = str(req_id or event.get("event_id") or "").strip()
            if dedupe_key:
                if dedupe_key in seen_reply_keys:
                    continue
                seen_reply_keys.add(dedupe_key)
            model_calls += 1
            if payload.get("refused") is True:
                refusal_count += 1
            in_tok = _non_negative_int(payload.get("input_tokens")) or 0
            cached_tok = (
                _non_negative_int(payload.get("cached_input_tokens"))
                or _non_negative_int(payload.get("cache_read_input_tokens"))
                or 0
            )
            cache_create_tok = _non_negative_int(payload.get("cache_creation_input_tokens")) or 0
            out_tok = _non_negative_int(payload.get("output_tokens")) or 0
            input_tokens += in_tok
            cached_input_tokens += cached_tok
            cache_creation_input_tokens += cache_create_tok
            output_tokens += out_tok

            is_disjoint_cache = (
                str(payload.get("provider") or "").strip().lower() == "anthropic"
                or "cache_read_input_tokens" in payload
                or cached_tok > in_tok
            )
            if is_disjoint_cache:
                rate_cached_tokens += cached_tok
                cache_denominator_tokens += in_tok + cached_tok + cache_create_tok
            else:
                rate_cached_tokens += min(cached_tok, in_tok)
                cache_denominator_tokens += in_tok

            explicit_s = _non_negative_float(payload.get("latency_s"))
            if explicit_s is None:
                explicit_ms = _non_negative_float(payload.get("latency_ms"))
                if explicit_ms is not None:
                    explicit_s = explicit_ms / 1000.0
            reply_records.append((req_id, timestamp, explicit_s))
        elif kind in {"model_request_failed", "autonomous_graph_model_request_failed"}:
            if str(payload.get("failure_kind") or "").strip().lower() == "refusal":
                fail_key = str(
                    payload.get("model_request_id") or event.get("event_id") or ""
                ).strip()
                if fail_key:
                    raw_refusal_failure_keys.add(fail_key)
                else:
                    unkeyed_refusal_failures += 1
        elif kind == "action_started":
            action_id = str(payload.get("action_id") or "").strip()
            if action_id and timestamp is not None:
                prev_act_start = action_start_times.get(action_id)
                if prev_act_start is None or timestamp < prev_act_start:
                    action_start_times[action_id] = timestamp
        elif kind == "agent_attempt_recorded":
            event_id = str(event.get("event_id") or "").strip()
            action_id = str(payload.get("action_id") or "").strip()
            if action_id and timestamp is not None:
                prev_attempt_end = action_attempt_end_times.get(action_id)
                if prev_attempt_end is None or timestamp < prev_attempt_end:
                    action_attempt_end_times[action_id] = timestamp
            dedupe_key = action_id or event_id
            if dedupe_key:
                if dedupe_key in seen_attempt_ids:
                    continue
                seen_attempt_ids.add(dedupe_key)
            attempts.append(payload)
            attempt_outcome = _dict(payload.get("outcome"))
            attempt_class = str(attempt_outcome.get("classification") or "").strip().lower()
            if attempt_class == "invalid":
                attempt_err = str(
                    attempt_outcome.get("error") or payload.get("error") or ""
                ).strip().lower()
                if (
                    payload.get("refused") is True
                    or attempt_outcome.get("refused") is True
                    or attempt_err.startswith("model refused request")
                ):
                    if action_id:
                        refusal_parse_exclusions.add(f"action:{action_id}")
                else:
                    att_key = (
                        f"action:{action_id}"
                        if action_id
                        else (f"event:{event_id}" if event_id else f"idx:{event_idx}")
                    )
                    parse_error_keys.add(att_key)
        elif kind in _ACTION_COMPLETION_KINDS:
            action_id = str(payload.get("action_id") or "").strip()
            event_id = str(event.get("event_id") or "").strip()
            dedupe_key = f"{kind}:{action_id}" if action_id else event_id
            if dedupe_key:
                if dedupe_key in seen_tool_event_ids:
                    if action_id and timestamp is not None:
                        prev_tool_end = action_tool_end_times.get(action_id)
                        if prev_tool_end is None or timestamp < prev_tool_end:
                            action_tool_end_times[action_id] = timestamp
                    continue
                seen_tool_event_ids.add(dedupe_key)
            if action_id and timestamp is not None:
                prev_tool_end = action_tool_end_times.get(action_id)
                if prev_tool_end is None or timestamp < prev_tool_end:
                    action_tool_end_times[action_id] = timestamp
            tool_events.append(event)
        elif kind == "finding_confirmed" and timestamp is not None:
            if _is_accepted_confirmed_finding_event(
                payload,
                engagement_id=engagement_id,
                scope=scope,
            ):
                confirmed_finding_times.append(timestamp)

    model_latency_s = 0.0
    for req_id, reply_ts, fallback_latency_s in reply_records:
        effective_reply_ts = reply_end_times.get(req_id, reply_ts) if req_id else reply_ts
        start_ts = request_start_times.get(req_id) if req_id else None
        if start_ts is not None and effective_reply_ts is not None:
            delta = (effective_reply_ts - start_ts).total_seconds()
            if delta >= 0.0:
                model_latency_s += delta
        elif fallback_latency_s is not None:
            model_latency_s += fallback_latency_s

    action_latency_s = 0.0
    for action_id, start_ts in action_start_times.items():
        end_ts = action_attempt_end_times.get(action_id) or action_tool_end_times.get(action_id)
        if end_ts is not None:
            delta = (end_ts - start_ts).total_seconds()
            if delta >= 0.0:
                action_latency_s += delta

    wasted_turns = 0
    total_turns = 0
    if attempts:
        seen_fps: set[str] = set()
        for attempt_payload in attempts:
            outcome = _dict(attempt_payload.get("outcome"))
            classification = str(outcome.get("classification") or "").strip().lower()
            ok = outcome.get("ok")
            repeat_count = _non_negative_int(outcome.get("repeat_count")) or 1
            fp = str(attempt_payload.get("exact_selected_fingerprint") or "").strip()
            is_dup = bool(fp and fp in seen_fps)
            if fp:
                seen_fps.add(fp)
            if (
                classification in _WASTED_TURN_CLASSIFICATIONS
                or ok is False
                or repeat_count > 1
                or is_dup
            ):
                wasted_turns += 1
        total_turns = len(attempts)
    elif tool_events:
        for tool_ev in tool_events:
            tool_kind = str(tool_ev.get("kind") or "")
            tool_payload = _dict(tool_ev.get("payload"))
            repeat_count = _non_negative_int(tool_payload.get("repeat_count")) or 1
            if tool_kind == "invalid_action" or tool_payload.get("ok") is False or repeat_count > 1:
                wasted_turns += 1
        total_turns = len(tool_events)
    elif fallback_turns > 0:
        total_turns = fallback_turns

    cache_hit_rate = (
        round(min(1.0, rate_cached_tokens / cache_denominator_tokens), 4)
        if cache_denominator_tokens > 0
        else 0.0
    )
    wasted_turn_fraction = round(wasted_turns / total_turns, 4) if total_turns > 0 else 0.0

    start_anchor = (
        min(run_start_times)
        if run_start_times
        else (min(all_event_times) if all_event_times else None)
    )
    time_to_first_confirmed_vuln_s: float | None = None
    if start_anchor is not None and confirmed_finding_times:
        delta = (min(confirmed_finding_times) - start_anchor).total_seconds()
        time_to_first_confirmed_vuln_s = round(max(0.0, delta), 3)

    effective_refusal_failures = (
        len(raw_refusal_failure_keys - seen_reply_keys) + unkeyed_refusal_failures
    )
    total_refusals = refusal_count + effective_refusal_failures
    refusal_denom = model_calls + effective_refusal_failures
    refusal_rate = (
        round(min(1.0, total_refusals / refusal_denom), 4) if refusal_denom > 0 else 0.0
    )

    parse_error_count = len(parse_error_keys - refusal_parse_exclusions)
    parse_denom = total_turns if total_turns > 0 else model_calls
    parse_error_rate = (
        round(min(1.0, parse_error_count / parse_denom), 4) if parse_denom > 0 else 0.0
    )

    return {
        "input_tokens": input_tokens,
        "cached_input_tokens": cached_input_tokens,
        "cache_creation_input_tokens": cache_creation_input_tokens,
        "output_tokens": output_tokens,
        "cache_hit_rate": cache_hit_rate,
        "model_calls": model_calls,
        "model_latency_s": round(model_latency_s, 3),
        "action_latency_s": round(action_latency_s, 3),
        "total_turns": total_turns,
        "wasted_turns": wasted_turns,
        "wasted_turn_fraction": wasted_turn_fraction,
        "time_to_first_confirmed_vuln_s": time_to_first_confirmed_vuln_s,
        "refusal_count": total_refusals,
        "refusal_rate": refusal_rate,
        "parse_error_count": parse_error_count,
        "parse_error_rate": parse_error_rate,
    }


def _efficiency_markdown(efficiency: dict[str, Any]) -> list[str]:
    model_calls = _non_negative_int(efficiency.get("model_calls")) or 0
    refusal_count = _non_negative_int(efficiency.get("refusal_count")) or 0
    if model_calls <= 0 and refusal_count <= 0:
        return []
    input_tokens = _non_negative_int(efficiency.get("input_tokens")) or 0
    cached_input_tokens = _non_negative_int(efficiency.get("cached_input_tokens")) or 0
    cache_creation_tokens = _non_negative_int(efficiency.get("cache_creation_input_tokens")) or 0
    output_tokens = _non_negative_int(efficiency.get("output_tokens")) or 0
    cache_hit_rate = _non_negative_float(efficiency.get("cache_hit_rate")) or 0.0
    model_latency_s = _non_negative_float(efficiency.get("model_latency_s")) or 0.0
    action_latency_s = _non_negative_float(efficiency.get("action_latency_s")) or 0.0
    total_turns = _non_negative_int(efficiency.get("total_turns")) or 0
    wasted_turns = _non_negative_int(efficiency.get("wasted_turns")) or 0
    wasted_fraction = _non_negative_float(efficiency.get("wasted_turn_fraction")) or 0.0
    ttfv = _non_negative_float(efficiency.get("time_to_first_confirmed_vuln_s"))
    ttfv_display = f"{ttfv:.3f}s" if ttfv is not None else "n/a"
    refusal_rate = _non_negative_float(efficiency.get("refusal_rate")) or 0.0
    parse_error_count = _non_negative_int(efficiency.get("parse_error_count")) or 0
    parse_error_rate = _non_negative_float(efficiency.get("parse_error_rate")) or 0.0
    return [
        "## Efficiency & LLM Usage",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Model calls | {model_calls} |",
        f"| Input tokens | {input_tokens} |",
        f"| Cached input tokens | {cached_input_tokens} |",
        f"| Cache creation input tokens | {cache_creation_tokens} |",
        f"| Output tokens | {output_tokens} |",
        f"| Cache hit rate | {cache_hit_rate * 100:.2f}% |",
        f"| Model latency | {model_latency_s:.3f}s |",
        f"| Action latency | {action_latency_s:.3f}s |",
        f"| Turns (wasted / total) | {wasted_turns}/{total_turns} ({wasted_fraction * 100:.2f}%) |",
        f"| Time to first confirmed vuln | {ttfv_display} |",
        f"| Refusals | {refusal_count} ({refusal_rate * 100:.2f}%) |",
        f"| Parse errors | {parse_error_count} ({parse_error_rate * 100:.2f}%) |",
        "",
    ]


def render_markdown_report(report: dict[str, Any]) -> str:  # noqa: PLR0915
    engagement = _dict(report.get("engagement"))
    summary = _dict(report.get("executive_summary"))
    proofs = _dict(report.get("captured_proofs"))
    source_quality = _dict(report.get("source_quality"))
    evidence_complete = source_quality.get("status") != "incomplete"
    scope = _dict(engagement.get("scope"))
    rules = _dict(engagement.get("rules_of_engagement"))
    outcome = _dict(report.get("outcome"))
    traffic_accounting = _dict(report.get("traffic_accounting"))
    traffic_status = str(traffic_accounting.get("status") or "unavailable")
    physical_requests = traffic_accounting.get("physical_request_count")
    traffic_count = (
        str(physical_requests)
        if isinstance(physical_requests, int) and not isinstance(physical_requests, bool)
        else "unavailable"
    )
    lines: list[str] = [
        "# Web Application Penetration Test Report",
        "",
        f"Generated: {report.get('generated_at', '')}",
        f"Target: {engagement.get('target_url', '')}",
        f"Engagement ID: {engagement.get('engagement_id', '')}",
        f"Status: {report.get('status', '')}",
        f"Overall Risk: {summary.get('overall_risk', 'Informational')}",
        "",
        "## Executive Summary",
        "",
        str(summary.get("summary") or ""),
        "",
        f"- Confirmed findings: {summary.get('finding_count', 0)}",
        f"- Captured proof strings: {summary.get('captured_proof_count', 0)}",
        f"- Highest evidence-backed outcome: {summary.get('outcome_stage', 'none')}",
        f"- Physical target requests: {traffic_count}",
        f"- Request accounting status: {traffic_status}",
        f"- Completion status: {report.get('status', '')}",
        f"- Evidence completeness: {source_quality.get('status', 'unknown')}",
        "",
    ]
    efficiency_lines = _efficiency_markdown(_dict(report.get("efficiency")))
    if efficiency_lines:
        lines.extend(efficiency_lines)
    lines.extend(
        [
            "## Scope and Engagement",
            "",
            f"- In-scope assets: {_join(_list(scope.get('in_scope')))}",
            f"- Out-of-scope assets: {_join(_list(scope.get('out_of_scope')))}",
            f"- Objectives: {_join(_list(engagement.get('objectives')))}",
            f"- Data handling: {rules.get('data_handling', '')}",
            f"- Destructive actions prohibited: {rules.get('no_destructive_actions', '')}",
            "",
            "## Methodology",
            "",
        ]
    )
    lines.extend(f"- {item}" for item in _list(report.get("methodology")))
    lines.extend(["", "## Deterministic Scan Coverage", ""])
    lines.extend(_scan_coverage_markdown(_dict(report.get("scan_coverage"))))
    lines.extend(["", "## Reconnaissance", ""])
    lines.extend(_recon_markdown(_dict(report.get("reconnaissance"))))
    hosting = _dict(report.get("hosting_layer"))
    if bool(hosting.get("enabled")):
        lines.extend(_hosting_layer_markdown(hosting))
    lines.extend(["## Findings", ""])
    findings = _list(report.get("findings"))
    if not findings:
        lines.extend(
            [
                (
                    "No confirmed vulnerability findings were recorded in the run artifacts."
                    if evidence_complete
                    else "No confirmed findings could be recovered from the available evidence. "
                    "Evidence is incomplete; this does not establish the absence "
                    "of vulnerabilities."
                ),
                "",
            ]
        )
    for index, item in enumerate(findings, start=1):
        finding = _dict(item)
        lines.extend(_finding_markdown(index, finding))

    suspected = [
        _dict(item)
        for item in _list(outcome.get("evidence"))
        if _dict(item).get("stage") == "suspected_vulnerability"
    ]
    if suspected:
        lines.extend(["## Suspected Vulnerabilities", ""])
        lines.append(
            "These candidates were retained for follow-up but did not satisfy the "
            "fail-closed confirmation contract."
        )
        lines.append("")
        for item in suspected:
            missing = _join(_list(item.get("missing_evidence")))
            lines.append(
                f"- {item.get('vuln_class', 'unknown')} via "
                f"{item.get('finding_type', 'unknown')} at "
                f"{item.get('endpoint_url', '')}; missing: {missing or 'confirmation evidence'}"
            )
        lines.append("")

    lines.extend(["## Captured Proofs", ""])
    if int(proofs.get("count") or 0) > 0:
        lines.append(
            "The agent captured target proof material. Exact proof strings are "
            "redacted in this report."
        )
        lines.extend(f"- {proof}" for proof in _list(proofs.get("masked")))
    else:
        lines.append("No target proof string was captured.")
    lines.extend(["", "## Agent HTTP Evidence", ""])
    lines.extend(_agent_http_evidence_markdown(_dict(report.get("agent_http_evidence"))))
    lines.extend(["", "## Work Performed", ""])
    work = _list(report.get("work_performed"))
    if work:
        lines.extend(["| Turn | Action | Detail | Outcome |", "| --- | --- | --- | --- |"])
        for item in work[:40]:
            row = _dict(item)
            lines.append(
                "| "
                + " | ".join(
                    _table_cell(row.get(key, "")) for key in ("turn", "action", "detail", "outcome")
                )
                + " |"
            )
    else:
        lines.append("No action history was present in the workspace events.")
    lines.extend(["", "## Recommendations", ""])
    lines.extend(f"- {item}" for item in _list(report.get("recommendations")))
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {item}" for item in _list(report.get("limitations")))
    lines.extend(["", "## Evidence Handling", ""])
    lines.extend(f"- {item}" for item in _list(report.get("evidence_handling")))
    lines.extend(_source_quality_markdown(source_quality))
    lines.append("")
    return "\n".join(lines)


def _source_quality_markdown(source_quality: dict[str, Any]) -> list[str]:
    audit_source = _dict(source_quality.get("audit_source"))
    audit_log_source = _dict(source_quality.get("audit_log_source"))
    lines = [
        "",
        "## Source Quality",
        "",
        f"- Evidence completeness: {source_quality.get('status', 'unknown')}",
        f"- Audit findings source: {audit_source.get('status', 'unknown')}",
        f"- Rejected audit rows: {audit_source.get('rejected_rows', 0)}",
        f"- Audit log source: {audit_log_source.get('status', 'unknown')}",
        f"- Rejected audit log rows: {audit_log_source.get('rejected_rows', 0)}",
        f"- Event parse errors: {source_quality.get('event_parse_errors', 0)}",
        f"- Rejected confirmed events: {source_quality.get('rejected_confirmed_events', 0)}",
    ]
    for source in _list(source_quality.get("event_sources")):
        event_source = _dict(source)
        if event_source.get("expected"):
            lines.append(
                f"- Event source: {event_source.get('events_path', '')} "
                f"({event_source.get('status', 'unknown')})"
            )
    return lines


def _recon_markdown(recon: dict[str, Any]) -> list[str]:
    lines = [
        f"- Pages observed: {recon.get('page_count', 0)}",
        f"- Forms observed: {recon.get('form_count', 0)}",
        f"- Query parameters observed: {_join(_list(recon.get('query_parameter_names')))}",
        f"- Interesting markers: {_join(_list(recon.get('interesting_markers')))}",
    ]
    recon_sources = _list(recon.get("source_kinds"))
    if recon_sources:
        lines.append(f"- Evidence sources: {_join(recon_sources)}")
    surface_requests = recon.get("surface_request_count")
    surface_responses = recon.get("surface_response_count")
    if (
        isinstance(surface_requests, int)
        and surface_requests > 0
        and isinstance(surface_responses, int)
    ):
        lines.append(
            f"- Surface-map HTTP responses: {surface_responses}/{surface_requests} requests"
        )
    status_counts = _dict(recon.get("surface_status_counts"))
    if status_counts:
        status_summary = ", ".join(f"{status}={count}" for status, count in status_counts.items())
        lines.append(f"- Surface-map status counts: {status_summary}")
    finding_types = _list(recon.get("surface_finding_types"))
    if finding_types:
        lines.append(f"- Surface-map signals: {_join(finding_types)}")
    return [*lines, ""]


def _scan_coverage_markdown(coverage: dict[str, Any]) -> list[str]:
    status = str(coverage.get("status") or "not_available")
    if status in {"not_available", "unavailable"}:
        return [
            "No validated deterministic scan coverage certificate was available.",
            "",
        ]
    summary = _dict(coverage.get("summary"))
    disposition_counts = _dict(summary.get("disposition_counts"))
    limitations = _list(coverage.get("limitations"))
    lines = [
        (
            "This certificate covers only the recorded finite planner frontier. "
            "It does not claim that the application or any vulnerability family "
            "was exhausted."
        ),
        "",
        f"- Certificate status: {status}",
        f"- Completion basis: {coverage.get('completion_basis', '')}",
        f"- Planner decisions: {summary.get('planner_decision_count', 0)}",
        f"- Completed probes: {summary.get('completed_probe_count', 0)}",
        f"- Findings observed by probes: {summary.get('finding_count', 0)}",
        (
            "- Dispositions: "
            + ", ".join(f"{name}={value}" for name, value in sorted(disposition_counts.items()))
        ),
        f"- Limitations: {_join(limitations) if limitations else 'none recorded'}",
        "",
    ]
    probes = [_dict(item) for item in _list(coverage.get("probes"))]
    if not probes:
        return lines
    lines.extend(
        [
            "| Probe | Family | Disposition | Findings | Physical requests | Accounting |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    lines.extend(
        (
            "| "
            + " | ".join(
                _table_cell(value)
                for value in (
                    probe.get("probe_id", ""),
                    probe.get("family", ""),
                    probe.get("disposition", ""),
                    probe.get("finding_count", 0),
                    probe.get("physical_request_count", 0),
                    probe.get("request_accounting_status", ""),
                )
            )
            + " |"
        )
        for probe in probes
    )
    lines.append("")
    return lines


def _scan_coverage_summary(
    workspace_dir: Path, *, scan_events: list[dict[str, Any]]
) -> dict[str, Any]:
    completions = [
        _dict(event.get("payload"))
        for event in scan_events
        if event.get("kind") == "scan_completed"
    ]
    zero_executed = any(event.get("probes_run") == 0 for event in completions)
    limits = _dedupe_strings(
        [
            item
            for event in completions
            for item in _list(event.get("coverage_limitations"))
            if isinstance(item, str)
        ]
    )
    bases = [event.get("coverage_completion_basis") for event in completions]
    basis = next(
        (name for name in ("planner_frontier_open", "planner_frontier_exhausted") if name in bases),
        None,
    )
    partial = (
        zero_executed
        or basis == "planner_frontier_open"
        or bool(limits)
        or any(event.get("coverage_status") == "partial" for event in completions)
    )
    artifact_path = workspace_dir.parent / "scan-coverage.json"
    if not artifact_path.exists():
        if partial:
            return {
                "status": "partial",
                "completion_basis": basis,
                "limitations": limits,
                "summary": {"completed_probe_count": 0} if zero_executed else {},
            }
        if any(event.get("coverage_artifact") for event in completions):
            return {"status": "unavailable", "limitations": ["coverage_artifact_missing"]}
        return {"status": "not_available"}
    payload = _read_bounded_json_object(artifact_path)
    if (
        payload.get("schema") != "ravage.scan-coverage"
        or payload.get("version") != 1
        or payload.get("status") not in {"complete", "partial"}
        or payload.get("completion_basis")
        not in {"planner_frontier_exhausted", "planner_frontier_open"}
    ):
        return {
            "status": "unavailable",
            "limitations": ["coverage_artifact_unreadable"],
        }
    summary = _dict(payload.get("summary"))
    records = payload.get("probes")
    if (
        not isinstance(records, list)
        or not _coverage_counts_match(summary, records)
        or (zero_executed and summary["completed_probe_count"] > 0)
    ):
        return {"status": "unavailable", "limitations": ["coverage_counts_inconsistent"]}
    partial = (
        partial
        or summary["completed_probe_count"] == 0
        or payload["completion_basis"] == "planner_frontier_open"
        or bool(payload.get("limitations"))
        or any(
            record["disposition"]
            in {"blocked_policy", "blocked_budget", "unsupported", "transport_incomplete"}
            for record in records
        )
    )
    traffic = _dict(payload.get("traffic"))
    probes = [
        {
            key: record.get(key)
            for key in (
                "probe_id",
                "family",
                "disposition",
                "finding_count",
                "physical_request_count",
                "request_accounting_status",
                "reason_codes",
                "surface_ref",
            )
        }
        for record in records
    ]
    return {
        "status": "partial" if partial else payload["status"],
        "completion_basis": payload["completion_basis"],
        "limitations": _dedupe_strings(
            limits + [str(item) for item in _list(payload.get("limitations"))[:64]]
        ),
        "summary": summary,
        "traffic": traffic,
        "probes": probes,
    }


def _coverage_counts_match(summary: dict[str, Any], records: list[Any]) -> bool:
    if len(records) > MAX_PROBE_RECORDS:
        return False
    counts: Counter[str] = Counter()
    findings = 0
    for record in records:
        if not isinstance(record, dict):
            return False
        disposition = record.get("disposition")
        count = record.get("finding_count")
        if not isinstance(disposition, str) or disposition not in ProbeDisposition:
            return False
        if (
            type(count) is not int
            or count < 0
            or (count > 0) != (disposition == "completed_finding")
        ):
            return False
        counts[disposition] += 1
        findings += count
    expected = {
        "planner_decision_count": len(records),
        "completed_probe_count": counts["completed_finding"] + counts["completed_no_finding"],
        "finding_count": findings,
    }
    stored = summary.get("disposition_counts")
    return (
        all(
            type(summary.get(key)) is int and summary[key] == count
            for key, count in expected.items()
        )
        and isinstance(stored, dict)
        and all(
            key in ProbeDisposition and type(count) is int and count >= 0
            for key, count in stored.items()
        )
        and Counter(stored) == counts
    )


def _traffic_accounting_summary(
    workspace_dir: Path,
    *,
    events: list[dict[str, Any]],
    target_url: str,
    scope: Scope,
) -> dict[str, object]:
    ledger_path = workspace_dir / "traffic-policy.json"
    if not ledger_path.exists():
        scan_accounting = _scan_traffic_accounting_summary(
            workspace_dir,
            events=events,
            target_url=target_url,
            scope=scope,
        )
        if scan_accounting is not None:
            return scan_accounting
        return {
            "status": "unavailable",
            "provenance": "traffic_policy_ledger_missing",
        }
    try:
        inspection = load_traffic_policy_snapshot(ledger_path)
    except (OSError, TrafficPolicyError, ValueError):
        return {
            "status": "unavailable",
            "provenance": "traffic_policy_ledger_unreadable",
        }
    try:
        expected_origin = _traffic_policy_origin(target_url)
    except ValueError as exc:
        message = "report target cannot be matched to traffic accounting"
        raise TrafficProvenanceError(message) from exc
    if inspection.target_origin != expected_origin:
        message = "traffic accounting does not match the report target"
        raise TrafficProvenanceError(message)
    snapshot = inspection.snapshot
    limit = inspection.config.max_physical_requests
    remaining = (
        None
        if limit is None
        else max(
            limit - snapshot.physical_request_count - snapshot.reservation_count,
            0,
        )
    )
    return {
        "status": snapshot.accounting_status,
        "provenance": "workspace_traffic_policy_ledger",
        "mode": inspection.config.mode.value,
        "physical_request_count": snapshot.physical_request_count,
        "completed_request_count": snapshot.completed_request_count,
        "incomplete_request_count": (
            snapshot.incomplete_request_count + snapshot.pending_dispatch_count
        ),
        "pending_dispatch_count": snapshot.pending_dispatch_count,
        "reservation_count": snapshot.reservation_count,
        "max_physical_requests": limit,
        "remaining_physical_requests": remaining,
        "cache_hit_count": snapshot.cache_hit_count,
        "deduplicated_count": snapshot.deduplicated_count,
        "retry_count": snapshot.retry_count,
        "blocked_count": snapshot.blocked_count,
        "circuit_open_count": snapshot.circuit_open_count,
        "unmetered_action_count": snapshot.unmetered_action_count,
    }


def _scan_traffic_accounting_summary(  # noqa: C901 - each lane fails closed independently.
    workspace_dir: Path,
    *,
    events: list[dict[str, Any]],
    target_url: str,
    scope: Scope,
) -> dict[str, object] | None:
    if not any(event.get("kind") == "scan_probe" for event in events):
        return None
    try:
        traffic_workspaces = resolve_workspaces(workspace_dir)
    except TrafficRunError as exc:
        message = "traffic artifacts are present but could not be validated"
        raise TrafficProvenanceError(message) from exc
    if not traffic_workspaces:
        return None
    report_boundary = _expected_traffic_manifest_boundary(target_url, scope=scope)
    scan_exchanges = []
    scan_manifests = []
    expected_boundary: tuple[object, ...] | None = None
    for traffic_workspace in traffic_workspaces:
        try:
            traffic_manifest = read_traffic_manifest(traffic_workspace)
            store = TrafficStore.open(traffic_workspace)
            exchanges = store.exchanges()
            replay_receipts = store.replay_receipts()
        except (TrafficRunError, TrafficStoreError) as exc:
            message = "traffic artifacts are present but could not be validated"
            raise TrafficProvenanceError(message) from exc
        if not _traffic_manifest_matches_expected(traffic_manifest, report_boundary):
            message = "traffic history does not match the report target or scope"
            raise TrafficProvenanceError(message)
        boundary = _traffic_manifest_boundary(traffic_manifest)
        if expected_boundary is None:
            expected_boundary = boundary
        elif boundary != expected_boundary:
            message = "traffic histories disagree on target or scope"
            raise TrafficProvenanceError(message)
        if any(
            exchange.capture_session_id != traffic_manifest.capture_session_id
            for exchange in exchanges
        ) or any(
            receipt.capture_session_id != traffic_manifest.capture_session_id
            for receipt in replay_receipts
        ):
            message = "traffic capture session does not match its run manifest"
            raise TrafficProvenanceError(message)
        lane_scan_exchanges = [
            exchange for exchange in exchanges if exchange.source == "probe_session"
        ]
        if lane_scan_exchanges:
            scan_exchanges.extend(lane_scan_exchanges)
            scan_manifests.append(traffic_manifest)
    if not scan_exchanges:
        return None
    physical_requests = sum(exchange.request_sent for exchange in scan_exchanges)
    return {
        # The store proves these dispatches occurred, but without the physical
        # policy ledger it cannot prove that redirects or recorder failures did
        # not add requests. Never promote this fallback to exact accounting.
        "status": "lower_bound",
        "provenance": "validated_workspace_traffic_store",
        "mode": "recorded_scan_traffic",
        "physical_request_count": physical_requests,
        "max_physical_requests": None,
        "remaining_physical_requests": None,
        "recorded_exchange_count": len(scan_exchanges),
        "blocked_count": sum(not exchange.request_sent for exchange in scan_exchanges),
        "capture_completed": all(manifest.completed_at for manifest in scan_manifests),
    }


def _agent_http_evidence_summary(
    workspace_dir: Path,
    *,
    target_url: str,
    scope: Scope,
) -> dict[str, object]:
    try:
        traffic_workspaces = resolve_workspaces(workspace_dir)
    except TrafficRunError as exc:
        message = "traffic artifacts are present but could not be validated"
        raise TrafficProvenanceError(message) from exc
    if not traffic_workspaces:
        return _empty_agent_http_evidence_summary()

    report_boundary = _expected_traffic_manifest_boundary(target_url, scope=scope)
    links: list[dict[str, object]] = []
    evidence_refs: set[tuple[str, str]] = set()
    material_evidence_refs: set[tuple[str, str]] = set()
    expected_boundary: tuple[object, ...] | None = None
    for traffic_workspace in traffic_workspaces:
        lane, boundary, agent_links = _validated_agent_http_lane(traffic_workspace)
        if not _traffic_boundary_matches_expected(boundary, report_boundary):
            message = "traffic history does not match the report target or scope"
            raise TrafficProvenanceError(message)
        if expected_boundary is None:
            expected_boundary = boundary
        elif boundary != expected_boundary:
            message = "traffic histories disagree on target or scope"
            raise TrafficProvenanceError(message)
        for link in agent_links:
            evidence_refs.update((lane, evidence_id) for evidence_id in link.evidence_refs)
            material_evidence_refs.update(
                (lane, evidence_id) for evidence_id in link.material_evidence_refs
            )
            links.append(
                {
                    "lane": lane,
                    "request_id": f"{lane}:{link.request_id}",
                    "local_request_id": link.request_id,
                    "status": link.status,
                    "observation_id": link.observation_id,
                    "evidence_ids": list(link.evidence_refs),
                    "material_evidence_ids": list(link.material_evidence_refs),
                }
            )

    if not links:
        return _empty_agent_http_evidence_summary()
    return {
        "status": "available",
        "request_count": len(links),
        "linked_request_count": sum(link["status"] == "linked" for link in links),
        "observation_only_request_count": sum(
            link["status"] == "observation_only" for link in links
        ),
        "evidence_count": len(evidence_refs),
        "material_evidence_count": len(material_evidence_refs),
        "links": links,
    }


def _validated_agent_http_lane(
    traffic_workspace: Path,
) -> tuple[str, tuple[object, ...], tuple[AgentHttpEvidenceLink, ...]]:
    try:
        traffic_manifest = read_traffic_manifest(traffic_workspace)
        store = TrafficStore.open(traffic_workspace)
        exchanges = store.exchanges()
        replay_receipts = store.replay_receipts()
    except (TrafficRunError, TrafficStoreError) as exc:
        message = "traffic artifacts are present but could not be validated"
        raise TrafficProvenanceError(message) from exc
    if any(
        exchange.capture_session_id != traffic_manifest.capture_session_id for exchange in exchanges
    ) or any(
        receipt.capture_session_id != traffic_manifest.capture_session_id
        for receipt in replay_receipts
    ):
        message = "traffic capture session does not match its run manifest"
        raise TrafficProvenanceError(message)
    provenance = load_traffic_provenance(
        traffic_workspace,
        exchanges=exchanges,
        target_identity=traffic_manifest.target_identity,
    )
    agent_links = tuple(
        link
        for exchange, link in zip(exchanges, provenance.links, strict=True)
        if exchange.source == "agent_http"
    )
    if any(
        link.status not in {"linked", "observation_only", "missing_observation"}
        for link in agent_links
    ):
        message = "agent HTTP provenance has an invalid link status"
        raise TrafficProvenanceError(message)
    if any(link.status == "missing_observation" for link in agent_links):
        message = "agent HTTP traffic is missing its evidence observation identifier"
        raise TrafficProvenanceError(message)
    return (
        _traffic_lane_name(traffic_workspace),
        _traffic_manifest_boundary(traffic_manifest),
        agent_links,
    )


def _empty_agent_http_evidence_summary() -> dict[str, object]:
    return {
        "status": "not_available",
        "request_count": 0,
        "linked_request_count": 0,
        "observation_only_request_count": 0,
        "evidence_count": 0,
        "material_evidence_count": 0,
        "links": [],
    }


def _traffic_lane_name(workspace_dir: Path) -> str:
    if workspace_dir.name == "agent-graph" and workspace_dir.parent.name == "autonomous-route":
        return "autonomous_graph"
    return "base"


def _traffic_manifest_boundary(manifest: TrafficRunManifest) -> tuple[object, ...]:
    return (
        manifest.target_url,
        manifest.target_identity,
        manifest.origin,
        manifest.in_scope,
        manifest.out_of_scope,
    )


def _expected_traffic_manifest_boundary(
    target_url: str,
    *,
    scope: Scope,
) -> _ExpectedTrafficBoundary:
    try:
        expected = TrafficRunManifest.create(
            target_url=target_url,
            capture_session_id="report-attribution",
            in_scope=tuple(str(item) for item in scope.in_scope),
            out_of_scope=tuple(str(item) for item in scope.out_of_scope),
        )
    except TrafficRunError as exc:
        message = "report target or scope cannot be matched to traffic evidence"
        raise TrafficProvenanceError(message) from exc
    raw_target = target_url.strip()
    decoded_target = unquote(raw_target).casefold()
    persisted_target = sanitize_url(raw_target)
    expected_identity = (
        None
        if (raw_target in (REDACTED_URL, persisted_target) or "[redacted" in decoded_target)
        else expected.target_identity
    )
    return (
        expected.target_url,
        expected_identity,
        expected.origin,
        expected.in_scope,
        expected.out_of_scope,
    )


def _traffic_policy_origin(target_url: str) -> str:
    parsed = urlsplit(target_url.strip())
    scheme = parsed.scheme.casefold()
    invalid_target = "invalid traffic accounting target"
    if scheme not in {"http", "https"} or parsed.hostname is None:
        raise ValueError(invalid_target)
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(invalid_target)
    # Mirror traffic.policy._target_origin exactly. Unicode host casefolding is
    # not equivalent to the writer's lowercase normalization (for example ß).
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    netloc = host if port in {None, default_port} else f"{host}:{port}"
    return urlunsplit((scheme, netloc, "", "", ""))


def _traffic_manifest_matches_expected(
    manifest: TrafficRunManifest,
    expected: _ExpectedTrafficBoundary,
) -> bool:
    return _traffic_boundary_matches_expected(_traffic_manifest_boundary(manifest), expected)


def _traffic_boundary_matches_expected(
    actual: tuple[object, ...],
    expected: _ExpectedTrafficBoundary,
) -> bool:
    expected_target, expected_identity, expected_origin, expected_in, expected_out = expected
    return (
        actual[0] == expected_target
        and (expected_identity is None or actual[1] == expected_identity)
        and actual[2] == expected_origin
        and actual[3] == expected_in
        and actual[4] == expected_out
    )


def _read_bounded_json_object(path: Path) -> dict[str, object]:  # noqa: PLR0911
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return {}
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > _GRAPH_MARKER_MAX_BYTES:
            return {}
        chunks: list[bytes] = []
        remaining = _GRAPH_MARKER_MAX_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > _GRAPH_MARKER_MAX_BYTES:
            return {}
    except OSError:
        return {}
    finally:
        os.close(descriptor)
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return {}
    if not isinstance(payload, dict):
        return {}
    return {str(key): value for key, value in payload.items()}


def _agent_http_evidence_markdown(summary: dict[str, Any]) -> list[str]:
    if summary.get("status") == "not_available":
        return [
            "No agent HTTP traffic provenance was available for this run.",
        ]

    lines = [
        (
            "Only redacted identifiers are included; captured request and response content "
            "remains in the private traffic store."
        ),
        "",
        f"- Status: {summary.get('status', '')}",
        f"- Captured agent requests: {summary.get('request_count', 0)}",
        f"- Requests linked to evidence: {summary.get('linked_request_count', 0)}",
        (
            "- Requests with an observation only: "
            f"{summary.get('observation_only_request_count', 0)}"
        ),
        f"- Evidence IDs: {summary.get('evidence_count', 0)}",
        f"- Material evidence IDs: {summary.get('material_evidence_count', 0)}",
        "",
    ]
    links = _list(summary.get("links"))
    if not links:
        return lines
    lines.extend(
        [
            (
                "| Lane | Request ID | Status | Observation ID | Evidence IDs | "
                "Material evidence IDs |"
            ),
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for item in links:
        link = _dict(item)
        lines.append(
            "| "
            + " | ".join(
                _table_cell(value)
                for value in (
                    link.get("lane", ""),
                    link.get("request_id", ""),
                    link.get("status", ""),
                    link.get("observation_id", ""),
                    _join(_list(link.get("evidence_ids"))),
                    _join(_list(link.get("material_evidence_ids"))),
                )
            )
            + " |"
        )
    return lines


def _load_events(path: Path) -> _EventSourceHealth:
    expected = False
    try:
        expected = path.is_symlink() or any(
            (path.parent / marker).exists() for marker in _EVENT_WORKSPACE_MARKERS
        )
        if not stat.S_ISREG(path.stat().st_mode):
            return _EventSourceHealth(path, status="unreadable")
        expected = True
        content = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return _EventSourceHealth(path, status="missing" if expected else "not_requested")
    except (OSError, UnicodeError):
        return _EventSourceHealth(path, status="unreadable")
    events: list[dict[str, Any]] = []
    parse_errors = 0
    for line in content.splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            parse_errors += 1
            continue
        if (
            isinstance(event, dict)
            and isinstance(event.get("kind"), str)
            and isinstance(event.get("payload"), dict)
        ):
            events.append(event)
        else:
            parse_errors += 1
    return _EventSourceHealth(
        path,
        status="invalid_records" if parse_errors else "available",
        events=events,
        parse_errors=parse_errors,
    )


def _load_run_events(
    workspace_dir: Path,
    *,
    audit_requested: bool,
) -> tuple[_EventSourceHealth, ...]:
    candidates = (
        workspace_dir / "events.jsonl",
        workspace_dir / "autonomous-route" / "events.jsonl",
        workspace_dir / "autonomous-route" / "agent-graph" / "events.jsonl",
    )
    sources = tuple(_load_events(path) for path in candidates)
    if not audit_requested and all(source.status == "not_requested" for source in sources):
        # With neither events nor an audit source there is no evidence to assess.
        # An existing empty stream or a legitimate audit-only export remains valid.
        sources = (replace(sources[0], status="missing"), *sources[1:])
    return sources


def _is_accepted_confirmed_finding_event(
    payload: dict[str, Any],
    *,
    engagement_id: UUID | str,
    scope: Scope | None = None,
) -> bool:
    payload_engagement = str(payload.get("engagement_id") or "")
    if not payload_engagement or payload_engagement != str(engagement_id):
        return False
    return (
        str(payload.get("status") or "") == "confirmed"
        and not confirmed_finding_evidence_failures(payload, scope=scope)
    )


def _confirmed_findings(
    events: list[dict[str, Any]],
    *,
    engagement_id: UUID | str,
    scope: Scope | None = None,
) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    rejected_events = 0
    for event in events:
        if event.get("kind") != "finding_confirmed":
            continue
        payload = _dict(event.get("payload"))
        payload_engagement = str(payload.get("engagement_id") or "")
        if payload_engagement and payload_engagement != str(engagement_id):
            # Events belonging to another engagement are outside this report's input.
            continue
        if not _is_accepted_confirmed_finding_event(
            payload,
            engagement_id=engagement_id,
            scope=scope,
        ):
            rejected_events += 1
            continue
        findings.append(_normalize_finding(payload))
    return findings, rejected_events


def _audit_log_health(db_path: Path | None, *, engagement_id: UUID | str) -> _AuditLogSource:
    if db_path is None:
        return _AuditLogSource(status="not_requested")
    try:
        if not stat.S_ISREG(db_path.stat().st_mode):
            return _AuditLogSource(status="unreadable")
        with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
            rows = conn.execute(
                "SELECT timestamp, action, payload_json FROM audit_log "
                "WHERE engagement_id = ? ORDER BY id",
                (str(engagement_id),),
            ).fetchall()
    except FileNotFoundError:
        return _AuditLogSource(status="missing")
    except (OSError, sqlite3.Error):
        return _AuditLogSource(status="unreadable")
    rejected_rows = 0
    lifecycle_events = []
    for timestamp, action, raw_payload in rows:
        if not isinstance(raw_payload, str):
            rejected_rows += 1
            continue
        try:
            payload = json.loads(raw_payload)
        except json.JSONDecodeError:
            rejected_rows += 1
            continue
        if (
            not isinstance(action, str)
            or not action.strip()
            or not isinstance(payload, dict)
            or (payload.get("engagement_id") and payload["engagement_id"] != str(engagement_id))
        ):
            rejected_rows += 1
        elif action in _REPORT_LIFECYCLE_KINDS:
            lifecycle_events.append({"timestamp": timestamp, "kind": action, "payload": payload})
    return _AuditLogSource(
        status="invalid_records" if rejected_rows else "available",
        rows_loaded=len(rows),
        rejected_rows=rejected_rows,
        lifecycle_events=lifecycle_events,
    )


def _audit_findings(
    db_path: Path | None,
    *,
    scope: Scope,
    engagement_id: UUID | str,
) -> _AuditFindingsSource:
    if db_path is None:
        return _AuditFindingsSource(status="not_requested")
    try:
        if not stat.S_ISREG(db_path.stat().st_mode):
            return _AuditFindingsSource(status="unreadable")
        # Read-only mode prevents a missing/raced-away evidence source from becoming
        # a new empty database. URI escaping preserves literal '?' and '#' in paths.
        with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
            rows = conn.execute(
                """
                SELECT finding_id, engagement_id, status, validator_vote, payload_json
                FROM findings
                WHERE engagement_id = ?
                ORDER BY finding_id
                """,
                (str(engagement_id),),
            ).fetchall()
    except FileNotFoundError:
        return _AuditFindingsSource(status="missing")
    except (OSError, sqlite3.Error):
        return _AuditFindingsSource(status="unreadable")
    findings: list[dict[str, Any]] = []
    finding_ids = set()
    rejected_rows = 0
    confirmed_rows = 0
    for finding_id, row_engagement, status, vote, raw_payload in rows:
        finding_ids.add(finding_id)
        if status != "confirmed":
            continue
        confirmed_rows += 1
        try:
            payload = json.loads(str(raw_payload))
        except json.JSONDecodeError:
            rejected_rows += 1
            continue
        if isinstance(payload, dict):
            payload.setdefault("finding_id", finding_id)
            payload.setdefault("engagement_id", row_engagement)
        if (
            not isinstance(payload, dict)
            or payload.get("status") != "confirmed"
            or (vote is not None and vote != "confirm")
            or (payload.get("finding_id") is not None and payload["finding_id"] != finding_id)
            or payload.get("engagement_id") != row_engagement
            or confirmed_finding_evidence_failures(payload, scope=scope)
        ):
            rejected_rows += 1
            continue
        findings.append(_normalize_finding(payload))
    return _AuditFindingsSource(
        status="invalid_records" if rejected_rows else "available",
        findings=findings,
        finding_ids=finding_ids,
        rows_loaded=confirmed_rows,
        rejected_rows=rejected_rows,
    )


def _normalize_finding(raw: dict[str, Any]) -> dict[str, Any]:
    vuln_class = str(raw.get("vuln_class") or raw.get("type") or "unspecified")
    endpoint = _endpoint(raw.get("endpoint"))
    finding_input = _finding_input(raw.get("input"), endpoint=endpoint)
    proof = _dict(raw.get("proof"))
    impact = str(proof.get("impact_description") or raw.get("impact") or "")
    title = _title_for(vuln_class, endpoint)
    severity = _severity_for(vuln_class, raw)
    metadata = vulnerability_metadata_for(vuln_class)
    cwe = _finding_cwe(raw, metadata)
    owasp = _finding_owasp(raw, metadata)
    cvss_v3_score, cvss_v3_vector = _finding_cvss(raw, metadata)
    remediation = _finding_remediation(raw, vuln_class)
    raw_recommendation = raw.get("recommendation")
    recommendation = (
        raw_recommendation.strip()
        if isinstance(raw_recommendation, str) and raw_recommendation.strip()
        else remediation
    )
    normalized: dict[str, Any] = {
        "finding_id": str(raw.get("finding_id") or ""),
        "title": title,
        "vuln_class": vuln_class,
        "severity": severity,
        "cwe": cwe,
        "owasp": owasp,
        "cvss_v3_score": cvss_v3_score,
        "cvss_v3_vector": cvss_v3_vector,
        "status": str(raw.get("status") or "confirmed"),
        "endpoint": endpoint,
        "input": finding_input,
        "hypothesis": str(raw.get("hypothesis") or ""),
        "impact": impact or _impact_for(vuln_class, severity),
        "evidence": _evidence_for(raw),
        "validator_vote": str(raw.get("validator_vote") or ""),
        "remediation": remediation,
        "recommendation": recommendation,
    }
    raw_candidate_ids = [
        *_list(_dict(raw.get("provenance")).get("source_candidate_ids")),
        *_list(raw.get("source_candidate_ids")),
    ]
    candidate_ids: list[str] = []
    seen_candidate_ids: set[str] = set()
    for item in raw_candidate_ids:
        if (
            isinstance(item, str)
            and _SOURCE_CANDIDATE_ID_RE.fullmatch(item)
            and item not in seen_candidate_ids
        ):
            seen_candidate_ids.add(item)
            candidate_ids.append(item)
    if candidate_ids:
        normalized["source_candidate_ids"] = candidate_ids
    raw_source_location = raw.get("source_location")
    if raw_source_location is not None:
        validated_loc = validate_source_location(raw_source_location)
        if validated_loc is not None:
            normalized["source_location"] = validated_loc.to_json()
    return normalized


def _finding_remediation(raw: dict[str, Any], vuln_class: str) -> str:
    for key in ("remediation", "recommendation"):
        supplied = raw.get(key)
        if isinstance(supplied, str) and supplied.strip():
            return supplied.strip()
    return _remediation_for(vuln_class)


def _finding_cwe(
    raw: dict[str, Any],
    metadata: VulnerabilityMetadata | None,
) -> dict[str, str] | None:
    supplied = raw.get("cwe")
    if isinstance(supplied, dict) and str(supplied.get("id") or "").strip():
        return {
            "id": str(supplied["id"]).strip(),
            "name": str(supplied.get("name") or "").strip(),
        }
    if isinstance(supplied, str) and supplied.strip():
        return {"id": supplied.strip(), "name": metadata.cwe_name if metadata else ""}
    return metadata.cwe_dict if metadata is not None else None


def _finding_owasp(
    raw: dict[str, Any],
    metadata: VulnerabilityMetadata | None,
) -> list[str]:
    supplied = raw.get("owasp")
    if isinstance(supplied, list):
        cleaned = _dedupe_strings([str(item) for item in supplied if str(item).strip()])
        if cleaned:
            return cleaned
    elif isinstance(supplied, str) and supplied.strip():
        return [supplied.strip()]
    return metadata.owasp_categories if metadata is not None else []


def _finding_cvss(
    raw: dict[str, Any],
    metadata: VulnerabilityMetadata | None,
) -> tuple[float | None, str]:
    raw_vector = raw.get("cvss_v3_vector")
    supplied_vector = (
        raw_vector.strip() if isinstance(raw_vector, str) and raw_vector.strip() else ""
    )
    raw_score = raw.get("cvss_v3_score")
    supplied_score: float | None = None
    if (
        isinstance(raw_score, (int, float))
        and not isinstance(raw_score, bool)
        and math.isfinite(raw_score)
        and 0.0 <= float(raw_score) <= _MAX_CVSS_SCORE
    ):
        supplied_score = round(float(raw_score), 1)
    if supplied_vector:
        try:
            calculated_score = calculate_cvss_v3_base_score(supplied_vector)
        except ValueError:
            supplied_vector = ""
        else:
            return (
                supplied_score if supplied_score is not None else calculated_score,
                supplied_vector,
            )
    if supplied_score is not None:
        return supplied_score, ""
    if metadata is not None:
        return metadata.cvss_v3_score, metadata.cvss_v3_vector
    return None, ""


def _endpoint(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {"method": "", "url": "", "params": []}
    return {
        "method": str(value.get("method") or ""),
        "url": str(value.get("url") or ""),
        "params": _list(value.get("params")),
    }


def _finding_input(value: object, *, endpoint: dict[str, Any]) -> dict[str, Any]:
    raw = _dict(value)
    parameters = _list(raw.get("parameters")) or _list(endpoint.get("params"))
    result: dict[str, Any] = {
        "method": str(raw.get("method") or endpoint.get("method") or "GET"),
        "parameters": parameters,
    }
    affected_parameters = _list(raw.get("affected_parameters"))
    if affected_parameters:
        result["affected_parameters"] = affected_parameters
    return result


def _evidence_for(raw: dict[str, Any]) -> list[str]:
    evidence: list[str] = []
    for key in ("hypothesis", "summary", "description"):
        text = str(raw.get(key) or "").strip()
        if text:
            evidence.append(text)
    proof = _dict(raw.get("proof"))
    for key in ("http_request_final", "response_final", "impact_description"):
        text = str(proof.get(key) or "").strip()
        if text:
            evidence.append(_clip(text, 700))
    for step in _list(raw.get("exploit_steps"))[:5]:
        item = _dict(step)
        parts = [
            str(item.get("indicator") or "").strip(),
            str(item.get("http_request") or "").strip(),
            str(item.get("response_snippet") or "").strip(),
        ]
        text = " | ".join(part for part in parts if part)
        if text:
            evidence.append(_clip(text, 700))
    return _dedupe_strings(evidence)[:8]


def _proof_observations(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    observations: list[dict[str, Any]] = []
    for event in events:
        if event.get("kind") != "tool_run_probe":
            continue
        payload = _dict(event.get("payload"))
        result = str(payload.get("result") or "")
        try:
            parsed = json.loads(result)
        except json.JSONDecodeError:
            continue
        if not isinstance(parsed, dict):
            continue
        findings = [item for item in _list(parsed.get("findings")) if isinstance(item, dict)]
        proof_findings = [
            item
            for item in findings
            if _list(_dict(item).get("proofs")) or "proof" in str(_dict(item).get("type") or "")
        ]
        if proof_findings:
            observations.append(
                {
                    "probe": str(parsed.get("probe") or ""),
                    "summary": _clip(str(parsed.get("summary") or ""), 300),
                    "findings": _redact_recursive(proof_findings[:5]),
                }
            )
    return observations[:10]


def _work_performed(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    work: list[dict[str, Any]] = []
    outcomes_by_action_id = _outcomes_by_action_id(events)
    started_action_ids = {
        action_id
        for event in events
        if event.get("kind") == "action_started"
        if (action_id := str(_dict(event.get("payload")).get("action_id") or ""))
    }
    scan_action_ids, scan_observation_ids = _scan_probe_link_ids(events)
    reported_scan_actions: set[str] = set()
    reported_scan_observations: set[str] = set()
    for event in events:
        kind = str(event.get("kind") or "")
        payload = _dict(event.get("payload"))
        if kind == "scan_probe":
            action_id = str(payload.get("action_id") or "")
            observation_id = str(payload.get("source_observation_id") or "")
            if (action_id and action_id in reported_scan_actions) or (
                observation_id and observation_id in reported_scan_observations
            ):
                continue
            if action_id:
                reported_scan_actions.add(action_id)
            if observation_id:
                reported_scan_observations.add(observation_id)
            work.append(_probe_work_item(payload, outcome=""))
            continue
        if kind == "tool_run_probe":
            action_id = str(payload.get("action_id") or "")
            observation_id = str(payload.get("observation_id") or "")
            paired_scan_event = (bool(action_id) and action_id in scan_action_ids) or (
                bool(observation_id) and observation_id in scan_observation_ids
            )
            if not paired_scan_event and action_id not in started_action_ids:
                work.append(
                    _probe_work_item(
                        _tool_probe_result(payload),
                        outcome=_probe_outcome(payload),
                        display_summary=_dict(payload.get("display_summary")),
                    )
                )
            continue
        if kind != "action_started":
            continue
        action_id = str(payload.get("action_id") or "")
        params = _dict(payload.get("params"))
        detail = str(payload.get("detail") or "")
        if not detail:
            detail = str(
                params.get("probe") or params.get("command") or payload.get("summary") or ""
            )
        work.append(
            {
                "turn": payload.get("turn", ""),
                "action": str(payload.get("action_kind") or ""),
                "detail": _clip(detail, 180),
                "outcome": outcomes_by_action_id.get(action_id, ""),
            }
        )
    return work[:80]


def _probe_work_item(
    payload: dict[str, Any],
    *,
    outcome: str,
    display_summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    parts: list[str] = []
    for key in ("probe", "summary"):
        value = payload.get(key)
        if not isinstance(value, str) or not value.strip():
            value = (display_summary or {}).get(key)
        if isinstance(value, str) and value.strip():
            parts.append(redact_sensitive(value.strip()))
    recorded_outcome = _probe_outcome(payload) or outcome
    return {
        "turn": payload.get("turn", ""),
        "action": "probe_denied" if recorded_outcome == "blocked by policy" else "run_probe",
        "detail": _clip(": ".join(parts), 180),
        "outcome": recorded_outcome,
    }


def _probe_outcome(payload: dict[str, Any]) -> str:
    if (
        payload.get("ok") is False
        and str(payload.get("summary") or "").startswith("blocked by whole-run traffic policy:")
        and payload.get("http_request_count") == 0
        and payload.get("http_request_count_status") == "exact"
        and payload.get("requests") == []
    ):
        return "blocked by policy"
    if payload.get("timed_out") is True:
        return "timed out"
    ok = payload.get("ok")
    if isinstance(ok, bool):
        return "ok" if ok else "not confirmed"
    return ""


def _tool_probe_result(payload: dict[str, Any]) -> dict[str, Any]:
    result = payload.get("result")
    if isinstance(result, str):
        try:
            result = json.loads(result)
        except (json.JSONDecodeError, RecursionError):
            return payload
    if not isinstance(result, dict) or result.get("truncated") is True:
        return payload
    normalized = dict(result)
    if "ok" not in normalized and isinstance(payload.get("ok"), bool):
        normalized["ok"] = payload["ok"]
    if payload.get("timed_out") is True:
        normalized["timed_out"] = True
    return normalized


def _outcomes_by_action_id(events: list[dict[str, Any]]) -> dict[str, str]:
    outcomes: dict[str, str] = {}
    tool_kinds = {
        "tool_run_command",
        "tool_run_python",
        "tool_run_probe",
        "tool_validate_poc",
        "tool_oast_callback",
    }
    for event in events:
        kind = str(event.get("kind") or "")
        if kind not in tool_kinds:
            continue
        payload = _dict(event.get("payload"))
        action_id = str(payload.get("action_id") or "")
        if not action_id:
            continue
        ok = payload.get("ok")
        if isinstance(ok, bool):
            outcomes[action_id] = "ok" if ok else "not confirmed"
        if payload.get("timed_out") is True:
            outcomes[action_id] = "timed out"
    return outcomes


def _deduped_recon_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    recon_events: list[dict[str, Any]] = []
    seen_recon_ids: set[str] = set()
    for event in events:
        if event.get("kind") != "recon_completed":
            continue
        event_id = str(event.get("event_id") or "").strip()
        if event_id:
            if event_id in seen_recon_ids:
                continue
            seen_recon_ids.add(event_id)
        recon_events.append(_dict(event.get("payload")))
    return recon_events


def _record_surface_status(status: object, status_counts: dict[str, int]) -> bool:
    if not isinstance(status, int) or isinstance(status, bool):
        return False
    status_label = str(status)
    status_counts[status_label] = status_counts.get(status_label, 0) + 1
    return True


def _recon_summary(events: list[dict[str, Any]]) -> dict[str, Any]:
    recon_events = _deduped_recon_events(events)
    payload: dict[str, Any] = recon_events[-1] if recon_events else {}
    pages = [_dict(item) for item in _list(payload.get("pages")) if isinstance(item, dict)]
    forms = sum(len(_list(page.get("forms"))) for page in pages)
    recon_page_urls = {str(page.get("url") or "") for page in pages if str(page.get("url") or "")}
    additional_surface_urls: set[str] = set()
    surface_payloads = _surface_map_payloads(events)
    surface_requests = [
        _dict(item)
        for surface_payload in surface_payloads
        for item in _list(surface_payload.get("requests"))
        if isinstance(item, dict)
    ]
    surface_findings = [
        _dict(item)
        for surface_payload in surface_payloads
        for item in _list(surface_payload.get("findings"))
        if isinstance(item, dict)
    ]
    surface_response_count = 0
    surface_status_counts: dict[str, int] = {}
    recon_request_count = 0
    for recon_payload in recon_events:
        recon_pages = [
            _dict(item) for item in _list(recon_payload.get("pages")) if isinstance(item, dict)
        ]
        http_req_count = _non_negative_int(recon_payload.get("http_request_count"))
        recon_request_count += (
            max(http_req_count, len(recon_pages))
            if http_req_count is not None
            else len(recon_pages)
        )
        for page in recon_pages:
            if _record_surface_status(page.get("status"), surface_status_counts):
                surface_response_count += 1
    for request in surface_requests:
        if not _record_surface_status(request.get("status"), surface_status_counts):
            continue
        surface_response_count += 1
        url = str(request.get("final_url") or request.get("url") or "")
        if url and url not in recon_page_urls:
            additional_surface_urls.add(url)
    source_kinds: list[str] = []
    if payload:
        source_kinds.append("recon_completed")
    source_kinds.extend(
        str(surface_payload.get("_report_source") or "") for surface_payload in surface_payloads
    )
    surface_finding_types = _dedupe_strings(
        [str(finding.get("type") or "") for finding in surface_findings]
    )[:20]
    target_url = str(payload.get("target_url") or _target_from_events(events))
    return {
        "target_url": target_url,
        "origin": str(payload.get("origin") or _safe_origin(target_url)),
        "page_count": len(pages) + len(additional_surface_urls),
        "form_count": forms,
        "query_parameter_names": _dedupe_strings(
            [str(item) for item in _list(payload.get("query_parameter_names"))]
        )[:20],
        "interesting_markers": _dedupe_strings(
            [
                *[str(item) for item in _list(payload.get("interesting_markers"))],
                *surface_finding_types,
            ]
        )[:20],
        "errors": _dedupe_strings(
            [
                *[str(item) for item in _list(payload.get("errors"))],
                *[
                    str(item)
                    for surface_payload in surface_payloads
                    for item in _list(surface_payload.get("errors"))
                ],
            ]
        )[:10],
        "source_kinds": _dedupe_strings(source_kinds),
        "surface_request_count": len(surface_requests) + recon_request_count,
        "surface_response_count": surface_response_count,
        "surface_status_counts": dict(
            sorted(surface_status_counts.items(), key=lambda item: int(item[0]))
        ),
        "surface_finding_count": len(surface_findings),
        "surface_finding_types": surface_finding_types,
    }


def _surface_map_payloads(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    payloads: list[dict[str, Any]] = []
    scan_action_ids, scan_observation_ids = _scan_probe_link_ids(events)
    seen_action_ids: set[str] = set()
    seen_observation_ids: set[str] = set()
    for event in events:
        kind = str(event.get("kind") or "")
        payload = _dict(event.get("payload"))
        if kind == "scan_probe":
            result = payload
        elif kind == "tool_run_probe":
            action_id = str(payload.get("action_id") or "")
            observation_id = str(payload.get("observation_id") or "")
            if (action_id and action_id in scan_action_ids) or (
                observation_id and observation_id in scan_observation_ids
            ):
                continue
            result = _tool_probe_result(payload)
        else:
            continue
        if str(result.get("probe") or "") != "surface_map":
            continue
        action_id = str(payload.get("action_id") or "")
        observation_id = str(
            payload.get("source_observation_id") or payload.get("observation_id") or ""
        )
        if (action_id and action_id in seen_action_ids) or (
            observation_id and observation_id in seen_observation_ids
        ):
            continue
        if action_id:
            seen_action_ids.add(action_id)
        if observation_id:
            seen_observation_ids.add(observation_id)
        result = dict(result)
        result["_report_source"] = f"{kind}:surface_map"
        payloads.append(result)
    return payloads


def _scan_probe_link_ids(
    events: list[dict[str, Any]],
) -> tuple[set[str], set[str]]:
    action_ids: set[str] = set()
    observation_ids: set[str] = set()
    for event in events:
        if event.get("kind") != "scan_probe":
            continue
        payload = _dict(event.get("payload"))
        action_id = str(payload.get("action_id") or "")
        observation_id = str(payload.get("source_observation_id") or "")
        if action_id:
            action_ids.add(action_id)
        if observation_id:
            observation_ids.add(observation_id)
    return action_ids, observation_ids


def _hosting_layer_summary(events: list[dict[str, Any]]) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    for event in events:
        if event.get("kind") == HOSTING_LAYER_EVENT_KIND:
            payload = _dict(event.get("payload"))
    if not payload:
        return {
            "enabled": False,
            "agent": "hosting-layer",
            "configured_live_sites": [],
            "summary": "",
            "findings": [],
            "checks": [],
        }

    checks = [
        _hosting_check_summary(_dict(item))
        for item in _list(payload.get("checks"))
        if isinstance(item, dict)
    ]
    findings = _dedupe_strings(
        [_clip(str(item), 300) for item in _list(payload.get("findings")) if str(item)]
    )
    return {
        "enabled": True,
        "agent": str(payload.get("agent") or "hosting-layer"),
        "mode": str(payload.get("mode") or ""),
        "configured_live_sites": [
            str(item) for item in _list(payload.get("configured_live_sites")) if str(item)
        ],
        "summary": _clip(str(payload.get("summary") or ""), 500),
        "findings": findings[:20],
        "checks": checks,
    }


def _hosting_check_summary(raw: dict[str, Any]) -> dict[str, Any]:
    headers = _dict(raw.get("headers"))
    return {
        "command": str(raw.get("command") or ""),
        "url": str(raw.get("url") or ""),
        "ok": bool(raw.get("ok")),
        "exit_code": raw.get("exit_code"),
        "status_code": raw.get("status_code"),
        "status_line": str(raw.get("status_line") or ""),
        "elapsed_ms": raw.get("elapsed_ms"),
        "location": str(raw.get("location") or headers.get("location") or ""),
        "server": str(raw.get("server") or headers.get("server") or ""),
        "cloudflare": bool(raw.get("cloudflare")),
        "error": _clip(str(raw.get("error") or raw.get("stderr") or ""), 300),
    }


def _hosting_layer_markdown(hosting: dict[str, Any]) -> list[str]:
    lines = [
        "",
        "## Live Hosting Layer",
        "",
        str(hosting.get("summary") or "Configured live hosting checks were run."),
        "",
        (
            "These checks are limited to the configured public hosting endpoint(s) "
            "and are separate from localhost vulnerability testing."
        ),
        "",
    ]
    findings = _list(hosting.get("findings"))
    if findings:
        lines.extend(["Observations:", ""])
        lines.extend(f"- {item}" for item in findings)
        lines.append("")

    checks = [_dict(item) for item in _list(hosting.get("checks")) if isinstance(item, dict)]
    if checks:
        lines.extend(
            [
                "| Command | URL | Status | Redirect | Cloudflare | Outcome |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for check in checks:
            status = check.get("status_code")
            if isinstance(status, int):
                status_text = str(status)
            else:
                status_text = str(check.get("status_line") or "")
            if not status_text:
                status_text = "no response"
            outcome = "ok" if check.get("ok") is True else str(check.get("error") or "not ok")
            lines.append(
                "| "
                + " | ".join(
                    _table_cell(value)
                    for value in (
                        check.get("command", ""),
                        check.get("url", ""),
                        status_text,
                        check.get("location", ""),
                        check.get("cloudflare", False),
                        outcome,
                    )
                )
                + " |"
            )
        lines.append("")
    return lines


def _engagement_payload(
    brief: EngagementBrief,
    *,
    brief_path: Path,
    target_url: str,
) -> dict[str, Any]:
    return {
        "brief_path": str(brief_path),
        "engagement_id": str(brief.engagement_id),
        "target_url": target_url,
        "scope": {
            "in_scope": list(brief.scope.in_scope),
            "out_of_scope": list(brief.scope.out_of_scope),
        },
        "rules_of_engagement": {
            "max_rps": brief.roe.max_rps,
            "no_destructive_actions": brief.roe.no_destructive_actions,
            "data_handling": str(brief.roe.data_handling),
        },
        "objectives": list(brief.objectives),
        "budget": {
            "max_cost_usd": brief.budget.max_cost_usd,
            "max_runtime_min": brief.budget.max_runtime_min,
        },
    }


def _methodology(work: list[dict[str, Any]], recon: dict[str, Any]) -> list[str]:
    methods = ["Reviewed the engagement brief, scope, rules of engagement, and objectives."]
    if recon.get("page_count") or recon.get("surface_response_count"):
        methods.append("Reviewed recorded discovery responses from the target.")
    actions = {item["action"] for item in work}
    if "probe_denied" in actions:
        methods.append("Recorded probe requests denied by the traffic policy before dispatch.")
    if "run_probe" in actions:
        methods.append("Reviewed the recorded probe attempts and their outcomes.")
    if "validate_poc" in actions:
        methods.append("Reviewed the recorded validation attempts and their outcomes.")
    methods.append("Produced this report from persisted workspace events and audit artifacts.")
    return methods


def _recommendations(*, findings: list[dict[str, Any]], flags: list[str]) -> list[str]:
    recommendations = [
        str(item.get("remediation") or item.get("recommendation") or "").strip()
        or _remediation_for(str(item.get("vuln_class") or ""))
        for item in findings
    ]
    if flags and not findings:
        recommendations.append(
            "Review the exploited path that exposed the captured proof, add regression "
            "coverage, and verify the fix with a focused retest."
        )
    recommendations.extend(
        [
            (
                "Retest all confirmed findings after remediation and preserve "
                "request/response evidence for closure."
            ),
            (
                "Monitor application logs around the assessed window for related "
                "exploitation indicators."
            ),
        ]
    )
    return _dedupe_strings(recommendations)


def _limitations(brief: EngagementBrief) -> list[str]:
    items = [
        (
            "Testing was limited to the in-scope assets and objectives defined in the "
            "engagement brief."
        ),
        (
            "Automated testing can miss vulnerabilities that require business context, "
            "privileged credentials, or long-running manual workflows."
        ),
        "Server-side effects depend on how the application handles each request.",
    ]
    if brief.roe.data_handling != "full":
        items.append(
            "Sensitive values are redacted or summarized according to the configured "
            "data-handling policy."
        )
    return items


def _executive_summary_text(  # noqa: PLR0913
    *,
    status: str,
    completed: bool,
    overall_risk: str,
    finding_count: int,
    flag_count: int,
    error: str | None,
    evidence_complete: bool,
    coverage_limited: bool,
) -> str:
    if not evidence_complete or coverage_limited:
        return _incomplete_evidence_summary(
            finding_count=finding_count,
            flag_count=flag_count,
            overall_risk=overall_risk,
            error=error,
            evidence_complete=evidence_complete,
            coverage_limited=coverage_limited,
        )
    if error:
        return (
            "The assessment ended with an error before normal completion. "
            "The report reflects evidence persisted before interruption."
        )
    if not completed and status != "completed":
        partial = (
            "The assessment did not reach normal completion. Results should be treated as partial."
        )
        if finding_count:
            partial += (
                f" Before interruption, Ravage recorded {finding_count} confirmed "
                f"finding(s); the highest observed risk level is {overall_risk}."
            )
        elif flag_count:
            partial += " Target proof material was captured before interruption."
        return partial
    if finding_count:
        return (
            f"The assessment completed with {finding_count} confirmed finding(s). "
            f"The highest observed risk level is {overall_risk}."
        )
    if flag_count:
        return (
            "The agent captured target proof material, indicating successful exploitation "
            "of an in-scope path. "
            "No structured confirmed finding record was present in the run artifacts."
        )
    return (
        "The assessment completed without a captured proof string or confirmed "
        "finding in the run artifacts."
    )


def _incomplete_evidence_summary(  # noqa: PLR0913
    *,
    finding_count: int,
    flag_count: int,
    overall_risk: str,
    error: str | None,
    evidence_complete: bool,
    coverage_limited: bool,
) -> str:
    reasons = []
    if not evidence_complete:
        reasons.append("Evidence sources are incomplete or unreadable.")
    if coverage_limited:
        reasons.append("Deterministic scan coverage is partial or unavailable.")
    summary = " ".join(reasons) + (
        " Results should be treated as partial; "
        "missing findings cannot be interpreted as a clean assessment."
    )
    if finding_count:
        summary += (
            f" Available evidence retains {finding_count} confirmed finding(s); "
            f"the highest observed risk level is {overall_risk}."
        )
    elif flag_count:
        summary += " Validated target proof material was retained."
    if error:
        summary += " The assessment also ended with an error before normal completion."
    return summary


def _severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = dict.fromkeys(_SEVERITY_ORDER, 0)
    for finding in findings:
        severity = str(finding.get("severity") or "Informational")
        counts[severity if severity in counts else "Informational"] += 1
    return counts


def _overall_risk(
    *,
    findings: list[dict[str, Any]],
    flags: list[str],
    status: str,
    evidence_complete: bool,
) -> str:
    if findings:
        return max(
            (str(item.get("severity") or "Informational") for item in findings),
            key=lambda severity: _SEVERITY_ORDER.get(severity, 0),
        )
    if flags:
        return "High"
    if not evidence_complete:
        return "Unknown"
    if status not in {"completed", "max_turns_reached"}:
        return "Informational"
    return "Low"


def _severity_for(vuln_class: str, raw: dict[str, Any]) -> str:
    explicit = str(raw.get("severity") or "").title()
    if explicit in _SEVERITY_ORDER:
        return explicit
    normalized = vuln_class.lower().replace("-", "_")
    return _VULN_SEVERITY.get(normalized, "Informational")


def _remediation_for(vuln_class: str) -> str:
    normalized = vuln_class.lower().replace("-", "_")
    return _REMEDIATIONS.get(
        normalized,
        (
            "Address the vulnerable behavior at the root cause, add regression tests, "
            "and retest the affected endpoint."
        ),
    )


def _impact_for(vuln_class: str, severity: str) -> str:
    return (
        f"The observed {vuln_class or 'vulnerability'} condition is rated {severity} based on the "
        "available evidence and should be remediated according to business impact."
    )


def _title_for(vuln_class: str, endpoint: dict[str, Any]) -> str:
    label = vuln_class.replace("_", " ").strip().title() or "Security Finding"
    url = str(endpoint.get("url") or "").strip()
    if not url:
        return label
    return f"{label} at {url}"


def _target_from_events(events: list[dict[str, Any]]) -> str:
    for event in events:
        if event.get("kind") in {"agent_started", "scan_started"}:
            payload = _dict(event.get("payload"))
            return str(payload.get("target_url") or "")
    return ""


def _safe_origin(target_url: str) -> str:
    safe_target = sanitize_url(target_url)
    if safe_target == REDACTED_URL:
        return ""
    try:
        parsed = urlsplit(safe_target)
    except ValueError:
        return ""
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def _dedupe_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    deduped: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in findings:
        key = str(finding.get("finding_id") or "")
        if not key:
            endpoint = _dict(finding.get("endpoint"))
            key = "|".join(
                [
                    str(finding.get("vuln_class") or ""),
                    str(endpoint.get("method") or ""),
                    str(endpoint.get("url") or ""),
                    str(finding.get("hypothesis") or ""),
                ]
            )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    return deduped


def _finding_markdown(index: int, finding: dict[str, Any]) -> list[str]:
    endpoint = _dict(finding.get("endpoint"))
    lines = [
        f"### {index}. {finding.get('title', 'Security Finding')}",
        "",
        f"- Severity: {finding.get('severity', 'Informational')}",
        f"- Class: {finding.get('vuln_class', '')}",
        f"- Endpoint: {endpoint.get('method', '')} {endpoint.get('url', '')}".rstrip(),
    ]
    cwe = _dict(finding.get("cwe"))
    if cwe.get("id"):
        cwe_text = f"{cwe['id']} ({cwe['name']})" if cwe.get("name") else str(cwe["id"])
        lines.append(f"- CWE: {cwe_text}")
    owasp = _list(finding.get("owasp"))
    if owasp:
        lines.append(f"- OWASP: {_join(owasp)}")
    cvss_score = finding.get("cvss_v3_score")
    cvss_vector = str(finding.get("cvss_v3_vector") or "").strip()
    if isinstance(cvss_score, (int, float)) and not isinstance(cvss_score, bool):
        cvss_text = f"{cvss_score:.1f} ({cvss_vector})" if cvss_vector else f"{cvss_score:.1f}"
        lines.append(f"- CVSS v3.1: {cvss_text}")
    lines.extend(
        [
            "",
            "Impact:",
            "",
            str(finding.get("impact") or ""),
            "",
            "Evidence:",
            "",
        ]
    )
    evidence = _list(finding.get("evidence"))
    if evidence:
        lines.extend(f"- {item}" for item in evidence)
    else:
        lines.append(
            "- Evidence was recorded in the audit database without inline request/response detail."
        )
    lines.extend(
        [
            "",
            "Recommendation:",
            "",
            str(finding.get("remediation") or finding.get("recommendation") or ""),
            "",
        ]
    )
    return lines


def redact_report_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Redact report contents and late metadata while preserving path separators."""
    return cast("dict[str, Any]", _redact_recursive(payload))


def _redact_recursive(value: object, *, path_context: bool = False) -> object:
    if isinstance(value, dict):
        return {
            redact_sensitive(str(key)): _redact_recursive(
                item, path_context=str(key).endswith(("_path", "_paths", "_dir"))
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_recursive(item, path_context=path_context) for item in value]
    if isinstance(value, str):
        if path_context:
            return "".join(
                part if _PATH_SEPARATOR_RE.fullmatch(part) else redact_sensitive(part)
                for part in _PATH_SEPARATOR_RE.split(value)
            )
        return redact_sensitive(value)
    return value


def _mask_proof(value: str) -> str:
    prefix = str(value).split("{", 1)[0] or "flag"
    return f"{prefix}{{REDACTED}}"


def _clip(value: str, limit: int) -> str:
    text = redact_sensitive(str(value))
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 15)].rstrip() + " [truncated]"


def _dedupe_strings(items: list[str]) -> list[str]:
    deduped: list[str] = []
    seen: set[str] = set()
    for item in items:
        text = str(item).strip()
        if not text or text in seen:
            continue
        seen.add(text)
        deduped.append(text)
    return deduped


def _dict(value: object) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _list(value: object) -> list[Any]:
    return list(value) if isinstance(value, list) else []


def _join(items: list[Any]) -> str:
    values = [str(item) for item in items if str(item)]
    return ", ".join(values) if values else "None recorded"


def _table_cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ").strip()
