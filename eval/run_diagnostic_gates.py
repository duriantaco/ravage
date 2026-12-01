#!/usr/bin/env python3
"""
Ravage 6-Gate Diagnostic Engine CLI.

Usage:
  python eval/run_diagnostic_gates.py <run_dir> --case eval/gate_cases/ravage-acme-box.yaml [--write-json]
  python eval/run_diagnostic_gates.py --compare <before_run_dir> <after_run_dir> --case <manifest.yaml>
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.gates import DiagnosticGateReport, GateResult, evaluate_run_gates  # noqa: E402

__all__ = [
    "DiagnosticGateReport",
    "GateResult",
    "compare_run_gates",
    "evaluate_run_gates",
    "render_comparison_table",
    "render_report_text",
]

_KEY_METRICS_BY_GATE: dict[str, tuple[tuple[str, str], ...]] = {
    "gate_1_integrity": (
        ("malformed_event_lines", "int"),
        ("corrupt_tool_result_json_count", "int"),
        ("truncated_tool_result_json_count", "int"),
        ("unmatched_model_starts", "int"),
        ("unmatched_tool_starts", "int"),
        ("cost_reconciled", "bool"),
        ("traffic_accounting_status", "str"),
        ("unmetered_action_count", "int"),
        ("reservation_count", "int"),
    ),
    "gate_2_surface": (
        ("route_discovery_recall", "pct"),
        ("route_representation_recall", "pct"),
        ("js_api_recall", "pct"),
        ("vuln_entrypoint_recall", "pct"),
    ),
    "gate_3_selection": (
        ("harness_override_rate", "pct"),
        ("override_flipped_to_forbidden_count", "int"),
        ("invalid_action_rate", "pct"),
        ("negative_control_burn_rate", "pct"),
        ("max_consecutive_negative_control_turns", "int"),
        ("post_confirmation_pivot_violations", "int"),
        ("endpoint_test_coverage", "pct"),
        ("duplicate_action_count", "int"),
    ),
    "gate_4_exploitation": (
        ("vuln_class_recall", "pct"),
        ("flag_recall", "pct"),
        ("observed_vs_captured_proof_gap", "int"),
        ("auth_progression_reached", "bool"),
    ),
    "gate_5_evidence": (
        ("negative_control_fp_count", "int"),
        ("provenance_link_rate", "pct"),
        ("contract_missing_rate", "pct"),
        ("exploit_contract_missing_count", "int"),
        ("remediation_populated_rate", "pct"),
    ),
    "gate_6_efficiency": (
        ("cost_usd", "usd"),
        ("cost_per_confirmed_vuln", "usd"),
        ("physical_requests_per_vuln", "num"),
        ("wasted_turn_fraction", "pct"),
        ("time_to_first_confirmed_vuln_s", "sec"),
    ),
}


def _fmt_metric(value: Any, fmt: str) -> str:
    if value is None:
        return "n/a"
    if fmt == "pct":
        return f"{float(value) * 100:.1f}%"
    if fmt == "usd":
        return f"${float(value):.4f}"
    if fmt == "sec":
        return f"{float(value):.1f}s"
    if fmt == "num":
        return f"{float(value):.1f}"
    if fmt == "int":
        return str(int(value))
    if fmt == "bool":
        return "yes" if bool(value) else "no"
    return str(value)


def _fmt_delta(before: Any, after: Any, fmt: str) -> str:
    if before is None or after is None:
        if before == after:
            return "—"
        return f"{_fmt_metric(before, fmt)} -> {_fmt_metric(after, fmt)}"
    if fmt in ("bool", "str"):
        return "—" if before == after else f"{_fmt_metric(before, fmt)} -> {_fmt_metric(after, fmt)}"
    diff = float(after) - float(before)
    if abs(diff) < 1e-9:
        return "0"
    sign = "+" if diff > 0 else ""
    if fmt == "pct":
        return f"{sign}{diff * 100:.1f}pp"
    if fmt == "usd":
        return f"{sign}${diff:.4f}"
    if fmt == "sec":
        return f"{sign}{diff:.1f}s"
    if fmt == "int":
        return f"{sign}{int(round(diff))}"
    return f"{sign}{diff:.1f}"


def render_report_text(report: DiagnosticGateReport) -> str:
    lines: list[str] = []
    lines.append("=" * 84)
    lines.append(
        f"RAVAGE 6-GATE DIAGNOSTIC REPORT | case={report.case_id} | overall={report.overall_status}"
    )
    lines.append(f"run_dir:  {report.run_dir}")
    lines.append(f"manifest: {report.manifest_path}")
    lines.append("=" * 84)

    for gid, gate in report.gates.items():
        lines.append(f"\n[{gate.status:4s}] {gid} — {gate.name}")
        key_specs = _KEY_METRICS_BY_GATE.get(gid, ())
        metric_parts = [
            f"{k}={_fmt_metric(gate.metrics.get(k), fmt)}"
            for k, fmt in key_specs
            if k in gate.metrics
        ]
        if metric_parts:
            # Wrap into readable lines of ~4 items
            for idx in range(0, len(metric_parts), 4):
                lines.append("  metrics: " + " | ".join(metric_parts[idx : idx + 4]))
        for fail in gate.failures:
            lines.append(f"  FAIL: {fail}")
        for warn in gate.warnings:
            lines.append(f"  WARN: {warn}")

    summary = report.to_compact_summary()
    lines.append("\n" + "-" * 84)
    lines.append(
        f"SUMMARY: overall={report.overall_status} "
        f"(PASS={summary['pass_count']}, WARN={summary['warn_count']}, FAIL={summary['fail_count']})"
    )
    lines.append("-" * 84)
    return "\n".join(lines)


def compare_run_gates(
    before_dir: Path | str,
    after_dir: Path | str,
    case_manifest: Path | str,
) -> dict[str, Any]:
    before = evaluate_run_gates(before_dir, case_manifest)
    after = evaluate_run_gates(after_dir, case_manifest)
    diffs: dict[str, Any] = {}
    for gid in before.gates:
        b_gate = before.gates[gid]
        a_gate = after.gates[gid]
        metric_deltas: dict[str, Any] = {}
        for key, fmt in _KEY_METRICS_BY_GATE.get(gid, ()):
            b_val = b_gate.metrics.get(key)
            a_val = a_gate.metrics.get(key)
            metric_deltas[key] = {
                "before": b_val,
                "after": a_val,
                "delta": _fmt_delta(b_val, a_val, fmt),
            }
        diffs[gid] = {
            "name": a_gate.name,
            "before_status": b_gate.status,
            "after_status": a_gate.status,
            "metrics": metric_deltas,
        }
    return {
        "case_id": before.case_id,
        "before_run_dir": before.run_dir,
        "after_run_dir": after.run_dir,
        "before_overall": before.overall_status,
        "after_overall": after.overall_status,
        "gates": diffs,
    }


def render_comparison_table(
    before: DiagnosticGateReport,
    after: DiagnosticGateReport,
) -> str:
    lines: list[str] = []
    lines.append("=" * 98)
    lines.append(
        f"RAVAGE 6-GATE COMPARISON | case={before.case_id} | "
        f"BEFORE={before.overall_status} -> AFTER={after.overall_status}"
    )
    lines.append(f"BEFORE: {before.run_dir}")
    lines.append(f"AFTER:  {after.run_dir}")
    lines.append("=" * 98)
    lines.append(f"{'Gate / Metric':<44} {'BEFORE':>16} {'AFTER':>16} {'DELTA':>18}")
    lines.append("-" * 98)

    for gid, b_gate in before.gates.items():
        a_gate = after.gates[gid]
        transition = (
            b_gate.status
            if b_gate.status == a_gate.status
            else f"{b_gate.status} -> {a_gate.status}"
        )
        lines.append(
            f"{gid + ' (' + a_gate.name + ')':<44} {b_gate.status:>16} {a_gate.status:>16} {transition:>18}"
        )
        for key, fmt in _KEY_METRICS_BY_GATE.get(gid, ()):
            b_val = b_gate.metrics.get(key)
            a_val = a_gate.metrics.get(key)
            lines.append(
                f"  {key:<42} {_fmt_metric(b_val, fmt):>16} "
                f"{_fmt_metric(a_val, fmt):>16} {_fmt_delta(b_val, a_val, fmt):>18}"
            )
        lines.append("-" * 98)
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Ravage 6-Gate Diagnostic Engine")
    parser.add_argument(
        "run_dir",
        nargs="?",
        type=Path,
        help="Run directory containing report.json and workspace/events.jsonl",
    )
    parser.add_argument(
        "--compare",
        nargs=2,
        metavar=("BEFORE_RUN_DIR", "AFTER_RUN_DIR"),
        type=Path,
        help="Compare two run directories side-by-side against the same case manifest",
    )
    parser.add_argument(
        "--case",
        required=True,
        type=Path,
        help="Path to evaluator ground-truth case manifest YAML (e.g. eval/gate_cases/ravage-acme-box.yaml)",
    )
    parser.add_argument(
        "--write-json",
        nargs="?",
        const="__default__",
        default=None,
        help="Write JSON output to <run_dir>/diagnostic_gates.json (or explicit path)",
    )
    parser.add_argument(
        "--fail-on-gate-fail",
        action="store_true",
        help="Exit with code 1 when overall gate status is FAIL",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.compare:
        before_dir, after_dir = args.compare
        before_report = evaluate_run_gates(before_dir, args.case)
        after_report = evaluate_run_gates(after_dir, args.case)
        print(render_comparison_table(before_report, after_report))
        if args.write_json is not None:
            out_path = (
                Path(after_dir) / "diagnostic_gates_compare.json"
                if args.write_json == "__default__"
                else Path(args.write_json)
            )
            payload = compare_run_gates(before_dir, after_dir, args.case)
            out_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(f"Wrote comparison JSON: {out_path}")
        if args.fail_on_gate_fail and after_report.overall_status == "FAIL":
            return 1
        return 0

    if args.run_dir is None:
        parser.error("Either <run_dir> or --compare <before_run_dir> <after_run_dir> is required")

    report = evaluate_run_gates(args.run_dir, args.case)
    print(render_report_text(report))
    if args.write_json is not None:
        out_path = (
            Path(args.run_dir) / "diagnostic_gates.json"
            if args.write_json == "__default__"
            else Path(args.write_json)
        )
        out_path.write_text(
            json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(f"Wrote gate report JSON: {out_path}")
    if args.fail_on_gate_fail and report.overall_status == "FAIL":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
