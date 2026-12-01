from __future__ import annotations

from pathlib import Path

from eval.gates.efficiency import evaluate_efficiency_gate
from eval.gates.evidence import evaluate_evidence_gate
from eval.gates.exploitation import evaluate_exploitation_gate
from eval.gates.integrity import evaluate_integrity_gate
from eval.gates.models import (
    CaseManifest,
    DiagnosticGateReport,
    GateResult,
    RunArtifacts,
    combine_status,
    load_run_artifacts,
)
from eval.gates.selection import evaluate_selection_gate
from eval.gates.surface import evaluate_surface_gate

__all__ = [
    "CaseManifest",
    "DiagnosticGateReport",
    "GateResult",
    "RunArtifacts",
    "evaluate_run_gates",
    "load_run_artifacts",
]


def evaluate_run_gates(
    run_dir: Path | str,
    case_manifest: Path | str,
) -> DiagnosticGateReport:
    """Evaluate all 6 diagnostic gates independently against a live or synthetic run."""
    run_path = Path(run_dir)
    manifest_path = Path(case_manifest)
    manifest = CaseManifest.from_yaml(manifest_path)
    artifacts = load_run_artifacts(run_path)

    # Always evaluate all 6 gates independently; never mask downstream gates on integrity failure.
    results = [
        evaluate_integrity_gate(artifacts, manifest),
        evaluate_surface_gate(artifacts, manifest),
        evaluate_selection_gate(artifacts, manifest),
        evaluate_exploitation_gate(artifacts, manifest),
        evaluate_evidence_gate(artifacts, manifest),
        evaluate_efficiency_gate(artifacts, manifest),
    ]
    gates = {res.gate_id: res for res in results}
    overall = combine_status([res.status for res in results])

    return DiagnosticGateReport(
        case_id=manifest.case_id,
        run_dir=str(run_path),
        manifest_path=str(manifest_path),
        overall_status=overall,
        gates=gates,
    )
