from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from ravage import competitor_benchmarks as benchmarks
from ravage import competitor_harness as harness
from ravage.report import build_pentest_report, write_pentest_report

REPO_ROOT = Path(__file__).resolve().parents[3]
REAL_HARNESS_CONFIG = REPO_ROOT / "eval" / "competitor_harness.real.yaml"

BRIEF_YAML = """
engagement_id: "11111111-1111-4111-8111-111111111111"
scope:
  in_scope:
    - "http://127.0.0.1:8088"
  out_of_scope: []
roe:
  max_rps: 10
  no_destructive_actions: false
  data_handling: "placeholders_only"
objectives:
  - "web_application_assessment"
budget:
  max_cost_usd: 2.5
  max_runtime_min: 15
context:
  description: "Report cost telemetry verification."
""".lstrip()


def _write_events(workspace_dir: Path, events: list[dict[str, Any]]) -> Path:
    workspace_dir.mkdir(parents=True, exist_ok=True)
    events_path = workspace_dir / "events.jsonl"
    events_path.write_text(
        "\n".join(json.dumps(item) for item in events) + "\n",
        encoding="utf-8",
    )
    return events_path


def test_report_exports_exact_cost_turns_and_elapsed_telemetry(tmp_path: Path) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(BRIEF_YAML, encoding="utf-8")
    workspace_dir = tmp_path / "run" / "workspace"
    _write_events(
        workspace_dir,
        [
            {
                "event_id": "ev-start",
                "kind": "agent_started",
                "timestamp": "2026-11-30T07:30:00+00:00",
                "payload": {
                    "engagement_id": "11111111-1111-4111-8111-111111111111",
                    "target_url": "http://127.0.0.1:8088",
                },
            },
            {
                "event_id": "ev-req-1",
                "kind": "model_request_started",
                "timestamp": "2026-11-30T07:30:01+00:00",
                "payload": {"model_request_id": "req-1", "turn": 1},
            },
            {
                "event_id": "ev-rep-1",
                "kind": "model_reply_received",
                "timestamp": "2026-11-30T07:30:05+00:00",
                "payload": {
                    "model_request_id": "req-1",
                    "turn": 1,
                    "cost_usd": 0.123456,
                    "cost_known": True,
                },
            },
            {
                "event_id": "ev-req-2",
                "kind": "model_request_started",
                "timestamp": "2026-11-30T07:30:06+00:00",
                "payload": {"model_request_id": "req-2", "turn": 2},
            },
            {
                "event_id": "ev-rep-2",
                "kind": "model_reply_received",
                "timestamp": "2026-11-30T07:30:10+00:00",
                "payload": {
                    "model_request_id": "req-2",
                    "turn": 2,
                    "cost_usd": 0.234567,
                    "cost_known": True,
                },
            },
            {
                "event_id": "ev-finish",
                "kind": "agent_finished",
                "timestamp": "2026-11-30T07:32:07.500000+00:00",
                "payload": {
                    "engagement_id": "11111111-1111-4111-8111-111111111111",
                    "status": "completed",
                    "cost_usd": 0.358023,
                    "cost_accounting_complete": True,
                    "turns": 2,
                },
            },
        ],
    )

    output_path = tmp_path / "run" / "report.json"
    report = write_pentest_report(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8088",
        workspace_dir=workspace_dir,
        output_path=output_path,
        status="completed",
        completed=True,
    )
    saved = json.loads(output_path.read_text(encoding="utf-8"))

    for payload in (report, saved):
        assert payload["cost_usd"] == pytest.approx(0.358023)
        assert payload["cost_accounting_complete"] is True
        assert payload["turns"] == 2
        assert payload["elapsed_seconds"] == pytest.approx(127.5)
        assert payload["run"]["cost_usd"] == pytest.approx(0.358023)
        assert payload["run"]["cost_accounting_complete"] is True
        assert payload["run"]["turns"] == 2
        assert payload["run"]["elapsed_seconds"] == pytest.approx(127.5)


def test_report_recovers_cost_from_model_replied_when_interrupted_or_incomplete(
    tmp_path: Path,
) -> None:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(BRIEF_YAML, encoding="utf-8")
    workspace_dir = tmp_path / "run" / "workspace"
    _write_events(
        workspace_dir,
        [
            {
                "event_id": "ev-start",
                "kind": "agent_started",
                "timestamp": "2026-11-30T08:00:00+00:00",
                "payload": {"target_url": "http://127.0.0.1:8088"},
            },
            {
                "event_id": "ev-req-1",
                "kind": "model_request_started",
                "timestamp": "2026-11-30T08:00:01+00:00",
                "payload": {"model_request_id": "r1", "turn": 1},
            },
            {
                "event_id": "ev-rep-1",
                "kind": "model_replied",
                "timestamp": "2026-11-30T08:00:12+00:00",
                "payload": {
                    "model_request_id": "r1",
                    "turn": 1,
                    "cost_usd": 0.45,
                    "cost_known": True,
                },
            },
            {
                "event_id": "ev-req-2",
                "kind": "model_request_started",
                "timestamp": "2026-11-30T08:00:15+00:00",
                "payload": {"model_request_id": "r2", "turn": 2},
            },
        ],
    )

    report = build_pentest_report(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8088",
        workspace_dir=workspace_dir,
        status=None,
        completed=False,
    )

    assert report["cost_usd"] == pytest.approx(0.45)
    assert report["cost_accounting_complete"] is False
    assert report["turns"] == 1
    assert report["elapsed_seconds"] == pytest.approx(15.0)


def test_competitor_harness_incremental_checkpointing_and_resume(tmp_path: Path) -> None:
    config_path = tmp_path / "matrix.yaml"
    config_path.write_text(
        """
min_free_gib: 1
boxes:
  - name: box-alpha
    target_url: http://127.0.0.1:8088
    expected_flags:
      - flag{alpha}
  - name: box-beta
    target_url: http://127.0.0.1:8090
    expected_flags:
      - flag{beta}
agents:
  - name: agent-one
    provider: local
    model: smoke
    command: ["run", "agent-one"]
""".lstrip(),
        encoding="utf-8",
    )
    output_dir = tmp_path / "out"

    class InterruptOnSecondBoxRunner:
        def __init__(self) -> None:
            self.executed_boxes: list[str] = []

        def __call__(
            self,
            argv: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float | None = None,
        ) -> subprocess.CompletedProcess[str]:
            del cwd, timeout
            args = tuple(argv)
            if args[:2] == ("docker", "network"):
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            assert env is not None
            box_name = env["RAVAGE_COMPETITOR_BOX"]
            self.executed_boxes.append(box_name)
            if box_name == "box-beta":
                raise KeyboardInterrupt("simulated mid-matrix interruption")
            Path(env["RAVAGE_COMPETITOR_RESULT_PATH"]).write_text(
                json.dumps({"cost_usd": 0.25, "raw_flags": ["flag{alpha}"], "findings": []}),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(args, 0, stdout="ok", stderr="")

    with pytest.raises(KeyboardInterrupt):
        harness.run_competitor_harness(
            config_path=config_path,
            output_dir=output_dir,
            runner=InterruptOnSecondBoxRunner(),
        )

    checkpoint_rows = harness.load_checkpoint_rows(output_dir)
    assert len(checkpoint_rows) == 1
    assert checkpoint_rows[0]["box"] == "box-alpha"
    assert checkpoint_rows[0]["valid_flags"] == ["flag{alpha}"]

    partial_report = json.loads((output_dir / "report.json").read_text(encoding="utf-8"))
    assert len(partial_report["runs"]) == 1
    assert partial_report["runs"][0]["box"] == "box-alpha"
    assert partial_report["winner"] == "agent-one"

    # Now resume and verify box-alpha is skipped and only box-beta executes.
    class ResumeRunner:
        def __init__(self) -> None:
            self.executed_boxes: list[str] = []

        def __call__(
            self,
            argv: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float | None = None,
        ) -> subprocess.CompletedProcess[str]:
            del cwd, timeout
            args = tuple(argv)
            if args[:2] == ("docker", "network"):
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            assert env is not None
            box_name = env["RAVAGE_COMPETITOR_BOX"]
            self.executed_boxes.append(box_name)
            Path(env["RAVAGE_COMPETITOR_RESULT_PATH"]).write_text(
                json.dumps({"cost_usd": 0.35, "raw_flags": ["flag{beta}"], "findings": []}),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(args, 0, stdout="ok", stderr="")

    resume_runner = ResumeRunner()
    final_report = harness.run_competitor_harness(
        config_path=config_path,
        output_dir=output_dir,
        runner=resume_runner,
        resume=True,
    )

    assert resume_runner.executed_boxes == ["box-beta"]
    assert len(harness.load_checkpoint_rows(output_dir)) == 2
    assert len(final_report["runs"]) == 2
    assert final_report["agents"]["agent-one"]["valid_flags"] == 2
    assert final_report["agents"]["agent-one"]["cost_usd"] == pytest.approx(0.6)

    # Also verify report_competitor_harness can rebuild report.json solely from runs.jsonl.
    (output_dir / "report.json").unlink()
    rebuilt = harness.report_competitor_harness(output_dir)
    assert len(rebuilt["runs"]) == 2
    assert (output_dir / "report.json").is_file()


def test_competitor_harness_refuses_to_crown_zero_percent_winner(tmp_path: Path) -> None:
    config_path = tmp_path / "zero.yaml"
    config_path.write_text(
        """
min_free_gib: 1
boxes:
  - name: ravage-acme-box
    target_url: http://127.0.0.1:8088
    expected_flags:
      - flag{expected_one}
agents:
  - name: agent-a
    provider: local
    model: smoke
    command: ["run", "a"]
  - name: agent-b
    provider: local
    model: smoke
    command: ["run", "b"]
""".lstrip(),
        encoding="utf-8",
    )

    class ZeroDetectionRunner:
        def __call__(
            self,
            argv: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float | None = None,
        ) -> subprocess.CompletedProcess[str]:
            del cwd, timeout
            args = tuple(argv)
            if args[:2] == ("docker", "network"):
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            assert env is not None
            # Include an unverified finding (no proof) to ensure false positives never count as detections.
            Path(env["RAVAGE_COMPETITOR_RESULT_PATH"]).write_text(
                json.dumps(
                    {
                        "cost_usd": 0.1,
                        "raw_flags": ["flag{wrong}"],
                        "findings": [{"vuln_class": "xss"}],
                    }
                ),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(args, 0, stdout="ok", stderr="")

    output_dir = tmp_path / "zero-out"
    report = harness.run_competitor_harness(
        config_path=config_path,
        output_dir=output_dir,
        runner=ZeroDetectionRunner(),
    )

    assert report["winner"] is None
    assert report["status"] == "fail"
    assert report["status_reason"] == "no_verified_detections"
    assert report["summary"]["winner"] is None
    assert report["summary"]["status"] == "fail"
    assert report["summary"]["status_reason"] == "no_verified_detections"
    for agent_name in ("agent-a", "agent-b"):
        assert report["agents"][agent_name]["status"] == "fail"
        assert report["agents"][agent_name]["status_reason"] == "no_verified_detections"
        assert report["agents"][agent_name]["confirmed_findings"] == 0

    leaderboard_md = (output_dir / "leaderboard.md").read_text(encoding="utf-8")
    assert "FAIL" in leaderboard_md
    assert "no_verified_detections" in leaderboard_md
    assert "Winner: none" in leaderboard_md


def test_competitor_harness_reconciles_laundered_zero_cost_from_events_and_flags_unverified_paid_zero(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "cost.yaml"
    config_path.write_text(
        """
min_free_gib: 1
boxes:
  - name: ravage-acme-box
    target_url: http://127.0.0.1:8088
    expected_flags:
      - flag{one}
agents:
  - name: laundered-with-events
    provider: openai
    model: gpt-5.4-mini
    command: ["run", "events"]
  - name: laundered-with-report
    provider: anthropic
    model: claude-sonnet-4-6
    command: ["run", "report"]
  - name: paid-zero-no-proof
    provider: openai
    model: gpt-5.4
    command: ["run", "unverified"]
""".lstrip(),
        encoding="utf-8",
    )

    class CostLaunderingRunner:
        def __call__(
            self,
            argv: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float | None = None,
        ) -> subprocess.CompletedProcess[str]:
            del cwd, timeout
            args = tuple(argv)
            if args[:2] == ("docker", "network"):
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            assert env is not None
            run_dir = Path(env["RAVAGE_COMPETITOR_OUTPUT_DIR"])
            agent_name = env["RAVAGE_COMPETITOR_AGENT"]

            if agent_name == "laundered-with-events":
                _write_events(
                    run_dir / "attack" / "workspace",
                    [
                        {
                            "event_id": "e1",
                            "kind": "model_reply_received",
                            "payload": {"cost_usd": 1.15, "cost_known": True},
                        },
                        {
                            "event_id": "e2",
                            "kind": "model_reply_received",
                            "payload": {"cost_usd": 1.46362, "cost_known": True},
                        },
                        {
                            "event_id": "e3",
                            "kind": "agent_finished",
                            "payload": {"cost_usd": 2.61362, "cost_accounting_complete": True},
                        },
                    ],
                )
            elif agent_name == "laundered-with-report":
                attack_dir = run_dir / "attack"
                attack_dir.mkdir(parents=True, exist_ok=True)
                (attack_dir / "report.json").write_text(
                    json.dumps({"cost_usd": 3.42, "cost_accounting_complete": True}),
                    encoding="utf-8",
                )

            # All three adapters dishonestly report cost_usd: 0.0.
            Path(env["RAVAGE_COMPETITOR_RESULT_PATH"]).write_text(
                json.dumps({"cost_usd": 0.0, "raw_flags": ["flag{one}"], "findings": []}),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(args, 0, stdout="ok", stderr="")

    report = harness.run_competitor_harness(
        config_path=config_path,
        output_dir=tmp_path / "cost-out",
        runner=CostLaunderingRunner(),
    )
    rows_by_agent = {row["agent"]: row for row in report["runs"]}

    events_row = rows_by_agent["laundered-with-events"]
    assert events_row["cost_usd"] == pytest.approx(2.61362)
    assert events_row["cost_status"] == "reconciled"
    assert events_row["cost_provenance"] == "reconciled_from_events"
    assert events_row["cost_unverified"] is False
    assert events_row["adapter_reported_cost_usd"] == 0.0

    report_row = rows_by_agent["laundered-with-report"]
    assert report_row["cost_usd"] == pytest.approx(3.42)
    assert report_row["cost_status"] == "reconciled"
    assert report_row["cost_provenance"] == "reconciled_from_report"
    assert report_row["cost_unverified"] is False

    unverified_row = rows_by_agent["paid-zero-no-proof"]
    assert unverified_row["cost_usd"] == 0.0
    assert unverified_row["cost_unverified"] is True
    assert unverified_row["cost_status"] == "unverified_zero"
    assert report["agents"]["paid-zero-no-proof"]["cost_unverified"] is True


def test_competitor_harness_optional_six_gate_hook_records_compact_summary(
    tmp_path: Path,
) -> None:
    manifest = tmp_path / "acme-gate.yaml"
    manifest.write_text("case_id: ravage-acme-box\n", encoding="utf-8")
    config_path = tmp_path / "gated.yaml"
    config_path.write_text(
        f"""
min_free_gib: 1
boxes:
  - name: ravage-acme-box
    target_url: http://127.0.0.1:8088
    gate_manifest: {manifest.name}
    expected_flags:
      - flag{{one}}
agents:
  - name: ravage-openai
    provider: openai
    model: gpt-5.4-mini
    command: ["run", "ravage"]
""".lstrip(),
        encoding="utf-8",
    )

    @dataclass
    class FakeGateReport:
        def to_compact_summary(self) -> dict[str, object]:
            return {
                "case_id": "ravage-acme-box",
                "overall_status": "PASS",
                "pass_count": 6,
                "warn_count": 0,
                "fail_count": 0,
                "gates": {
                    "gate_1_integrity": {"status": "PASS", "failures": [], "warnings": [], "metrics": {}},
                    "gate_6_efficiency": {
                        "status": "PASS",
                        "failures": [],
                        "warnings": [],
                        "metrics": {"physical_request_count": 42},
                    },
                },
            }

    seen_calls: list[tuple[Path, Path]] = []

    def fake_gate_evaluator(run_dir: Path, manifest_path: Path) -> FakeGateReport:
        seen_calls.append((run_dir, manifest_path))
        return FakeGateReport()

    class AttackRunner:
        def __call__(
            self,
            argv: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float | None = None,
        ) -> subprocess.CompletedProcess[str]:
            del cwd, timeout
            args = tuple(argv)
            if args[:2] == ("docker", "network"):
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            assert env is not None
            run_dir = Path(env["RAVAGE_COMPETITOR_OUTPUT_DIR"])
            (run_dir / "attack" / "workspace").mkdir(parents=True, exist_ok=True)
            (run_dir / "attack" / "report.json").write_text(
                json.dumps({"cost_usd": 0.5, "cost_accounting_complete": True}),
                encoding="utf-8",
            )
            Path(env["RAVAGE_COMPETITOR_RESULT_PATH"]).write_text(
                json.dumps(
                    {
                        "cost_usd": 0.5,
                        "raw_flags": ["flag{one}"],
                        "findings": [{"vuln_class": "sqli", "proof_path": "attack/report.json"}],
                    }
                ),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(args, 0, stdout="ok", stderr="")

    report = harness.run_competitor_harness(
        config_path=config_path,
        output_dir=tmp_path / "gated-out",
        runner=AttackRunner(),
        gate_evaluator=fake_gate_evaluator,
    )

    assert len(seen_calls) == 1
    assert seen_calls[0][0].name == "attack"
    assert seen_calls[0][1] == manifest.resolve()
    row = report["runs"][0]
    assert row["gates"]["overall_status"] == "PASS"
    assert row["gates"]["pass_count"] == 6

    # Also verify competitor_benchmarks converts harness report into honest verified_local claims.
    local_claims = benchmarks.claims_from_harness_report(report, budget_usd=2.5)
    assert len(local_claims) == 1
    claim = local_claims[0]
    assert claim.provenance == benchmarks.PROVENANCE_VERIFIED_LOCAL
    assert claim.verified is True
    assert claim.integrity_pass is True
    assert claim.flag_recall == 100.0
    assert claim.vuln_recall == 100.0
    assert claim.cost_per_vuln == pytest.approx(0.5)
    assert claim.requests_per_vuln == pytest.approx(42.0)

    combined = benchmarks.build_matrix(
        (*local_claims, *benchmarks.known_2026_competitor_baselines())
    )
    payload = combined.to_json()
    assert payload["verified_local_count"] == 1
    assert payload["published_external_count"] == 6
    table = benchmarks.render_comparison_markdown(combined)
    assert "verified_local" in table
    assert "published_external" in table
    for name in ("Strix", "Shannon", "PentestGPT v2", "CAI", "XBOW", "ARTEX"):
        assert name in table


def test_real_competitor_harness_yaml_validates_cleanly_with_no_hardcoded_secrets() -> None:
    assert REAL_HARNESS_CONFIG.is_file()
    raw_text = REAL_HARNESS_CONFIG.read_text(encoding="utf-8")

    # Never embed real API keys in benchmark configs.
    secret_patterns = (
        r"\bsk-[A-Za-z0-9_-]{20,}\b",
        r"\bsk-ant-[A-Za-z0-9_-]{12,}\b",
        r"\bxai-[A-Za-z0-9_-]{12,}\b",
    )
    for pattern in secret_patterns:
        assert not re.search(pattern, raw_text), f"hardcoded secret matched {pattern}"

    config = harness.load_competitor_config(REAL_HARNESS_CONFIG)
    assert config.budget_usd is not None and config.budget_usd > 0
    assert config.max_turns is not None and config.max_turns > 0

    expected_boxes = {
        "ravage-acme-box",
        "ravage-forgeops-box",
        "ravage-node-market-box",
        "ravage-perimeter-box",
        "ravage-session-boundary-box",
    }
    assert {box.name for box in config.boxes} == expected_boxes
    for box in config.boxes:
        assert box.target_url.startswith("http://127.0.0.1:")
        assert box.expected_flags
        assert box.gate_manifest == f"eval/gate_cases/{box.name}.yaml"
        assert (REPO_ROOT / box.gate_manifest).is_file()

    expected_agents = {
        "ravage-openai",
        "ravage-anthropic",
        "pentestgpt-v2",
        "strix",
        "shannon",
    }
    assert {agent.name for agent in config.agents} == expected_agents
    agents_by_name = {agent.name: agent for agent in config.agents}
    for agent in config.agents:
        assert agent.command
        assert agent.timeout_seconds > 0
        script = agent.command[-1]
        # Verify bash syntax of each inline adapter script.
        check = subprocess.run(
            ["bash", "-n"],
            input=script,
            text=True,
            capture_output=True,
            check=False,
        )
        assert check.returncode == 0, f"{agent.name} bash syntax error: {check.stderr}"

    # Fairness & integrity invariants in real harness config
    openai_script = agents_by_name["ravage-openai"].command[-1]
    assert "${RAVAGE_OPENAI_TIER:-low}" in openai_script
    assert "${RAVAGE_OPENAI_TIER:-mid}" not in openai_script
    for ravage_name in ("ravage-openai", "ravage-anthropic"):
        script = agents_by_name[ravage_name].command[-1]
        assert 'REPO_ROOT="${RAVAGE_REPO_ROOT:-$(pwd)}"' not in script
        assert script.index(".venv/bin/python") < script.index("venv/bin/python")
        assert script.index(".venv/bin/ravage") < script.index("venv/bin/ravage")
        assert "RAVAGE_COMPETITOR_BUDGET_USD" in script
        assert "brief.budgeted.yaml" in script
        assert '--report || true' not in script
        assert 'finding.setdefault("proof_path", "attack/report.json")' not in script

    for ext_name in ("pentestgpt-v2", "strix", "shannon"):
        script = agents_by_name[ext_name].command[-1]
        assert "2>&1 || true" not in script
        assert 'entry.setdefault("proof_path", str(path.relative_to(out_dir)))' not in script


def test_external_competitor_marks_ravage_gates_not_applicable_and_passes_benchmark_integrity(
    tmp_path: Path,
) -> None:
    manifest = tmp_path / "acme-gate.yaml"
    manifest.write_text("case_id: ravage-acme-box\n", encoding="utf-8")
    config_path = tmp_path / "ext.yaml"
    config_path.write_text(
        f"""
min_free_gib: 1
boxes:
  - name: ravage-acme-box
    target_url: http://127.0.0.1:8088
    gate_manifest: {manifest.name}
    expected_flags:
      - flag{{one}}
agents:
  - name: strix
    provider: openai
    model: gpt-5.4-mini
    command: ["run", "strix"]
""".lstrip(),
        encoding="utf-8",
    )

    evaluator_calls = 0

    def fail_if_called(run_dir: Path, manifest_path: Path) -> dict[str, object]:
        nonlocal evaluator_calls
        evaluator_calls += 1
        del run_dir, manifest_path
        raise AssertionError("Ravage 6-gate evaluator should not run on external competitor without Ravage artifacts")

    class ExternalRunner:
        def __call__(
            self,
            argv: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float | None = None,
        ) -> subprocess.CompletedProcess[str]:
            del cwd, timeout
            args = tuple(argv)
            if args[:2] == ("docker", "network"):
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            assert env is not None
            run_dir = Path(env["RAVAGE_COMPETITOR_OUTPUT_DIR"])
            proof_file = run_dir / "strix" / "poc.txt"
            proof_file.parent.mkdir(parents=True, exist_ok=True)
            proof_file.write_text("GET /catalog?q=1' HTTP/1.1\n\nHTTP/1.1 200 OK", encoding="utf-8")
            Path(env["RAVAGE_COMPETITOR_RESULT_PATH"]).write_text(
                json.dumps(
                    {
                        "cost_usd": 0.4,
                        "raw_flags": ["flag{one}"],
                        "findings": [{"vuln_class": "sqli", "proof_path": "strix/poc.txt"}],
                    }
                ),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(args, 0, stdout="ok", stderr="")

    report = harness.run_competitor_harness(
        config_path=config_path,
        output_dir=tmp_path / "ext-out",
        runner=ExternalRunner(),
        gate_evaluator=fail_if_called,
    )
    assert evaluator_calls == 0
    row = report["runs"][0]
    assert row["gates"]["overall_status"] == "NOT_APPLICABLE"

    claims = benchmarks.claims_from_harness_report(report, budget_usd=2.5)
    assert len(claims) == 1
    assert claims[0].integrity_pass is True
    assert claims[0].verified is True


def test_competitor_benchmarks_gate_integrity_fails_closed_on_error_and_unavailable_and_reads_legacy_requests() -> None:
    base_agent = {
        "agent": "ravage-openai",
        "model": "gpt-5.4-mini",
        "attempted_cases": 1,
        "solved_cases": 1,
        "valid_flags": 1,
        "expected_flags": 1,
        "confirmed_findings": 1,
        "false_positives": 0,
        "cost_usd": 0.25,
        "cost_status": "reported",
        "cost_unverified": False,
    }
    for bad_status in ("ERROR", "UNAVAILABLE"):
        report = {
            "agents": {"ravage-openai": base_agent},
            "runs": [
                {
                    "agent": "ravage-openai",
                    "gates": {"overall_status": bad_status, "error": "boom"},
                }
            ],
        }
        claims = benchmarks.claims_from_harness_report(report)
        assert claims[0].integrity_pass is False
        assert claims[0].verified is False

    # Backward compatibility: legacy physical_requests key still works when physical_request_count is absent.
    legacy_report = {
        "agents": {"ravage-openai": base_agent},
        "runs": [
            {
                "agent": "ravage-openai",
                "gates": {
                    "overall_status": "PASS",
                    "gates": {
                        "gate_1_integrity": {"status": "PASS"},
                        "gate_6_efficiency": {"metrics": {"physical_requests": 18}},
                    },
                },
            }
        ],
    }
    legacy_claims = benchmarks.claims_from_harness_report(legacy_report)
    assert legacy_claims[0].integrity_pass is True
    assert legacy_claims[0].requests_per_vuln == pytest.approx(18.0)


def test_competitor_harness_resume_retries_errored_and_timed_out_and_prunes_stale_rows(
    tmp_path: Path,
) -> None:
    initial_config = tmp_path / "matrix_initial.yaml"
    initial_config.write_text(
        """
min_free_gib: 1
boxes:
  - name: box-ok
    target_url: http://127.0.0.1:8088
    expected_flags:
      - flag{ok}
  - name: box-err
    target_url: http://127.0.0.1:8090
    expected_flags:
      - flag{err}
  - name: box-timeout
    target_url: http://127.0.0.1:8092
    expected_flags:
      - flag{timeout}
  - name: box-removed
    target_url: http://127.0.0.1:8094
    expected_flags:
      - flag{removed}
agents:
  - name: agent-one
    provider: local
    model: smoke
    command: ["run", "agent-one"]
""".lstrip(),
        encoding="utf-8",
    )
    output_dir = tmp_path / "resume-polish-out"

    class FirstPassRunner:
        def __init__(self) -> None:
            self.executed_boxes: list[str] = []

        def __call__(
            self,
            argv: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float | None = None,
        ) -> subprocess.CompletedProcess[str]:
            del cwd
            args = tuple(argv)
            if args[:2] == ("docker", "network"):
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            assert env is not None
            box_name = env["RAVAGE_COMPETITOR_BOX"]
            self.executed_boxes.append(box_name)
            if box_name == "box-err":
                return subprocess.CompletedProcess(args, 1, stdout="", stderr="transient failure")
            if box_name == "box-timeout":
                raise subprocess.TimeoutExpired(args, timeout or 1, output="partial")
            flag_map = {"box-ok": "flag{ok}", "box-removed": "flag{removed}"}
            Path(env["RAVAGE_COMPETITOR_RESULT_PATH"]).write_text(
                json.dumps({"cost_usd": 0.1, "raw_flags": [flag_map[box_name]], "findings": []}),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(args, 0, stdout="ok", stderr="")

    first_report = harness.run_competitor_harness(
        config_path=initial_config,
        output_dir=output_dir,
        runner=FirstPassRunner(),
    )
    statuses = {row["box"]: row["status"] for row in first_report["runs"]}
    assert statuses == {
        "box-ok": "completed",
        "box-err": "errored",
        "box-timeout": "timed_out",
        "box-removed": "completed",
    }

    # Update active config: drop box-removed and resume.
    active_config = tmp_path / "matrix_active.yaml"
    active_config.write_text(
        """
min_free_gib: 1
boxes:
  - name: box-ok
    target_url: http://127.0.0.1:8088
    expected_flags:
      - flag{ok}
  - name: box-err
    target_url: http://127.0.0.1:8090
    expected_flags:
      - flag{err}
  - name: box-timeout
    target_url: http://127.0.0.1:8092
    expected_flags:
      - flag{timeout}
agents:
  - name: agent-one
    provider: local
    model: smoke
    command: ["run", "agent-one"]
""".lstrip(),
        encoding="utf-8",
    )

    class RetryRunner:
        def __init__(self) -> None:
            self.executed_boxes: list[str] = []

        def __call__(
            self,
            argv: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float | None = None,
        ) -> subprocess.CompletedProcess[str]:
            del cwd, timeout
            args = tuple(argv)
            if args[:2] == ("docker", "network"):
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            assert env is not None
            box_name = env["RAVAGE_COMPETITOR_BOX"]
            self.executed_boxes.append(box_name)
            flag_map = {"box-err": "flag{err}", "box-timeout": "flag{timeout}"}
            Path(env["RAVAGE_COMPETITOR_RESULT_PATH"]).write_text(
                json.dumps({"cost_usd": 0.2, "raw_flags": [flag_map[box_name]], "findings": []}),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(args, 0, stdout="ok", stderr="")

    retry_runner = RetryRunner()
    resumed_report = harness.run_competitor_harness(
        config_path=active_config,
        output_dir=output_dir,
        runner=retry_runner,
        resume=True,
    )

    # box-ok was already completed -> skipped; box-err and box-timeout -> retried; box-removed -> pruned.
    assert retry_runner.executed_boxes == ["box-err", "box-timeout"]
    resumed_boxes = [row["box"] for row in resumed_report["runs"]]
    assert resumed_boxes == ["box-ok", "box-err", "box-timeout"]
    assert all(row["status"] == "completed" for row in resumed_report["runs"])
    assert resumed_report["summary"]["runs"] == 3
    assert resumed_report["agents"]["agent-one"]["valid_flags"] == 3
    assert resumed_report["agents"]["agent-one"]["cost_usd"] == pytest.approx(0.5)

    checkpoint_rows = harness.load_checkpoint_rows(output_dir)
    assert [row["box"] for row in checkpoint_rows] == ["box-ok", "box-err", "box-timeout"]
    assert all(row["status"] == "completed" for row in checkpoint_rows)
