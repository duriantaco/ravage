from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
import yaml

from ravage import __main__ as cli_main
from ravage.agent_core.source_navigation import (
    SourceNavigationRoute,
    build_source_navigation_policy,
)
from ravage.probe_suite_parts.result import ProbeRunResult
from ravage.report import (
    FAIL_ON_CHOICES,
    FAIL_ON_EXIT_CODE,
    FAIL_ON_SEVERITY_ALIASES,
    FailOnGateResult,
    build_pentest_report,
    evaluate_fail_on_gate,
    normalize_fail_on_severity,
    write_pentest_report,
)
from ravage.report_sarif import (
    SRCROOT_URI_BASE_ID,
    SourceLocation,
    build_source_location_index,
    sarif_from_report,
    validate_source_location,
)
from ravage.repository_context import capture_repository
from ravage.run_data.audit import AuditStore
from ravage.run_data.workspace import AgentWorkspace
from ravage.source_analysis import (
    SOURCE_MAP_SCHEMA,
    SourceRoute,
    analyze_source_root,
)

_ENGAGEMENT_ID = "11111111-2222-4333-8444-555555555555"


def _write_brief(tmp_path: Path, *, target_url: str = "http://127.0.0.1:8765") -> Path:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(
        yaml.safe_dump(
            {
                "engagement_id": _ENGAGEMENT_ID,
                "scope": {"in_scope": [target_url], "out_of_scope": []},
                "roe": {
                    "max_rps": 2,
                    "no_destructive_actions": True,
                    "data_handling": "redacted",
                },
                "objectives": ["web_application_assessment"],
                "budget": {"max_cost_usd": 1.0, "max_runtime_min": 5},
                "context": {
                    "description": "Local test application for CI fail-on and SARIF verification."
                },
            }
        ),
        encoding="utf-8",
    )
    return brief_path


def _confirmed_finding_payload(
    *,
    finding_id: str = "f-1",
    vuln_class: str = "sql_injection",
    severity: str = "High",
    status: str = "confirmed",
    method: str = "GET",
    url: str = "http://127.0.0.1:8765/search?q=test",
    params: list[str] | None = None,
    affected_parameters: list[str] | None = None,
    source_candidate_ids: list[str] | None = None,
    source_location: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "finding_id": finding_id,
        "engagement_id": _ENGAGEMENT_ID,
        "status": status,
        "vuln_class": vuln_class,
        "severity": severity,
        "endpoint": {
            "method": method,
            "url": url,
            "params": params if params is not None else ["q"],
        },
        "input": {
            "method": method,
            "parameters": params if params is not None else ["q"],
            **(
                {"affected_parameters": affected_parameters}
                if affected_parameters is not None
                else {}
            ),
        },
        "hypothesis": f"Confirmed {vuln_class} on {url}",
        "proof": {
            "http_request_final": f"{method} {url} HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\n",
            "response_final": "HTTP/1.1 200 OK\r\n\r\nSQL syntax error confirmed",
            "impact_description": f"Exploitable {vuln_class} confirmed with differential evidence.",
        },
        "exploit_steps": [
            {
                "step": 1,
                "indicator": "differential_sql_error",
                "http_request": f"{method} {url} HTTP/1.1",
                "response_snippet": "SQL syntax error confirmed",
            }
        ],
        "validator_vote": "confirm",
    }
    if source_candidate_ids is not None:
        payload["provenance"] = {"source_candidate_ids": source_candidate_ids}
    if source_location is not None:
        payload["source_location"] = source_location
    return payload


def _write_events(workspace: AgentWorkspace, events: list[dict[str, Any]]) -> None:
    workspace.events_path.write_text(
        "\n".join(json.dumps(item) for item in events) + "\n",
        encoding="utf-8",
    )


def _seed_run_with_findings(
    run_dir: Path,
    *,
    findings: list[dict[str, Any]],
    target_url: str = "http://127.0.0.1:8765",
) -> AgentWorkspace:
    workspace = AgentWorkspace.open(run_dir / "workspace")
    events: list[dict[str, Any]] = [
        {
            "event_id": f"ev-start-{uuid4().hex[:8]}",
            "kind": "agent_started",
            "timestamp": "2026-12-03T10:00:00+00:00",
            "payload": {"target_url": target_url, "engagement_id": _ENGAGEMENT_ID},
        }
    ]
    for idx, finding in enumerate(findings, start=1):
        events.append(
            {
                "event_id": f"ev-finding-{idx}",
                "kind": "finding_confirmed",
                "timestamp": f"2026-12-03T10:00:0{min(idx, 9)}+00:00",
                "payload": finding,
            }
        )
    events.append(
        {
            "event_id": f"ev-finish-{uuid4().hex[:8]}",
            "kind": "agent_finished",
            "timestamp": "2026-12-03T10:00:30+00:00",
            "payload": {"status": "completed", "engagement_id": _ENGAGEMENT_ID},
        }
    )
    _write_events(workspace, events)
    return workspace


# =============================================================================
# Group 1: Threshold ordering matrix
# =============================================================================


@pytest.mark.parametrize(
    ("finding_severity", "threshold", "expected_triggered"),
    [
        # Critical finding triggers every threshold
        ("Critical", "critical", True),
        ("Critical", "high", True),
        ("Critical", "medium", True),
        ("Critical", "low", True),
        ("Critical", "info", True),
        ("Critical", "informational", True),
        # High finding
        ("High", "critical", False),
        ("High", "high", True),
        ("High", "medium", True),
        ("High", "low", True),
        ("High", "info", True),
        ("High", "informational", True),
        # Medium finding
        ("Medium", "critical", False),
        ("Medium", "high", False),
        ("Medium", "medium", True),
        ("Medium", "low", True),
        ("Medium", "info", True),
        ("Medium", "informational", True),
        # Low finding
        ("Low", "critical", False),
        ("Low", "high", False),
        ("Low", "medium", False),
        ("Low", "low", True),
        ("Low", "info", True),
        ("Low", "informational", True),
        # Informational finding
        ("Informational", "critical", False),
        ("Informational", "high", False),
        ("Informational", "medium", False),
        ("Informational", "low", False),
        ("Informational", "info", True),
        ("Informational", "informational", True),
    ],
)
def test_fail_on_threshold_ordering_matrix(
    finding_severity: str,
    threshold: str,
    expected_triggered: bool,
) -> None:
    findings = [{"finding_id": "f-mat", "status": "confirmed", "severity": finding_severity}]
    result = evaluate_fail_on_gate(findings, threshold=threshold)
    assert isinstance(result, FailOnGateResult)
    assert result.threshold == FAIL_ON_SEVERITY_ALIASES[threshold]
    assert result.triggered is expected_triggered
    if expected_triggered:
        assert result.matched_count == 1
        assert result.highest_severity == finding_severity
        assert result.matched_finding_ids == ("f-mat",)
    else:
        assert result.matched_count == 0
        assert result.highest_severity is None
        assert result.matched_finding_ids == ()


def test_fail_on_normalization_and_multiple_findings_highest_severity() -> None:
    assert FAIL_ON_EXIT_CODE == 1
    assert normalize_fail_on_severity("  HIGH ") == "High"
    assert normalize_fail_on_severity("INFO") == "Informational"
    assert normalize_fail_on_severity("Informational") == "Informational"

    findings = [
        {"finding_id": "f-low", "status": "confirmed", "severity": "Low"},
        {"finding_id": "f-med", "status": "confirmed", "severity": "Medium"},
        {"finding_id": "f-crit", "status": "confirmed", "severity": "Critical"},
    ]
    result = evaluate_fail_on_gate(findings, threshold="medium")
    assert result.triggered is True
    assert result.matched_count == 2
    assert result.highest_severity == "Critical"
    assert result.matched_finding_ids == ("f-med", "f-crit")


# =============================================================================
# Group 2: Evidence-gated filtering (non-confirmed findings never trigger)
# =============================================================================


@pytest.mark.parametrize("threshold", FAIL_ON_CHOICES)
def test_fail_on_ignores_unconfirmed_and_empty_findings(threshold: str) -> None:
    non_confirmed = [
        {"finding_id": "f-sus", "status": "suspected", "severity": "Critical"},
        {"finding_id": "f-hyp", "status": "hypothesis", "severity": "Critical"},
        {"finding_id": "f-rej", "status": "rejected", "severity": "High"},
        {"finding_id": "f-none", "status": "", "severity": "Critical"},
        {"finding_id": "f-missing-status", "severity": "Critical"},
    ]
    res = evaluate_fail_on_gate(non_confirmed, threshold=threshold)
    assert res.triggered is False
    assert res.matched_count == 0
    assert res.highest_severity is None
    assert res.matched_finding_ids == ()

    empty_res = evaluate_fail_on_gate([], threshold=threshold)
    assert empty_res.triggered is False
    assert empty_res.matched_count == 0


# =============================================================================
# Group 3: Invalid --fail-on exits with code 2
# =============================================================================


@pytest.mark.parametrize("bad_value", ["", "severe", "urgent", "p0", "none"])
def test_normalize_fail_on_rejects_invalid_severity(bad_value: str) -> None:
    with pytest.raises(ValueError, match="unsupported --fail-on severity"):
        normalize_fail_on_severity(bad_value)


@pytest.mark.parametrize(
    "argv",
    [
        ["report", "/nonexistent", "--brief", "brief.yaml", "--fail-on", "bogus"],
        ["scan", "brief.yaml", "--fail-on", "bogus"],
        ["attack", "brief.yaml", "--fail-on", "bogus"],
        ["--brief", "brief.yaml", "--target-url", "http://127.0.0.1:8765", "--fail-on", "bogus"],
    ],
)
def test_cli_invalid_fail_on_exits_2(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli_main.main(argv)
    assert exc_info.value.code == 2
    err = capsys.readouterr().err
    assert "--fail-on" in err


# =============================================================================
# Group 4: CLI end-to-end exit codes across report, scan, attack, legacy main
# =============================================================================


def test_cli_report_fail_on_exit_codes_and_source_root(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    brief_path = _write_brief(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from flask import Flask, request\n"
        "import sqlite3\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.get('/search')\n"
        "def search():\n"
        "    q = request.args.get('q')\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    return str(conn.execute(f'SELECT * FROM items WHERE name = {q}').fetchall())\n",
        encoding="utf-8",
    )

    run_dir = tmp_path / "run-report"
    _seed_run_with_findings(
        run_dir,
        findings=[
            _confirmed_finding_payload(
                finding_id="f-high-1",
                vuln_class="sql_injection",
                severity="High",
                url="http://127.0.0.1:8765/search?q=abc",
            )
        ],
    )
    sarif_out = tmp_path / "out.sarif"

    # Below threshold (High < Critical) -> exit 0, SARIF still written with %SRCROOT%
    cli_main.main(
        [
            "report",
            str(run_dir),
            "--brief",
            str(brief_path),
            "--output",
            str(sarif_out),
            "--source-root",
            str(repo),
            "--fail-on",
            "critical",
        ]
    )
    assert sarif_out.is_file()
    sarif_payload = json.loads(sarif_out.read_text(encoding="utf-8"))
    loc = sarif_payload["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"] == {"uri": "app.py", "uriBaseId": SRCROOT_URI_BASE_ID}
    assert loc["region"]["startLine"] == 9
    assert str(repo) not in sarif_out.read_text(encoding="utf-8")

    # Threshold met (High >= High) -> exit 1, report written BEFORE exit, diagnostic on stderr
    sarif_out_2 = tmp_path / "out2.sarif"
    with pytest.raises(SystemExit) as exc_info:
        cli_main.main(
            [
                "report",
                str(run_dir),
                "--brief",
                str(brief_path),
                "--output",
                str(sarif_out_2),
                "--source-root",
                str(repo),
                "--fail-on",
                "high",
            ]
        )
    assert exc_info.value.code == FAIL_ON_EXIT_CODE
    assert sarif_out_2.is_file()
    captured = capsys.readouterr()
    assert "fail-on gate triggered" in captured.err


def test_cli_scan_fail_on_keeps_json_stdout_pure_and_writes_artifacts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    brief_path = _write_brief(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from flask import Flask, request\n"
        "import sqlite3\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.get('/search')\n"
        "def search():\n"
        "    q = request.args.get('q')\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    return str(conn.execute(f'SELECT * FROM items WHERE name = {q}').fetchall())\n",
        encoding="utf-8",
    )

    def _fake_run_builtin_probe(probe: str, **kwargs: Any) -> ProbeRunResult:
        return ProbeRunResult(
            ok=True,
            probe=probe,
            summary="simulated finding",
            findings=[],
            requests=[{"method": "GET", "url": "http://127.0.0.1:8765/search?q=1", "status": 200}],
            http_request_count=1,
            http_request_count_status="exact",
        )

    def _fake_record_verified_probe_findings(**kwargs: Any) -> None:
        workspace = kwargs["workspace"]
        audit: AuditStore = kwargs["audit"]
        finding = _confirmed_finding_payload(
            finding_id="scan-f-1",
            vuln_class="sql_injection",
            severity="High",
            url="http://127.0.0.1:8765/search?q=1",
        )
        workspace.record_event(kind="finding_confirmed", payload=finding)
        audit.record_finding_payload(
            finding_id=finding["finding_id"],
            engagement_id=UUID(_ENGAGEMENT_ID),
            vuln_class=finding["vuln_class"],
            status="confirmed",
            validator_vote="confirm",
            payload=finding,
        )

    monkeypatch.setattr(cli_main, "run_builtin_probe", _fake_run_builtin_probe)
    monkeypatch.setattr(
        cli_main,
        "record_verified_probe_findings",
        _fake_record_verified_probe_findings,
    )

    run_dir = tmp_path / "scan-run-triggered"
    sarif_path = tmp_path / "scan-report.sarif"
    with pytest.raises(SystemExit) as exc_info:
        cli_main.main(
            [
                "scan",
                str(brief_path),
                "--probe",
                "surface_map",
                "--run-dir",
                str(run_dir),
                "--report-path",
                str(sarif_path),
                "--source-root",
                str(repo),
                "--fail-on",
                "medium",
                "--json",
            ]
        )
    assert exc_info.value.code == FAIL_ON_EXIT_CODE
    captured = capsys.readouterr()
    # Stdout MUST remain pure JSON even when --fail-on exits 1
    summary_json = json.loads(captured.out)
    assert summary_json["confirmed_findings_count"] == 1
    assert "fail-on gate triggered" in captured.err
    assert (run_dir / "scan-summary.json").is_file()
    assert (run_dir / "run.json").is_file()
    assert sarif_path.is_file()
    sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    loc = sarif_doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "app.py"
    assert loc["artifactLocation"]["uriBaseId"] == SRCROOT_URI_BASE_ID
    assert loc["region"]["startLine"] == 9

    # Below threshold -> exit 0
    run_dir_pass = tmp_path / "scan-run-pass"
    cli_main.main(
        [
            "scan",
            str(brief_path),
            "--probe",
            "surface_map",
            "--run-dir",
            str(run_dir_pass),
            "--fail-on",
            "critical",
            "--json",
        ]
    )
    pass_out = json.loads(capsys.readouterr().out)
    assert pass_out["confirmed_findings_count"] == 1


def test_cli_attack_fail_on_not_forwarded_and_respects_child_returncode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    brief_path = _write_brief(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from flask import Flask, request\n"
        "import sqlite3\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.get('/search')\n"
        "def search():\n"
        "    q = request.args.get('q')\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    return str(conn.execute(f'SELECT * FROM items WHERE name = {q}').fetchall())\n",
        encoding="utf-8",
    )

    seen_commands: list[list[str]] = []

    def _fake_child_ok(command: list[str], stdout_path: Path) -> int:
        seen_commands.append(list(command))
        ws_idx = command.index("--workspace-dir") + 1
        ws_dir = Path(command[ws_idx])
        _seed_run_with_findings(
            ws_dir.parent,
            findings=[
                _confirmed_finding_payload(
                    finding_id="atk-f-1",
                    vuln_class="sql_injection",
                    severity="High",
                    url="http://127.0.0.1:8765/search?q=1",
                )
            ],
        )
        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        stdout_path.write_text("ok\n", encoding="utf-8")
        return 0

    monkeypatch.setattr(cli_main, "_run_subprocess_tee_stdout", _fake_child_ok)

    run_dir_1 = tmp_path / "atk-run-1"
    with pytest.raises(SystemExit) as exc_info:
        cli_main.main(
            [
                "attack",
                str(brief_path),
                "--run-dir",
                str(run_dir_1),
                "--source-root",
                str(repo),
                "--fail-on",
                "high",
            ]
        )
    assert exc_info.value.code == FAIL_ON_EXIT_CODE
    assert seen_commands
    assert "--fail-on" not in seen_commands[0]
    assert "--source-root" in seen_commands[0]
    canonical_report = json.loads((run_dir_1 / "report.json").read_text(encoding="utf-8"))
    assert canonical_report["findings"][0]["source_location"] == {
        "file_path": "app.py",
        "start_line": 9,
    }
    assert "fail-on gate triggered" in capsys.readouterr().err

    # Child non-zero exit code (e.g. 7) takes precedence over fail-on
    def _fake_child_fail(command: list[str], stdout_path: Path) -> int:
        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        stdout_path.write_text("boom\n", encoding="utf-8")
        return 7

    monkeypatch.setattr(cli_main, "_run_subprocess_tee_stdout", _fake_child_fail)
    run_dir_2 = tmp_path / "atk-run-2"
    with pytest.raises(SystemExit) as exc_info_2:
        cli_main.main(
            [
                "attack",
                str(brief_path),
                "--run-dir",
                str(run_dir_2),
                "--fail-on",
                "low",
            ]
        )
    assert exc_info_2.value.code == 7


def test_cli_legacy_main_fail_on(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    brief_path = _write_brief(tmp_path)
    ws_dir = tmp_path / "legacy-run" / "workspace"

    def _fake_run_ai_web_agent(*, brief_path: Path, target_url: str, settings: Any) -> None:
        _seed_run_with_findings(
            ws_dir.parent,
            findings=[
                _confirmed_finding_payload(
                    finding_id="legacy-f-1",
                    vuln_class="xss",
                    severity="Medium",
                    url="http://127.0.0.1:8765/greet?name=x",
                )
            ],
        )

    monkeypatch.setattr(cli_main, "run_ai_web_agent", _fake_run_ai_web_agent)

    # Medium >= Medium -> exit 1
    with pytest.raises(SystemExit) as exc_info:
        cli_main.main(
            [
                "--brief",
                str(brief_path),
                "--target-url",
                "http://127.0.0.1:8765",
                "--workspace-dir",
                str(ws_dir),
                "--fail-on",
                "medium",
            ]
        )
    assert exc_info.value.code == FAIL_ON_EXIT_CODE
    assert "fail-on gate triggered" in capsys.readouterr().err

    # Medium < High -> exit 0
    ws_dir_2 = tmp_path / "legacy-run-2" / "workspace"

    def _fake_run_ai_web_agent_2(*, brief_path: Path, target_url: str, settings: Any) -> None:
        _seed_run_with_findings(
            ws_dir_2.parent,
            findings=[
                _confirmed_finding_payload(
                    finding_id="legacy-f-2",
                    vuln_class="xss",
                    severity="Medium",
                    url="http://127.0.0.1:8765/greet?name=x",
                )
            ],
        )

    monkeypatch.setattr(cli_main, "run_ai_web_agent", _fake_run_ai_web_agent_2)
    cli_main.main(
        [
            "--brief",
            str(brief_path),
            "--target-url",
            "http://127.0.0.1:8765",
            "--workspace-dir",
            str(ws_dir_2),
            "--fail-on",
            "high",
        ]
    )


# =============================================================================
# Group 5: Exact sink line via source_candidate_ids (Tier 2) & source_analysis (Tier 3)
# =============================================================================


def test_tier2_exact_sink_line_via_source_candidate_ids_and_workspace_source_map(
    tmp_path: Path,
) -> None:
    brief_path = _write_brief(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "views.py").write_text(
        "from flask import Flask, request\n"
        "import sqlite3\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.get('/search')\n"
        "def search():\n"
        "    q = request.args.get('q')\n"
        "    sort = request.args.get('sort')\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    conn.execute(f'SELECT * FROM items WHERE name = {q}')\n"
        "    conn.execute(f'SELECT * FROM items ORDER BY {sort}')\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    source_map = analyze_source_root(repo)
    assert len(source_map.candidates) == 2
    q_cand = next(c for c in source_map.candidates if c.input_name == "q")
    sort_cand = next(c for c in source_map.candidates if c.input_name == "sort")
    assert q_cand.line == 10
    assert sort_cand.line == 11

    run_dir = tmp_path / "run-tier2"
    workspace = _seed_run_with_findings(
        run_dir,
        findings=[
            # Finding references BOTH candidate IDs; Tier 2 narrows via affected_parameters=['sort']
            _confirmed_finding_payload(
                finding_id="t2-f-1",
                vuln_class="sql_injection",
                severity="High",
                url="http://127.0.0.1:8765/search?q=1&sort=name",
                params=["q", "sort"],
                affected_parameters=["sort"],
                source_candidate_ids=[q_cand.candidate_id, sort_cand.candidate_id],
            )
        ],
    )
    artifacts_dir = workspace.root / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    (artifacts_dir / "source-map.json").write_text(
        json.dumps(source_map.to_json(), indent=2),
        encoding="utf-8",
    )

    # Works even when source_root=None because source-map.json + source_candidate_ids exist!
    report = build_pentest_report(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        workspace_dir=workspace.root,
        status="completed",
        completed=True,
    )
    finding = report["findings"][0]
    assert finding["source_candidate_ids"] == [q_cand.candidate_id, sort_cand.candidate_id]
    assert finding["source_location"] == {"file_path": "views.py", "start_line": 11}

    sarif = sarif_from_report(report)
    run_obj = sarif["runs"][0]
    assert run_obj["originalUriBaseIds"] == {
        SRCROOT_URI_BASE_ID: {
            "description": {"text": "Root directory of the analyzed source tree."}
        }
    }
    assert "uri" not in run_obj["originalUriBaseIds"][SRCROOT_URI_BASE_ID]
    res = run_obj["results"][0]
    assert res["locations"] == [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": "views.py", "uriBaseId": SRCROOT_URI_BASE_ID},
                "region": {"startLine": 11},
            }
        }
    ]
    assert res["properties"]["endpointUrl"] == (
        "http://127.0.0.1:8765/search?q=%5BREDACTED%5D&sort=%5BREDACTED%5D"
    )


def test_tier3_sink_candidate_match_without_candidate_ids(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "api").mkdir(parents=True)
    (repo / "api" / "routes.py").write_text(
        "from fastapi import FastAPI\n"
        "import subprocess\n"
        "app = FastAPI()\n"
        "\n"
        "@app.get('/ping')\n"
        "def ping(host: str):\n"
        "    return subprocess.check_output(f'ping -c 1 {host}', shell=True)\n",
        encoding="utf-8",
    )

    index = build_source_location_index(source_root=repo)
    finding = _confirmed_finding_payload(
        finding_id="t3-cmdi",
        vuln_class="command_injection",
        severity="Critical",
        url="http://127.0.0.1:8765/ping?host=127.0.0.1",
        params=["host"],
    )
    loc = index.resolve(finding)
    assert loc == SourceLocation(file_path="api/routes.py", start_line=7)


# =============================================================================
# Group 6: Route handler fallback for Python & JS/TS Express (Tier 4)
# =============================================================================


def test_tier4_python_parameterized_route_and_direct_over_relative_preference(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "main.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "\n"
        "@app.get('/users/admin')\n"
        "def admin_profile():\n"
        "    return {'role': 'admin'}\n"
        "\n"
        "@app.get('/users/{user_id}')\n"
        "def user_profile(user_id: int):\n"
        "    return {'id': user_id}\n",
        encoding="utf-8",
    )
    # Also add an unmounted relative router defining /users/admin -> direct must win
    (repo / "bp.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "\n"
        "@router.get('/users/admin')\n"
        "def shadow_admin():\n"
        "    return {}\n",
        encoding="utf-8",
    )

    source_map = analyze_source_root(repo)
    assert any(
        isinstance(route, SourceRoute)
        and route.route == "/users/{user_id}"
        and route.relative_file == "main.py"
        and route.start_line == 9
        and route.end_line == 10
        for route in source_map.routes
    )

    index = build_source_location_index(source_root=repo)

    # Parameterized match for /users/42 -> user_profile (lines 9-10)
    idor_finding = _confirmed_finding_payload(
        finding_id="t4-idor",
        vuln_class="idor",
        severity="High",
        url="http://127.0.0.1:8765/users/42",
        params=[],
    )
    loc = index.resolve(idor_finding)
    assert loc == SourceLocation(file_path="main.py", start_line=9, end_line=10)

    # Exact static direct match for /users/admin beats BOTH parameterized /users/{user_id} and relative bp.py
    bfla_finding = _confirmed_finding_payload(
        finding_id="t4-bfla",
        vuln_class="bfla",
        severity="High",
        url="http://127.0.0.1:8765/users/admin",
        params=[],
    )
    admin_loc = index.resolve(bfla_finding)
    assert admin_loc == SourceLocation(file_path="main.py", start_line=5, end_line=6)


def test_tier4_js_express_route_fallback_via_source_navigation(tmp_path: Path) -> None:
    repo = tmp_path / "express-repo"
    repo.mkdir()
    (repo / "server.js").write_text(
        'const express = require("express");\n'
        "const app = express();\n"
        "\n"
        'app.get("/items", (req, res) => {\n'
        '  res.send(req.query.q || "ok");\n'
        "});\n",
        encoding="utf-8",
    )

    policy = build_source_navigation_policy(capture_repository(repo))
    nav_routes = policy.route_locations()
    assert len(nav_routes) == 1
    assert isinstance(nav_routes[0], SourceNavigationRoute)
    assert nav_routes[0].method == "GET"
    assert nav_routes[0].route == "/items"
    assert nav_routes[0].relative_file == "server.js"
    assert nav_routes[0].start_line == 4
    assert nav_routes[0].end_line is None

    index = build_source_location_index(source_root=repo)
    xss_finding = _confirmed_finding_payload(
        finding_id="t4-js-xss",
        vuln_class="xss",
        severity="Medium",
        url="http://127.0.0.1:3000/items?q=<script>",
        params=["q"],
    )
    loc = index.resolve(xss_finding)
    assert loc == SourceLocation(file_path="server.js", start_line=4, end_line=None)


def test_tier4_unknown_method_requires_unique_route_across_methods(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "\n"
        "@app.get('/unique')\n"
        "def get_unique():\n"
        "    return 'ok'\n"
        "\n"
        "@app.get('/shared')\n"
        "def get_shared():\n"
        "    return 'get'\n"
        "\n"
        "@app.post('/shared')\n"
        "def post_shared():\n"
        "    return 'post'\n",
        encoding="utf-8",
    )

    index = build_source_location_index(source_root=repo)
    # Unknown method on /unique -> resolves to single handler
    unique_finding = _confirmed_finding_payload(
        finding_id="f-u",
        vuln_class="xss",
        method="",
        url="http://127.0.0.1:8765/unique",
        params=[],
    )
    assert index.resolve(unique_finding) == SourceLocation(
        file_path="app.py", start_line=5, end_line=6
    )

    # Unknown method on /shared -> ambiguous across GET (line 9) and POST (line 13) -> None
    shared_finding = _confirmed_finding_payload(
        finding_id="f-s",
        vuln_class="xss",
        method="",
        url="http://127.0.0.1:8765/shared",
        params=[],
    )
    assert index.resolve(shared_finding) is None


# =============================================================================
# Group 7: Anti-hallucination ambiguity refusal
# =============================================================================


def test_anti_hallucination_duplicate_routes_across_files_refuse_location(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    source_code = (
        "from flask import Flask, request\n"
        "import sqlite3\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.get('/search')\n"
        "def search():\n"
        "    q = request.args.get('q')\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    return str(conn.execute(f'SELECT * FROM items WHERE name = {q}').fetchall())\n"
    )
    (repo / "app_a.py").write_text(source_code, encoding="utf-8")
    (repo / "app_b.py").write_text(source_code, encoding="utf-8")

    index = build_source_location_index(source_root=repo)
    finding = _confirmed_finding_payload(
        finding_id="ambig-1",
        vuln_class="sql_injection",
        severity="High",
        url="http://127.0.0.1:8765/search?q=1",
        params=["q"],
    )
    assert index.resolve(finding) is None

    # SARIF falls back to HTTP endpoint URI and omits originalUriBaseIds
    report = {
        "status": "completed",
        "completed": True,
        "error": "",
        "source_quality": {"status": "complete"},
        "scan_coverage": {"status": "not_available"},
        "findings": [finding],
    }
    sarif = sarif_from_report(report, source_root=repo)
    run_obj = sarif["runs"][0]
    assert "originalUriBaseIds" not in run_obj
    assert run_obj["results"][0]["locations"] == [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": "http://127.0.0.1:8765/search?q=%5BREDACTED%5D"}
            }
        }
    ]


def test_anti_hallucination_ambiguous_tier2_and_mismatched_param_tier3(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from flask import Flask, request\n"
        "import sqlite3\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.get('/search')\n"
        "def search():\n"
        "    q = request.args.get('q')\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    conn.execute(f'SELECT * FROM a WHERE x = {q}')\n"
        "    conn.execute(f'SELECT * FROM b WHERE y = {q}')\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    source_map = analyze_source_root(repo)
    assert len(source_map.candidates) == 2

    # Without source_root, two ambiguous candidate IDs on lines 9 & 10 -> Tier 2 refuses -> None
    ws_dir = tmp_path / "ws"
    (ws_dir / "artifacts").mkdir(parents=True)
    (ws_dir / "artifacts" / "source-map.json").write_text(
        json.dumps(source_map.to_json()),
        encoding="utf-8",
    )
    idx_no_root = build_source_location_index(source_root=None, workspace_dir=ws_dir)
    ambig_finding = _confirmed_finding_payload(
        finding_id="ambig-t2",
        vuln_class="sql_injection",
        url="http://127.0.0.1:8765/search?q=1",
        params=["q"],
        source_candidate_ids=[c.candidate_id for c in source_map.candidates],
    )
    assert idx_no_root.resolve(ambig_finding) is None

    # With source_root and mismatched parameter 'other' -> Tier 3 refuses sink line,
    # Tier 4 falls back cleanly to handler def (lines 6-11), never hallucinating line 9 or 10.
    idx_with_root = build_source_location_index(source_root=repo)
    other_param_finding = _confirmed_finding_payload(
        finding_id="other-param",
        vuln_class="sql_injection",
        url="http://127.0.0.1:8765/search?other=1",
        params=["other"],
    )
    assert idx_with_root.resolve(other_param_finding) == SourceLocation(
        file_path="app.py", start_line=6, end_line=11
    )


# =============================================================================
# Group 8: Strict path-containment & symlink security tests + zero host leakage
# =============================================================================


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "a" * 1025,
        "app\x00.py",
        "app\n.py",
        "app\r.py",
        "app\x1f.py",
        "app\x7f.py",
        "src\\app.py",
        "/etc/passwd",
        "C:/Windows/win.ini",
        "file:///etc/passwd",
        "src//app.py",
        "src/./app.py",
        "../secret.py",
        "src/../secret.py",
        "src/<SECRET_REDACTED>/app.py",
        "src/flag{REDACTED}.py",
    ],
)
def test_validate_source_location_rejects_unsafe_paths(bad_path: str) -> None:
    assert validate_source_location({"file_path": bad_path, "start_line": 1}) is None


def test_validate_source_location_rejects_non_string_and_invalid_lines() -> None:
    assert validate_source_location(None) is None
    assert validate_source_location({"file_path": 123}) is None  # type: ignore[dict-item]
    assert validate_source_location({"file_path": ["app.py"]}) is None  # type: ignore[dict-item]

    # Bool line numbers rejected; non-positive start_line drops both start and end
    assert validate_source_location(
        {"file_path": "app.py", "start_line": True, "end_line": 5}
    ) == SourceLocation(file_path="app.py", start_line=None, end_line=None)
    assert validate_source_location(
        {"file_path": "app.py", "start_line": 0, "end_line": 5}
    ) == SourceLocation(file_path="app.py", start_line=None, end_line=None)
    assert validate_source_location(
        {"file_path": "app.py", "start_line": -2, "end_line": 5}
    ) == SourceLocation(file_path="app.py", start_line=None, end_line=None)
    # end_line < start_line -> end_line omitted
    assert validate_source_location(
        {"file_path": "app.py", "start_line": 10, "end_line": 5}
    ) == SourceLocation(file_path="app.py", start_line=10, end_line=None)
    # end_line bool -> omitted
    assert validate_source_location(
        {"file_path": "app.py", "start_line": 1, "end_line": True}
    ) == SourceLocation(file_path="app.py", start_line=1, end_line=None)
    # to_json omits None fields
    assert SourceLocation(file_path="app.py").to_json() == {"file_path": "app.py"}
    assert SourceLocation(file_path="app.py", start_line=4).to_json() == {
        "file_path": "app.py",
        "start_line": 4,
    }


def test_validate_source_location_containment_symlinks_and_line_bounds(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "sub").mkdir(parents=True)
    target_file = repo / "sub" / "app.py"
    target_file.write_text("line1\nline2\nline3\n", encoding="utf-8")

    outside = tmp_path / "outside.py"
    outside.write_text("secret = 1\n", encoding="utf-8")

    # Symlinked file inside repo pointing outside -> rejected
    sym_file = repo / "link.py"
    os.symlink(outside, sym_file)
    assert validate_source_location({"file_path": "link.py", "start_line": 1}, source_root=repo) is None

    # Symlinked file inside repo pointing inside repo -> ALSO rejected (any symlink rejected)
    sym_internal = repo / "internal_link.py"
    os.symlink(target_file, sym_internal)
    assert (
        validate_source_location(
            {"file_path": "internal_link.py", "start_line": 1}, source_root=repo
        )
        is None
    )

    # Symlinked directory inside repo -> rejected
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "x.py").write_text("x = 1\n", encoding="utf-8")
    os.symlink(outside_dir, repo / "linked_dir")
    assert (
        validate_source_location(
            {"file_path": "linked_dir/x.py", "start_line": 1}, source_root=repo
        )
        is None
    )

    # Symlinked source_root itself -> rejected
    sym_root = tmp_path / "sym_repo"
    os.symlink(repo, sym_root)
    assert (
        validate_source_location(
            {"file_path": "sub/app.py", "start_line": 1}, source_root=sym_root
        )
        is None
    )

    # Directory path instead of regular file -> rejected
    assert validate_source_location({"file_path": "sub", "start_line": 1}, source_root=repo) is None

    # Nonexistent file -> rejected
    assert (
        validate_source_location({"file_path": "sub/missing.py", "start_line": 1}, source_root=repo)
        is None
    )

    # Line clamping: end_line > 3 clamped to 3
    assert validate_source_location(
        {"file_path": "sub/app.py", "start_line": 2, "end_line": 99},
        source_root=repo,
    ) == SourceLocation(file_path="sub/app.py", start_line=2, end_line=3)

    # Out-of-bounds start_line > 3 drops both start_line and end_line
    assert validate_source_location(
        {"file_path": "sub/app.py", "start_line": 10, "end_line": 15},
        source_root=repo,
    ) == SourceLocation(file_path="sub/app.py", start_line=None, end_line=None)


def test_sarif_zero_host_path_leakage_and_uri_encoding(tmp_path: Path) -> None:
    repo = tmp_path / "secret-host-dir"
    (repo / "src dir").mkdir(parents=True)
    (repo / "src dir" / "handler.py").write_text("x = 1\ny = 2\n", encoding="utf-8")

    report = {
        "status": "completed",
        "completed": True,
        "error": "",
        "source_quality": {"status": "complete"},
        "scan_coverage": {"status": "not_available"},
        "findings": [
            _confirmed_finding_payload(
                finding_id="leak-check",
                vuln_class="xss",
                severity="Medium",
                url="http://127.0.0.1:8765/page",
                source_location={"file_path": "src dir/handler.py", "start_line": 2},
            )
        ],
    }
    sarif = sarif_from_report(report, source_root=repo)
    serialized = json.dumps(sarif)
    assert str(repo) not in serialized
    assert str(tmp_path) not in serialized
    assert "secret-host-dir" not in serialized
    assert "file://" not in serialized

    run_obj = sarif["runs"][0]
    assert "uri" not in run_obj["originalUriBaseIds"][SRCROOT_URI_BASE_ID]
    loc = run_obj["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "src%20dir/handler.py"
    assert loc["artifactLocation"]["uriBaseId"] == SRCROOT_URI_BASE_ID
    assert loc["region"] == {"startLine": 2}


# =============================================================================
# Group 9: Backwards compatibility
# =============================================================================


def test_backwards_compatibility_sarif_without_source_root_and_source_map_schema(
    tmp_path: Path,
) -> None:
    brief_path = _write_brief(tmp_path)
    run_dir = tmp_path / "run-compat"
    workspace = _seed_run_with_findings(
        run_dir,
        findings=[
            _confirmed_finding_payload(
                finding_id="compat-1",
                vuln_class="sqli",
                severity="High",
                url="http://127.0.0.1:8765/search?q=1",
            )
        ],
    )
    sarif_path = run_dir / "report.sarif"
    write_pentest_report(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        workspace_dir=workspace.root,
        output_path=sarif_path,
        status="completed",
        completed=True,
    )
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    run_obj = sarif["runs"][0]
    assert "originalUriBaseIds" not in run_obj
    res = run_obj["results"][0]
    assert res["locations"] == [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": "http://127.0.0.1:8765/search?q=%5BREDACTED%5D"}
            }
        }
    ]
    assert "endpointUrl" not in res["properties"]

    # SourceMap.to_json() preserves exact ravage.source-map.v1 schema without leaking routes
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/ok')\ndef ok():\n    return 1\n",
        encoding="utf-8",
    )
    sm = analyze_source_root(repo)
    assert len(sm.routes) == 1
    sm_json = sm.to_json()
    assert sm_json["schema"] == SOURCE_MAP_SCHEMA
    assert "routes" not in sm_json


# =============================================================================
# Group 10: Peer-review hardening regressions (tampered source-map, Tier-1, symlinks)
# =============================================================================


def test_tampered_workspace_source_map_ignored_when_source_root_provided(
    tmp_path: Path,
) -> None:
    brief_path = _write_brief(tmp_path)

    # Build a genuinely schema-valid decoy source-map.json pointing at decoy.py:9.
    decoy_repo = tmp_path / "decoy-repo"
    decoy_repo.mkdir()
    (decoy_repo / "decoy.py").write_text(
        "from flask import Flask, request\n"
        "import sqlite3\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.get('/decoy-only')\n"
        "def decoy_only():\n"
        "    q = request.args.get('q')\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    return str(conn.execute(f'SELECT * FROM items WHERE name = {q}').fetchall())\n",
        encoding="utf-8",
    )
    decoy_map = analyze_source_root(decoy_repo)
    assert len(decoy_map.candidates) == 1
    tampered_cand = decoy_map.candidates[0]
    assert tampered_cand.relative_file == "decoy.py"
    assert tampered_cand.line == 9

    # Real repo contains real.py (actual /search sink) AND a benign decoy.py with >=9 lines
    # so validate_source_location would have accepted decoy.py:9 if the tampered map were merged.
    real_repo = tmp_path / "real-repo"
    real_repo.mkdir()
    (real_repo / "real.py").write_text(
        "from flask import Flask, request\n"
        "import sqlite3\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.get('/search')\n"
        "def search():\n"
        "    q = request.args.get('q')\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    return str(conn.execute(f'SELECT * FROM items WHERE name = {q}').fetchall())\n",
        encoding="utf-8",
    )
    (real_repo / "decoy.py").write_text("# line\n" * 12, encoding="utf-8")

    run_dir = tmp_path / "run-tampered"
    finding_with_real_route = _confirmed_finding_payload(
        finding_id="tamper-real-route",
        vuln_class="sql_injection",
        severity="High",
        url="http://127.0.0.1:8765/search?q=1",
        params=["q"],
        source_candidate_ids=[tampered_cand.candidate_id],
    )
    finding_only_tampered = _confirmed_finding_payload(
        finding_id="tamper-decoy-only",
        vuln_class="sql_injection",
        severity="High",
        url="http://127.0.0.1:8765/decoy-only?q=1",
        params=["q"],
        source_candidate_ids=[tampered_cand.candidate_id],
    )
    workspace = _seed_run_with_findings(
        run_dir,
        findings=[finding_with_real_route, finding_only_tampered],
    )
    artifacts_dir = workspace.root / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    (artifacts_dir / "source-map.json").write_text(
        json.dumps(decoy_map.to_json(), indent=2),
        encoding="utf-8",
    )

    # Sanity check: without source_root, the workspace source-map.json IS valid and resolves decoy.py:9.
    idx_workspace_only = build_source_location_index(
        source_root=None,
        workspace_dir=workspace.root,
    )
    assert idx_workspace_only.resolve(finding_only_tampered) == SourceLocation(
        file_path="decoy.py", start_line=9
    )

    # With source_root supplied, workspace/artifacts/source-map.json MUST NOT be merged.
    idx_with_root = build_source_location_index(
        source_root=real_repo,
        workspace_dir=workspace.root,
    )
    assert idx_with_root.resolve(finding_with_real_route) == SourceLocation(
        file_path="real.py", start_line=9
    )
    assert idx_with_root.resolve(finding_only_tampered) is None

    report = build_pentest_report(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        workspace_dir=workspace.root,
        status="completed",
        completed=True,
        source_root=real_repo,
    )
    by_id = {item["finding_id"]: item for item in report["findings"]}
    assert by_id["tamper-real-route"]["source_location"] == {
        "file_path": "real.py",
        "start_line": 9,
    }
    assert "source_location" not in by_id["tamper-decoy-only"]


def test_workspace_source_map_rejects_symlinked_artifacts_dir_and_file(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from flask import Flask, request\n"
        "import sqlite3\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.get('/search')\n"
        "def search():\n"
        "    q = request.args.get('q')\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    return str(conn.execute(f'SELECT * FROM items WHERE name = {q}').fetchall())\n",
        encoding="utf-8",
    )
    source_map = analyze_source_root(repo)
    cand_id = source_map.candidates[0].candidate_id
    finding = _confirmed_finding_payload(
        finding_id="sym-ws",
        vuln_class="sql_injection",
        url="http://127.0.0.1:8765/search?q=1",
        params=["q"],
        source_candidate_ids=[cand_id],
    )

    outside_dir = tmp_path / "outside-artifacts"
    outside_dir.mkdir()
    outside_map = outside_dir / "source-map.json"
    outside_map.write_text(json.dumps(source_map.to_json()), encoding="utf-8")

    # Symlinked artifacts directory -> rejected via O_DIRECTORY | O_NOFOLLOW
    ws_sym_dir = tmp_path / "ws-sym-dir"
    ws_sym_dir.mkdir()
    os.symlink(outside_dir, ws_sym_dir / "artifacts")
    assert (
        build_source_location_index(source_root=None, workspace_dir=ws_sym_dir).resolve(finding)
        is None
    )

    # Symlinked source-map.json inside real artifacts dir -> rejected via dir_fd + O_NOFOLLOW
    ws_sym_file = tmp_path / "ws-sym-file"
    (ws_sym_file / "artifacts").mkdir(parents=True)
    os.symlink(outside_map, ws_sym_file / "artifacts" / "source-map.json")
    assert (
        build_source_location_index(source_root=None, workspace_dir=ws_sym_file).resolve(finding)
        is None
    )


def test_write_pentest_report_sarif_preserves_tier1_rejection_and_scans_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ravage.report_sarif as report_sarif_mod

    brief_path = _write_brief(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from flask import Flask, request\n"
        "import sqlite3\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.get('/search')\n"
        "def search():\n"
        "    q = request.args.get('q')\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    return str(conn.execute(f'SELECT * FROM items WHERE name = {q}').fetchall())\n",
        encoding="utf-8",
    )

    # Pre-attached invalid source_location MUST fail closed at Tier 1 and MUST NOT be
    # re-populated via Tier 2/3/4 when write_pentest_report exports .sarif.
    run_dir = tmp_path / "run-tier1-reject"
    workspace = _seed_run_with_findings(
        run_dir,
        findings=[
            _confirmed_finding_payload(
                finding_id="tier1-invalid",
                vuln_class="sql_injection",
                severity="High",
                url="http://127.0.0.1:8765/search?q=1",
                params=["q"],
                source_location={"file_path": "nonexistent.py", "start_line": 1},
            )
        ],
    )

    analyze_calls = 0
    real_analyze = report_sarif_mod.analyze_source_root

    def _counting_analyze(path: Path) -> Any:
        nonlocal analyze_calls
        analyze_calls += 1
        return real_analyze(path)

    monkeypatch.setattr(report_sarif_mod, "analyze_source_root", _counting_analyze)

    sarif_path = tmp_path / "tier1-reject.sarif"
    report = write_pentest_report(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        workspace_dir=workspace.root,
        output_path=sarif_path,
        status="completed",
        completed=True,
        source_root=repo,
    )

    # Repository analyzed once (in build_pentest_report), not twice.
    assert analyze_calls == 1
    assert "source_location" not in report["findings"][0]

    sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    run_obj = sarif_doc["runs"][0]
    assert "originalUriBaseIds" not in run_obj
    res = run_obj["results"][0]
    assert res["locations"] == [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": "http://127.0.0.1:8765/search?q=%5BREDACTED%5D"}
            }
        }
    ]
    assert "endpointUrl" not in res["properties"]
