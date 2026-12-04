from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest
from ravage import __main__ as cli
from ravage.hosting_layer import (
    HOSTING_LAYER_EVENT_KIND,
    HostingCommandResult,
    run_configured_hosting_layer_agent,
)
from ravage.probe_suite_parts.result import ProbeRunResult
from ravage.report import write_pentest_report
from ravage.run_data.brief import load_engagement_brief
from ravage.run_data.workspace import AgentWorkspace
from ravage.traffic.policy import TrafficPolicyConfig, TrafficPolicyController

if TYPE_CHECKING:
    from pathlib import Path


EXPECTED_HOSTING_CHECKS = 4
EXPECTED_TIMEOUT_SECONDS = 15


BRIEF_YAML = """
engagement_id: "88888888-8888-4888-8888-888888888888"
scope:
  in_scope:
    - "http://127.0.0.1:8765"
    - "https://hatchpoint.sg"
    - "https://www.hatchpoint.sg"
    - "http://hatchpoint.sg"
    - "http://www.hatchpoint.sg"
  out_of_scope: []
roe:
  max_rps: 5
  no_destructive_actions: true
  data_handling: "placeholders_only"
objectives:
  - "web_application_assessment"
budget:
  max_cost_usd: 1.0
  max_runtime_min: 10
context:
  description: "Local test app with a separate live hosting endpoint."
  hosting_check:
    live_site: "https://www.hatchpoint.sg"
""".lstrip()


def test_hosting_layer_agent_runs_curl_head_matrix_from_brief_config(tmp_path: Path) -> None:
    brief_path = _brief(tmp_path)
    workspace_dir = tmp_path / "run" / "workspace"
    commands: list[tuple[str, ...]] = []

    def fake_runner(
        command: tuple[str, ...],
        *,
        timeout_seconds: int,
    ) -> HostingCommandResult:
        commands.append(command)
        assert timeout_seconds == EXPECTED_TIMEOUT_SECONDS
        url = command[-1]
        if url.startswith("http://"):
            return HostingCommandResult(
                exit_code=0,
                stdout=(
                    "HTTP/1.1 301 Moved Permanently\r\n"
                    f"Location: https://{url.removeprefix('http://')}/\r\n"
                    "Server: cloudflare\r\n"
                    "\r\n"
                ),
                stderr="",
            )
        return HostingCommandResult(
            exit_code=0,
            stdout="HTTP/2 200\r\nServer: cloudflare\r\nCF-Ray: unit-test\r\n\r\n",
            stderr="",
        )

    policy = TrafficPolicyController.open(
        workspace_dir / "traffic-policy.json",
        target_url="http://127.0.0.1:8765",
        config=TrafficPolicyConfig(),
    )
    payload = run_configured_hosting_layer_agent(
        brief=load_engagement_brief(brief_path),
        traffic_policy=policy,
        target_url="http://127.0.0.1:8765",
        workspace_dir=workspace_dir,
        runner=fake_runner,
    )

    assert commands == [
        ("curl", "-I", "https://hatchpoint.sg"),
        ("curl", "-I", "https://www.hatchpoint.sg"),
        ("curl", "-I", "http://hatchpoint.sg"),
        ("curl", "-I", "http://www.hatchpoint.sg"),
    ]
    assert policy.snapshot().unmetered_action_count == EXPECTED_HOSTING_CHECKS
    assert policy.snapshot().accounting_status == "lower_bound"
    assert payload is not None
    assert payload["agent"] == "hosting-layer"
    checks = payload["checks"]
    assert isinstance(checks, list)
    assert len(checks) == EXPECTED_HOSTING_CHECKS
    findings = payload["findings"]
    assert isinstance(findings, list)
    assert any("Cloudflare response headers" in str(item) for item in findings)

    events = _events(workspace_dir / "events.jsonl")
    assert events[-1]["kind"] == HOSTING_LAYER_EVENT_KIND
    event_payload = events[-1]["payload"]
    assert isinstance(event_payload, dict)
    event_checks = event_payload["checks"]
    assert isinstance(event_checks, list)
    first_check = event_checks[0]
    assert isinstance(first_check, dict)
    assert first_check["command"] == "curl -I https://hatchpoint.sg"


def test_saved_report_renders_existing_hosting_evidence_offline(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    brief_path = _brief(tmp_path)
    workspace = AgentWorkspace.open(tmp_path / "run" / "workspace")
    output_path = tmp_path / "run" / "report.md"
    policy = TrafficPolicyController.open(
        workspace.root / "traffic-policy.json",
        target_url="http://127.0.0.1:8765",
        config=TrafficPolicyConfig(),
    )

    payload = {
        "agent": "hosting-layer",
        "mode": "curl_head_matrix",
        "configured_live_sites": ["https://hatchpoint.sg"],
        "summary": "Ran 4 curl -I hosting check(s); successful commands=4.",
        "findings": [
            "https://hatchpoint.sg returned HTTP 200.",
            "Cloudflare response headers were observed on at least one live endpoint.",
        ],
        "checks": [
            {
                "command": "curl -I https://hatchpoint.sg",
                "url": "https://hatchpoint.sg",
                "ok": True,
                "exit_code": 0,
                "status_code": 200,
                "status_line": "HTTP/2 200",
                "elapsed_ms": 12,
                "headers": {"server": "cloudflare", "cf-ray": "unit-test"},
                "server": "cloudflare",
                "cloudflare": True,
            }
        ],
    }
    workspace.record_event(kind=HOSTING_LAYER_EVENT_KIND, payload=payload)
    monkeypatch.setattr(
        "ravage.hosting_layer.subprocess.run",
        lambda *_args, **_kw: pytest.fail(
            "saved reports must use recorded evidence without dispatching a subprocess"
        ),
    )

    report = write_pentest_report(
        brief_path=brief_path,
        target_url="http://127.0.0.1:8765",
        workspace_dir=workspace.root,
        output_path=output_path,
        status="completed",
        completed=True,
    )

    markdown = output_path.read_text(encoding="utf-8")
    assert report["traffic_accounting"]["status"] == "lower_bound"
    assert report["traffic_accounting"]["untracked_hosting_checks"] is True
    assert policy.snapshot().accounting_status == "exact"
    hosting_layer = report["hosting_layer"]
    assert isinstance(hosting_layer, dict)
    assert hosting_layer["enabled"] is True
    assert hosting_layer["agent"] == "hosting-layer"
    assert "## Live Hosting Layer" in markdown
    assert "curl -I" in markdown
    assert "https://hatchpoint.sg" in markdown
    assert "Cloudflare response headers" in markdown


def _brief(tmp_path: Path) -> Path:
    brief_path = tmp_path / "brief.yaml"
    brief_path.write_text(
        BRIEF_YAML.replace("no_destructive_actions: true", "no_destructive_actions: false"),
        encoding="utf-8",
    )
    return brief_path


@pytest.mark.parametrize("mode", ["observe", "low-noise"])
def test_restricted_scan_and_regeneration_never_dispatch_hosting_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    brief = tmp_path / "brief.yaml"
    brief.write_text(BRIEF_YAML, encoding="utf-8")
    run = tmp_path / "run"
    report = run / "report.json"

    def unexpected_dispatch(*_args: object, **_kwargs: object) -> None:
        pytest.fail("restricted scan dispatched a denied operation")

    monkeypatch.setattr("ravage.hosting_layer.subprocess.run", unexpected_dispatch)
    monkeypatch.setattr(cli, "run_builtin_probe", unexpected_dispatch)
    cli.main(
        [
            "scan",
            str(brief),
            "--probe",
            "dom_execution",
            "--traffic-policy",
            mode,
            "--authorized-remote-target",
            "--run-dir",
            str(run),
            "--report-path",
            str(report),
            "--json",
        ]
    )
    coverage = json.loads((run / "scan-coverage.json").read_text())
    assert coverage["probes"][0]["disposition"] == "blocked_policy"
    assert "budget_blocked" not in coverage["limitations"]
    assert coverage["traffic"]["accounting_status"] == "exact"
    assert coverage["traffic"]["physical_request_count"] == 0
    assert coverage["traffic"]["unmetered_action_count"] == 0
    assert json.loads(report.read_text())["hosting_layer"]["enabled"] is False

    events_path = run / "workspace" / "events.jsonl"
    before = events_path.read_bytes()
    for suffix in ("json", "md", "sarif"):
        cli.main(
            ["report", str(run), "--brief", str(brief), "--output", str(run / f"saved.{suffix}")]
        )
    assert events_path.read_bytes() == before


def test_live_hosting_only_contacts_explicitly_in_scope_variants(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief = _brief(tmp_path)
    brief.write_text(
        brief.read_text()
        .replace("  out_of_scope: []", '  out_of_scope: ["http://hatchpoint.sg"]')
        .replace('    - "http://www.hatchpoint.sg"\n', ""),
        encoding="utf-8",
    )
    seen: list[str] = []

    def runner(command: tuple[str, ...], *, timeout_seconds: int) -> HostingCommandResult:
        assert timeout_seconds == EXPECTED_TIMEOUT_SECONDS
        seen.append(command[-1])
        return HostingCommandResult(exit_code=0, stdout="HTTP/1.1 200 OK\r\n", stderr="")

    monkeypatch.setattr("ravage.hosting_layer._run_curl_head", runner)
    monkeypatch.setattr(
        cli,
        "run_builtin_probe",
        lambda probe, **_kw: ProbeRunResult(ok=True, probe=probe, summary="offline fixture"),
    )
    run = tmp_path / "run"
    output = run / "report.json"
    cli.main(
        [
            "scan",
            str(brief),
            "--probe",
            "surface_map",
            "--traffic-policy",
            "observe",
            "--authorized-remote-target",
            "--run-dir",
            str(run),
            "--report-path",
            str(output),
            "--json",
        ]
    )
    assert seen == ["https://hatchpoint.sg", "https://www.hatchpoint.sg"]
    coverage = json.loads((run / "scan-coverage.json").read_text())
    assert coverage["traffic"]["accounting_status"] == "lower_bound"
    assert coverage["traffic"]["unmetered_action_count"] == len(seen)
    evidence = json.loads(output.read_text())["hosting_layer"]
    assert evidence["enabled"]
    cli.main(["report", str(run), "--brief", str(brief), "--output", str(output)])
    assert json.loads(output.read_text())["hosting_layer"] == evidence
    assert seen == ["https://hatchpoint.sg", "https://www.hatchpoint.sg"]


def _events(path: Path) -> list[dict[str, object]]:
    return [
        json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
