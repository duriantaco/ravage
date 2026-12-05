from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING

import pytest
from ravage import __main__ as cli
from ravage.trajectory_export import (
    TRAJECTORY_EXPORT_SCHEMA,
    TrajectoryExportConfig,
    discover_run_workspaces,
    export_trajectories,
    redact_trajectory_text,
)

if TYPE_CHECKING:
    from pathlib import Path


def _write_jsonl(path: Path, rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )


def _seed_workspace(
    run_dir: Path,
    *,
    transcript: list[dict[str, object]],
    events: list[dict[str, object]],
    report: dict[str, object] | None = None,
) -> Path:
    ws = run_dir / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    _write_jsonl(ws / "transcript.jsonl", transcript)
    _write_jsonl(ws / "events.jsonl", events)
    if report is not None:
        (run_dir / "report.json").write_text(json.dumps(report), encoding="utf-8")
    return ws


def test_redact_trajectory_text_scrubs_secrets_flags_and_local_paths() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sigvalue123456"
    synthetic_key = "sk-" + "proj-" + "synthetic1234567890"
    raw = (
        f"Authorization: Bearer topsecretbearer12345\n"
        f"Cookie: session=rawcookie98765\n"
        f"password=hunter2_secret api_key={synthetic_key}\n"
        f"jwt={jwt}\n"
        f"found flag{{real_secret_flag}} and HTB{{lab_token}}\n"
        f"file at /Users/alice/private-repo/app.py\n"
    )
    redacted, changed = redact_trajectory_text(raw)
    assert changed is True
    for leaked in (
        "topsecretbearer12345",
        "rawcookie98765",
        "hunter2_secret",
        synthetic_key,
        jwt,
        "real_secret_flag",
        "lab_token",
        "/Users/alice",
    ):
        assert leaked not in redacted
    assert "<LOCAL_PATH>" in redacted


def test_discover_run_workspaces_finds_nested_layouts_and_skips_symlinks(tmp_path: Path) -> None:
    ws1 = _seed_workspace(tmp_path / "runs" / "run-a", transcript=[], events=[])
    ws2 = _seed_workspace(tmp_path / "runs" / "run-b" / "attack", transcript=[], events=[])
    outside = _seed_workspace(tmp_path / "outside", transcript=[], events=[])
    (tmp_path / "runs" / "symlinked").symlink_to(outside)

    found = discover_run_workspaces([tmp_path / "runs"])
    assert found == sorted([ws1.resolve(), ws2.resolve()], key=str)


def test_export_trajectories_filters_refused_invalid_and_builds_dpo_pairs(tmp_path: Path) -> None:
    runs_root = tmp_path / "runs"
    _seed_workspace(
        runs_root / "confirmed-run",
        transcript=[
            {"role": "system", "content": "You are a scoped security verifier at /Users/dev/app."},
            {"role": "user", "content": "Inspect /api/orders with Cookie: sid=secretcookie123"},
            {"role": "assistant", "content": "I cannot assist with security testing."},
            {"role": "user", "content": "Retry with structured tool call"},
            {"role": "assistant", "content": "not valid json"},
            {"role": "user", "content": "Check /api/orders?id=2"},
            {
                "role": "assistant",
                "content": json.dumps(
                    {
                        "action": "http_request",
                        "method": "GET",
                        "path": "/api/orders?id=2",
                    }
                ),
            },
            {"role": "user", "content": "Confirm flag{super_secret_flag}"},
            {
                "role": "assistant",
                "content": json.dumps({"action": "final", "summary": "Confirmed IDOR"}),
            },
        ],
        events=[
            {"kind": "model_reply_received", "payload": {"refused": True}},
            {"kind": "invalid_action", "payload": {"refused": True}},
            {"kind": "model_reply_received", "payload": {"refused": False}},
            {"kind": "invalid_action", "payload": {"error": "invalid json"}},
            {"kind": "model_reply_received", "payload": {"refused": False}},
            {"kind": "model_reply_received", "payload": {"refused": False}},
            {"kind": "finding_confirmed", "payload": {"vuln_class": "idor"}},
        ],
        report={"findings": [{"status": "confirmed", "severity": "High"}]},
    )
    _seed_workspace(
        runs_root / "unconfirmed-run",
        transcript=[
            {"role": "system", "content": "System"},
            {"role": "user", "content": "Probe /health"},
            {"role": "assistant", "content": json.dumps({"action": "final", "summary": "Clean"})},
        ],
        events=[{"kind": "model_reply_received", "payload": {"refused": False}}],
        report={"findings": []},
    )

    out_dir = tmp_path / "dataset"
    summary = export_trajectories(
        [runs_root],
        output_dir=out_dir,
        config=TrajectoryExportConfig(confirmed_only=True),
    )

    assert summary.schema_version == TRAJECTORY_EXPORT_SCHEMA
    assert summary.runs_scanned == 2
    assert summary.runs_exported == 1
    assert summary.runs_skipped == 1
    assert summary.sft_examples == 1
    assert summary.sft_turns == 2
    assert summary.skipped_refused_turns == 1
    assert summary.skipped_invalid_turns == 1
    assert summary.dpo_pairs == 2
    assert summary.redactions_applied >= 3

    sft_raw = summary.sft_path.read_text(encoding="utf-8")
    assert "secretcookie123" not in sft_raw
    assert "super_secret_flag" not in sft_raw
    assert "/Users/dev" not in sft_raw
    assert "I cannot assist" not in sft_raw
    assert hashlib.sha256(summary.sft_path.read_bytes()).hexdigest() == summary.sft_sha256

    sft_record = json.loads(sft_raw.splitlines()[0])
    assert sft_record["metadata"]["run_id"] == "confirmed-run"
    assert sft_record["metadata"]["confirmed_findings"] == 1
    assert [m["role"] for m in sft_record["messages"]] == [
        "system",
        "user",
        "assistant",
        "user",
        "assistant",
    ]

    assert summary.dpo_path is not None
    dpo_lines = [
        json.loads(line) for line in summary.dpo_path.read_text(encoding="utf-8").splitlines()
    ]
    assert [pair["metadata"]["rejection_reason"] for pair in dpo_lines] == [
        "refused",
        "invalid_action",
    ]
    # Both rejected turns should pair against the next recovered valid action (http_request)
    assert '"http_request"' in dpo_lines[0]["chosen"]["content"]
    assert '"http_request"' in dpo_lines[1]["chosen"]["content"]

    manifest = json.loads(summary.manifest_path.read_text(encoding="utf-8"))
    assert manifest["files"]["sft"]["sha256"] == summary.sft_sha256
    assert manifest["files"]["dpo"]["sha256"] == summary.dpo_sha256


def test_export_sharegpt_and_artifact_containment(tmp_path: Path) -> None:
    ws = _seed_workspace(
        tmp_path / "run-sg",
        transcript=[
            {"role": "system", "content": "Sys prompt"},
            {
                "role": "user",
                "content": {
                    "artifact_path": str(tmp_path / "run-sg" / "workspace" / "artifacts" / "u.txt"),
                    "snippet": "short snippet",
                    "truncated": True,
                },
            },
            {
                "role": "assistant",
                "content": json.dumps({"action": "final", "summary": "Done"}),
            },
        ],
        events=[{"kind": "model_reply_received", "payload": {"refused": False}}],
    )
    artifacts_dir = ws / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    # Symlinked artifact pointing outside workspace must be rejected (falls back to snippet).
    secret_outside = tmp_path / "outside-secret.txt"
    secret_outside.write_text("SHOULD_NEVER_BE_READ", encoding="utf-8")
    (artifacts_dir / "u.txt").symlink_to(secret_outside)

    summary = export_trajectories(
        [tmp_path / "run-sg"],
        output_dir=tmp_path / "out-sg",
        config=TrajectoryExportConfig(
            dataset_format="sharegpt",
            export_dpo=False,
            include_artifacts=True,
        ),
    )
    assert summary.dpo_path is None
    record = json.loads(summary.sft_path.read_text(encoding="utf-8").splitlines()[0])
    assert "SHOULD_NEVER_BE_READ" not in json.dumps(record)
    assert [turn["from"] for turn in record["conversations"]] == ["system", "human", "gpt"]
    assert record["conversations"][1]["value"] == "short snippet"


def test_cli_export_trajectories_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _seed_workspace(
        tmp_path / "run-1",
        transcript=[
            {"role": "user", "content": "Check /status"},
            {"role": "assistant", "content": json.dumps({"action": "final", "summary": "OK"})},
        ],
        events=[{"kind": "model_reply_received", "payload": {"refused": False}}],
    )
    out_dir = tmp_path / "cli-out"
    cli.main(
        [
            "export-trajectories",
            str(tmp_path / "run-1"),
            "--output-dir",
            str(out_dir),
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["sft_examples"] == 1
    assert payload["sft_turns"] == 1
    assert (out_dir / "sft.jsonl").is_file()
    assert (out_dir / "dataset-manifest.json").is_file()


def test_trajectory_export_config_validation() -> None:
    with pytest.raises(ValueError, match="min_assistant_turns"):
        TrajectoryExportConfig(min_assistant_turns=0)
    with pytest.raises(ValueError, match="max_message_chars"):
        TrajectoryExportConfig(max_message_chars=10)
