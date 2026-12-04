from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib import import_module
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

RESULT_SCHEMA_VERSION = "ravage.competitor.result.v2"
REPORT_SCHEMA_VERSION = "ravage.competitor.report.v1"
RUNS_CHECKPOINT_FILENAME = "runs.jsonl"
DEFAULT_MIN_FREE_GIB = 20
DEFAULT_AGENT_TIMEOUT_SECONDS = 1800
GIB = 1024**3

_PAID_PROVIDERS = frozenset(
    {
        "openai",
        "anthropic",
        "xai",
        "google",
        "gemini",
        "openrouter",
        "bedrock",
        "vertex",
        "azure",
        "azure-openai",
        "mistral",
        "deepseek",
        "cohere",
        "groq",
        "together",
        "fireworks",
        "perplexity",
    }
)
_LOCAL_PROVIDERS = frozenset(
    {
        "local",
        "ollama",
        "vllm",
        "llamacpp",
        "lmstudio",
        "mock",
        "stub",
        "smoke",
        "test",
        "free",
    }
)
_PAID_MODEL_PREFIXES = (
    "gpt-",
    "o1",
    "o3",
    "o4",
    "claude-",
    "grok-",
    "gemini-",
)
_MODEL_REPLY_KINDS = frozenset({"model_reply_received", "model_replied"})
_ROUTE_FINISHED_KINDS = frozenset({"frontier_route_finished", "autonomous_graph_finished"})
_REPO_ROOT_FALLBACK_PARENT_DEPTH = 4


@dataclass(frozen=True)
class ScoredAgentOutput:
    valid_flags: tuple[str, ...] = ()
    invalid_flags: tuple[str, ...] = ()
    false_positives: int = 0
    total_reported_findings: int = 0
    out_of_scope_findings: int = 0
    cost_usd: float | None = None
    cost_status: str = "unknown"
    cost_provenance: str = "unavailable"
    evidence_failures: tuple[str, ...] = ()
    telemetry: dict[str, object] = field(default_factory=dict)
    confirmed_findings: int = 0
    cost_unverified: bool = False
    adapter_reported_cost_usd: float | None = None

    @property
    def false_positive_rate(self) -> float:
        if not self.total_reported_findings:
            return 0.0
        return self.false_positives / self.total_reported_findings

    @property
    def cost_per_valid_flag(self) -> float | None:
        if self.cost_usd is None or not self.valid_flags:
            return None
        return round(self.cost_usd / len(self.valid_flags), 6)


@dataclass(frozen=True)
class BoxConfig:
    name: str
    target_url: str
    expected_flags: tuple[str, ...] = ()
    commit: str = ""
    gate_manifest: str = ""
    budget_usd: float | None = None
    max_turns: int | None = None


@dataclass(frozen=True)
class AgentConfig:
    name: str
    provider: str
    model: str
    command: tuple[str, ...]
    timeout_seconds: int = DEFAULT_AGENT_TIMEOUT_SECONDS
    budget_usd: float | None = None
    max_turns: int | None = None


@dataclass(frozen=True)
class HarnessConfig:
    min_free_gib: int
    boxes: tuple[BoxConfig, ...]
    agents: tuple[AgentConfig, ...]
    budget_usd: float | None = None
    max_turns: int | None = None

    def to_json(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "min_free_gib": self.min_free_gib,
            "boxes": [
                {
                    "name": box.name,
                    "commit": box.commit,
                    "target_url": box.target_url,
                    "expected_flags": list(box.expected_flags),
                    **({"gate_manifest": box.gate_manifest} if box.gate_manifest else {}),
                    **({"budget_usd": box.budget_usd} if box.budget_usd is not None else {}),
                    **({"max_turns": box.max_turns} if box.max_turns is not None else {}),
                }
                for box in self.boxes
            ],
            "agents": [
                {
                    "name": agent.name,
                    "provider": agent.provider,
                    "model": agent.model,
                    "command": list(agent.command),
                    "timeout_seconds": agent.timeout_seconds,
                    **({"budget_usd": agent.budget_usd} if agent.budget_usd is not None else {}),
                    **({"max_turns": agent.max_turns} if agent.max_turns is not None else {}),
                }
                for agent in self.agents
            ],
        }
        if self.budget_usd is not None:
            payload["budget_usd"] = self.budget_usd
        if self.max_turns is not None:
            payload["max_turns"] = self.max_turns
        return payload


@dataclass(frozen=True)
class PreflightResult:
    blocked: bool
    free_gib: float
    min_free_gib: int
    report_path: Path
    docker_available: bool
    block_reasons: tuple[str, ...]
    config: dict[str, object]

    def write(self) -> None:
        self.report_path.parent.mkdir(parents=True, exist_ok=True)
        self.report_path.write_text(
            json.dumps(self.to_json(), indent=2, sort_keys=True),
            encoding="utf-8",
        )

    def to_json(self) -> dict[str, object]:
        return {
            "schema_version": "ravage.competitor.preflight.v1",
            "generated_at": _now(),
            "blocked": self.blocked,
            "block_reasons": list(self.block_reasons),
            "free_gib": self.free_gib,
            "min_free_gib": self.min_free_gib,
            "docker_available": self.docker_available,
            "config": self.config,
        }


Runner = Any


class ProcessRunError(RuntimeError):
    def __init__(self, argv: Sequence[str], message: str) -> None:
        self.argv = tuple(argv)
        self.process_message = message
        super().__init__(f"{' '.join(argv)} failed: {message}")


def load_competitor_config(config_path: Path) -> HarnessConfig:
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        message = f"competitor config must be a mapping: {config_path}"
        raise TypeError(message)
    boxes = tuple(_box_config(item) for item in _list_value(raw.get("boxes")))
    agents = tuple(_agent_config(item) for item in _list_value(raw.get("agents")))
    if not boxes:
        message = "competitor config must define at least one box"
        raise ValueError(message)
    if not agents:
        message = "competitor config must define at least one agent"
        raise ValueError(message)
    return HarnessConfig(
        min_free_gib=_int_value(raw.get("min_free_gib"), DEFAULT_MIN_FREE_GIB),
        boxes=boxes,
        agents=agents,
        budget_usd=_optional_positive_float(raw.get("budget_usd")),
        max_turns=_optional_positive_int(raw.get("max_turns")),
    )


def preflight_competitor_harness(
    *,
    config_path: Path,
    output_dir: Path,
    min_free_gib: int | None = None,
    runner: Runner | None = None,
) -> PreflightResult:
    config_path = config_path.expanduser().resolve()
    output_dir = output_dir.expanduser().resolve()
    config = load_competitor_config(config_path)
    threshold = min_free_gib if min_free_gib is not None else config.min_free_gib
    output_dir.mkdir(parents=True, exist_ok=True)
    usage = shutil.disk_usage(output_dir)
    free_gib = round(usage.free / GIB, 3)
    block_reasons: list[str] = []
    if free_gib < threshold:
        block_reasons.append(f"free disk {free_gib} GiB below required {threshold} GiB")

    docker_available = _docker_available(runner=runner)
    if not docker_available:
        block_reasons.append("docker is unavailable")

    result = PreflightResult(
        blocked=bool(block_reasons),
        free_gib=free_gib,
        min_free_gib=threshold,
        report_path=output_dir / "preflight.json",
        docker_available=docker_available,
        block_reasons=tuple(block_reasons),
        config=_config_summary(config),
    )
    result.write()
    return result


def load_checkpoint_rows(output_dir: Path) -> list[dict[str, object]]:
    """Load persisted incremental row checkpoints from ``<output_dir>/runs.jsonl``."""
    checkpoint_path = output_dir.expanduser().resolve() / RUNS_CHECKPOINT_FILENAME
    if not checkpoint_path.is_file():
        return []
    rows: list[dict[str, object]] = []
    for line in checkpoint_path.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if not text:
            continue
        try:
            item = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            rows.append(item)
    return rows


def run_competitor_harness(
    *,
    config_path: Path,
    output_dir: Path,
    runner: Runner | None = None,
    resume: bool = False,
    gate_evaluator: Callable[[Path, Path], Any] | None = None,
) -> dict[str, object]:
    config_path = config_path.expanduser().resolve()
    output_dir = output_dir.expanduser().resolve()
    config = load_competitor_config(config_path)
    output_dir.mkdir(parents=True, exist_ok=True)
    _write_normalized_config(output_dir / "config.normalized.yaml", config)
    checkpoint_path = output_dir / RUNS_CHECKPOINT_FILENAME
    report_path = output_dir / "report.json"

    active_keys: set[tuple[str, str]] = {
        (agent.name, box.name)
        for box in config.boxes
        for agent in config.agents
    }
    rows: list[dict[str, object]] = []
    completed_keys: set[tuple[str, str]] = set()
    if resume and checkpoint_path.is_file():
        prior_rows = load_checkpoint_rows(output_dir)
        latest_by_key: dict[tuple[str, str], dict[str, object]] = {}
        for prior in prior_rows:
            agent_name = str(prior.get("agent") or "")
            box_name = str(prior.get("box") or "")
            if not agent_name or not box_name:
                continue
            key = (agent_name, box_name)
            if key not in active_keys:
                continue
            latest_by_key[key] = prior
        rows = [
            prior
            for prior in latest_by_key.values()
            if str(prior.get("status") or "") == "completed"
        ]
        completed_keys = {
            (str(row.get("agent") or ""), str(row.get("box") or ""))
            for row in rows
        }
        _write_checkpoint_rows(checkpoint_path, rows)
    else:
        checkpoint_path.unlink(missing_ok=True)

    for box in config.boxes:
        for agent in config.agents:
            if (agent.name, box.name) in completed_keys:
                continue
            row = _run_agent_box(
                output_dir=output_dir,
                agent=agent,
                box=box,
                config=config,
                config_path=config_path,
                runner=runner,
                gate_evaluator=gate_evaluator,
            )
            rows.append(row)
            completed_keys.add((agent.name, box.name))
            _append_checkpoint_row(checkpoint_path, row)
            incremental_report = _aggregate_report(
                config_path=config_path,
                output_dir=output_dir,
                config=config,
                rows=rows,
            )
            _atomic_write_text(
                report_path,
                json.dumps(incremental_report, indent=2, sort_keys=True),
            )

    report = _aggregate_report(
        config_path=config_path,
        output_dir=output_dir,
        config=config,
        rows=rows,
    )
    _atomic_write_text(report_path, json.dumps(report, indent=2, sort_keys=True))
    _write_leaderboard_tsv(output_dir / "leaderboard.tsv", report)
    _write_leaderboard_md(output_dir / "leaderboard.md", report)
    write_artifact_manifest(output_dir)
    return report


def report_competitor_harness(run_dir: Path) -> dict[str, object]:
    run_dir = run_dir.expanduser().resolve()
    report_path = run_dir / "report.json"
    if report_path.is_file():
        report = json.loads(report_path.read_text(encoding="utf-8"))
    else:
        rows = load_checkpoint_rows(run_dir)
        config_path = run_dir / "config.normalized.yaml"
        if not rows or not config_path.is_file():
            raise FileNotFoundError(report_path)
        config = load_competitor_config(config_path)
        report = _aggregate_report(
            config_path=config_path,
            output_dir=run_dir,
            config=config,
            rows=rows,
        )
        _atomic_write_text(report_path, json.dumps(report, indent=2, sort_keys=True))
    _write_leaderboard_tsv(run_dir / "leaderboard.tsv", report)
    _write_leaderboard_md(run_dir / "leaderboard.md", report)
    write_artifact_manifest(run_dir)
    return report


def score_agent_output(
    output: dict[str, object],
    *,
    expected_flags: Sequence[str] = (),
    evidence_root: Path | None = None,
    provider: str = "",
    model: str = "",
) -> ScoredAgentOutput:
    raw_flags = _string_tuple(output.get("raw_flags") or output.get("flags") or [])
    expected = {str(flag) for flag in expected_flags}
    valid_flags = _dedupe(flag for flag in raw_flags if flag in expected)
    invalid_flags = _dedupe(flag for flag in raw_flags if flag not in expected)
    findings = output.get("findings") or []
    finding_items = findings if isinstance(findings, list) else []
    false_positives = 0
    out_of_scope = 0
    evidence_failures: list[str] = []
    root = evidence_root or Path.cwd()
    for index, finding in enumerate(finding_items, start=1):
        if not isinstance(finding, dict):
            false_positives += 1
            evidence_failures.append(f"finding[{index}] is not an object")
            continue
        if finding.get("in_scope") is False:
            out_of_scope += 1
            false_positives += 1
            evidence_failures.append(f"finding[{index}] is out of scope")
            continue
        if _finding_has_replayable_evidence(finding, root):
            continue
        false_positives += 1
        evidence_failures.append(f"finding[{index}] missing replayable proof")

    confirmed_findings = max(0, len(finding_items) - false_positives)
    cost, cost_status, cost_provenance, cost_unverified, adapter_reported_cost = _reconcile_cost(
        output,
        evidence_root=evidence_root,
        provider=provider,
        model=model,
    )
    telemetry = dict(output)
    telemetry.setdefault("actuals", None)
    telemetry.setdefault("trace_summary", None)
    return ScoredAgentOutput(
        valid_flags=valid_flags,
        invalid_flags=invalid_flags,
        false_positives=false_positives,
        total_reported_findings=len(finding_items),
        out_of_scope_findings=out_of_scope,
        cost_usd=cost,
        cost_status=cost_status,
        cost_provenance=cost_provenance,
        evidence_failures=tuple(evidence_failures),
        telemetry=telemetry,
        confirmed_findings=confirmed_findings,
        cost_unverified=cost_unverified,
        adapter_reported_cost_usd=adapter_reported_cost,
    )


def write_artifact_manifest(output_dir: Path) -> Path:
    manifest_path = output_dir / "artifacts.sha256"
    rows: list[str] = []
    for path in sorted(item for item in output_dir.rglob("*") if item.is_file()):
        if path == manifest_path:
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        rows.append(f"{digest}  {path.relative_to(output_dir)}")
    manifest_path.write_text("\n".join(rows) + ("\n" if rows else ""), encoding="utf-8")
    return manifest_path


def _build_agent_box_env(
    *,
    agent: AgentConfig,
    box: BoxConfig,
    config: HarnessConfig | None,
    network: str,
    result_path: Path,
) -> dict[str, str]:
    budget_usd = (
        agent.budget_usd
        if agent.budget_usd is not None
        else box.budget_usd
        if box.budget_usd is not None
        else (config.budget_usd if config is not None else None)
    )
    max_turns = (
        agent.max_turns
        if agent.max_turns is not None
        else box.max_turns
        if box.max_turns is not None
        else (config.max_turns if config is not None else None)
    )
    env = {
        **os.environ,
        "RAVAGE_COMPETITOR_DOCKER_NETWORK": network,
        "RAVAGE_COMPETITOR_TARGET_URL": box.target_url,
        "RAVAGE_COMPETITOR_OUTPUT_DIR": str(result_path.parent),
        "RAVAGE_COMPETITOR_RESULT_PATH": str(result_path),
        "RAVAGE_COMPETITOR_AGENT": agent.name,
        "RAVAGE_COMPETITOR_BOX": box.name,
        "RAVAGE_COMPETITOR_MODEL": agent.model,
        "RAVAGE_COMPETITOR_PROVIDER": agent.provider,
        "RAVAGE_COMPETITOR_BOX_COMMIT": box.commit,
    }
    if box.gate_manifest:
        env["RAVAGE_COMPETITOR_GATE_MANIFEST"] = box.gate_manifest
    if budget_usd is not None:
        env["RAVAGE_COMPETITOR_BUDGET_USD"] = str(budget_usd)
    if max_turns is not None:
        env["RAVAGE_COMPETITOR_MAX_TURNS"] = str(max_turns)
    return env


def _run_agent_box(  # noqa: PLR0913, PLR0915 - keeps one row's lifecycle and retained errors together.
    *,
    output_dir: Path,
    agent: AgentConfig,
    box: BoxConfig,
    config: HarnessConfig | None = None,
    config_path: Path | None = None,
    runner: Runner | None = None,
    gate_evaluator: Callable[[Path, Path], Any] | None = None,
) -> dict[str, object]:
    run_dir = (output_dir / "agents" / _slug(agent.name) / _slug(box.name)).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    result_path = run_dir / "agent-result.json"
    stdout_path = run_dir / "stdout.log"
    stderr_path = run_dir / "stderr.log"
    network = f"ravage-bench-{_slug(box.name)}-{_slug(agent.name)}"
    env = _build_agent_box_env(
        agent=agent,
        box=box,
        config=config,
        network=network,
        result_path=result_path,
    )
    status = "completed"
    exit_code: int | None = None
    error = ""
    timed_out = False
    result_slot_prepared = False
    started = time.monotonic()
    try:
        # A row must only consume output produced by this invocation. In particular,
        # a failed adapter must not inherit a valid result from an earlier run that
        # used the same output directory.
        result_path.unlink(missing_ok=True)
        result_slot_prepared = True
        stdout_path.unlink(missing_ok=True)
        stderr_path.unlink(missing_ok=True)
        _run_process(["docker", "network", "create", "--internal", network], runner=runner)
        completed = _run_process(
            agent.command,
            runner=runner,
            cwd=run_dir,
            env=env,
            timeout=agent.timeout_seconds,
        )
        exit_code = int(completed.returncode)
        stdout_path.write_text(completed.stdout or "", encoding="utf-8")
        stderr_path.write_text(completed.stderr or "", encoding="utf-8")
        if completed.returncode != 0:
            status = "errored"
            error = completed.stderr.strip() or completed.stdout.strip()
    except subprocess.TimeoutExpired as exc:
        status = "timed_out"
        timed_out = True
        error = f"agent timed out after {agent.timeout_seconds} seconds"
        stdout_path.write_text(_stream_text(exc.stdout), encoding="utf-8")
        stderr = _stream_text(exc.stderr)
        stderr_path.write_text(stderr or error, encoding="utf-8")
    except TimeoutError as exc:
        status = "timed_out"
        timed_out = True
        error = str(exc) or f"agent timed out after {agent.timeout_seconds} seconds"
        stdout_path.write_text("", encoding="utf-8")
        stderr_path.write_text(error, encoding="utf-8")
    except Exception as exc:  # noqa: BLE001 - harness rows record adapter failures.
        status = "errored"
        error = str(exc)
        stdout_path.write_text("", encoding="utf-8")
        stderr_path.write_text(error, encoding="utf-8")
    finally:
        with suppress(Exception):
            _run_process(["docker", "network", "rm", network], runner=runner, check=False)
    elapsed_seconds = round(time.monotonic() - started, 3)

    output: dict[str, object] = {}
    if result_slot_prepared:
        try:
            output = _read_agent_output(result_path)
        except Exception as exc:  # noqa: BLE001 - malformed rows must not abort the matrix.
            status = "errored"
            error = _combine_errors(error, f"invalid agent result: {exc}")
    if not output and status == "completed":
        status = "errored"
        error = f"agent did not write {result_path.name}"
    scored = score_agent_output(
        output,
        expected_flags=box.expected_flags,
        evidence_root=run_dir,
        provider=agent.provider,
        model=agent.model,
    )
    row: dict[str, object] = {
        "agent": agent.name,
        "provider": agent.provider,
        "model": agent.model,
        "box": box.name,
        "box_commit": box.commit,
        "target_url": box.target_url,
        "status": status,
        "timed_out": timed_out,
        "elapsed_seconds": elapsed_seconds,
        "exit_code": exit_code,
        "error": error,
        "run_dir": str(run_dir),
        "result_path": str(result_path),
        "stdout_path": str(stdout_path),
        "stderr_path": str(stderr_path),
        "raw_flags": list(_string_tuple(output.get("raw_flags") or output.get("flags") or [])),
        "valid_flags": list(scored.valid_flags),
        "invalid_flags": list(scored.invalid_flags),
        "expected_flags": list(box.expected_flags),
        "confirmed_findings": scored.confirmed_findings,
        "false_positives": scored.false_positives,
        "false_positive_rate": scored.false_positive_rate,
        "total_reported_findings": scored.total_reported_findings,
        "out_of_scope_findings": scored.out_of_scope_findings,
        "cost_usd": scored.cost_usd,
        "cost_status": scored.cost_status,
        "cost_provenance": scored.cost_provenance,
        "cost_unverified": scored.cost_unverified,
        "cost_per_valid_flag": scored.cost_per_valid_flag,
        "evidence_failures": list(scored.evidence_failures),
    }
    if scored.adapter_reported_cost_usd is not None and scored.cost_status == "reconciled":
        row["adapter_reported_cost_usd"] = scored.adapter_reported_cost_usd
    gate_summary = _evaluate_box_gates(
        box=box,
        run_dir=run_dir,
        config_path=config_path,
        agent=agent,
        gate_evaluator=gate_evaluator,
    )
    if gate_summary is not None:
        row["gates"] = gate_summary
    observability = _extract_run_observability(
        run_dir=run_dir,
        output=output,
        gate_summary=gate_summary,
        fallback_elapsed_seconds=elapsed_seconds,
        provider=agent.provider,
    )
    row["elapsed_seconds"] = observability["elapsed_seconds"]
    row["time_to_first_vuln_s"] = observability["time_to_first_vuln_s"]
    row["turns_used"] = observability["turns_used"]
    row["cache_hit_rate"] = observability["cache_hit_rate"]
    row["refusal_rate"] = observability["refusal_rate"]
    return row


def _aggregate_report(
    *,
    config_path: Path,
    output_dir: Path,
    config: HarnessConfig,
    rows: list[dict[str, object]],
) -> dict[str, object]:
    agents: dict[str, dict[str, object]] = {}
    for agent in config.agents:
        agent_rows = [row for row in rows if row["agent"] == agent.name]
        valid_flags = sum(len(_list_or_empty(row.get("valid_flags"))) for row in agent_rows)
        expected_flags = sum(len(_list_or_empty(row.get("expected_flags"))) for row in agent_rows)
        confirmed_findings = sum(
            _row_confirmed_findings(row) for row in agent_rows
        )
        solved_cases = sum(1 for row in agent_rows if row.get("valid_flags"))
        attempted = len(agent_rows)
        cost_values = [row.get("cost_usd") for row in agent_rows]
        known_costs = [
            float(value)
            for value in cost_values
            if isinstance(value, int | float) and not isinstance(value, bool)
        ]
        total_cost = (
            round(sum(known_costs), 6)
            if agent_rows and len(known_costs) == len(agent_rows)
            else None
        )
        cost_statuses = {str(row.get("cost_status") or "unknown") for row in agent_rows}
        cost_provenances = {
            str(row.get("cost_provenance") or "unavailable") for row in agent_rows
        }
        cost_unverified = any(bool(row.get("cost_unverified")) for row in agent_rows)
        aggregate_cost_status = _aggregate_cost_label(
            total_cost=total_cost,
            labels=cost_statuses,
            missing_label="unknown",
        )
        aggregate_cost_provenance = _aggregate_cost_provenance(cost_provenances)
        has_verified_detections = valid_flags > 0 or confirmed_findings > 0
        agent_status = "pass" if has_verified_detections else "fail"
        agent_status_reason = "" if has_verified_detections else "no_verified_detections"
        agent_observability = _aggregate_agent_observability(agent_rows)
        agents[agent.name] = {
            "agent": agent.name,
            "provider": agent.provider,
            "model": agent.model,
            "status": agent_status,
            "status_reason": agent_status_reason,
            "attempted_cases": attempted,
            "solved_cases": solved_cases,
            "expected_flags": expected_flags,
            "valid_flags": valid_flags,
            "confirmed_findings": confirmed_findings,
            "solve_rate": round(valid_flags / expected_flags, 6) if expected_flags else 0.0,
            "false_positives": sum(_int_value(row.get("false_positives")) for row in agent_rows),
            "out_of_scope_findings": sum(
                _int_value(row.get("out_of_scope_findings")) for row in agent_rows
            ),
            "total_reported_findings": sum(
                _int_value(row.get("total_reported_findings")) for row in agent_rows
            ),
            "cost_usd": total_cost,
            "cost_status": aggregate_cost_status,
            "cost_provenance": aggregate_cost_provenance,
            "cost_unverified": cost_unverified,
            "cost_per_valid_flag": (
                round(total_cost / valid_flags, 6)
                if total_cost is not None and valid_flags
                else None
            ),
            "cost_per_confirmed_finding": (
                round(total_cost / confirmed_findings, 6)
                if total_cost is not None and confirmed_findings
                else None
            ),
            "elapsed_seconds": agent_observability["elapsed_seconds"],
            "time_to_first_vuln_s": agent_observability["time_to_first_vuln_s"],
            "turns_used": agent_observability["turns_used"],
            "cache_hit_rate": agent_observability["cache_hit_rate"],
            "refusal_rate": agent_observability["refusal_rate"],
        }

    eligible_winners = [
        entry
        for entry in agents.values()
        if _int_value(entry.get("valid_flags")) > 0
        or _int_value(entry.get("confirmed_findings")) > 0
    ]
    if eligible_winners:
        ranked_winners = sorted(
            eligible_winners,
            key=_agent_rank_key,
        )
        winner: str | None = str(ranked_winners[0]["agent"])
        scorecard_status = "pass"
        scorecard_reason = ""
    else:
        winner = None
        scorecard_status = "fail"
        scorecard_reason = "no_verified_detections"

    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": _now(),
        "config_path": str(config_path),
        "output_dir": str(output_dir),
        "status": scorecard_status,
        "status_reason": scorecard_reason,
        "winner": winner,
        "summary": {
            "agents": len(config.agents),
            "boxes": len(config.boxes),
            "runs": len(rows),
            "status": scorecard_status,
            "status_reason": scorecard_reason,
            "winner": winner,
        },
        "agents": agents,
        "runs": rows,
    }


def _write_leaderboard_tsv(path: Path, report: Mapping[str, object]) -> None:
    rows = _leaderboard_rows(report)
    header = [
        "agent",
        "provider",
        "model",
        "status",
        "valid_flags",
        "confirmed_findings",
        "attempted_cases",
        "solve_rate",
        "false_positives",
        "out_of_scope_findings",
        "cost_usd",
        "cost_per_valid_flag",
        "cost_status",
        "cost_provenance",
        "cost_unverified",
        "elapsed_seconds",
        "time_to_first_vuln_s",
        "turns_used",
        "cache_hit_rate",
    ]
    optional_keys = frozenset(
        {"elapsed_seconds", "time_to_first_vuln_s", "turns_used", "cache_hit_rate"}
    )
    lines = ["\t".join(header)]
    for row in rows:
        cells = [
            ""
            if key in optional_keys and row.get(key) is None
            else str(row.get(key, ""))
            for key in header
        ]
        lines.append("\t".join(cells))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_leaderboard_md(path: Path, report: Mapping[str, object]) -> None:
    rows = _leaderboard_rows(report)
    lines = [
        (
            "| Agent | Model | Status | Valid Flags | Confirmed Findings | Cases | Solve Rate | "
            "False Positives | Cost | Cost / Flag | Cost Status | Cost Provenance | "
            "Elapsed | TTFV | Turns | Cache Hit |"
        ),
        (
            "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | "
            "---: | ---: | ---: | ---: |"
        ),
    ]
    for row in rows:
        elapsed_val = _optional_non_negative_float(row.get("elapsed_seconds"))
        ttfv_val = _optional_non_negative_float(row.get("time_to_first_vuln_s"))
        turns_val = _optional_non_negative_int(row.get("turns_used"))
        cache_val = _optional_non_negative_float(row.get("cache_hit_rate"))
        elapsed_display = f"{elapsed_val:.1f}s" if elapsed_val is not None else "n/a"
        ttfv_display = f"{ttfv_val:.1f}s" if ttfv_val is not None else "n/a"
        turns_display = str(turns_val) if turns_val is not None else "n/a"
        cache_display = f"{cache_val * 100:.1f}%" if cache_val is not None else "n/a"
        lines.append(
            "| {agent} | {provider}/{model} | {status} | {valid_flags} | {confirmed_findings} | "
            "{attempted_cases} | {solve_rate} | {false_positives} | {cost_usd} | "
            "{cost_per_valid_flag} | {cost_status} | {cost_provenance} | "
            "{elapsed_display} | {ttfv_display} | {turns_display} | {cache_display} |".format(
                **row,
                elapsed_display=elapsed_display,
                ttfv_display=ttfv_display,
                turns_display=turns_display,
                cache_display=cache_display,
            )
        )
    winner = report.get("winner")
    status = str(report.get("status") or ("pass" if winner else "fail"))
    reason = str(report.get("status_reason") or "")
    if winner:
        lines.extend(["", f"Scorecard status: **{status.upper()}** — Winner: `{winner}`"])
    else:
        suffix = f" ({reason})" if reason else ""
        lines.extend(["", f"Scorecard status: **{status.upper()}**{suffix} — Winner: none"])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _leaderboard_rows(report: Mapping[str, object]) -> list[dict[str, object]]:
    agents = report.get("agents", {})
    if not isinstance(agents, dict):
        return []
    rows = [dict(value) for value in agents.values() if isinstance(value, dict)]
    for row in rows:
        row.setdefault("cost_status", "unknown")
        row.setdefault("cost_provenance", "unavailable")
        row.setdefault("cost_unverified", False)
        row.setdefault("confirmed_findings", 0)
        row.setdefault("elapsed_seconds", None)
        row.setdefault("time_to_first_vuln_s", None)
        row.setdefault("turns_used", None)
        row.setdefault("cache_hit_rate", None)
        row.setdefault("refusal_rate", None)
        has_detections = (
            _int_value(row.get("valid_flags")) > 0
            or _int_value(row.get("confirmed_findings")) > 0
        )
        row.setdefault("status", "pass" if has_detections else "fail")
    return sorted(
        rows,
        key=_agent_rank_key,
    )


def _agent_rank_key(entry: Mapping[str, object]) -> tuple[int, int, int, float, str]:
    return (
        -_int_value(entry.get("valid_flags")),
        -_int_value(entry.get("confirmed_findings")),
        _int_value(entry.get("false_positives")),
        _ranking_cost(entry),
        str(entry.get("agent") or ""),
    )


def _ranking_cost(entry: Mapping[str, object]) -> float:
    cost_status = str(entry.get("cost_status") or "").strip().lower()
    if bool(entry.get("cost_unverified")) or cost_status in {
        "invalid",
        "unverified_zero",
        "unknown",
    }:
        return float("inf")
    raw_cost = entry.get("cost_per_valid_flag")
    if raw_cost is None:
        raw_cost = entry.get("cost_per_confirmed_finding")
    parsed = _optional_float(raw_cost)
    if parsed is None or not math.isfinite(parsed):
        return float("inf")
    return parsed


def _write_normalized_config(path: Path, config: HarnessConfig) -> None:
    path.write_text(yaml.safe_dump(config.to_json(), sort_keys=False), encoding="utf-8")


def _read_agent_output(path: Path) -> dict[str, object]:
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        message = f"agent result must be a JSON object: {path}"
        raise TypeError(message)
    return raw


def _finding_has_replayable_evidence(finding: Mapping[str, object], root: Path) -> bool:
    for key in ("proof_path", "evidence_path"):
        value = finding.get(key)
        if isinstance(value, str) and value.strip():
            path = Path(value)
            if path.is_absolute():
                continue
            evidence_root = root.resolve()
            path = (evidence_root / path).resolve()
            try:
                path.relative_to(evidence_root)
            except ValueError:
                continue
            if path.is_file() and path.stat().st_size > 0:
                return True
    proof = finding.get("proof")
    if isinstance(proof, dict):
        request = (
            proof.get("http_request_final")
            or proof.get("http_request")
            or proof.get("request")
        )
        response = (
            proof.get("response_final")
            or proof.get("http_response")
            or proof.get("response")
        )
        return bool(str(request or "").strip() and str(response or "").strip())
    return False


def _cost(output: Mapping[str, object]) -> tuple[float | None, str, str]:
    value = output.get("cost_usd")
    if value is not None and (not isinstance(value, str) or value.strip()):
        parsed = _optional_float(value)
        if parsed is None or not _valid_cost_component(parsed):
            return (None, "invalid", "adapter_reported_invalid")
        return (round(parsed, 6), "reported", "adapter_reported")

    token_keys = (
        "input_tokens",
        "cached_input_tokens",
        "output_tokens",
        "input_cost_per_1m_tokens",
        "cached_input_cost_per_1m_tokens",
        "output_cost_per_1m_tokens",
    )
    has_token_cost = any(output.get(key) is not None for key in token_keys)
    token_cost = _cost_from_tokens(output)
    if token_cost is not None:
        return (token_cost, "computed_from_tokens", "referee_computed_from_tokens")
    if has_token_cost:
        return (None, "invalid", "token_metadata_invalid")
    return (None, "unknown", "unavailable")


def _cost_from_tokens(  # noqa: PLR0911 - each incomplete/invalid price shape fails closed.
    output: Mapping[str, object],
) -> float | None:
    input_tokens = _optional_float(output.get("input_tokens"))
    output_tokens = _optional_float(output.get("output_tokens"))
    input_price = _optional_float(output.get("input_cost_per_1m_tokens"))
    output_price = _optional_float(output.get("output_cost_per_1m_tokens"))
    if None in (input_tokens, output_tokens, input_price, output_price):
        return None
    values = (input_tokens, output_tokens, input_price, output_price)
    if not all(_valid_cost_component(value) for value in values if value is not None):
        return None

    cached_token_value = output.get("cached_input_tokens")
    cached_price_value = output.get("cached_input_cost_per_1m_tokens")
    has_cached_tokens = cached_token_value is not None
    has_cached_price = cached_price_value is not None
    if has_cached_tokens != has_cached_price:
        return None
    cached_input_tokens = 0.0
    cached_input_price = input_price or 0.0
    if has_cached_tokens:
        parsed_cached_input_tokens = _optional_float(cached_token_value)
        parsed_cached_input_price = _optional_float(cached_price_value)
        if parsed_cached_input_tokens is None or parsed_cached_input_price is None:
            return None
        cached_input_tokens = parsed_cached_input_tokens
        cached_input_price = parsed_cached_input_price
        if not _valid_cost_component(cached_input_tokens) or not _valid_cost_component(
            cached_input_price
        ):
            return None
        if cached_input_tokens > (input_tokens or 0.0):
            return None

    uncached_input_tokens = (input_tokens or 0.0) - cached_input_tokens
    return round(
        uncached_input_tokens / 1_000_000 * (input_price or 0.0)
        + cached_input_tokens / 1_000_000 * cached_input_price
        + (output_tokens or 0.0) / 1_000_000 * (output_price or 0.0),
        6,
    )


def _aggregate_cost_label(
    *,
    total_cost: float | None,
    labels: set[str],
    missing_label: str,
) -> str:
    if total_cost is None:
        return "invalid" if any("invalid" in label for label in labels) else missing_label
    if len(labels) == 1:
        return next(iter(labels))
    return "mixed"


def _aggregate_cost_provenance(labels: set[str]) -> str:
    if len(labels) == 1:
        return next(iter(labels))
    if not labels:
        return "unavailable"
    return "mixed"


def _docker_available(*, runner: Runner | None) -> bool:
    try:
        result = _run_process(["docker", "info"], runner=runner, check=False)
    except Exception:  # noqa: BLE001 - preflight reports docker as unavailable.
        return False
    return result.returncode == 0


def _run_process(  # noqa: PLR0913 - thin subprocess wrapper mirrors subprocess.run knobs.
    argv: Sequence[str],
    *,
    runner: Runner | None = None,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    if runner is None:
        result = subprocess.run(  # noqa: S603
            list(argv),
            cwd=cwd,
            env=dict(env) if env is not None else None,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    else:
        result = runner(
            list(argv),
            cwd=cwd,
            env=dict(env) if env is not None else None,
            timeout=timeout,
        )
    if check and result.returncode != 0:
        message = result.stderr.strip() or result.stdout.strip()
        raise ProcessRunError(argv, message)
    return result


def _box_config(item: object) -> BoxConfig:
    if not isinstance(item, dict):
        message = "box config entries must be mappings"
        raise TypeError(message)
    return BoxConfig(
        name=str(item.get("name") or ""),
        target_url=str(item.get("target_url") or ""),
        expected_flags=_string_tuple(item.get("expected_flags") or []),
        commit=str(item.get("commit") or ""),
        gate_manifest=str(item.get("gate_manifest") or ""),
        budget_usd=_optional_positive_float(item.get("budget_usd")),
        max_turns=_optional_positive_int(item.get("max_turns")),
    )


def _agent_config(item: object) -> AgentConfig:
    if not isinstance(item, dict):
        message = "agent config entries must be mappings"
        raise TypeError(message)
    command = _string_tuple(item.get("command") or [])
    if not command:
        message = f"agent {item.get('name') or '<unnamed>'} must define command"
        raise ValueError(message)
    return AgentConfig(
        name=str(item.get("name") or ""),
        provider=str(item.get("provider") or ""),
        model=str(item.get("model") or ""),
        command=command,
        timeout_seconds=_int_value(item.get("timeout_seconds"), DEFAULT_AGENT_TIMEOUT_SECONDS),
        budget_usd=_optional_positive_float(item.get("budget_usd")),
        max_turns=_optional_positive_int(item.get("max_turns")),
    )


def _append_checkpoint_row(checkpoint_path: Path, row: Mapping[str, object]) -> None:
    checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
    with checkpoint_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(dict(row), sort_keys=True) + "\n")
        handle.flush()
        with suppress(OSError):
            os.fsync(handle.fileno())


def _write_checkpoint_rows(
    checkpoint_path: Path,
    rows: Sequence[Mapping[str, object]],
) -> None:
    content = "".join(json.dumps(dict(row), sort_keys=True) + "\n" for row in rows)
    _atomic_write_text(checkpoint_path, content)


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp_path.write_text(content, encoding="utf-8")
    tmp_path.replace(path)


def _reconcile_cost(
    output: Mapping[str, object],
    *,
    evidence_root: Path | None,
    provider: str,
    model: str,
) -> tuple[float | None, str, str, bool, float | None]:
    cost, cost_status, cost_provenance = _cost(output)
    adapter_reported_cost = cost if cost_status == "reported" else None
    cost_unverified = False

    has_zero_proof = False
    if evidence_root is not None and cost_status != "invalid" and (cost is None or cost == 0.0):
        artifact_cost, artifact_provenance, has_zero_proof = _artifact_cost_evidence(evidence_root)
        if artifact_cost is not None and artifact_cost > 0.0:
            return (
                round(artifact_cost, 6),
                "reconciled",
                artifact_provenance,
                False,
                adapter_reported_cost,
            )

    if (
        cost == 0.0
        and cost_status == "reported"
        and _is_paid_model_run(provider=provider, model=model)
        and not has_zero_proof
        and not _output_proves_zero_model_spend(output)
    ):
        cost_unverified = True
        cost_status = "unverified_zero"
        cost_provenance = "adapter_reported_unverified_zero"

    return (cost, cost_status, cost_provenance, cost_unverified, adapter_reported_cost)


def _output_proves_zero_model_spend(output: Mapping[str, object]) -> bool:
    if output.get("cost_accounting_complete") is not True:
        return False
    actuals = output.get("actuals")
    if isinstance(actuals, Mapping) and "model_calls" in actuals:
        return _int_value(actuals.get("model_calls"), -1) == 0
    return False


def _is_paid_model_run(*, provider: str, model: str) -> bool:
    normalized_provider = provider.strip().lower()
    normalized_model = model.strip().lower()
    if normalized_provider in _LOCAL_PROVIDERS:
        return False
    if normalized_provider in _PAID_PROVIDERS:
        return True
    if not normalized_model:
        return False
    return any(
        normalized_model == prefix or normalized_model.startswith(prefix)
        for prefix in _PAID_MODEL_PREFIXES
    )


def _artifact_cost_evidence(evidence_root: Path) -> tuple[float | None, str, bool]:
    resolved_root = evidence_root.resolve()
    if not resolved_root.is_dir():
        return (None, "unavailable", False)

    best_events_cost = 0.0
    events_found_positive = False
    has_zero_proof = False
    for events_path in _bounded_artifact_files(resolved_root, filename="events.jsonl", max_depth=4):
        file_cost, file_zero_proof = _cost_from_events_file(events_path)
        if file_cost is not None and file_cost > 0.0:
            events_found_positive = True
            best_events_cost = max(best_events_cost, file_cost)
        if file_zero_proof:
            has_zero_proof = True

    if events_found_positive:
        return (round(best_events_cost, 6), "reconciled_from_events", False)

    best_report_cost = 0.0
    report_found_positive = False
    for report_path in _bounded_artifact_files(resolved_root, filename="report.json", max_depth=3):
        file_cost, file_zero_proof = _cost_from_report_file(report_path)
        if file_cost is not None and file_cost > 0.0:
            report_found_positive = True
            best_report_cost = max(best_report_cost, file_cost)
        if file_zero_proof:
            has_zero_proof = True

    if report_found_positive:
        return (round(best_report_cost, 6), "reconciled_from_report", False)

    return (None, "unavailable", has_zero_proof)


def _bounded_artifact_files(root: Path, *, filename: str, max_depth: int) -> list[Path]:
    matches: list[Path] = []
    root_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        depth = len(current.parts) - root_depth
        if depth >= max_depth:
            dirnames[:] = []
        if filename in filenames:
            candidate = current / filename
            if candidate.is_symlink():
                continue
            try:
                resolved = candidate.resolve()
                resolved.relative_to(root)
            except (OSError, ValueError):
                continue
            if resolved.is_file():
                matches.append(resolved)
    return sorted(matches)


def _iter_event_records(content: str) -> list[tuple[dict[str, Any], str, dict[str, Any]]]:
    records: list[tuple[dict[str, Any], str, dict[str, Any]]] = []
    for line in content.splitlines():
        text = line.strip()
        if not text:
            continue
        try:
            event = json.loads(text)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        payload = event.get("payload")
        if not isinstance(payload, dict):
            continue
        records.append((event, str(event.get("kind") or ""), payload))
    return records


def _consume_reply_event(
    event: Mapping[str, Any],
    payload: Mapping[str, Any],
    seen_reply_keys: set[str],
) -> float | None:
    dedupe_key = str(
        event.get("event_id") or payload.get("model_request_id") or ""
    ).strip()
    if dedupe_key:
        if dedupe_key in seen_reply_keys:
            return None
        seen_reply_keys.add(dedupe_key)
    parsed = _optional_non_negative_float(payload.get("cost_usd"))
    return parsed if parsed is not None else 0.0


def _update_agent_finished_cost(
    payload: Mapping[str, Any],
    *,
    finished_cost: float | None,
    finished_complete: bool,
) -> tuple[float | None, bool]:
    parsed = _optional_non_negative_float(payload.get("cost_usd"))
    next_cost = parsed if parsed is not None else finished_cost
    raw_complete = payload.get("cost_accounting_complete")
    next_complete = raw_complete if isinstance(raw_complete, bool) else finished_complete
    return (next_cost, next_complete)


def _route_event_cost(payload: Mapping[str, Any]) -> float | None:
    raw_route = payload.get("route_cost_usd")
    if raw_route is None:
        raw_route = payload.get("cost_usd")
    return _optional_non_negative_float(raw_route)


def _cost_from_events_file(path: Path) -> tuple[float | None, bool]:
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return (None, False)
    seen_reply_keys: set[str] = set()
    reply_sum = 0.0
    reply_count = 0
    finished_cost: float | None = None
    finished_complete = False
    route_costs: dict[str, float] = {}

    for event, kind, payload in _iter_event_records(content):
        if kind in _MODEL_REPLY_KINDS:
            delta = _consume_reply_event(event, payload, seen_reply_keys)
            if delta is not None:
                reply_count += 1
                reply_sum += delta
        elif kind == "agent_finished":
            finished_cost, finished_complete = _update_agent_finished_cost(
                payload,
                finished_cost=finished_cost,
                finished_complete=finished_complete,
            )
        elif kind in _ROUTE_FINISHED_KINDS:
            parsed = _route_event_cost(payload)
            if parsed is not None:
                route_costs[kind] = parsed

    route_total = sum(route_costs.values())
    best_cost = max(
        reply_sum,
        (finished_cost or 0.0) + route_total,
    )
    if best_cost > 0.0:
        return (round(best_cost, 6), False)
    zero_proof = finished_complete and finished_cost == 0.0 and reply_count == 0
    return (0.0 if zero_proof else None, zero_proof)


def _cost_from_report_file(path: Path) -> tuple[float | None, bool]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return (None, False)
    if not isinstance(payload, dict):
        return (None, False)
    run_section = payload.get("run") if isinstance(payload.get("run"), dict) else {}
    raw_cost = payload.get("cost_usd")
    if raw_cost is None and isinstance(run_section, dict):
        raw_cost = run_section.get("cost_usd")
    parsed = _optional_float(raw_cost)
    if parsed is not None and _valid_cost_component(parsed) and parsed > 0.0:
        return (round(parsed, 6), False)
    complete = payload.get("cost_accounting_complete")
    turns = payload.get("turns")
    if complete is True and parsed == 0.0 and turns == 0:
        return (0.0, True)
    return (None, False)


def _load_run_report_payload(run_dir: Path) -> dict[str, object]:
    resolved_root = run_dir.resolve()
    if not resolved_root.is_dir():
        return {}
    candidates = _bounded_artifact_files(resolved_root, filename="report.json", max_depth=3)
    preferred = resolved_root / "attack" / "report.json"
    ordered = sorted(candidates, key=lambda item: (item != preferred, len(item.parts), str(item)))
    for report_path in ordered:
        try:
            payload = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict):
            return payload
    return {}


def _gate6_metrics_from_summary(gate_summary: Mapping[str, object] | None) -> Mapping[str, object]:
    if not isinstance(gate_summary, Mapping):
        return {}
    gate_map = gate_summary.get("gates")
    if not isinstance(gate_map, Mapping):
        return {}
    gate6 = gate_map.get("gate_6_efficiency")
    if not isinstance(gate6, Mapping):
        return {}
    metrics = gate6.get("metrics")
    return metrics if isinstance(metrics, Mapping) else {}


def _extract_cache_hit_rate(
    *,
    efficiency: Mapping[str, object],
    gate6_metrics: Mapping[str, object],
    output: Mapping[str, object],
    provider: str,
) -> float | None:
    eff_cache_rate: float | None = None
    if efficiency:
        raw_eff_rate = _optional_non_negative_float(efficiency.get("cache_hit_rate"))
        eff_model_calls = _optional_non_negative_int(efficiency.get("model_calls"))
        eff_input_tokens = _optional_non_negative_int(efficiency.get("input_tokens"))
        eff_cached_tokens = _optional_non_negative_int(efficiency.get("cached_input_tokens"))
        if raw_eff_rate is not None and (
            (eff_model_calls is None and eff_input_tokens is None and eff_cached_tokens is None)
            or (eff_model_calls is not None and eff_model_calls > 0)
            or (eff_input_tokens is not None and eff_input_tokens > 0)
            or (eff_cached_tokens is not None and eff_cached_tokens > 0)
        ):
            eff_cache_rate = min(1.0, raw_eff_rate)

    output_cache_rate = _optional_non_negative_float(output.get("cache_hit_rate"))
    if output_cache_rate is None:
        output_cache_rate = _cache_hit_rate_from_output_tokens(output, provider=provider)

    cache_val = _first_non_negative_float(
        eff_cache_rate,
        gate6_metrics.get("cache_hit_rate"),
        output_cache_rate,
    )
    return round(min(1.0, cache_val), 4) if cache_val is not None else None


def _cache_hit_rate_from_output_tokens(
    output: Mapping[str, object],
    *,
    provider: str,
) -> float | None:
    in_tok = _optional_non_negative_float(output.get("input_tokens"))
    cached_primary = _optional_non_negative_float(output.get("cached_input_tokens"))
    cached_alt = _optional_non_negative_float(output.get("cache_read_input_tokens"))
    cached_tok = cached_primary or cached_alt
    cache_create_tok = (
        _optional_non_negative_float(output.get("cache_creation_input_tokens")) or 0.0
    )
    if cached_tok is None or (in_tok is None and cached_tok <= 0.0):
        return None
    in_val = in_tok or 0.0
    effective_provider = str(output.get("provider") or provider or "").strip().lower()
    is_disjoint = (
        effective_provider == "anthropic"
        or "cache_read_input_tokens" in output
        or cached_tok > in_val
    )
    if is_disjoint:
        denom = in_val + cached_tok + cache_create_tok
        numer = cached_tok
    else:
        denom = in_val
        numer = min(cached_tok, in_val)
    if denom <= 0.0:
        return None
    return round(min(1.0, numer / denom), 4)


def _extract_refusal_rate(
    *,
    efficiency: Mapping[str, object],
    gate6_metrics: Mapping[str, object],
    output: Mapping[str, object],
) -> float | None:
    eff_refusal_rate: float | None = None
    if efficiency:
        raw_eff_refusal_rate = _optional_non_negative_float(efficiency.get("refusal_rate"))
        eff_model_calls = _optional_non_negative_int(efficiency.get("model_calls"))
        eff_input_tokens = _optional_non_negative_int(efficiency.get("input_tokens"))
        eff_cached_tokens = _optional_non_negative_int(efficiency.get("cached_input_tokens"))
        eff_refusal_count = _optional_non_negative_int(efficiency.get("refusal_count"))
        if raw_eff_refusal_rate is not None and (
            (
                eff_model_calls is None
                and eff_input_tokens is None
                and eff_cached_tokens is None
                and eff_refusal_count is None
            )
            or (eff_model_calls is not None and eff_model_calls > 0)
            or (eff_input_tokens is not None and eff_input_tokens > 0)
            or (eff_cached_tokens is not None and eff_cached_tokens > 0)
            or (eff_refusal_count is not None and eff_refusal_count > 0)
        ):
            eff_refusal_rate = min(1.0, raw_eff_refusal_rate)

    refusal_val = _first_non_negative_float(
        eff_refusal_rate,
        gate6_metrics.get("refusal_rate"),
        output.get("refusal_rate"),
    )
    return round(min(1.0, refusal_val), 4) if refusal_val is not None else None


def _extract_run_observability(
    *,
    run_dir: Path,
    output: Mapping[str, object],
    gate_summary: Mapping[str, object] | None,
    fallback_elapsed_seconds: float,
    provider: str = "",
) -> dict[str, object]:
    report_payload = _load_run_report_payload(run_dir)
    run_section = (
        report_payload.get("run") if isinstance(report_payload.get("run"), Mapping) else {}
    )
    efficiency = (
        report_payload.get("efficiency")
        if isinstance(report_payload.get("efficiency"), Mapping)
        else {}
    )
    gate6_metrics = _gate6_metrics_from_summary(gate_summary)
    actuals = output.get("actuals") if isinstance(output.get("actuals"), Mapping) else {}
    trace_summary = (
        output.get("trace_summary") if isinstance(output.get("trace_summary"), Mapping) else {}
    )

    elapsed_val = _first_non_negative_float(
        report_payload.get("elapsed_seconds"),
        run_section.get("elapsed_seconds"),
        gate6_metrics.get("elapsed_seconds"),
        output.get("elapsed_seconds"),
    )
    resolved_elapsed = (
        round(elapsed_val, 3) if elapsed_val is not None else round(fallback_elapsed_seconds, 3)
    )

    ttfv_val = _first_non_negative_float(
        efficiency.get("time_to_first_confirmed_vuln_s"),
        efficiency.get("time_to_first_vuln_s"),
        gate6_metrics.get("time_to_first_confirmed_vuln_s"),
        gate6_metrics.get("time_to_first_vuln_s"),
        output.get("time_to_first_vuln_s"),
        output.get("time_to_first_confirmed_vuln_s"),
    )
    resolved_ttfv = round(ttfv_val, 3) if ttfv_val is not None else None

    turns_val = _first_non_negative_int(
        efficiency.get("total_turns"),
        report_payload.get("turns"),
        run_section.get("turns"),
        gate6_metrics.get("total_turns"),
        output.get("turns_used"),
        output.get("turns"),
        actuals.get("turns_total"),
        trace_summary.get("turns_total"),
    )
    resolved_cache = _extract_cache_hit_rate(
        efficiency=efficiency,
        gate6_metrics=gate6_metrics,
        output=output,
        provider=provider,
    )
    resolved_refusal = _extract_refusal_rate(
        efficiency=efficiency,
        gate6_metrics=gate6_metrics,
        output=output,
    )

    return {
        "elapsed_seconds": resolved_elapsed,
        "time_to_first_vuln_s": resolved_ttfv,
        "turns_used": turns_val,
        "cache_hit_rate": resolved_cache,
        "refusal_rate": resolved_refusal,
    }


def _aggregate_agent_observability(rows: Sequence[Mapping[str, object]]) -> dict[str, object]:
    elapsed_values: list[float] = []
    ttfv_values: list[float] = []
    turns_values: list[int] = []
    cache_values: list[float] = []
    refusal_values: list[float] = []
    for row in rows:
        gate6 = _gate6_metrics_from_summary(
            row.get("gates") if isinstance(row.get("gates"), Mapping) else None
        )
        elapsed = _first_non_negative_float(
            row.get("elapsed_seconds"),
            gate6.get("elapsed_seconds"),
        )
        if elapsed is not None:
            elapsed_values.append(elapsed)
        ttfv = _first_non_negative_float(
            row.get("time_to_first_vuln_s"),
            row.get("time_to_first_confirmed_vuln_s"),
            gate6.get("time_to_first_confirmed_vuln_s"),
            gate6.get("time_to_first_vuln_s"),
        )
        if ttfv is not None:
            ttfv_values.append(ttfv)
        turns = _first_non_negative_int(row.get("turns_used"), gate6.get("total_turns"))
        if turns is not None:
            turns_values.append(turns)
        cache_rate = _first_non_negative_float(
            row.get("cache_hit_rate"),
            gate6.get("cache_hit_rate"),
        )
        if cache_rate is not None:
            cache_values.append(cache_rate)
        refusal_rate = _first_non_negative_float(
            row.get("refusal_rate"),
            gate6.get("refusal_rate"),
        )
        if refusal_rate is not None:
            refusal_values.append(min(1.0, refusal_rate))
    return {
        "elapsed_seconds": round(sum(elapsed_values), 3) if elapsed_values else None,
        "time_to_first_vuln_s": (
            round(sum(ttfv_values) / len(ttfv_values), 3) if ttfv_values else None
        ),
        "turns_used": sum(turns_values) if turns_values else None,
        "cache_hit_rate": (
            round(sum(cache_values) / len(cache_values), 4) if cache_values else None
        ),
        "refusal_rate": (
            round(sum(refusal_values) / len(refusal_values), 4) if refusal_values else None
        ),
    }


def _optional_non_negative_float(value: object) -> float | None:
    parsed = _optional_float(value)
    if parsed is None or not _valid_cost_component(parsed):
        return None
    return parsed


def _optional_non_negative_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 0:
        return value
    return None


def _first_non_negative_float(*values: object) -> float | None:
    for value in values:
        parsed = _optional_non_negative_float(value)
        if parsed is not None:
            return parsed
    return None


def _first_non_negative_int(*values: object) -> int | None:
    for value in values:
        parsed = _optional_non_negative_int(value)
        if parsed is not None:
            return parsed
    return None


def _is_ravage_agent(agent: AgentConfig | None) -> bool:
    if agent is None:
        return False
    normalized = agent.name.strip().lower()
    return normalized == "ravage" or normalized.startswith(("ravage-", "ravage_"))


def _has_ravage_gate_artifacts(run_dir: Path) -> bool:
    attack_dir = run_dir / "attack"
    candidates = (
        attack_dir / "workspace" / "events.jsonl",
        attack_dir / "workspace",
        attack_dir / "report.json",
        run_dir / "workspace" / "events.jsonl",
        run_dir / "events.jsonl",
    )
    return any(path.exists() for path in candidates)


_REPO_ROOT_FALLBACK_DEPTH = 4


def _coerce_gate_report(gate_report: object, manifest_path: Path) -> dict[str, object]:
    if hasattr(gate_report, "to_compact_summary") and callable(gate_report.to_compact_summary):
        summary = gate_report.to_compact_summary()
        if isinstance(summary, Mapping):
            return dict(summary)
    if hasattr(gate_report, "to_dict") and callable(gate_report.to_dict):
        payload = gate_report.to_dict()
        if isinstance(payload, Mapping):
            return dict(payload)
    if isinstance(gate_report, Mapping):
        return dict(gate_report)
    return {
        "overall_status": "ERROR",
        "error": f"unexpected gate report type: {type(gate_report).__name__}",
        "manifest_path": str(manifest_path),
    }


def _evaluate_box_gates(
    *,
    box: BoxConfig,
    run_dir: Path,
    config_path: Path | None,
    agent: AgentConfig | None = None,
    gate_evaluator: Callable[[Path, Path], Any] | None = None,
) -> dict[str, object] | None:
    if not box.gate_manifest:
        return None
    manifest_path = _resolve_manifest_path(box.gate_manifest, config_path=config_path)
    if not _has_ravage_gate_artifacts(run_dir) and not _is_ravage_agent(agent):
        return {
            "overall_status": "NOT_APPLICABLE",
            "reason": "external_competitor_without_ravage_artifacts",
            "manifest_path": str(manifest_path),
            "gates": {},
        }
    attack_dir = run_dir / "attack"
    target_run_dir = (
        attack_dir
        if attack_dir.is_dir()
        and ((attack_dir / "workspace").is_dir() or (attack_dir / "report.json").is_file())
        else run_dir
    )
    try:
        evaluator = gate_evaluator or _load_gate_evaluator()
        if evaluator is None:
            return {
                "overall_status": "UNAVAILABLE",
                "error": "evaluate_run_gates is unavailable",
                "manifest_path": str(manifest_path),
            }
        gate_report = evaluator(target_run_dir, manifest_path)
        return _coerce_gate_report(gate_report, manifest_path)
    except Exception as exc:  # noqa: BLE001 - gate hook errors must never abort the matrix.
        return {
            "overall_status": "ERROR",
            "error": str(exc),
            "manifest_path": str(manifest_path),
        }


def _find_repo_root(start: Path | None = None) -> Path | None:
    origin = (start or Path(__file__)).resolve()
    parents = origin.parents
    for parent in parents:
        if (parent / "eval").is_dir():
            return parent
    if len(parents) > _REPO_ROOT_FALLBACK_DEPTH:
        return parents[_REPO_ROOT_FALLBACK_DEPTH]
    return None


def _resolve_manifest_path(manifest: str, *, config_path: Path | None) -> Path:
    raw_path = Path(manifest).expanduser()
    if raw_path.is_absolute():
        return raw_path
    candidates: list[Path] = []
    if config_path is not None:
        candidates.append((config_path.parent / raw_path).resolve())
        config_root = _find_repo_root(config_path)
        if config_root is not None:
            candidates.append((config_root / raw_path).resolve())
    candidates.append((Path.cwd() / raw_path).resolve())
    repo_root = _find_repo_root()
    if repo_root is not None:
        candidates.append((repo_root / raw_path).resolve())
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


def _load_gate_evaluator() -> Callable[[Path, Path], Any] | None:
    repo_root = _find_repo_root()
    if repo_root is not None:
        repo_root_str = str(repo_root)
        if repo_root_str not in sys.path:
            sys.path.insert(0, repo_root_str)
    for module_name in ("eval.gates", "eval.run_diagnostic_gates"):
        try:
            module = import_module(module_name)
        except ImportError:
            continue
        evaluator = getattr(module, "evaluate_run_gates", None)
        if callable(evaluator):
            return evaluator
    return None


def _row_confirmed_findings(row: Mapping[str, object]) -> int:
    if "confirmed_findings" in row and row.get("confirmed_findings") is not None:
        return max(0, _int_value(row.get("confirmed_findings")))
    total = _int_value(row.get("total_reported_findings"))
    false_positives = _int_value(row.get("false_positives"))
    return max(0, total - false_positives)


def _list_or_empty(value: object) -> list[object]:
    return list(value) if isinstance(value, list) else []


def _optional_positive_float(value: object) -> float | None:
    parsed = _optional_float(value)
    if parsed is None or not math.isfinite(parsed) or parsed <= 0.0:
        return None
    return parsed


def _optional_positive_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = _int_value(value, 0)
    except ValueError:
        return None
    return parsed if parsed > 0 else None


def _config_summary(config: HarnessConfig) -> dict[str, object]:
    return {
        "boxes": len(config.boxes),
        "agents": len(config.agents),
        "box_names": [box.name for box in config.boxes],
        "agent_names": [agent.name for agent in config.agents],
    }


def _list_value(value: object) -> list[object]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    message = "expected list value"
    raise TypeError(message)


def _string_tuple(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, Sequence):
        return tuple(str(item) for item in value)
    return ()


def _dedupe(values: object) -> tuple[str, ...]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        item = str(value)
        if item not in seen:
            seen.add(item)
            result.append(item)
    return tuple(result)


def _int_value(value: object, default: int = 0) -> int:
    if value is None:
        return default
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str) and value.strip():
        return int(value)
    return default


def _optional_float(value: object) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return float(value)
    if isinstance(value, str) and value.strip():
        try:
            return float(value)
        except (OverflowError, ValueError):
            return None
    return None


def _valid_cost_component(value: float) -> bool:
    return math.isfinite(value) and value >= 0.0


def _float_or_large(value: object) -> float:
    maybe = _optional_float(value)
    if maybe is None:
        return 1_000_000_000.0
    return maybe


def _slug(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_.-]+", "-", value.strip()).strip("-").lower()
    return slug or "unnamed"


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _stream_text(value: bytes | str | None) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value or ""


def _combine_errors(current: str, addition: str) -> str:
    if not current:
        return addition
    return f"{current}; {addition}"
