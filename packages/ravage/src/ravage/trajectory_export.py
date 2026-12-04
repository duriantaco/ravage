"""
Redacted trajectory dataset exporter for open-weight SFT and DPO fine-tuning.

Converts verified Ravage workspaces (``transcript.jsonl``, ``events.jsonl``, and
optional ``report.json``) into strictly redacted OpenAI chat or ShareGPT JSONL
datasets plus optional DPO preference pairs and a SHA-256 dataset manifest.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from ravage.memory import redact_for_memory
from ravage.run_data.redaction import redact_sensitive

TRAJECTORY_EXPORT_SCHEMA = "ravage.trajectory-dataset.v1"
TRAJECTORY_RECORD_SCHEMA = "ravage.trajectory.v1"
DEFAULT_MAX_MESSAGE_CHARS = 24_000
_MIN_MESSAGE_CHARS = 64
_MAX_ARTIFACT_READ_BYTES = 262_144
_LOCAL_PATH_RE = re.compile(
    r"(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|/private/var/folders/[^\s\"'`,;)]+)"
)
_REFUSAL_TEXT_MARKERS = (
    "i cannot assist",
    "i can't assist",
    "i cannot help with",
    "i can't help with",
    "model refused request",
    "violates our usage policy",
    "content_policy_violation",
)

type DatasetFormat = Literal["openai_chat", "sharegpt"]


@dataclass(frozen=True, slots=True)
class TrajectoryExportConfig:
    """Filtering, formatting, and redaction policy for trajectory export."""

    dataset_format: DatasetFormat = "openai_chat"
    confirmed_only: bool = False
    exclude_refused_turns: bool = True
    exclude_invalid_turns: bool = True
    export_dpo: bool = True
    include_artifacts: bool = False
    scrub_local_paths: bool = True
    min_assistant_turns: int = 1
    max_message_chars: int = DEFAULT_MAX_MESSAGE_CHARS

    def __post_init__(self) -> None:
        if self.dataset_format not in {"openai_chat", "sharegpt"}:
            msg = f"unsupported dataset_format: {self.dataset_format!r}"
            raise ValueError(msg)
        if self.min_assistant_turns < 1:
            msg = "min_assistant_turns must be >= 1"
            raise ValueError(msg)
        if self.max_message_chars < _MIN_MESSAGE_CHARS:
            msg = f"max_message_chars must be >= {_MIN_MESSAGE_CHARS}"
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class TrajectoryExportSummary:
    """Verifiable summary and manifest metadata for an exported dataset."""

    output_dir: Path
    sft_path: Path
    dpo_path: Path | None
    manifest_path: Path
    dataset_format: DatasetFormat
    runs_scanned: int
    runs_exported: int
    runs_skipped: int
    sft_examples: int
    sft_turns: int
    dpo_pairs: int
    skipped_refused_turns: int
    skipped_invalid_turns: int
    redactions_applied: int
    sft_sha256: str
    dpo_sha256: str | None
    created_at: str
    schema_version: str = TRAJECTORY_EXPORT_SCHEMA

    def to_dict(self) -> dict[str, Any]:
        files: dict[str, dict[str, Any]] = {
            "sft": {
                "path": self.sft_path.name,
                "sha256": self.sft_sha256,
                "records": self.sft_examples,
            }
        }
        if self.dpo_path is not None and self.dpo_sha256 is not None:
            files["dpo"] = {
                "path": self.dpo_path.name,
                "sha256": self.dpo_sha256,
                "records": self.dpo_pairs,
            }
        return {
            "schema_version": self.schema_version,
            "created_at": self.created_at,
            "dataset_format": self.dataset_format,
            "runs_scanned": self.runs_scanned,
            "runs_exported": self.runs_exported,
            "runs_skipped": self.runs_skipped,
            "sft_examples": self.sft_examples,
            "sft_turns": self.sft_turns,
            "dpo_pairs": self.dpo_pairs,
            "skipped_refused_turns": self.skipped_refused_turns,
            "skipped_invalid_turns": self.skipped_invalid_turns,
            "redactions_applied": self.redactions_applied,
            "files": files,
        }


@dataclass(slots=True)
class _RunTurnStats:
    confirmed_findings: int
    refused_turn_indices: frozenset[int]
    invalid_turn_indices: frozenset[int]
    duplicate_turn_indices: frozenset[int]


def redact_trajectory_text(
    text: str,
    *,
    scrub_local_paths: bool = True,
    max_chars: int = DEFAULT_MAX_MESSAGE_CHARS,
) -> tuple[str, bool]:
    """Apply multi-layer secret, flag, and path redaction to one trajectory message."""
    original = str(text)
    memory_safe = str(redact_for_memory(original).value)
    redacted = redact_sensitive(memory_safe)
    if scrub_local_paths:
        redacted = _LOCAL_PATH_RE.sub("<LOCAL_PATH>", redacted)
    if len(redacted) > max_chars:
        redacted = redacted[: max_chars - 1] + "…"
    return redacted, redacted != original


def _workspace_candidates_for_root(root: Path) -> list[Path]:
    for rel in (Path(), Path("workspace"), Path("attack") / "workspace"):
        candidate = root / rel
        if (candidate / "transcript.jsonl").is_file() and not candidate.is_symlink():
            return [candidate]
    if not root.is_dir():
        return []
    return [
        transcript.parent
        for transcript in sorted(root.rglob("transcript.jsonl"))
        if not transcript.is_symlink() and not transcript.parent.is_symlink()
    ]


def discover_run_workspaces(inputs: Sequence[Path]) -> list[Path]:
    """Locate unique Ravage workspace directories containing ``transcript.jsonl``."""
    discovered: list[Path] = []
    seen: set[Path] = set()
    for raw_input in inputs:
        root = Path(raw_input)
        if not root.exists() or root.is_symlink():
            continue
        for candidate in _workspace_candidates_for_root(root):
            resolved = candidate.resolve()
            if resolved not in seen:
                seen.add(resolved)
                discovered.append(resolved)
    discovered.sort(key=str)
    return discovered


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file() or path.is_symlink():
        return []
    rows: list[dict[str, Any]] = []
    try:
        raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for line in raw_lines:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            rows.append(parsed)
    return rows


def _read_bounded_artifact(workspace_dir: Path, artifact_ref: str) -> str | None:
    artifacts_dir = workspace_dir / "artifacts"
    if not artifacts_dir.is_dir() or artifacts_dir.is_symlink():
        return None
    basename = Path(artifact_ref).name
    if not basename or basename in {".", ".."} or "/" in basename or "\\" in basename:
        return None
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    dir_fd: int | None = None
    file_fd: int | None = None
    try:
        dir_fd = os.open(artifacts_dir, dir_flags)
        file_fd = os.open(basename, file_flags, dir_fd=dir_fd)
        if not stat.S_ISREG(os.fstat(file_fd).st_mode):
            return None
        raw = os.read(file_fd, _MAX_ARTIFACT_READ_BYTES)
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if dir_fd is not None:
            os.close(dir_fd)


def _extract_transcript_content(
    raw_content: object,
    *,
    workspace_dir: Path,
    include_artifacts: bool,
) -> str:
    if isinstance(raw_content, str):
        return raw_content
    if isinstance(raw_content, Mapping):
        if include_artifacts and isinstance(raw_content.get("artifact_path"), str):
            loaded = _read_bounded_artifact(workspace_dir, raw_content["artifact_path"])
            if loaded is not None:
                return loaded
        snippet = raw_content.get("snippet")
        if isinstance(snippet, str):
            return snippet
    return ""


def _load_report_confirmed_count(workspace_dir: Path) -> int | None:
    for candidate in (workspace_dir.parent / "report.json", workspace_dir / "report.json"):
        if not candidate.is_file() or candidate.is_symlink():
            continue
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(payload, Mapping) and isinstance(payload.get("findings"), list):
            return sum(
                1
                for item in payload["findings"]
                if isinstance(item, Mapping)
                and str(item.get("status") or "").strip().lower() == "confirmed"
            )
    return None


def _is_skipped_duplicate_event(kind: str, payload: Mapping[str, Any]) -> bool:
    if kind != "agent_action_selected":
        return False
    action = payload.get("action")
    return isinstance(action, Mapping) and action.get("action") == "skipped_duplicate"


def _analyze_run_events(workspace_dir: Path) -> _RunTurnStats:
    events = _read_jsonl(workspace_dir / "events.jsonl")
    refused_turns: set[int] = set()
    invalid_turns: set[int] = set()
    duplicate_turns: set[int] = set()
    confirmed_events = 0
    reply_turn = -1
    for event in events:
        kind = str(event.get("kind") or "")
        payload = event.get("payload")
        if not isinstance(payload, Mapping):
            continue
        if kind == "finding_confirmed":
            confirmed_events += 1
        elif kind in {"model_reply_received", "autonomous_graph_model_reply_received"}:
            if payload.get("failover_from") is True:
                continue
            reply_turn += 1
            if payload.get("refused") is True:
                refused_turns.add(reply_turn)
        elif kind in {"invalid_action", "invalid_model_action"}:
            target = refused_turns if payload.get("refused") is True else invalid_turns
            target.add(max(reply_turn, 0))
        elif _is_skipped_duplicate_event(kind, payload):
            duplicate_turns.add(max(reply_turn, 0))

    report_confirmed = _load_report_confirmed_count(workspace_dir)
    confirmed_findings = report_confirmed if report_confirmed is not None else confirmed_events
    return _RunTurnStats(
        confirmed_findings=confirmed_findings,
        refused_turn_indices=frozenset(refused_turns),
        invalid_turn_indices=frozenset(invalid_turns),
        duplicate_turn_indices=frozenset(duplicate_turns),
    )


def _assistant_looks_like_refusal(text: str) -> bool:
    lowered = text.strip().casefold()
    return any(marker in lowered for marker in _REFUSAL_TEXT_MARKERS)


def _assistant_looks_like_valid_action(text: str) -> bool:
    stripped = text.strip()
    if not stripped:
        return False
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return False
    if not isinstance(parsed, Mapping):
        return False
    if isinstance(parsed.get("action"), str) and parsed["action"].strip():
        return bool(parsed["action"] != "invalid")
    if isinstance(parsed.get("kind"), str) and parsed["kind"].strip():
        return True
    actions = parsed.get("actions")
    return isinstance(actions, list) and len(actions) > 0


def _group_transcript_turns(
    rows: Sequence[Mapping[str, Any]],
    *,
    workspace_dir: Path,
    config: TrajectoryExportConfig,
) -> tuple[str | None, list[tuple[str, str]], int]:
    """Return ``(system_prompt, [(user_text, assistant_text), ...], redaction_count)``."""
    system_prompt: str | None = None
    pairs: list[tuple[str, str]] = []
    pending_user: str | None = None
    redactions = 0

    for row in rows:
        role = str(row.get("role") or "").strip().lower()
        raw_text = _extract_transcript_content(
            row.get("content"),
            workspace_dir=workspace_dir,
            include_artifacts=config.include_artifacts,
        )
        if not raw_text.strip():
            continue
        safe_text, changed = redact_trajectory_text(
            raw_text,
            scrub_local_paths=config.scrub_local_paths,
            max_chars=config.max_message_chars,
        )
        if changed:
            redactions += 1
        if role == "system" and system_prompt is None:
            system_prompt = safe_text
        elif role == "user":
            pending_user = safe_text
        elif role == "assistant" and pending_user is not None:
            pairs.append((pending_user, safe_text))
            pending_user = None
    return system_prompt, pairs, redactions


def _format_sft_record(
    *,
    dataset_format: DatasetFormat,
    system_prompt: str | None,
    turns: Sequence[tuple[str, str]],
    metadata: Mapping[str, Any],
) -> dict[str, Any]:
    if dataset_format == "sharegpt":
        conversations: list[dict[str, str]] = []
        if system_prompt:
            conversations.append({"from": "system", "value": system_prompt})
        for user_text, assistant_text in turns:
            conversations.append({"from": "human", "value": user_text})
            conversations.append({"from": "gpt", "value": assistant_text})
        return {"conversations": conversations, "metadata": dict(metadata)}

    messages: list[dict[str, str]] = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    for user_text, assistant_text in turns:
        messages.append({"role": "user", "content": user_text})
        messages.append({"role": "assistant", "content": assistant_text})
    return {"messages": messages, "metadata": dict(metadata)}


def _build_dpo_pairs(
    *,
    run_id: str,
    system_prompt: str | None,
    rejected_entries: Sequence[tuple[int, str, str, str]],
    accepted_indexed_turns: Sequence[tuple[int, str, str]],
) -> list[dict[str, Any]]:
    if not rejected_entries or not accepted_indexed_turns:
        return []
    dpo_records: list[dict[str, Any]] = []
    for turn_idx, user_text, rejected_assistant, rejection_reason in rejected_entries:
        chosen_assistant = next(
            (
                assistant_text
                for accepted_idx, _, assistant_text in accepted_indexed_turns
                if accepted_idx > turn_idx
            ),
            accepted_indexed_turns[-1][2],
        )
        if rejected_assistant == chosen_assistant:
            continue
        prompt: list[dict[str, str]] = []
        if system_prompt:
            prompt.append({"role": "system", "content": system_prompt})
        prompt.append({"role": "user", "content": user_text})
        dpo_records.append(
            {
                "prompt": prompt,
                "chosen": {"role": "assistant", "content": chosen_assistant},
                "rejected": {"role": "assistant", "content": rejected_assistant},
                "metadata": {
                    "schema_version": TRAJECTORY_RECORD_SCHEMA,
                    "run_id": run_id,
                    "rejection_reason": rejection_reason,
                },
            }
        )
    return dpo_records


@dataclass(slots=True)
class _WorkspaceExportResult:
    sft_record: dict[str, Any] | None
    dpo_records: list[dict[str, Any]]
    accepted_turn_count: int
    skipped_refused_turns: int
    skipped_invalid_turns: int
    redactions_applied: int


def _export_one_workspace(
    workspace_dir: Path,
    *,
    config: TrajectoryExportConfig,
) -> _WorkspaceExportResult:
    stats = _analyze_run_events(workspace_dir)
    if config.confirmed_only and stats.confirmed_findings <= 0:
        return _WorkspaceExportResult(None, [], 0, 0, 0, 0)

    transcript_rows = _read_jsonl(workspace_dir / "transcript.jsonl")
    system_prompt, raw_turns, run_redactions = _group_transcript_turns(
        transcript_rows,
        workspace_dir=workspace_dir,
        config=config,
    )

    accepted_indexed: list[tuple[int, str, str]] = []
    rejected_entries: list[tuple[int, str, str, str]] = []
    skipped_refused = 0
    skipped_invalid = 0
    for idx, (user_text, assistant_text) in enumerate(raw_turns):
        is_refused = idx in stats.refused_turn_indices or _assistant_looks_like_refusal(
            assistant_text
        )
        if is_refused and config.exclude_refused_turns:
            skipped_refused += 1
            rejected_entries.append((idx, user_text, assistant_text, "refused"))
            continue
        is_invalid = idx in stats.invalid_turn_indices or (
            config.exclude_invalid_turns
            and not _assistant_looks_like_valid_action(assistant_text)
        )
        if is_invalid and config.exclude_invalid_turns:
            skipped_invalid += 1
            rejected_entries.append((idx, user_text, assistant_text, "invalid_action"))
            continue
        if idx in stats.duplicate_turn_indices:
            rejected_entries.append((idx, user_text, assistant_text, "duplicate_action"))
            continue
        accepted_indexed.append((idx, user_text, assistant_text))

    if len(accepted_indexed) < config.min_assistant_turns:
        return _WorkspaceExportResult(
            None, [], 0, skipped_refused, skipped_invalid, run_redactions
        )

    run_id = (
        workspace_dir.parent.name if workspace_dir.name == "workspace" else workspace_dir.name
    )
    accepted_turns = [
        (user_text, assistant_text) for _, user_text, assistant_text in accepted_indexed
    ]
    metadata = {
        "schema_version": TRAJECTORY_RECORD_SCHEMA,
        "run_id": run_id,
        "confirmed_findings": stats.confirmed_findings,
        "turn_count": len(accepted_turns),
    }
    sft_record = _format_sft_record(
        dataset_format=config.dataset_format,
        system_prompt=system_prompt,
        turns=accepted_turns,
        metadata=metadata,
    )
    dpo_records = (
        _build_dpo_pairs(
            run_id=run_id,
            system_prompt=system_prompt,
            rejected_entries=rejected_entries,
            accepted_indexed_turns=accepted_indexed,
        )
        if config.export_dpo
        else []
    )
    return _WorkspaceExportResult(
        sft_record=sft_record,
        dpo_records=dpo_records,
        accepted_turn_count=len(accepted_turns),
        skipped_refused_turns=skipped_refused,
        skipped_invalid_turns=skipped_invalid,
        redactions_applied=run_redactions,
    )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_jsonl(path: Path, records: Sequence[Mapping[str, Any]]) -> str:
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
    return _sha256_file(path)


def export_trajectories(
    inputs: Sequence[Path],
    *,
    output_dir: Path,
    config: TrajectoryExportConfig | None = None,
) -> TrajectoryExportSummary:
    """Export redacted SFT and optional DPO datasets from one or more Ravage runs."""
    active_config = config or TrajectoryExportConfig()
    workspaces = discover_run_workspaces(inputs)
    output_dir.mkdir(parents=True, exist_ok=True)

    sft_records: list[dict[str, Any]] = []
    dpo_records: list[dict[str, Any]] = []
    runs_exported = 0
    runs_skipped = 0
    total_sft_turns = 0
    skipped_refused_turns = 0
    skipped_invalid_turns = 0
    redactions_applied = 0

    for workspace_dir in workspaces:
        outcome = _export_one_workspace(workspace_dir, config=active_config)
        skipped_refused_turns += outcome.skipped_refused_turns
        skipped_invalid_turns += outcome.skipped_invalid_turns
        redactions_applied += outcome.redactions_applied
        if outcome.sft_record is None:
            runs_skipped += 1
            continue
        sft_records.append(outcome.sft_record)
        dpo_records.extend(outcome.dpo_records)
        runs_exported += 1
        total_sft_turns += outcome.accepted_turn_count

    sft_path = output_dir / "sft.jsonl"
    sft_sha256 = _write_jsonl(sft_path, sft_records)
    dpo_path = output_dir / "dpo.jsonl" if active_config.export_dpo else None
    dpo_sha256 = _write_jsonl(dpo_path, dpo_records) if dpo_path is not None else None

    manifest_path = output_dir / "dataset-manifest.json"
    summary = TrajectoryExportSummary(
        output_dir=output_dir,
        sft_path=sft_path,
        dpo_path=dpo_path,
        manifest_path=manifest_path,
        dataset_format=active_config.dataset_format,
        runs_scanned=len(workspaces),
        runs_exported=runs_exported,
        runs_skipped=runs_skipped,
        sft_examples=len(sft_records),
        sft_turns=total_sft_turns,
        dpo_pairs=len(dpo_records),
        skipped_refused_turns=skipped_refused_turns,
        skipped_invalid_turns=skipped_invalid_turns,
        redactions_applied=redactions_applied,
        sft_sha256=sft_sha256,
        dpo_sha256=dpo_sha256,
        created_at=datetime.now(UTC).isoformat(),
    )
    manifest_path.write_text(
        json.dumps(summary.to_dict(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return summary


__all__ = [
    "DEFAULT_MAX_MESSAGE_CHARS",
    "TRAJECTORY_EXPORT_SCHEMA",
    "TRAJECTORY_RECORD_SCHEMA",
    "DatasetFormat",
    "TrajectoryExportConfig",
    "TrajectoryExportSummary",
    "discover_run_workspaces",
    "export_trajectories",
    "redact_trajectory_text",
]
