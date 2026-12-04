# ruff: noqa: CPY001

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from ravage.agent_core.autonomous_graph.loop_policy import (
    LoopDecision,
    LoopDisposition,
)
from ravage.agent_core.autonomous_graph.models import (
    GraphNode,
    GraphNodeStatus,
    GraphState,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

MAX_STALL_REVIEWS_PER_GRAPH = 1
MAX_STALL_REVIEWS_PER_NODE = 1


@dataclass(frozen=True)
class StallReviewDirective:
    node_id: str
    token: str
    reason: str
    evidence_version: int
    required_dimension: str
    recommended_campaign: str
    recommended_probe: str

    def prompt(self) -> str:
        packet = {
            "kind": "bounded_stall_review",
            "node_id": self.node_id,
            "trigger": self.reason,
            "evidence_version": self.evidence_version,
            "required_material_dimension": self.required_dimension,
            "recommended_campaign": self.recommended_campaign,
            "recommended_probe": self.recommended_probe,
            "constraints": [
                "This is the only stall-review grant for the graph.",
                "Do not repeat a prior semantic action or cosmetic payload variant.",
                (
                    "Choose the named untried campaign when supplied; otherwise "
                    "declare one materially different dimension."
                ),
                (
                    "Target work still requires ordinary campaign authorization "
                    "and target-request accounting."
                ),
                "If no materially distinct route exists, finish with bounded exhaustion.",
            ],
        }
        return "BOUNDED_STALL_REVIEW\n" + json.dumps(
            packet,
            ensure_ascii=False,
            sort_keys=True,
        )


def select_stall_review(
    state: GraphState,
    steps: Sequence[object],
) -> StallReviewDirective | None:
    """Select one replay-stable targeted bump from typed plateau decisions or persisted frontier."""
    if len(state.stall_review_tokens) >= MAX_STALL_REVIEWS_PER_GRAPH:
        return None
    frontier_stalled = _frontier_has_no_runnable_nodes(state)
    waiting = sorted(
        (
            node
            for node in state.nodes.values()
            if node.status is GraphNodeStatus.WAITING
            and node.stall_review_grants < MAX_STALL_REVIEWS_PER_NODE
            and node.lease_limit < state.limits.max_node_lease
            and (node.lease_used >= node.lease_limit or frontier_stalled)
        ),
        key=lambda node: (
            0 if node.lease_used >= node.lease_limit else 1,
            node.node_id,
        ),
    )
    history: tuple[object, ...] = (*state.recent_steps, *steps)
    for node in waiting:
        decision = _latest_reviewable_decision(node.node_id, history)
        if decision is None and frontier_stalled:
            decision = _persisted_frontier_stall_decision(state, node)
        if decision is None:
            continue
        payload = {
            "node_id": node.node_id,
            "objective": node.objective.fingerprint,
            "evidence_version": decision.evidence_version,
            "reason": decision.reason,
            "required_dimension": decision.required_dimension,
            "recommended_campaign": decision.recommended_campaign,
            "recommended_probe": decision.recommended_probe,
        }
        token = (
            "stall-review:"
            + hashlib.sha256(
                json.dumps(
                    payload,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    sort_keys=True,
                ).encode()
            ).hexdigest()
        )
        if token in state.stall_review_tokens:
            continue
        return StallReviewDirective(
            node_id=node.node_id,
            token=token,
            reason=decision.reason,
            evidence_version=decision.evidence_version,
            required_dimension=decision.required_dimension,
            recommended_campaign=decision.recommended_campaign,
            recommended_probe=decision.recommended_probe,
        )
    return None


def _frontier_has_no_runnable_nodes(state: GraphState) -> bool:
    return not any(
        node.status in {GraphNodeStatus.READY, GraphNodeStatus.RUNNING}
        for node in state.nodes.values()
    )


def _persisted_frontier_stall_decision(
    state: GraphState,
    node: GraphNode,
) -> LoopDecision | None:
    if node.repeated_observation_count < state.limits.repeated_observation_limit:
        return None
    return LoopDecision(
        disposition=LoopDisposition.PIVOT,
        reason="persisted_observation_plateau_requires_strategy_rotation",
        cell_id=f"frontier:{node.objective.family}:{node.objective.endpoint or node.node_id}",
        stage="observed",
        evidence_version=state.evidence_epoch,
        required_dimension="materially_distinct_strategy_after_repeated_observation",
    )


def _coerce_loop_decision(value: object) -> LoopDecision | None:
    if isinstance(value, LoopDecision):
        return value
    if not isinstance(value, Mapping):
        return None
    raw_disposition = str(value.get("disposition") or "").strip()
    try:
        disposition = LoopDisposition(raw_disposition)
    except ValueError:
        return None
    raw_version = value.get("evidence_version", 0)
    evidence_version = raw_version if isinstance(raw_version, int) and not isinstance(raw_version, bool) else 0
    raw_additional = value.get("recommended_additional_model_requests", 0)
    additional = (
        raw_additional
        if isinstance(raw_additional, int) and not isinstance(raw_additional, bool)
        else 0
    )
    return LoopDecision(
        disposition=disposition,
        reason=str(value.get("reason") or ""),
        cell_id=str(value.get("cell_id") or ""),
        stage=str(value.get("stage") or ""),
        evidence_version=evidence_version,
        required_dimension=str(value.get("required_dimension") or ""),
        recommended_campaign=str(value.get("recommended_campaign") or ""),
        recommended_probe=str(value.get("recommended_probe") or ""),
        recommended_additional_model_requests=additional,
    )


def _latest_reviewable_decision(
    node_id: str,
    steps: Sequence[object],
) -> LoopDecision | None:
    for step in reversed(steps):
        if str(getattr(step, "node_id", "")) != node_id:
            continue
        decision = _coerce_loop_decision(getattr(step, "loop_decision", None))
        if decision is None:
            continue
        if decision.disposition is not LoopDisposition.PIVOT:
            return None
        if not (
            decision.required_dimension
            or decision.recommended_campaign
            or decision.recommended_probe
        ):
            return None
        return decision
    return None


__all__ = [
    "MAX_STALL_REVIEWS_PER_GRAPH",
    "MAX_STALL_REVIEWS_PER_NODE",
    "StallReviewDirective",
    "select_stall_review",
]
