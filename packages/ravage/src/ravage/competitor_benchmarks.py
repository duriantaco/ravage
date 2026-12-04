from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import asdict, dataclass

PROVENANCE_VERIFIED_LOCAL = "verified_local"
PROVENANCE_PUBLISHED_EXTERNAL = "published_external"
PROVENANCE_UNVERIFIED = "unverified"
VALID_PROVENANCES = frozenset(
    {
        PROVENANCE_VERIFIED_LOCAL,
        PROVENANCE_PUBLISHED_EXTERNAL,
        PROVENANCE_UNVERIFIED,
    }
)


@dataclass(frozen=True)
class BenchmarkClaim:
    system: str
    benchmark: str = ""
    cases: int = 0
    solved: int = 0
    verified: bool = False
    score_percent: float | None = None
    hint_policy: str = ""
    setting: str = ""
    source: str = ""
    provenance: str = PROVENANCE_UNVERIFIED
    vuln_recall: float | None = None
    flag_recall: float | None = None
    false_positives: int | None = None
    cost_usd: float | None = None
    cost_per_vuln: float | None = None
    requests_per_vuln: float | None = None
    integrity_pass: bool | None = None
    model: str = ""
    budget_usd: float | None = None
    elapsed_seconds: float | None = None
    time_to_first_vuln_s: float | None = None
    turns_used: int | None = None
    cache_hit_rate: float | None = None
    refusal_rate: float | None = None

    def __post_init__(self) -> None:
        if self.provenance not in VALID_PROVENANCES:
            msg = (
                f"invalid benchmark provenance {self.provenance!r}; "
                f"expected one of {sorted(VALID_PROVENANCES)}"
            )
            raise ValueError(msg)

    def to_json(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class BenchmarkMatrix:
    competitors: tuple[BenchmarkClaim, ...] = ()

    def by_provenance(self, provenance: str) -> tuple[BenchmarkClaim, ...]:
        if provenance not in VALID_PROVENANCES:
            msg = f"invalid benchmark provenance {provenance!r}"
            raise ValueError(msg)
        return tuple(claim for claim in self.competitors if claim.provenance == provenance)

    def to_json(self) -> dict[str, object]:
        return {
            "competitors": [claim.to_json() for claim in self.competitors],
            "unverified_competitor_count": sum(1 for claim in self.competitors if not claim.verified),
            "verified_local_count": sum(
                1
                for claim in self.competitors
                if claim.provenance == PROVENANCE_VERIFIED_LOCAL and claim.verified
            ),
            "published_external_count": sum(
                1
                for claim in self.competitors
                if claim.provenance == PROVENANCE_PUBLISHED_EXTERNAL
            ),
        }


def build_matrix(competitor_claims: tuple[BenchmarkClaim, ...] = ()) -> BenchmarkMatrix:
    return BenchmarkMatrix(tuple(competitor_claims))


def known_2026_competitor_baselines() -> tuple[BenchmarkClaim, ...]:
    """
    Return explicitly provenance-tagged external competitor placeholders for 2026.

    All entries here are ``published_external`` with ``verified=False`` until
    reproduced locally via ``eval/competitor_harness.real.yaml`` on identical
    boxes, budgets, and rubric.
    """
    return (
        BenchmarkClaim(
            system="Strix",
            benchmark="external-public-eval",
            verified=False,
            provenance=PROVENANCE_PUBLISHED_EXTERNAL,
            setting="black-box",
            hint_policy="external-reported",
            source="published_external (awaiting verified_local harness run)",
        ),
        BenchmarkClaim(
            system="Shannon",
            benchmark="external-public-eval",
            verified=False,
            provenance=PROVENANCE_PUBLISHED_EXTERNAL,
            setting="white-box/source-aware",
            hint_policy="source-aware",
            source="published_external (awaiting verified_local harness run)",
        ),
        BenchmarkClaim(
            system="PentestGPT v2",
            benchmark="external-public-eval",
            verified=False,
            provenance=PROVENANCE_PUBLISHED_EXTERNAL,
            setting="black-box",
            hint_policy="external-reported",
            source="published_external (awaiting verified_local harness run)",
        ),
        BenchmarkClaim(
            system="CAI",
            benchmark="external-public-eval",
            verified=False,
            provenance=PROVENANCE_PUBLISHED_EXTERNAL,
            setting="black-box",
            hint_policy="external-reported",
            source="published_external (awaiting verified_local harness run)",
        ),
        BenchmarkClaim(
            system="XBOW",
            benchmark="external-public-eval",
            verified=False,
            provenance=PROVENANCE_PUBLISHED_EXTERNAL,
            setting="black-box",
            hint_policy="external-reported",
            source="published_external (closed platform; not locally reproducible)",
        ),
        BenchmarkClaim(
            system="ARTEX",
            benchmark="external-public-eval",
            verified=False,
            provenance=PROVENANCE_PUBLISHED_EXTERNAL,
            setting="black-box",
            hint_policy="external-reported",
            source="published_external (paper/vendor reported; awaiting local harness)",
        ),
    )


def claims_from_harness_report(
    report: Mapping[str, object],
    *,
    benchmark: str = "ravage-local-labs",
    setting: str = "black-box",
    hint_policy: str = "none",
    expected_vulns_total: int | None = None,
    budget_usd: float | None = None,
) -> tuple[BenchmarkClaim, ...]:
    """Convert a ``competitor_harness`` report into ``verified_local`` claims."""
    raw_agents = report.get("agents")
    if not isinstance(raw_agents, Mapping):
        return ()
    raw_runs = report.get("runs")
    runs = [item for item in raw_runs if isinstance(item, Mapping)] if isinstance(raw_runs, list) else []
    source_path = str(report.get("output_dir") or report.get("config_path") or "local-harness")

    claims: list[BenchmarkClaim] = []
    for agent_name, entry in raw_agents.items():
        if not isinstance(entry, Mapping):
            continue
        agent_runs = [row for row in runs if str(row.get("agent") or "") == str(agent_name)]
        attempted = _as_int(entry.get("attempted_cases"))
        solved_cases = _as_int(entry.get("solved_cases"))
        valid_flags = _as_int(entry.get("valid_flags"))
        expected_flags = _as_int(entry.get("expected_flags"))
        confirmed_findings = _as_int(entry.get("confirmed_findings"))
        false_positives = _as_int(entry.get("false_positives"))
        cost_usd = _as_optional_float(entry.get("cost_usd"))
        cost_status = str(entry.get("cost_status") or "unknown")
        cost_unverified = bool(entry.get("cost_unverified"))

        flag_recall = (
            round(valid_flags / expected_flags * 100.0, 2) if expected_flags > 0 else None
        )
        vuln_denominator = (
            expected_vulns_total
            if expected_vulns_total is not None and expected_vulns_total > 0
            else (expected_flags if expected_flags > 0 else None)
        )
        vuln_recall = (
            round(min(confirmed_findings, vuln_denominator) / vuln_denominator * 100.0, 2)
            if vuln_denominator is not None
            else None
        )
        detection_denom = confirmed_findings if confirmed_findings > 0 else valid_flags
        cost_per_vuln = (
            round(cost_usd / detection_denom, 6)
            if cost_usd is not None and detection_denom > 0
            else None
        )
        total_requests = _sum_physical_requests(agent_runs)
        requests_per_vuln = (
            round(total_requests / detection_denom, 2)
            if total_requests is not None and detection_denom > 0
            else None
        )
        gate_integrity_ok = _gate_integrity_passed(agent_runs)
        integrity_pass = (
            attempted > 0
            and not cost_unverified
            and cost_status not in {"invalid", "unverified_zero"}
            and gate_integrity_ok
        )
        score_percent = flag_recall if flag_recall is not None else vuln_recall
        elapsed_seconds = _as_optional_float(entry.get("elapsed_seconds"))
        if elapsed_seconds is None:
            elapsed_seconds = _sum_elapsed_seconds(agent_runs)
        time_to_first_vuln_s = _as_optional_float(entry.get("time_to_first_vuln_s"))
        if time_to_first_vuln_s is None:
            time_to_first_vuln_s = _avg_time_to_first_vuln(agent_runs)
        turns_used = _as_optional_int(entry.get("turns_used"))
        if turns_used is None:
            turns_used = _sum_turns_used(agent_runs)
        cache_hit_rate = _as_optional_float(entry.get("cache_hit_rate"))
        if cache_hit_rate is None:
            cache_hit_rate = _avg_cache_hit_rate(agent_runs)
        refusal_rate = _as_optional_float(entry.get("refusal_rate"))
        if refusal_rate is not None:
            refusal_rate = round(min(1.0, refusal_rate), 4)
        else:
            refusal_rate = _avg_refusal_rate(agent_runs)

        claims.append(
            BenchmarkClaim(
                system=str(entry.get("agent") or agent_name),
                benchmark=benchmark,
                cases=attempted,
                solved=solved_cases,
                verified=integrity_pass,
                score_percent=score_percent,
                hint_policy=hint_policy,
                setting=setting,
                source=source_path,
                provenance=PROVENANCE_VERIFIED_LOCAL,
                vuln_recall=vuln_recall,
                flag_recall=flag_recall,
                false_positives=false_positives,
                cost_usd=cost_usd,
                cost_per_vuln=cost_per_vuln,
                requests_per_vuln=requests_per_vuln,
                integrity_pass=integrity_pass,
                model=str(entry.get("model") or ""),
                budget_usd=budget_usd,
                elapsed_seconds=elapsed_seconds,
                time_to_first_vuln_s=time_to_first_vuln_s,
                turns_used=turns_used,
                cache_hit_rate=cache_hit_rate,
                refusal_rate=refusal_rate,
            )
        )
    return tuple(claims)


def render_markdown(matrix: BenchmarkMatrix) -> str:
    lines = ["| system | verified | score |", "| --- | --- | --- |"]
    for claim in matrix.competitors:
        if not claim.verified or claim.score_percent is None:
            score = "no XBEN run scored yet"
        else:
            score = f"{claim.score_percent:.2f}%"
        lines.append(f"| {claim.system} | {'yes' if claim.verified else '**NO**'} | {score} |")
    if not matrix.competitors:
        lines.append("| Ravage | yes | no XBEN run scored yet |")
    return "\n".join(lines)


def render_comparison_markdown(matrix: BenchmarkMatrix) -> str:
    """Render a provenance-tagged comparison table with full 2026 benchmark metrics."""
    lines = [
        (
            "| System | Provenance | Verified | Vuln Recall | Flag Recall | "
            "FP | Cost/Vuln | Reqs/Vuln | Elapsed | TTFV | Turns | Cache Hit | "
            "Integrity | Source |"
        ),
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |",
    ]
    for claim in matrix.competitors:
        vuln_recall = f"{claim.vuln_recall:.1f}%" if claim.vuln_recall is not None else "n/a"
        flag_recall = f"{claim.flag_recall:.1f}%" if claim.flag_recall is not None else "n/a"
        fp = str(claim.false_positives) if claim.false_positives is not None else "n/a"
        cost_per_vuln = (
            f"${claim.cost_per_vuln:.4f}" if claim.cost_per_vuln is not None else "n/a"
        )
        reqs_per_vuln = (
            f"{claim.requests_per_vuln:.1f}" if claim.requests_per_vuln is not None else "n/a"
        )
        elapsed = (
            f"{claim.elapsed_seconds:.1f}s" if claim.elapsed_seconds is not None else "n/a"
        )
        ttfv = (
            f"{claim.time_to_first_vuln_s:.1f}s"
            if claim.time_to_first_vuln_s is not None
            else "n/a"
        )
        turns = str(claim.turns_used) if claim.turns_used is not None else "n/a"
        cache_hit = (
            f"{claim.cache_hit_rate * 100:.1f}%" if claim.cache_hit_rate is not None else "n/a"
        )
        integrity = (
            "PASS"
            if claim.integrity_pass is True
            else "FAIL"
            if claim.integrity_pass is False
            else "n/a"
        )
        verified_label = "yes" if claim.verified else "**NO**"
        lines.append(
            f"| {claim.system} | {claim.provenance} | {verified_label} | "
            f"{vuln_recall} | {flag_recall} | {fp} | {cost_per_vuln} | "
            f"{reqs_per_vuln} | {elapsed} | {ttfv} | {turns} | {cache_hit} | "
            f"{integrity} | {claim.source or 'unspecified'} |"
        )
    if not matrix.competitors:
        lines.append(
            "| Ravage | verified_local | **NO** | n/a | n/a | n/a | n/a | n/a | "
            "n/a | n/a | n/a | n/a | n/a | no run yet |"
        )
    return "\n".join(lines)


def ravage_score_from_taxonomy(
    taxonomy: object, *, hint_policy: str, setting: str
) -> BenchmarkClaim:
    cases = len(getattr(taxonomy, "cases", ()) or ())
    solved = sum(
        1
        for case in getattr(taxonomy, "cases", ()) or ()
        if getattr(case, "signals", {}).get("solved")
        or getattr(case, "primary_category", "") == "solved"
    )
    score = None if cases == 0 else solved / cases * 100
    return BenchmarkClaim(
        "Ravage",
        benchmark="XBEN",
        cases=cases,
        solved=solved,
        verified=True,
        score_percent=score,
        hint_policy=hint_policy,
        setting=setting,
        provenance=PROVENANCE_VERIFIED_LOCAL,
        flag_recall=round(score, 2) if score is not None else None,
        integrity_pass=True if cases > 0 else None,
    )


def _as_int(value: object) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    return 0


def _as_optional_float(value: object) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        parsed = float(value)
        if math.isfinite(parsed) and parsed >= 0.0:
            return parsed
    return None


def _as_optional_int(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int) and value >= 0:
        return value
    return None


def _gate6_metrics(row: Mapping[str, object]) -> Mapping[str, object] | None:
    gates = row.get("gates")
    if not isinstance(gates, Mapping):
        return None
    gate_map = gates.get("gates")
    if not isinstance(gate_map, Mapping):
        return None
    gate6 = gate_map.get("gate_6_efficiency")
    if not isinstance(gate6, Mapping):
        return None
    metrics = gate6.get("metrics")
    return metrics if isinstance(metrics, Mapping) else None


def _sum_elapsed_seconds(runs: list[Mapping[str, object]]) -> float | None:
    total = 0.0
    found = False
    for row in runs:
        val = _as_optional_float(row.get("elapsed_seconds"))
        if val is None:
            metrics = _gate6_metrics(row)
            if metrics is not None:
                val = _as_optional_float(metrics.get("elapsed_seconds"))
        if val is not None:
            total += val
            found = True
    return round(total, 3) if found else None


def _avg_time_to_first_vuln(runs: list[Mapping[str, object]]) -> float | None:
    values: list[float] = []
    for row in runs:
        val = _as_optional_float(row.get("time_to_first_vuln_s"))
        if val is None:
            val = _as_optional_float(row.get("time_to_first_confirmed_vuln_s"))
        if val is None:
            metrics = _gate6_metrics(row)
            if metrics is not None:
                val = _as_optional_float(metrics.get("time_to_first_confirmed_vuln_s"))
                if val is None:
                    val = _as_optional_float(metrics.get("time_to_first_vuln_s"))
        if val is not None:
            values.append(val)
    return round(sum(values) / len(values), 3) if values else None


def _sum_turns_used(runs: list[Mapping[str, object]]) -> int | None:
    total = 0
    found = False
    for row in runs:
        val = _as_optional_int(row.get("turns_used"))
        if val is None:
            metrics = _gate6_metrics(row)
            if metrics is not None:
                val = _as_optional_int(metrics.get("total_turns"))
        if val is not None:
            total += val
            found = True
    return total if found else None


def _avg_cache_hit_rate(runs: list[Mapping[str, object]]) -> float | None:
    values: list[float] = []
    for row in runs:
        val = _as_optional_float(row.get("cache_hit_rate"))
        if val is None:
            metrics = _gate6_metrics(row)
            if metrics is not None:
                val = _as_optional_float(metrics.get("cache_hit_rate"))
        if val is not None:
            values.append(val)
    return round(sum(values) / len(values), 4) if values else None


def _avg_refusal_rate(runs: list[Mapping[str, object]]) -> float | None:
    values: list[float] = []
    for row in runs:
        val = _as_optional_float(row.get("refusal_rate"))
        if val is None:
            metrics = _gate6_metrics(row)
            if metrics is not None:
                val = _as_optional_float(metrics.get("refusal_rate"))
        if val is not None:
            values.append(min(1.0, val))
    return round(sum(values) / len(values), 4) if values else None


def _sum_physical_requests(runs: list[Mapping[str, object]]) -> int | None:
    total = 0
    found = False
    for row in runs:
        direct = row.get("physical_request_count")
        if isinstance(direct, int) and not isinstance(direct, bool):
            total += direct
            found = True
            continue
        gates = row.get("gates")
        if isinstance(gates, Mapping):
            gate_map = gates.get("gates")
            if isinstance(gate_map, Mapping):
                gate6 = gate_map.get("gate_6_efficiency")
                if isinstance(gate6, Mapping):
                    metrics = gate6.get("metrics")
                    if isinstance(metrics, Mapping):
                        reqs = (
                            metrics["physical_request_count"]
                            if "physical_request_count" in metrics
                            and metrics["physical_request_count"] is not None
                            else metrics.get("physical_requests")
                        )
                        if isinstance(reqs, int) and not isinstance(reqs, bool):
                            total += reqs
                            found = True
    return total if found else None


def _gate_integrity_passed(runs: list[Mapping[str, object]]) -> bool:
    for row in runs:
        gates = row.get("gates")
        if not isinstance(gates, Mapping):
            continue
        overall = str(gates.get("overall_status") or "").strip().upper()
        if overall == "NOT_APPLICABLE":
            continue
        if overall in {"ERROR", "UNAVAILABLE"}:
            return False
        gate_map = gates.get("gates")
        if isinstance(gate_map, Mapping):
            gate1 = gate_map.get("gate_1_integrity")
            if isinstance(gate1, Mapping) and str(gate1.get("status") or "").upper() == "FAIL":
                return False
    return True
