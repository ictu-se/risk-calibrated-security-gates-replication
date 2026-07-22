#!/usr/bin/env python3
from __future__ import annotations

import csv
import json
import shutil
from pathlib import Path


PAPER = Path(__file__).resolve().parents[1]
RESULTS = PAPER / "results"
CAMPAIGN = RESULTS / "full_campaign"
TABLES = PAPER / "tables"


def read_rows(name: str) -> list[dict[str, str]]:
    with (CAMPAIGN / name).open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def write_rows(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fields = list(rows[0])
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def f(value: object) -> float:
    if value in ("", None):
        return 0.0
    return float(value)


def pct(value: object) -> float:
    return round(100.0 * f(value), 2)


def copy_table(name: str) -> None:
    TABLES.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(CAMPAIGN / name, TABLES / name)


def threshold_operating_points(rows: list[dict[str, str]]) -> list[dict]:
    keep = {"1", "3", "5", "8", "11", "14", "20", "25"}
    out = []
    for row in rows:
        if row["threshold"] not in keep:
            continue
        out.append({
            "threshold": row["threshold"],
            "blocked_changes": row["blocked_changes"],
            "precision_pct": pct(row["precision"]),
            "change_recall_pct": pct(row["change_recall"]),
            "bad_block_rate_pct": pct(row["bad_block_rate"]),
            "blocked_risk_pct": pct(row["blocked_risk_share"]),
            "escaped_risk_pct": pct(row["escaped_risk_share"]),
            "high_risk_blocked_pct": pct(row["high_risk_blocked_share"]),
            "mean_adjudication": round(f(row["mean_adjudication"]), 3),
            "mean_runtime": round(f(row["mean_runtime"]), 3),
            "localization_pct": pct(row["localization"]),
        })
    return out


def threshold_recommendations(rows: list[dict[str, str]]) -> list[dict]:
    candidates = []
    for row in rows:
        candidates.append({
            "threshold": int(row["threshold"]),
            "blocked_changes": int(row["blocked_changes"]),
            "blocked_risk_share": f(row["blocked_risk_share"]),
            "escaped_risk_share": f(row["escaped_risk_share"]),
            "bad_block_rate": f(row["bad_block_rate"]),
            "precision": f(row["precision"]),
            "change_recall": f(row["change_recall"]),
            "mean_adjudication": f(row["mean_adjudication"]),
        })
    risk_averse = min(
        [row for row in candidates if row["bad_block_rate"] <= 0.03],
        key=lambda row: (-row["blocked_risk_share"], row["blocked_changes"]),
    )
    balanced = min(
        [row for row in candidates if row["bad_block_rate"] <= 0.005 and row["blocked_risk_share"] >= 0.98],
        key=lambda row: (row["blocked_changes"], -row["blocked_risk_share"]),
    )
    review_limited = min(
        [row for row in candidates if row["bad_block_rate"] == 0.0],
        key=lambda row: abs(row["blocked_changes"] - 300),
    )
    out = []
    for profile, row in [
        ("risk_averse", risk_averse),
        ("balanced", balanced),
        ("review_limited", review_limited),
    ]:
        out.append({
            "profile": profile,
            "threshold": row["threshold"],
            "blocked_changes": row["blocked_changes"],
            "blocked_risk_pct": pct(row["blocked_risk_share"]),
            "escaped_risk_pct": pct(row["escaped_risk_share"]),
            "bad_block_rate_pct": pct(row["bad_block_rate"]),
            "precision_pct": pct(row["precision"]),
            "change_recall_pct": pct(row["change_recall"]),
            "mean_adjudication": round(row["mean_adjudication"], 3),
        })
    return out


def stage_ablation_core(rows: list[dict[str, str]]) -> list[dict]:
    out = []
    for row in sorted(rows, key=lambda item: f(item["risk_loss"]), reverse=True):
        out.append({
            "configuration": row["configuration"],
            "blocked_risk_pct": pct(row["blocked_risk_share"]),
            "risk_loss_pct": pct(row["risk_loss"]),
            "change_recall_pct": pct(row["change_recall"]),
            "localization_pct": pct(row["localization"]),
            "mean_runtime": round(f(row["mean_runtime"]), 3),
        })
    return out


def capacity_core(rows: list[dict[str, str]]) -> list[dict]:
    out = []
    for row in rows:
        out.append({
            "capacity": row["capacity"],
            "reviewed_changes": row["reviewed_changes"],
            "blocked_risk_pct": pct(row["blocked_risk_share"]),
            "high_risk_blocked_pct": pct(row["high_risk_blocked_share"]),
            "mean_score": round(f(row["mean_score"]), 3),
        })
    return out


def group_core(rows: list[dict[str, str]], group_name: str) -> list[dict]:
    out = []
    for row in sorted(rows, key=lambda item: f(item["blocked_risk_share"])):
        out.append({
            group_name: row[group_name],
            "changes": row["changes"],
            "faults": row["faults"],
            "precision_pct": pct(row["precision"]),
            "recall_pct": pct(row["recall"]),
            "bad_block_rate_pct": pct(row["bad_block_rate"]),
            "blocked_risk_pct": pct(row["blocked_risk_share"]),
            "mean_score": round(f(row["mean_score"]), 3),
        })
    return out


def stress_core(rows: list[dict[str, str]]) -> list[dict]:
    out = []
    for row in sorted(rows, key=lambda item: f(item["blocked_risk_share"])):
        out.append({
            "profile": row["profile"],
            "blocked_risk_pct": pct(row["blocked_risk_share"]),
            "risk_delta_pct": pct(row["risk_delta"]),
            "change_recall_pct": pct(row["change_recall"]),
            "bad_block_rate_pct": pct(row["bad_block_rate"]),
            "localization_pct": pct(row["localization"]),
        })
    return out


def cost_core(rows: list[dict[str, str]]) -> list[dict]:
    return [
        {
            "scenario": row["scenario"],
            "threshold": row["threshold"],
            "expected_loss": round(f(row["expected_loss"]), 4),
            "blocked_risk_pct": pct(row["blocked_risk_share"]),
            "mean_adjudication": round(f(row["mean_adjudication"]), 3),
            "bad_block_rate_pct": pct(row["bad_block_rate"]),
            "review_load_pct": pct(row["review_load"]),
        }
        for row in rows
    ]


def severity_core(rows: list[dict[str, str]]) -> list[dict]:
    return [
        {
            "min_severity": row["min_severity"],
            "faults": row["faults"],
            "blocked_risk_pct": pct(row["blocked_risk_share"]),
        }
        for row in rows
    ]


def operating_frontier(rows: list[dict[str, str]]) -> list[dict]:
    ordered = sorted(rows, key=lambda row: int(row["threshold"]))
    out = []
    for index, row in enumerate(ordered):
        previous = ordered[index - 1] if index else None
        escaped = f(row["escaped_risk_share"])
        blocked_changes = int(row["blocked_changes"])
        if previous:
            delta_reviews = int(previous["blocked_changes"]) - blocked_changes
            delta_escaped = escaped - f(previous["escaped_risk_share"])
            escaped_per_100 = 100.0 * delta_escaped / delta_reviews if delta_reviews else 0.0
        else:
            delta_reviews = 0
            escaped_per_100 = 0.0
        dominated = any(
            other is not row
            and f(other["escaped_risk_share"]) <= escaped
            and f(other["bad_block_rate"]) <= f(row["bad_block_rate"])
            and int(other["blocked_changes"]) <= blocked_changes
            and (
                f(other["escaped_risk_share"]) < escaped
                or f(other["bad_block_rate"]) < f(row["bad_block_rate"])
                or int(other["blocked_changes"]) < blocked_changes
            )
            for other in ordered
        )
        out.append({
            "threshold": row["threshold"],
            "reviewed_changes": row["blocked_changes"],
            "bad_block_rate_pct": pct(row["bad_block_rate"]),
            "blocked_risk_pct": pct(row["blocked_risk_share"]),
            "escaped_risk_pct": pct(row["escaped_risk_share"]),
            "delta_reviews_from_previous": delta_reviews,
            "escaped_risk_added_per_100_fewer_reviews_pct": round(100.0 * escaped_per_100, 3),
            "pareto_efficient": "no" if dominated else "yes",
        })
    return out


def threshold_stability_summary(matrices: list[tuple[str, list[dict[str, str]]]]) -> list[dict]:
    out = []
    for dimension, rows in matrices:
        threshold_columns = [key for key in rows[0] if key.startswith("t")]
        for column in threshold_columns:
            values = [f(row[column]) for row in rows]
            out.append({
                "dimension": dimension,
                "threshold": column[1:],
                "min_blocked_risk_pct": round(100.0 * min(values), 2),
                "mean_blocked_risk_pct": round(100.0 * sum(values) / len(values), 2),
                "max_blocked_risk_pct": round(100.0 * max(values), 2),
                "spread_pct": round(100.0 * (max(values) - min(values)), 2),
            })
    return out


def capacity_targets(rows: list[dict[str, str]]) -> list[dict]:
    targets = [0.50, 0.75, 0.90, 0.95, 0.99]
    thresholds = sorted({int(row["threshold"]) for row in rows})
    out = []
    for threshold in thresholds:
        threshold_rows = sorted(
            [row for row in rows if int(row["threshold"]) == threshold],
            key=lambda row: int(row["reviewed_changes"]),
        )
        for target in targets:
            feasible = [row for row in threshold_rows if f(row["blocked_risk_share"]) >= target]
            if feasible:
                chosen = feasible[0]
                out.append({
                    "threshold": threshold,
                    "risk_target_pct": int(target * 100),
                    "minimum_reviewed_changes": chosen["reviewed_changes"],
                    "achieved_blocked_risk_pct": pct(chosen["blocked_risk_share"]),
                })
            else:
                out.append({
                    "threshold": threshold,
                    "risk_target_pct": int(target * 100),
                    "minimum_reviewed_changes": "not reached",
                    "achieved_blocked_risk_pct": "",
                })
    return out


def stage_fault_insights(rows: list[dict[str, str]]) -> list[dict]:
    fault_types = [key for key in rows[0] if key != "stage"]
    out = []
    for fault_type in fault_types:
        ranked = sorted(rows, key=lambda row: f(row[fault_type]), reverse=True)
        out.append({
            "fault_type": fault_type,
            "primary_stage": ranked[0]["stage"],
            "primary_coverage_pct": pct(ranked[0][fault_type]),
            "secondary_stage": ranked[1]["stage"],
            "secondary_coverage_pct": pct(ranked[1][fault_type]),
            "primary_secondary_gap_pct": round(pct(ranked[0][fault_type]) - pct(ranked[1][fault_type]), 2),
        })
    return out


def numerical_uniformity_audit() -> str:
    expected_duplicate_pairs = {
        ("blocked_risk_share_sd", "escaped_risk_share_sd"),
    }
    lines = [
        "# Numerical Uniformity Audit",
        "",
        "This audit checks publication-facing tables for constant numeric columns and exactly duplicated numeric columns. Constant design columns and mathematically coupled complementary metrics are reported separately rather than treated as defects.",
        "",
    ]
    for path in sorted(TABLES.glob("*.csv")):
        rows = []
        with path.open(newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                rows.append(row)
        if not rows:
            continue
        numeric: dict[str, list[float]] = {}
        for key in rows[0]:
            values = []
            ok = True
            for row in rows:
                try:
                    values.append(float(row[key]))
                except (TypeError, ValueError):
                    ok = False
                    break
            if ok:
                numeric[key] = values
        constants = [key for key, values in numeric.items() if len(set(values)) <= 1]
        duplicates = []
        expected_duplicates = []
        keys = list(numeric)
        if len(rows) > 1:
            for index, left in enumerate(keys):
                for right in keys[index + 1:]:
                    if numeric[left] == numeric[right]:
                        if (left, right) in expected_duplicate_pairs or (right, left) in expected_duplicate_pairs:
                            expected_duplicates.append(f"{left}={right}")
                        else:
                            duplicates.append(f"{left}={right}")
        status = "ok"
        notes = []
        if len(rows) == 1 and constants:
            notes.append("single-row summary")
        elif constants:
            notes.append("constant: " + ", ".join(constants))
        if expected_duplicates:
            notes.append("expected coupled metric: " + ", ".join(expected_duplicates))
        if duplicates:
            status = "check"
            notes.append("duplicate: " + ", ".join(duplicates))
        lines.append(f"- {path.name}: {status}" + (f" ({'; '.join(notes)})" if notes else ""))
    lines.append("")
    return "\n".join(lines)


def summary_markdown(summary: dict, recs: list[dict], ablation: list[dict], capacity: list[dict], domain: list[dict], stress: list[dict], stability: list[dict]) -> str:
    balanced = next(row for row in recs if row["profile"] == "balanced")
    risk_averse = next(row for row in recs if row["profile"] == "risk_averse")
    review_limited = next(row for row in recs if row["profile"] == "review_limited")
    top_loss = next(row for row in ablation if row["configuration"] != "full pipeline")
    cap_300 = next(row for row in capacity if row["capacity"] == "300")
    weakest_domain = domain[0]
    weakest_stress = stress[0]
    stable_t5 = [row for row in stability if row["threshold"] == "5"]
    widest_t5 = max(stable_t5, key=lambda row: f(row["spread_pct"]))
    lines = [
        "# Full Evidence Summary",
        "",
        "## Scale",
        "",
        f"- Changes: {summary['changes']}",
        f"- Faulty changes: {summary['faulty_changes']}",
        f"- Safe changes: {summary['safe_changes']}",
        f"- Fault events: {summary['faults']}",
        f"- Total risk weight: {summary['total_risk_weight']}",
        f"- Thresholds: {', '.join(str(t) for t in summary['thresholds'])}",
        "",
        "## Gate Operating Points",
        "",
        f"- Balanced profile: threshold {balanced['threshold']} blocks {balanced['blocked_risk_pct']}% of risk with {balanced['bad_block_rate_pct']}% bad-block rate and {balanced['blocked_changes']} reviewed changes.",
        f"- Risk-averse profile: threshold {risk_averse['threshold']} blocks {risk_averse['blocked_risk_pct']}% of risk with {risk_averse['bad_block_rate_pct']}% bad-block rate.",
        f"- Review-limited profile: threshold {review_limited['threshold']} reviews {review_limited['blocked_changes']} changes and blocks {review_limited['blocked_risk_pct']}% of risk.",
        f"- A 300-change review cap blocks {cap_300['blocked_risk_pct']}% of risk and {cap_300['high_risk_blocked_pct']}% of high-risk evidence.",
        "",
        "## Sensitivity",
        "",
        f"- Largest stage-ablation loss: {top_loss['configuration']} loses {top_loss['risk_loss_pct']}% blocked risk.",
        f"- Weakest domain at threshold 5: {weakest_domain['domain']} with {weakest_domain['blocked_risk_pct']}% blocked risk.",
        f"- Weakest stress profile at threshold 5: {weakest_stress['profile']} with {weakest_stress['blocked_risk_pct']}% blocked risk.",
        f"- Widest threshold-5 stability spread: {widest_t5['dimension']} varies by {widest_t5['spread_pct']} percentage points.",
    ]
    return "\n".join(lines) + "\n"


def main() -> None:
    required = [
        "summary.json",
        "threshold_sweep.csv",
        "stage_ablation.csv",
        "capacity_sensitivity.csv",
        "domain_breakdown.csv",
        "period_breakdown.csv",
        "stress_profiles.csv",
        "cost_scenarios.csv",
        "severity_sensitivity.csv",
        "bootstrap_ci.csv",
        "train_test_calibration.csv",
        "threshold_domain_matrix.csv",
        "threshold_period_matrix.csv",
        "threshold_stress_matrix.csv",
        "capacity_by_threshold.csv",
        "cost_loss_curves.csv",
        "stage_fault_coverage.csv",
        "fault_mix.csv",
        "period_fault_mix.csv",
    ]
    missing = [name for name in required if not (CAMPAIGN / name).exists()]
    if missing:
        raise SystemExit("Missing full campaign outputs. Run scripts/run_full_experiment.py first:\n" + "\n".join(missing))

    summary = json.loads((CAMPAIGN / "summary.json").read_text(encoding="utf-8"))
    threshold_rows = read_rows("threshold_sweep.csv")
    recs = threshold_recommendations(threshold_rows)
    ablation = stage_ablation_core(read_rows("stage_ablation.csv"))
    capacity = capacity_core(read_rows("capacity_sensitivity.csv"))
    domain = group_core(read_rows("domain_breakdown.csv"), "domain")
    period = group_core(read_rows("period_breakdown.csv"), "period")
    stress = stress_core(read_rows("stress_profiles.csv"))
    stability = threshold_stability_summary([
        ("domain", read_rows("threshold_domain_matrix.csv")),
        ("period", read_rows("threshold_period_matrix.csv")),
        ("stress", read_rows("threshold_stress_matrix.csv")),
    ])

    write_rows(TABLES / "threshold_operating_points.csv", threshold_operating_points(threshold_rows))
    write_rows(TABLES / "threshold_recommendations.csv", recs)
    write_rows(TABLES / "operating_point_frontier.csv", operating_frontier(threshold_rows))
    write_rows(TABLES / "stage_ablation_core.csv", ablation)
    write_rows(TABLES / "capacity_sensitivity_core.csv", capacity)
    write_rows(TABLES / "capacity_targets.csv", capacity_targets(read_rows("capacity_by_threshold.csv")))
    write_rows(TABLES / "domain_breakdown_core.csv", domain)
    write_rows(TABLES / "period_breakdown_core.csv", period)
    write_rows(TABLES / "stress_profiles_core.csv", stress)
    write_rows(TABLES / "threshold_stability_summary.csv", stability)
    write_rows(TABLES / "stage_fault_insights.csv", stage_fault_insights(read_rows("stage_fault_coverage.csv")))
    write_rows(TABLES / "cost_scenarios_core.csv", cost_core(read_rows("cost_scenarios.csv")))
    write_rows(TABLES / "severity_sensitivity_core.csv", severity_core(read_rows("severity_sensitivity.csv")))

    for name in [
        "bootstrap_ci.csv",
        "train_test_calibration.csv",
        "threshold_domain_matrix.csv",
        "threshold_period_matrix.csv",
        "threshold_stress_matrix.csv",
        "capacity_by_threshold.csv",
        "cost_loss_curves.csv",
        "stage_fault_coverage.csv",
        "fault_mix.csv",
        "period_fault_mix.csv",
        "change_type_breakdown.csv",
    ]:
        copy_table(name)

    full_summary = {
        **summary,
        "balanced_operating_point": next(row for row in recs if row["profile"] == "balanced"),
        "risk_averse_operating_point": next(row for row in recs if row["profile"] == "risk_averse"),
        "review_limited_operating_point": next(row for row in recs if row["profile"] == "review_limited"),
        "largest_stage_ablation_loss": next(row for row in ablation if row["configuration"] != "full pipeline"),
        "capacity_300": next(row for row in capacity if row["capacity"] == "300"),
        "weakest_domain": domain[0],
        "weakest_period": period[0],
        "weakest_stress_profile": stress[0],
        "widest_threshold5_stability_spread": max([row for row in stability if row["threshold"] == "5"], key=lambda row: f(row["spread_pct"])),
    }
    (RESULTS / "full_evidence_summary.json").write_text(json.dumps(full_summary, indent=2), encoding="utf-8")
    (RESULTS / "full_evidence_summary.md").write_text(
        summary_markdown(summary, recs, ablation, capacity, domain, stress, stability),
        encoding="utf-8",
    )
    (RESULTS / "numerical_uniformity_audit.md").write_text(numerical_uniformity_audit(), encoding="utf-8")


if __name__ == "__main__":
    main()
