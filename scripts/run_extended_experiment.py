#!/usr/bin/env python3
from __future__ import annotations

import csv
import hashlib
import json
import math
from collections import Counter, defaultdict
from pathlib import Path
from statistics import mean, pstdev

import ci_gate_benchmark


PAPER = Path(__file__).resolve().parents[1]
OUT = PAPER / "results" / "extended_campaign"
TABLES = PAPER / "tables"

SEEDS = list(range(60))
N_CHANGES = 960
THRESHOLDS = [1, 2, 3, 5, 8, 11, 14, 17, 20, 25]
FOCUS_THRESHOLDS = [3, 5, 8, 11, 14]
FOCUS_PROFILE = "baseline"
STRESS_EXTENSIONS = {
    "compound-drift": {
        "semantic": 0.70,
        "provenance": 0.78,
        "dependency": 0.76,
        "security": 0.82,
        "policy": 0.80,
        "llm": 0.62,
        "semantic_fp": 1.65,
        "policy_fp": 2.20,
        "dependency_fp": 1.95,
        "llm_fp": 1.45,
    },
    "strict-adjudication": {
        "llm": 0.38,
        "semantic": 0.86,
        "policy": 0.82,
        "llm_fp": 0.55,
        "semantic_fp": 1.25,
        "policy_fp": 1.45,
    },
    "high-noise-low-signal": {
        "semantic": 0.74,
        "security": 0.78,
        "policy": 0.76,
        "provenance": 0.80,
        "dependency": 0.80,
        "llm": 0.58,
        "semantic_fp": 2.20,
        "security_fp": 1.70,
        "policy_fp": 2.80,
        "dependency_fp": 2.10,
        "llm_fp": 1.90,
    },
}

def salted_int(seed: int, *parts: object, modulo: int = 10_000) -> int:
    raw = "|".join([f"seed={seed}", *[str(part) for part in parts]]).encode("utf-8")
    return int(hashlib.sha256(raw).hexdigest()[:12], 16) % modulo


def patch_seed(module, seed: int) -> None:
    def stable_int(*parts: object, modulo: int = 10_000) -> int:
        return salted_int(seed, *parts, modulo=modulo)

    def stable_float(*parts: object) -> float:
        return stable_int(*parts, modulo=1_000_000) / 1_000_000.0

    module.stable_int = stable_int
    module.stable_float = stable_float


def write_rows(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def q(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    pos = p * (len(ordered) - 1)
    low = math.floor(pos)
    high = math.ceil(pos)
    if low == high:
        return ordered[low]
    return ordered[low] * (high - pos) + ordered[high] * (pos - low)


def pct(value: float) -> float:
    return round(100.0 * value, 2)


def summarize_metric(rows: list[dict], group_fields: list[str], metrics: list[str]) -> list[dict]:
    grouped: dict[tuple, list[dict]] = defaultdict(list)
    for row in rows:
        grouped[tuple(row[field] for field in group_fields)].append(row)
    out = []
    for key, items in sorted(grouped.items()):
        result = {field: key[index] for index, field in enumerate(group_fields)}
        result["replicates"] = len(items)
        for metric in metrics:
            values = [float(item[metric]) for item in items]
            result[f"{metric}_mean"] = round(mean(values), 4)
            result[f"{metric}_sd"] = round(pstdev(values), 4)
            result[f"{metric}_p05"] = round(q(values, 0.05), 4)
            result[f"{metric}_p95"] = round(q(values, 0.95), 4)
        out.append(result)
    return out


def select_profiles(module) -> list[str]:
    module.STRESS_PROFILES.update(STRESS_EXTENSIONS)
    return list(module.STRESS_PROFILES)


def main() -> None:
    module = ci_gate_benchmark
    profiles = select_profiles(module)
    OUT.mkdir(parents=True, exist_ok=True)

    threshold_rows: list[dict] = []
    ablation_rows: list[dict] = []
    dataset_rows: list[dict] = []
    selection_rows: list[dict] = []

    for seed in SEEDS:
        patch_seed(module, seed)
        changes, faults = module.generate_changes(N_CHANGES)
        dataset_rows.append({
            "seed": seed,
            "changes": len(changes),
            "faulty_changes": sum(1 for change in changes if change["fault_count"] > 0),
            "safe_changes": sum(1 for change in changes if change["fault_count"] == 0),
            "fault_events": len(faults),
            "total_risk_weight": round(sum(fault["risk_weight"] for fault in faults), 2),
        })

        baseline_evidence = module.simulate_evidence(changes, faults, profile=FOCUS_PROFILE)
        for row in module.ablation_rows(changes, faults, baseline_evidence, threshold=5):
            ablation_rows.append({
                "seed": seed,
                "configuration": row["configuration"],
                "blocked_risk_share": row["blocked_risk_share"],
                "risk_loss": row["risk_loss"],
                "change_recall": row["change_recall"],
                "precision": row["precision"],
                "false_discovery_rate": row["false_discovery_rate"],
                "reviewed_share": row["reviewed_share"],
                "tp_changes": row["tp_changes"],
                "fp_changes": row["fp_changes"],
                "fn_changes": row["fn_changes"],
                "tn_changes": row["tn_changes"],
                "localization": row["localization"],
                "mean_runtime": row["mean_runtime"],
            })

        for profile in profiles:
            evidence = baseline_evidence if profile == FOCUS_PROFILE else module.simulate_evidence(changes, faults, profile=profile)
            evals = module.evaluate_thresholds(changes, faults, evidence, THRESHOLDS)
            costs = module.cost_rows(evals)
            for cost in costs:
                selection_rows.append({
                    "seed": seed,
                    "profile": profile,
                    "scenario": cost["scenario"],
                    "selected_threshold": cost["threshold"],
                    "expected_loss": cost["expected_loss"],
                })
            for row in evals:
                threshold_rows.append({
                    "seed": seed,
                    "profile": profile,
                    "threshold": row["threshold"],
                    "blocked_changes": row["blocked_changes"],
                    "precision": row["precision"],
                    "false_discovery_rate": row["false_discovery_rate"],
                    "change_recall": row["change_recall"],
                    "bad_block_rate": row["bad_block_rate"],
                    "specificity": row["specificity"],
                    "reviewed_share": row["reviewed_share"],
                    "blocked_risk_share": row["blocked_risk_share"],
                    "escaped_risk_share": row["escaped_risk_share"],
                    "high_risk_blocked_share": row["high_risk_blocked_share"],
                    "mean_adjudication": row["mean_adjudication"],
                    "mean_runtime": row["mean_runtime"],
                    "localization": row["localization"],
                    "tp_changes": row["tp_changes"],
                    "fp_changes": row["fp_changes"],
                    "fn_changes": row["fn_changes"],
                    "tn_changes": row["tn_changes"],
                })

    threshold_summary = summarize_metric(
        threshold_rows,
        ["profile", "threshold"],
        ["blocked_risk_share", "escaped_risk_share", "bad_block_rate", "specificity", "precision", "false_discovery_rate", "change_recall", "reviewed_share", "blocked_changes", "tp_changes", "fp_changes", "fn_changes", "tn_changes"],
    )
    baseline_threshold_summary = [row for row in threshold_summary if row["profile"] == FOCUS_PROFILE and int(row["threshold"]) in FOCUS_THRESHOLDS]
    stress_t5_summary = [row for row in threshold_summary if int(row["threshold"]) == 5]
    ablation_summary = summarize_metric(
        ablation_rows,
        ["configuration"],
        ["blocked_risk_share", "risk_loss", "change_recall", "precision", "false_discovery_rate", "reviewed_share", "tp_changes", "fp_changes", "fn_changes", "tn_changes", "localization", "mean_runtime"],
    )

    selection_counts = Counter((row["profile"], row["scenario"], row["selected_threshold"]) for row in selection_rows)
    selection_summary = []
    for (profile, scenario, threshold), count in sorted(selection_counts.items()):
        selection_summary.append({
            "profile": profile,
            "scenario": scenario,
            "selected_threshold": threshold,
            "count": count,
            "share": round(count / len(SEEDS), 4),
        })

    dataset_summary = summarize_metric(
        dataset_rows,
        [],
        ["faulty_changes", "safe_changes", "fault_events", "total_risk_weight"],
    )[0]
    dataset_summary["seeds"] = len(SEEDS)
    dataset_summary["profiles"] = len(profiles)
    dataset_summary["threshold_evaluations"] = len(threshold_rows)

    write_rows(OUT / "extended_replicate_thresholds.csv", threshold_rows)
    write_rows(OUT / "extended_dataset_variation.csv", dataset_rows)
    write_rows(OUT / "extended_stage_ablation_replicates.csv", ablation_rows)
    write_rows(OUT / "extended_threshold_selection_replicates.csv", selection_rows)
    write_rows(TABLES / "extended_threshold_summary.csv", threshold_summary)
    write_rows(TABLES / "extended_baseline_threshold_summary.csv", baseline_threshold_summary)
    write_rows(TABLES / "extended_stress_t5_summary.csv", stress_t5_summary)
    write_rows(TABLES / "extended_stage_ablation_summary.csv", ablation_summary)
    write_rows(TABLES / "extended_threshold_selection_frequency.csv", selection_summary)
    write_rows(TABLES / "extended_dataset_variation_summary.csv", [dataset_summary])

    summary = {
        "seeds": len(SEEDS),
        "profiles": profiles,
        "thresholds": THRESHOLDS,
        "threshold_evaluations": len(threshold_rows),
        "dataset_summary": dataset_summary,
        "baseline_threshold5": next(row for row in threshold_summary if row["profile"] == FOCUS_PROFILE and int(row["threshold"]) == 5),
        "worst_threshold5_profile": min(
            [row for row in threshold_summary if int(row["threshold"]) == 5],
            key=lambda row: row["blocked_risk_share_p05"],
        ),
        "largest_ablation_loss": max(
            [row for row in ablation_summary if row["configuration"] != "full pipeline"],
            key=lambda row: row["risk_loss_mean"],
        ),
    }
    (OUT / "extended_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    lines = [
        "# Extended Experiment Summary",
        "",
        f"- Replicates: {len(SEEDS)} seeded campaigns.",
        f"- Stress profiles per replicate: {len(profiles)}.",
        f"- Threshold evaluations: {len(threshold_rows)}.",
        f"- Fault events per campaign: mean {dataset_summary['fault_events_mean']}, p05 {dataset_summary['fault_events_p05']}, p95 {dataset_summary['fault_events_p95']}.",
        f"- Baseline threshold 5: mean blocked risk {pct(summary['baseline_threshold5']['blocked_risk_share_mean'])}%, p05 {pct(summary['baseline_threshold5']['blocked_risk_share_p05'])}%, p95 {pct(summary['baseline_threshold5']['blocked_risk_share_p95'])}%.",
        f"- Worst threshold-5 stress by p05: {summary['worst_threshold5_profile']['profile']} with p05 blocked risk {pct(summary['worst_threshold5_profile']['blocked_risk_share_p05'])}%.",
        f"- Largest replicated ablation loss: {summary['largest_ablation_loss']['configuration']} with mean risk loss {pct(summary['largest_ablation_loss']['risk_loss_mean'])}%.",
        "",
    ]
    (OUT / "extended_summary.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
