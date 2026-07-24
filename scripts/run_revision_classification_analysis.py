#!/usr/bin/env python3
"""Build classification and prevalence-transport evidence for the revision.

This script consumes experiment outputs produced by the existing benchmark
pipeline.  It does not generate additional benchmark changes and it labels
prevalence transport as analytical sensitivity analysis rather than observed
data.
"""

from __future__ import annotations

import csv
import math
from collections import defaultdict
from pathlib import Path
from statistics import mean

import matplotlib.pyplot as plt
import numpy as np


ROOT = Path(__file__).resolve().parents[1]
FULL = ROOT / "results" / "full_campaign" / "threshold_sweep.csv"
SEEDED = ROOT / "results" / "extended_campaign" / "extended_replicate_thresholds.csv"
ABLATION = ROOT / "results" / "full_campaign" / "stage_ablation.csv"
SEEDED_ABLATION = ROOT / "results" / "extended_campaign" / "extended_stage_ablation_replicates.csv"
DEPLOYED_CASES = ROOT / "results" / "deployed_case_study" / "deployed_cases.csv"
DEPLOYED_EVIDENCE = ROOT / "results" / "deployed_case_study" / "deployed_evidence.csv"
TABLES = ROOT / "tables"
FIGURES = ROOT / "figures"
OUT = ROOT / "results" / "revision_analysis"
PREVALENCES = [0.005, 0.01, 0.02, 0.05, 0.10, 0.20, 615 / 960]


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        raise ValueError(f"refusing to write an empty table: {path}")
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def quantile(values: list[float], probability: float) -> float:
    ordered = sorted(values)
    position = probability * (len(ordered) - 1)
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    return ordered[lower] * (upper - position) + ordered[upper] * (position - lower)


def transported_precision(tpr: float, fpr: float, prevalence: float) -> float:
    numerator = tpr * prevalence
    denominator = numerator + fpr * (1.0 - prevalence)
    return numerator / denominator if denominator else 1.0


def expected_counts(tpr: float, fpr: float, prevalence: float, population: int = 1000) -> tuple[float, float, float]:
    true_blocks = population * prevalence * tpr
    false_blocks = population * (1.0 - prevalence) * fpr
    return true_blocks + false_blocks, true_blocks, false_blocks


def confusion_rows() -> list[dict]:
    rows = []
    for raw in read_csv(FULL):
        tp = int(float(raw["tp_changes"]))
        fp = int(float(raw["fp_changes"]))
        fn = int(float(raw["fn_changes"]))
        tn = int(float(raw["tn_changes"]))
        if tp + fn != 615 or fp + tn != 345:
            raise AssertionError(f"invalid confusion totals at threshold {raw['threshold']}")
        blocked = tp + fp
        rows.append({
            "threshold": int(float(raw["threshold"])),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": round(tp / blocked, 6) if blocked else 1.0,
            "false_discovery_rate": round(fp / blocked, 6) if blocked else 0.0,
            "recall": round(tp / (tp + fn), 6),
            "specificity": round(tn / (tn + fp), 6),
            "bad_block_rate": round(fp / (tn + fp), 6),
            "reviewed_changes": blocked,
            "reviewed_share": round(blocked / 960, 6),
            "blocked_risk_share": round(float(raw["blocked_risk_share"]), 6),
        })
    return rows


def prevalence_rows() -> list[dict]:
    grouped: dict[tuple[int, float], list[dict]] = defaultdict(list)
    for raw in read_csv(SEEDED):
        if raw["profile"] != "baseline":
            continue
        threshold = int(float(raw["threshold"]))
        tpr = float(raw["change_recall"])
        fpr = float(raw["bad_block_rate"])
        for prevalence in PREVALENCES:
            blocks, true_blocks, false_blocks = expected_counts(tpr, fpr, prevalence)
            grouped[(threshold, prevalence)].append({
                "precision": transported_precision(tpr, fpr, prevalence),
                "false_discovery_rate": 1.0 - transported_precision(tpr, fpr, prevalence),
                "blocks": blocks,
                "true_blocks": true_blocks,
                "false_blocks": false_blocks,
            })

    rows = []
    for (threshold, prevalence), items in sorted(grouped.items()):
        row = {
            "threshold": threshold,
            "target_prevalence": round(prevalence, 6),
            "replicates": len(items),
        }
        for metric in ["precision", "false_discovery_rate", "blocks", "true_blocks", "false_blocks"]:
            values = [item[metric] for item in items]
            row[f"{metric}_mean"] = round(mean(values), 6)
            row[f"{metric}_p05"] = round(quantile(values, 0.05), 6)
            row[f"{metric}_p95"] = round(quantile(values, 0.95), 6)
        rows.append(row)
    return rows


def prevalence_threshold_rows() -> list[dict]:
    """Re-select thresholds after transporting expected operational rates."""
    profiles = cost_coefficients()
    by_threshold: dict[int, list[dict[str, float]]] = defaultdict(list)
    for raw in read_csv(SEEDED):
        if raw["profile"] != "baseline":
            continue
        by_threshold[int(float(raw["threshold"]))].append({
            "recall": float(raw["change_recall"]),
            "fpr": float(raw["bad_block_rate"]),
            "escaped_risk": float(raw["escaped_risk_share"]),
        })
    outputs = []
    for prevalence in PREVALENCES[:-1]:
        for profile in profiles:
            choices = []
            for threshold, items in by_threshold.items():
                recall = mean(item["recall"] for item in items)
                fpr = mean(item["fpr"] for item in items)
                escaped_risk = mean(item["escaped_risk"] for item in items)
                review_share = recall * prevalence + fpr * (1.0 - prevalence)
                false_block_share = fpr * (1.0 - prevalence)
                loss = (
                    profile["escaped_risk_weight"] * escaped_risk
                    + profile["review_load_weight"] * review_share
                    + profile["bad_block_weight"] * false_block_share
                )
                choices.append((loss, threshold, review_share, false_block_share))
            loss, threshold, review_share, false_block_share = min(choices)
            outputs.append({
                "target_prevalence": prevalence,
                "profile": profile["profile"],
                "selected_threshold": threshold,
                "expected_loss": round(loss, 8),
                "expected_review_share": round(review_share, 8),
                "expected_false_block_share": round(false_block_share, 8),
            })
    return outputs


def validate_ablation() -> list[dict]:
    rows = read_csv(ABLATION)
    names = [row["configuration"] for row in rows]
    if names.count("without adjudication") != 1:
        raise AssertionError(f"expected one adjudication ablation, found {names}")
    if any("llm" in name.lower() for name in names):
        raise AssertionError("internal llm label leaked into ablation output")
    for row in rows:
        tp = int(float(row["tp_changes"]))
        fp = int(float(row["fp_changes"]))
        fn = int(float(row["fn_changes"]))
        tn = int(float(row["tn_changes"]))
        if tp + fn != 615 or fp + tn != 345:
            raise AssertionError(f"invalid ablation confusion totals: {row['configuration']}")
    return rows


def paired_ablation_rows() -> list[dict]:
    raw = read_csv(SEEDED_ABLATION)
    values = {(int(row["seed"]), row["configuration"]): float(row["risk_loss"]) for row in raw}
    configurations = sorted({row["configuration"] for row in raw if row["configuration"] != "full pipeline"})
    comparisons = [("without semantic", "without security"), ("without semantic", "without policy"), ("without security", "without policy")]
    rng = np.random.default_rng(2307)
    output = []
    for left, right in comparisons:
        differences = np.asarray([values[(seed, left)] - values[(seed, right)] for seed in range(60)])
        bootstrap = np.asarray([rng.choice(differences, size=len(differences), replace=True).mean() for _ in range(10000)])
        output.append({
            "left_configuration": left,
            "right_configuration": right,
            "paired_seeds": len(differences),
            "mean_risk_loss_difference": round(float(differences.mean()), 6),
            "bootstrap_ci_low": round(float(np.quantile(bootstrap, 0.025)), 6),
            "bootstrap_ci_high": round(float(np.quantile(bootstrap, 0.975)), 6),
            "left_greater_share": round(float((differences > 0).mean()), 6),
            "ties": int((differences == 0).sum()),
        })
    if set(configurations) != {"without adjudication", "without contract", "without dependency", "without policy", "without provenance", "without security", "without semantic"}:
        raise AssertionError(f"unexpected ablation configurations: {configurations}")
    return output


def deployed_confusion_rows() -> list[dict]:
    cases = {row["change_id"]: row for row in read_csv(DEPLOYED_CASES)}
    evidence = read_csv(DEPLOYED_EVIDENCE)
    if set(cases) != {row["change_id"] for row in evidence}:
        raise AssertionError("deployed case/evidence identifiers do not match")
    output = []
    for threshold in [3, 5, 8, 11, 14, 17, 20, 25]:
        blocked = {row["change_id"] for row in evidence if float(row["risk_score"]) >= threshold}
        positives = {cid for cid, row in cases.items() if row["faulty"].lower() == "true"}
        tp = len(blocked & positives)
        fp = len(blocked - positives)
        fn = len(positives - blocked)
        tn = len((set(cases) - positives) - blocked)
        output.append({
            "threshold": threshold,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": round(tp / max(1, tp + fp), 6),
            "false_discovery_rate": round(fp / max(1, tp + fp), 6),
            "recall": round(tp / max(1, tp + fn), 6),
            "bad_block_rate": round(fp / max(1, fp + tn), 6),
            "reviewed_share": round((tp + fp) / len(cases), 6),
        })
    return output


def cost_coefficients() -> list[dict]:
    return [
        {"profile": "risk-averse", "escaped_risk_weight": 1.00, "review_load_weight": 0.10, "bad_block_weight": 0.10},
        {"profile": "balanced", "escaped_risk_weight": 0.65, "review_load_weight": 0.35, "bad_block_weight": 0.15},
        {"profile": "review-limited", "escaped_risk_weight": 0.32, "review_load_weight": 0.95, "bad_block_weight": 0.12},
        {"profile": "false-block-sensitive", "escaped_risk_weight": 0.45, "review_load_weight": 0.25, "bad_block_weight": 1.20},
    ]


def plot_pr(rows: list[dict]) -> None:
    ordered = sorted(rows, key=lambda row: row["recall"])
    fig, ax = plt.subplots(figsize=(6.4, 4.5))
    ax.plot([row["recall"] for row in ordered], [row["precision"] for row in ordered], marker="o", color="#2F5597")
    for row in ordered:
        ax.annotate(f"t={row['threshold']}", (row["recall"], row["precision"]), xytext=(4, 4), textcoords="offset points", fontsize=8)
    ax.set_xlabel("Change-level recall")
    ax.set_ylabel("Precision")
    ax.axhline(615 / 960, color="#777777", linestyle="--", linewidth=1.2, label="64.06% class prior")
    ax.set_xlim(0.25, 1.01)
    ax.set_ylim(0.60, 1.01)
    ax.grid(alpha=0.25)
    ax.legend(loc="lower left")
    fig.tight_layout()
    fig.savefig(FIGURES / "revision_precision_recall.pdf")
    fig.savefig(FIGURES / "revision_precision_recall.png", dpi=320)
    plt.close(fig)


def plot_prevalence(rows: list[dict]) -> None:
    fig, ax = plt.subplots(figsize=(6.8, 4.6))
    for threshold, color in [(3, "#C44E52"), (5, "#2F5597"), (8, "#55A868")]:
        selected = [row for row in rows if row["threshold"] == threshold]
        x = [100 * row["target_prevalence"] for row in selected]
        y = [100 * row["precision_mean"] for row in selected]
        low = [100 * row["precision_p05"] for row in selected]
        high = [100 * row["precision_p95"] for row in selected]
        ax.plot(x, y, marker="o", label=f"Threshold {threshold}", color=color)
        ax.fill_between(x, low, high, color=color, alpha=0.14)
    ax.set_xscale("log")
    ax.set_xlabel("Target faulty-change prevalence (%)")
    ax.set_ylabel("Transported precision (%)")
    ax.set_ylim(0, 101)
    ax.grid(alpha=0.25)
    ax.legend()
    fig.tight_layout()
    fig.savefig(FIGURES / "revision_prevalence_transport.pdf")
    fig.savefig(FIGURES / "revision_prevalence_transport.png", dpi=320)
    plt.close(fig)


def main() -> None:
    for path in [FULL, SEEDED, ABLATION, SEEDED_ABLATION, DEPLOYED_CASES, DEPLOYED_EVIDENCE]:
        if not path.exists():
            raise FileNotFoundError(f"run the full and extended campaigns first: {path}")
    OUT.mkdir(parents=True, exist_ok=True)
    FIGURES.mkdir(parents=True, exist_ok=True)
    confusion = confusion_rows()
    prevalence = prevalence_rows()
    prevalence_thresholds = prevalence_threshold_rows()
    ablation = validate_ablation()
    paired_ablation = paired_ablation_rows()
    deployed = deployed_confusion_rows()
    write_csv(TABLES / "revision_confusion_by_threshold.csv", confusion)
    write_csv(TABLES / "revision_prevalence_transport.csv", prevalence)
    write_csv(TABLES / "revision_prevalence_threshold_selection.csv", prevalence_thresholds)
    write_csv(TABLES / "revision_ablation_classification.csv", ablation)
    write_csv(TABLES / "revision_paired_ablation_differences.csv", paired_ablation)
    write_csv(TABLES / "revision_case_study_classification.csv", deployed)
    write_csv(TABLES / "revision_cost_coefficients.csv", cost_coefficients())
    write_csv(OUT / "confusion_by_threshold.csv", confusion)
    write_csv(OUT / "prevalence_transport.csv", prevalence)
    write_csv(OUT / "prevalence_threshold_selection.csv", prevalence_thresholds)
    plot_pr(confusion)
    plot_prevalence(prevalence)
    print(f"wrote {len(confusion)} threshold rows and {len(prevalence)} prevalence rows")


if __name__ == "__main__":
    main()
