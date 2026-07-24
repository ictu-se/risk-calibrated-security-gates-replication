#!/usr/bin/env python3
"""Audit generator coupling and compare aggregation rules for the revision."""

from __future__ import annotations

import csv
import hashlib
import math
from collections import defaultdict
from pathlib import Path
from statistics import mean

import matplotlib.pyplot as plt
import numpy as np
from scipy.stats import pearsonr, spearmanr
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

import ci_gate_benchmark as benchmark


ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "revision_analysis"
TABLES = ROOT / "tables"
FIGURES = ROOT / "figures"
STAGE_FIELDS = [f"score_{benchmark.STAGE_LABELS[stage]}" for stage in benchmark.STAGES]
TRAIN_PERIODS = {"baseline", "policy-burst"}
TEST_PERIODS = {"dependency-burst", "semantic-drift"}
SEEDS = list(range(60))


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        raise ValueError(f"empty output: {path}")
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def quantile(values: list[float], p: float) -> float:
    return float(np.quantile(np.asarray(values, dtype=float), p))


def salted_int(seed: int, *parts: object, modulo: int = 10_000) -> int:
    raw = "|".join([f"seed={seed}", *[str(part) for part in parts]]).encode("utf-8")
    return int(hashlib.sha256(raw).hexdigest()[:12], 16) % modulo


def patch_seed(seed: int) -> None:
    def stable_int(*parts: object, modulo: int = 10_000) -> int:
        return salted_int(seed, *parts, modulo=modulo)

    def stable_float(*parts: object) -> float:
        return stable_int(*parts, modulo=1_000_000) / 1_000_000.0

    benchmark.stable_int = stable_int
    benchmark.stable_float = stable_float


def risk_by_change(faults: list[dict]) -> dict[str, float]:
    values: dict[str, float] = defaultdict(float)
    for fault in faults:
        values[fault["change_id"]] += float(fault["risk_weight"])
    return values


def correlation_rows(changes: list[dict], faults: list[dict], evidence: list[dict]) -> list[dict]:
    scores = {row["change_id"]: float(row["risk_score"]) for row in evidence}
    risks = risk_by_change(faults)
    change_risk = [risks.get(change["change_id"], 0.0) for change in changes]
    change_score = [scores[change["change_id"]] for change in changes]
    event_risk = [float(fault["risk_weight"]) for fault in faults]
    event_score = [scores[fault["change_id"]] for fault in faults]
    severity = [float(fault["severity"]) for fault in faults]
    rows = []
    for level, x, y in [
        ("change_total_risk_vs_gate_score", change_risk, change_score),
        ("event_risk_weight_vs_change_score", event_risk, event_score),
        ("event_severity_vs_change_score", severity, event_score),
    ]:
        pearson = pearsonr(x, y)
        spearman = spearmanr(x, y)
        rows.append({
            "comparison": level,
            "n": len(x),
            "pearson_r": round(float(pearson.statistic), 6),
            "pearson_p": float(pearson.pvalue),
            "spearman_rho": round(float(spearman.statistic), 6),
            "spearman_p": float(spearman.pvalue),
        })
    return rows


def blocked_risk_share(faults: list[dict], blocked_ids: set[str], weights: list[float] | None = None) -> float:
    actual_weights = weights if weights is not None else [float(fault["risk_weight"]) for fault in faults]
    total = sum(actual_weights)
    blocked = sum(weight for fault, weight in zip(faults, actual_weights) if fault["change_id"] in blocked_ids)
    return blocked / total if total else 0.0


def coupling_permutations(changes: list[dict], faults: list[dict], evidence: list[dict], iterations: int = 1000) -> list[dict]:
    rng = np.random.default_rng(2307)
    score_by_id = {row["change_id"]: float(row["risk_score"]) for row in evidence}
    original_blocked = {cid for cid, score in score_by_id.items() if score >= 5}
    original = blocked_risk_share(faults, original_blocked)
    weights = np.asarray([float(fault["risk_weight"]) for fault in faults])
    by_type: dict[str, list[int]] = defaultdict(list)
    for index, fault in enumerate(faults):
        by_type[fault["fault_type"]].append(index)
    by_stratum: dict[tuple[str, str], list[str]] = defaultdict(list)
    for change in changes:
        by_stratum[(change["domain"], change["period"])].append(change["change_id"])

    global_weight_results = []
    within_type_results = []
    stratified_score_results = []
    for _ in range(iterations):
        global_weight_results.append(blocked_risk_share(faults, original_blocked, list(rng.permutation(weights))))
        within = weights.copy()
        for indices in by_type.values():
            within[indices] = rng.permutation(within[indices])
        within_type_results.append(blocked_risk_share(faults, original_blocked, list(within)))

        shuffled_scores = dict(score_by_id)
        for ids in by_stratum.values():
            values = rng.permutation([score_by_id[cid] for cid in ids])
            for cid, value in zip(ids, values):
                shuffled_scores[cid] = float(value)
        shuffled_blocked = {cid for cid, score in shuffled_scores.items() if score >= 5}
        stratified_score_results.append(blocked_risk_share(faults, shuffled_blocked))

    rows = [{
        "condition": "original",
        "iterations": 1,
        "blocked_risk_mean": round(original, 6),
        "blocked_risk_p05": round(original, 6),
        "blocked_risk_p95": round(original, 6),
    }]
    for name, values in [
        ("global_risk_weight_permutation", global_weight_results),
        ("within_fault_family_weight_permutation", within_type_results),
        ("domain_period_stratified_score_permutation", stratified_score_results),
    ]:
        rows.append({
            "condition": name,
            "iterations": len(values),
            "blocked_risk_mean": round(mean(values), 6),
            "blocked_risk_p05": round(quantile(values, 0.05), 6),
            "blocked_risk_p95": round(quantile(values, 0.95), 6),
        })
    return rows


def evaluate_scores(changes: list[dict], faults: list[dict], scores: dict[str, float], threshold: float) -> dict:
    positive = {change["change_id"] for change in changes if int(change["fault_count"]) > 0}
    all_ids = {change["change_id"] for change in changes}
    blocked = {cid for cid, score in scores.items() if score >= threshold}
    tp = len(blocked & positive)
    fp = len(blocked - positive)
    fn = len(positive - blocked)
    tn = len((all_ids - positive) - blocked)
    total_risk = sum(float(fault["risk_weight"]) for fault in faults)
    blocked_risk = sum(float(fault["risk_weight"]) for fault in faults if fault["change_id"] in blocked)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": tp / max(1, tp + fp),
        "false_discovery_rate": fp / max(1, tp + fp),
        "recall": tp / max(1, tp + fn),
        "bad_block_rate": fp / max(1, fp + tn),
        "reviewed_share": (tp + fp) / max(1, len(changes)),
        "blocked_risk_share": blocked_risk / max(1e-12, total_risk),
    }


def select_threshold(changes: list[dict], faults: list[dict], scores: dict[str, float]) -> tuple[float, dict]:
    values = np.asarray(list(scores.values()), dtype=float)
    candidates = sorted(set(float(value) for value in np.quantile(values, np.linspace(0, 1, 101))))
    best: tuple[float, float, dict] | None = None
    for threshold in candidates:
        metrics = evaluate_scores(changes, faults, scores, threshold)
        loss = 0.65 * (1.0 - metrics["blocked_risk_share"]) + 0.35 * metrics["reviewed_share"] + 0.15 * metrics["bad_block_rate"]
        candidate = (loss, threshold, metrics)
        if best is None or candidate[:2] < best[:2]:
            best = candidate
    assert best is not None
    return best[1], best[2]


def aggregator_scores(changes: list[dict], faults: list[dict], evidence: list[dict]) -> dict[str, dict[str, float]]:
    evidence_by_id = {row["change_id"]: row for row in evidence}
    max_fault_severity: dict[str, float] = defaultdict(float)
    for fault in faults:
        cid = fault["change_id"]
        max_fault_severity[cid] = max(max_fault_severity[cid], float(fault["severity"]))
    train_ids = {change["change_id"] for change in changes if change["period"] in TRAIN_PERIODS}
    train_matrix = np.asarray([[float(evidence_by_id[cid][field]) for field in STAGE_FIELDS] for cid in sorted(train_ids)])
    p95 = np.quantile(train_matrix, 0.95, axis=0)
    p95[p95 <= 0] = 1.0
    # Predeclared, non-learned weights proportional to the generator's primary
    # stage-signal magnitudes. Mean normalization preserves the score scale.
    specialist_weights = np.asarray([4.5, 5.2, 5.8, 5.4, 4.8, 4.6, 3.4], dtype=float)
    specialist_weights /= specialist_weights.mean()
    methods: dict[str, dict[str, float]] = defaultdict(dict)
    for change in changes:
        cid = change["change_id"]
        raw = np.asarray([float(evidence_by_id[cid][field]) for field in STAGE_FIELDS])
        normalized = raw / p95
        methods["unweighted_sum"][cid] = float(raw.sum())
        methods["fixed_weighted_sum"][cid] = float((raw * specialist_weights).sum())
        methods["normalized_sum"][cid] = float(normalized.sum())
        methods["max_normalized_stage"][cid] = float(normalized.max())
        methods["alert_count"][cid] = float((raw > 0).sum())
        core = [STAGE_FIELDS.index("score_security"), STAGE_FIELDS.index("score_policy"), STAGE_FIELDS.index("score_dependency")]
        methods["mandatory_core_stage"][cid] = float((normalized[core] >= 1.0).any())
        methods["security_stage_only"][cid] = float(raw[STAGE_FIELDS.index("score_security")])
        methods["change_criticality_only"][cid] = float(change["criticality"])
        # This label-derived rule is an explicit oracle upper bound, not a
        # deployable baseline. It shows what a severity-only gate would obtain
        # if the generator's hidden fault severity were already known.
        methods["fault_severity_oracle"][cid] = max_fault_severity.get(cid, 0.0)

    ordered = [change["change_id"] for change in changes]
    x = np.asarray([[float(evidence_by_id[cid][field]) for field in STAGE_FIELDS] for cid in ordered])
    y = np.asarray([int(change["fault_count"] > 0) for change in changes])
    train_mask = np.asarray([change["period"] in TRAIN_PERIODS for change in changes])
    scaler = StandardScaler().fit(x[train_mask])
    model = LogisticRegression(max_iter=2000, class_weight={0: 1.5, 1: 1.0}, random_state=2307)
    model.fit(scaler.transform(x[train_mask]), y[train_mask])
    probability = model.predict_proba(scaler.transform(x))[:, 1]
    for cid, value in zip(ordered, probability):
        methods["cost_sensitive_logistic"][cid] = float(value)
    return methods


def aggregator_comparison(changes: list[dict], faults: list[dict], evidence: list[dict], seed: int) -> list[dict]:
    train_changes = [change for change in changes if change["period"] in TRAIN_PERIODS]
    test_changes = [change for change in changes if change["period"] in TEST_PERIODS]
    train_ids = {change["change_id"] for change in train_changes}
    test_ids = {change["change_id"] for change in test_changes}
    train_faults = [fault for fault in faults if fault["change_id"] in train_ids]
    test_faults = [fault for fault in faults if fault["change_id"] in test_ids]
    rows = []
    for method, scores in aggregator_scores(changes, faults, evidence).items():
        threshold, train_metrics = select_threshold(train_changes, train_faults, {cid: scores[cid] for cid in train_ids})
        test_metrics = evaluate_scores(test_changes, test_faults, {cid: scores[cid] for cid in test_ids}, threshold)
        rows.append({
            "seed": seed,
            "method": method,
            "selected_threshold": round(threshold, 6),
            **{f"train_{key}": round(value, 6) for key, value in train_metrics.items()},
            **{f"test_{key}": round(value, 6) for key, value in test_metrics.items()},
        })
    return rows


def summarize_aggregators(rows: list[dict]) -> list[dict]:
    grouped: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        grouped[row["method"]].append(row)
    summary = []
    metrics = ["test_precision", "test_false_discovery_rate", "test_recall", "test_bad_block_rate", "test_reviewed_share", "test_blocked_risk_share"]
    for method, items in sorted(grouped.items()):
        row = {"method": method, "replicates": len(items)}
        for metric in metrics:
            values = [float(item[metric]) for item in items]
            row[f"{metric}_mean"] = round(mean(values), 6)
            row[f"{metric}_p05"] = round(quantile(values, 0.05), 6)
            row[f"{metric}_p95"] = round(quantile(values, 0.95), 6)
        summary.append(row)
    return summary


def paired_differences(rows: list[dict], reference: str = "unweighted_sum") -> list[dict]:
    by_seed_method = {(int(row["seed"]), row["method"]): row for row in rows}
    methods = sorted({row["method"] for row in rows if row["method"] != reference})
    out = []
    for method in methods:
        for metric in ["test_blocked_risk_share", "test_precision", "test_reviewed_share"]:
            values = [float(by_seed_method[(seed, method)][metric]) - float(by_seed_method[(seed, reference)][metric]) for seed in SEEDS]
            out.append({
                "method": method,
                "reference": reference,
                "metric": metric,
                "paired_mean_difference": round(mean(values), 6),
                "paired_p05": round(quantile(values, 0.05), 6),
                "paired_p95": round(quantile(values, 0.95), 6),
            })
    return out


def plot_coupling(rows: list[dict]) -> None:
    fig, ax = plt.subplots(figsize=(6.8, 4.4))
    labels = [row["condition"].replace("_", " ") for row in rows]
    means = [100 * row["blocked_risk_mean"] for row in rows]
    lows = [100 * (row["blocked_risk_mean"] - row["blocked_risk_p05"]) for row in rows]
    highs = [100 * (row["blocked_risk_p95"] - row["blocked_risk_mean"]) for row in rows]
    ax.barh(labels, means, xerr=[lows, highs], color="#4C78A8", alpha=0.85, capsize=3)
    ax.set_xlabel("Held-change risk coverage at threshold 5 (%)")
    ax.set_xlim(0, 101)
    ax.grid(axis="x", alpha=0.25)
    fig.tight_layout()
    fig.savefig(FIGURES / "revision_coupling_sensitivity.pdf")
    fig.savefig(FIGURES / "revision_coupling_sensitivity.png", dpi=320)
    plt.close(fig)


def plot_aggregators(rows: list[dict]) -> None:
    fig, ax = plt.subplots(figsize=(7.2, 4.8))
    for row in rows:
        x = 100 * row["test_reviewed_share_mean"]
        y = 100 * row["test_blocked_risk_share_mean"]
        ax.scatter(x, y, s=60, label=row["method"].replace("_", " "))
    ax.set_xlabel("Reviewed changes in held-out periods (%)")
    ax.set_ylabel("Held-change risk coverage in held-out periods (%)")
    ax.set_xlim(0, 101)
    ax.set_ylim(61, 101)
    ax.grid(alpha=0.25)
    ax.legend(loc="lower left", fontsize=6.8, frameon=True, ncol=2)
    fig.tight_layout()
    fig.savefig(FIGURES / "revision_aggregator_frontiers.pdf")
    fig.savefig(FIGURES / "revision_aggregator_frontiers.png", dpi=320)
    plt.close(fig)


def main() -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    FIGURES.mkdir(parents=True, exist_ok=True)
    # Capture the submitted deterministic generator before seed salting is
    # installed for the paired multi-seed comparison.
    deterministic_changes, deterministic_faults = benchmark.generate_changes()
    deterministic_evidence = benchmark.simulate_evidence(deterministic_changes, deterministic_faults)
    all_aggregators = []
    for seed in SEEDS:
        patch_seed(seed)
        changes, faults = benchmark.generate_changes()
        evidence = benchmark.simulate_evidence(changes, faults)
        all_aggregators.extend(aggregator_comparison(changes, faults, evidence, seed))
    correlations = correlation_rows(deterministic_changes, deterministic_faults, deterministic_evidence)
    coupling = coupling_permutations(deterministic_changes, deterministic_faults, deterministic_evidence)
    aggregator_summary = summarize_aggregators(all_aggregators)
    paired = paired_differences(all_aggregators)
    write_csv(TABLES / "revision_risk_evidence_correlation.csv", correlations)
    write_csv(TABLES / "revision_coupling_sensitivity.csv", coupling)
    write_csv(TABLES / "revision_aggregator_comparison.csv", aggregator_summary)
    write_csv(TABLES / "revision_paired_aggregator_differences.csv", paired)
    write_csv(RESULTS / "aggregator_seed_runs.csv", all_aggregators)
    plot_coupling(coupling)
    plot_aggregators(aggregator_summary)
    print(f"wrote {len(all_aggregators)} seeded aggregator evaluations")


if __name__ == "__main__":
    main()
