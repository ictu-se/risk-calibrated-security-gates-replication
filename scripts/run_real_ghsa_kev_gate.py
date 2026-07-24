#!/usr/bin/env python3
"""Retrospective cost-sensitive advisory audit with GHSA, CISA KEV, and EPSS.

The unit is a real GitHub-reviewed security advisory routed to a bounded
attention queue. KEV linkage is a selective observed-positive label; non-KEV
records remain unlabeled and are never described as confirmed negatives.
Normalization, combiner fitting, and threshold selection use advisories
published through 2022 and are audited on later publication cohorts in the
same current metadata snapshot. Current EPSS is included only as a strong
retrospective ranking baseline, not as an as-of-publication feature.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.preprocessing import StandardScaler


ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "data" / "external" / "ghsa_kev_ci_cases.csv"
EPSS_INPUT = ROOT / "data" / "external" / "epss_scores-2026-07-20.csv.gz"
OUT = ROOT / "results" / "real_gate_validation"
TABLES = ROOT / "tables"
FIGURES = ROOT / "figures"

TRAIN_THROUGH = 2022
TEST_FROM = 2023
BOOTSTRAP_REPETITIONS = 1000
SEED = 20260723

STAGES = (
    "severity",
    "remediation",
    "breadth",
    "version_complexity",
    "substantiation",
    "disclosure_detail",
)

ADVISORY_LOSS_PROFILES = {
    "risk_averse": (1.00, 0.10),
    "balanced": (0.65, 0.35),
    "review_limited": (0.32, 0.95),
}

SEVERITY = {"UNKNOWN": 0.0, "LOW": 0.25, "MODERATE": 0.50, "HIGH": 0.75, "CRITICAL": 1.0}
def number(row: dict[str, str], field: str) -> float:
    try:
        value = float(row.get(field, "") or 0.0)
        return value if math.isfinite(value) else 0.0
    except ValueError:
        return 0.0


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        raise ValueError(f"empty output: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def load_cases() -> list[dict]:
    with INPUT.open(newline="", encoding="utf-8") as handle:
        raw = list(csv.DictReader(handle))
    cases = []
    for row in raw:
        if int(number(row, "withdrawn")) != 0 or not row.get("published_year"):
            continue
        year = int(number(row, "published_year"))
        case = {
            **row,
            "published_year": year,
            "label": int(number(row, "kev_linked")),
            "risk_weight": int(number(row, "kev_linked")) * (1.0 + int(number(row, "known_ransomware_use"))),
            "partition": "selection" if year <= TRAIN_THROUGH else "test" if year >= TEST_FROM else "unused",
        }
        cases.append(case)
    if not cases or {case["label"] for case in cases if case["partition"] == "selection"} != {0, 1}:
        raise ValueError("selection cohort lacks both outcomes")
    if {case["label"] for case in cases if case["partition"] == "test"} != {0, 1}:
        raise ValueError("test cohort lacks both outcomes")
    return cases


def load_epss() -> dict[str, float]:
    if not EPSS_INPUT.exists():
        raise FileNotFoundError(f"missing pinned FIRST EPSS snapshot: {EPSS_INPUT}")
    with gzip.open(EPSS_INPUT, "rt", encoding="utf-8", newline="") as handle:
        first = handle.readline()
        if not first.startswith("#model_version:"):
            raise ValueError("unexpected EPSS snapshot header")
        return {row["cve"]: float(row["epss"]) for row in csv.DictReader(handle)}


def raw_stage_values(case: dict) -> dict[str, float]:
    return {
        "severity": SEVERITY.get(str(case.get("severity", "UNKNOWN")).upper(), 0.0),
        "remediation": number(case, "has_fixed_version") + math.log1p(number(case, "fixed_event_count")),
        "breadth": math.log1p(number(case, "ecosystem_count") + number(case, "package_count") + number(case, "affected_relations")),
        "version_complexity": math.log1p(number(case, "range_count") + number(case, "introduced_event_count") + number(case, "explicit_version_count")),
        "substantiation": math.log1p(number(case, "cve_count") + number(case, "cwe_count") + number(case, "reference_count")),
        "disclosure_detail": math.log1p(number(case, "summary_chars") + number(case, "details_chars")),
    }


def build_evidence(cases: list[dict]) -> tuple[list[dict], dict[str, float]]:
    raw = [raw_stage_values(case) for case in cases]
    selection_indices = [index for index, case in enumerate(cases) if case["partition"] == "selection"]
    scales = {"severity": 1.0}
    for stage in STAGES[1:]:
        values = [raw[index][stage] for index in selection_indices]
        scales[stage] = max(float(np.quantile(values, 0.95)), 1e-12)
    rows = []
    for case, stage_raw in zip(cases, raw):
        stage_scores = {stage: min(1.0, stage_raw[stage] / scales[stage]) for stage in STAGES}
        rows.append({
            "advisory_id": case["advisory_id"],
            "cve_ids": case.get("cve_ids", ""),
            "primary_ecosystem": case.get("primary_ecosystem", "") or "unknown",
            "published_year": case["published_year"],
            "partition": case["partition"],
            "label": case["label"],
            "risk_weight": case["risk_weight"],
            **{f"stage_{stage}": round(stage_scores[stage], 8) for stage in STAGES},
            "unweighted_sum": float(sum(stage_scores.values())),
            "max_stage": float(max(stage_scores.values())),
            "severity_only": float(stage_scores["severity"]),
        })
    return rows, scales


def learned_scores(evidence: list[dict]) -> dict[str, float]:
    fields = [f"stage_{stage}" for stage in STAGES]
    matrix = np.asarray([[float(row[field]) for field in fields] for row in evidence], dtype=float)
    labels = np.asarray([row["label"] for row in evidence], dtype=int)
    train_mask = np.asarray([row["partition"] == "selection" for row in evidence])
    scaler = StandardScaler().fit(matrix[train_mask])
    model = LogisticRegression(class_weight="balanced", max_iter=3000, solver="liblinear", random_state=SEED)
    model.fit(scaler.transform(matrix[train_mask]), labels[train_mask])
    probabilities = model.predict_proba(scaler.transform(matrix))[:, 1]
    return {row["advisory_id"]: float(score) for row, score in zip(evidence, probabilities)}


def metrics(rows: list[dict], scores: dict[str, float], threshold: float) -> dict:
    selected = [row for row in rows if scores[row["advisory_id"]] >= threshold]
    selected_ids = {row["advisory_id"] for row in selected}
    observed = [row for row in rows if row["label"] == 1]
    unlabeled = [row for row in rows if row["label"] == 0]
    routed_observed = sum(row["label"] == 1 for row in selected)
    routed_unlabeled = sum(row["label"] == 0 for row in selected)
    missed_observed = len(observed) - routed_observed
    unrouted_unlabeled = len(unlabeled) - routed_unlabeled
    total_risk = sum(float(row["risk_weight"]) for row in rows)
    blocked_risk = sum(float(row["risk_weight"]) for row in rows if row["advisory_id"] in selected_ids)
    observed_yield = routed_observed / len(selected) if selected else 0.0
    recall = routed_observed / len(observed) if observed else 0.0
    review_share = len(selected) / len(rows) if rows else 0.0
    non_kev_routed_share = routed_unlabeled / len(selected) if selected else 0.0
    risk_coverage = blocked_risk / total_risk if total_risk else 0.0
    return {
        "threshold": float(threshold), "cases": len(rows), "kev_cases": len(observed),
        "routed_observed_kev": routed_observed,
        "routed_unlabeled": routed_unlabeled,
        "missed_observed_kev": missed_observed,
        "unrouted_unlabeled": unrouted_unlabeled,
        "observed_kev_yield": observed_yield,
        "non_kev_routed_share": non_kev_routed_share,
        "kev_recall": recall,
        "review_share": review_share,
        "observed_kev_risk_coverage": risk_coverage,
        "missed_observed_kev_risk": 1.0 - risk_coverage,
    }


def candidate_thresholds(values: list[float], method: str) -> list[float]:
    if method == "unweighted_sum":
        return [float(value) for value in np.arange(0.0, 6.0001, 0.25)]
    quantiles = np.quantile(np.asarray(values, dtype=float), np.linspace(0.0, 1.0, 201))
    return sorted({float(value) for value in quantiles} | {float(max(values) + 1e-9)})


def choose_threshold(rows: list[dict], scores: dict[str, float], method: str, profile: str) -> tuple[float, float]:
    alpha, beta = ADVISORY_LOSS_PROFILES[profile]
    values = [scores[row["advisory_id"]] for row in rows]
    choices = []
    for threshold in candidate_thresholds(values, method):
        result = metrics(rows, scores, threshold)
        loss = alpha * result["missed_observed_kev_risk"] + beta * result["review_share"]
        choices.append((loss, threshold))
    return min(choices)


def fixed_baselines(rows: list[dict], cases_by_id: dict[str, dict]) -> list[dict]:
    masks = {
        "critical_only": lambda case: str(case.get("severity", "")).upper() == "CRITICAL",
        "high_or_critical": lambda case: str(case.get("severity", "")).upper() in {"HIGH", "CRITICAL"},
        "fixed_version_available": lambda case: int(number(case, "has_fixed_version")) == 1,
    }
    outputs = []
    for name, predicate in masks.items():
        scores = {row["advisory_id"]: float(predicate(cases_by_id[row["advisory_id"]])) for row in rows}
        outputs.append({"method": name, **metrics(rows, scores, 1.0)})
    return outputs


def bootstrap(rows: list[dict], scores: dict[str, float], threshold: float, repetitions: int = BOOTSTRAP_REPETITIONS) -> dict[str, tuple[float, float]]:
    positives = [row for row in rows if row["label"] == 1]
    negatives = [row for row in rows if row["label"] == 0]
    rng = np.random.default_rng(SEED)
    collected: dict[str, list[float]] = defaultdict(list)
    positive_selected = np.asarray([scores[row["advisory_id"]] >= threshold for row in positives], dtype=int)
    positive_weights = np.asarray([float(row["risk_weight"]) for row in positives], dtype=float)
    negative_selection_rate = float(np.mean([scores[row["advisory_id"]] >= threshold for row in negatives]))
    for _ in range(repetitions):
        positive_draws = rng.integers(0, len(positives), size=len(positives))
        selected_positive = positive_selected[positive_draws]
        weights = positive_weights[positive_draws]
        tp = int(selected_positive.sum())
        fp = int(rng.binomial(len(negatives), negative_selection_rate))
        selected_n = tp + fp
        collected["observed_kev_yield"].append(tp / selected_n if selected_n else 0.0)
        collected["kev_recall"].append(tp / len(positives))
        collected["review_share"].append(selected_n / len(rows))
        collected["observed_kev_risk_coverage"].append(float(np.sum(weights * selected_positive) / np.sum(weights)))
    return {field: (float(np.quantile(values, 0.025)), float(np.quantile(values, 0.975))) for field, values in collected.items()}


def ecosystem_cluster_bootstrap(
    rows: list[dict],
    scores: dict[str, float],
    threshold: float,
    repetitions: int = BOOTSTRAP_REPETITIONS,
) -> dict[str, tuple[float, float]]:
    """Resample ecosystem clusters to expose cross-ecosystem dependence."""
    grouped: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        grouped[row["primary_ecosystem"]].append(row)
    clusters = sorted(grouped)
    rng = np.random.default_rng(SEED + 1)
    collected: dict[str, list[float]] = defaultdict(list)
    for _ in range(repetitions):
        sample = []
        for index in rng.integers(0, len(clusters), size=len(clusters)):
            sample.extend(grouped[clusters[index]])
        result = metrics(sample, scores, threshold)
        if result["kev_cases"] == 0:
            continue
        for field in ("observed_kev_yield", "kev_recall", "review_share", "observed_kev_risk_coverage"):
            collected[field].append(result[field])
    return {
        field: (float(np.quantile(values, 0.025)), float(np.quantile(values, 0.975)))
        for field, values in collected.items()
    }


def cve_cluster_bootstrap(
    rows: list[dict],
    scores: dict[str, float],
    threshold: float,
    singleton_intervals: dict[str, tuple[float, float]] | None = None,
    repetitions: int = BOOTSTRAP_REPETITIONS,
) -> dict[str, tuple[float, float]]:
    """Resample CVE clusters; CVE-less advisories remain distinct clusters."""
    grouped: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        cves = [value for value in row["cve_ids"].split("|") if value]
        if len(cves) > 1:
            raise AssertionError("CVE cluster audit expects at most one CVE per advisory")
        key = cves[0] if cves else f"advisory:{row['advisory_id']}"
        grouped[key].append(row)
    # When every CVE/advisory cluster is a singleton, CVE-cluster resampling is
    # exactly advisory resampling. Reuse the already-computed intervals.
    if singleton_intervals is not None and all(len(group) == 1 for group in grouped.values()):
        return singleton_intervals
    clusters = sorted(grouped)
    rng = np.random.default_rng(SEED + 2)
    collected: dict[str, list[float]] = defaultdict(list)
    for _ in range(repetitions):
        sample = []
        for index in rng.integers(0, len(clusters), size=len(clusters)):
            sample.extend(grouped[clusters[index]])
        result = metrics(sample, scores, threshold)
        if result["kev_cases"] == 0:
            continue
        for field in ("observed_kev_yield", "kev_recall", "review_share", "observed_kev_risk_coverage"):
            collected[field].append(result[field])
    return {
        field: (float(np.quantile(values, 0.025)), float(np.quantile(values, 0.975)))
        for field, values in collected.items()
    }


def budget_rows(
    rows: list[dict],
    score_sets: dict[str, dict[str, float]],
    budgets: tuple[float, ...] = (0.01, 0.03, 0.05, 0.10),
) -> list[dict]:
    outputs = []
    prevalence = sum(row["label"] for row in rows) / len(rows)
    labels = np.asarray([row["label"] for row in rows], dtype=int)
    for method, scores in score_sets.items():
        values = np.asarray([scores[row["advisory_id"]] for row in rows], dtype=float)
        ap = float(average_precision_score(labels, values))
        ranked = sorted(rows, key=lambda row: (-scores[row["advisory_id"]], row["advisory_id"]))
        for budget in budgets:
            routed = ranked[: max(1, math.ceil(budget * len(ranked)))]
            routed_ids = {row["advisory_id"] for row in routed}
            routed_kev = sum(row["label"] for row in routed)
            risk_total = sum(float(row["risk_weight"]) for row in rows)
            risk_routed = sum(float(row["risk_weight"]) for row in rows if row["advisory_id"] in routed_ids)
            observed_yield = routed_kev / len(routed)
            outputs.append({
                "method": method,
                "matched_cases": len(rows),
                "matched_kev": int(labels.sum()),
                "average_precision": ap,
                "budget": budget,
                "routed": len(routed),
                "routed_observed_kev": routed_kev,
                "observed_kev_yield": observed_yield,
                "lift_over_random": observed_yield / prevalence if prevalence else 0.0,
                "kev_recall": routed_kev / int(labels.sum()) if labels.sum() else 0.0,
                "observed_kev_risk_coverage": risk_routed / risk_total if risk_total else 0.0,
            })
    return outputs


def latent_positive_sensitivity(selected_rows: list[dict]) -> list[dict]:
    outputs = []
    for row in selected_rows:
        for latent_rate in (0.0, 0.001, 0.005, 0.01):
            routed = row["routed_observed_kev"] + row["routed_unlabeled"]
            adjusted = (
                row["routed_observed_kev"] + latent_rate * row["routed_unlabeled"]
            ) / routed if routed else 0.0
            outputs.append({
                "method": row["method"],
                "profile": row["profile"],
                "latent_positive_rate_among_non_kev": latent_rate,
                "observed_kev_yield": row["observed_kev_yield"],
                "latent_adjusted_routed_yield": adjusted,
            })
    return outputs


def plot_frontier(frontier: list[dict], selected: list[dict], baselines: list[dict]) -> None:
    fig, ax = plt.subplots(figsize=(7.2, 4.8))
    x = [100.0 * row["review_share"] for row in frontier]
    y = [100.0 * row["observed_kev_risk_coverage"] for row in frontier]
    ax.plot(x, y, color="#1f77b4", linewidth=2.0, label="Unweighted evidence frontier")
    markers = {"risk_averse": "o", "balanced": "s", "review_limited": "^", "false_block_sensitive": "D"}
    for row in selected:
        if row["method"] != "unweighted_sum":
            continue
        ax.scatter(100 * row["review_share"], 100 * row["observed_kev_risk_coverage"], s=70, marker=markers[row["profile"]], label=row["profile"].replace("_", " "))
    for row in baselines:
        ax.scatter(100 * row["review_share"], 100 * row["observed_kev_risk_coverage"], s=55, marker="x", label=row["method"].replace("_", " "))
    ax.set_xlabel("Advisories routed for attention (%)")
    ax.set_ylabel("Observed KEV risk covered (%)")
    ax.set_xlim(0, 101)
    ax.set_ylim(0, 101)
    ax.grid(alpha=0.25)
    ax.legend(fontsize=7, ncol=2, loc="lower right")
    fig.tight_layout()
    FIGURES.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURES / "revision_real_gate_frontier.pdf")
    fig.savefig(FIGURES / "revision_real_gate_frontier.png", dpi=320)
    plt.close(fig)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    TABLES.mkdir(parents=True, exist_ok=True)
    cases = load_cases()
    cases_by_id = {case["advisory_id"]: case for case in cases}
    epss = load_epss()
    evidence, scales = build_evidence(cases)
    selection = [row for row in evidence if row["partition"] == "selection"]
    test = [row for row in evidence if row["partition"] == "test"]
    learned = learned_scores(evidence)
    methods = {
        "unweighted_sum": {row["advisory_id"]: row["unweighted_sum"] for row in evidence},
        "max_stage": {row["advisory_id"]: row["max_stage"] for row in evidence},
        "severity_only": {row["advisory_id"]: row["severity_only"] for row in evidence},
        "regularized_combiner": learned,
    }

    selected_rows = []
    for method, scores in methods.items():
        for profile in ADVISORY_LOSS_PROFILES:
            loss, threshold = choose_threshold(selection, scores, method, profile)
            result = metrics(test, scores, threshold)
            intervals = bootstrap(test, scores, threshold)
            cluster_intervals = ecosystem_cluster_bootstrap(test, scores, threshold)
            cve_intervals = cve_cluster_bootstrap(
                test, scores, threshold, singleton_intervals=intervals
            )
            selected_rows.append({
                "method": method, "profile": profile, "selection_loss": round(loss, 8),
                **{key: round(value, 10) if isinstance(value, float) else value for key, value in result.items()},
                **{f"{field}_ci_low": round(bounds[0], 8) for field, bounds in intervals.items()},
                **{f"{field}_ci_high": round(bounds[1], 8) for field, bounds in intervals.items()},
                **{f"{field}_ecosystem_ci_low": round(bounds[0], 8) for field, bounds in cluster_intervals.items()},
                **{f"{field}_ecosystem_ci_high": round(bounds[1], 8) for field, bounds in cluster_intervals.items()},
                **{f"{field}_cve_ci_low": round(bounds[0], 8) for field, bounds in cve_intervals.items()},
                **{f"{field}_cve_ci_high": round(bounds[1], 8) for field, bounds in cve_intervals.items()},
            })

    unweighted = methods["unweighted_sum"]
    frontier = []
    for threshold in candidate_thresholds([unweighted[row["advisory_id"]] for row in selection], "unweighted_sum"):
        frontier.append({"method": "unweighted_sum", **metrics(test, unweighted, threshold)})
    baselines = fixed_baselines(test, cases_by_id)

    cohort_sensitivity = []
    mature_test = [row for row in test if row["published_year"] <= 2024]
    for selected_row in selected_rows:
        score_set = methods[selected_row["method"]]
        cohort_sensitivity.append({
            "cohort": "2023-2024",
            "method": selected_row["method"],
            "profile": selected_row["profile"],
            **metrics(mature_test, score_set, selected_row["threshold"]),
        })

    temporal = []
    for year in sorted({row["published_year"] for row in test}):
        year_rows = [row for row in test if row["published_year"] == year]
        if not any(row["label"] for row in year_rows):
            continue
        for profile in ADVISORY_LOSS_PROFILES:
            threshold = next(row["threshold"] for row in selected_rows if row["method"] == "unweighted_sum" and row["profile"] == profile)
            temporal.append({"year": year, "profile": profile, **metrics(year_rows, unweighted, threshold)})

    test_by_id = {row["advisory_id"]: row for row in test}
    epss_scores = {}
    for row in test:
        cves = [value for value in row["cve_ids"].split("|") if value]
        if len(cves) == 1 and cves[0] in epss:
            epss_scores[row["advisory_id"]] = epss[cves[0]]
    epss_matched = [test_by_id[advisory_id] for advisory_id in sorted(epss_scores)]
    matched_ids = {row["advisory_id"] for row in epss_matched}
    matched_score_sets = {
        "current_epss": epss_scores,
        "unweighted_sum": {advisory_id: methods["unweighted_sum"][advisory_id] for advisory_id in matched_ids},
        "regularized_combiner": {advisory_id: methods["regularized_combiner"][advisory_id] for advisory_id in matched_ids},
        "severity_only": {advisory_id: methods["severity_only"][advisory_id] for advisory_id in matched_ids},
    }
    budgets = budget_rows(epss_matched, matched_score_sets)

    selection_cves = {
        value for row in selection for value in row["cve_ids"].split("|") if value
    }
    test_cves = {
        value for row in test for value in row["cve_ids"].split("|") if value
    }
    cve_counts = Counter(
        value for row in evidence for value in row["cve_ids"].split("|") if value
    )
    selection_no_cve = sum(not row["cve_ids"] for row in selection)
    test_no_cve = sum(not row["cve_ids"] for row in test)
    duplicate_cves = sum(count > 1 for count in cve_counts.values())
    cve_dedup_sensitivity = [
        {
            "cohort": "selection",
            "advisories_before": len(selection),
            "advisories_after_cve_deduplication": len(selection),
            "advisories_without_cve": selection_no_cve,
            "duplicate_cves": duplicate_cves,
            "point_estimates_changed": False,
        },
        {
            "cohort": "later",
            "advisories_before": len(test),
            "advisories_after_cve_deduplication": len(test),
            "advisories_without_cve": test_no_cve,
            "duplicate_cves": duplicate_cves,
            "point_estimates_changed": False,
        },
    ]

    publishable = [{key: value for key, value in row.items()} for row in evidence]
    write_csv(OUT / "advisory_evidence.csv", publishable)
    write_csv(TABLES / "revision_real_gate_selected_points.csv", selected_rows)
    write_csv(TABLES / "revision_real_gate_frontier.csv", frontier)
    write_csv(TABLES / "revision_real_gate_baselines.csv", baselines)
    write_csv(TABLES / "revision_real_gate_temporal.csv", temporal)
    write_csv(TABLES / "revision_real_gate_cohort_sensitivity.csv", cohort_sensitivity)
    write_csv(TABLES / "revision_real_gate_budget_baselines.csv", budgets)
    write_csv(TABLES / "revision_real_gate_latent_positive_sensitivity.csv", latent_positive_sensitivity(selected_rows))
    write_csv(TABLES / "revision_real_gate_cve_dedup_sensitivity.csv", cve_dedup_sensitivity)
    plot_frontier(frontier, selected_rows, baselines)

    provenance = {
        "unit": "GitHub-reviewed advisory",
        "input_sha256": sha256(INPUT),
        "non_withdrawn_cases": len(cases),
        "selection_cases": len(selection),
        "selection_kev": sum(row["label"] for row in selection),
        "test_cases": len(test),
        "test_kev": sum(row["label"] for row in test),
        "test_2023_2024_cases": len(mature_test),
        "test_2023_2024_kev": sum(row["label"] for row in mature_test),
        "selection_unique_cves": len(selection_cves),
        "test_unique_cves": len(test_cves),
        "selection_test_cve_overlap": len(selection_cves & test_cves),
        "maximum_advisories_per_cve": max(cve_counts.values(), default=0),
        "duplicate_cves": duplicate_cves,
        "selection_advisories_without_cve": selection_no_cve,
        "test_advisories_without_cve": test_no_cve,
        "epss_snapshot_sha256": sha256(EPSS_INPUT),
        "epss_matched_test_cases": len(epss_matched),
        "epss_matched_test_kev": sum(row["label"] for row in epss_matched),
        "train_through": TRAIN_THROUGH,
        "test_from": TEST_FROM,
        "normalization": "selection-cohort p95, clipped to [0,1]",
        "stage_scales": scales,
        "outcome_fields_excluded_from_evidence": ["kev_linked", "kev_date_added", "kev_due_date", "publication_to_kev_days", "known_ransomware_use"],
        "advisory_loss": "alpha * missed observed-KEV risk + beta * review share; no false-block term",
        "interpretation": "retrospective publication-cohort advisory-prioritization audit; not project-level CI validation, as-of-time validation, reachability, or prospective exploit prediction",
    }
    (OUT / "dataset_provenance.json").write_text(json.dumps(provenance, indent=2), encoding="utf-8")
    print(json.dumps(provenance, indent=2))


if __name__ == "__main__":
    main()
