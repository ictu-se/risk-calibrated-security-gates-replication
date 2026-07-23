#!/usr/bin/env python3
"""External cost-sensitive gate validation with GHSA advisories and CISA KEV.

The unit is a real GitHub-reviewed security advisory routed to a bounded CI
attention queue.  Evidence uses advisory fields only; KEV linkage and known
ransomware use are outcomes and never enter a gate score.  Thresholds and
normalization are selected on advisories published through 2022 and evaluated
on advisories published from 2023 onward.
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
from collections import defaultdict
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler


ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "data" / "external" / "ghsa_kev_ci_cases.csv"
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

LOSS_PROFILES = {
    "risk_averse": (1.00, 0.10, 0.10),
    "balanced": (0.65, 0.35, 0.15),
    "review_limited": (0.32, 0.95, 0.12),
    "false_block_sensitive": (0.45, 0.25, 1.20),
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
    positives = [row for row in rows if row["label"] == 1]
    negatives = [row for row in rows if row["label"] == 0]
    tp = sum(row["label"] == 1 for row in selected)
    fp = sum(row["label"] == 0 for row in selected)
    fn = len(positives) - tp
    tn = len(negatives) - fp
    total_risk = sum(float(row["risk_weight"]) for row in rows)
    blocked_risk = sum(float(row["risk_weight"]) for row in rows if row["advisory_id"] in selected_ids)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / len(positives) if positives else 0.0
    review_share = (tp + fp) / len(rows) if rows else 0.0
    bad_block = fp / len(negatives) if negatives else 0.0
    blocked_risk_share = blocked_risk / total_risk if total_risk else 0.0
    return {
        "threshold": float(threshold), "cases": len(rows), "kev_cases": len(positives),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision,
        "false_discovery_rate": 1.0 - precision if tp + fp else 0.0,
        "recall": recall, "bad_block_rate": bad_block, "review_share": review_share,
        "blocked_risk_share": blocked_risk_share, "escaped_risk_share": 1.0 - blocked_risk_share,
    }


def candidate_thresholds(values: list[float], method: str) -> list[float]:
    if method == "unweighted_sum":
        return [float(value) for value in np.arange(0.0, 6.0001, 0.25)]
    quantiles = np.quantile(np.asarray(values, dtype=float), np.linspace(0.0, 1.0, 201))
    return sorted({float(value) for value in quantiles} | {float(max(values) + 1e-9)})


def choose_threshold(rows: list[dict], scores: dict[str, float], method: str, profile: str) -> tuple[float, float]:
    alpha, beta, gamma = LOSS_PROFILES[profile]
    values = [scores[row["advisory_id"]] for row in rows]
    choices = []
    for threshold in candidate_thresholds(values, method):
        result = metrics(rows, scores, threshold)
        loss = alpha * result["escaped_risk_share"] + beta * result["review_share"] + gamma * result["bad_block_rate"]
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
        collected["precision"].append(tp / selected_n if selected_n else 0.0)
        collected["recall"].append(tp / len(positives))
        collected["review_share"].append(selected_n / len(rows))
        collected["blocked_risk_share"].append(float(np.sum(weights * selected_positive) / np.sum(weights)))
    return {field: (float(np.quantile(values, 0.025)), float(np.quantile(values, 0.975))) for field, values in collected.items()}


def plot_frontier(frontier: list[dict], selected: list[dict], baselines: list[dict]) -> None:
    fig, ax = plt.subplots(figsize=(7.2, 4.8))
    x = [100.0 * row["review_share"] for row in frontier]
    y = [100.0 * row["blocked_risk_share"] for row in frontier]
    ax.plot(x, y, color="#1f77b4", linewidth=2.0, label="Unweighted evidence frontier")
    markers = {"risk_averse": "o", "balanced": "s", "review_limited": "^", "false_block_sensitive": "D"}
    for row in selected:
        if row["method"] != "unweighted_sum":
            continue
        ax.scatter(100 * row["review_share"], 100 * row["blocked_risk_share"], s=70, marker=markers[row["profile"]], label=row["profile"].replace("_", " "))
    for row in baselines:
        ax.scatter(100 * row["review_share"], 100 * row["blocked_risk_share"], s=55, marker="x", label=row["method"].replace("_", " "))
    ax.set_xlabel("Advisories routed to CI attention (%)")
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
        for profile in LOSS_PROFILES:
            loss, threshold = choose_threshold(selection, scores, method, profile)
            result = metrics(test, scores, threshold)
            intervals = bootstrap(test, scores, threshold)
            selected_rows.append({
                "method": method, "profile": profile, "selection_loss": round(loss, 8),
                **{key: round(value, 10) if isinstance(value, float) else value for key, value in result.items()},
                **{f"{field}_ci_low": round(bounds[0], 8) for field, bounds in intervals.items()},
                **{f"{field}_ci_high": round(bounds[1], 8) for field, bounds in intervals.items()},
            })

    unweighted = methods["unweighted_sum"]
    frontier = []
    for threshold in candidate_thresholds([unweighted[row["advisory_id"]] for row in selection], "unweighted_sum"):
        frontier.append({"method": "unweighted_sum", **metrics(test, unweighted, threshold)})
    baselines = fixed_baselines(test, cases_by_id)

    temporal = []
    for year in sorted({row["published_year"] for row in test}):
        year_rows = [row for row in test if row["published_year"] == year]
        if not any(row["label"] for row in year_rows):
            continue
        for profile in LOSS_PROFILES:
            threshold = next(row["threshold"] for row in selected_rows if row["method"] == "unweighted_sum" and row["profile"] == profile)
            temporal.append({"year": year, "profile": profile, **metrics(year_rows, unweighted, threshold)})

    publishable = [{key: value for key, value in row.items()} for row in evidence]
    write_csv(OUT / "advisory_evidence.csv", publishable)
    write_csv(TABLES / "revision_real_gate_selected_points.csv", selected_rows)
    write_csv(TABLES / "revision_real_gate_frontier.csv", frontier)
    write_csv(TABLES / "revision_real_gate_baselines.csv", baselines)
    write_csv(TABLES / "revision_real_gate_temporal.csv", temporal)
    plot_frontier(frontier, selected_rows, baselines)

    provenance = {
        "unit": "GitHub-reviewed advisory",
        "input_sha256": sha256(INPUT),
        "non_withdrawn_cases": len(cases),
        "selection_cases": len(selection),
        "selection_kev": sum(row["label"] for row in selection),
        "test_cases": len(test),
        "test_kev": sum(row["label"] for row in test),
        "train_through": TRAIN_THROUGH,
        "test_from": TEST_FROM,
        "normalization": "selection-cohort p95, clipped to [0,1]",
        "stage_scales": scales,
        "outcome_fields_excluded_from_evidence": ["kev_linked", "kev_date_added", "kev_due_date", "publication_to_kev_days", "known_ransomware_use"],
        "interpretation": "retrospective advisory-level CI attention audit; not project reachability or prospective exploit prediction",
    }
    (OUT / "dataset_provenance.json").write_text(json.dumps(provenance, indent=2), encoding="utf-8")
    print(json.dumps(provenance, indent=2))


if __name__ == "__main__":
    main()
