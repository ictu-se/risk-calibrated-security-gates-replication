#!/usr/bin/env python3
"""External validation on real PrimeVul vulnerable/patched functions.

The script writes the original function texts to an excluded working directory,
runs a versioned local Semgrep configuration, and evaluates aggregation rules on
repository-disjoint partitions.  PrimeVul labels remain the primary labels; no
code, vulnerability, CI outcome, or ground-truth label is generated.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from statistics import mean

import matplotlib.pyplot as plt
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score
from sklearn.preprocessing import StandardScaler


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INPUTS = [
    ROOT / "data" / "primevul" / "primevul_train_paired.jsonl",
    ROOT / "data" / "primevul" / "primevul_test_paired.jsonl",
]
CONFIG = ROOT / "configs" / "primevul_semgrep.yml"
OUT = ROOT / "results" / "real_validation"
TABLES = ROOT / "tables"
FIGURES = ROOT / "figures"
WORKTREE = OUT / "scanner_worktree"
STAGES = [
    "memory_safety",
    "resource_lifetime",
    "command_execution",
    "format_handling",
    "input_handling",
    "crypto",
    "control_validation",
]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def stable_fraction(value: str) -> float:
    return int(hashlib.sha256(value.encode("utf-8")).hexdigest()[:12], 16) / float(16**12)


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        raise ValueError(f"empty output: {path}")
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def load_pairs(paths: list[Path]) -> list[dict]:
    grouped: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for path in paths:
        split = "train" if "train" in path.name else "test"
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                raw = json.loads(line)
                key = (str(raw.get("big_vul_idx", "")), str(raw.get("commit_id", "")), str(raw.get("project", "")))
                grouped[key].append({**raw, "upstream_split": split})
    cases = []
    for key, records in sorted(grouped.items()):
        vulnerable = [row for row in records if int(row.get("target", -1)) == 1]
        patched = [row for row in records if int(row.get("target", -1)) == 0]
        if len(vulnerable) != 1 or len(patched) != 1:
            continue
        pair_id = hashlib.sha256("|".join(key).encode("utf-8")).hexdigest()[:20]
        for state, row in [("vulnerable", vulnerable[0]), ("patched", patched[0])]:
            code = str(row.get("func", ""))
            case_id = f"{pair_id}_{'v' if state == 'vulnerable' else 'p'}"
            cases.append({
                "case_id": case_id,
                "pair_id": pair_id,
                "project": str(row.get("project", "")),
                "commit_id": str(row.get("commit_id", "")),
                "cwe": str(row.get("cwe", "")) or "unknown",
                "label": 1 if state == "vulnerable" else 0,
                "state": state,
                "upstream_split": row["upstream_split"],
                "partition": "selection" if stable_fraction(str(row.get("project", ""))) < 0.70 else "test",
                "function_sha256": hashlib.sha256(code.encode("utf-8")).hexdigest(),
                "code": code,
            })
    return cases


def materialize(cases: list[dict]) -> dict[str, dict]:
    WORKTREE.mkdir(parents=True, exist_ok=True)
    mapping = {}
    for case in cases:
        path = WORKTREE / f"{case['case_id']}.cpp"
        path.write_text(case["code"], encoding="utf-8")
        mapping[path.name] = case
    return mapping


def run_semgrep(executable: str) -> tuple[dict, str]:
    version = subprocess.run([executable, "--version"], check=True, capture_output=True, text=True).stdout.strip()
    command = [
        executable,
        "scan",
        "--config", str(CONFIG),
        "--json",
        "--metrics", "off",
        "--jobs", "4",
        "--timeout", "10",
        "--no-git-ignore",
        str(WORKTREE),
    ]
    completed = subprocess.run(command, check=False, capture_output=True, text=True)
    if completed.returncode not in (0, 1):
        raise RuntimeError(f"Semgrep failed ({completed.returncode}): {completed.stderr[-4000:]}")
    payload = json.loads(completed.stdout)
    (OUT / "semgrep_output.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload, version


def feature_rows(cases: list[dict], semgrep: dict) -> list[dict]:
    features: dict[str, Counter] = {case["case_id"]: Counter() for case in cases}
    hits: dict[str, Counter] = {case["case_id"]: Counter() for case in cases}
    for result in semgrep.get("results", []):
        case_id = Path(result["path"]).stem
        metadata = result.get("extra", {}).get("metadata", {})
        stage = metadata.get("stage")
        if stage not in STAGES or case_id not in features:
            continue
        weight = float(metadata.get("weight", 1.0))
        features[case_id][stage] += weight
        hits[case_id][stage] += 1
    rows = []
    for case in cases:
        code = case["code"]
        row = {key: value for key, value in case.items() if key != "code"}
        for stage in STAGES:
            row[f"score_{stage}"] = float(features[case["case_id"]][stage])
            row[f"hits_{stage}"] = int(hits[case["case_id"]][stage])
        row["lines"] = len(code.splitlines())
        row["pointer_tokens"] = len(re.findall(r"(?:\*|->)", code))
        row["branch_tokens"] = len(re.findall(r"\b(?:if|for|while|switch|case|goto)\b", code))
        row["total_weighted_alerts"] = sum(row[f"score_{stage}"] for stage in STAGES)
        row["total_alerts"] = sum(row[f"hits_{stage}"] for stage in STAGES)
        rows.append(row)
    return rows


def metric_row(rows: list[dict], scores: dict[str, float], threshold: float) -> dict:
    blocked = {case_id for case_id, score in scores.items() if score >= threshold}
    positive = {row["case_id"] for row in rows if int(row["label"]) == 1}
    all_ids = {row["case_id"] for row in rows}
    tp = len(blocked & positive)
    fp = len(blocked - positive)
    fn = len(positive - blocked)
    tn = len((all_ids - positive) - blocked)
    ordered_labels = [int(row["label"]) for row in rows]
    ordered_scores = [float(scores[row["case_id"]]) for row in rows]
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": tp / max(1, tp + fp),
        "false_discovery_rate": fp / max(1, tp + fp),
        "recall": tp / max(1, tp + fn),
        "specificity": tn / max(1, tn + fp),
        "bad_block_rate": fp / max(1, tn + fp),
        "reviewed_share": (tp + fp) / max(1, len(rows)),
        "average_precision": float(average_precision_score(ordered_labels, ordered_scores)),
        "roc_auc": float(roc_auc_score(ordered_labels, ordered_scores)),
    }


def select_threshold(rows: list[dict], scores: dict[str, float]) -> float:
    values = np.asarray(list(scores.values()), dtype=float)
    candidates = sorted(set(float(value) for value in np.quantile(values, np.linspace(0, 1, 201))))
    best = None
    for threshold in candidates:
        metrics = metric_row(rows, scores, threshold)
        loss = 0.65 * (1.0 - metrics["recall"]) + 0.35 * metrics["reviewed_share"] + 0.15 * metrics["bad_block_rate"]
        candidate = (loss, threshold)
        if best is None or candidate < best:
            best = candidate
    assert best is not None
    return best[1]


def score_methods(rows: list[dict]) -> dict[str, dict[str, float]]:
    selection = [row for row in rows if row["partition"] == "selection"]
    fields = [f"score_{stage}" for stage in STAGES] + ["pointer_tokens", "branch_tokens"]
    selection_matrix = np.asarray([[float(row[field]) for field in fields] for row in selection])
    scale = np.quantile(selection_matrix, 0.95, axis=0)
    scale[scale <= 0] = 1.0
    methods: dict[str, dict[str, float]] = defaultdict(dict)
    for row in rows:
        raw = np.asarray([float(row[field]) for field in fields])
        normalized = raw / scale
        methods["scanner_alert_count"][row["case_id"]] = float(row["total_alerts"])
        methods["unweighted_normalized_sum"][row["case_id"]] = float(normalized.sum())
        methods["max_normalized_stage"][row["case_id"]] = float(normalized.max())
        methods["memory_stage_only"][row["case_id"]] = float(row["score_memory_safety"])

    ordered = [row["case_id"] for row in rows]
    x = np.asarray([[float(row[field]) for field in fields] for row in rows])
    y = np.asarray([int(row["label"]) for row in rows])
    train_mask = np.asarray([row["partition"] == "selection" for row in rows])
    scaler = StandardScaler().fit(x[train_mask])
    model = LogisticRegression(max_iter=3000, class_weight="balanced", random_state=2307)
    model.fit(scaler.transform(x[train_mask]), y[train_mask])
    probabilities = model.predict_proba(scaler.transform(x))[:, 1]
    for case_id, probability in zip(ordered, probabilities):
        methods["regularized_combiner"][case_id] = float(probability)
    return methods


def bootstrap_projects(rows: list[dict], scores: dict[str, float], threshold: float, iterations: int = 1000) -> dict[str, tuple[float, float]]:
    by_project: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        by_project[row["project"]].append(row)
    projects = sorted(by_project)
    rng = np.random.default_rng(2307)
    values: dict[str, list[float]] = defaultdict(list)
    for _ in range(iterations):
        sampled = list(rng.choice(projects, size=len(projects), replace=True))
        sample_rows = []
        sample_scores = {}
        for draw, project in enumerate(sampled):
            for row in by_project[project]:
                copy = dict(row)
                copy["case_id"] = f"{draw}:{row['case_id']}"
                sample_rows.append(copy)
                sample_scores[copy["case_id"]] = scores[row["case_id"]]
        metrics = metric_row(sample_rows, sample_scores, threshold)
        for metric in ["precision", "recall", "specificity", "reviewed_share", "average_precision", "roc_auc"]:
            values[metric].append(metrics[metric])
    return {metric: (float(np.quantile(items, 0.025)), float(np.quantile(items, 0.975))) for metric, items in values.items()}


def evaluate(rows: list[dict]) -> tuple[list[dict], list[dict]]:
    selection = [row for row in rows if row["partition"] == "selection"]
    test = [row for row in rows if row["partition"] == "test"]
    selection_ids = {row["case_id"] for row in selection}
    test_ids = {row["case_id"] for row in test}
    summaries = []
    predictions = []
    for method, scores in score_methods(rows).items():
        threshold = select_threshold(selection, {case_id: score for case_id, score in scores.items() if case_id in selection_ids})
        test_scores = {case_id: score for case_id, score in scores.items() if case_id in test_ids}
        metrics = metric_row(test, test_scores, threshold)
        intervals = bootstrap_projects(test, test_scores, threshold)
        summary = {
            "method": method,
            "selection_threshold": round(threshold, 6),
            "selection_cases": len(selection),
            "test_cases": len(test),
            "test_projects": len({row["project"] for row in test}),
            **{key: round(value, 6) for key, value in metrics.items()},
        }
        for metric, (low, high) in intervals.items():
            summary[f"{metric}_ci_low"] = round(low, 6)
            summary[f"{metric}_ci_high"] = round(high, 6)
        summaries.append(summary)
        for row in test:
            predictions.append({
                "case_id": row["case_id"],
                "pair_id": row["pair_id"],
                "project": row["project"],
                "label": row["label"],
                "method": method,
                "score": round(test_scores[row["case_id"]], 6),
                "blocked": int(test_scores[row["case_id"]] >= threshold),
            })
    return summaries, predictions


def capacity_evaluation(rows: list[dict]) -> list[dict]:
    test = [row for row in rows if row["partition"] == "test"]
    positives = sum(int(row["label"]) for row in test)
    outputs = []
    for method, scores in score_methods(rows).items():
        ranked = sorted(test, key=lambda row: (-scores[row["case_id"]], row["case_id"]))
        for fraction in [0.01, 0.05, 0.10, 0.20, 0.50]:
            count = max(1, math.ceil(fraction * len(ranked)))
            reviewed = ranked[:count]
            true_positive = sum(int(row["label"]) for row in reviewed)
            outputs.append({
                "method": method,
                "review_fraction": fraction,
                "reviewed_functions": count,
                "vulnerable_functions_found": true_positive,
                "precision_at_budget": round(true_positive / count, 6),
                "recall_at_budget": round(true_positive / max(1, positives), 6),
            })
    return outputs


def stage_availability(rows: list[dict]) -> list[dict]:
    out = []
    for stage in STAGES:
        for state in ["vulnerable", "patched"]:
            subset = [row for row in rows if row["state"] == state]
            nonzero = sum(float(row[f"score_{stage}"]) > 0 for row in subset)
            hits = sum(int(row[f"hits_{stage}"]) for row in subset)
            out.append({
                "stage": stage,
                "state": state,
                "cases": len(subset),
                "cases_with_alert": nonzero,
                "alert_case_share": round(nonzero / max(1, len(subset)), 6),
                "total_hits": hits,
            })
    return out


def pair_direction(rows: list[dict], method: str = "unweighted_normalized_sum") -> list[dict]:
    scores = score_methods(rows)[method]
    pairs: dict[str, dict[int, float]] = defaultdict(dict)
    projects = {}
    for row in rows:
        if row["partition"] != "test":
            continue
        pairs[row["pair_id"]][int(row["label"])] = scores[row["case_id"]]
        projects[row["pair_id"]] = row["project"]
    counts = Counter()
    deltas = []
    for pair_id, values in pairs.items():
        if set(values) != {0, 1}:
            continue
        delta = values[1] - values[0]
        deltas.append(delta)
        counts["vulnerable_higher" if delta > 0 else "patched_higher" if delta < 0 else "tie"] += 1
    total = sum(counts.values())
    return [{
        "method": method,
        "test_pairs": total,
        "vulnerable_higher": counts["vulnerable_higher"],
        "tie": counts["tie"],
        "patched_higher": counts["patched_higher"],
        "vulnerable_higher_share": round(counts["vulnerable_higher"] / max(1, total), 6),
        "median_score_delta": round(float(np.median(deltas)), 6),
    }]


def plot_frontier(rows: list[dict]) -> None:
    fig, ax = plt.subplots(figsize=(6.8, 4.6))
    for row in rows:
        ax.scatter(100 * row["reviewed_share"], 100 * row["recall"], s=70)
        ax.annotate(row["method"].replace("_", " "), (100 * row["reviewed_share"], 100 * row["recall"]), xytext=(4, 4), textcoords="offset points", fontsize=8)
    ax.set_xlabel("Real test functions routed to review (%)")
    ax.set_ylabel("Vulnerable-function recall (%)")
    ax.set_xlim(0, 101)
    ax.set_ylim(0, 101)
    ax.grid(alpha=0.25)
    fig.tight_layout()
    fig.savefig(FIGURES / "revision_real_frontier.pdf")
    fig.savefig(FIGURES / "revision_real_frontier.png", dpi=320)
    plt.close(fig)


def plot_real_pr(rows: list[dict]) -> None:
    test = [row for row in rows if row["partition"] == "test"]
    labels = [int(row["label"]) for row in test]
    fig, ax = plt.subplots(figsize=(6.8, 4.8))
    for method, scores in score_methods(rows).items():
        values = [scores[row["case_id"]] for row in test]
        precision, recall, _ = precision_recall_curve(labels, values)
        ap = average_precision_score(labels, values)
        ax.plot(recall, precision, label=f"{method.replace('_', ' ')} (AP={ap:.3f})")
    ax.axhline(mean(labels), color="black", linestyle="--", linewidth=1, label="Prevalence baseline")
    ax.set_xlabel("Vulnerable-function recall")
    ax.set_ylabel("Precision")
    ax.set_xlim(0, 1.01)
    ax.set_ylim(0, 1.01)
    ax.grid(alpha=0.25)
    ax.legend(fontsize=7, loc="lower left")
    fig.tight_layout()
    fig.savefig(FIGURES / "revision_real_precision_recall.pdf")
    fig.savefig(FIGURES / "revision_real_precision_recall.png", dpi=320)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", nargs="+", type=Path, default=DEFAULT_INPUTS)
    parser.add_argument("--semgrep", default="semgrep", help="Semgrep executable or command on PATH")
    args = parser.parse_args()
    for path in [*args.inputs, CONFIG]:
        if not path.exists():
            raise FileNotFoundError(path)
    OUT.mkdir(parents=True, exist_ok=True)
    FIGURES.mkdir(parents=True, exist_ok=True)
    cases = load_pairs(args.inputs)
    materialize(cases)
    semgrep, version = run_semgrep(args.semgrep)
    rows = feature_rows(cases, semgrep)
    summaries, predictions = evaluate(rows)
    capacity = capacity_evaluation(rows)
    availability = stage_availability(rows)
    direction = pair_direction(rows)
    publishable_features = [{key: value for key, value in row.items() if key not in {"commit_id"}} for row in rows]
    write_csv(OUT / "function_evidence.csv", publishable_features)
    write_csv(OUT / "test_predictions.csv", predictions)
    write_csv(TABLES / "revision_real_validation_summary.csv", summaries)
    write_csv(TABLES / "revision_real_stage_availability.csv", availability)
    write_csv(TABLES / "revision_real_pair_direction.csv", direction)
    write_csv(TABLES / "revision_real_capacity.csv", capacity)
    provenance = {
        "dataset": "PrimeVul original paired release",
        "records": len(cases),
        "pairs": len(cases) // 2,
        "projects": len({case["project"] for case in cases}),
        "selection_projects": len({case["project"] for case in cases if case["partition"] == "selection"}),
        "test_projects": len({case["project"] for case in cases if case["partition"] == "test"}),
        "inputs": [{"name": path.name, "sha256": sha256(path)} for path in args.inputs],
        "semgrep_version": version,
        "semgrep_config_sha256": sha256(CONFIG),
        "labels_generated": False,
        "code_generated": False,
        "claim_scope": "external function-level construct validation; not observed CI outcomes",
    }
    (OUT / "dataset_provenance.json").write_text(json.dumps(provenance, indent=2), encoding="utf-8")
    plot_frontier(summaries)
    plot_real_pr(rows)
    print(json.dumps(provenance, indent=2))


if __name__ == "__main__":
    main()
