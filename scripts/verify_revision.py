#!/usr/bin/env python3
"""Verify the frozen numerical and provenance invariants of the revision."""

from __future__ import annotations

import csv
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def rows(relative: str) -> list[dict[str, str]]:
    with (ROOT / relative).open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def close(actual: float, expected: float, tolerance: float = 1e-6) -> None:
    if abs(actual - expected) > tolerance:
        raise AssertionError(f"expected {expected}, received {actual}")


def main() -> None:
    confusion = rows("tables/revision_confusion_by_threshold.csv")
    by_threshold = {int(row["threshold"]): row for row in confusion}
    for row in confusion:
        tp, fp, fn, tn = (int(row[key]) for key in ("tp", "fp", "fn", "tn"))
        assert tp + fn == 615
        assert fp + tn == 345
        if tp + fp:
            close(float(row["precision"]) + float(row["false_discovery_rate"]), 1.0)
    assert tuple(int(by_threshold[5][key]) for key in ("tp", "fp", "fn", "tn")) == (607, 1, 8, 344)

    prevalence = rows("tables/revision_prevalence_transport.csv")
    selected = next(row for row in prevalence if int(row["threshold"]) == 5 and float(row["target_prevalence"]) == 0.01)
    close(float(selected["precision_mean"]), 0.776544)

    correlation = rows("tables/revision_risk_evidence_correlation.csv")
    change = next(row for row in correlation if row["comparison"] == "change_total_risk_vs_gate_score")
    close(float(change["pearson_r"]), 0.920801)

    coupling = {row["condition"]: row for row in rows("tables/revision_coupling_sensitivity.csv")}
    close(float(coupling["domain_period_stratified_score_permutation"]["blocked_risk_mean"]), 0.652510)

    aggregators = {row["method"]: row for row in rows("tables/revision_aggregator_comparison.csv")}
    assert set(aggregators) == {
        "alert_count", "change_criticality_only", "cost_sensitive_logistic",
        "fault_severity_oracle", "fixed_weighted_sum", "mandatory_core_stage", "max_normalized_stage",
        "normalized_sum", "security_stage_only", "unweighted_sum",
    }
    close(float(aggregators["fault_severity_oracle"]["test_precision_mean"]), 1.0)

    provenance = json.loads((ROOT / "results/real_validation/dataset_provenance.json").read_text(encoding="utf-8"))
    assert provenance["pairs"] == 4547 and provenance["projects"] == 660
    assert provenance["labels_generated"] is False and provenance["code_generated"] is False

    evidence = rows("results/real_validation/function_evidence.csv")
    selection = {row["project"] for row in evidence if row["partition"] == "selection"}
    test = {row["project"] for row in evidence if row["partition"] == "test"}
    assert selection.isdisjoint(test)
    assert len(selection) == 478 and len(test) == 182

    real = {row["method"]: row for row in rows("tables/revision_real_validation_summary.csv")}
    close(float(real["regularized_combiner"]["average_precision"]), 0.506331)
    assert int(real["regularized_combiner"]["tp"]) == 2059
    assert int(real["regularized_combiner"]["fp"]) == 2059

    print("Revision verification passed: simulation, coupling, and external-validation invariants match.")


if __name__ == "__main__":
    main()
