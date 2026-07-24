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

    provenance = json.loads((ROOT / "results/real_gate_validation/dataset_provenance.json").read_text(encoding="utf-8"))
    assert provenance["non_withdrawn_cases"] == 32281
    assert provenance["selection_cases"] == 14265 and provenance["selection_kev"] == 77
    assert provenance["test_cases"] == 18016 and provenance["test_kev"] == 47
    assert provenance["selection_test_cve_overlap"] == 0
    assert provenance["maximum_advisories_per_cve"] == 1
    assert provenance["duplicate_cves"] == 0
    assert provenance["selection_advisories_without_cve"] == 1160
    assert provenance["test_advisories_without_cve"] == 2258
    assert provenance["epss_matched_test_cases"] == 15305
    assert "kev_linked" in provenance["outcome_fields_excluded_from_evidence"]
    assert "known_ransomware_use" in provenance["outcome_fields_excluded_from_evidence"]

    evidence = rows("results/real_gate_validation/advisory_evidence.csv")
    assert max(int(row["published_year"]) for row in evidence if row["partition"] == "selection") <= 2022
    assert min(int(row["published_year"]) for row in evidence if row["partition"] == "test") >= 2023

    selected_points = {
        (row["method"], row["profile"]): row
        for row in rows("tables/revision_real_gate_selected_points.csv")
    }
    balanced = selected_points[("unweighted_sum", "balanced")]
    assert tuple(int(balanced[key]) for key in (
        "routed_observed_kev", "routed_unlabeled",
        "missed_observed_kev", "unrouted_unlabeled",
    )) == (45, 8707, 2, 9262)
    close(float(balanced["observed_kev_risk_coverage"]), 0.9622641509)
    for metric in ("observed_kev_yield", "kev_recall", "review_share", "observed_kev_risk_coverage"):
        close(float(balanced[f"{metric}_cve_ci_low"]), float(balanced[f"{metric}_ci_low"]))
        close(float(balanced[f"{metric}_cve_ci_high"]), float(balanced[f"{metric}_ci_high"]))
    constrained = selected_points[("regularized_combiner", "review_limited")]
    assert (int(constrained["routed_observed_kev"]), int(constrained["routed_unlabeled"])) == (27, 594)
    close(float(constrained["review_share"]), 0.0344693606)
    close(float(constrained["observed_kev_risk_coverage"]), 0.6226415094)

    cve_dedup = rows("tables/revision_real_gate_cve_dedup_sensitivity.csv")
    assert len(cve_dedup) == 2
    assert all(int(row["duplicate_cves"]) == 0 for row in cve_dedup)
    assert all(row["advisories_before"] == row["advisories_after_cve_deduplication"] for row in cve_dedup)
    assert all(row["point_estimates_changed"] == "False" for row in cve_dedup)

    print("Revision verification passed: simulation, coupling, and retrospective advisory-audit invariants match.")


if __name__ == "__main__":
    main()
