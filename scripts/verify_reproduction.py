#!/usr/bin/env python3
from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FULL = ROOT / "results" / "full_campaign" / "summary.json"
EVIDENCE = ROOT / "results" / "full_evidence_summary.json"
EXTENDED = ROOT / "results" / "extended_campaign" / "extended_summary.json"
DEPLOYED = ROOT / "results" / "deployed_case_study" / "summary.json"


def load(path: Path) -> dict:
    if not path.exists():
        raise SystemExit(f"Missing required output: {path.relative_to(ROOT)}")
    return json.loads(path.read_text(encoding="utf-8"))


def expect_equal(label: str, actual: object, expected: object) -> None:
    if actual != expected:
        raise SystemExit(f"{label}: expected {expected!r}, got {actual!r}")


def expect_close(label: str, actual: float, expected: float, tolerance: float = 1e-4) -> None:
    if abs(actual - expected) > tolerance:
        raise SystemExit(f"{label}: expected {expected}, got {actual}")


def main() -> None:
    full = load(FULL)
    evidence = load(EVIDENCE)
    extended = load(EXTENDED)
    deployed = load(DEPLOYED)

    expect_equal("changes", full["changes"], 960)
    expect_equal("faulty_changes", full["faulty_changes"], 615)
    expect_equal("safe_changes", full["safe_changes"], 345)
    expect_equal("faults", full["faults"], 1865)
    expect_close("total_risk_weight", float(full["total_risk_weight"]), 16395.47, 1e-2)

    balanced = evidence["balanced_operating_point"]
    expect_equal("balanced.threshold", int(balanced["threshold"]), 5)
    expect_equal("balanced.blocked_changes", int(balanced["blocked_changes"]), 608)
    expect_close("balanced.blocked_risk_pct", float(balanced["blocked_risk_pct"]), 99.35, 1e-2)
    expect_close("balanced.bad_block_rate_pct", float(balanced["bad_block_rate_pct"]), 0.29, 1e-2)

    risk_averse = evidence["risk_averse_operating_point"]
    expect_equal("risk_averse.threshold", int(risk_averse["threshold"]), 3)
    expect_close("risk_averse.blocked_risk_pct", float(risk_averse["blocked_risk_pct"]), 99.88, 1e-2)

    expect_equal("extended.seeds", extended["seeds"], 60)
    expect_equal("extended.profiles", len(extended["profiles"]), 8)
    expect_equal("extended.threshold_evaluations", extended["threshold_evaluations"], 4800)

    baseline_t5 = extended["baseline_threshold5"]
    expect_close("baseline_t5.blocked_risk_share_mean", baseline_t5["blocked_risk_share_mean"], 0.9930)
    expect_close("baseline_t5.blocked_risk_share_p05", baseline_t5["blocked_risk_share_p05"], 0.9883)
    expect_close("baseline_t5.blocked_risk_share_p95", baseline_t5["blocked_risk_share_p95"], 0.9958)

    worst = extended["worst_threshold5_profile"]
    expect_equal("worst_threshold5_profile.profile", worst["profile"], "high-noise-low-signal")
    expect_close("worst_threshold5_profile.blocked_risk_share_p05", worst["blocked_risk_share_p05"], 0.9568)

    expect_equal("deployed.cases", deployed["cases"], 144)
    expect_equal("deployed.endpoints", deployed["endpoints"], 6)
    expect_equal("deployed.faulty_cases", deployed["faulty_cases"], 116)
    expect_equal("deployed.safe_cases", deployed["safe_cases"], 28)
    expect_close("deployed.total_risk_weight", float(deployed["total_risk_weight"]), 1819.0, 1e-2)
    deployed_t5 = next(row for row in deployed["thresholds"] if int(row["threshold"]) == 5)
    expect_equal("deployed_t5.blocked_changes", int(deployed_t5["blocked_changes"]), 112)
    expect_close("deployed_t5.blocked_risk_pct", float(deployed_t5["blocked_risk_pct"]), 99.01, 1e-2)
    expect_close("deployed_t5.bad_block_rate_pct", float(deployed_t5["bad_block_rate_pct"]), 0.0, 1e-2)

    print("Replication verification passed.")


if __name__ == "__main__":
    main()
