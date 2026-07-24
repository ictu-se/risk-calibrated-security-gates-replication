#!/usr/bin/env python3
"""Deterministic benchmark for risk-calibrated CI security gates.

The experiment models continuous-assurance gates for data-integration changes.
It creates synthetic changes with injected fault events, simulates evidence
stages, sweeps risk thresholds, and exports manuscript-ready tables/figures.
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
from collections import defaultdict
from pathlib import Path
from statistics import mean

import matplotlib.pyplot as plt


ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "results" / "full_campaign_data"
RESULTS_DIR = ROOT / "results" / "full_campaign"
TABLE_DIR = ROOT / "tables" / "legacy_latex"
FIG_DIR = ROOT / "figures" / "legacy"

DOMAINS = [
    "civil-registry",
    "social-benefits",
    "public-health",
    "education",
    "land-admin",
    "open-data",
]

DOMAIN_DISTRIBUTION = {
    "civil-registry": 0.18,
    "social-benefits": 0.22,
    "public-health": 0.14,
    "education": 0.13,
    "land-admin": 0.17,
    "open-data": 0.16,
}

CHANGE_TYPES = [
    "contract",
    "adapter",
    "policy",
    "pipeline",
    "dependency",
    "audit",
]

CHANGE_TYPE_DISTRIBUTION = {
    "contract": 0.17,
    "adapter": 0.18,
    "policy": 0.13,
    "pipeline": 0.22,
    "dependency": 0.16,
    "audit": 0.14,
}

FAULT_TYPES = [
    "schema",
    "semantic",
    "security",
    "policy",
    "provenance",
    "dependency",
    "ambiguous",
]

STAGES = [
    "contract",
    "semantic",
    "security",
    "policy",
    "provenance",
    "dependency",
    "llm",
]

# The submitted implementation used ``llm`` as an internal simulator key even
# though no language model is invoked.  Preserve the key so the deterministic
# random draws remain bit-for-bit reproducible, but expose the stage under its
# actual construct: deterministic adjudication.
STAGE_LABELS = {stage: ("adjudication" if stage == "llm" else stage) for stage in STAGES}

THRESHOLDS = [1, 2, 3, 5, 8, 11, 14, 17, 20, 25]
CAPACITIES = [0, 100, 200, 300, 500, 800, 1200]
SEVERITY_LEVELS = [1, 2, 3, 4, 5]

FAULT_BASE_WEIGHT = {
    "schema": 4,
    "semantic": 7,
    "security": 9,
    "policy": 8,
    "provenance": 6,
    "dependency": 5,
    "ambiguous": 4,
}

STAGE_COVERAGE = {
    "contract": {"schema": 0.94, "semantic": 0.18, "security": 0.05, "policy": 0.05, "provenance": 0.10, "dependency": 0.08, "ambiguous": 0.12},
    "semantic": {"schema": 0.14, "semantic": 0.91, "security": 0.08, "policy": 0.18, "provenance": 0.34, "dependency": 0.05, "ambiguous": 0.36},
    "security": {"schema": 0.05, "semantic": 0.05, "security": 0.90, "policy": 0.22, "provenance": 0.08, "dependency": 0.58, "ambiguous": 0.21},
    "policy": {"schema": 0.06, "semantic": 0.19, "security": 0.20, "policy": 0.89, "provenance": 0.21, "dependency": 0.07, "ambiguous": 0.31},
    "provenance": {"schema": 0.06, "semantic": 0.25, "security": 0.10, "policy": 0.16, "provenance": 0.88, "dependency": 0.14, "ambiguous": 0.30},
    "dependency": {"schema": 0.08, "semantic": 0.04, "security": 0.48, "policy": 0.09, "provenance": 0.12, "dependency": 0.87, "ambiguous": 0.19},
    "llm": {"schema": 0.10, "semantic": 0.49, "security": 0.24, "policy": 0.52, "provenance": 0.44, "dependency": 0.18, "ambiguous": 0.72},
}

STAGE_SIGNAL = {
    "contract": {"schema": 4.5, "semantic": 1.3, "security": 0.8, "policy": 0.7, "provenance": 0.9, "dependency": 0.8, "ambiguous": 1.0},
    "semantic": {"schema": 1.0, "semantic": 5.2, "security": 0.8, "policy": 1.5, "provenance": 2.2, "dependency": 0.6, "ambiguous": 2.0},
    "security": {"schema": 0.5, "semantic": 0.5, "security": 5.8, "policy": 1.7, "provenance": 0.7, "dependency": 3.1, "ambiguous": 1.7},
    "policy": {"schema": 0.5, "semantic": 1.4, "security": 1.7, "policy": 5.4, "provenance": 1.4, "dependency": 0.6, "ambiguous": 1.8},
    "provenance": {"schema": 0.5, "semantic": 1.7, "security": 0.9, "policy": 1.1, "provenance": 4.8, "dependency": 1.0, "ambiguous": 1.7},
    "dependency": {"schema": 0.6, "semantic": 0.4, "security": 2.8, "policy": 0.6, "provenance": 0.8, "dependency": 4.6, "ambiguous": 1.2},
    "llm": {"schema": 0.7, "semantic": 2.4, "security": 1.4, "policy": 2.4, "provenance": 2.2, "dependency": 1.0, "ambiguous": 3.4},
}

CHANGE_FAULT_PROFILE = {
    "contract": {"schema": 0.44, "semantic": 0.28, "security": 0.05, "policy": 0.08, "provenance": 0.07, "dependency": 0.03, "ambiguous": 0.05},
    "adapter": {"schema": 0.20, "semantic": 0.31, "security": 0.10, "policy": 0.10, "provenance": 0.13, "dependency": 0.06, "ambiguous": 0.10},
    "policy": {"schema": 0.05, "semantic": 0.16, "security": 0.15, "policy": 0.43, "provenance": 0.09, "dependency": 0.02, "ambiguous": 0.10},
    "pipeline": {"schema": 0.15, "semantic": 0.29, "security": 0.06, "policy": 0.09, "provenance": 0.25, "dependency": 0.05, "ambiguous": 0.11},
    "dependency": {"schema": 0.08, "semantic": 0.06, "security": 0.32, "policy": 0.07, "provenance": 0.07, "dependency": 0.34, "ambiguous": 0.06},
    "audit": {"schema": 0.04, "semantic": 0.14, "security": 0.08, "policy": 0.18, "provenance": 0.43, "dependency": 0.03, "ambiguous": 0.10},
}

DOMAIN_RISK_MULT = {
    "civil-registry": 1.08,
    "social-benefits": 1.15,
    "public-health": 1.22,
    "education": 0.96,
    "land-admin": 1.12,
    "open-data": 0.88,
}

CHANGE_LOAD = {
    "contract": 1.55,
    "adapter": 1.65,
    "policy": 1.75,
    "pipeline": 1.85,
    "dependency": 1.45,
    "audit": 1.60,
}

STAGE_RUNTIME = {
    "contract": 1.2,
    "semantic": 2.6,
    "security": 2.9,
    "policy": 2.4,
    "provenance": 1.7,
    "dependency": 1.5,
    "llm": 4.1,
}

PERIODS = ["baseline", "policy-burst", "dependency-burst", "semantic-drift"]

STRESS_PROFILES = {
    "baseline": {},
    "semantic-drift": {"semantic": 0.78, "provenance": 0.86, "llm": 1.08},
    "noisy-policy": {"policy_fp": 2.40, "policy": 0.86, "llm_fp": 1.30},
    "dependency-burst": {"dependency": 0.82, "security": 0.88, "dependency_fp": 1.80},
    "adjudication-constrained": {"llm": 0.55, "llm_fp": 0.65},
}


def stable_int(*parts: object, modulo: int = 10_000) -> int:
    raw = "|".join(str(p) for p in parts).encode("utf-8")
    return int(hashlib.sha256(raw).hexdigest()[:12], 16) % modulo


def stable_float(*parts: object) -> float:
    return stable_int(*parts, modulo=1_000_000) / 1_000_000.0


def weighted_choice(weights: dict[str, float], *parts: object) -> str:
    r = stable_float(*parts)
    acc = 0.0
    for key, weight in weights.items():
        acc += weight
        if r <= acc:
            return key
    return next(reversed(weights))


def ensure_dirs() -> None:
    for d in [DATA_DIR, RESULTS_DIR, TABLE_DIR, FIG_DIR]:
        d.mkdir(parents=True, exist_ok=True)


def generate_changes(n: int = 960) -> tuple[list[dict], list[dict]]:
    changes: list[dict] = []
    faults: list[dict] = []
    fault_id = 0
    for i in range(n):
        period = PERIODS[min(len(PERIODS) - 1, int(i / max(1, n / len(PERIODS))))]
        domain = weighted_choice(DOMAIN_DISTRIBUTION, "domain", i, period)
        change_type = weighted_choice(CHANGE_TYPE_DISTRIBUTION, "change", i, domain, period)
        if period == "policy-burst" and stable_float("period-policy", i) < 0.32:
            change_type = "policy"
        if period == "dependency-burst" and stable_float("period-dep", i) < 0.38:
            change_type = "dependency"
        if period == "semantic-drift" and stable_float("period-sem", i) < 0.35:
            change_type = "pipeline"
        churn = 1 + stable_int("churn", i, modulo=9)
        service_criticality = 1 + stable_int("crit", domain, i, modulo=5)
        burst = 0.0
        if period == "policy-burst" and change_type == "policy":
            burst += 0.16
        if period == "dependency-burst" and change_type == "dependency":
            burst += 0.18
        if period == "semantic-drift" and change_type in {"pipeline", "adapter"}:
            burst += 0.14
        risky_base = 0.55 + 0.07 * (service_criticality >= 4) + 0.05 * (change_type in ["policy", "pipeline", "dependency"]) + burst
        has_fault = stable_float("faulty", i, domain, change_type) < min(risky_base, 0.82)
        burst_load = 0.0
        if period == "policy-burst" and change_type == "policy":
            burst_load += 1.10
        if period == "dependency-burst" and change_type == "dependency":
            burst_load += 1.25
        if period == "semantic-drift" and change_type in {"pipeline", "adapter"}:
            burst_load += 0.85
        expected = CHANGE_LOAD[change_type] + 0.10 * (service_criticality - 3) + 0.07 * (churn - 5) + burst_load
        count = 0
        if has_fault:
            count = max(1, min(8, int(math.floor(expected + stable_float("count", i) * 2.8))))
        changes.append(
            {
                "change_id": f"C{i+1:04d}",
                "domain": domain,
                "change_type": change_type,
                "churn": churn,
                "criticality": service_criticality,
                "period": period,
                "fault_count": count,
            }
        )
        for j in range(count):
            profile = dict(CHANGE_FAULT_PROFILE[change_type])
            if period == "policy-burst":
                profile["policy"] *= 1.8
                profile["security"] *= 1.2
            if period == "dependency-burst":
                profile["dependency"] *= 2.0
                profile["security"] *= 1.7
            if period == "semantic-drift":
                profile["semantic"] *= 1.9
                profile["provenance"] *= 1.4
                profile["ambiguous"] *= 1.3
            total_profile = sum(profile.values())
            profile = {k: v / total_profile for k, v in profile.items()}
            fault_type = weighted_choice(profile, "type", i, j, period)
            severity = 1 + stable_int("sev", i, j, fault_type, modulo=5)
            if fault_type in {"security", "policy", "provenance"}:
                severity = min(5, severity + 1)
            if service_criticality >= 4 and fault_type in {"security", "policy"}:
                severity = min(5, severity + 1)
            base = FAULT_BASE_WEIGHT[fault_type]
            weight = round(base * (0.65 + 0.17 * severity) * DOMAIN_RISK_MULT[domain], 2)
            faults.append(
                {
                    "fault_id": f"F{fault_id+1:05d}",
                    "change_id": f"C{i+1:04d}",
                    "domain": domain,
                    "change_type": change_type,
                    "fault_type": fault_type,
                    "severity": severity,
                    "risk_weight": weight,
                    "period": period,
                    "field": f"{fault_type}_evidence_{1 + stable_int('field', i, j, modulo=4)}",
                }
            )
            fault_id += 1
    return changes, faults


def simulate_evidence(changes: list[dict], faults: list[dict], active_stages: set[str] | None = None, profile: str = "baseline") -> list[dict]:
    active = active_stages or set(STAGES)
    modifiers = STRESS_PROFILES.get(profile, {})
    by_change: dict[str, list[dict]] = defaultdict(list)
    for f in faults:
        by_change[f["change_id"]].append(f)
    rows: list[dict] = []
    for change in changes:
        cid = change["change_id"]
        detected_faults: set[str] = set()
        total_score = 0.0
        localized = 0
        adjudication_items = 0
        runtime = 0.0
        evidence_count = 0
        stage_scores: dict[str, float] = {}
        for stage in STAGES:
            if stage not in active:
                continue
            stage_score = 0.0
            stage_detected = 0
            for fault in by_change.get(cid, []):
                ft = fault["fault_type"]
                p = STAGE_COVERAGE[stage][ft] * modifiers.get(stage, 1.0)
                if change.get("period") == "semantic-drift" and stage in {"semantic", "provenance"}:
                    p *= 0.86
                if change.get("period") == "dependency-burst" and stage in {"dependency", "security"}:
                    p *= 0.90
                if change.get("period") == "policy-burst" and stage == "policy":
                    p *= 0.91
                p = max(0.01, min(0.98, p))
                if stable_float("detect", cid, fault["fault_id"], stage) < p:
                    signal = STAGE_SIGNAL[stage][ft] * (0.75 + 0.10 * fault["severity"])
                    jitter = 0.85 + stable_float("signal", cid, fault["fault_id"], stage) * 0.30
                    stage_score += signal * jitter
                    detected_faults.add(fault["fault_id"])
                    stage_detected += 1
                    if stable_float("localize", cid, fault["fault_id"], stage) < localization_prob(stage, ft):
                        localized += 1
            fp_score = false_positive_score(change, stage, profile)
            if fp_score > 0:
                stage_score += fp_score
            if stage_detected > 0 or fp_score > 0:
                evidence_count += 1
            if stage == "llm":
                ambiguous = sum(1 for f in by_change.get(cid, []) if f["fault_type"] in {"ambiguous", "semantic", "policy", "provenance"})
                adjudication_items += int(math.ceil(0.45 * ambiguous + (1 if fp_score > 0 else 0)))
            else:
                adjudication_items += int(stage_detected >= 2 and stage in {"semantic", "policy", "security", "provenance"})
            runtime += STAGE_RUNTIME[stage] + 0.08 * len(by_change.get(cid, [])) + 0.04 * evidence_count
            total_score += stage_score
            stage_scores[f"score_{STAGE_LABELS[stage]}"] = round(stage_score, 6)
        rows.append(
            {
                **change,
                **stage_scores,
                "risk_score": round(total_score, 3),
                "detected_faults": len(detected_faults),
                "localized_faults": min(localized, len(detected_faults)),
                "adjudication_items": adjudication_items,
                "runtime": round(runtime, 3),
                "evidence_count": evidence_count,
            }
        )
    return rows


def localization_prob(stage: str, fault_type: str) -> float:
    base = {
        "contract": 0.82,
        "semantic": 0.77,
        "security": 0.74,
        "policy": 0.70,
        "provenance": 0.73,
        "dependency": 0.79,
        "llm": 0.58,
    }[stage]
    if fault_type == "ambiguous":
        base -= 0.18
    if stage == "llm":
        base += 0.10 if fault_type in {"semantic", "policy", "provenance"} else 0.0
    return max(0.25, min(0.92, base))


def false_positive_score(change: dict, stage: str, profile: str = "baseline") -> float:
    modifiers = STRESS_PROFILES.get(profile, {})
    base = 0.012
    if stage in {"semantic", "policy", "security", "llm"}:
        base += 0.010
    if change["fault_count"] == 0:
        base += 0.026
    if change["churn"] >= 8:
        base += 0.007
    if change.get("period") == "policy-burst" and stage == "policy":
        base += 0.018
    if change.get("period") == "semantic-drift" and stage in {"semantic", "llm"}:
        base += 0.012
    if change.get("period") == "dependency-burst" and stage in {"dependency", "security"}:
        base += 0.014
    base *= modifiers.get(f"{stage}_fp", 1.0)
    if stable_float("fp", change["change_id"], stage) < base:
        return round((0.5 + stable_float("fpscore", change["change_id"], stage) * 2.4), 3)
    return 0.0


def evaluate_thresholds(changes: list[dict], faults: list[dict], evidence: list[dict], thresholds: list[int] = THRESHOLDS) -> list[dict]:
    fault_by_change: dict[str, list[dict]] = defaultdict(list)
    for f in faults:
        fault_by_change[f["change_id"]].append(f)
    total_faulty = sum(1 for c in changes if c["fault_count"] > 0)
    total_safe = len(changes) - total_faulty
    total_risk = sum(f["risk_weight"] for f in faults)
    total_high_risk = sum(f["risk_weight"] for f in faults if f["severity"] >= 4)
    rows: list[dict] = []
    for t in thresholds:
        blocked = [e for e in evidence if e["risk_score"] >= t]
        blocked_ids = {e["change_id"] for e in blocked}
        tp_changes = sum(1 for c in changes if c["fault_count"] > 0 and c["change_id"] in blocked_ids)
        fp_changes = sum(1 for c in changes if c["fault_count"] == 0 and c["change_id"] in blocked_ids)
        fn_changes = total_faulty - tp_changes
        tn_changes = total_safe - fp_changes
        blocked_risk = sum(f["risk_weight"] for f in faults if f["change_id"] in blocked_ids)
        escaped_risk = total_risk - blocked_risk
        blocked_high_risk = sum(f["risk_weight"] for f in faults if f["change_id"] in blocked_ids and f["severity"] >= 4)
        precision = tp_changes / max(1, len(blocked))
        recall = tp_changes / max(1, total_faulty)
        f1 = 2 * precision * recall / max(1e-9, precision + recall)
        bad_block = fp_changes / max(1, total_safe)
        false_discovery_rate = fp_changes / max(1, len(blocked))
        specificity = tn_changes / max(1, total_safe)
        reviewed_share = len(blocked) / max(1, len(changes))
        loc_den = sum(e["detected_faults"] for e in blocked)
        localization = sum(e["localized_faults"] for e in blocked) / max(1, loc_den)
        rows.append(
            {
                "threshold": t,
                "blocked_changes": len(blocked),
                "precision": precision,
                "false_discovery_rate": false_discovery_rate,
                "change_recall": recall,
                "f1": f1,
                "bad_block_rate": bad_block,
                "specificity": specificity,
                "reviewed_share": reviewed_share,
                "blocked_risk_share": blocked_risk / total_risk,
                "escaped_risk_share": escaped_risk / total_risk,
                "high_risk_blocked_share": blocked_high_risk / max(1e-9, total_high_risk),
                "mean_adjudication": mean([e["adjudication_items"] for e in blocked]) if blocked else 0.0,
                "mean_runtime": mean([e["runtime"] for e in blocked]) if blocked else 0.0,
                "localization": localization,
                "tp_changes": tp_changes,
                "fp_changes": fp_changes,
                "fn_changes": fn_changes,
                "tn_changes": tn_changes,
            }
        )
    return rows


def group_metrics(changes: list[dict], faults: list[dict], evidence: list[dict], threshold: int, field: str) -> list[dict]:
    groups = sorted({c[field] for c in changes})
    rows: list[dict] = []
    by_change = {e["change_id"]: e for e in evidence}
    for group in groups:
        ch = [c for c in changes if c[field] == group]
        fl = [f for f in faults if f[field] == group]
        ev = [by_change[c["change_id"]] for c in ch]
        total_faulty = sum(1 for c in ch if c["fault_count"] > 0)
        total_safe = len(ch) - total_faulty
        total_risk = sum(f["risk_weight"] for f in fl)
        blocked = [e for e in ev if e["risk_score"] >= threshold]
        blocked_ids = {e["change_id"] for e in blocked}
        tp = sum(1 for c in ch if c["fault_count"] > 0 and c["change_id"] in blocked_ids)
        fp = sum(1 for c in ch if c["fault_count"] == 0 and c["change_id"] in blocked_ids)
        blocked_risk = sum(f["risk_weight"] for f in fl if f["change_id"] in blocked_ids)
        rows.append(
            {
                field: group,
                "changes": len(ch),
                "faults": len(fl),
                "precision": tp / max(1, len(blocked)),
                "recall": tp / max(1, total_faulty),
                "bad_block_rate": fp / max(1, total_safe),
                "blocked_risk_share": blocked_risk / max(1e-9, total_risk),
                "mean_score": mean([e["risk_score"] for e in ev]),
            }
        )
    return rows


def ablation_rows(changes: list[dict], faults: list[dict], full_rows: list[dict], threshold: int = 5) -> list[dict]:
    full_eval = evaluate_thresholds(changes, faults, full_rows, [threshold])[0]
    rows = [
        {
            "configuration": "full pipeline",
            "blocked_risk_share": full_eval["blocked_risk_share"],
            "risk_loss": 0.0,
            "change_recall": full_eval["change_recall"],
            "precision": full_eval["precision"],
            "false_discovery_rate": full_eval["false_discovery_rate"],
            "reviewed_share": full_eval["reviewed_share"],
            "tp_changes": full_eval["tp_changes"],
            "fp_changes": full_eval["fp_changes"],
            "fn_changes": full_eval["fn_changes"],
            "tn_changes": full_eval["tn_changes"],
            "localization": full_eval["localization"],
            "mean_runtime": full_eval["mean_runtime"],
        }
    ]
    for stage in STAGES:
        active = set(STAGES) - {stage}
        ev = simulate_evidence(changes, faults, active)
        erow = evaluate_thresholds(changes, faults, ev, [threshold])[0]
        rows.append(
            {
                "configuration": f"without {STAGE_LABELS[stage]}",
                "blocked_risk_share": erow["blocked_risk_share"],
                "risk_loss": full_eval["blocked_risk_share"] - erow["blocked_risk_share"],
                "change_recall": erow["change_recall"],
                "precision": erow["precision"],
                "false_discovery_rate": erow["false_discovery_rate"],
                "reviewed_share": erow["reviewed_share"],
                "tp_changes": erow["tp_changes"],
                "fp_changes": erow["fp_changes"],
                "fn_changes": erow["fn_changes"],
                "tn_changes": erow["tn_changes"],
                "localization": erow["localization"],
                "mean_runtime": erow["mean_runtime"],
            }
        )
    rows.sort(key=lambda r: (r["configuration"] != "full pipeline", -r["risk_loss"]))
    return rows


def capacity_rows(changes: list[dict], faults: list[dict], evidence: list[dict], threshold: int = 5) -> list[dict]:
    total_risk = sum(f["risk_weight"] for f in faults)
    rows: list[dict] = []
    blocked = [e for e in evidence if e["risk_score"] >= threshold]
    ranked = sorted(blocked, key=lambda e: (-e["risk_score"], e["change_id"]))
    for capacity in CAPACITIES:
        if capacity == 0:
            reviewed = ranked
        else:
            reviewed = ranked[:capacity]
        reviewed_ids = {e["change_id"] for e in reviewed}
        blocked_risk = sum(f["risk_weight"] for f in faults if f["change_id"] in reviewed_ids)
        high = sum(f["risk_weight"] for f in faults if f["change_id"] in reviewed_ids and f["severity"] >= 4)
        high_total = sum(f["risk_weight"] for f in faults if f["severity"] >= 4)
        rows.append(
            {
                "capacity": "all" if capacity == 0 else capacity,
                "reviewed_changes": len(reviewed),
                "blocked_risk_share": blocked_risk / total_risk,
                "high_risk_blocked_share": high / max(1e-9, high_total),
                "mean_score": mean([e["risk_score"] for e in reviewed]) if reviewed else 0.0,
            }
        )
    return rows


def severity_rows(faults: list[dict], evidence: list[dict], threshold: int = 5) -> list[dict]:
    blocked_ids = {e["change_id"] for e in evidence if e["risk_score"] >= threshold}
    rows: list[dict] = []
    for level in SEVERITY_LEVELS:
        subset = [f for f in faults if f["severity"] >= level]
        total = sum(f["risk_weight"] for f in subset)
        blocked = sum(f["risk_weight"] for f in subset if f["change_id"] in blocked_ids)
        rows.append(
            {
                "min_severity": level,
                "faults": len(subset),
                "blocked_risk_share": blocked / max(1e-9, total),
            }
        )
    return rows


def severity_threshold_matrix(faults: list[dict], evidence: list[dict], thresholds: list[int] = [3, 5, 8, 11, 14]) -> list[dict]:
    rows: list[dict] = []
    for level in SEVERITY_LEVELS:
        subset = [f for f in faults if f["severity"] >= level]
        total = sum(f["risk_weight"] for f in subset)
        row = {"min_severity": level, "faults": len(subset)}
        for threshold in thresholds:
            blocked_ids = {e["change_id"] for e in evidence if e["risk_score"] >= threshold}
            blocked = sum(f["risk_weight"] for f in subset if f["change_id"] in blocked_ids)
            row[f"t{threshold}"] = blocked / max(1e-9, total)
        rows.append(row)
    return rows


def cost_rows(threshold_rows: list[dict], total_review_burden: float) -> list[dict]:
    scenarios = [
        ("risk-averse", 1.00, 0.10, 0.10),
        ("balanced", 0.65, 0.35, 0.15),
        ("review-limited", 0.32, 0.95, 0.12),
        ("false-block-sensitive", 0.45, 0.25, 1.20),
    ]
    rows: list[dict] = []
    for name, escaped_weight, review_weight, bad_block_weight in scenarios:
        best = None
        for r in threshold_rows:
            review_load = (r["blocked_changes"] * r["mean_adjudication"]) / max(1e-12, total_review_burden)
            loss = (
                escaped_weight * r["escaped_risk_share"]
                + review_weight * review_load
                + bad_block_weight * r["bad_block_rate"]
            )
            row = {
                "scenario": name,
                "threshold": r["threshold"],
                "expected_loss": loss,
                "blocked_risk_share": r["blocked_risk_share"],
                "mean_adjudication": r["mean_adjudication"],
                "bad_block_rate": r["bad_block_rate"],
                "review_load": review_load,
            }
            if best is None or loss < best["expected_loss"]:
                best = row
        rows.append(best)
    return rows


def fault_mix_rows(faults: list[dict]) -> list[dict]:
    total = sum(f["risk_weight"] for f in faults)
    rows = []
    for ft in FAULT_TYPES:
        subset = [f for f in faults if f["fault_type"] == ft]
        rows.append(
            {
                "fault_type": ft,
                "faults": len(subset),
                "mean_severity": mean([f["severity"] for f in subset]) if subset else 0.0,
                "risk_share": sum(f["risk_weight"] for f in subset) / max(1e-9, total),
            }
        )
    rows.sort(key=lambda r: -r["risk_share"])
    return rows


def period_fault_mix_rows(faults: list[dict]) -> list[dict]:
    rows = []
    for period in PERIODS:
        subset = [f for f in faults if f["period"] == period]
        total = sum(f["risk_weight"] for f in subset)
        row = {"period": period, "faults": len(subset)}
        for ft in FAULT_TYPES:
            risk = sum(f["risk_weight"] for f in subset if f["fault_type"] == ft)
            row[ft] = risk / max(1e-9, total)
        rows.append(row)
    return rows


def stress_profile_rows(changes: list[dict], faults: list[dict], threshold: int = 5) -> list[dict]:
    rows = []
    base_ev = simulate_evidence(changes, faults, profile="baseline")
    base = evaluate_thresholds(changes, faults, base_ev, [threshold])[0]
    for profile in STRESS_PROFILES:
        ev = simulate_evidence(changes, faults, profile=profile)
        erow = evaluate_thresholds(changes, faults, ev, [threshold])[0]
        rows.append(
            {
                "profile": profile,
                "blocked_risk_share": erow["blocked_risk_share"],
                "risk_delta": erow["blocked_risk_share"] - base["blocked_risk_share"],
                "change_recall": erow["change_recall"],
                "bad_block_rate": erow["bad_block_rate"],
                "localization": erow["localization"],
            }
        )
    return rows


def train_test_rows(changes: list[dict], faults: list[dict], evidence: list[dict]) -> list[dict]:
    train_periods = {"baseline", "policy-burst"}
    test_periods = {"dependency-burst", "semantic-drift"}
    train_changes = [c for c in changes if c["period"] in train_periods]
    test_changes = [c for c in changes if c["period"] in test_periods]
    train_ids = {c["change_id"] for c in train_changes}
    test_ids = {c["change_id"] for c in test_changes}
    train_faults = [f for f in faults if f["change_id"] in train_ids]
    test_faults = [f for f in faults if f["change_id"] in test_ids]
    ev_by_id = {e["change_id"]: e for e in evidence}
    train_ev = [ev_by_id[c["change_id"]] for c in train_changes]
    test_ev = [ev_by_id[c["change_id"]] for c in test_changes]
    train_thresholds = evaluate_thresholds(train_changes, train_faults, train_ev)
    costs = cost_rows(train_thresholds, sum(row["adjudication_items"] for row in train_ev))
    selected = {c["scenario"]: c["threshold"] for c in costs}
    rows = []
    for scenario, threshold in selected.items():
        train_eval = evaluate_thresholds(train_changes, train_faults, train_ev, [threshold])[0]
        test_eval = evaluate_thresholds(test_changes, test_faults, test_ev, [threshold])[0]
        rows.append(
            {
                "scenario": scenario,
                "threshold": threshold,
                "train_risk": train_eval["blocked_risk_share"],
                "test_risk": test_eval["blocked_risk_share"],
                "test_recall": test_eval["change_recall"],
                "test_bad_block": test_eval["bad_block_rate"],
            }
        )
    return rows


def threshold_group_matrix(changes: list[dict], faults: list[dict], evidence: list[dict], field: str, thresholds: list[int] = [3, 5, 8, 11, 14]) -> list[dict]:
    groups = sorted({c[field] for c in changes})
    ev_by_id = {e["change_id"]: e for e in evidence}
    rows = []
    for group in groups:
        ch = [c for c in changes if c[field] == group]
        ids = {c["change_id"] for c in ch}
        fl = [f for f in faults if f["change_id"] in ids]
        ev = [ev_by_id[c["change_id"]] for c in ch]
        row = {field: group}
        evals = evaluate_thresholds(ch, fl, ev, thresholds)
        for erow in evals:
            row[f"t{erow['threshold']}"] = erow["blocked_risk_share"]
        rows.append(row)
    return rows


def threshold_stress_matrix(changes: list[dict], faults: list[dict], thresholds: list[int] = [3, 5, 8, 11, 14]) -> list[dict]:
    rows = []
    for profile in STRESS_PROFILES:
        ev = simulate_evidence(changes, faults, profile=profile)
        evals = evaluate_thresholds(changes, faults, ev, thresholds)
        row = {"profile": profile}
        for erow in evals:
            row[f"t{erow['threshold']}"] = erow["blocked_risk_share"]
        rows.append(row)
    return rows


def stage_fault_coverage_rows(changes: list[dict], faults: list[dict]) -> list[dict]:
    total_by_type = {ft: sum(1 for f in faults if f["fault_type"] == ft) for ft in FAULT_TYPES}
    rows = []
    for stage in STAGES:
        active = {stage}
        ev = simulate_evidence(changes, faults, active)
        detected_by_change = {e["change_id"]: e["detected_faults"] for e in ev}
        # Recompute at fault granularity deterministically to avoid ambiguity from change aggregates.
        row = {"stage": STAGE_LABELS[stage]}
        for ft in FAULT_TYPES:
            detected = 0
            for f in faults:
                if f["fault_type"] != ft:
                    continue
                p = STAGE_COVERAGE[stage][ft]
                if stable_float("detect", f["change_id"], f["fault_id"], stage) < p:
                    detected += 1
            row[ft] = detected / max(1, total_by_type[ft])
        rows.append(row)
    return rows


def capacity_by_threshold_rows(changes: list[dict], faults: list[dict], evidence: list[dict], thresholds: list[int] = [3, 5, 8, 11], capacities: list[int] = [100, 200, 300, 500, 800]) -> list[dict]:
    total_risk = sum(f["risk_weight"] for f in faults)
    rows = []
    for threshold in thresholds:
        blocked = [e for e in evidence if e["risk_score"] >= threshold]
        ranked = sorted(blocked, key=lambda e: (-e["risk_score"], e["change_id"]))
        for capacity in capacities:
            reviewed = ranked[: min(capacity, len(ranked))]
            ids = {e["change_id"] for e in reviewed}
            rows.append(
                {
                    "threshold": threshold,
                    "capacity": capacity,
                    "reviewed_changes": len(reviewed),
                    "blocked_risk_share": sum(f["risk_weight"] for f in faults if f["change_id"] in ids) / total_risk,
                }
            )
    return rows


def cost_loss_curve_rows(threshold_rows: list[dict], total_review_burden: float) -> list[dict]:
    scenarios = [
        ("risk-averse", 1.00, 0.10, 0.10),
        ("balanced", 0.65, 0.35, 0.15),
        ("review-limited", 0.32, 0.95, 0.12),
        ("false-block-sensitive", 0.45, 0.25, 1.20),
    ]
    rows = []
    for name, escaped_weight, review_weight, bad_block_weight in scenarios:
        for r in threshold_rows:
            review_load = (r["blocked_changes"] * r["mean_adjudication"]) / max(1e-12, total_review_burden)
            rows.append(
                {
                    "scenario": name,
                    "threshold": r["threshold"],
                    "expected_loss": escaped_weight * r["escaped_risk_share"] + review_weight * review_load + bad_block_weight * r["bad_block_rate"],
                }
            )
    return rows


def bootstrap_rows(changes: list[dict], faults: list[dict], evidence: list[dict], thresholds: list[int] = [1, 3, 5, 8], reps: int = 300) -> list[dict]:
    by_change = {c["change_id"]: c for c in changes}
    ev_by_change = {e["change_id"]: e for e in evidence}
    fault_by_change: dict[str, list[dict]] = defaultdict(list)
    for f in faults:
        fault_by_change[f["change_id"]].append(f)
    ids = [c["change_id"] for c in changes]
    values: dict[int, list[tuple[float, float]]] = defaultdict(list)
    for rep in range(reps):
        sample = [ids[stable_int("boot", rep, i, modulo=len(ids))] for i in range(len(ids))]
        sample_changes = [dict(by_change[cid]) for cid in sample]
        sample_faults = []
        for idx, cid in enumerate(sample):
            for f in fault_by_change[cid]:
                nf = dict(f)
                nf["change_id"] = f"{cid}_b{idx}"
                sample_faults.append(nf)
            sample_changes[idx]["change_id"] = f"{cid}_b{idx}"
        sample_evidence = []
        for idx, cid in enumerate(sample):
            ne = dict(ev_by_change[cid])
            ne["change_id"] = f"{cid}_b{idx}"
            sample_evidence.append(ne)
        erows = evaluate_thresholds(sample_changes, sample_faults, sample_evidence, thresholds)
        for r in erows:
            values[r["threshold"]].append((r["blocked_risk_share"], r["change_recall"]))
    rows = []
    for t in thresholds:
        br = sorted(v[0] for v in values[t])
        cr = sorted(v[1] for v in values[t])
        rows.append(
            {
                "threshold": t,
                "risk_mean": mean(br),
                "risk_low": percentile(br, 0.025),
                "risk_high": percentile(br, 0.975),
                "recall_mean": mean(cr),
                "recall_low": percentile(cr, 0.025),
                "recall_high": percentile(cr, 0.975),
            }
        )
    return rows


def percentile(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    pos = p * (len(vals) - 1)
    low = int(math.floor(pos))
    high = int(math.ceil(pos))
    if low == high:
        return vals[low]
    return vals[low] * (high - pos) + vals[high] * (pos - low)


def write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    with path.open("w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def fmt(x: object) -> str:
    if isinstance(x, float):
        return f"{x:.3f}"
    return str(x)


def write_latex_table(path: Path, rows: list[dict], columns: list[str], header: list[str], width: str | None = None) -> None:
    spec = "l" + "r" * (len(columns) - 1)
    if width:
        lines = [f"\\begin{{tabular*}}{{{width}}}{{@{{}}@{{\\extracolsep{{\\fill}}}}{spec}@{{}}}}", "\\toprule"]
        end = "\\end{tabular*}"
    else:
        lines = ["\\begin{tabular}{" + spec + "}", "\\toprule"]
        end = "\\end{tabular}"
    lines.append(" & ".join(header) + "\\\\")
    lines.append("\\midrule")
    for r in rows:
        lines.append(" & ".join(fmt(r[c]).replace("_", "\\_") for c in columns) + "\\\\")
    lines.append("\\bottomrule")
    lines.append(end)
    path.write_text("\n".join(lines) + "\n")


def write_tables(thresholds: list[dict], ablations: list[dict], domain: list[dict], ctype: list[dict], period: list[dict], fault_mix: list[dict], period_fault_mix: list[dict], capacity: list[dict], severity: list[dict], costs: list[dict], stress: list[dict], train_test: list[dict], domain_matrix: list[dict], period_matrix: list[dict], stress_matrix: list[dict], severity_threshold: list[dict], stage_fault: list[dict], capacity_threshold: list[dict], bootstrap: list[dict]) -> None:
    write_latex_table(
        TABLE_DIR / "threshold_sweep.tex",
        thresholds,
        ["threshold", "blocked_changes", "precision", "change_recall", "bad_block_rate", "blocked_risk_share", "mean_adjudication", "localization"],
        ["Threshold", "Blocks", "Precision", "Recall", "Bad block", "Risk blocked", "Adj.", "Localization"],
    )
    write_latex_table(
        TABLE_DIR / "stage_ablation.tex",
        ablations,
        ["configuration", "blocked_risk_share", "risk_loss", "change_recall", "localization", "mean_runtime"],
        ["Configuration", "Risk blocked", "Loss", "Recall", "Localization", "Runtime"],
    )
    write_latex_table(
        TABLE_DIR / "domain_breakdown.tex",
        domain,
        ["domain", "changes", "faults", "recall", "bad_block_rate", "blocked_risk_share"],
        ["Domain", "Changes", "Faults", "Recall", "Bad block", "Risk blocked"],
    )
    group_rows = []
    for row in domain:
        group_rows.append(
            {
                "group": "domain",
                "category": row["domain"],
                "changes": row["changes"],
                "faults": row["faults"],
                "recall": row["recall"],
                "bad_block_rate": row["bad_block_rate"],
                "blocked_risk_share": row["blocked_risk_share"],
            }
        )
    for row in ctype:
        group_rows.append(
            {
                "group": "change type",
                "category": row["change_type"],
                "changes": row["changes"],
                "faults": row["faults"],
                "recall": row["recall"],
                "bad_block_rate": row["bad_block_rate"],
                "blocked_risk_share": row["blocked_risk_share"],
            }
        )
    write_latex_table(
        TABLE_DIR / "group_breakdown.tex",
        group_rows,
        ["group", "category", "changes", "faults", "recall", "bad_block_rate", "blocked_risk_share"],
        ["Group", "Category", "Chg.", "Faults", "Recall", "Bad blk", "Risk blk"],
        width="\\textwidth",
    )
    write_latex_table(
        TABLE_DIR / "change_type_breakdown.tex",
        ctype,
        ["change_type", "changes", "faults", "recall", "bad_block_rate", "blocked_risk_share"],
        ["Change type", "Changes", "Faults", "Recall", "Bad block", "Risk blocked"],
    )
    write_latex_table(
        TABLE_DIR / "period_breakdown.tex",
        period,
        ["period", "changes", "faults", "recall", "bad_block_rate", "blocked_risk_share"],
        ["Period", "Changes", "Faults", "Recall", "Bad block", "Risk blocked"],
    )
    period_by_name = {r["period"]: r for r in period}
    period_summary = []
    for row in period_matrix:
        base = period_by_name[row["period"]]
        period_summary.append(
            {
                "period": row["period"],
                "changes": base["changes"],
                "faults": base["faults"],
                "recall": base["recall"],
                "bad_block_rate": base["bad_block_rate"],
                "t3": row["t3"],
                "t5": row["t5"],
                "t8": row["t8"],
                "t11": row["t11"],
                "t14": row["t14"],
            }
        )
    write_latex_table(
        TABLE_DIR / "period_calibration_summary.tex",
        period_summary,
        ["period", "changes", "faults", "recall", "bad_block_rate", "t3", "t5", "t8", "t11", "t14"],
        ["Period", "Chg.", "Faults", "Recall", "Bad blk", "T3", "T5", "T8", "T11", "T14"],
        width="\\textwidth",
    )
    write_latex_table(
        TABLE_DIR / "fault_mix.tex",
        fault_mix,
        ["fault_type", "faults", "mean_severity", "risk_share"],
        ["Fault type", "Faults", "Mean severity", "Risk share"],
    )
    write_latex_table(
        TABLE_DIR / "period_fault_mix.tex",
        period_fault_mix,
        ["period", "faults"] + FAULT_TYPES,
        ["Period", "Faults"] + [ft.title() for ft in FAULT_TYPES],
    )
    write_latex_table(
        TABLE_DIR / "capacity_sensitivity.tex",
        capacity,
        ["capacity", "reviewed_changes", "blocked_risk_share", "high_risk_blocked_share", "mean_score"],
        ["Capacity", "Reviewed", "Risk blocked", "High-risk blocked", "Mean score"],
    )
    write_latex_table(
        TABLE_DIR / "severity_sensitivity.tex",
        severity,
        ["min_severity", "faults", "blocked_risk_share"],
        ["Min. severity", "Faults", "Risk blocked"],
    )
    write_latex_table(
        TABLE_DIR / "cost_scenarios.tex",
        costs,
        ["scenario", "threshold", "expected_loss", "blocked_risk_share", "review_load", "bad_block_rate"],
        ["Scenario", "Threshold", "Loss", "Risk blocked", "Review load", "Bad block"],
    )
    train_by_scenario = {r["scenario"]: r for r in train_test}
    scenario_labels = {
        "risk-averse": "risk-averse",
        "balanced": "balanced",
        "review-limited": "review-lim.",
        "false-block-sensitive": "false-block-sens.",
    }
    scenario_rows = []
    for row in costs:
        test = train_by_scenario[row["scenario"]]
        scenario_rows.append(
            {
                "scenario_label": scenario_labels[row["scenario"]],
                "threshold": row["threshold"],
                "expected_loss": row["expected_loss"],
                "blocked_risk_share": row["blocked_risk_share"],
                "review_load": row["review_load"],
                "bad_block_rate": row["bad_block_rate"],
                "test_risk": test["test_risk"],
                "test_recall": test["test_recall"],
                "test_bad_block": test["test_bad_block"],
            }
        )
    write_latex_table(
        TABLE_DIR / "scenario_calibration_summary.tex",
        scenario_rows,
        ["scenario_label", "threshold", "expected_loss", "blocked_risk_share", "review_load", "bad_block_rate", "test_risk", "test_recall", "test_bad_block"],
        ["Scenario", "T", "Loss", "Risk blk", "Review", "Bad blk", "Test risk", "Test rec.", "Test bad"],
        width="\\textwidth",
    )
    write_latex_table(
        TABLE_DIR / "stress_profiles.tex",
        stress,
        ["profile", "blocked_risk_share", "risk_delta", "change_recall", "bad_block_rate", "localization"],
        ["Profile", "Risk blocked", "Delta", "Recall", "Bad block", "Localization"],
    )
    stress_by_name = {r["profile"]: r for r in stress}
    stress_summary = []
    for row in stress_matrix:
        base = stress_by_name[row["profile"]]
        stress_summary.append(
            {
                "profile": row["profile"],
                "recall": base["change_recall"],
                "bad_block_rate": base["bad_block_rate"],
                "localization": base["localization"],
                "t3": row["t3"],
                "t5": row["t5"],
                "t8": row["t8"],
                "t11": row["t11"],
                "t14": row["t14"],
            }
        )
    write_latex_table(
        TABLE_DIR / "stress_calibration_summary.tex",
        stress_summary,
        ["profile", "recall", "bad_block_rate", "localization", "t3", "t5", "t8", "t11", "t14"],
        ["Profile", "Recall", "Bad blk", "Loc.", "T3", "T5", "T8", "T11", "T14"],
        width="\\textwidth",
    )
    matrix_cols = ["t3", "t5", "t8", "t11", "t14"]
    matrix_header = ["T=3", "T=5", "T=8", "T=11", "T=14"]
    write_latex_table(
        TABLE_DIR / "threshold_period_matrix.tex",
        period_matrix,
        ["period"] + matrix_cols,
        ["Period"] + matrix_header,
    )
    write_latex_table(
        TABLE_DIR / "domain_threshold_matrix.tex",
        domain_matrix,
        ["domain"] + matrix_cols,
        ["Domain"] + matrix_header,
    )
    write_latex_table(
        TABLE_DIR / "threshold_stress_matrix.tex",
        stress_matrix,
        ["profile"] + matrix_cols,
        ["Profile"] + matrix_header,
    )
    write_latex_table(
        TABLE_DIR / "severity_threshold_matrix.tex",
        severity_threshold,
        ["min_severity", "faults"] + matrix_cols,
        ["Min. sev.", "Faults", "T3", "T5", "T8", "T11", "T14"],
        width="\\textwidth",
    )
    write_latex_table(
        TABLE_DIR / "stage_fault_coverage.tex",
        stage_fault,
        ["stage"] + FAULT_TYPES,
        ["Stage", "Schema", "Sem.", "Sec.", "Policy", "Prov.", "Dep.", "Ambig."],
        width="\\textwidth",
    )
    write_latex_table(
        TABLE_DIR / "train_test_calibration.tex",
        train_test,
        ["scenario", "threshold", "train_risk", "test_risk", "test_recall", "test_bad_block"],
        ["Scenario", "Threshold", "Train risk", "Test risk", "Test recall", "Test bad block"],
    )
    b_rows = [
        {
            "threshold": r["threshold"],
            "risk_ci": f"{r['risk_mean']:.3f} [{r['risk_low']:.3f}, {r['risk_high']:.3f}]",
            "recall_ci": f"{r['recall_mean']:.3f} [{r['recall_low']:.3f}, {r['recall_high']:.3f}]",
        }
        for r in bootstrap
    ]
    write_latex_table(TABLE_DIR / "bootstrap_ci.tex", b_rows, ["threshold", "risk_ci", "recall_ci"], ["Threshold", "Risk blocked", "Recall"])


def plot_figures(thresholds: list[dict], ablations: list[dict], domain: list[dict], period: list[dict], fault_mix: list[dict], period_fault_mix: list[dict], capacity: list[dict], costs: list[dict], stress: list[dict], severity: list[dict], domain_matrix: list[dict], period_matrix: list[dict], stress_matrix: list[dict], severity_threshold: list[dict], stage_fault: list[dict], capacity_threshold: list[dict], cost_loss_curves: list[dict]) -> None:
    plt.style.use("seaborn-v0_8-whitegrid")
    t = [r["threshold"] for r in thresholds]
    plt.figure(figsize=(7.0, 4.4))
    plt.plot(t, [r["change_recall"] for r in thresholds], marker="o", label="Change recall")
    plt.plot(t, [r["blocked_risk_share"] for r in thresholds], marker="s", label="Blocked risk")
    plt.plot(t, [r["high_risk_blocked_share"] for r in thresholds], marker="^", label="High-risk blocked")
    plt.xlabel("Risk threshold")
    plt.ylabel("Share")
    plt.ylim(0.45, 1.02)
    plt.legend()
    plt.tight_layout()
    plt.savefig(FIG_DIR / "threshold_recall_risk.pdf")
    plt.close()

    plt.figure(figsize=(7.0, 4.4))
    plt.plot(t, [r["mean_adjudication"] for r in thresholds], marker="o", label="Adjudication items")
    plt.plot(t, [r["bad_block_rate"] * 100 for r in thresholds], marker="s", label="Bad block rate (%)")
    plt.xlabel("Risk threshold")
    plt.ylabel("Operational burden")
    plt.legend()
    plt.tight_layout()
    plt.savefig(FIG_DIR / "threshold_workload.pdf")
    plt.close()

    fig, axes = plt.subplots(1, 2, figsize=(11.0, 4.2))
    axes[0].plot(t, [r["change_recall"] for r in thresholds], marker="o", label="Change recall")
    axes[0].plot(t, [r["blocked_risk_share"] for r in thresholds], marker="s", label="Blocked risk")
    axes[0].plot(t, [r["high_risk_blocked_share"] for r in thresholds], marker="^", label="High-risk blocked")
    axes[0].set_xlabel("Risk threshold")
    axes[0].set_ylabel("Share")
    axes[0].set_ylim(0.45, 1.02)
    axes[0].set_title("(a) Detection and risk coverage", loc="left", fontsize=10)
    axes[0].legend(fontsize=8)
    axes[1].plot(t, [r["mean_adjudication"] for r in thresholds], marker="o", label="Adjudication items")
    axes[1].plot(t, [r["bad_block_rate"] * 100 for r in thresholds], marker="s", label="Bad block rate (%)")
    axes[1].set_xlabel("Risk threshold")
    axes[1].set_ylabel("Operational burden")
    axes[1].set_title("(b) Review burden", loc="left", fontsize=10)
    axes[1].legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "threshold_summary_panels.pdf")
    plt.close(fig)

    plt.figure(figsize=(6.6, 4.5))
    labels = [r["configuration"].replace("without ", "-") for r in ablations if r["configuration"] != "full pipeline"]
    vals = [r["risk_loss"] for r in ablations if r["configuration"] != "full pipeline"]
    plt.barh(labels, vals, color="#4C78A8")
    plt.xlabel("Blocked-risk loss vs full pipeline")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "stage_ablation_loss.pdf")
    plt.close()

    plt.figure(figsize=(6.8, 4.4))
    plt.scatter([r["bad_block_rate"] for r in thresholds], [r["blocked_risk_share"] for r in thresholds], s=[60 + r["mean_adjudication"] * 40 for r in thresholds])
    for r in thresholds:
        plt.annotate(str(r["threshold"]), (r["bad_block_rate"], r["blocked_risk_share"]), xytext=(4, 4), textcoords="offset points")
    plt.xlabel("Bad block rate")
    plt.ylabel("Blocked risk share")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "risk_burden_frontier.pdf")
    plt.close()

    plt.figure(figsize=(7.0, 4.4))
    plt.bar([r["domain"] for r in domain], [r["blocked_risk_share"] for r in domain], color="#59A14F")
    plt.xticks(rotation=25, ha="right")
    plt.ylabel("Blocked risk share at threshold 5")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "domain_risk_coverage.pdf")
    plt.close()

    thresholds_for_matrix = [3, 5, 8, 11, 14]
    plt.figure(figsize=(7.4, 4.6))
    for row in domain_matrix:
        plt.plot(thresholds_for_matrix, [row[f"t{threshold}"] for threshold in thresholds_for_matrix], marker="o", label=row["domain"])
    plt.xlabel("Risk threshold")
    plt.ylabel("Blocked risk share")
    plt.xticks(thresholds_for_matrix)
    plt.ylim(0.70, 1.01)
    plt.legend(ncol=2, fontsize=8)
    plt.tight_layout()
    plt.savefig(FIG_DIR / "domain_threshold_lines.pdf")
    plt.close()

    plt.figure(figsize=(7.0, 4.4))
    plt.bar([r["period"] for r in period], [r["blocked_risk_share"] for r in period], color="#B07AA1")
    plt.xticks(rotation=15, ha="right")
    plt.ylabel("Blocked risk share at threshold 5")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "period_risk_coverage.pdf")
    plt.close()

    fig, ax = plt.subplots(figsize=(8.0, 4.2))
    period_fault_matrix = [[row[ft] for ft in FAULT_TYPES] for row in period_fault_mix]
    im = ax.imshow(period_fault_matrix, cmap="magma", vmin=0, vmax=max(max(row) for row in period_fault_matrix))
    ax.set_xticks(range(len(FAULT_TYPES)), [ft.title() for ft in FAULT_TYPES], rotation=35, ha="right")
    ax.set_yticks(range(len(PERIODS)), [row["period"] for row in period_fault_mix])
    for i, row in enumerate(period_fault_matrix):
        for j, val in enumerate(row):
            ax.text(j, i, f"{val:.2f}", ha="center", va="center", fontsize=7, color="black" if val > 0.30 else "white")
    fig.colorbar(im, ax=ax, fraction=0.030, pad=0.02, label="Within-period risk share")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "period_fault_mix_heatmap.pdf")
    plt.close()

    plt.figure(figsize=(7.0, 4.4))
    plt.bar([r["fault_type"] for r in fault_mix], [r["risk_share"] for r in fault_mix], color="#E15759")
    plt.xticks(rotation=25, ha="right")
    plt.ylabel("Share of total injected risk")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "fault_mix_risk.pdf")
    plt.close()

    plt.figure(figsize=(7.0, 4.4))
    x = [str(r["capacity"]) for r in capacity]
    plt.plot(x, [r["blocked_risk_share"] for r in capacity], marker="o", label="All risk")
    plt.plot(x, [r["high_risk_blocked_share"] for r in capacity], marker="s", label="High-risk")
    plt.xlabel("Review capacity")
    plt.ylabel("Blocked risk share")
    plt.legend()
    plt.tight_layout()
    plt.savefig(FIG_DIR / "capacity_curve.pdf")
    plt.close()

    plt.figure(figsize=(6.6, 4.4))
    plt.plot([r["min_severity"] for r in severity], [r["blocked_risk_share"] for r in severity], marker="o")
    plt.xlabel("Minimum severity")
    plt.ylabel("Blocked risk share")
    plt.ylim(0.75, 1.0)
    plt.tight_layout()
    plt.savefig(FIG_DIR / "severity_curve.pdf")
    plt.close()

    plt.figure(figsize=(7.2, 4.5))
    for threshold in thresholds_for_matrix:
        plt.plot(
            [r["min_severity"] for r in severity_threshold],
            [r[f"t{threshold}"] for r in severity_threshold],
            marker="o",
            label=f"T{threshold}",
        )
    plt.xlabel("Minimum severity")
    plt.ylabel("Blocked risk share")
    plt.xticks(SEVERITY_LEVELS)
    plt.ylim(0.70, 1.01)
    plt.legend(ncol=3, fontsize=8)
    plt.tight_layout()
    plt.savefig(FIG_DIR / "severity_threshold_lines.pdf")
    plt.close()

    plt.figure(figsize=(6.8, 4.4))
    plt.bar([r["scenario"] for r in costs], [r["threshold"] for r in costs], color="#F28E2B")
    plt.xticks(rotation=20, ha="right")
    plt.ylabel("Selected threshold")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "cost_scenario_thresholds.pdf")
    plt.close()

    plt.figure(figsize=(7.0, 4.4))
    plt.bar([r["profile"] for r in stress], [r["blocked_risk_share"] for r in stress], color="#76B7B2")
    plt.xticks(rotation=20, ha="right")
    plt.ylabel("Blocked risk share at threshold 5")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "stress_profile_risk.pdf")
    plt.close()

    plt.figure(figsize=(7.2, 4.5))
    for row in period_matrix:
        plt.plot(thresholds_for_matrix, [row[f"t{t}"] for t in thresholds_for_matrix], marker="o", label=row["period"])
    plt.xlabel("Risk threshold")
    plt.ylabel("Blocked risk share")
    plt.xticks(thresholds_for_matrix)
    plt.ylim(0.78, 1.01)
    plt.legend(ncol=2, fontsize=8)
    plt.tight_layout()
    plt.savefig(FIG_DIR / "period_threshold_lines.pdf")
    plt.close()

    plt.figure(figsize=(7.2, 4.5))
    for row in stress_matrix:
        plt.plot(thresholds_for_matrix, [row[f"t{t}"] for t in thresholds_for_matrix], marker="o", label=row["profile"])
    plt.xlabel("Risk threshold")
    plt.ylabel("Blocked risk share")
    plt.xticks(thresholds_for_matrix)
    plt.ylim(0.78, 1.01)
    plt.legend(ncol=2, fontsize=8)
    plt.tight_layout()
    plt.savefig(FIG_DIR / "stress_threshold_lines.pdf")
    plt.close()

    fig, ax = plt.subplots(figsize=(8.0, 4.8))
    matrix = [[row[ft] for ft in FAULT_TYPES] for row in stage_fault]
    im = ax.imshow(matrix, cmap="viridis", vmin=0, vmax=1)
    ax.set_xticks(range(len(FAULT_TYPES)), [ft.title() for ft in FAULT_TYPES], rotation=35, ha="right")
    ax.set_yticks(range(len(STAGES)), [row["stage"] for row in stage_fault])
    for i, row in enumerate(matrix):
        for j, val in enumerate(row):
            ax.text(j, i, f"{val:.2f}", ha="center", va="center", fontsize=7, color="white" if val < 0.55 else "black")
    fig.colorbar(im, ax=ax, fraction=0.030, pad=0.02, label="Fault coverage")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "stage_fault_heatmap.pdf")
    plt.close()

    plt.figure(figsize=(7.2, 4.5))
    for threshold in sorted({r["threshold"] for r in capacity_threshold}):
        rows = [r for r in capacity_threshold if r["threshold"] == threshold]
        plt.plot([r["capacity"] for r in rows], [r["blocked_risk_share"] for r in rows], marker="o", label=f"T={threshold}")
    plt.xlabel("Review capacity")
    plt.ylabel("Reviewed blocked risk share")
    plt.legend(ncol=2, fontsize=8)
    plt.tight_layout()
    plt.savefig(FIG_DIR / "capacity_threshold_lines.pdf")
    plt.close()

    fig, axes = plt.subplots(1, 2, figsize=(11.0, 4.2))
    x = [str(r["capacity"]) for r in capacity]
    axes[0].plot(x, [r["blocked_risk_share"] for r in capacity], marker="o", label="All risk")
    axes[0].plot(x, [r["high_risk_blocked_share"] for r in capacity], marker="s", label="High-risk")
    axes[0].set_xlabel("Review capacity")
    axes[0].set_ylabel("Blocked risk share")
    axes[0].set_title("(a) Threshold-5 queue", loc="left", fontsize=10)
    axes[0].legend(fontsize=8)
    for threshold in sorted({r["threshold"] for r in capacity_threshold}):
        rows = [r for r in capacity_threshold if r["threshold"] == threshold]
        axes[1].plot([r["capacity"] for r in rows], [r["blocked_risk_share"] for r in rows], marker="o", label=f"T={threshold}")
    axes[1].set_xlabel("Review capacity")
    axes[1].set_ylabel("Reviewed blocked risk share")
    axes[1].set_title("(b) Capacity by threshold", loc="left", fontsize=10)
    axes[1].legend(ncol=2, fontsize=8)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "capacity_review_panels.pdf")
    plt.close(fig)

    plt.figure(figsize=(7.2, 4.5))
    for scenario in sorted({r["scenario"] for r in cost_loss_curves}):
        rows = [r for r in cost_loss_curves if r["scenario"] == scenario]
        plt.plot([r["threshold"] for r in rows], [r["expected_loss"] for r in rows], marker="o", label=scenario)
    plt.xlabel("Risk threshold")
    plt.ylabel("Expected loss")
    plt.legend(ncol=2, fontsize=8)
    plt.tight_layout()
    plt.savefig(FIG_DIR / "cost_loss_curves.pdf")
    plt.close()

    fig, axes = plt.subplots(1, 2, figsize=(11.0, 4.2))
    axes[0].bar([r["scenario"] for r in costs], [r["threshold"] for r in costs], color="#F28E2B")
    axes[0].tick_params(axis="x", labelrotation=20)
    axes[0].set_ylabel("Selected threshold")
    axes[0].set_title("(a) Selected threshold", loc="left", fontsize=10)
    for scenario in sorted({r["scenario"] for r in cost_loss_curves}):
        rows = [r for r in cost_loss_curves if r["scenario"] == scenario]
        axes[1].plot([r["threshold"] for r in rows], [r["expected_loss"] for r in rows], marker="o", label=scenario)
    axes[1].set_xlabel("Risk threshold")
    axes[1].set_ylabel("Expected loss")
    axes[1].set_title("(b) Loss curve", loc="left", fontsize=10)
    axes[1].legend(ncol=2, fontsize=8)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "cost_scenario_panels.pdf")
    plt.close(fig)


def write_outputs(changes: list[dict], faults: list[dict], evidence: list[dict], thresholds: list[dict], ablations: list[dict], domain: list[dict], ctype: list[dict], period: list[dict], fault_mix: list[dict], period_fault_mix: list[dict], capacity: list[dict], severity: list[dict], costs: list[dict], stress: list[dict], train_test: list[dict], domain_matrix: list[dict], period_matrix: list[dict], stress_matrix: list[dict], severity_threshold: list[dict], stage_fault: list[dict], capacity_threshold: list[dict], cost_loss_curves: list[dict], bootstrap: list[dict]) -> None:
    write_csv(DATA_DIR / "changes.csv", changes)
    write_csv(DATA_DIR / "faults.csv", faults)
    write_csv(RESULTS_DIR / "evidence_scores.csv", evidence)
    write_csv(RESULTS_DIR / "threshold_sweep.csv", thresholds)
    write_csv(RESULTS_DIR / "stage_ablation.csv", ablations)
    write_csv(RESULTS_DIR / "domain_breakdown.csv", domain)
    write_csv(RESULTS_DIR / "change_type_breakdown.csv", ctype)
    write_csv(RESULTS_DIR / "period_breakdown.csv", period)
    write_csv(RESULTS_DIR / "fault_mix.csv", fault_mix)
    write_csv(RESULTS_DIR / "period_fault_mix.csv", period_fault_mix)
    write_csv(RESULTS_DIR / "capacity_sensitivity.csv", capacity)
    write_csv(RESULTS_DIR / "severity_sensitivity.csv", severity)
    write_csv(RESULTS_DIR / "cost_scenarios.csv", costs)
    write_csv(RESULTS_DIR / "stress_profiles.csv", stress)
    write_csv(RESULTS_DIR / "train_test_calibration.csv", train_test)
    write_csv(RESULTS_DIR / "threshold_domain_matrix.csv", domain_matrix)
    write_csv(RESULTS_DIR / "threshold_period_matrix.csv", period_matrix)
    write_csv(RESULTS_DIR / "threshold_stress_matrix.csv", stress_matrix)
    write_csv(RESULTS_DIR / "severity_threshold_matrix.csv", severity_threshold)
    write_csv(RESULTS_DIR / "stage_fault_coverage.csv", stage_fault)
    write_csv(RESULTS_DIR / "capacity_by_threshold.csv", capacity_threshold)
    write_csv(RESULTS_DIR / "cost_loss_curves.csv", cost_loss_curves)
    write_csv(RESULTS_DIR / "bootstrap_ci.csv", bootstrap)
    summary = {
        "changes": len(changes),
        "faulty_changes": sum(1 for c in changes if c["fault_count"] > 0),
        "safe_changes": sum(1 for c in changes if c["fault_count"] == 0),
        "faults": len(faults),
        "total_risk_weight": round(sum(f["risk_weight"] for f in faults), 2),
        "thresholds": THRESHOLDS,
        "periods": PERIODS,
        "stress_profiles": list(STRESS_PROFILES),
    }
    (RESULTS_DIR / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")


def main() -> None:
    ensure_dirs()
    changes, faults = generate_changes()
    evidence = simulate_evidence(changes, faults)
    thresholds = evaluate_thresholds(changes, faults, evidence)
    threshold_focus = 5
    ablations = ablation_rows(changes, faults, evidence, threshold_focus)
    domain = group_metrics(changes, faults, evidence, threshold_focus, "domain")
    ctype = group_metrics(changes, faults, evidence, threshold_focus, "change_type")
    period = group_metrics(changes, faults, evidence, threshold_focus, "period")
    fault_mix = fault_mix_rows(faults)
    period_fault_mix = period_fault_mix_rows(faults)
    capacity = capacity_rows(changes, faults, evidence, threshold_focus)
    severity = severity_rows(faults, evidence, threshold_focus)
    total_review_burden = sum(row["adjudication_items"] for row in evidence)
    costs = cost_rows(thresholds, total_review_burden)
    stress = stress_profile_rows(changes, faults, threshold_focus)
    train_test = train_test_rows(changes, faults, evidence)
    domain_matrix = threshold_group_matrix(changes, faults, evidence, "domain")
    period_matrix = threshold_group_matrix(changes, faults, evidence, "period")
    stress_matrix = threshold_stress_matrix(changes, faults)
    severity_threshold = severity_threshold_matrix(faults, evidence)
    stage_fault = stage_fault_coverage_rows(changes, faults)
    capacity_threshold = capacity_by_threshold_rows(changes, faults, evidence)
    cost_loss_curves = cost_loss_curve_rows(thresholds, total_review_burden)
    bootstrap = bootstrap_rows(changes, faults, evidence)
    write_outputs(changes, faults, evidence, thresholds, ablations, domain, ctype, period, fault_mix, period_fault_mix, capacity, severity, costs, stress, train_test, domain_matrix, period_matrix, stress_matrix, severity_threshold, stage_fault, capacity_threshold, cost_loss_curves, bootstrap)
    print(json.dumps(json.loads((RESULTS_DIR / "summary.json").read_text()), indent=2))


if __name__ == "__main__":
    main()
