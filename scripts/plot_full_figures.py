#!/usr/bin/env python3
from __future__ import annotations

import csv
from pathlib import Path

import matplotlib.pyplot as plt


PAPER = Path(__file__).resolve().parents[1]
TABLES = PAPER / "tables"
FIGURES = PAPER / "figures"


def read_rows(name: str) -> list[dict[str, str]]:
    with (TABLES / name).open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def f(value: object) -> float:
    if value in ("", None):
        return 0.0
    return float(value)


def label(value: str) -> str:
    if value == "llm":
        return "adjudication"
    return value.replace("_", "\n").replace("-", "\n")


def save(fig: plt.Figure, name: str) -> None:
    FIGURES.mkdir(parents=True, exist_ok=True)
    # Keep rasterized artists inside otherwise-vector PDFs above the journal's
    # 300-dpi minimum.
    fig.savefig(FIGURES / f"{name}.pdf", dpi=320, bbox_inches="tight")
    fig.savefig(FIGURES / f"{name}.png", dpi=320, bbox_inches="tight")
    plt.close(fig)


def plot_threshold_tradeoff() -> None:
    rows = read_rows("threshold_operating_points.csv")
    x = [f(row["threshold"]) for row in rows]
    fig, ax = plt.subplots(figsize=(9.5, 4.8))
    ax.plot(x, [f(row["blocked_risk_pct"]) for row in rows], marker="o", linewidth=2.2, label="Held-change risk coverage")
    ax.plot(x, [f(row["high_risk_blocked_pct"]) for row in rows], marker="s", linewidth=2.2, label="High-severity held-change risk")
    ax.plot(x, [f(row["change_recall_pct"]) for row in rows], marker="^", linewidth=2.2, label="Faulty-change recall")
    ax.plot(x, [f(row["bad_block_rate_pct"]) for row in rows], marker="d", linewidth=2.0, label="Bad-block rate")
    ax.set_xlabel("Gate threshold")
    ax.set_ylabel("Percent")
    ax.set_ylim(-2, 105)
    ax.grid(alpha=0.25)
    # Keep the legend outside the data region so it does not obscure the
    # near-zero bad-block curve or its markers.
    ax.legend(
        frameon=False,
        loc="upper center",
        bbox_to_anchor=(0.5, -0.18),
        ncol=4,
    )
    fig.subplots_adjust(bottom=0.24)
    ax.set_title("Threshold selection trades escaped risk against review interruption")
    save(fig, "full_threshold_tradeoff")


def plot_workload_frontier() -> None:
    rows = read_rows("operating_point_frontier.csv")
    fig, ax = plt.subplots(figsize=(8.6, 4.8))
    ax.scatter([f(row["reviewed_changes"]) for row in rows], [f(row["blocked_risk_pct"]) for row in rows], s=65, color="#4c78a8")
    for row in rows:
        ax.annotate(row["threshold"], (f(row["reviewed_changes"]), f(row["blocked_risk_pct"])), textcoords="offset points", xytext=(5, 4), fontsize=8)
    ax.set_xlabel("Reviewed/blocked changes")
    ax.set_ylabel("Held-change risk coverage (%)")
    ax.set_ylim(35, 102)
    ax.grid(alpha=0.25)
    ax.set_title("Risk-burden frontier for gate thresholds")
    save(fig, "full_risk_burden_frontier")


def plot_operating_frontier() -> None:
    rows = read_rows("operating_point_frontier.csv")
    fig, ax = plt.subplots(figsize=(8.8, 4.8))
    x = [f(row["bad_block_rate_pct"]) for row in rows]
    y = [f(row["escaped_risk_pct"]) for row in rows]
    sizes = [35 + f(row["reviewed_changes"]) / 5 for row in rows]
    ax.scatter(x, y, s=sizes, color="#4c78a8", alpha=0.75, edgecolor="white", linewidth=0.8)
    for row in rows:
        ax.annotate(row["threshold"], (f(row["bad_block_rate_pct"]), f(row["escaped_risk_pct"])), textcoords="offset points", xytext=(5, 4), fontsize=8)
    ax.set_xlabel("Bad-block rate (%)")
    ax.set_ylabel("Escaped risk (%)")
    ax.grid(alpha=0.25)
    ax.set_title("Operating frontier separates interruption from escaped risk")
    save(fig, "full_operating_frontier")


def plot_stage_ablation() -> None:
    rows = [row for row in read_rows("stage_ablation_core.csv") if row["configuration"] != "full pipeline"]
    rows = sorted(rows, key=lambda row: f(row["risk_loss_pct"]), reverse=True)
    fig, ax = plt.subplots(figsize=(9.8, 4.8))
    y = list(range(len(rows)))
    ax.barh(y, [f(row["risk_loss_pct"]) for row in rows], color="#e45756")
    ax.set_yticks(y)
    ax.set_yticklabels([label(row["configuration"]) for row in rows], fontsize=8)
    ax.invert_yaxis()
    ax.set_xlabel("Held-change risk coverage loss (%)")
    ax.grid(axis="x", alpha=0.25)
    ax.set_title("Removing assurance stages reduces held-change risk coverage")
    save(fig, "full_stage_ablation_loss")


def plot_stage_fault_heatmap() -> None:
    rows = read_rows("stage_fault_coverage.csv")
    stages = [row["stage"] for row in rows]
    faults = [key for key in rows[0] if key != "stage"]
    data = [[100.0 * f(row[fault]) for fault in faults] for row in rows]
    fig, ax = plt.subplots(figsize=(10.2, 5.2))
    image = ax.imshow(data, cmap="YlGnBu", vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(range(len(faults)))
    ax.set_xticklabels([label(fault) for fault in faults], rotation=30, ha="right", fontsize=8)
    ax.set_yticks(range(len(stages)))
    ax.set_yticklabels([label(stage) for stage in stages], fontsize=8)
    for y, row in enumerate(data):
        for x, value in enumerate(row):
            ax.text(x, y, f"{value:.0f}", ha="center", va="center", fontsize=7, color="#1f1f1f")
    cbar = fig.colorbar(image, ax=ax)
    cbar.set_label("Coverage (%)")
    ax.set_title("Assurance stages specialize by fault family")
    save(fig, "full_stage_fault_heatmap")


def plot_capacity() -> None:
    rows = [row for row in read_rows("capacity_sensitivity_core.csv") if row["capacity"] != "all"]
    x = [f(row["reviewed_changes"]) for row in rows]
    fig, ax = plt.subplots(figsize=(8.8, 4.8))
    ax.plot(x, [f(row["blocked_risk_pct"]) for row in rows], marker="o", linewidth=2.2, label="Held-change risk coverage")
    ax.plot(x, [f(row["high_risk_blocked_pct"]) for row in rows], marker="s", linewidth=2.2, label="High-severity held-change risk")
    ax.set_xlabel("Review capacity")
    ax.set_ylabel("Percent")
    ax.set_ylim(0, 105)
    ax.grid(alpha=0.25)
    ax.legend(frameon=False, loc="lower right")
    ax.set_title("Limited review capacity leaves substantial residual risk")
    save(fig, "full_capacity_sensitivity")


def plot_capacity_targets() -> None:
    rows = [row for row in read_rows("capacity_targets.csv") if row["minimum_reviewed_changes"] != "not reached"]
    thresholds = sorted({int(row["threshold"]) for row in rows})
    fig, ax = plt.subplots(figsize=(8.8, 4.8))
    for threshold in thresholds:
        selected = [row for row in rows if int(row["threshold"]) == threshold]
        ax.plot(
            [f(row["risk_target_pct"]) for row in selected],
            [f(row["minimum_reviewed_changes"]) for row in selected],
            marker="o",
            linewidth=2.0,
            label=f"t={threshold}",
        )
    ax.set_xlabel("Held-change risk target (%)")
    ax.set_ylabel("Minimum reviewed changes")
    ax.grid(alpha=0.25)
    ax.legend(frameon=False, ncol=2)
    ax.set_title("Capacity needed to reach held-change risk coverage targets")
    save(fig, "full_capacity_targets")


def plot_domain_period() -> None:
    domain = read_rows("domain_breakdown_core.csv")
    period = read_rows("period_breakdown_core.csv")
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.6), sharey=True)
    ax1.bar(range(len(domain)), [f(row["blocked_risk_pct"]) for row in domain], color="#72b7b2")
    ax1.set_xticks(range(len(domain)))
    ax1.set_xticklabels([label(row["domain"]) for row in domain], rotation=35, ha="right", fontsize=8)
    ax1.set_ylabel("Held-change risk coverage (%)")
    ax1.set_title("Domain")
    ax1.grid(axis="y", alpha=0.25)
    ax2.bar(range(len(period)), [f(row["blocked_risk_pct"]) for row in period], color="#f58518")
    ax2.set_xticks(range(len(period)))
    ax2.set_xticklabels([label(row["period"]) for row in period], rotation=35, ha="right", fontsize=8)
    ax2.set_title("Period")
    ax2.grid(axis="y", alpha=0.25)
    fig.suptitle("Gate coverage varies across domains and drift periods")
    save(fig, "full_domain_period_coverage")


def plot_stress_profiles() -> None:
    rows = read_rows("stress_profiles_core.csv")
    fig, ax = plt.subplots(figsize=(8.8, 4.8))
    x = list(range(len(rows)))
    ax.bar(x, [f(row["blocked_risk_pct"]) for row in rows], color="#b279a2")
    ax.set_xticks(x)
    ax.set_xticklabels([label(row["profile"]) for row in rows], rotation=25, ha="right", fontsize=8)
    ax.set_ylim(80, 101)
    ax.set_ylabel("Held-change risk coverage (%)")
    ax.grid(axis="y", alpha=0.25)
    ax.set_title("Stress profiles expose threshold instability")
    save(fig, "full_stress_profile_coverage")


def plot_threshold_stability() -> None:
    rows = read_rows("threshold_stability_summary.csv")
    dimensions = ["domain", "period", "stress"]
    fig, ax = plt.subplots(figsize=(8.8, 4.8))
    for dimension in dimensions:
        selected = [row for row in rows if row["dimension"] == dimension]
        ax.plot(
            [f(row["threshold"]) for row in selected],
            [f(row["spread_pct"]) for row in selected],
            marker="o",
            linewidth=2.0,
            label=dimension,
        )
    ax.set_xlabel("Gate threshold")
    ax.set_ylabel("Held-change risk spread across groups (percentage points)")
    ax.grid(alpha=0.25)
    ax.legend(frameon=False)
    ax.set_title("Higher thresholds amplify deployment-specific drift")
    save(fig, "full_threshold_stability")


def plot_cost_scenarios() -> None:
    rows = read_rows("cost_scenarios_core.csv")
    fig, ax1 = plt.subplots(figsize=(8.8, 4.8))
    x = list(range(len(rows)))
    ax1.bar([i - 0.18 for i in x], [f(row["expected_loss"]) for row in rows], width=0.36, color="#4c78a8", label="Expected loss")
    ax2 = ax1.twinx()
    ax2.bar([i + 0.18 for i in x], [f(row["threshold"]) for row in rows], width=0.36, color="#f58518", label="Threshold")
    ax1.set_xticks(x)
    ax1.set_xticklabels([label(row["scenario"]) for row in rows], rotation=25, ha="right", fontsize=8)
    ax1.set_ylabel("Expected loss")
    ax2.set_ylabel("Selected threshold")
    ax1.grid(axis="y", alpha=0.25)
    handles1, labels1 = ax1.get_legend_handles_labels()
    handles2, labels2 = ax2.get_legend_handles_labels()
    ax1.legend(handles1 + handles2, labels1 + labels2, frameon=False, loc="upper left")
    ax1.set_title("Cost assumptions shift threshold choices")
    save(fig, "full_cost_scenario_thresholds")


def plot_severity() -> None:
    rows = read_rows("severity_sensitivity_core.csv")
    fig, ax = plt.subplots(figsize=(7.8, 4.6))
    ax.plot([f(row["min_severity"]) for row in rows], [f(row["blocked_risk_pct"]) for row in rows], marker="o", linewidth=2.2, color="#54a24b")
    ax.set_xlabel("Minimum severity")
    ax.set_ylabel("Held-change risk coverage (%)")
    ax.set_ylim(88, 101)
    ax.grid(alpha=0.25)
    ax.set_title("Severity-filtered risk remains largely covered")
    save(fig, "full_severity_sensitivity")


def main() -> None:
    plot_threshold_tradeoff()
    plot_workload_frontier()
    plot_operating_frontier()
    plot_stage_ablation()
    plot_stage_fault_heatmap()
    plot_capacity()
    plot_capacity_targets()
    plot_domain_period()
    plot_stress_profiles()
    plot_threshold_stability()
    plot_cost_scenarios()
    plot_severity()


if __name__ == "__main__":
    main()
