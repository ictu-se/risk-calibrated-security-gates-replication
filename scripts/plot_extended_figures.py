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
    return value.replace("_", "\n").replace("-", "\n")


def save(fig: plt.Figure, name: str) -> None:
    FIGURES.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURES / f"{name}.pdf", bbox_inches="tight")
    fig.savefig(FIGURES / f"{name}.png", dpi=320, bbox_inches="tight")
    plt.close(fig)


def plot_baseline_threshold_ci() -> None:
    rows = read_rows("extended_baseline_threshold_summary.csv")
    x = [f(row["threshold"]) for row in rows]
    mean = [100 * f(row["blocked_risk_share_mean"]) for row in rows]
    low = [100 * f(row["blocked_risk_share_p05"]) for row in rows]
    high = [100 * f(row["blocked_risk_share_p95"]) for row in rows]
    fig, ax = plt.subplots(figsize=(8.8, 4.8))
    ax.plot(x, mean, marker="o", linewidth=2.2, color="#4c78a8", label="Mean")
    ax.fill_between(x, low, high, color="#4c78a8", alpha=0.20, label="p05-p95")
    ax.set_xlabel("Gate threshold")
    ax.set_ylabel("Held-change risk coverage (%)")
    ax.set_ylim(78, 101.5)
    ax.grid(alpha=0.25)
    ax.legend(frameon=False)
    ax.set_title("Seeded campaigns preserve the threshold-5 risk plateau")
    save(fig, "extended_baseline_threshold_ci")


def plot_stress_t5_ci() -> None:
    rows = sorted(read_rows("extended_stress_t5_summary.csv"), key=lambda row: f(row["blocked_risk_share_mean"]))
    y = list(range(len(rows)))
    means = [100 * f(row["blocked_risk_share_mean"]) for row in rows]
    low_err = [100 * (f(row["blocked_risk_share_mean"]) - f(row["blocked_risk_share_p05"])) for row in rows]
    high_err = [100 * (f(row["blocked_risk_share_p95"]) - f(row["blocked_risk_share_mean"])) for row in rows]
    fig, ax = plt.subplots(figsize=(9.6, 5.2))
    ax.errorbar(means, y, xerr=[low_err, high_err], fmt="o", color="#4c78a8", ecolor="#9ecae9", capsize=3)
    ax.set_yticks(y)
    ax.set_yticklabels([label(row["profile"]) for row in rows], fontsize=8)
    ax.set_xlabel("Held-change risk coverage at threshold 5 (%)")
    ax.set_xlim(82, 101)
    ax.grid(axis="x", alpha=0.25)
    ax.set_title("Compound stress widens the lower tail of risk coverage")
    save(fig, "extended_stress_t5_ci")


def plot_bad_block_ci() -> None:
    rows = sorted(read_rows("extended_stress_t5_summary.csv"), key=lambda row: f(row["bad_block_rate_mean"]))
    x = list(range(len(rows)))
    means = [100 * f(row["bad_block_rate_mean"]) for row in rows]
    low = [100 * f(row["bad_block_rate_p05"]) for row in rows]
    high = [100 * f(row["bad_block_rate_p95"]) for row in rows]
    fig, ax = plt.subplots(figsize=(9.6, 4.8))
    ax.bar(x, means, color="#f58518", alpha=0.82)
    ax.errorbar(x, means, yerr=[[m - l for m, l in zip(means, low)], [h - m for h, m in zip(high, means)]], fmt="none", ecolor="#4d4d4d", capsize=3)
    ax.set_xticks(x)
    ax.set_xticklabels([label(row["profile"]) for row in rows], rotation=25, ha="right", fontsize=8)
    ax.set_ylabel("Bad-block rate at threshold 5 (%)")
    ax.grid(axis="y", alpha=0.25)
    ax.set_title("Noise profiles mainly affect interruption, not only escaped risk")
    save(fig, "extended_bad_block_ci")


def plot_stage_ablation_ci() -> None:
    rows = [row for row in read_rows("extended_stage_ablation_summary.csv") if row["configuration"] != "full pipeline"]
    rows = sorted(rows, key=lambda row: f(row["risk_loss_mean"]), reverse=True)
    y = list(range(len(rows)))
    means = [100 * f(row["risk_loss_mean"]) for row in rows]
    low_err = [100 * (f(row["risk_loss_mean"]) - f(row["risk_loss_p05"])) for row in rows]
    high_err = [100 * (f(row["risk_loss_p95"]) - f(row["risk_loss_mean"])) for row in rows]
    fig, ax = plt.subplots(figsize=(9.8, 5.0))
    ax.barh(y, means, color="#e45756", alpha=0.85)
    ax.errorbar(means, y, xerr=[low_err, high_err], fmt="none", ecolor="#333333", capsize=3)
    ax.set_yticks(y)
    ax.set_yticklabels([label(row["configuration"]) for row in rows], fontsize=8)
    ax.invert_yaxis()
    ax.set_xlabel("Held-change risk coverage loss at threshold 5 (%)")
    ax.grid(axis="x", alpha=0.25)
    ax.set_title("Stage-removal effects across seeded campaigns")
    save(fig, "extended_stage_ablation_ci")


def plot_selection_frequency() -> None:
    rows = read_rows("extended_threshold_selection_frequency.csv")
    scenarios = ["risk-averse", "balanced", "review-limited", "false-block-sensitive"]
    profiles = ["baseline", "compound-drift", "high-noise-low-signal", "strict-adjudication"]
    selected = [row for row in rows if row["scenario"] in scenarios and row["profile"] in profiles]
    thresholds = sorted({int(row["selected_threshold"]) for row in selected})
    fig, axes = plt.subplots(2, 2, figsize=(10.8, 8.2), sharey=True)
    axes = axes.ravel()
    for ax, scenario in zip(axes, scenarios):
        bottom = [0.0 for _ in profiles]
        for threshold in thresholds:
            vals = []
            for profile in profiles:
                match = next((row for row in selected if row["scenario"] == scenario and row["profile"] == profile and int(row["selected_threshold"]) == threshold), None)
                vals.append(100 * f(match["share"]) if match else 0.0)
            ax.bar(range(len(profiles)), vals, bottom=bottom, label=f"t={threshold}")
            bottom = [bottom[i] + vals[i] for i in range(len(vals))]
        ax.set_title(label(scenario), fontsize=13)
        ax.set_xticks(range(len(profiles)))
        ax.set_xticklabels([label(profile) for profile in profiles], rotation=24, ha="right", fontsize=11)
        ax.tick_params(axis="y", labelsize=11)
        ax.grid(axis="y", alpha=0.20)
    axes[0].set_ylabel("Selection frequency (%)", fontsize=12)
    axes[2].set_ylabel("Selection frequency (%)", fontsize=12)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, frameon=False, loc="upper center", ncol=min(5, len(thresholds)), fontsize=11)
    fig.suptitle("Cost-based threshold choice varies under severe stress", y=0.97, fontsize=14)
    fig.tight_layout(rect=(0, 0, 1, 0.89))
    save(fig, "extended_threshold_selection_frequency")


def main() -> None:
    plot_baseline_threshold_ci()
    plot_stress_t5_ci()
    plot_bad_block_ci()
    plot_stage_ablation_ci()
    plot_selection_frequency()


if __name__ == "__main__":
    main()
