# Risk-calibrated security gates for integration pipelines

## Status

Full deterministic experiment campaign and extended seeded stress campaign completed.

Scale:

- 960 integration changes.
- 615 faulty changes and 345 safe changes.
- 1,865 injected fault events.
- Total risk weight: 16,395.47.
- Threshold sweep: 1, 2, 3, 5, 8, 11, 14, 17, 20, and 25.
- Drift/stress dimensions: baseline, policy burst, dependency burst, semantic drift, noisy policy, and adjudication-constrained profiles.
- Extended campaign: 60 seeded campaigns, 8 stress profiles per seed, and 4,800 threshold evaluations.
- Extended campaign dataset variation: 1,939.67 fault events per campaign on average, p05 1,874.25 and p95 2,049.05.
- Deployed REST mini case study: 144 HTTP requests across 6 FastAPI endpoint families, 116 faulty cases, and 28 safe cases.

Primary operating points:

- Balanced gate: threshold 5 blocks 99.35% of risk with a 0.29% bad-block rate and 608 reviewed changes.
- Risk-averse gate: threshold 3 blocks 99.88% of risk with a 2.61% bad-block rate.
- Review-limited gate: threshold 20 reviews 307 changes and blocks 62.44% of risk.
- A 300-change review capacity blocks 61.35% of risk and 64.90% of high-risk evidence.
- Largest stage-ablation loss: removing the semantic stage loses 2.82% blocked-risk coverage.
- Threshold 5 remains stable across stress profiles, with a 0.39 percentage-point blocked-risk spread; period-level drift is wider at 1.86 percentage points.
- Threshold 2 is dominated by threshold 3 in the operating frontier: threshold 3 keeps the same escaped-risk share with fewer reviews and a lower bad-block rate.
- Capacity results are front-loaded: the first 300 reviewed changes capture 61.35% of risk under thresholds 3, 5, 8, and 11; threshold choices separate mainly when targeting 90% or higher blocked risk.
- Extended baseline threshold 5: mean blocked risk 99.30%, p05 98.83%, and p95 99.58% across 60 seeded campaigns.
- Worst extended threshold-5 stress: high-noise-low-signal, with p05 blocked risk 95.68% and p95 bad-block rate 2.51%.
- Replicated ablation confirms the semantic stage as the largest single-stage loss: mean blocked-risk loss 2.19%, p95 2.87%.
- Deployed FastAPI threshold 5 blocks 99.01% of risk with no bad-blocks and mean client-observed latency below 1 ms.
- Numerical uniformity audit: no suspicious duplicated numeric columns were found in the publication-facing tables. Constant design fields and mathematically coupled complementary metrics are marked separately.

## Repository Contents

- `case_study/`: FastAPI service used for the deployed REST mini case study.
- `scripts/`: benchmark generator, experiment runners, evidence-table builders, deployed-case runner, and figure-generation scripts.
- `results/`: generated benchmark data, deterministic campaign outputs, extended campaign outputs, deployed-case outputs, evidence summaries, and numerical-uniformity audit.
- `tables/`: publication-facing CSV tables derived from the experiment outputs.
- `figures/`: data-derived figures generated from the CSV tables.
- `requirements.txt`: Python dependency list.

No article source, article PDF, journal template, cover letter, response letter, or submission-system artifact is included in this repository.

## Key Files

| File | Role |
| --- | --- |
| `scripts/run_full_experiment.py` | Re-runs the deterministic benchmark campaign and writes raw experiment outputs |
| `scripts/ci_gate_benchmark.py` | Self-contained benchmark generator and core evaluation routines |
| `case_study/fastapi_gate_service.py` | FastAPI service for the deployed REST mini case study |
| `scripts/deployed_case_study/run_fastapi_case_study.py` | Starts the service, sends HTTP evidence requests, and summarizes deployed-case behavior |
| `scripts/build_full_evidence.py` | Builds publication-facing insight tables and full evidence summary |
| `scripts/plot_full_figures.py` | Generates data-derived paper figures |
| `scripts/run_extended_experiment.py` | Runs seeded multi-profile stress experiments and summarizes variance |
| `scripts/plot_extended_figures.py` | Generates figures for extended campaign confidence intervals and threshold selection |
| `scripts/verify_reproduction.py` | Checks that regenerated outputs match the expected experiment scale and key operating points |
| `results/full_evidence_summary.md` | Human-readable full evidence summary |
| `results/numerical_uniformity_audit.md` | Checks table columns for constant or duplicated numeric evidence |
| `results/full_campaign/` | Rebuilt full experiment CSV outputs |
| `results/full_campaign_data/` | Generated change/fault datasets for this campaign |
| `results/extended_campaign/extended_summary.md` | Human-readable extended campaign summary |
| `results/deployed_case_study/summary.json` | Deployed FastAPI mini case summary |
| `tables/threshold_operating_points.csv` | Main threshold trade-off table |
| `tables/deployed_case_study.csv` | Deployed REST threshold summary |
| `tables/threshold_recommendations.csv` | Risk-averse, balanced, and review-limited operating points |
| `tables/operating_point_frontier.csv` | Pareto/frontier view of escaped risk, interruption, and review load |
| `tables/extended_baseline_threshold_summary.csv` | Seeded p05-p95 threshold stability under baseline conditions |
| `tables/extended_stress_t5_summary.csv` | Seeded p05-p95 stress behavior at threshold 5 |
| `tables/extended_stage_ablation_summary.csv` | Replicated stage-ablation summary |
| `tables/extended_threshold_selection_frequency.csv` | Cost-scenario threshold choices across seeds and stress profiles |
| `tables/extended_dataset_variation_summary.csv` | Dataset-scale variation across seeded campaigns |
| `tables/stage_ablation_core.csv` | Stage-ablation losses |
| `tables/stage_fault_insights.csv` | Primary and secondary assurance stages per fault family |
| `tables/capacity_sensitivity_core.csv` | Review-capacity sensitivity |
| `tables/capacity_targets.csv` | Minimum review capacity needed to reach blocked-risk targets |
| `tables/domain_breakdown_core.csv` | Domain-level gate behavior |
| `tables/period_breakdown_core.csv` | Period/drift gate behavior |
| `tables/stress_profiles_core.csv` | Stress-profile sensitivity |
| `tables/threshold_stability_summary.csv` | Threshold stability across domain, period, and stress dimensions |
| `tables/cost_scenarios_core.csv` | Cost-scenario threshold choices |
| `figures/full_threshold_tradeoff.pdf` | Threshold risk/workload trade-off |
| `figures/full_risk_burden_frontier.pdf` | Reviewed-change versus blocked-risk frontier |
| `figures/full_operating_frontier.pdf` | Escaped-risk versus bad-block frontier |
| `figures/extended_baseline_threshold_ci.pdf` | Seeded baseline threshold confidence band |
| `figures/extended_stress_t5_ci.pdf` | Threshold-5 stress confidence intervals |
| `figures/extended_bad_block_ci.pdf` | Bad-block confidence intervals across stress profiles |
| `figures/extended_stage_ablation_ci.pdf` | Replicated stage-ablation intervals |
| `figures/extended_threshold_selection_frequency.pdf` | Cost-scenario threshold selection frequencies |
| `figures/full_stage_ablation_loss.pdf` | Stage-ablation figure |
| `figures/full_stage_fault_heatmap.pdf` | Stage specialization by fault family |
| `figures/full_capacity_sensitivity.pdf` | Review-capacity figure |
| `figures/full_capacity_targets.pdf` | Capacity needed for blocked-risk targets |
| `figures/full_domain_period_coverage.pdf` | Domain and period coverage |
| `figures/full_stress_profile_coverage.pdf` | Stress-profile coverage |
| `figures/full_threshold_stability.pdf` | Drift/stability spread across thresholds |
| `figures/full_cost_scenario_thresholds.pdf` | Cost-scenario threshold selection |
| `figures/full_severity_sensitivity.pdf` | Severity-filtered risk coverage |
| `figures/deployed_case_study_frontier.pdf` | Deployed REST threshold behavior and latency |

## Rebuild

Install dependencies:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

Reproduce the deterministic campaign, extended seeded campaign, deployed REST mini case study, evidence tables, and figures:

```bash
python3 scripts/run_full_experiment.py
python3 scripts/build_full_evidence.py
python3 scripts/plot_full_figures.py
python3 scripts/run_extended_experiment.py
python3 scripts/plot_extended_figures.py
python3 scripts/build_full_evidence.py
python3 scripts/deployed_case_study/run_fastapi_case_study.py
python3 scripts/verify_reproduction.py
```

The deterministic campaign regenerates `results/full_campaign/` and `results/full_campaign_data/`. The extended campaign regenerates `results/extended_campaign/`. The deployed case study regenerates `results/deployed_case_study/`, `tables/deployed_case_study.csv`, and `figures/deployed_case_study_frontier.*`. The evidence builders regenerate `tables/`, `results/full_evidence_summary.*`, and `results/numerical_uniformity_audit.md`; the plotting scripts regenerate `figures/`.

## Expected Verification Output

`scripts/verify_reproduction.py` checks the following values after a full rebuild:

- deterministic scale: 960 changes, 615 faulty changes, 345 safe changes, and 1,865 fault events;
- deterministic risk: total generated risk weight 16,395.47;
- balanced operating point: threshold 5, 608 blocked changes, 99.35% blocked risk, and 0.29% bad-block rate;
- risk-averse operating point: threshold 3 and 99.88% blocked risk;
- extended campaign scale: 60 seeds, 8 stress profiles, and 4,800 threshold evaluations;
- baseline seeded threshold 5: mean blocked risk 0.9930 with p05 0.9883 and p95 0.9958;
- worst seeded threshold-5 profile: high-noise-low-signal with p05 blocked risk 0.9568.
- deployed case study: 144 HTTP requests, 6 endpoint families, threshold 5 with 112 blocked changes, 99.01% blocked risk, and 0.00% bad-block rate.
