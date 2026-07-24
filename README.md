# Cost-sensitive security gates for CI pipelines

Replication package for the controlled simulation and advisory-level external
validation. The package contains experiment code, pinned data snapshots,
derived results, and figure/table builders. It contains no manuscript or
submission files.

## Evidence boundary

The first experiment is a controlled simulation with 960 generated changes,
615 generated faulty changes, and 60 seeded campaigns. It supports sensitivity
and decision analysis, not a production-validity claim. The external experiment
uses 32,281 non-withdrawn GitHub-reviewed security advisories and observed
exploitation outcomes from the CISA Known Exploited Vulnerabilities (KEV)
catalog. It is a retrospective advisory-attention audit; it does not establish
project exposure, dependency reachability, or prospective exploitation.

## Contents

- `scripts/`: deterministic experiment entry points and verification checks.
- `data/external/`: pinned advisory evidence and CISA KEV provenance snapshots.
- `docs/`: complete controlled-generator specification.
- `results/`: generated campaign outputs and advisory-level evidence.
- `tables/`: derived CSV summaries used for manuscript tables.
- `figures/`: vector PDF and 320-dpi PNG figures generated from results.
- `case_study/`: local REST interface-feasibility service.
- `requirements.txt`: pinned Python dependencies.

## Environment

Python 3.11 or later is recommended.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Controlled simulation

```bash
python scripts/run_full_experiment.py
python scripts/run_extended_experiment.py
python scripts/run_revision_classification_analysis.py
python scripts/run_revision_coupling_and_aggregators.py
python scripts/build_full_evidence.py
python scripts/plot_full_figures.py
python scripts/plot_extended_figures.py
```

These entry points generate complete confusion matrices, prevalence transport,
paired ablations, coupling permutations, and aggregator comparisons. The
generator and exact cost coefficients are documented in
`docs/revision_generator_specification.md`.

## Advisory-level external validation

The package includes the normalized advisory evidence and pinned source
manifests required by the external audit. Run:

```bash
python scripts/run_real_ghsa_kev_gate.py
```

The script excludes withdrawn advisories, links CVE aliases exactly to CISA
KEV, freezes scaling and threshold selection on advisories published through
2022, and evaluates on the 2023--2026 cohort. KEV membership, KEV dates,
ransomware status, and publication-to-KEV timing are excluded from every
predictor score. KEV linkage is used as the earlier-cohort outcome for combiner
fitting and cost-sensitive threshold selection and as the held-out outcome for
evaluation. Ransomware status is used only to define the outcome risk weight.
This is an advisory-prioritization audit, not direct validation of project-level
CI changes.

## Interface feasibility

```bash
python scripts/deployed_case_study/run_fastapi_case_study.py
```

This local HTTP check uses generated records and demonstrates serialization and
scoring only; it is not external or production validation.

## Verification

```bash
python scripts/verify_reproduction.py
python scripts/verify_revision.py
```

The checks verify the frozen simulation scale and threshold counts, confusion
identities, prevalence transport, coupling statistics, temporal cohort
separation, outcome-feature exclusion, and external risk--workload invariants.

## Main reported outputs

- `tables/revision_confusion_by_threshold.csv`
- `tables/revision_prevalence_transport.csv`
- `tables/revision_coupling_sensitivity.csv`
- `tables/revision_aggregator_comparison.csv`
- `tables/revision_paired_ablation_differences.csv`
- `tables/revision_real_gate_selected_points.csv`
- `tables/revision_real_gate_baselines.csv`
- `tables/revision_real_gate_temporal.csv`
- `results/real_gate_validation/dataset_provenance.json`
- `results/real_gate_validation/advisory_evidence.csv`
- `figures/revision_prevalence_transport.pdf`
- `figures/revision_precision_recall.pdf`
- `figures/revision_coupling_sensitivity.pdf`
- `figures/revision_aggregator_frontiers.pdf`
- `figures/revision_real_gate_frontier.pdf`
