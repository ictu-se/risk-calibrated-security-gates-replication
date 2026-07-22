# Cost-sensitive security gates for CI pipelines

Replication package for the controlled simulation and external function-level
validation. The package contains experiment code, versioned configurations,
derived results, and figure/table builders. It contains no manuscript or
submission files.

## Evidence boundary

The first experiment is a controlled simulation with 960 generated changes,
615 generated faulty changes, and 60 seeded campaigns. It supports sensitivity
and decision analysis, not a production-validity claim. The external experiment
uses 4,547 vulnerable/patched PrimeVul function pairs from 660 open-source
projects and deterministic Semgrep findings. Its repository-disjoint result is
negative: the strongest combiner has average precision 0.506 against a 0.500
class-prior baseline.

## Contents

- `scripts/`: deterministic experiment entry points and verification checks.
- `configs/`: versioned Semgrep rules for the real-function study.
- `docs/`: complete controlled-generator specification.
- `results/`: generated campaign outputs and publishable external evidence.
- `tables/`: derived CSV summaries used for manuscript tables.
- `figures/`: vector PDF and 320-dpi PNG figures generated from results.
- `case_study/`: local REST interface-feasibility service.
- `requirements.txt`: pinned Python dependencies.

Raw PrimeVul function text and the temporary scanner worktree are intentionally
excluded. Derived external evidence contains hashes, labels, project identifiers,
stage counts, partitions, and predictions, but not function bodies or commit IDs.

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

The revision scripts generate complete confusion matrices, prevalence transport,
paired ablations, coupling permutations, and aggregator comparisons. The generator
and exact cost coefficients are documented in
`docs/revision_generator_specification.md`.

## External validation

Obtain the original paired PrimeVul release from its public distribution and
place the following files under `data/primevul/`, or pass their paths explicitly:

- `primevul_train_paired.jsonl`
- `primevul_test_paired.jsonl`

Expected SHA-256 checksums are recorded in
`results/real_validation/dataset_provenance.json`. Run:

```bash
python scripts/run_real_primevul_validation.py \
  --inputs data/primevul/primevul_train_paired.jsonl \
           data/primevul/primevul_test_paired.jsonl \
  --semgrep semgrep
```

The script keeps both states of a pair in one stable project partition, fits
scaling and the regularized combiner on selection projects only, and evaluates
on disjoint test projects. It writes source functions only to the ignored local
scanner worktree.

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
identities, prevalence transport, coupling statistics, external-data provenance,
repository separation, and the reported external average precision.

## Main reported outputs

- `tables/revision_confusion_by_threshold.csv`
- `tables/revision_prevalence_transport.csv`
- `tables/revision_coupling_sensitivity.csv`
- `tables/revision_aggregator_comparison.csv`
- `tables/revision_paired_ablation_differences.csv`
- `tables/revision_real_validation_summary.csv`
- `tables/revision_real_stage_availability.csv`
- `results/real_validation/dataset_provenance.json`
- `results/real_validation/function_evidence.csv`
- `figures/revision_prevalence_transport.pdf`
- `figures/revision_precision_recall.pdf`
- `figures/revision_coupling_sensitivity.pdf`
- `figures/revision_aggregator_frontiers.pdf`
- `figures/revision_real_precision_recall.pdf`
