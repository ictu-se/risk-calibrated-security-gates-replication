# Numerical Uniformity Audit

This audit checks manuscript-ready tables for constant numeric columns and exactly duplicated numeric columns. Constant design columns and mathematically coupled complementary metrics are reported separately rather than treated as defects.

- bootstrap_ci.csv: ok
- capacity_by_threshold.csv: ok
- capacity_sensitivity_core.csv: ok
- capacity_targets.csv: ok
- change_type_breakdown.csv: ok
- cost_loss_curves.csv: ok
- cost_scenarios_core.csv: ok
- domain_breakdown_core.csv: ok
- extended_baseline_threshold_summary.csv: ok (constant: replicates; expected coupled metric: blocked_risk_share_sd=escaped_risk_share_sd)
- extended_dataset_variation_summary.csv: ok (single-row summary)
- extended_stage_ablation_summary.csv: ok (constant: replicates)
- extended_stress_t5_summary.csv: ok (constant: threshold, replicates; expected coupled metric: blocked_risk_share_sd=escaped_risk_share_sd)
- extended_threshold_selection_frequency.csv: ok
- extended_threshold_summary.csv: ok (constant: replicates; expected coupled metric: blocked_risk_share_sd=escaped_risk_share_sd)
- fault_mix.csv: ok
- operating_point_frontier.csv: ok
- period_breakdown_core.csv: ok (constant: changes)
- period_fault_mix.csv: ok
- severity_sensitivity_core.csv: ok
- stage_ablation_core.csv: ok
- stage_fault_coverage.csv: ok
- stage_fault_insights.csv: ok
- stress_profiles_core.csv: ok
- threshold_domain_matrix.csv: ok
- threshold_operating_points.csv: ok
- threshold_period_matrix.csv: ok
- threshold_recommendations.csv: ok
- threshold_stability_summary.csv: ok
- threshold_stress_matrix.csv: ok
- train_test_calibration.csv: ok
