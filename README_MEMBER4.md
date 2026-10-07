# Member 4 — Capacity-Aware Adaptive Triage & Evaluation

## Responsibility
Member 4 owns the core decision policy and multi-scenario evaluation architecture:
1. **Capacity-Aware Adaptive Threat Triage**: Dynamically assigning triage actions (`RESOLVE`, `DEFER`, `ESCALATE`) along with transparent, human-readable explanations based on joint evaluation of alert risk and SOC capacity pressure.
2. **Baseline Prioritization**: Implementing a standard risk-only prioritization policy for rigorous, apples-to-apples comparison.
3. **Multi-Scenario Evaluation & Sensitivity Analysis**: Measuring operational metrics (alert reduction, escalation rate) and security coverage across operational states, including parametric threshold sensitivity.

## Review 3 Deliverables
1. **Canonical Triage Engine (`src/triage/triage_engine.py`)**:
   - Actions: `RESOLVE`, `DEFER`, `ESCALATE`.
   - Provable Security Invariant: `CRITICAL` and `HIGH` risk alerts are **always escalated** regardless of SOC workload or queue size (100% high-risk coverage guaranteed).
   - Elastic Medium-Risk Deferral: Under elevated capacity pressure ($\ge 0.50$ or $\ge 0.80$), medium-risk alerts are deferred to protect analyst bandwidth.
   - Low-Risk Auto-Resolution: `LOW` risk alerts ($\le 30$) are resolved automatically.
2. **Evaluation Suite (`src/evaluation/evaluate.py`)**:
   - `calculate_triage_metrics()`: Operational metrics and active escalation volume.
   - `calculate_high_risk_coverage()` & `calculate_critical_risk_coverage()`: Verifying zero missed severe alerts.
   - Ground truth classification metrics (Precision, Recall, F1, FPR).
   - Multi-scenario comparative evaluation (`evaluate_all_scenarios()`).
3. **Robustness & Threshold Sensitivity Analysis**:
   - `run_threshold_sensitivity_analysis()`: Evaluates how varying medium-risk pressure thresholds from 0.50 to 1.00 impacts active escalation reduction, identifying the robustness plateau ($\theta \le 0.90$) and boundary transition ($\theta > 0.90$).

## Files & Modules
- `src/triage/triage_engine.py`: Canonical triage policy, baseline triage, and explainable reason generator.
- `src/evaluation/evaluate.py`: Multi-scenario comparative evaluation and sensitivity analysis.
- `tests/test_triage.py`: 10 automated unit tests verifying actions, invariants, and baseline comparisons.
- `tests/test_evaluation.py`: 8 automated unit tests verifying metrics, ground truth, coverage, and sensitivity.

## Verification
```bash
python -m pytest tests/test_triage.py tests/test_evaluation.py -v
```
All 18 unit tests pass.
