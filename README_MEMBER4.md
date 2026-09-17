# Member 4 — Capacity-Aware Triage + Evaluation

## Responsibility
Member 4 owns the core decision and evaluation layer of SOC-CoPilot:
1. **Capacity-Aware Adaptive Threat Triage**: Deciding whether each security alert should be `RESOLVE`, `DEFER`, or `ESCALATE` by jointly considering alert risk and real-time SOC operational constraints, accompanied by an explicit, transparent `triage_reason`.
2. **Baseline Prioritization**: Implementing a standard risk-only prioritization baseline (escalating all high/medium alerts regardless of capacity) to allow rigorous, apples-to-apples comparison.
3. **Multi-Scenario Evaluation**: Computing raw operational triage metrics (alert reduction, escalation rate, deferred count) and security metrics (high-risk coverage, precision, recall, false-positive rate) across `NORMAL`, `BUSY`, and `OVERLOADED` SOC conditions.

## Existing Work Reused
Reused triage decision structures and metric formulas from PR #4 (`feature/member4-triage_evaluation` by Tanu):
- `triage_single_alert()` rule hierarchy.
- `baseline_triage()` risk-only policy implementation.
- `calculate_triage_metrics()` and `high_risk_coverage()` evaluation formulas.

## Changes Made
- **Restructured Folder Hierarchy**: Fixed accidental directory nesting (`src/triage/src/evaluation/`) by cleanly separating triage into `src/triage/triage_engine.py` and evaluation into `src/evaluation/evaluate.py`.
- **Eliminated Magic Numbers**: Promoted pressure thresholds (`0.80`, `0.50`) and triage actions (`RESOLVE`, `DEFER`, `ESCALATE`) to explicit module constants with thorough documentation.
- **Enhanced Triage Reasons**: Provided human-readable, context-rich explanations detailing exact risk scores and capacity pressure numbers for analyst explainability.
- **Comprehensive Ground-Truth Metrics**: Added precision, recall, F1-score, and false-positive rate calculations when binary ground-truth labels are available.
- **Multi-Scenario Batch Evaluation**: Added `evaluate_all_scenarios()` to automatically evaluate Baseline vs Proposed across all operational states and record raw results.

## Files/Modules
- `src/triage/triage_engine.py`: Capacity-aware triage logic, baseline triage, action constants, and explanation generator.
- `src/evaluation/evaluate.py`: Operational triage metrics, high-risk coverage, ground-truth metrics, and multi-scenario comparison tables.
- `tests/test_triage.py`: Unit tests for triage decisions, baseline policy, and DataFrame contracts (7 tests).
- `tests/test_evaluation.py`: Unit tests for triage metrics, coverage calculation, ground truth evaluation, and scenario comparison (5 tests).

## Inputs
- Scored alerts DataFrame from Member 3 (`alert_id`, `risk_score`, `risk_level`, optional `label`).
- `SOCState` object from Member 3 (`queue_size`, `available_analysts`, `current_workload`, `investigation_capacity`).

## Outputs
- Triaged DataFrame with appended columns:
  - `soc_queue_size`, `available_analysts`, `current_workload`, `investigation_capacity`, `soc_capacity_pressure`
  - `triage_action`: `RESOLVE`, `DEFER`, or `ESCALATE`.
  - `triage_reason`: Human-readable operational explanation.
- Consolidated comparative evaluation DataFrame recording raw metrics.

## How It Connects to the Pipeline
Downstream consumer is Member 5 (`dashboard/app.py`). Member 5 displays the triaged alerts, explanations, and comparative metrics in the interactive Streamlit interface.

## How to Run
```bash
# Run triage engine standalone:
python src/triage/triage_engine.py

# Run evaluation standalone:
python src/evaluation/evaluate.py
```

## Tests
Run the relevant test suites:
```bash
python -m pytest tests/test_triage.py tests/test_evaluation.py -v
```

## Assumptions
- High and Critical risk alerts must never be deferred under any workload conditions.
- Low risk alerts are resolved automatically to protect tier-1 analyst bandwidth.
- Medium risk alerts are the primary elastic category adapted according to SOC capacity pressure.

## Current Limitations
- Triage policy is heuristic and rule-based; policy thresholds are static.
- Raw evaluation numbers are recorded as preliminary Review 2 experimental outputs; no claims of global statistical optimality are made.

## Review 2 Status
- **COMPLETED**: Triage engine, baseline policy, explainability strings, multi-scenario evaluation, and 12/12 passing unit tests verified.

## Deferred Work for Review 3
- Dynamic policy optimization (e.g. multi-objective Pareto optimization).
- Time-to-investigate latency modeling and analyst feedback incorporation (`analyst_feedback`).
