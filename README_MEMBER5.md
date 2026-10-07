# Member 5 — Integration & Demonstration Dashboard

## Responsibility
Member 5 owns the system integration and interactive demonstration layer:
1. **End-to-End Backend Orchestration**: Building `src/pipeline.py` to seamlessly connect Preprocessing -> Anomaly Detection -> Model Comparison -> Risk Scoring -> SOC State -> Adaptive Triage -> Evaluation -> Sensitivity Analysis.
2. **Interactive Streamlit Dashboard**: Providing a comprehensive multi-tab Streamlit dashboard (`dashboard/app.py`) allowing reviewers to dynamically inspect the system, manipulate capacity parameters, compare baseline vs. proposed actions, review anomaly model benchmarks, and examine sensitivity curves.
3. **Multi-Scenario CLI Demonstration**: Providing `examples/run_demo.py` for terminal-based benchmark demonstrations.

## Review 3 Deliverables
1. **Upgraded Backend Pipeline (`src/pipeline.py`)**:
   - 7-stage sequential orchestration with clear stage banners and progress logging.
   - Executes Isolation Forest vs. Local Outlier Factor model comparison.
   - Computes multi-scenario evaluation and threshold sensitivity analysis.
   - Exports four clean processed CSV artifacts: `alerts_scored.csv`, `evaluation_summary.csv`, `model_comparison.csv`, and `sensitivity_analysis.csv`.
2. **Streamlit Multi-Tab Dashboard (`dashboard/app.py`)**:
   - Tab 1: **Triage Comparison** — Side-by-side metric tables and distribution charts.
   - Tab 2: **Alert Explainability** — Traceable, filterable table with scores, actions, and explanations.
   - Tab 3: **Anomaly Model Comparison** — Isolation Forest vs. LOF empirical benchmarks and engineering rationale.
   - Tab 4: **Sensitivity Analysis** — Interactive parametric evaluation of medium-risk deferral thresholds.
3. **CLI Runner (`examples/run_demo.py`)**:
   - Demonstrates alert adaptivity across NORMAL, BUSY, and OVERLOADED scenarios in the terminal.
4. **Integration Test Suite**:
   - `tests/test_pipeline.py` verifies full pipeline execution and disk persistence.

## Verification
```bash
# Run pipeline:
python src/pipeline.py

# Run CLI demo:
python examples/run_demo.py

# Launch dashboard:
streamlit run dashboard/app.py

# Run integration test:
python -m pytest tests/test_pipeline.py -v
```
Integration test passes and exports all expected artifacts.
