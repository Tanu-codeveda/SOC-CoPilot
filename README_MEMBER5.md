# Member 5 — Integration + Basic Dashboard

## Responsibility
Member 5 owns the system integration and basic interactive demonstration layer for Review 2:
1. **End-to-End Backend Orchestration**: Building `src/pipeline.py` to seamlessly connect Preprocessing -> Anomaly Detection -> Risk Scoring -> SOC State -> Adaptive Triage -> Evaluation.
2. **Interactive Demonstration Dashboard**: Providing a lightweight Streamlit dashboard (`dashboard/app.py`) allowing stakeholders and reviewers to dynamically inspect the pipeline, manipulate SOC capacity parameters in real time, view alert decisions with explainability reasons, and compare Baseline vs Proposed triage outcomes.
3. **Execution Scripts**: Providing `examples/run_demo.py` for terminal-based demonstration across all 3 SOC scenarios.

## Existing Work Reused
- Integrated and unified the modular components delivered by Members 1 through 4 into a coherent, executable pipeline.
- Adapted Member 4's initial demo concept into a multi-scenario CLI runner (`examples/run_demo.py`) and a full interactive web interface (`dashboard/app.py`).

## Changes Made
- **Created `src/pipeline.py`**: Orchestrates the entire 6-stage lifecycle, validates data contracts between boundaries, and exports processed CSV artifacts to `data/processed/`.
- **Created `dashboard/app.py`**: Built interactive Streamlit application with scenario presets (`NORMAL`, `BUSY`, `OVERLOADED`), dynamic parameter sliders, KPI summary cards, side-by-side Baseline vs Proposed comparison table, and an explainable alert inspector.
- **Created `examples/run_demo.py`**: Created executable console demonstration script showcasing how alert actions adapt when SOC state transitions from Normal to Overloaded.
- **Added Integration Tests**: Authored `tests/test_pipeline.py` to verify full automated pipeline execution.

## Files/Modules
- `src/pipeline.py`: Master backend pipeline orchestrator.
- `dashboard/app.py`: Streamlit interactive prototype dashboard.
- `examples/run_demo.py`: Console-based multi-scenario demonstration script.
- `tests/test_pipeline.py`: Integration test verifying end-to-end data flow and artifact export.

## Inputs
- Packaged sample dataset (`data/samples/sample_unsw.csv`) or raw dataset (`data/raw/`).
- Interactive user adjustments from Streamlit sidebar (queue size, available analysts, current workload, capacity).

## Outputs
- `data/processed/alerts_scored.csv`: Cleaned, anomaly-detected, and risk-scored alert records.
- `data/processed/evaluation_summary.csv`: Multi-scenario comparative evaluation table.
- Interactive web visualizer on `localhost:8501`.

## How It Connects to the Pipeline
Member 5 acts as the integration apex, calling into `src.preprocessing`, `src.detection`, `src.soc`, `src.triage`, and `src.evaluation`, and exposing the outputs to users.

## How to Run
```bash
# 1. Run the master backend pipeline:
python src/pipeline.py

# 2. Run the console demonstration script:
python examples/run_demo.py

# 3. Launch the Streamlit interactive dashboard:
streamlit run dashboard/app.py
```

## Tests
Integration test is located in `tests/test_pipeline.py`.
```bash
python -m pytest tests/test_pipeline.py -v
```
Verifies that:
- All stages execute sequentially without error.
- All required contract keys and DataFrames are populated.
- 100% high-risk coverage is maintained.
- Output CSV files are written to disk.

## Assumptions
- For Review 2, a lightweight Streamlit interface is sufficient for demonstration; enterprise frontend infrastructure (e.g. React/Node/REST APIs) is out of scope.
- Preprocessing and model training are cached in Streamlit for responsive slider adjustments.

## Current Limitations
- Single-page interface designed specifically for Review 2 proof-of-concept demonstration.
- No persistent database or authentication layer (intentionally avoided to prevent over-engineering).

## Review 2 Status
- **COMPLETED**: Pipeline orchestrator, console demo, Streamlit dashboard, and integration tests completed and verified.

## Deferred Work for Review 3
- Polished analyst workflow UI with manual alert override feedback loops (`analyst_feedback`).
- Time-series queue history charts and shift transition animations.
