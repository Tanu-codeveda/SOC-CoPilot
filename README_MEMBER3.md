# Member 3 — Risk Scoring + SOC State

## Responsibility
Member 3 is responsible for two foundational modules:
1. **Risk Scoring**: Converting statistical anomaly scores into operational cybersecurity risk scores (0 to 100) and assigning standardized risk levels (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) using alert severity and asset criticality.
2. **SOC State Monitoring & Capacity Simulation**: Representing the real-time operational capacity of the Security Operations Center (`queue_size`, `available_analysts`, `current_workload`, `investigation_capacity`), computing unified capacity pressure (0.0 to 1.0), and providing standardized operational scenarios (`NORMAL`, `BUSY`, `OVERLOADED`).

## Existing Work Reused
Reused and refined the risk calculation formula and capacity pressure logic from PR #3 (`feature/member3-triage`):
- Min-Max normalization of anomaly scores to [0, 1].
- Weighted risk score calculation:
  $$\text{Risk} = (0.50 \times \text{Anomaly} + 0.30 \times \text{Severity} + 0.20 \times \text{Criticality}) \times 100$$
- Capacity pressure calculation combining queue saturation and analyst workload.

## Changes Made
- **Realigned Architecture**: Reallocated SOC State representation to a dedicated module (`src/soc/soc_state.py`) and risk scoring to (`src/triage/risk_scoring.py`).
- **Standardized Risk Levels**: Replaced lowercase/titlecase levels with project-wide uppercase constants: `LOW` (0–30), `MEDIUM` (31–70), `HIGH` (71–85), and `CRITICAL` (86–100).
- **Explicit Documentation of Simulated SOC Context**: Acknowledged that UNSW-NB15 does not natively provide enterprise CMDB context (`severity` and `asset_criticality`). Added `enrich_with_simulated_context()` that clearly flags these fields as **SIMULATED SOC CONTEXT**, ensuring academic transparency.
- **Deterministic Operational Scenarios**: Created helper functions providing realistic deterministic states (`NORMAL`, `BUSY`, `OVERLOADED`) to enable systematic experimentation.
- **Backwards Compatibility Adapter**: Provided `src/triage/capacity_triage.py` so legacy function calls continue to work seamlessly.

## Files/Modules
- `src/triage/risk_scoring.py`: Anomaly score normalization, simulated context enrichment, risk score formula, and risk level assignment.
- `src/soc/soc_state.py`: `SOCState` dataclass, capacity pressure calculation, and predefined scenarios (`NORMAL`, `BUSY`, `OVERLOADED`).
- `src/triage/capacity_triage.py`: Backward-compatibility adapter for legacy Member 3 triage interface.
- `tests/test_risk_scoring.py`: Unit tests for risk scoring and level categorization (5 tests).
- `tests/test_soc.py`: Unit tests for SOCState validation, pressure calculation, and scenario generation (3 tests).

## Inputs
- DataFrame containing `alert_id`, `event_type`, and `anomaly_score` (from Member 2).
- Operational SOC telemetry (`queue_size`, `available_analysts`, `current_workload`, `investigation_capacity`).

## Outputs
- Scored Alert DataFrame with:
  - `severity`: Simulated SOC context [0.0, 1.0].
  - `asset_criticality`: Simulated SOC context [0.0, 1.0].
  - `risk_score`: Continuous risk score [0.0, 100.0].
  - `risk_level`: Standardized string (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- `SOCState` object and continuous capacity pressure index [0.0, 1.0].

## How It Connects to the Pipeline
Downstream consumer is Member 4 (`src/triage/triage_engine.py`). Member 4 consumes both the scored alerts (`risk_score`, `risk_level`) and the `SOCState` to execute adaptive threat triage decisions.

## How to Run
```bash
# Run risk scoring standalone:
python src/triage/risk_scoring.py

# Run SOC state simulation standalone:
python src/soc/soc_state.py
```

## Tests
Run the relevant test suites:
```bash
python -m pytest tests/test_risk_scoring.py tests/test_soc.py -v
```

## Assumptions
- When severity and asset criticality are absent from the dataset, they are simulated deterministically based on attack category and typical enterprise asset weights.
- Capacity pressure index is bounded between 0.0 (idle) and 1.0 (fully saturated).

## Current Limitations
- Weight parameters ($0.50, 0.30, 0.20$) are fixed heuristic defaults.
- SOC state simulation is deterministic and static; does not simulate inter-arrival Poisson alert queues or real-time clock drift.

## Review 2 Status
- **COMPLETED**: Risk scoring, simulated context enrichment, standardized risk levels, SOCState dataclass, and 3 operational scenarios implemented and verified with 8/8 passing tests.

## Deferred Work for Review 3
- Dynamic learning/calibration of risk weights.
- Discrete-event queuing simulation (SimPy) for time-varying SOC shift modeling.
