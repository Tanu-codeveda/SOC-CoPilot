# Member 3 — Risk Scoring & SOC Operational State

## Responsibility
Member 3 is responsible for:
1. **Composite Risk Scoring**: Combining statistical anomaly scores with simulated contextual attributes (`severity` and `asset_criticality`) to compute normalized risk scores (0–100) and discrete risk levels.
2. **SOC Operational State Modeling**: Simulating real-time operational capacity constraints (`queue_size`, `available_analysts`, `current_workload`, `investigation_capacity`) and computing the unified capacity pressure index.

## Review 3 Deliverables
1. **Canonical Risk Scoring (`src/triage/risk_scoring.py`)**:
   - Formula:
     $$\text{Risk Score} = (0.50 \times \text{Anomaly}_{\text{norm}} + 0.30 \times \text{Severity} + 0.20 \times \text{Asset Criticality}) \times 100$$
   - Rigorous validation: `_validate_context_column` guarantees numeric types, non-null values, and strictly bounded $[0.0, 1.0]$ ranges.
   - Standardized 4-tier risk categories:
     - `LOW`: $0 \le \text{Risk} \le 30$
     - `MEDIUM`: $31 \le \text{Risk} \le 70$
     - `HIGH`: $71 \le \text{Risk} \le 85$
     - `CRITICAL`: $86 \le \text{Risk} \le 100$
2. **Canonical SOC State (`src/soc/soc_state.py`)**:
   - `validate_soc_state()`: Enforces integer constraints on queue and analysts, bounded workload $\in [0.0, 1.0]$, and positive capacity.
   - Predefined operational scenarios with case-insensitive resolution: `NORMAL` (pressure 0.25), `BUSY` (pressure 0.90), and `OVERLOADED` (pressure 1.00).
   - Compatibility aliases: `get_soc_state()` and `get_all_soc_scenarios()`.
3. **Simulated Context Transparency**:
   - Explicitly documented that `severity` and `asset_criticality` represent simulated operational context, ensuring academic research integrity.

## Files & Modules
- `src/triage/risk_scoring.py`: Anomaly normalization, context validation, and risk scoring.
- `src/soc/soc_state.py`: `SOCState` dataclass, capacity pressure calculation, and scenario generators.
- `src/triage/capacity_triage.py`: Backward-compatibility adapter for legacy interfaces.
- `tests/test_risk_scoring.py`: 7 automated unit tests for risk scoring and validation.
- `tests/test_soc.py`: 6 automated unit tests for SOC state and validation.

## Verification
```bash
python -m pytest tests/test_risk_scoring.py tests/test_soc.py -v
```
All 13 unit tests pass.
