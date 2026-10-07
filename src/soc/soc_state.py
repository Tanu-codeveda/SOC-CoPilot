"""
soc_state.py
Member 3: SOC State & Capacity Simulation Module (Review 3 Finalized)
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Responsibility:
    - Define SOCState data structure (queue_size, available_analysts, current_workload, investigation_capacity)
    - Compute operational capacity pressure metric (0.0 to 1.0)
    - Provide standardized deterministic operational scenarios (NORMAL, BUSY, OVERLOADED)
    - Validate SOC operational state bounds

Academic Note:
    - SOC queue sizes, analyst availability, and workloads represent SIMULATED PROTOTYPE
      operational conditions designed to test policy behavior under varying capacity pressure.
    - They are NOT native attributes measured in the UNSW-NB15 flow capture.
"""

from dataclasses import dataclass
from typing import Dict, Any


def validate_soc_state(
    queue_size: int,
    available_analysts: int,
    workload: float,
    investigation_capacity: int,
) -> None:
    """
    Validate that SOC operational parameters satisfy domain constraints.
    """
    if queue_size < 0:
        raise ValueError(f"queue_size cannot be negative (got {queue_size}).")
    if available_analysts < 0:
        raise ValueError(f"available_analysts cannot be negative (got {available_analysts}).")
    if not (0.0 <= workload <= 1.0):
        raise ValueError(f"workload must be bounded in [0.0, 1.0] (got {workload}).")
    if investigation_capacity <= 0:
        raise ValueError(f"investigation_capacity must be strictly greater than 0 (got {investigation_capacity}).")


@dataclass
class SOCState:
    """
    Represents an operational snapshot of a Security Operations Center.

    Attributes:
        queue_size: Number of alerts currently awaiting triage / investigation.
        available_analysts: Number of active analysts on duty.
        current_workload: Utilization ratio of analysts (0.0 = completely idle, 1.0 = maximum capacity).
        investigation_capacity: Estimated total alerts the SOC can investigate in the current shift window.
        name: Name of the operational scenario (NORMAL, BUSY, OVERLOADED, or CUSTOM).
    """
    queue_size: int
    available_analysts: int
    current_workload: float
    investigation_capacity: int
    name: str = "CUSTOM"

    def __post_init__(self):
        validate_soc_state(
            queue_size=self.queue_size,
            available_analysts=self.available_analysts,
            workload=self.current_workload,
            investigation_capacity=self.investigation_capacity,
        )


def calculate_capacity_pressure(soc_state: SOCState) -> float:
    """
    Compute unified capacity pressure index between 0.0 and 1.0.

    Factors:
        1. Queue saturation: queue_size / investigation_capacity (capped at 1.0)
        2. Analyst availability penalty: if 0 analysts available, maximum pressure (1.0)
        3. Current workload: direct utilization ratio (0.0 - 1.0)

    Unified pressure is the maximum of workload pressure and queue saturation.
    """
    if soc_state.available_analysts == 0:
        return 1.0

    queue_pressure = min(soc_state.queue_size / soc_state.investigation_capacity, 1.0)
    workload_pressure = soc_state.current_workload

    pressure = max(queue_pressure, workload_pressure)
    return round(min(max(pressure, 0.0), 1.0), 4)


def get_scenario(scenario_name: str) -> SOCState:
    """
    Return predefined deterministic SOC scenarios for reproducible experiments.
    """
    name = scenario_name.strip().upper()
    scenarios = {
        "NORMAL": SOCState(
            queue_size=10,
            available_analysts=5,
            current_workload=0.25,
            investigation_capacity=50,
            name="NORMAL"
        ),
        "BUSY": SOCState(
            queue_size=45,
            available_analysts=3,
            current_workload=0.65,
            investigation_capacity=50,
            name="BUSY"
        ),
        "OVERLOADED": SOCState(
            queue_size=95,
            available_analysts=1,
            current_workload=0.92,
            investigation_capacity=30,
            name="OVERLOADED"
        )
    }

    if name not in scenarios:
        raise ValueError(
            f"Unknown scenario '{scenario_name}'. Available: {list(scenarios.keys())}"
        )
    return scenarios[name]


def get_soc_state(scenario_name: str) -> SOCState:
    """Convenience alias for get_scenario()."""
    return get_scenario(scenario_name)


def get_all_scenarios() -> Dict[str, SOCState]:
    """Return all standard scenarios for multi-scenario comparative evaluation."""
    return {
        name: get_scenario(name) for name in ["NORMAL", "BUSY", "OVERLOADED"]
    }


def get_all_soc_scenarios() -> Dict[str, SOCState]:
    """Convenience alias for get_all_scenarios()."""
    return get_all_scenarios()


if __name__ == "__main__":
    for name, state in get_all_scenarios().items():
        pressure = calculate_capacity_pressure(state)
        print(f"Scenario: {name:<10} | Workload: {state.current_workload:.2f} | "
              f"Queue: {state.queue_size:2d} | Analysts: {state.available_analysts:1d} | "
              f"Pressure: {pressure:.2f}")
