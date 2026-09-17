"""
soc_state.py
Member 3: SOC State & Capacity Simulation Module
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Responsibility:
    - Define SOCState data structure (queue_size, available_analysts, current_workload, investigation_capacity)
    - Compute operational capacity pressure metric (0.0 to 1.0)
    - Provide standardized deterministic operational scenarios (NORMAL, BUSY, OVERLOADED)
    - Support research inquiry: "How should alert triage change under fluctuating SOC capacity?"

Review 2 Status:
    - Lightweight, deterministic synthetic state simulation for Review 2 prototype.
    - No over-engineered stochastic/queueing simulators.
"""

from dataclasses import dataclass
from typing import Dict


@dataclass
class SOCState:
    """
    Represents the operational snapshot of a Security Operations Center.

    Attributes:
        queue_size: Number of alerts currently awaiting triage / investigation.
        available_analysts: Number of tier-1/tier-2 analysts on duty.
        current_workload: Utilization ratio of analysts (0.0 = completely idle, 1.0 = maximum capacity).
        investigation_capacity: Estimated total alerts the SOC can investigate in the current shift window.
        name: Name of the scenario or operational condition (e.g., NORMAL, BUSY, OVERLOADED).
    """
    queue_size: int
    available_analysts: int
    current_workload: float
    investigation_capacity: int
    name: str = "CUSTOM"

    def __post_init__(self):
        if self.queue_size < 0:
            raise ValueError("queue_size cannot be negative.")
        if self.available_analysts < 0:
            raise ValueError("available_analysts cannot be negative.")
        if not 0.0 <= self.current_workload <= 1.0:
            raise ValueError("current_workload must be a float between 0.0 and 1.0.")
        if self.investigation_capacity <= 0:
            raise ValueError("investigation_capacity must be strictly greater than 0.")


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


def get_all_scenarios() -> Dict[str, SOCState]:
    """
    Return all standard scenarios for multi-scenario comparative evaluation.
    """
    return {
        name: get_scenario(name) for name in ["NORMAL", "BUSY", "OVERLOADED"]
    }


if __name__ == "__main__":
    for name, state in get_all_scenarios().items():
        pressure = calculate_capacity_pressure(state)
        print(f"Scenario: {name:<10} | Workload: {state.current_workload:.2f} | "
              f"Queue: {state.queue_size:2d} | Analysts: {state.available_analysts:1d} | "
              f"Pressure: {pressure:.2f}")
