"""
SOC-CoPilot - SOC State and Scenario Generator

Member 3:
SOC State

Responsibility:
    - Represent the current SOC operating condition
    - Model queue size
    - Model available analysts
    - Model analyst workload
    - Model investigation capacity
    - Provide reproducible Normal, Busy and Overloaded scenarios

Important:
    These values are simulated prototype attributes.
    They are NOT directly measured from the UNSW-NB15 dataset.
"""


# ---------------------------------------------------------
# Controlled SOC scenarios
# ---------------------------------------------------------

SOC_SCENARIOS = {
    "Normal": {
        "queue_size": 10,
        "available_analysts": 5,
        "workload": 0.30,
        "investigation_capacity": 10,
    },

    "Busy": {
        "queue_size": 30,
        "available_analysts": 3,
        "workload": 0.70,
        "investigation_capacity": 5,
    },

    "Overloaded": {
        "queue_size": 60,
        "available_analysts": 1,
        "workload": 0.95,
        "investigation_capacity": 2,
    },
}


# ---------------------------------------------------------
# Validate SOC state
# ---------------------------------------------------------

def validate_soc_state(
    queue_size: int,
    available_analysts: int,
    workload: float,
    investigation_capacity: int,
) -> None:
    """
    Validate the SOC state parameters.

    Rules:
        queue_size >= 0
        available_analysts >= 0
        workload must be between 0 and 1
        investigation_capacity >= 0
    """

    if queue_size < 0:
        raise ValueError(
            "queue_size must be greater than or equal to 0."
        )

    if available_analysts < 0:
        raise ValueError(
            "available_analysts cannot be negative."
        )

    if not 0 <= workload <= 1:
        raise ValueError(
            "workload must be between 0 and 1."
        )

    if investigation_capacity < 0:
        raise ValueError(
            "investigation_capacity cannot be negative."
        )


# ---------------------------------------------------------
# Get one SOC scenario
# ---------------------------------------------------------

def get_soc_state(
    scenario_name: str
) -> dict:
    """
    Return the parameters for a named SOC scenario.

    Supported scenarios:
        Normal
        Busy
        Overloaded
    """

    if scenario_name not in SOC_SCENARIOS:
        raise ValueError(
            f"Unknown SOC scenario: {scenario_name}"
        )

    state = SOC_SCENARIOS[scenario_name].copy()

    validate_soc_state(
        queue_size=state["queue_size"],
        available_analysts=state["available_analysts"],
        workload=state["workload"],
        investigation_capacity=state["investigation_capacity"],
    )

    state["scenario"] = scenario_name

    return state


# ---------------------------------------------------------
# Get all SOC scenarios
# ---------------------------------------------------------

def get_all_soc_scenarios() -> dict:
    """
    Return all controlled SOC scenarios.

    Used for reproducible experiments comparing
    different workload conditions.
    """

    return {
        name: get_soc_state(name)
        for name in SOC_SCENARIOS
    }


# ---------------------------------------------------------
# Calculate capacity pressure
# ---------------------------------------------------------

def calculate_capacity_pressure(
    queue_size: int,
    investigation_capacity: int,
) -> float:
    """
    Calculate SOC capacity pressure.

    Capacity pressure represents how strongly
    the current alert queue exceeds the available
    investigation capacity.

    Result:
        0.0 -> no pressure
        higher values -> greater pressure
    """

    if queue_size < 0:
        raise ValueError(
            "queue_size cannot be negative."
        )

    if investigation_capacity < 0:
        raise ValueError(
            "investigation_capacity cannot be negative."
        )

    if investigation_capacity == 0:
        return float("inf")

    return queue_size / investigation_capacity


# ---------------------------------------------------------
# Simple manual check
# ---------------------------------------------------------

if __name__ == "__main__":

    for scenario in ["Normal", "Busy", "Overloaded"]:

        state = get_soc_state(scenario)

        pressure = calculate_capacity_pressure(
            queue_size=state["queue_size"],
            investigation_capacity=state["investigation_capacity"],
        )

        print(f"\nScenario: {scenario}")
        print(f"Queue size: {state['queue_size']}")
        print(
            f"Available analysts: "
            f"{state['available_analysts']}"
        )
        print(f"Workload: {state['workload']}")
        print(
            f"Investigation capacity: "
            f"{state['investigation_capacity']}"
        )
        print(f"Capacity pressure: {pressure:.2f}")