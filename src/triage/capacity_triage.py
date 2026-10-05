"""
capacity_triage.py
Backwards-compatibility adapter for Member 3 triage interface.
Reconciles Member 3 function signatures with the Member 4 triage engine.
"""

import pandas as pd
from src.soc.soc_state import SOCState
from src.triage.triage_engine import (
    triage_single_alert,
    triage_alerts,
    calculate_capacity_pressure as _calc_pressure
)


def calculate_capacity_pressure(
    queue_size: int,
    available_analysts: int,
    investigation_capacity: int
) -> float:
    """Legacy Member 3 pressure calculation interface."""
    state = SOCState(
        queue_size=queue_size,
        available_analysts=available_analysts,
        current_workload=0.0,
        investigation_capacity=investigation_capacity
    )
    return _calc_pressure(state)


def triage_alert(
    risk_score: float,
    queue_size: int,
    available_analysts: int,
    workload: float,
    investigation_capacity: int
) -> str:
    """Legacy Member 3 single alert triage interface."""
    state = SOCState(
        queue_size=queue_size,
        available_analysts=available_analysts,
        current_workload=workload,
        investigation_capacity=investigation_capacity
    )
    level = "HIGH" if risk_score > 70 else ("LOW" if risk_score <= 30 else "MEDIUM")
    action, _ = triage_single_alert(risk_score, level, state)
    if action == "RESOLVE":
        return "Low Priority"
    elif action == "DEFER":
        return "Defer"
    else:
        return "Escalate"


def apply_capacity_aware_triage(
    df: pd.DataFrame,
    queue_size: int,
    available_analysts: int,
    workload: float,
    investigation_capacity: int
) -> pd.DataFrame:
    """Legacy Member 3 DataFrame triage interface."""
    state = SOCState(
        queue_size=queue_size,
        available_analysts=available_analysts,
        current_workload=workload,
        investigation_capacity=investigation_capacity
    )
    result = df.copy()
    if "risk_level" not in result.columns and "risk_score" in result.columns:
        from src.triage.risk_scoring import assign_risk_level
        result = assign_risk_level(result)
    triaged = triage_alerts(result, state)
    triaged["triage_decision"] = triaged["triage_action"].map({
        "RESOLVE": "Low Priority",
        "DEFER": "Defer",
        "ESCALATE": "Escalate"
    })
    return triaged
"""
SOC-CoPilot - Capacity-Aware Triage Module

Member 3:
Make alert triage decisions using:
- Risk score
- SOC queue size
- Available analysts
- Current workload
- Investigation capacity

Possible decisions:
- Escalate
- Defer
- Low Priority
"""

import pandas as pd


def calculate_capacity_pressure(
    queue_size: int,
    available_analysts: int,
    investigation_capacity: int
) -> float:
    """
    Calculate how much pressure the SOC is currently under.

    Returns a normalized pressure value between 0 and 1.
    0 = low pressure
    1 = very high pressure
    """

    if queue_size < 0:
        raise ValueError("queue_size cannot be negative.")

    if available_analysts < 0:
        raise ValueError("available_analysts cannot be negative.")

    if investigation_capacity <= 0:
        raise ValueError("investigation_capacity must be greater than 0.")

    queue_pressure = min(queue_size / investigation_capacity, 1.0)

    analyst_pressure = 1.0 if available_analysts == 0 else 0.0

    pressure = max(queue_pressure, analyst_pressure)

    return pressure


def triage_alert(
    risk_score: float,
    queue_size: int,
    available_analysts: int,
    workload: float,
    investigation_capacity: int
) -> str:
    """
    Make a capacity-aware triage decision for one alert.

    Risk score:
        0-100

    Workload:
        0.0-1.0
        0.0 = no workload
        1.0 = maximum workload

    Decisions:
        High-risk alerts -> Escalate
        Medium-risk alerts + high SOC pressure -> Defer
        Medium-risk alerts + low SOC pressure -> Escalate
        Low-risk alerts -> Low Priority
    """

    if not 0 <= risk_score <= 100:
        raise ValueError("risk_score must be between 0 and 100.")

    if not 0 <= workload <= 1:
        raise ValueError("workload must be between 0 and 1.")

    capacity_pressure = calculate_capacity_pressure(
        queue_size,
        available_analysts,
        investigation_capacity
    )

    # High-risk alerts should receive immediate attention.
    if risk_score > 70:
        return "Escalate"

    # Low-risk alerts can remain low priority.
    if risk_score <= 30:
        return "Low Priority"

    # Medium-risk alerts are affected by SOC capacity.
    if workload >= 0.80 or capacity_pressure >= 0.80:
        return "Defer"

    return "Escalate"


def apply_capacity_aware_triage(
    df: pd.DataFrame,
    queue_size: int,
    available_analysts: int,
    workload: float,
    investigation_capacity: int
) -> pd.DataFrame:
    """
    Apply capacity-aware triage to all alerts in a DataFrame.

    The triage decision combines:
        - Alert risk score
        - Current SOC queue size
        - Available analysts
        - Analyst workload
        - Investigation capacity

The purpose is to prioritize alerts while considering
the current operating capacity of the SOC.
"""

    if "risk_score" not in df.columns:
        raise ValueError("Required column missing: risk_score")

    result = df.copy()

    result["triage_decision"] = result["risk_score"].apply(
        lambda score: triage_alert(
            risk_score=score,
            queue_size=queue_size,
            available_analysts=available_analysts,
            workload=workload,
            investigation_capacity=investigation_capacity
        )
    )

    return result