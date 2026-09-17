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
