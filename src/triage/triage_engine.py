from dataclasses import dataclass
import pandas as pd

HIGH_CAPACITY_PRESSURE = 0.80
MEDIUM_CAPACITY_PRESSURE = 0.50

@dataclass
class SOCState:
    queue_size: int
    available_analysts: int
    current_workload: float
    investigation_capacity: int


def calculate_capacity_pressure(soc_state: SOCState) -> float:
    """
    Calculate current SOC capacity pressure from 0 to 1.
    """

    workload_pressure = soc_state.current_workload

    if soc_state.investigation_capacity <= 0:
        capacity_pressure = 1.0
    else:
        queue_pressure = (
            soc_state.queue_size
            / soc_state.investigation_capacity
        )

        capacity_pressure = min(queue_pressure, 1.0)

    pressure = max(
        workload_pressure,
        capacity_pressure
    )

    return min(max(pressure, 0.0), 1.0)


def triage_single_alert(
    risk_score: float,
    risk_level: str,
    soc_state: SOCState
) -> tuple[str, str]:

    pressure = calculate_capacity_pressure(soc_state)

    risk_level = risk_level.upper()

    if risk_level == "CRITICAL":
        return (
            "ESCALATE",
            "Critical-risk alert requires immediate analyst attention."
        )

    if risk_level == "HIGH":
        return (
            "ESCALATE",
            "High-risk alert requires analyst investigation."
        )

    if risk_level == "MEDIUM":

        if pressure >= HIGH_CAPACITY_PRESSURE:
            return (
                "DEFER",
                "Medium-risk alert deferred because SOC capacity is severely constrained."
            )

        if pressure >= MEDIUM_CAPACITY_PRESSURE:
            return (
                "DEFER",
                "Medium-risk alert deferred because SOC workload is high."
            )

        return (
            "ESCALATE",
            "Medium-risk alert escalated because sufficient SOC capacity is available."
        )

    if risk_level == "LOW":
        return (
            "RESOLVE",
            "Low-risk alert does not require immediate analyst investigation."
        )

    return (
        "DEFER",
        "Unknown risk level; alert deferred for manual review."
    )


def triage_alerts(
    alerts: pd.DataFrame,
    soc_state: SOCState
) -> pd.DataFrame:
    """
    Apply capacity-aware triage to a DataFrame.

    Required columns:
    alert_id
    risk_score
    risk_level
    """

    required_columns = {
        "alert_id",
        "risk_score",
        "risk_level"
    }

    missing = required_columns - set(alerts.columns)

    if missing:
        raise ValueError(
            f"Missing required columns: {sorted(missing)}"
        )

    result = alerts.copy()

    decisions = result.apply(
        lambda row: triage_single_alert(
            row["risk_score"],
            row["risk_level"],
            soc_state
        ),
        axis=1
    )

    result["triage_action"] = decisions.apply(
        lambda x: x[0]
    )

    result["triage_reason"] = decisions.apply(
        lambda x: x[1]
    )

    return result


def baseline_triage(
    alerts: pd.DataFrame
) -> pd.DataFrame:
    """
    Risk-only baseline.

    SOC capacity is ignored.
    """

    result = alerts.copy()

    def decide(risk_level):
        risk_level = risk_level.upper()

        if risk_level in {"CRITICAL", "HIGH", "MEDIUM"}:
            return "ESCALATE"

        return "RESOLVE"

    result["triage_action"] = (
        result["risk_level"].apply(decide)
    )

    result["triage_reason"] = (
        "Decision based only on alert risk; SOC capacity ignored."
    )

    return result