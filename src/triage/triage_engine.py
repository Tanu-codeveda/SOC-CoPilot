"""
triage_engine.py
Member 4: Capacity-Aware Threat Triage Module
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Responsibility:
    - Ingest alert risk information (risk_score, risk_level)
    - Ingest current SOC operational state (SOCState)
    - Execute capacity-aware adaptive triage policy
    - Generate standardized triage action (RESOLVE / DEFER / ESCALATE)
    - Provide explicit, transparent triage explanation (triage_reason)
    - Implement baseline (risk-only) triage for direct comparative evaluation

Key Research Comparison:
    BASELINE:
        Alert Risk -> Priority / Action (Capacity Ignored)
    PROPOSED:
        Alert Risk + Current SOC State -> Capacity-Aware Adaptive Triage
"""

import sys
from pathlib import Path
from typing import Tuple
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.soc.soc_state import SOCState, calculate_capacity_pressure
from src.triage.risk_scoring import (
    RISK_LEVEL_LOW,
    RISK_LEVEL_MEDIUM,
    RISK_LEVEL_HIGH,
    RISK_LEVEL_CRITICAL,
)

# Standardized Triage Actions
ACTION_RESOLVE = "RESOLVE"
ACTION_DEFER = "DEFER"
ACTION_ESCALATE = "ESCALATE"

# Explicit Operational Capacity Thresholds (No hidden magic numbers)
HIGH_CAPACITY_PRESSURE_THRESHOLD = 0.80
MODERATE_CAPACITY_PRESSURE_THRESHOLD = 0.50


def triage_single_alert(
    risk_score: float,
    risk_level: str,
    soc_state: SOCState
) -> Tuple[str, str]:
    """
    Decide the capacity-aware triage action and reason for a single alert.

    Policy:
        - CRITICAL: Always ESCALATE (highest operational priority).
        - HIGH: Always ESCALATE (retained even under high workload).
        - MEDIUM: Dynamically adapted:
            * pressure >= 0.80 -> DEFER (SOC under severe constraint)
            * pressure >= 0.50 -> DEFER (SOC under moderate constraint)
            * pressure < 0.50  -> ESCALATE (sufficient capacity available)
        - LOW: Always RESOLVE (automated resolution to prevent alert fatigue).
    """
    pressure = calculate_capacity_pressure(soc_state)
    normalized_level = str(risk_level).strip().upper()

    if normalized_level == RISK_LEVEL_CRITICAL:
        return (
            ACTION_ESCALATE,
            f"Critical-risk alert ({risk_score:.1f}) escalated immediately regardless of SOC capacity."
        )

    if normalized_level == RISK_LEVEL_HIGH:
        if pressure >= HIGH_CAPACITY_PRESSURE_THRESHOLD:
            return (
                ACTION_ESCALATE,
                f"High-risk alert ({risk_score:.1f}) escalated for analyst investigation despite elevated SOC workload (pressure: {pressure:.2f})."
            )
        return (
            ACTION_ESCALATE,
            f"High-risk alert ({risk_score:.1f}) escalated for prompt analyst investigation."
        )

    if normalized_level == RISK_LEVEL_MEDIUM:
        if pressure >= HIGH_CAPACITY_PRESSURE_THRESHOLD:
            return (
                ACTION_DEFER,
                f"Medium-risk alert ({risk_score:.1f}) deferred because SOC capacity is severely constrained (pressure: {pressure:.2f} >= {HIGH_CAPACITY_PRESSURE_THRESHOLD})."
            )
        elif pressure >= MODERATE_CAPACITY_PRESSURE_THRESHOLD:
            return (
                ACTION_DEFER,
                f"Medium-risk alert ({risk_score:.1f}) deferred due to moderate SOC workload (pressure: {pressure:.2f} >= {MODERATE_CAPACITY_PRESSURE_THRESHOLD})."
            )
        else:
            return (
                ACTION_ESCALATE,
                f"Medium-risk alert ({risk_score:.1f}) escalated because sufficient SOC capacity is available (pressure: {pressure:.2f} < {MODERATE_CAPACITY_PRESSURE_THRESHOLD})."
            )

    if normalized_level == RISK_LEVEL_LOW:
        return (
            ACTION_RESOLVE,
            f"Low-risk alert ({risk_score:.1f}) resolved automatically to protect analyst attention."
        )

    return (
        ACTION_DEFER,
        f"Unrecognized risk level '{risk_level}'; deferred for supervisor review."
    )


def triage_alerts(
    alerts: pd.DataFrame,
    soc_state: SOCState
) -> pd.DataFrame:
    """
    Apply capacity-aware triage to a DataFrame of scored alerts.

    Appends:
        - soc_queue_size
        - available_analysts
        - current_workload
        - investigation_capacity
        - soc_capacity_pressure
        - triage_action
        - triage_reason
    """
    required = {"alert_id", "risk_score", "risk_level"}
    missing = required - set(alerts.columns)
    if missing:
        raise ValueError(f"Missing required columns for triage: {sorted(missing)}")

    result = alerts.copy()
    pressure = calculate_capacity_pressure(soc_state)

    decisions = result.apply(
        lambda row: triage_single_alert(
            risk_score=float(row["risk_score"]),
            risk_level=row["risk_level"],
            soc_state=soc_state
        ),
        axis=1
    )

    # Attach SOC context snapshot
    result["soc_queue_size"] = soc_state.queue_size
    result["available_analysts"] = soc_state.available_analysts
    result["current_workload"] = soc_state.current_workload
    result["investigation_capacity"] = soc_state.investigation_capacity
    result["soc_capacity_pressure"] = pressure

    # Attach decisions
    result["triage_action"] = [d[0] for d in decisions]
    result["triage_reason"] = [d[1] for d in decisions]

    return result


def baseline_triage(alerts: pd.DataFrame) -> pd.DataFrame:
    """
    Conventional Risk-Only Baseline Triage.

    Policy:
        - CRITICAL, HIGH, MEDIUM -> ESCALATE (all suspected risks escalated)
        - LOW -> RESOLVE
        - Capacity, workload, and queue state are completely ignored.
    """
    required = {"alert_id", "risk_score", "risk_level"}
    missing = required - set(alerts.columns)
    if missing:
        raise ValueError(f"Missing required columns for baseline triage: {sorted(missing)}")

    result = alerts.copy()

    def _baseline_action(risk_level: str) -> Tuple[str, str]:
        level = str(risk_level).strip().upper()
        if level in {RISK_LEVEL_CRITICAL, RISK_LEVEL_HIGH, RISK_LEVEL_MEDIUM}:
            return (
                ACTION_ESCALATE,
                f"Baseline risk-only policy: {level} alert escalated without considering SOC capacity."
            )
        return (
            ACTION_RESOLVE,
            "Baseline risk-only policy: LOW risk alert resolved."
        )

    decisions = result["risk_level"].apply(_baseline_action)
    result["triage_action"] = [d[0] for d in decisions]
    result["triage_reason"] = [d[1] for d in decisions]
    return result


if __name__ == "__main__":
    from src.soc.soc_state import get_scenario

    sample = pd.DataFrame({
        "alert_id": [1, 2, 3, 4],
        "risk_score": [15.0, 50.0, 80.0, 95.0],
        "risk_level": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    })

    print("=== BASELINE (RISK ONLY) ===")
    base = baseline_triage(sample)
    print(base[["alert_id", "risk_level", "triage_action", "triage_reason"]])

    print("\n=== PROPOSED (NORMAL SOC) ===")
    norm_res = triage_alerts(sample, get_scenario("NORMAL"))
    print(norm_res[["alert_id", "risk_level", "triage_action", "triage_reason"]])

    print("\n=== PROPOSED (OVERLOADED SOC) ===")
    ovl_res = triage_alerts(sample, get_scenario("OVERLOADED"))
    print(ovl_res[["alert_id", "risk_level", "triage_action", "triage_reason"]])
