import pandas as pd

from src.triage.triage_engine import (
    SOCState,
    triage_alerts
)


def test_critical_alert_is_escalated():

    alerts = pd.DataFrame({
        "alert_id": ["A1"],
        "risk_score": [95],
        "risk_level": ["CRITICAL"]
    })

    soc = SOCState(
        queue_size=100,
        available_analysts=1,
        current_workload=1.0,
        investigation_capacity=5
    )

    result = triage_alerts(
        alerts,
        soc
    )

    assert (
        result.iloc[0]["triage_action"]
        == "ESCALATE"
    )


def test_low_risk_alert_is_resolved():

    alerts = pd.DataFrame({
        "alert_id": ["A1"],
        "risk_score": [15],
        "risk_level": ["LOW"]
    })

    soc = SOCState(
        queue_size=5,
        available_analysts=5,
        current_workload=0.2,
        investigation_capacity=50
    )

    result = triage_alerts(
        alerts,
        soc
    )

    assert (
        result.iloc[0]["triage_action"]
        == "RESOLVE"
    )


def test_medium_risk_changes_with_capacity():

    alerts = pd.DataFrame({
        "alert_id": ["A1"],
        "risk_score": [50],
        "risk_level": ["MEDIUM"]
    })

    normal_soc = SOCState(
        queue_size=5,
        available_analysts=5,
        current_workload=0.2,
        investigation_capacity=50
    )

    overloaded_soc = SOCState(
        queue_size=100,
        available_analysts=1,
        current_workload=0.95,
        investigation_capacity=5
    )

    normal_result = triage_alerts(
        alerts,
        normal_soc
    )

    overloaded_result = triage_alerts(
        alerts,
        overloaded_soc
    )

    assert (
        normal_result.iloc[0]["triage_action"]
        == "ESCALATE"
    )

    assert (
        overloaded_result.iloc[0]["triage_action"]
        == "DEFER"
    )

def test_high_risk_alert_is_escalated_when_overloaded():
    alerts = pd.DataFrame({
        "alert_id": ["A1"],
        "risk_score": [85],
        "risk_level": ["HIGH"]
    })

    overloaded_soc = SOCState(
        queue_size=100,
        available_analysts=1,
        current_workload=0.95,
        investigation_capacity=5
    )

    result = triage_alerts(
        alerts,
        overloaded_soc
    )

    assert (
        result.iloc[0]["triage_action"]
        == "ESCALATE"
    )