import pandas as pd

from src.triage.risk_scoring import (
    calculate_risk_score,
    assign_risk_level,
)

from src.triage.capacity_triage import (
    calculate_capacity_pressure,
    triage_alert,
    apply_capacity_aware_triage,
)


def create_sample_data():
    return pd.DataFrame({
        "alert_id": [1, 2, 3],
        "anomaly_score": [0.1, 0.5, 0.9],
        "severity": [0.2, 0.6, 1.0],
        "asset_criticality": [0.3, 0.7, 1.0],
    })


def test_calculate_risk_score():
    df = create_sample_data()

    result = calculate_risk_score(df)

    assert "risk_score" in result.columns
    assert result["risk_score"].between(0, 100).all()


def test_assign_risk_level():
    df = pd.DataFrame({
        "risk_score": [20, 50, 80]
    })

    result = assign_risk_level(df)

    assert list(result["risk_level"]) == [
        "LOW",
        "HIGH",
        "CRITICAL",
    ]


def test_capacity_pressure():
    pressure = calculate_capacity_pressure(
        queue_size=80,
        available_analysts=2,
        investigation_capacity=100,
    )

    assert pressure == 0.8


def test_high_risk_is_escalated():
    decision = triage_alert(
        risk_score=90,
        queue_size=80,
        available_analysts=1,
        workload=0.9,
        investigation_capacity=100,
    )

    assert decision == "Escalate"


def test_medium_risk_is_deferred_when_soc_is_busy():
    decision = triage_alert(
        risk_score=55,
        queue_size=90,
        available_analysts=1,
        workload=0.9,
        investigation_capacity=100,
    )

    assert decision == "Defer"


def test_low_risk_is_low_priority():
    decision = triage_alert(
        risk_score=20,
        queue_size=10,
        available_analysts=3,
        workload=0.2,
        investigation_capacity=100,
    )

    assert decision == "Low Priority"


def test_apply_capacity_aware_triage():
    df = pd.DataFrame({
        "risk_score": [20, 55, 90]
    })

    result = apply_capacity_aware_triage(
        df,
        queue_size=90,
        available_analysts=1,
        workload=0.9,
        investigation_capacity=100,
    )

    assert "triage_decision" in result.columns
    assert len(result) == 3

def test_calculate_risk_score_without_optional_columns():
    df = pd.DataFrame({
        "alert_id": [1, 2, 3, 4, 5],
        "event_type": ["Normal", "Normal", "DoS", "Exploits", "Normal"],
        "label": [0, 0, 1, 1, 0],
        "anomaly_score": [0.05, 0.11, 0.68, 0.93, 0.09],
    })

    result = calculate_risk_score(df)

    assert "risk_score" in result.columns
    assert result["risk_score"].between(0, 100).all()

    result = assign_risk_level(result)

    assert "risk_level" in result.columns
