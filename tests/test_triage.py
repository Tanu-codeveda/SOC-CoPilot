"""
Unit tests for Member 4: Capacity-Aware Triage Engine
Run with: pytest tests/test_triage.py
"""

import pandas as pd
import pytest
from src.soc.soc_state import SOCState, get_scenario
from src.triage.triage_engine import (
    triage_single_alert,
    triage_alerts,
    baseline_triage,
    ACTION_RESOLVE,
    ACTION_DEFER,
    ACTION_ESCALATE,
)
from src.triage.capacity_triage import (
    triage_alert as legacy_triage_alert,
    calculate_capacity_pressure as legacy_calc_pressure,
)


@pytest.fixture
def sample_scored_alerts():
    return pd.DataFrame({
        "alert_id": [1, 2, 3, 4],
        "risk_score": [20.0, 55.0, 78.0, 95.0],
        "risk_level": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    })


def test_critical_alert_always_escalated():
    overloaded = get_scenario("OVERLOADED")
    action, reason = triage_single_alert(95.0, "CRITICAL", overloaded)
    assert action == ACTION_ESCALATE
    assert "Critical-risk" in reason


def test_high_risk_alert_always_escalated():
    overloaded = get_scenario("OVERLOADED")
    action, reason = triage_single_alert(80.0, "HIGH", overloaded)
    assert action == ACTION_ESCALATE


def test_low_risk_alert_always_resolved():
    normal = get_scenario("NORMAL")
    action, reason = triage_single_alert(15.0, "LOW", normal)
    assert action == ACTION_RESOLVE


def test_medium_risk_adapts_to_capacity():
    normal = get_scenario("NORMAL")
    overloaded = get_scenario("OVERLOADED")

    normal_action, _ = triage_single_alert(50.0, "MEDIUM", normal)
    overloaded_action, _ = triage_single_alert(50.0, "MEDIUM", overloaded)

    assert normal_action == ACTION_ESCALATE
    assert overloaded_action == ACTION_DEFER


def test_triage_alerts_dataframe(sample_scored_alerts):
    overloaded = get_scenario("OVERLOADED")
    result = triage_alerts(sample_scored_alerts, overloaded)

    for col in ["triage_action", "triage_reason", "soc_capacity_pressure"]:
        assert col in result.columns

    actions = list(result["triage_action"])
    # Alert 1 (LOW) -> RESOLVE, Alert 2 (MEDIUM) -> DEFER, Alert 3 (HIGH) -> ESCALATE, Alert 4 (CRITICAL) -> ESCALATE
    assert actions == [ACTION_RESOLVE, ACTION_DEFER, ACTION_ESCALATE, ACTION_ESCALATE]


def test_baseline_triage(sample_scored_alerts):
    result = baseline_triage(sample_scored_alerts)
    actions = list(result["triage_action"])
    # In baseline: LOW -> RESOLVE, others -> ESCALATE
    assert actions == [ACTION_RESOLVE, ACTION_ESCALATE, ACTION_ESCALATE, ACTION_ESCALATE]


def test_legacy_member3_adapter():
    pressure = legacy_calc_pressure(80, 2, 100)
    assert pressure == 0.8

    dec_high = legacy_triage_alert(90, 80, 1, 0.9, 100)
    assert dec_high == "Escalate"

    dec_med = legacy_triage_alert(55, 90, 1, 0.9, 100)
    assert dec_med == "Defer"

    dec_low = legacy_triage_alert(20, 10, 3, 0.2, 100)
    assert dec_low == "Low Priority"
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
