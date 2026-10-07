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


def test_high_critical_invariant_across_all_scenarios():
    """Verify high and critical risk alerts are ALWAYS escalated regardless of SOC pressure."""
    for scenario_name in ["NORMAL", "BUSY", "OVERLOADED"]:
        state = get_scenario(scenario_name)
        
        # Critical alert
        crit_act, _ = triage_single_alert(92.0, "CRITICAL", state)
        assert crit_act == ACTION_ESCALATE, f"Critical alert failed to escalate under {scenario_name}"
        
        # High alert
        high_act, _ = triage_single_alert(75.0, "HIGH", state)
        assert high_act == ACTION_ESCALATE, f"High alert failed to escalate under {scenario_name}"


def test_baseline_vs_proposed_identical_inputs(sample_scored_alerts):
    """Verify that baseline and proposed triage operate on identical input data and maintain length and ids."""
    overloaded = get_scenario("OVERLOADED")
    baseline_res = baseline_triage(sample_scored_alerts)
    proposed_res = triage_alerts(sample_scored_alerts, overloaded)

    assert len(baseline_res) == len(proposed_res) == len(sample_scored_alerts)
    assert list(baseline_res["alert_id"]) == list(proposed_res["alert_id"])
    
    # Baseline escalates MEDIUM, proposed defers MEDIUM under OVERLOADED
    baseline_med = baseline_res.loc[baseline_res["risk_level"] == "MEDIUM", "triage_action"].iloc[0]
    proposed_med = proposed_res.loc[proposed_res["risk_level"] == "MEDIUM", "triage_action"].iloc[0]
    assert baseline_med == ACTION_ESCALATE
    assert proposed_med == ACTION_DEFER


def test_canonical_actions_only(sample_scored_alerts):
    """Ensure canonical engine outputs only RESOLVE, DEFER, ESCALATE and no legacy values."""
    for scenario_name in ["NORMAL", "BUSY", "OVERLOADED"]:
        state = get_scenario(scenario_name)
        res = triage_alerts(sample_scored_alerts, state)
        valid_actions = {ACTION_RESOLVE, ACTION_DEFER, ACTION_ESCALATE}
        assert set(res["triage_action"]).issubset(valid_actions)
        assert "Low Priority" not in res["triage_action"].values

