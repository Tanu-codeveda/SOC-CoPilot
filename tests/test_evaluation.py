"""
Unit tests for Member 4: Evaluation Module (Review 3 Finalized)
Run with: pytest tests/test_evaluation.py -v
"""

import pandas as pd
import pytest
from src.soc.soc_state import get_scenario
from src.evaluation.evaluate import (
    calculate_triage_metrics,
    calculate_high_risk_coverage,
    calculate_critical_risk_coverage,
    calculate_ground_truth_metrics,
    compare_methods,
    evaluate_all_scenarios,
    run_threshold_sensitivity_analysis,
)


@pytest.fixture
def mock_results():
    return pd.DataFrame({
        "alert_id": [1, 2, 3, 4],
        "risk_level": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        "triage_action": ["RESOLVE", "DEFER", "ESCALATE", "ESCALATE"],
        "label": [0, 0, 1, 1]
    })


def test_calculate_triage_metrics(mock_results):
    metrics = calculate_triage_metrics(mock_results)
    assert metrics["total_alerts"] == 4
    assert metrics["resolved"] == 1
    assert metrics["deferred"] == 1
    assert metrics["escalated"] == 2
    assert metrics["alert_reduction"] == 0.5


def test_calculate_high_risk_coverage(mock_results):
    cov = calculate_high_risk_coverage(mock_results)
    assert cov == 1.0


def test_calculate_critical_risk_coverage(mock_results):
    cov = calculate_critical_risk_coverage(mock_results)
    assert cov == 1.0


def test_calculate_ground_truth_metrics(mock_results):
    gt = calculate_ground_truth_metrics(mock_results)
    assert gt["precision"] == 1.0
    assert gt["recall"] == 1.0
    assert gt["f1_score"] == 1.0
    assert gt["false_positive_rate"] == 0.0


def test_compare_methods(mock_results):
    baseline_df = mock_results.copy()
    baseline_df["triage_action"] = ["RESOLVE", "ESCALATE", "ESCALATE", "ESCALATE"]

    comparison = compare_methods(baseline_df, mock_results, "TEST")
    assert len(comparison) == 2
    assert "alert_reduction" in comparison.columns


def test_evaluate_all_scenarios():
    alerts = pd.DataFrame({
        "alert_id": [1, 2, 3],
        "risk_score": [10.0, 50.0, 90.0],
        "risk_level": ["LOW", "MEDIUM", "HIGH"],
        "label": [0, 0, 1]
    })
    results = evaluate_all_scenarios(alerts)
    assert len(results) >= 4  # Baseline + NORMAL + BUSY + OVERLOADED
    assert "scenario" in results.columns
    assert "critical_risk_coverage" in results.columns


def test_threshold_sensitivity_analysis():
    alerts = pd.DataFrame({
        "alert_id": [1, 2, 3, 4],
        "risk_score": [20.0, 50.0, 80.0, 95.0],
        "risk_level": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    })
    overloaded = get_scenario("OVERLOADED")
    sens = run_threshold_sensitivity_analysis(alerts, overloaded, thresholds=[0.40, 0.60, 0.80])
    assert len(sens) == 3
    assert "alert_reduction_pct" in sens.columns
    assert (sens["high_risk_coverage"] == 1.0).all()


def test_threshold_sensitivity_defaults():
    alerts = pd.DataFrame({
        "alert_id": [1, 2, 3, 4],
        "risk_score": [20.0, 50.0, 80.0, 95.0],
        "risk_level": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    })
    sens = run_threshold_sensitivity_analysis(alerts)
    # Default threshold list has 8 values: [0.50, 0.60, 0.70, 0.80, 0.85, 0.90, 0.95, 1.00]
    assert len(sens) == 8
    assert "alert_reduction_pct" in sens.columns
    assert (sens["high_risk_coverage"] == 1.0).all()
    assert (sens["critical_risk_coverage"] == 1.0).all()

