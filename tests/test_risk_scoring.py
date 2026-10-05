"""
Unit tests for Member 3: Risk Scoring Module
Run with: pytest tests/test_risk_scoring.py
"""

import pandas as pd
import pytest
from src.triage.risk_scoring import (
    normalize_anomaly_score,
    enrich_with_simulated_context,
    calculate_risk_score,
    assign_risk_level,
    score_and_classify_risk,
    RISK_LEVEL_LOW,
    RISK_LEVEL_MEDIUM,
    RISK_LEVEL_HIGH,
    RISK_LEVEL_CRITICAL,
)


@pytest.fixture
def mock_anomaly_df():
    return pd.DataFrame({
        "alert_id": [1, 2, 3, 4],
        "event_type": ["Normal", "Exploits", "DoS", "Normal"],
        "anomaly_score": [-0.1, 0.0, 0.1, 0.2],
        "severity": [0.1, 0.8, 0.9, 0.2],
        "asset_criticality": [0.3, 0.9, 0.8, 0.2]
    })


def test_normalize_anomaly_score():
    scores = pd.Series([10.0, 20.0, 30.0])
    norm = normalize_anomaly_score(scores)
    assert norm.min() == 0.0
    assert norm.max() == 1.0


def test_calculate_risk_score(mock_anomaly_df):
    result = calculate_risk_score(mock_anomaly_df)
    assert "risk_score" in result.columns
    assert result["risk_score"].between(0.0, 100.0).all()


def test_assign_risk_level():
    df = pd.DataFrame({
        "risk_score": [15.0, 50.0, 75.0, 95.0]
    })
    result = assign_risk_level(df)
    assert list(result["risk_level"]) == [
        RISK_LEVEL_LOW,
        RISK_LEVEL_MEDIUM,
        RISK_LEVEL_HIGH,
        RISK_LEVEL_CRITICAL
    ]


def test_enrich_with_simulated_context():
    df = pd.DataFrame({
        "alert_id": [1, 2],
        "event_type": ["Exploits", "Normal"],
        "anomaly_score": [0.5, 0.1]
    })
    enriched = enrich_with_simulated_context(df)
    assert "severity" in enriched.columns
    assert "asset_criticality" in enriched.columns
    assert enriched.loc[0, "severity"] > enriched.loc[1, "severity"]


def test_score_and_classify_risk_wrapper(mock_anomaly_df):
    scored = score_and_classify_risk(mock_anomaly_df)
    assert "risk_score" in scored.columns
    assert "risk_level" in scored.columns
    assert set(scored["risk_level"].unique()).issubset({
        RISK_LEVEL_LOW, RISK_LEVEL_MEDIUM, RISK_LEVEL_HIGH, RISK_LEVEL_CRITICAL
    })
