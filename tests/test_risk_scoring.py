"""
Unit tests for Member 3: Risk Scoring Module (Review 3 Finalized)
Run with: pytest tests/test_risk_scoring.py -v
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


def test_normalize_empty_anomaly_score():
    empty_s = pd.Series(dtype=float)
    assert normalize_anomaly_score(empty_s).empty


def test_calculate_risk_score(mock_anomaly_df):
    result = calculate_risk_score(mock_anomaly_df)
    assert "risk_score" in result.columns
    assert result["risk_score"].between(0.0, 100.0).all()


def test_calculate_risk_score_invalid_severity(mock_anomaly_df):
    bad_df = mock_anomaly_df.copy()
    bad_df["severity"] = [1.5, 0.5, 0.5, 0.5]
    with pytest.raises(ValueError, match="bounded between 0.0 and 1.0"):
        calculate_risk_score(bad_df, auto_enrich_simulated=False)


def test_calculate_risk_score_missing_anomaly_column():
    bad_df = pd.DataFrame({"alert_id": [1]})
    with pytest.raises(ValueError, match="Required column missing"):
        calculate_risk_score(bad_df)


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


def test_assign_risk_level_missing_value():
    df = pd.DataFrame({"risk_score": [50.0, None]})
    with pytest.raises(ValueError, match="cannot be missing"):
        assign_risk_level(df)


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


def test_risk_scoring_ignores_event_type():
    """Verify that event_type (ground-truth label) is never read to calculate risk score."""
    df_normal = pd.DataFrame({
        "alert_id": [1],
        "event_type": ["Normal"],
        "anomaly_score": [0.75]
    })
    df_attack = pd.DataFrame({
        "alert_id": [1],
        "event_type": ["Shellcode"],
        "anomaly_score": [0.75]
    })
    scored_normal = calculate_risk_score(df_normal)
    scored_attack = calculate_risk_score(df_attack)
    assert scored_normal["risk_score"].iloc[0] == scored_attack["risk_score"].iloc[0], (
        "Risk score must be identical regardless of event_type (no ground-truth label leakage)"
    )
