"""
Unit tests for Member 2: Anomaly Detection Module
Run with: pytest tests/test_detection.py
"""

import pandas as pd
import numpy as np
import pytest
from src.detection.anomaly_detector import (
    train_anomaly_detector,
    predict_anomalies,
    calculate_anomaly_score,
    get_feature_columns,
)


@pytest.fixture
def sample_features_df():
    return pd.DataFrame({
        "alert_id": [101, 102, 103, 104, 105],
        "event_type": ["Normal", "Normal", "Exploits", "DoS", "Normal"],
        "label": [0, 0, 1, 1, 0],
        "dur": [0.1, 0.12, 5.4, 12.1, 0.09],
        "sbytes": [200, 250, 45000, 90000, 180],
        "dbytes": [400, 500, 30000, 1000, 350],
        "rate": [10.0, 12.0, 1500.0, 800.0, 9.5],
    })


def test_get_feature_columns_excludes_metadata(sample_features_df):
    feats = get_feature_columns(sample_features_df)
    assert "alert_id" not in feats
    assert "event_type" not in feats
    assert "label" not in feats
    assert "dur" in feats
    assert "sbytes" in feats


def test_train_anomaly_detector(sample_features_df):
    model = train_anomaly_detector(sample_features_df, n_estimators=20)
    assert model is not None


def test_predict_anomalies_outputs_required_columns(sample_features_df):
    model = train_anomaly_detector(sample_features_df, n_estimators=20)
    result = predict_anomalies(model, sample_features_df)

    assert "anomaly_prediction" in result.columns
    assert "anomaly_score" in result.columns
    assert set(result["anomaly_prediction"].unique()).issubset({1, -1})
    assert len(result) == len(sample_features_df)


def test_calculate_anomaly_score(sample_features_df):
    model = train_anomaly_detector(sample_features_df, n_estimators=20)
    result = calculate_anomaly_score(model, sample_features_df)
    assert "anomaly_score" in result.columns


def test_canonical_isolation_forest_defaults(sample_features_df):
    from src.detection.anomaly_detector import (
        DEFAULT_CONTAMINATION,
        DEFAULT_N_ESTIMATORS,
        DEFAULT_RANDOM_STATE,
    )
    assert DEFAULT_CONTAMINATION == 0.15
    assert DEFAULT_N_ESTIMATORS == 100
    assert DEFAULT_RANDOM_STATE == 42

    model = train_anomaly_detector(sample_features_df)
    assert model.contamination == 0.15
    assert model.n_estimators == 100
    assert model.random_state == 42

