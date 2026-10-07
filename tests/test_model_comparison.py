"""
Unit tests for Member 2: Model Comparison Module (Review 3 Finalized)
Run with: pytest tests/test_model_comparison.py -v
"""

import pandas as pd
import pytest
from src.detection.model_comparison import (
    run_isolation_forest,
    run_local_outlier_factor,
    compare_anomaly_models,
)


@pytest.fixture
def sample_detection_data():
    return pd.DataFrame({
        "alert_id": [1, 2, 3, 4, 5, 6, 7, 8],
        "event_type": ["Normal", "Normal", "Normal", "Normal", "Normal", "DoS", "Exploits", "Reconnaissance"],
        "label": [0, 0, 0, 0, 0, 1, 1, 1],
        "feature_1": [10.0, 11.0, 12.0, 10.5, 11.2, 120.0, 150.0, 190.0],
        "feature_2": [20.0, 21.0, 19.5, 20.2, 21.8, 210.0, 260.0, 310.0],
        "feature_3": [5.0, 6.0, 5.5, 5.8, 6.2, 85.0, 110.0, 130.0],
    })


def test_isolation_forest_output(sample_detection_data):
    res = run_isolation_forest(sample_detection_data, contamination=0.25)
    assert "anomaly_prediction" in res.columns
    assert "anomaly_score" in res.columns
    assert len(res) == len(sample_detection_data)
    assert set(res["anomaly_prediction"].unique()).issubset({1, -1})


def test_local_outlier_factor_output(sample_detection_data):
    res = run_local_outlier_factor(sample_detection_data, contamination=0.25, n_neighbors=3)
    assert "lof_prediction" in res.columns
    assert "lof_score" in res.columns
    assert len(res) == len(sample_detection_data)
    assert set(res["lof_prediction"].unique()).issubset({1, -1})


def test_compare_anomaly_models_structure(sample_detection_data):
    comp = compare_anomaly_models(sample_detection_data, contamination=0.25, n_neighbors=3)
    assert "isolation_forest_df" in comp
    assert "lof_df" in comp
    assert "comparison_table" in comp

    table = comp["comparison_table"]
    assert len(table) == 2
    assert "model" in table.columns
    assert "anomaly_count" in table.columns
    assert "anomaly_rate" in table.columns
    assert "precision" in table.columns
    assert "recall" in table.columns
    assert "f1_score" in table.columns
    assert "false_positive_rate" in table.columns


def test_model_comparison_preserves_row_count(sample_detection_data):
    comp = compare_anomaly_models(sample_detection_data, contamination=0.25, n_neighbors=3)
    assert len(comp["isolation_forest_df"]) == len(sample_detection_data)
    assert len(comp["lof_df"]) == len(sample_detection_data)


def test_model_comparison_defaults(sample_detection_data):
    comp = compare_anomaly_models(sample_detection_data)
    table = comp["comparison_table"]
    assert len(table) == 2
    # Verify both models were evaluated
    models = list(table["model"])
    assert "Isolation Forest (Baseline)" in models[0]
    assert "Local Outlier Factor (Alternative)" in models[1]

