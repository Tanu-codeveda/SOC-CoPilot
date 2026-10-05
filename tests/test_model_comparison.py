import pandas as pd

from src.detection.model_comparison import (
    run_isolation_forest,
    run_local_outlier_factor,
    compare_anomaly_models,
)


def create_sample_data():
    """
    Create small sample security-event data
    for testing the anomaly detection models.
    """

    return pd.DataFrame({
        "alert_id": [1, 2, 3, 4, 5, 6, 7, 8],
        "event_type": [
            "Normal",
            "Normal",
            "Normal",
            "Normal",
            "Normal",
            "DoS",
            "Exploits",
            "Reconnaissance",
        ],
        "label": [0, 0, 0, 0, 0, 1, 1, 1],
        "feature_1": [10, 11, 12, 10, 11, 100, 150, 200],
        "feature_2": [20, 21, 19, 20, 22, 200, 250, 300],
        "feature_3": [5, 6, 5, 6, 5, 80, 100, 120],
    })


def test_isolation_forest_output():
    df = create_sample_data()

    result = run_isolation_forest(
        df,
        contamination=0.25
    )

    assert "anomaly_prediction" in result.columns
    assert "anomaly_score" in result.columns
    assert len(result) == len(df)


def test_isolation_forest_prediction_values():
    df = create_sample_data()

    result = run_isolation_forest(
        df,
        contamination=0.25
    )

    assert set(
        result["anomaly_prediction"].unique()
    ).issubset({1, -1})


def test_local_outlier_factor_output():
    df = create_sample_data()

    result = run_local_outlier_factor(
        df,
        contamination=0.25,
        n_neighbors=3
    )

    assert "lof_prediction" in result.columns
    assert "lof_score" in result.columns
    assert len(result) == len(df)


def test_local_outlier_factor_prediction_values():
    df = create_sample_data()

    result = run_local_outlier_factor(
        df,
        contamination=0.25,
        n_neighbors=3
    )

    assert set(
        result["lof_prediction"].unique()
    ).issubset({1, -1})


def test_compare_anomaly_models():
    df = create_sample_data()

    result = compare_anomaly_models(
        df,
        contamination=0.25
    )

    assert "isolation_forest" in result
    assert "local_outlier_factor" in result
    assert "comparison" in result


def test_comparison_table():
    df = create_sample_data()

    result = compare_anomaly_models(
        df,
        contamination=0.25
    )

    comparison = result["comparison"]

    assert len(comparison) == 2
    assert "model" in comparison.columns
    assert "anomaly_count" in comparison.columns
    assert "total_events" in comparison.columns


def test_comparison_models_preserve_row_count():
    df = create_sample_data()

    result = compare_anomaly_models(
        df,
        contamination=0.25
    )

    assert len(result["isolation_forest"]) == len(df)
    assert len(result["local_outlier_factor"]) == len(df)