import pandas as pd

from src.detection.anomaly_detector import (
    train_anomaly_detector,
    predict_anomalies,
)


def create_sample_data():
    return pd.DataFrame({
        "alert_id": [1, 2, 3, 4, 5],
        "event_type": ["normal", "normal", "normal", "attack", "attack"],
        "label": [0, 0, 0, 1, 1],
        "feature_1": [10, 11, 12, 10, 100],
        "feature_2": [20, 21, 19, 20, 200],
    })


def test_train_anomaly_detector():
    df = create_sample_data()

    model = train_anomaly_detector(df)

    assert model is not None


def test_predict_anomalies():
    df = create_sample_data()

    model = train_anomaly_detector(df)
    result = predict_anomalies(model, df)

    assert "anomaly_prediction" in result.columns
    assert "anomaly_score" in result.columns


def test_anomaly_prediction_values():
    df = create_sample_data()

    model = train_anomaly_detector(df)
    result = predict_anomalies(model, df)

    assert set(result["anomaly_prediction"].unique()).issubset({1, -1})


def test_output_row_count():
    df = create_sample_data()

    model = train_anomaly_detector(df)
    result = predict_anomalies(model, df)

    assert len(result) == len(df)