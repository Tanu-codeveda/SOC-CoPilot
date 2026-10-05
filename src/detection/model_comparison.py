"""
model_comparison.py
Member 2: Review 3 - Alternative Anomaly Detection

SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Purpose:
    Compare the existing Isolation Forest baseline with
    Local Outlier Factor (LOF).

Isolation Forest:
    Existing baseline anomaly detector.

Local Outlier Factor:
    Alternative unsupervised anomaly detection algorithm.

The comparison module does NOT change the main pipeline output.
"""

import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor

from src.detection.anomaly_detector import get_feature_columns


def run_isolation_forest(
    df: pd.DataFrame,
    contamination="auto",
    n_estimators: int = 100,
    random_state: int = 42
) -> pd.DataFrame:
    """
    Run the existing Isolation Forest baseline.

    Returns:
        Copy of the input DataFrame with:
        - anomaly_prediction
        - anomaly_score
    """

    feature_columns = get_feature_columns(df)
    X = df[feature_columns]

    model = IsolationForest(
        contamination=contamination,
        n_estimators=n_estimators,
        random_state=random_state
    )

    predictions = model.fit_predict(X)
    scores = -model.decision_function(X)

    result = df.copy()
    result["anomaly_prediction"] = predictions
    result["anomaly_score"] = scores

    return result


def run_local_outlier_factor(
    df: pd.DataFrame,
    contamination="auto",
    n_neighbors: int = 5
) -> pd.DataFrame:
    """
    Run Local Outlier Factor as an alternative
    unsupervised anomaly detection model.

    Returns:
        Copy of the input DataFrame with:
        - lof_prediction
        - lof_score

    Prediction:
        1  = normal
        -1 = anomaly
    """

    feature_columns = get_feature_columns(df)
    X = df[feature_columns]

    model = LocalOutlierFactor(
        n_neighbors=n_neighbors,
        contamination=contamination
    )

    predictions = model.fit_predict(X)

    # negative_outlier_factor_:
    # more negative = more anomalous.
    # Reverse it so higher value means more anomalous.
    scores = -model.negative_outlier_factor_

    result = df.copy()
    result["lof_prediction"] = predictions
    result["lof_score"] = scores

    return result


def compare_anomaly_models(
    df: pd.DataFrame,
    contamination="auto"
) -> dict:
    """
    Run both anomaly detection models and compare
    their anomaly counts.

    Returns:
        Dictionary containing results from:
        - Isolation Forest
        - Local Outlier Factor
    """

    isolation_result = run_isolation_forest(
        df,
        contamination=contamination
    )

    lof_result = run_local_outlier_factor(
        df,
        contamination=contamination
    )

    isolation_anomalies = int(
        (isolation_result["anomaly_prediction"] == -1).sum()
    )

    lof_anomalies = int(
        (lof_result["lof_prediction"] == -1).sum()
    )

    comparison = pd.DataFrame({
        "model": [
            "Isolation Forest",
            "Local Outlier Factor"
        ],
        "anomaly_count": [
            isolation_anomalies,
            lof_anomalies
        ],
        "total_events": [
            len(df),
            len(df)
        ]
    })

    return {
        "isolation_forest": isolation_result,
        "local_outlier_factor": lof_result,
        "comparison": comparison
    }


if __name__ == "__main__":
    print("Model comparison module loaded successfully.")
    print("Use compare_anomaly_models() to compare Isolation Forest and LOF.")