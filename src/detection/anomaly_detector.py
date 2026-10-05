"""
anomaly_detector.py
Member 2: Anomaly Detection Module
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Responsibility:
    - Train baseline anomaly detection model (Isolation Forest)
    - Predict anomaly flags (1 = normal inlier, -1 = anomalous outlier)
    - Calculate anomaly scores (-decision_function; higher = more anomalous)
    - Answer: "Does this security event look unusual?"

Input:
    Preprocessed DataFrame from Member 1 (metadata + numeric feature columns)

Output:
    DataFrame retaining original alert info with:
    - anomaly_prediction (1 or -1)
    - anomaly_score (continuous float, higher indicates higher anomaly)

Scope for Review 2:
    - Isolation Forest baseline model
    - Standalone anomaly scoring without mixing in risk scoring or triage actions
"""

from typing import List, Union
import pandas as pd
from sklearn.ensemble import IsolationForest

# Metadata columns to exclude from model training features
METADATA_COLUMNS = [
    "alert_id",
    "event_type",
    "label"
]


def get_feature_columns(df: pd.DataFrame) -> List[str]:
    """
    Extract the numeric feature columns to supply to the ML model,
    excluding metadata columns.
    """
    feature_columns = [
        col for col in df.columns
        if col not in METADATA_COLUMNS
    ]

    if not feature_columns:
        raise ValueError("No feature columns found in DataFrame for anomaly detection.")

    return feature_columns


def train_anomaly_detector(
    df: pd.DataFrame,
    contamination: Union[str, float] = "auto",
    n_estimators: int = 100,
    random_state: int = 42
) -> IsolationForest:
    """
    Train an Isolation Forest anomaly detection model on preprocessed security events.

    Args:
        df: Preprocessed DataFrame containing feature columns.
        contamination: Expected anomaly ratio or "auto".
        n_estimators: Number of decision trees in the forest.
        random_state: Random seed for reproducibility.

    Returns:
        Fitted IsolationForest model.
    """
    feature_columns = get_feature_columns(df)
    X = df[feature_columns]

    if not all(pd.api.types.is_numeric_dtype(X[col]) for col in feature_columns):
        raise ValueError("All feature columns passed to IsolationForest must be numeric.")

    model = IsolationForest(
        n_estimators=n_estimators,
        contamination=contamination,
        random_state=random_state
    )
    model.fit(X)
    return model


def predict_anomalies(
    model: IsolationForest,
    df: pd.DataFrame
) -> pd.DataFrame:
    """
    Generate anomaly predictions and continuous anomaly scores.

    Convention:
        anomaly_prediction: 1 (normal / inlier), -1 (anomaly / outlier)
        anomaly_score: -decision_function(X), so higher values mean higher anomaly.
    """
    feature_columns = get_feature_columns(df)
    X = df[feature_columns]

    result = df.copy()
    result["anomaly_prediction"] = model.predict(X)
    result["anomaly_score"] = -model.decision_function(X)
    return result


def calculate_anomaly_score(
    model: IsolationForest,
    df: pd.DataFrame
) -> pd.DataFrame:
    """
    Compute only the anomaly score column on the input DataFrame.
    """
    feature_columns = get_feature_columns(df)
    X = df[feature_columns]

    result = df.copy()
    result["anomaly_score"] = -model.decision_function(X)
    return result


def detect_anomalies(
    model: IsolationForest,
    df: pd.DataFrame
) -> pd.DataFrame:
    """
    Complete end-to-end anomaly detection invocation for Member 2.
    """
    return predict_anomalies(model, df)


if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from src.preprocessing.preprocess import load_and_preprocess_data

    df = load_and_preprocess_data()
    model = train_anomaly_detector(df)
    detected = detect_anomalies(model, df)
    print("Anomaly detection completed successfully.")
    print("Detected shape:", detected.shape)
    print(detected[["alert_id", "event_type", "anomaly_prediction", "anomaly_score"]].head())
