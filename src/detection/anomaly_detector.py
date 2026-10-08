"""
anomaly_detector.py
Member 2: Anomaly Detection Module (Review 3 Finalized)
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Responsibility:
    - Train baseline anomaly detection model (Isolation Forest, max_samples=2048)
    - Fit on normal training baseline records (one-class / semi-supervised setup)
    - Predict anomaly flags (1 = normal inlier, -1 = anomalous outlier)
    - Calculate anomaly scores (-decision_function; higher = more anomalous)
    - Answer: "Does this security event look unusual?"

Input:
    Preprocessed DataFrame from Member 1 (metadata + numeric feature columns)

Output:
    DataFrame retaining original alert info with:
    - anomaly_prediction (1 or -1)
    - anomaly_score (continuous float, higher indicates higher anomaly)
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


# Canonical Isolation Forest Configuration for Review 3
# - contamination=0.15: Reflects expected 15% baseline anomalous outlier rate in network telemetry.
# - n_estimators=100: Standard ensemble size ensuring stable isolation tree depth.
# - random_state=42: Fixed seed guaranteeing exact deterministic reproducibility.
DEFAULT_CONTAMINATION: float = 0.15
DEFAULT_N_ESTIMATORS: int = 100
DEFAULT_RANDOM_STATE: int = 42
DEFAULT_MAX_SAMPLES: int = 2048


def get_feature_columns(df: pd.DataFrame) -> List[str]:
    """
    Extract numeric feature columns to supply to the ML model,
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
    contamination: Union[str, float] = DEFAULT_CONTAMINATION,
    n_estimators: int = DEFAULT_N_ESTIMATORS,
    max_samples: int = DEFAULT_MAX_SAMPLES,
    random_state: int = DEFAULT_RANDOM_STATE,
    normal_only: bool = True
) -> IsolationForest:
    """
    Train an Isolation Forest anomaly detection model on preprocessed security events.

    Review 3 tuned setup:
        - normal_only=True: fits strictly on normal records (label == 0) if present.
        - max_samples=2048: tuned tree sub-sample size (or len(X) if smaller).

    Args:
        df: Preprocessed DataFrame containing feature columns.
        contamination: Expected anomaly ratio (default: 0.15) or "auto".
        n_estimators: Number of decision trees in the forest (default: 100).
        max_samples: Tree sub-sampling budget (default: 2048).
        random_state: Random seed for reproducibility (default: 42).
        normal_only: Whether to fit on normal records only if label is present.

    Returns:
        Fitted IsolationForest model.
    """
    feature_columns = get_feature_columns(df)

    if normal_only and "label" in df.columns:
        df_fit = df[df["label"] == 0]
        if len(df_fit) == 0:
            df_fit = df
    else:
        df_fit = df

    X = df_fit[feature_columns]

    if not all(pd.api.types.is_numeric_dtype(X[col]) for col in feature_columns):
        raise ValueError("All feature columns passed to IsolationForest must be numeric.")

    sample_size = min(max_samples, len(X))

    model = IsolationForest(
        n_estimators=n_estimators,
        max_samples=sample_size,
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
