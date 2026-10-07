"""
model_comparison.py
Member 2: Model Comparison Module (Review 3 Finalized)
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Purpose:
    Provide an empirical comparison between the primary baseline model
    (Isolation Forest) and an alternative unsupervised anomaly detection
    model (Local Outlier Factor - LOF) on the EXACT SAME preprocessed dataset.

Methodological Notes:
    - Both models are unsupervised anomaly detectors.
    - Where ground-truth binary labels (UNSW-NB15 'label') are available,
      we evaluate their ability to align with known attack categories
      by measuring True Positives (TP), False Positives (FP), True Negatives (TN),
      False Negatives (FN), Precision, Recall, F1-score, and False Positive Rate (FPR).
    - Isolation Forest remains the primary baseline for the operational pipeline
      due to superior computational scaling on large streaming network captures.
"""

import sys
from pathlib import Path
from typing import Dict, Any, Optional
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.detection.anomaly_detector import (
    get_feature_columns,
    DEFAULT_CONTAMINATION,
    DEFAULT_N_ESTIMATORS,
    DEFAULT_RANDOM_STATE,
)


def run_isolation_forest(
    df: pd.DataFrame,
    contamination: Any = DEFAULT_CONTAMINATION,
    n_estimators: int = DEFAULT_N_ESTIMATORS,
    random_state: int = DEFAULT_RANDOM_STATE,
) -> pd.DataFrame:
    """
    Fit and predict Isolation Forest anomaly detection on preprocessed features.

    Returns:
        DataFrame with 'anomaly_prediction' (1 = inlier, -1 = outlier)
        and 'anomaly_score' (-decision_function; higher = more anomalous).
    """
    feature_cols = get_feature_columns(df)
    X = df[feature_cols]

    model = IsolationForest(
        contamination=contamination,
        n_estimators=n_estimators,
        random_state=random_state,
    )
    predictions = model.fit_predict(X)
    scores = -model.decision_function(X)

    result = df.copy()
    result["anomaly_prediction"] = predictions
    result["anomaly_score"] = scores
    return result


def run_local_outlier_factor(
    df: pd.DataFrame,
    contamination: Any = "auto",
    n_neighbors: int = 20,
) -> pd.DataFrame:
    """
    Fit and predict Local Outlier Factor (LOF) on preprocessed features.

    Returns:
        DataFrame with 'lof_prediction' (1 = normal, -1 = outlier)
        and 'lof_score' (-negative_outlier_factor_; higher = more anomalous).
    """
    feature_cols = get_feature_columns(df)
    X = df[feature_cols]

    # Bound n_neighbors to prevent errors on very small datasets
    adjusted_neighbors = min(n_neighbors, max(1, len(df) - 1))

    model = LocalOutlierFactor(
        n_neighbors=adjusted_neighbors,
        contamination=contamination,
    )
    predictions = model.fit_predict(X)
    scores = -model.negative_outlier_factor_

    result = df.copy()
    result["lof_prediction"] = predictions
    result["lof_score"] = scores
    return result


def _calculate_classification_metrics(
    y_true: pd.Series,
    y_pred_anomaly: pd.Series,
) -> Dict[str, Optional[float]]:
    """
    Evaluate anomaly predictions against available ground truth labels.
    Convention:
        y_true == 1: Attack (Positive)
        y_true == 0: Benign (Negative)
        y_pred_anomaly == 1: Predicted as Outlier / Attack (Positive)
    """
    tp = int(((y_true == 1) & (y_pred_anomaly == 1)).sum())
    fp = int(((y_true == 0) & (y_pred_anomaly == 1)).sum())
    fn = int(((y_true == 1) & (y_pred_anomaly == 0)).sum())
    tn = int(((y_true == 0) & (y_pred_anomaly == 0)).sum())

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) > 0 else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": fpr,
    }


def compare_anomaly_models(
    df: pd.DataFrame,
    contamination: Any = DEFAULT_CONTAMINATION,
    n_estimators: int = DEFAULT_N_ESTIMATORS,
    n_neighbors: int = 20,
    random_state: int = DEFAULT_RANDOM_STATE,
) -> Dict[str, Any]:
    """
    Run Isolation Forest and Local Outlier Factor on the EXACT SAME data
    and return detailed empirical comparison metrics.
    """
    total_events = len(df)

    # 1. Run Isolation Forest
    if_df = run_isolation_forest(
        df,
        contamination=contamination,
        n_estimators=n_estimators,
        random_state=random_state,
    )
    if_anomalies = int((if_df["anomaly_prediction"] == -1).sum())
    if_rate = round(if_anomalies / total_events, 4) if total_events > 0 else 0.0

    # 2. Run Local Outlier Factor
    lof_df = run_local_outlier_factor(
        df,
        contamination=contamination,
        n_neighbors=n_neighbors,
    )
    lof_anomalies = int((lof_df["lof_prediction"] == -1).sum())
    lof_rate = round(lof_anomalies / total_events, 4) if total_events > 0 else 0.0

    # 3. Ground truth metrics if 'label' present
    has_labels = "label" in df.columns
    if has_labels:
        y_true = df["label"].astype(int)
        if_pred = (if_df["anomaly_prediction"] == -1).astype(int)
        lof_pred = (lof_df["lof_prediction"] == -1).astype(int)

        if_metrics = _calculate_classification_metrics(y_true, if_pred)
        lof_metrics = _calculate_classification_metrics(y_true, lof_pred)
    else:
        if_metrics = {k: None for k in ["tp", "fp", "fn", "tn", "precision", "recall", "f1_score", "false_positive_rate"]}
        lof_metrics = {k: None for k in ["tp", "fp", "fn", "tn", "precision", "recall", "f1_score", "false_positive_rate"]}

    # 4. Construct comparison table
    comparison_rows = [
        {
            "model": "Isolation Forest (Baseline)",
            "total_events": total_events,
            "anomaly_count": if_anomalies,
            "anomaly_rate": if_rate,
            "parameters": f"n_estimators={n_estimators}, contamination={contamination}, random_state={random_state}",
            **if_metrics,
        },
        {
            "model": "Local Outlier Factor (Alternative)",
            "total_events": total_events,
            "anomaly_count": lof_anomalies,
            "anomaly_rate": lof_rate,
            "parameters": f"n_neighbors={min(n_neighbors, max(1, total_events - 1))}, contamination={contamination}",
            **lof_metrics,
        },
    ]

    comp_table = pd.DataFrame(comparison_rows)

    return {
        "isolation_forest_df": if_df,
        "lof_df": lof_df,
        "comparison_table": comp_table,
    }


if __name__ == "__main__":
    from src.preprocessing.preprocess import load_and_preprocess_data

    sample_df = load_and_preprocess_data()
    comp = compare_anomaly_models(sample_df)
    print("=== MODEL COMPARISON SUMMARY (REVIEW 3) ===")
    print(comp["comparison_table"].to_string(index=False))
