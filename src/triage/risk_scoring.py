"""
SOC-CoPilot - Risk Scoring Module

Member 3:
Calculate the risk score of a security alert.

Risk is calculated using:
- Anomaly score
- Event severity
- Asset criticality
"""

import pandas as pd


def normalize_anomaly_score(anomaly_scores: pd.Series) -> pd.Series:
    """
    Normalize anomaly scores to the range 0 to 1.

    Higher value means more anomalous.
    """

    min_score = anomaly_scores.min()
    max_score = anomaly_scores.max()

    if max_score == min_score:
        return pd.Series(0.0, index=anomaly_scores.index)

    return (anomaly_scores - min_score) / (max_score - min_score)


def calculate_risk_score(
    df: pd.DataFrame,
    severity_column: str = "severity",
    criticality_column: str = "asset_criticality"
) -> pd.DataFrame:
    """
    Calculate risk score for each security alert.

    If severity and asset criticality are available:
        Risk = 0.50 * Anomaly
             + 0.30 * Severity
             + 0.20 * Asset Criticality

    If they are not available:
        Risk = 1.00 * Anomaly

    Final risk score is represented from 0 to 100.
    """

    if "anomaly_score" not in df.columns:
        raise ValueError("Required column missing: anomaly_score")

    result = df.copy()

    # Normalize anomaly score to 0-1
    anomaly_normalized = normalize_anomaly_score(
        result["anomaly_score"]
    )

    has_severity = severity_column in result.columns
    has_criticality = criticality_column in result.columns

    # Use weighted formula when both columns are available
    if has_severity and has_criticality:
        risk = (
            0.50 * anomaly_normalized
            + 0.30 * result[severity_column]
            + 0.20 * result[criticality_column]
        )
    else:
        # Current pipeline does not provide these columns
        risk = anomaly_normalized

    # Convert risk score to 0-100
    result["risk_score"] = risk * 100

    return result
def assign_risk_level(
    df: pd.DataFrame,
    risk_column: str = "risk_score"
) -> pd.DataFrame:
    """
    Assign Low, Medium or High risk level.
    """

    if risk_column not in df.columns:
        raise ValueError(f"Required column missing: {risk_column}")

    result = df.copy()

    def get_level(score):
        if score <= 30:
            return "Low"
        elif score <= 70:
            return "Medium"
        else:
            return "High"

    result["risk_level"] = result[risk_column].apply(get_level)

    return result