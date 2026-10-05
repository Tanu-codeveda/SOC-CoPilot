"""
SOC-CoPilot - Risk Scoring Module

Member 3:
Risk Scoring

Responsibility:
    - Normalize anomaly scores
    - Combine anomaly score with simulated security context
    - Calculate a composite risk score from 0 to 100
    - Assign LOW / MEDIUM / HIGH / CRITICAL risk levels

Important:
    - anomaly_score comes from Member 2.
    - severity and asset_criticality are simulated contextual attributes.
    - severity and asset_criticality are NOT claimed to be directly measured
      by the UNSW-NB15 dataset.

Risk Formula:
    Risk =
        0.50 * Anomaly
        + 0.30 * Severity
        + 0.20 * Asset Criticality

Risk Score:
    0 to 100

Risk Levels:
    0-24   -> LOW
    25-49  -> MEDIUM
    50-74  -> HIGH
    75-100 -> CRITICAL
"""

import pandas as pd


# ---------------------------------------------------------
# Risk scoring configuration
# ---------------------------------------------------------

ANOMALY_WEIGHT = 0.50
SEVERITY_WEIGHT = 0.30
CRITICALITY_WEIGHT = 0.20

LOW_THRESHOLD = 25
MEDIUM_THRESHOLD = 50
HIGH_THRESHOLD = 75


# ---------------------------------------------------------
# Anomaly score normalization
# ---------------------------------------------------------

def normalize_anomaly_score(
    anomaly_scores: pd.Series
) -> pd.Series:
    """
    Normalize anomaly scores to the range 0 to 1.

    Higher value means more anomalous.
    """

    if anomaly_scores.empty:
        return pd.Series(dtype=float, index=anomaly_scores.index)

    min_score = anomaly_scores.min()
    max_score = anomaly_scores.max()

    if max_score == min_score:
        return pd.Series(
            0.0,
            index=anomaly_scores.index,
            dtype=float
        )

    normalized = (
        (anomaly_scores - min_score)
        / (max_score - min_score)
    )

    return normalized.clip(0.0, 1.0)


# ---------------------------------------------------------
# Context validation
# ---------------------------------------------------------

def _validate_context_column(
    df: pd.DataFrame,
    column_name: str
) -> None:
    """
    Validate simulated contextual attributes.

    Severity and asset criticality must be numerical
    values between 0 and 1.
    """

    if not pd.api.types.is_numeric_dtype(df[column_name]):
        raise ValueError(
            f"{column_name} must contain numerical values."
        )

    if df[column_name].isnull().any():
        raise ValueError(
            f"{column_name} contains missing values."
        )

    if ((df[column_name] < 0) | (df[column_name] > 1)).any():
        raise ValueError(
            f"{column_name} values must be between 0 and 1."
        )


# ---------------------------------------------------------
# Calculate risk score
# ---------------------------------------------------------

def calculate_risk_score(
    df: pd.DataFrame,
    severity_column: str = "severity",
    criticality_column: str = "asset_criticality"
) -> pd.DataFrame:
    """
    Calculate a composite risk score for each security alert.

    Full contextual formula:

        Risk =
            0.50 * Anomaly
            + 0.30 * Severity
            + 0.20 * Asset Criticality

    The final risk score is converted to 0-100.

    If severity and asset criticality are not available,
    the function falls back to the normalized anomaly score
    so that the existing pipeline remains compatible.

    Note:
        severity and asset_criticality are simulated
        contextual attributes for this prototype.
    """

    if "anomaly_score" not in df.columns:
        raise ValueError(
            "Required column missing: anomaly_score"
        )

    result = df.copy()

    # ---------------------------------------------
    # 1. Normalize anomaly score
    # ---------------------------------------------

    anomaly_normalized = normalize_anomaly_score(
        result["anomaly_score"]
    )

    # ---------------------------------------------
    # 2. Check contextual attributes
    # ---------------------------------------------

    has_severity = severity_column in result.columns
    has_criticality = criticality_column in result.columns

    # ---------------------------------------------
    # 3. Calculate composite risk
    # ---------------------------------------------

    if has_severity and has_criticality:

        _validate_context_column(
            result,
            severity_column
        )

        _validate_context_column(
            result,
            criticality_column
        )

        risk = (
            ANOMALY_WEIGHT * anomaly_normalized
            + SEVERITY_WEIGHT * result[severity_column]
            + CRITICALITY_WEIGHT * result[criticality_column]
        )

    else:
        # Backward-compatible fallback.
        # Used when contextual simulation has not yet
        # been attached to the alert data.
        risk = anomaly_normalized

    # ---------------------------------------------
    # 4. Convert to 0-100
    # ---------------------------------------------

    result["risk_score"] = (
        risk.clip(0.0, 1.0) * 100
    )

    return result


# ---------------------------------------------------------
# Assign risk level
# ---------------------------------------------------------

def assign_risk_level(
    df: pd.DataFrame,
    risk_column: str = "risk_score"
) -> pd.DataFrame:
    """
    Assign a risk level to every alert.

    Thresholds:

        0-24   -> LOW
        25-49  -> MEDIUM
        50-74  -> HIGH
        75-100 -> CRITICAL
    """

    if risk_column not in df.columns:
        raise ValueError(
            f"Required column missing: {risk_column}"
        )

    result = df.copy()

    def get_level(score):

        if pd.isna(score):
            raise ValueError(
                "Risk score cannot be missing."
            )

        if score < LOW_THRESHOLD:
            return "LOW"

        elif score < MEDIUM_THRESHOLD:
            return "MEDIUM"

        elif score < HIGH_THRESHOLD:
            return "HIGH"

        else:
            return "CRITICAL"

    result["risk_level"] = (
        result[risk_column].apply(get_level)
    )

    return result