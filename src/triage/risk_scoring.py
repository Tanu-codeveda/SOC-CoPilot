"""
risk_scoring.py
Member 3: Risk Scoring Module
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Responsibility:
    - Normalize raw continuous anomaly scores to [0, 1] range
    - Combine anomaly score with SOC contextual indicators (severity, asset criticality)
    - Compute composite risk_score (0 - 100)
    - Assign standardized risk levels: LOW, MEDIUM, HIGH, CRITICAL

IMPORTANT DATASET & CONTEXT LIMITATION (Explicit Documentation):
    UNSW-NB15 is a synthetic/testbed network intrusion dataset that does NOT natively
    include SOC triage contextual fields such as 'severity' or 'asset_criticality'.
    In accordance with academic integrity and engineering methodology guidelines for Review 2:
    - These contextual attributes are explicitly labeled as SIMULATED SOC CONTEXT.
    - They represent how an operational SOC SIEM/CMDB would enrich network alerts before triage.
    - They are NOT claimed to be real features extracted from the raw PCAP/flow data.

Input:
    DataFrame containing anomaly_score (from Member 2) and optional contextual columns

Output:
    DataFrame with:
    - severity (simulated SOC context)
    - asset_criticality (simulated SOC context)
    - risk_score (0.0 to 100.0)
    - risk_level (LOW, MEDIUM, HIGH, CRITICAL)
"""

from typing import Optional, Dict
import pandas as pd
import numpy as np

# Standardized risk level labels
RISK_LEVEL_LOW = "LOW"
RISK_LEVEL_MEDIUM = "MEDIUM"
RISK_LEVEL_HIGH = "HIGH"
RISK_LEVEL_CRITICAL = "CRITICAL"

# Default heuristic severity mapping for known UNSW-NB15 attack categories
# Labeled explicitly as SIMULATED SOC CONTEXT.
SIMULATED_SEVERITY_BY_EVENT_TYPE: Dict[str, float] = {
    "Normal": 0.10,
    "Generic": 0.45,
    "Fuzzers": 0.50,
    "Analysis": 0.55,
    "Backdoor": 0.85,
    "DoS": 0.80,
    "Exploits": 0.85,
    "Reconnaissance": 0.60,
    "Shellcode": 0.90,
    "Worms": 0.95,
}
DEFAULT_SIMULATED_SEVERITY = 0.50
DEFAULT_SIMULATED_CRITICALITY = 0.50


def normalize_anomaly_score(anomaly_scores: pd.Series) -> pd.Series:
    """
    Min-Max normalize continuous anomaly scores to [0.0, 1.0].
    Higher value = more anomalous.
    """
    min_score = anomaly_scores.min()
    max_score = anomaly_scores.max()

    if max_score == min_score:
        return pd.Series(0.0, index=anomaly_scores.index)

    return (anomaly_scores - min_score) / (max_score - min_score)


def enrich_with_simulated_context(
    df: pd.DataFrame,
    severity_map: Optional[Dict[str, float]] = None,
    default_severity: float = DEFAULT_SIMULATED_SEVERITY,
    default_criticality: float = DEFAULT_SIMULATED_CRITICALITY,
) -> pd.DataFrame:
    """
    Enrich events with simulated SOC context (severity & asset_criticality).

    NOTE: This is clearly marked as SIMULATED SOC CONTEXT to reflect
    enterprise SIEM asset enrichment when evaluated on datasets like UNSW-NB15.
    """
    result = df.copy()
    mapping = severity_map or SIMULATED_SEVERITY_BY_EVENT_TYPE

    # Enrich severity if missing
    if "severity" not in result.columns:
        if "event_type" in result.columns:
            result["severity"] = result["event_type"].map(mapping).fillna(default_severity)
        else:
            result["severity"] = default_severity

    # Enrich asset_criticality if missing
    if "asset_criticality" not in result.columns:
        result["asset_criticality"] = default_criticality

    # Validate bounds
    result["severity"] = result["severity"].clip(0.0, 1.0)
    result["asset_criticality"] = result["asset_criticality"].clip(0.0, 1.0)

    return result


def calculate_risk_score(
    df: pd.DataFrame,
    severity_column: str = "severity",
    criticality_column: str = "asset_criticality",
    weight_anomaly: float = 0.50,
    weight_severity: float = 0.30,
    weight_criticality: float = 0.20,
    auto_enrich_simulated: bool = True
) -> pd.DataFrame:
    """
    Calculate composite alert risk score (0 to 100).

    Formula:
        Risk = (w_anomaly * Anomaly_Norm + w_sev * Severity + w_crit * Criticality) * 100

    Weights default to 0.50 Anomaly, 0.30 Severity, 0.20 Asset Criticality.
    """
    if "anomaly_score" not in df.columns:
        raise ValueError("Required column missing from DataFrame: 'anomaly_score'")

    result = df.copy()

    if auto_enrich_simulated and (severity_column not in result.columns or criticality_column not in result.columns):
        result = enrich_with_simulated_context(result)

    for col in [severity_column, criticality_column]:
        if col not in result.columns:
            raise ValueError(f"Required context column missing: '{col}'")

    anomaly_norm = normalize_anomaly_score(result["anomaly_score"])

    # Composite weighted formula
    risk = (
        weight_anomaly * anomaly_norm
        + weight_severity * result[severity_column]
        + weight_criticality * result[criticality_column]
    )

    result["risk_score"] = (risk * 100).clip(0.0, 100.0).round(2)
    return result


def assign_risk_level(
    df: pd.DataFrame,
    risk_column: str = "risk_score"
) -> pd.DataFrame:
    """
    Assign standardized categorical risk level based on risk_score:
        - 0 to 30   -> LOW
        - 31 to 70  -> MEDIUM
        - 71 to 85  -> HIGH
        - 86 to 100 -> CRITICAL
    """
    if risk_column not in df.columns:
        raise ValueError(f"Required column missing for risk level assignment: '{risk_column}'")

    result = df.copy()

    def _level_mapper(score: float) -> str:
        if score <= 30.0:
            return RISK_LEVEL_LOW
        elif score <= 70.0:
            return RISK_LEVEL_MEDIUM
        elif score <= 85.0:
            return RISK_LEVEL_HIGH
        else:
            return RISK_LEVEL_CRITICAL

    result["risk_level"] = result[risk_column].apply(_level_mapper)
    return result


def score_and_classify_risk(
    df: pd.DataFrame,
    auto_enrich_simulated: bool = True
) -> pd.DataFrame:
    """
    Convenience wrapper that executes context enrichment, risk score calculation,
    and standardized risk level assignment in sequence.
    """
    scored_df = calculate_risk_score(df, auto_enrich_simulated=auto_enrich_simulated)
    return assign_risk_level(scored_df)


if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from src.preprocessing.preprocess import load_and_preprocess_data
    from src.detection.anomaly_detector import train_anomaly_detector, detect_anomalies

    df = load_and_preprocess_data()
    model = train_anomaly_detector(df)
    detected = detect_anomalies(model, df)
    scored = score_and_classify_risk(detected)

    print("Risk scoring complete. Output preview:")
    cols = ["alert_id", "event_type", "anomaly_score", "severity", "asset_criticality", "risk_score", "risk_level"]
    print(scored[cols].head(10))
    print("\nRisk Level Distribution:")
    print(scored["risk_level"].value_counts())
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