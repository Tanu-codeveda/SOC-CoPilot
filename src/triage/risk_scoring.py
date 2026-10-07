"""
risk_scoring.py
Member 3: Risk Scoring Module (Review 3 Finalized)
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Responsibility:
    - Normalize raw continuous anomaly scores to [0, 1] range
    - Combine anomaly score with simulated SOC contextual indicators (severity, asset criticality)
    - Compute composite risk_score (0 - 100)
    - Assign standardized risk levels: LOW, MEDIUM, HIGH, CRITICAL

IMPORTANT DATASET & CONTEXT LIMITATION (Explicit Academic Documentation):
    UNSW-NB15 is a synthetic testbed network intrusion dataset that does NOT natively
    include SOC triage contextual fields such as 'severity' or 'asset_criticality'.
    In accordance with academic integrity guidelines:
    - These contextual attributes are explicitly labeled as SIMULATED SOC CONTEXT.
    - They represent how an operational SOC SIEM/CMDB would enrich network alerts before triage.
    - They are NOT claimed to be real features extracted from raw PCAP/flow data.

Risk Formula:
    Risk = (0.50 * Anomaly_Norm + 0.30 * Simulated_Severity + 0.20 * Simulated_Criticality) * 100

Canonical Risk Thresholds (Single Source of Truth Project-Wide):
    - 0  to 30  -> LOW
    - 31 to 70  -> MEDIUM
    - 71 to 85  -> HIGH
    - 86 to 100 -> CRITICAL
"""

from typing import Optional, Dict
import pandas as pd
import numpy as np

# Standardized canonical risk level labels
RISK_LEVEL_LOW = "LOW"
RISK_LEVEL_MEDIUM = "MEDIUM"
RISK_LEVEL_HIGH = "HIGH"
RISK_LEVEL_CRITICAL = "CRITICAL"

# Canonical threshold boundaries
THRESHOLD_LOW_MAX = 30.0
THRESHOLD_MEDIUM_MAX = 70.0
THRESHOLD_HIGH_MAX = 85.0

# Weights
WEIGHT_ANOMALY = 0.50
WEIGHT_SEVERITY = 0.30
WEIGHT_CRITICALITY = 0.20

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
    if anomaly_scores.empty:
        return pd.Series(dtype=float, index=anomaly_scores.index)

    min_score = anomaly_scores.min()
    max_score = anomaly_scores.max()

    if max_score == min_score:
        return pd.Series(0.0, index=anomaly_scores.index, dtype=float)

    normalized = (anomaly_scores - min_score) / (max_score - min_score)
    return normalized.clip(0.0, 1.0)


def _validate_context_column(df: pd.DataFrame, column_name: str) -> None:
    """
    Validate simulated contextual attributes.
    Severity and asset criticality must be numerical values in [0.0, 1.0] without NaNs.
    """
    if column_name not in df.columns:
        raise ValueError(f"Required context column missing: '{column_name}'")

    if not pd.api.types.is_numeric_dtype(df[column_name]):
        raise ValueError(f"Context column '{column_name}' must be numeric.")

    if df[column_name].isnull().any():
        raise ValueError(f"Context column '{column_name}' contains missing values.")

    if ((df[column_name] < 0.0) | (df[column_name] > 1.0)).any():
        raise ValueError(f"Context column '{column_name}' values must be bounded between 0.0 and 1.0.")


def enrich_with_simulated_context(
    df: pd.DataFrame,
    severity_map: Optional[Dict[str, float]] = None,
    default_severity: float = DEFAULT_SIMULATED_SEVERITY,
    default_criticality: float = DEFAULT_SIMULATED_CRITICALITY,
) -> pd.DataFrame:
    """
    Enrich events with simulated SOC context (severity & asset_criticality).

    NOTE: Explicitly marked as SIMULATED SOC CONTEXT to reflect enterprise
    SIEM CMDB enrichment when evaluating intrusion testbeds like UNSW-NB15.
    """
    result = df.copy()
    mapping = severity_map or SIMULATED_SEVERITY_BY_EVENT_TYPE

    if "severity" not in result.columns:
        if "event_type" in result.columns:
            result["severity"] = result["event_type"].map(mapping).fillna(default_severity)
        else:
            result["severity"] = default_severity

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
    weight_anomaly: float = WEIGHT_ANOMALY,
    weight_severity: float = WEIGHT_SEVERITY,
    weight_criticality: float = WEIGHT_CRITICALITY,
    auto_enrich_simulated: bool = True,
) -> pd.DataFrame:
    """
    Calculate composite alert risk score (0 to 100).

    Formula:
        Risk = (w_anomaly * Anomaly_Norm + w_sev * Severity + w_crit * Criticality) * 100

    Weights:
        0.50 Anomaly, 0.30 Severity, 0.20 Asset Criticality.
    """
    if "anomaly_score" not in df.columns:
        raise ValueError("Required column missing from DataFrame: 'anomaly_score'")

    if not pd.api.types.is_numeric_dtype(df["anomaly_score"]):
        raise ValueError("Column 'anomaly_score' must be numeric.")

    if df["anomaly_score"].isnull().any():
        raise ValueError("Column 'anomaly_score' contains missing values.")

    result = df.copy()

    if auto_enrich_simulated and (severity_column not in result.columns or criticality_column not in result.columns):
        result = enrich_with_simulated_context(result)

    _validate_context_column(result, severity_column)
    _validate_context_column(result, criticality_column)

    anomaly_norm = normalize_anomaly_score(result["anomaly_score"])

    risk = (
        weight_anomaly * anomaly_norm
        + weight_severity * result[severity_column]
        + weight_criticality * result[criticality_column]
    )

    result["risk_score"] = (risk * 100.0).clip(0.0, 100.0).round(2)
    return result


def assign_risk_level(
    df: pd.DataFrame,
    risk_column: str = "risk_score",
) -> pd.DataFrame:
    """
    Assign standardized categorical risk level based on canonical project-wide thresholds:
        - 0.0 to 30.0   -> LOW
        - 31.0 to 70.0  -> MEDIUM
        - 71.0 to 85.0  -> HIGH
        - 86.0 to 100.0 -> CRITICAL
    """
    if risk_column not in df.columns:
        raise ValueError(f"Required column missing for risk level assignment: '{risk_column}'")

    result = df.copy()

    def _level_mapper(score: float) -> str:
        if pd.isna(score):
            raise ValueError("Risk score cannot be missing (NaN).")
        if score <= THRESHOLD_LOW_MAX:
            return RISK_LEVEL_LOW
        elif score <= THRESHOLD_MEDIUM_MAX:
            return RISK_LEVEL_MEDIUM
        elif score <= THRESHOLD_HIGH_MAX:
            return RISK_LEVEL_HIGH
        else:
            return RISK_LEVEL_CRITICAL

    result["risk_level"] = result[risk_column].apply(_level_mapper)
    return result


def score_and_classify_risk(
    df: pd.DataFrame,
    auto_enrich_simulated: bool = True,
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
