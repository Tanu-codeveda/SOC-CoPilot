"""
risk_scoring.py
Member 3: Alert Risk Scoring Module (Review 3 Finalized)
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Responsibility:
    - Compute normalized anomaly scores and empirical percentile rankings
    - Calculate composite risk scores without ground-truth label leakage
    - Assign standardized risk levels: LOW, MEDIUM, HIGH, CRITICAL
    - Provide operational explainability metrics
    - Keep severity and asset criticality hooks OFF by default to eliminate label leakage

LEAKAGE REMOVAL (Review 3):
    - Ground-truth event_type (attack category) is NEVER read to calculate risk.
    - Risk is strictly derived from the anomaly score.
    - In operational mode, risk is the percentile of an alert's anomaly score
      relative to the normal training baseline distribution (0.0 to 100.0).
"""

from pathlib import Path
from typing import Optional, Dict, Tuple, Union
import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BASELINE_SCORES_PATH = PROJECT_ROOT / "data" / "processed" / "baseline_normal_scores.npy"

# Standardized categorical risk levels
RISK_LEVEL_LOW = "LOW"
RISK_LEVEL_MEDIUM = "MEDIUM"
RISK_LEVEL_HIGH = "HIGH"
RISK_LEVEL_CRITICAL = "CRITICAL"

# Canonical risk level threshold cutoffs
THRESHOLD_LOW_MAX = 30.0
THRESHOLD_MEDIUM_MAX = 70.0
THRESHOLD_HIGH_MAX = 85.0

# Canonical weights for composite scoring (used when context simulation is active)
WEIGHT_ANOMALY = 0.50
WEIGHT_SEVERITY = 0.30
WEIGHT_CRITICALITY = 0.20

# Default percentile band thresholds for one-class percentile calibration
DEFAULT_PERCENTILE_BANDS = (90.0, 97.0, 99.5)

# Optional simulated severity mapping (DISABLED BY DEFAULT to prevent label leakage)
# Kept strictly for standalone demo simulations where simulated context is explicitly injected.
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


def load_baseline_scores(path: Optional[Union[str, Path]] = None) -> Optional[np.ndarray]:
    """Load precomputed normal baseline anomaly scores if available."""
    target = Path(path) if path else BASELINE_SCORES_PATH
    if target.exists():
        try:
            return np.sort(np.load(target))
        except Exception:
            return None
    return None


def normalize_anomaly_score(
    anomaly_scores: pd.Series,
    baseline_scores: Optional[np.ndarray] = None
) -> pd.Series:
    """
    Normalize raw anomaly scores to [0.0, 1.0].

    If baseline_scores is provided, calculates empirical CDF percentile
    relative to normal baseline traffic (0.0 to 1.0).
    Otherwise falls back to batch min-max scaling for standalone runs/tests.
    """
    if anomaly_scores.empty:
        return pd.Series(dtype=float)

    scores_arr = anomaly_scores.to_numpy(dtype=float)

    if baseline_scores is not None and len(baseline_scores) > 0:
        sorted_base = np.sort(baseline_scores)
        percentiles = np.searchsorted(sorted_base, scores_arr, side="right") / len(sorted_base)
        return pd.Series(percentiles, index=anomaly_scores.index, dtype=float)

    # Fallback: min-max normalization
    min_score = np.nanmin(scores_arr)
    max_score = np.nanmax(scores_arr)

    if max_score == min_score:
        return pd.Series(0.0, index=anomaly_scores.index, dtype=float)

    norm = (scores_arr - min_score) / (max_score - min_score)
    return pd.Series(norm, index=anomaly_scores.index, dtype=float)


def _validate_context_column(df: pd.DataFrame, column_name: str) -> None:
    """Validate that context column exists and is bounded between 0.0 and 1.0."""
    if column_name not in df.columns:
        raise ValueError(f"Required column missing from DataFrame: '{column_name}'")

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

    NOTE: Kept for backwards compatibility and demo simulations.
    In rigorous evaluation, risk scoring ignores event_type to eliminate circularity.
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

    result["severity"] = result["severity"].clip(0.0, 1.0)
    result["asset_criticality"] = result["asset_criticality"].clip(0.0, 1.0)
    return result


def calculate_risk_score(
    df: pd.DataFrame,
    severity_column: str = "severity",
    criticality_column: str = "asset_criticality",
    weight_anomaly: float = 1.0,
    weight_severity: float = 0.0,
    weight_criticality: float = 0.0,
    auto_enrich_simulated: bool = False,
    baseline_scores: Optional[np.ndarray] = None,
) -> pd.DataFrame:
    """
    Calculate alert risk score (0.0 to 100.0).

    By default (Review 3):
        - Risk is 100% anomaly-based (weight_anomaly=1.0, severity/criticality=0.0).
        - Ground-truth 'event_type' is never used to determine risk.
        - Uses baseline normal scores percentile if available.
    """
    if "anomaly_score" not in df.columns:
        raise ValueError("Required column missing from DataFrame: 'anomaly_score'")

    if not pd.api.types.is_numeric_dtype(df["anomaly_score"]):
        raise ValueError("Column 'anomaly_score' must be numeric.")

    if df["anomaly_score"].isnull().any():
        raise ValueError("Column 'anomaly_score' contains missing values.")

    result = df.copy()

    # If context columns are provided or used, validate them
    if weight_severity > 0.0 or weight_criticality > 0.0 or (severity_column in result.columns and criticality_column in result.columns):
        if auto_enrich_simulated and (severity_column not in result.columns or criticality_column not in result.columns):
            result = enrich_with_simulated_context(result)
        if severity_column in result.columns:
            _validate_context_column(result, severity_column)
        if criticality_column in result.columns:
            _validate_context_column(result, criticality_column)

    # Load baseline scores if not explicitly provided
    if baseline_scores is None:
        baseline_scores = load_baseline_scores()

    # Normalize anomaly score (percentile among normal baseline if available)
    anomaly_norm = normalize_anomaly_score(result["anomaly_score"], baseline_scores=baseline_scores)

    if weight_severity > 0.0 or weight_criticality > 0.0:
        for col in [severity_column, criticality_column]:
            if col not in result.columns:
                result[col] = DEFAULT_SIMULATED_SEVERITY
        risk = (
            weight_anomaly * anomaly_norm
            + weight_severity * result[severity_column]
            + weight_criticality * result[criticality_column]
        )
    else:
        risk = anomaly_norm

    result["risk_score"] = (risk * 100.0).clip(0.0, 100.0).round(2)
    return result


def assign_risk_level(
    df: pd.DataFrame,
    risk_column: str = "risk_score",
    bands: Optional[Tuple[float, float, float]] = None
) -> pd.DataFrame:
    """
    Assign standardized categorical risk level based on risk_score.

    If bands=(med_cut, high_cut, crit_cut) is provided:
        score < med_cut   -> LOW
        score < high_cut  -> MEDIUM
        score < crit_cut  -> HIGH
        score >= crit_cut -> CRITICAL

    Default threshold mapping (Review 2/3 standard):
        0.0 to 30.0   -> LOW
        30.1 to 70.0  -> MEDIUM
        70.1 to 85.0  -> HIGH
        85.1 to 100.0 -> CRITICAL
    """
    if risk_column not in df.columns:
        raise ValueError(f"Required column missing for risk level assignment: '{risk_column}'")

    if df[risk_column].isnull().any():
        raise ValueError("Risk score cannot be missing (NaN).")

    result = df.copy()
    scores = result[risk_column].to_numpy(dtype=float)

    if bands is not None:
        med_cut, high_cut, crit_cut = bands
        levels = np.full(len(scores), RISK_LEVEL_LOW, dtype=object)
        levels[scores >= med_cut] = RISK_LEVEL_MEDIUM
        levels[scores >= high_cut] = RISK_LEVEL_HIGH
        levels[scores >= crit_cut] = RISK_LEVEL_CRITICAL
        result["risk_level"] = levels
        return result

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
    auto_enrich_simulated: bool = False,
    baseline_scores: Optional[np.ndarray] = None,
    bands: Optional[Tuple[float, float, float]] = None
) -> pd.DataFrame:
    """
    Convenience wrapper: computes leak-free risk score and assigns risk level.
    """
    scored_df = calculate_risk_score(
        df,
        auto_enrich_simulated=auto_enrich_simulated,
        baseline_scores=baseline_scores
    )
    return assign_risk_level(scored_df, bands=bands)
