"""
evaluate.py
Member 4: Evaluation & Metrics Module
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Responsibility:
    - Compute operational triage metrics (total alerts, resolved, deferred, escalated, alert reduction)
    - Compute security coverage metrics (high-risk coverage)
    - Compute raw classification metrics against ground truth if present (Precision, Recall, F1, FPR)
    - Produce comparative evaluation between Baseline (risk-only) and Proposed (capacity-aware)
    - Generate raw initial experimental results across NORMAL, BUSY, and OVERLOADED scenarios

Review 2 Goal:
    RUN -> MEASURE -> RECORD RAW RESULTS
    No unsubstantiated performance claims or hyperparameter optimization at this stage.
"""

import sys
from pathlib import Path
from typing import Dict, Any, Optional
import pandas as pd
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.soc.soc_state import SOCState, get_all_scenarios
from src.triage.triage_engine import (
    triage_alerts,
    baseline_triage,
    ACTION_RESOLVE,
    ACTION_DEFER,
    ACTION_ESCALATE,
)
from src.triage.risk_scoring import RISK_LEVEL_HIGH, RISK_LEVEL_CRITICAL


def calculate_triage_metrics(results: pd.DataFrame) -> Dict[str, Any]:
    """
    Calculate operational workload and triage action distributions.
    """
    total = len(results)
    if total == 0:
        return {
            "total_alerts": 0,
            "resolved": 0,
            "deferred": 0,
            "escalated": 0,
            "alert_reduction": 0.0,
            "escalation_rate": 0.0,
        }

    resolved = int((results["triage_action"] == ACTION_RESOLVE).sum())
    deferred = int((results["triage_action"] == ACTION_DEFER).sum())
    escalated = int((results["triage_action"] == ACTION_ESCALATE).sum())

    # Handled without requiring immediate analyst shift disruption
    handled = resolved + deferred
    alert_reduction = round(handled / total, 4)
    escalation_rate = round(escalated / total, 4)

    return {
        "total_alerts": total,
        "resolved": resolved,
        "deferred": deferred,
        "escalated": escalated,
        "alert_reduction": alert_reduction,
        "escalation_rate": escalation_rate,
    }


def calculate_high_risk_coverage(results: pd.DataFrame) -> float:
    """
    Measure the proportion of HIGH and CRITICAL alerts that were escalated.
    Security guarantee: critical/high threats must not be silently dropped.
    """
    if "risk_level" not in results.columns or "triage_action" not in results.columns:
        return 0.0

    high_risk_mask = results["risk_level"].isin([RISK_LEVEL_HIGH, RISK_LEVEL_CRITICAL])
    high_risk_df = results[high_risk_mask]

    if len(high_risk_df) == 0:
        return 1.0  # No high risk alerts present

    escalated_high = (high_risk_df["triage_action"] == ACTION_ESCALATE).sum()
    return round(float(escalated_high / len(high_risk_df)), 4)


def calculate_ground_truth_metrics(results: pd.DataFrame) -> Dict[str, Optional[float]]:
    """
    Compute raw classification performance when ground-truth 'label' is available.
    Convention:
        Ground truth: label == 1 (Attack), label == 0 (Normal)
        Prediction: ESCALATE -> 1, RESOLVE/DEFER -> 0
    """
    if "label" not in results.columns or "triage_action" not in results.columns:
        return {
            "precision": None,
            "recall": None,
            "f1_score": None,
            "false_positive_rate": None,
        }

    y_true = results["label"].astype(int)
    y_pred = (results["triage_action"] == ACTION_ESCALATE).astype(int)

    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    tn = int(((y_true == 0) & (y_pred == 0)).sum())

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) > 0 else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0

    return {
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": fpr,
    }


def evaluate_run(results: pd.DataFrame) -> Dict[str, Any]:
    """
    Aggregate all evaluation metrics for a single triage run.
    """
    metrics = calculate_triage_metrics(results)
    metrics["high_risk_coverage"] = calculate_high_risk_coverage(results)
    gt_metrics = calculate_ground_truth_metrics(results)
    metrics.update(gt_metrics)
    return metrics


def compare_methods(
    baseline_df: pd.DataFrame,
    proposed_df: pd.DataFrame,
    scenario_name: str = "CURRENT"
) -> pd.DataFrame:
    """
    Generate side-by-side comparative evaluation DataFrame for Baseline vs Proposed.
    """
    base_metrics = evaluate_run(baseline_df)
    prop_metrics = evaluate_run(proposed_df)

    df_comp = pd.DataFrame(
        [base_metrics, prop_metrics],
        index=[f"Baseline ({scenario_name})", f"Proposed ({scenario_name})"]
    )
    return df_comp


def evaluate_all_scenarios(
    alerts_df: pd.DataFrame,
    scenarios: Optional[Dict[str, SOCState]] = None
) -> pd.DataFrame:
    """
    Run Baseline and Proposed triage across all predefined scenarios
    and return unified raw metrics table for Review 2 presentation.
    """
    soc_scenarios = scenarios or get_all_scenarios()
    rows = []

    # Run Baseline once (since baseline is independent of SOC capacity)
    base_res = baseline_triage(alerts_df)
    base_metrics = evaluate_run(base_res)
    base_metrics["method"] = "Baseline (Risk-Only)"
    base_metrics["scenario"] = "ALL"
    base_metrics["soc_workload"] = 0.0
    base_metrics["soc_queue"] = 0
    rows.append(base_metrics)

    # Run Proposed under each operational scenario
    for name, state in soc_scenarios.items():
        prop_res = triage_alerts(alerts_df, state)
        prop_metrics = evaluate_run(prop_res)
        prop_metrics["method"] = "Proposed (Capacity-Aware)"
        prop_metrics["scenario"] = name
        prop_metrics["soc_workload"] = state.current_workload
        prop_metrics["soc_queue"] = state.queue_size
        rows.append(prop_metrics)

    df_results = pd.DataFrame(rows)
    # Reorder key columns to front
    lead_cols = ["method", "scenario", "soc_workload", "soc_queue", "total_alerts", "escalated", "deferred", "resolved", "alert_reduction", "high_risk_coverage"]
    other_cols = [c for c in df_results.columns if c not in lead_cols]
    return df_results[lead_cols + other_cols]


if __name__ == "__main__":
    from src.preprocessing.preprocess import load_and_preprocess_data
    from src.detection.anomaly_detector import train_anomaly_detector, detect_anomalies
    from src.triage.risk_scoring import score_and_classify_risk

    # End-to-end evaluation demo
    preprocessed = load_and_preprocess_data()
    model = train_anomaly_detector(preprocessed)
    detected = detect_anomalies(model, preprocessed)
    scored = score_and_classify_risk(detected)

    print("=== MULTI-SCENARIO EVALUATION (RAW REVIEW-2 RESULTS) ===")
    results_table = evaluate_all_scenarios(scored)
    print(results_table.to_string(index=False))
