"""
evaluate.py
Member 4: Evaluation & Metrics Module (Review 3 Finalized)
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Responsibility:
    - Compute operational triage metrics (total alerts, resolved, deferred, escalated, alert reduction)
    - Compute security coverage metrics (high-risk coverage, critical-risk coverage)
    - Compute empirical classification metrics against UNSW-NB15 ground truth (Precision, Recall, F1, FPR)
    - Produce comparative evaluation between Baseline (risk-only) and Proposed (capacity-aware)
    - Generate multi-scenario evaluation across NORMAL, BUSY, and OVERLOADED scenarios
    - Conduct threshold sensitivity analysis to examine policy trade-offs

Methodological Distinctions:
    REAL DATA:
        - UNSW-NB15 flow telemetry, alert_id, event_type, ground-truth label
    SIMULATED SOC CONTEXT:
        - Severity, asset criticality, queue size, available analysts, workload, capacity
    POLICY / THRESHOLDS:
        - Risk weighting (0.50 / 0.30 / 0.20), triage rules, capacity thresholds
"""

import sys
from pathlib import Path
from typing import Dict, Any, Optional, List
import pandas as pd
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.soc.soc_state import SOCState, get_all_scenarios, get_scenario, calculate_capacity_pressure
from src.triage.triage_engine import (
    triage_alerts,
    baseline_triage,
    triage_single_alert,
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
    handled = resolved + deferred
    alert_reduction = round(handled / total, 4)
    non_escalated_rate = alert_reduction
    escalation_rate = round(escalated / total, 4)

    return {
        "total_alerts": total,
        "resolved": resolved,
        "deferred": deferred,
        "escalated": escalated,
        "non_escalated_rate": non_escalated_rate,
        "alert_reduction": non_escalated_rate,  # Backward compatibility alias
        "escalation_rate": escalation_rate,
    }


def calculate_high_risk_coverage(results: pd.DataFrame) -> float:
    """
    Measure the proportion of HIGH and CRITICAL alerts that were escalated.
    Security invariant: high/critical threats must never be deferred or dropped.
    """
    if "risk_level" not in results.columns or "triage_action" not in results.columns:
        return 0.0

    high_risk_mask = results["risk_level"].isin([RISK_LEVEL_HIGH, RISK_LEVEL_CRITICAL])
    high_risk_df = results[high_risk_mask]

    if len(high_risk_df) == 0:
        return 1.0

    escalated_high = (high_risk_df["triage_action"] == ACTION_ESCALATE).sum()
    return round(float(escalated_high / len(high_risk_df)), 4)


def calculate_critical_risk_coverage(results: pd.DataFrame) -> float:
    """
    Measure the proportion of CRITICAL alerts that were escalated.
    """
    if "risk_level" not in results.columns or "triage_action" not in results.columns:
        return 0.0

    critical_mask = results["risk_level"] == RISK_LEVEL_CRITICAL
    critical_df = results[critical_mask]

    if len(critical_df) == 0:
        return 1.0

    escalated_crit = (critical_df["triage_action"] == ACTION_ESCALATE).sum()
    return round(float(escalated_crit / len(critical_df)), 4)


def calculate_ground_truth_metrics(results: pd.DataFrame) -> Dict[str, Optional[float]]:
    """
    Compute empirical classification metrics when ground-truth 'label' is available.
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
    metrics["critical_risk_coverage"] = calculate_critical_risk_coverage(results)
    gt_metrics = calculate_ground_truth_metrics(results)
    metrics.update(gt_metrics)
    return metrics


def compare_methods(
    baseline_df: pd.DataFrame,
    proposed_df: pd.DataFrame,
    scenario_name: str = "CURRENT",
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
    scenarios: Optional[Dict[str, SOCState]] = None,
) -> pd.DataFrame:
    """
    Run Baseline and Proposed triage across all predefined scenarios
    and return consolidated raw metrics table.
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
    base_metrics["available_analysts"] = 0
    base_metrics["investigation_capacity"] = 0
    base_metrics["capacity_pressure"] = 0.0
    base_metrics["active_escalation_reduction_pct"] = round(base_metrics["alert_reduction"] * 100, 2)
    rows.append(base_metrics)

    # Run Proposed under each operational scenario
    for name, state in soc_scenarios.items():
        prop_res = triage_alerts(alerts_df, state)
        prop_metrics = evaluate_run(prop_res)
        pressure = calculate_capacity_pressure(state)

        prop_metrics["method"] = "Proposed (Capacity-Aware)"
        prop_metrics["scenario"] = name
        prop_metrics["soc_workload"] = state.current_workload
        prop_metrics["soc_queue"] = state.queue_size
        prop_metrics["available_analysts"] = state.available_analysts
        prop_metrics["investigation_capacity"] = state.investigation_capacity
        prop_metrics["capacity_pressure"] = pressure
        prop_metrics["active_escalation_reduction_pct"] = round(prop_metrics["alert_reduction"] * 100, 2)
        rows.append(prop_metrics)

    # Compute explicit escalation reduction relative to baseline
    base_esc = base_metrics["escalated"]
    base_metrics["escalation_reduction_vs_baseline"] = 0.0
    for row in rows[1:]:
        if base_esc > 0:
            red = (base_esc - row["escalated"]) / base_esc
            row["escalation_reduction_vs_baseline"] = round(float(red), 4)
        else:
            row["escalation_reduction_vs_baseline"] = 0.0

    df_results = pd.DataFrame(rows)
    # Reorder key columns to front
    lead_cols = [
        "method", "scenario", "soc_workload", "soc_queue", "available_analysts",
        "investigation_capacity", "capacity_pressure", "total_alerts", "escalated",
        "deferred", "resolved", "escalation_reduction_vs_baseline",
        "active_escalation_reduction_pct", "non_escalated_rate", "alert_reduction",
        "high_risk_coverage", "critical_risk_coverage"
    ]
    other_cols = [c for c in df_results.columns if c not in lead_cols]
    return df_results[lead_cols + other_cols]


def run_threshold_sensitivity_analysis(
    alerts_df: pd.DataFrame,
    soc_state: Optional[SOCState] = None,
    thresholds: Optional[List[float]] = None,
    scenarios: Optional[Dict[str, SOCState]] = None,
) -> pd.DataFrame:
    """
    Robustness & threshold sensitivity analysis: evaluate how varying the medium-risk
    capacity pressure deferral threshold affects active escalation volume, workload reduction,
    and security coverage.

    Methodological Note:
        Under the BUSY operational scenario (Capacity Pressure = 0.90), all medium-risk alerts
        are subjected to the decision condition: (pressure >= threshold).
        - Robustness Plateau (threshold <= 0.90): For thresholds from 0.50 to 0.90,
          the policy is highly robust against parameter choices and consistently delivers
          active escalation reduction under load (71.43% reduction on the packaged sample).
        - Boundary Transition (threshold > 0.90): At threshold = 0.95 and 1.00,
          capacity pressure (0.90) is below the cutoff, so medium-risk deferral deactivates,
          reverting to baseline escalation volume (7 escalations, 0.00% reduction vs baseline).
        - Invariant Security Guarantee: High and Critical risk coverage remains strictly
          100.0% across all tested thresholds.
    """
    if soc_state is None:
        if scenarios and "BUSY" in scenarios:
            soc_state = scenarios["BUSY"]
        else:
            soc_state = get_scenario("BUSY")

    test_thresholds = thresholds or [0.50, 0.60, 0.70, 0.80, 0.85, 0.90, 0.95, 1.00]
    pressure = calculate_capacity_pressure(soc_state)
    records = []

    for thresh in test_thresholds:
        # Simulate triage decision using candidate threshold
        temp_df = alerts_df.copy()

        def _custom_triage(row):
            score = float(row["risk_score"])
            level = str(row["risk_level"]).strip().upper()
            if level == "CRITICAL" or level == "HIGH":
                return (ACTION_ESCALATE, "Escalated high/critical")
            elif level == "LOW":
                return (ACTION_RESOLVE, "Resolved low")
            else:  # MEDIUM
                if pressure >= thresh:
                    return (ACTION_DEFER, f"Deferred: pressure {pressure:.2f} >= threshold {thresh:.2f}")
                return (ACTION_ESCALATE, f"Escalated: pressure {pressure:.2f} < threshold {thresh:.2f}")

        decisions = temp_df.apply(_custom_triage, axis=1)
        temp_df["triage_action"] = [d[0] for d in decisions]
        temp_df["triage_reason"] = [d[1] for d in decisions]

        metrics = evaluate_run(temp_df)
        records.append({
            "threshold": thresh,
            "soc_pressure": pressure,
            "escalated": metrics["escalated"],
            "deferred": metrics["deferred"],
            "resolved": metrics["resolved"],
            "alert_reduction_pct": round(metrics["alert_reduction"] * 100, 2),
            "high_risk_coverage": metrics["high_risk_coverage"],
            "critical_risk_coverage": metrics["critical_risk_coverage"],
        })

    return pd.DataFrame(records)


if __name__ == "__main__":
    from src.preprocessing.preprocess import load_and_preprocess_data
    from src.detection.anomaly_detector import train_anomaly_detector, detect_anomalies
    from src.triage.risk_scoring import score_and_classify_risk
    from src.soc.soc_state import get_scenario

    df = load_and_preprocess_data()
    model = train_anomaly_detector(df)
    detected = detect_anomalies(model, df)
    scored = score_and_classify_risk(detected)

    print("=== MULTI-SCENARIO EVALUATION ===")
    summary = evaluate_all_scenarios(scored)
    print(summary.to_string(index=False))

    print("\n=== THRESHOLD SENSITIVITY ANALYSIS (OVERLOADED SOC) ===")
    overloaded = get_scenario("OVERLOADED")
    sens = run_threshold_sensitivity_analysis(scored, overloaded)
    print(sens.to_string(index=False))
