"""
pipeline.py
End-to-End Execution Pipeline
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Orchestration Flow:
    1. Dataset Preprocessing (Member 1)
    2. Anomaly Detection via Isolation Forest (Member 2)
    3. SOC Context Enrichment & Risk Scoring (Member 3)
    4. SOC Capacity State Monitoring (Member 3 / SOC)
    5. Capacity-Aware Adaptive Threat Triage vs Baseline (Member 4)
    6. Multi-Scenario Evaluation & Raw Metric Recording (Member 4)

Review 2 Goal:
    RUN -> CONNECT -> MEASURE -> DEMONSTRATE
"""

import sys
import os
from pathlib import Path
from typing import Optional, Dict, Any
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.preprocessing.preprocess import load_and_preprocess_data, DEFAULT_SAMPLE_PATH
from src.detection.anomaly_detector import train_anomaly_detector, detect_anomalies
from src.triage.risk_scoring import score_and_classify_risk
from src.soc.soc_state import get_all_scenarios
from src.triage.triage_engine import triage_alerts, baseline_triage
from src.evaluation.evaluate import evaluate_all_scenarios, compare_methods


def run_pipeline(
    raw_path: Optional[str] = None,
    output_dir: Optional[str] = None
) -> Dict[str, Any]:
    """
    Execute the complete SOC-CoPilot backend pipeline end-to-end.

    Returns dictionary containing:
        - 'preprocessed': Cleaned feature DataFrame
        - 'detected': Anomaly scored DataFrame
        - 'scored': Risk scored & categorized DataFrame
        - 'baseline_results': Baseline triage output
        - 'scenario_results': Dict of proposed triage outputs per SOCState
        - 'evaluation_table': Consolidated comparative metrics DataFrame
    """
    out_dir = Path(output_dir) if output_dir else PROJECT_ROOT / "data" / "processed"
    out_dir.mkdir(parents=True, exist_ok=True)

    print("=" * 65)
    print("SOC COPILOT: CAPACITY-AWARE ADAPTIVE THREAT TRIAGE")
    print("End-to-End Review-2 Backend Pipeline")
    print("=" * 65)

    # 1. PREPROCESSING
    print("\n[Stage 1/6] Preprocessing raw network events...")
    preprocessed_df = load_and_preprocess_data(raw_path=raw_path)
    print(f" -> Processed {len(preprocessed_df)} security events ({preprocessed_df.shape[1]} columns).")

    # 2. ANOMALY DETECTION
    print("\n[Stage 2/6] Running Isolation Forest anomaly detection...")
    model = train_anomaly_detector(preprocessed_df, random_state=42)
    detected_df = detect_anomalies(model, preprocessed_df)
    anom_count = int((detected_df["anomaly_prediction"] == -1).sum())
    print(f" -> Identified {anom_count}/{len(detected_df)} events as anomalous outliers.")

    # 3. RISK SCORING & SIMULATED CONTEXT ENRICHMENT
    print("\n[Stage 3/6] Computing composite risk scores & levels...")
    scored_df = score_and_classify_risk(detected_df, auto_enrich_simulated=True)
    dist = scored_df["risk_level"].value_counts().to_dict()
    print(f" -> Risk level distribution: {dist}")

    # 4. BASELINE TRIAGE (RISK-ONLY)
    print("\n[Stage 4/6] Executing Baseline (Risk-Only) triage...")
    baseline_df = baseline_triage(scored_df)
    base_esc = int((baseline_df["triage_action"] == "ESCALATE").sum())
    print(f" -> Baseline escalated {base_esc}/{len(baseline_df)} alerts without capacity awareness.")

    # 5. CAPACITY-AWARE TRIAGE UNDER MULTIPLE SCENARIOS
    print("\n[Stage 5/6] Executing Capacity-Aware Adaptive Triage across operational scenarios...")
    scenarios = get_all_scenarios()
    scenario_results = {}
    for name, state in scenarios.items():
        triaged = triage_alerts(scored_df, state)
        scenario_results[name] = triaged
        esc = int((triaged["triage_action"] == "ESCALATE").sum())
        deff = int((triaged["triage_action"] == "DEFER").sum())
        res = int((triaged["triage_action"] == "RESOLVE").sum())
        print(f" -> [{name:<10}] Workload: {state.current_workload:.2f}, Queue: {state.queue_size:2d} "
              f"=> ESCALATE: {esc:2d}, DEFER: {deff:2d}, RESOLVE: {res:2d}")

    # 6. EVALUATION & COMPARISON
    print("\n[Stage 6/6] Computing multi-scenario comparative evaluation metrics...")
    eval_table = evaluate_all_scenarios(scored_df, scenarios=scenarios)

    # Save processed outputs
    scored_df.to_csv(out_dir / "alerts_scored.csv", index=False)
    eval_table.to_csv(out_dir / "evaluation_summary.csv", index=False)
    print(f"\nSaved scored alerts to: {out_dir / 'alerts_scored.csv'}")
    print(f"Saved evaluation metrics to: {out_dir / 'evaluation_summary.csv'}")

    return {
        "preprocessed": preprocessed_df,
        "detected": detected_df,
        "scored": scored_df,
        "baseline_results": baseline_df,
        "scenario_results": scenario_results,
        "evaluation_table": eval_table,
    }


if __name__ == "__main__":
    results = run_pipeline()
    print("\n" + "=" * 65)
    print("RAW EVALUATION SUMMARY (REVIEW 2)")
    print("=" * 65)
    print(results["evaluation_table"].to_string(index=False))
