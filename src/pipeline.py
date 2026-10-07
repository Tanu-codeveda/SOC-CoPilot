"""
pipeline.py
End-to-End Execution Pipeline
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Orchestration Flow:
    1. Dataset Preprocessing & Ingestion (Member 1)
    2. Anomaly Detection via Isolation Forest & LOF Model Comparison (Member 2)
    3. SOC Context Enrichment & Composite Risk Scoring (Member 3)
    4. SOC Capacity State Monitoring (Member 3 / SOC)
    5. Baseline Risk-Only Triage vs Capacity-Aware Adaptive Triage (Member 4)
    6. Multi-Scenario Evaluation & Ground Truth Metrics (Member 4)
    7. Threshold Sensitivity Analysis (Review 3 Robustness)

Review 3 Goal:
    FULL PIPELINE INTEGRATION -> MODEL COMPARISON -> ADAPTIVE TRIAGE -> RIGOROUS EVALUATION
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
from src.detection.anomaly_detector import (
    train_anomaly_detector,
    detect_anomalies,
    DEFAULT_CONTAMINATION,
    DEFAULT_N_ESTIMATORS,
    DEFAULT_RANDOM_STATE,
)
from src.detection.model_comparison import compare_anomaly_models
from src.triage.risk_scoring import score_and_classify_risk
from src.soc.soc_state import get_all_scenarios
from src.triage.triage_engine import triage_alerts, baseline_triage
from src.evaluation.evaluate import (
    evaluate_all_scenarios,
    compare_methods,
    run_threshold_sensitivity_analysis,
)


def run_pipeline(
    raw_path: Optional[str] = None,
    output_dir: Optional[str] = None
) -> Dict[str, Any]:
    """
    Execute the complete SOC-CoPilot backend pipeline end-to-end.

    Returns dictionary containing:
        - 'preprocessed': Cleaned feature DataFrame
        - 'detected': Anomaly scored DataFrame (Isolation Forest)
        - 'model_comparison': Model comparison metrics DataFrame (IF vs LOF)
        - 'scored': Risk scored & categorized DataFrame
        - 'baseline_results': Baseline triage output
        - 'scenario_results': Dict of proposed triage outputs per SOCState
        - 'evaluation_table': Consolidated comparative metrics DataFrame
        - 'sensitivity_analysis': Threshold sensitivity analysis DataFrame
    """
    out_dir = Path(output_dir) if output_dir else PROJECT_ROOT / "data" / "processed"
    out_dir.mkdir(parents=True, exist_ok=True)

    print("=" * 70)
    print("SOC COPILOT: CAPACITY-AWARE ADAPTIVE THREAT TRIAGE")
    print("End-to-End Review-3 Backend Pipeline")
    print("=" * 70)

    # 1. PREPROCESSING
    print("\n[Stage 1/7] Preprocessing raw network events...")
    preprocessed_df = load_and_preprocess_data(raw_path=raw_path)
    print(f" -> Processed {len(preprocessed_df)} security events ({preprocessed_df.shape[1]} columns).")

    # 2. ANOMALY DETECTION (ISOLATION FOREST BASELINE)
    print("\n[Stage 2/7] Running Isolation Forest anomaly detection...")
    model = train_anomaly_detector(
        preprocessed_df,
        contamination=DEFAULT_CONTAMINATION,
        n_estimators=DEFAULT_N_ESTIMATORS,
        random_state=DEFAULT_RANDOM_STATE,
    )
    detected_df = detect_anomalies(model, preprocessed_df)
    anom_count = int((detected_df["anomaly_prediction"] == -1).sum())
    print(f" -> Identified {anom_count}/{len(detected_df)} events as anomalous outliers ({anom_count / len(detected_df):.1%}).")

    # 3. ANOMALY MODEL COMPARISON (IF vs LOF)
    print("\n[Stage 3/7] Comparing anomaly models (Isolation Forest vs Local Outlier Factor)...")
    comp_result = compare_anomaly_models(
        preprocessed_df,
        contamination=DEFAULT_CONTAMINATION,
        n_estimators=DEFAULT_N_ESTIMATORS,
        random_state=DEFAULT_RANDOM_STATE,
    )
    model_comp_df = comp_result["comparison_table"]
    print(" -> Model Comparison Summary:")
    for _, row in model_comp_df.iterrows():
        f1_str = f"F1: {row['f1_score']:.3f}" if pd.notna(row['f1_score']) else "F1: N/A"
        prec_str = f"Prec: {row['precision']:.3f}" if pd.notna(row['precision']) else "Prec: N/A"
        rec_str = f"Rec: {row['recall']:.3f}" if pd.notna(row['recall']) else "Rec: N/A"
        print(f"    * {row['model']:<32} Anomaly Rate: {row['anomaly_rate']:.1%} | {prec_str} | {rec_str} | {f1_str}")

    # 4. RISK SCORING & SIMULATED CONTEXT ENRICHMENT
    print("\n[Stage 4/7] Computing composite risk scores & levels...")
    scored_df = score_and_classify_risk(detected_df, auto_enrich_simulated=True)
    dist = scored_df["risk_level"].value_counts().to_dict()
    print(f" -> Risk level distribution: {dist}")

    # 5. BASELINE TRIAGE (RISK-ONLY)
    print("\n[Stage 5/7] Executing Baseline (Risk-Only) triage...")
    baseline_df = baseline_triage(scored_df)
    base_esc = int((baseline_df["triage_action"] == "ESCALATE").sum())
    print(f" -> Baseline escalated {base_esc}/{len(baseline_df)} alerts without capacity awareness.")

    # 6. CAPACITY-AWARE ADAPTIVE TRIAGE UNDER MULTIPLE SCENARIOS
    print("\n[Stage 6/7] Executing Capacity-Aware Adaptive Triage across operational scenarios...")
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

    # 7. EVALUATION & THRESHOLD SENSITIVITY ANALYSIS
    print("\n[Stage 7/7] Computing multi-scenario comparative evaluation & sensitivity analysis...")
    eval_table = evaluate_all_scenarios(scored_df, scenarios=scenarios)
    sensitivity_df = run_threshold_sensitivity_analysis(scored_df, scenarios=scenarios)

    # Save processed outputs
    scored_df.to_csv(out_dir / "alerts_scored.csv", index=False)
    eval_table.to_csv(out_dir / "evaluation_summary.csv", index=False)
    model_comp_df.to_csv(out_dir / "model_comparison.csv", index=False)
    sensitivity_df.to_csv(out_dir / "sensitivity_analysis.csv", index=False)

    print(f"\n[Artifacts Saved]")
    print(f" -> Scored Alerts:        {out_dir / 'alerts_scored.csv'}")
    print(f" -> Evaluation Metrics:   {out_dir / 'evaluation_summary.csv'}")
    print(f" -> Model Comparison:     {out_dir / 'model_comparison.csv'}")
    print(f" -> Sensitivity Analysis: {out_dir / 'sensitivity_analysis.csv'}")

    return {
        "preprocessed": preprocessed_df,
        "detected": detected_df,
        "model_comparison": model_comp_df,
        "scored": scored_df,
        "baseline_results": baseline_df,
        "scenario_results": scenario_results,
        "evaluation_table": eval_table,
        "sensitivity_analysis": sensitivity_df,
    }


if __name__ == "__main__":
    results = run_pipeline()
    print("\n" + "=" * 70)
    print("EVALUATION SUMMARY (REVIEW 3)")
    print("=" * 70)
    print(results["evaluation_table"].to_string(index=False))
    print("\n" + "=" * 70)
    print("ANOMALY DETECTION MODEL COMPARISON")
    print("=" * 70)
    print(results["model_comparison"].to_string(index=False))
