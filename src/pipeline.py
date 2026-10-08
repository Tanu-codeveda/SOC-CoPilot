"""
pipeline.py
End-to-End Execution Pipeline (Review 3 Finalized)
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Orchestration Flow:
    1. Dataset Preprocessing & Standardization (Member 1)
       - Feature distributions and scalers fit strictly on training set.
    2. Anomaly Detection via Tuned Isolation Forest (Member 2)
       - Tuned one-class IF-2048 fit on normal training records.
    3. Unsupervised Anomaly Model Comparison (Member 2)
       - Benchmarks Isolation Forest vs Local Outlier Factor (LOF).
    4. Anomaly-Percentile Risk Scoring (Member 3)
       - Leak-free risk percentile calibrated against normal baseline; no ground-truth access.
    5. SOC Capacity State Monitoring (Member 3)
       - Realistic workload and queue capacity metrics.
    6. Capacity-Aware Adaptive Threat Triage vs Baseline (Member 4)
       - Two operating regimes: unconstrained (<0.50) vs constrained (>=0.50).
    7. Multi-Scenario Evaluation & Metric Recording (Member 4)
       - Comparative evaluation table & threshold sensitivity analysis.
"""

import os
import sys
from pathlib import Path
from typing import Optional, Dict, Any, Union, Tuple

import joblib
import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.preprocessing.preprocess import (
    load_and_preprocess_data,
    DEFAULT_SAMPLE_PATH,
    DEFAULT_RAW_DIR,
    DEFAULT_PROCESSED_DIR,
)
from src.detection.anomaly_detector import (
    train_anomaly_detector,
    detect_anomalies,
    DEFAULT_CONTAMINATION,
    DEFAULT_N_ESTIMATORS,
    DEFAULT_RANDOM_STATE,
    DEFAULT_MAX_SAMPLES,
)
from src.detection.model_comparison import compare_anomaly_models
from src.triage.risk_scoring import (
    score_and_classify_risk,
    BASELINE_SCORES_PATH,
    DEFAULT_PERCENTILE_BANDS,
)
from src.soc.soc_state import get_all_scenarios
from src.triage.triage_engine import triage_alerts, baseline_triage
from src.evaluation.evaluate import evaluate_all_scenarios, run_threshold_sensitivity_analysis

MODEL_PATH = DEFAULT_PROCESSED_DIR / "detector_model.joblib"
RAW_TRAIN_PATH = DEFAULT_RAW_DIR / "UNSW_NB15_training-set.csv"
RAW_TEST_PATH = DEFAULT_RAW_DIR / "UNSW_NB15_testing-set.csv"


def get_or_train_detector(
    force_retrain: bool = False,
    random_state: int = DEFAULT_RANDOM_STATE
) -> Tuple[Any, Optional[np.ndarray]]:
    """
    Load cached trained detector and baseline normal scores,
    or fit on the training split's normal records and persist.
    """
    if not force_retrain and MODEL_PATH.exists() and BASELINE_SCORES_PATH.exists():
        try:
            model = joblib.load(MODEL_PATH)
            baseline_scores = np.load(BASELINE_SCORES_PATH)
            return model, baseline_scores
        except Exception:
            pass

    if RAW_TRAIN_PATH.exists():
        print(" -> Fitting tuned one-class detector (IF-2048) on normal training records...")
        train_preprocessed = load_and_preprocess_data(RAW_TRAIN_PATH, fit=True)
        model = train_anomaly_detector(
            train_preprocessed,
            contamination=DEFAULT_CONTAMINATION,
            n_estimators=DEFAULT_N_ESTIMATORS,
            max_samples=DEFAULT_MAX_SAMPLES,
            random_state=random_state,
            normal_only=True
        )
        feature_cols = [c for c in train_preprocessed.columns if c not in ["alert_id", "event_type", "label"]]
        normal_mask = train_preprocessed["label"] == 0 if "label" in train_preprocessed.columns else slice(None)
        normal_scores = -model.decision_function(train_preprocessed.loc[normal_mask, feature_cols])
        baseline_scores = np.sort(normal_scores)

        DEFAULT_PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
        joblib.dump(model, MODEL_PATH)
        np.save(BASELINE_SCORES_PATH, baseline_scores)
        return model, baseline_scores

    # Fallback for environments with only sample data
    sample_df = load_and_preprocess_data(DEFAULT_SAMPLE_PATH)
    model = train_anomaly_detector(
        sample_df,
        contamination=DEFAULT_CONTAMINATION,
        n_estimators=DEFAULT_N_ESTIMATORS,
        max_samples=min(DEFAULT_MAX_SAMPLES, len(sample_df)),
        random_state=random_state,
        normal_only=True
    )
    feature_cols = [c for c in sample_df.columns if c not in ["alert_id", "event_type", "label"]]
    baseline_scores = np.sort(-model.decision_function(sample_df[feature_cols]))
    return model, baseline_scores


def run_pipeline(
    raw_path: Optional[Union[str, Path]] = None,
    output_dir: Optional[Union[str, Path]] = None,
    eval_sample_size: int = 200,
    random_state: int = DEFAULT_RANDOM_STATE
) -> Dict[str, Any]:
    """
    Execute the complete SOC-CoPilot backend pipeline end-to-end.

    Returns dictionary containing:
        - 'preprocessed': Cleaned feature DataFrame
        - 'detected': Anomaly scored DataFrame
        - 'model_comparison': Model comparison metrics DataFrame (IF vs LOF)
        - 'scored': Risk scored & categorized DataFrame
        - 'baseline_results': Baseline triage output
        - 'scenario_results': Dict of proposed triage outputs per SOCState
        - 'evaluation_table': Consolidated comparative metrics DataFrame
        - 'sensitivity_analysis': Threshold sensitivity analysis DataFrame
    """
    out_dir = Path(output_dir) if output_dir else DEFAULT_PROCESSED_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    print("=" * 70)
    print("SOC COPILOT: CAPACITY-AWARE ADAPTIVE THREAT TRIAGE")
    print("End-to-End Review-3 Validated Backend Pipeline")
    print("=" * 70)

    # 1. MODEL & CALIBRATION SETUP
    model, baseline_scores = get_or_train_detector(random_state=random_state)

    # 2. LOAD DATA TO SCORE
    if raw_path is not None:
        target_path = Path(raw_path)
    elif RAW_TEST_PATH.exists():
        target_path = RAW_TEST_PATH
    else:
        target_path = DEFAULT_SAMPLE_PATH

    print(f"\n[Stage 1/7] Ingesting and preprocessing evaluation alerts from: {target_path.name}")
    preprocessed_full = load_and_preprocess_data(target_path, fit=False if target_path.exists() and RAW_TRAIN_PATH.exists() else None)

    # Subsample if processing full test file to keep execution fast and representative
    if len(preprocessed_full) > eval_sample_size and raw_path is None:
        preprocessed_df = preprocessed_full.sample(n=eval_sample_size, random_state=random_state).copy().reset_index(drop=True)
    else:
        preprocessed_df = preprocessed_full

    print(f" -> Ingested {len(preprocessed_df)} alerts ({preprocessed_df.shape[1]} columns).")

    # 3. ANOMALY DETECTION
    print("\n[Stage 2/7] Running tuned Isolation Forest anomaly detection...")
    detected_df = detect_anomalies(model, preprocessed_df)
    anom_count = int((detected_df["anomaly_prediction"] == -1).sum())
    print(f" -> Flagged {anom_count}/{len(detected_df)} alerts as statistical outliers ({anom_count / len(detected_df):.1%}).")

    # 4. ANOMALY MODEL COMPARISON (IF vs LOF)
    print("\n[Stage 3/7] Comparing anomaly models (Isolation Forest vs Local Outlier Factor)...")
    comp_result = compare_anomaly_models(
        preprocessed_df,
        contamination=DEFAULT_CONTAMINATION,
        n_estimators=DEFAULT_N_ESTIMATORS,
        random_state=random_state,
    )
    model_comp_df = comp_result["comparison_table"]
    print(" -> Model Comparison Summary:")
    for _, row in model_comp_df.iterrows():
        f1_str = f"F1: {row['f1_score']:.3f}" if pd.notna(row['f1_score']) else "F1: N/A"
        prec_str = f"Prec: {row['precision']:.3f}" if pd.notna(row['precision']) else "Prec: N/A"
        rec_str = f"Rec: {row['recall']:.3f}" if pd.notna(row['recall']) else "Rec: N/A"
        print(f"    * {row['model']:<32} Anomaly Rate: {row['anomaly_rate']:.1%} | {prec_str} | {rec_str} | {f1_str}")

    # 5. LEAK-FREE RISK SCORING (PERCENTILE CALIBRATION)
    print("\n[Stage 4/7] Computing leak-free baseline-calibrated risk scores...")
    scored_df = score_and_classify_risk(
        detected_df,
        auto_enrich_simulated=False,
        baseline_scores=baseline_scores,
        bands=DEFAULT_PERCENTILE_BANDS
    )
    dist = scored_df["risk_level"].value_counts().to_dict()
    print(f" -> Risk level distribution: {dist}")

    # 6. BASELINE TRIAGE (RISK-ONLY)
    print("\n[Stage 5/7] Executing Baseline (Risk-Only) triage...")
    baseline_df = baseline_triage(scored_df)
    base_esc = int((baseline_df["triage_action"] == "ESCALATE").sum())
    print(f" -> Baseline escalated {base_esc}/{len(baseline_df)} alerts without capacity awareness.")

    # 7. CAPACITY-AWARE TRIAGE UNDER MULTIPLE SCENARIOS
    print("\n[Stage 6/7] Executing Capacity-Aware Adaptive Triage across operational scenarios...")
    scenarios = get_all_scenarios()
    scenario_results = {}
    for name, state in scenarios.items():
        res_df = triage_alerts(scored_df, state)
        scenario_results[name] = res_df
        esc = int((res_df["triage_action"] == "ESCALATE").sum())
        deff = int((res_df["triage_action"] == "DEFER").sum())
        res = int((res_df["triage_action"] == "RESOLVE").sum())
        print(f" -> [{name:<10}] Workload: {state.current_workload:.2f}, Queue: {state.queue_size:2d} "
              f"=> ESCALATE: {esc:2d}, DEFER: {deff:2d}, RESOLVE: {res:2d}")

    # 8. EVALUATION & THRESHOLD SENSITIVITY ANALYSIS
    print("\n[Stage 7/7] Computing multi-scenario comparative evaluation & sensitivity analysis...")
    eval_table = evaluate_all_scenarios(scored_df, scenarios=scenarios)
    sensitivity_df = run_threshold_sensitivity_analysis(scored_df, scenarios=scenarios)

    # Save outputs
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
