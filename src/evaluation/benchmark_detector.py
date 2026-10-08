"""
benchmark_detector.py
Reproducible Anomaly Detection Benchmark on UNSW-NB15
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Purpose:
    Provide an official, verifiable benchmark script that evaluates the tuned
    one-class Isolation Forest (IF-2048 + log1p) across 10 random seeds on the
    full UNSW-NB15 testing split (175,341 records).

Execution:
    python src/evaluation/benchmark_detector.py
"""

import argparse
import time
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.preprocessing import OrdinalEncoder, StandardScaler

warnings.filterwarnings("ignore")

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RAW_DIR = PROJECT_ROOT / "data" / "raw"

META_COLUMNS = ["id", "attack_cat", "label"]
SEEDS = list(range(10))
BUDGET = 0.10


def prepare_features(train_df: pd.DataFrame, test_df: pd.DataFrame):
    """Fit medians, log1p selection, ordinal encoders, and StandardScaler strictly on train."""
    feats = [c for c in train_df.columns if c not in META_COLUMNS]
    cat_cols = [c for c in feats if not pd.api.types.is_numeric_dtype(train_df[c])]
    num_cols = [c for c in feats if c not in cat_cols]

    xtr, xte = train_df[feats].copy(), test_df[feats].copy()

    # 1. Median imputation
    med = train_df[num_cols].median()
    xtr[num_cols] = xtr[num_cols].fillna(med)
    xte[num_cols] = xte[num_cols].fillna(med)

    # 2. Log1p on skewed numeric columns (skew > 2 and min >= 0)
    skewed = [c for c in num_cols if xtr[c].min() >= 0 and xtr[c].skew() > 2]
    xtr[skewed] = np.log1p(xtr[skewed])
    xte[skewed] = np.log1p(xte[skewed].clip(lower=0))

    # 3. Ordinal encoding for categoricals
    for c in cat_cols:
        xtr[c] = xtr[c].fillna("unknown").astype(str)
        xte[c] = xte[c].fillna("unknown").astype(str)
    if cat_cols:
        enc = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)
        xtr[cat_cols] = enc.fit_transform(xtr[cat_cols])
        xte[cat_cols] = enc.transform(xte[cat_cols])

    # 4. Standard scaling fit on train
    scaler = StandardScaler().fit(xtr)
    return scaler.transform(xtr), scaler.transform(xte), skewed


def evaluate_family_auc(families, y_test, scores):
    normal_mask = families == "Normal"
    results = {}
    for f in sorted(set(families) - {"Normal"}):
        m = normal_mask | (families == f)
        results[f] = roc_auc_score(y_test[m], scores[m])
    return pd.Series(results)


def run_benchmark(raw_dir: Path):
    t0 = time.time()
    train_path = raw_dir / "UNSW_NB15_training-set.csv"
    test_path = raw_dir / "UNSW_NB15_testing-set.csv"

    if not train_path.exists() or not test_path.exists():
        raise FileNotFoundError(
            f"Benchmark requires raw datasets in {raw_dir}:\n"
            f"  - {train_path.name}\n"
            f"  - {test_path.name}"
        )

    print("=" * 65)
    print("SOC-COPILOT: REPRODUCIBLE DETECTOR BENCHMARK (REVIEW 3)")
    print("=" * 65)
    train = pd.read_csv(train_path)
    test = pd.read_csv(test_path)

    y_train = train["label"].to_numpy()
    y_test = test["label"].to_numpy()
    families = test["attack_cat"].astype(str).to_numpy()

    print(f"Loaded Train: {len(train):,} records (Normal: {(y_train == 0).sum():,}, Attacks: {(y_train == 1).sum():,})")
    print(f"Loaded Test:  {len(test):,} records (Attack Rate: {y_test.mean():.3f})")

    x_train, x_test, skewed = prepare_features(train, test)
    print(f"Features Preprocessed: {x_train.shape[1]} (with {len(skewed)} skewed columns log1p transformed)")

    # Normal-only training mask
    normal_train = x_train[y_train == 0]

    # Evaluate Tuned One-Class Model (IF-2048 + log1p) across 10 random seeds
    print(f"\nEvaluating Tuned One-Class Isolation Forest (max_samples=2048) over {len(SEEDS)} seeds...")
    roc_aucs, pr_aucs, precisions = [], [], []
    first_scores = None

    for i, seed in enumerate(SEEDS):
        clf = IsolationForest(
            n_estimators=100,
            max_samples=min(2048, len(normal_train)),
            contamination="auto",
            random_state=seed
        )
        clf.fit(normal_train)
        score = -clf.decision_function(x_test)
        if i == 0:
            first_scores = score

        roc = roc_auc_score(y_test, score)
        pr = average_precision_score(y_test, score)
        top_k = y_test[np.argsort(-score)[: int(len(y_test) * BUDGET)]].mean()

        roc_aucs.append(roc)
        pr_aucs.append(pr)
        precisions.append(top_k)

    print("\n" + "-" * 65)
    print("BENCHMARK VERIFICATION RESULTS (FULL TEST SPLIT)")
    print("-" * 65)
    print(f"Test ROC-AUC:            {np.mean(roc_aucs):.3f} +/- {np.std(roc_aucs):.3f}")
    print(f"Test PR-AUC:             {np.mean(pr_aucs):.3f} +/- {np.std(pr_aucs):.3f}")
    print(f"Precision in Top {BUDGET:.0%}:     {np.mean(precisions):.3f} +/- {np.std(precisions):.3f}")

    # Per-family AUC breakdown
    fam_table = evaluate_family_auc(families, y_test, first_scores)
    print("\nPer-Attack Family ROC-AUC against Normal Traffic (Seed 0):")
    print(fam_table.round(3).to_string())
    print("-" * 65)
    print(f"Completed in {time.time() - t0:.1f} s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-dir", default=str(DEFAULT_RAW_DIR))
    args = parser.parse_args()
    run_benchmark(Path(args.raw_dir))
