"""
final_evaluation.py -- honest end-to-end evaluation of capacity-aware triage on the FULL UNSW-NB15 data.

How it differs from src/pipeline.py (and why):
  1. Detector: Isolation Forest (max_samples=2048) fit on NORMAL training records only, with log1p on skewed
     columns and train-only preprocessing (the setup selected on a validation split by detector_tuning.py).
     The repo fits the forest on the same 60 events it then scores.
  2. Risk score: percentile (0-100) of an alert's anomaly score among held-out NORMAL baseline alerts.
     The repo min-max normalises inside each batch, so an alert's risk depends on the other alerts in the queue.
  3. No ground-truth leakage: the repo derives severity from event_type, which is the attack category.
     Here risk uses the anomaly score only; severity and asset criticality are not used.
  4. Evaluation: many random queues drawn from the 175,341-record test file instead of one 60-alert sample.

The triage policy and the three SOC scenarios replicate src/triage/triage_engine.py and the repo's scenario
values, so only the risk input changes. Ground-truth labels are used ONLY to score the results.

Standalone: imports nothing from src/, writes no files.
Run from the project folder with the venv active:   python final_evaluation.py
"""
import argparse
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import OrdinalEncoder, StandardScaler

warnings.filterwarnings("ignore")
META = ["id", "attack_cat", "label"]
SEED = 42
QUEUE_SIZE = 200          # alerts per simulated queue
N_QUEUES = 200            # random queues per band setting

# Risk-level cut points on the 0-100 percentile risk: (MEDIUM from, HIGH from, CRITICAL from).
# Placeholders for a sensitivity check, not tuned values.
BAND_SETS = {"bands 90/97/99.5": (90.0, 97.0, 99.5),
             "bands 80/95/99":   (80.0, 95.0, 99.0),
             "bands 95/99/99.9": (95.0, 99.0, 99.9)}

# Repo scenarios: (queue_size, available_analysts, current_workload, investigation_capacity)
SCENARIOS = {"NORMAL": (10, 5, 0.25, 50), "BUSY": (45, 3, 0.65, 50), "OVERLOADED": (95, 1, 0.92, 50)}


def prepare(fit_df, others):
    """Fit imputation, log1p column choice, category codes and scaling on fit_df only."""
    feats = [c for c in fit_df.columns if c not in META]
    cat = [c for c in feats if not pd.api.types.is_numeric_dtype(fit_df[c])]
    num = [c for c in feats if c not in cat]
    a, bs = fit_df[feats].copy(), [o[feats].copy() for o in others]
    med = fit_df[num].median()
    a[num] = a[num].fillna(med)
    for b in bs:
        b[num] = b[num].fillna(med)
    skewed = [c for c in num if a[c].min() >= 0 and a[c].skew() > 2]
    a[skewed] = np.log1p(a[skewed])
    for b in bs:
        b[skewed] = np.log1p(b[skewed].clip(lower=0))
    for c in cat:
        a[c] = a[c].fillna("unknown").astype(str)
        for b in bs:
            b[c] = b[c].fillna("unknown").astype(str)
    if cat:
        enc = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)
        a[cat] = enc.fit_transform(a[cat])
        for b in bs:
            b[cat] = enc.transform(b[cat])
    sc = StandardScaler().fit(a)
    return sc.transform(a), [sc.transform(b) for b in bs]


def levels_from(risk, bands):
    m, h, c = bands
    lv = np.full(len(risk), "LOW", dtype=object)
    lv[risk >= m] = "MEDIUM"
    lv[risk >= h] = "HIGH"
    lv[risk >= c] = "CRITICAL"
    return lv


def pressure_of(queue, analysts, workload, capacity):
    if analysts == 0:
        return 1.0
    return float(min(max(min(queue / capacity, 1.0), workload), 1.0))


def baseline_actions(levels):
    act = np.full(len(levels), "RESOLVE", dtype=object)
    act[np.isin(levels, ["MEDIUM", "HIGH", "CRITICAL"])] = "ESCALATE"
    return act


def proposed_actions(levels, pressure):
    act = np.full(len(levels), "RESOLVE", dtype=object)
    act[np.isin(levels, ["HIGH", "CRITICAL"])] = "ESCALATE"
    act[levels == "MEDIUM"] = "DEFER" if pressure >= 0.5 else "ESCALATE"
    return act


def queue_metrics(act, y):
    esc = act == "ESCALATE"
    tp = int((esc & (y == 1)).sum())
    return dict(escalated_share=esc.mean(),
                attack_recall=tp / max(int((y == 1).sum()), 1),
                precision=tp / max(int(esc.sum()), 1))


def pm(s):
    return f"{s.mean():.3f} +/- {s.std():.3f}"


def main():
    default_raw = Path(__file__).resolve().parent / "data" / "raw"
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw-dir", default=str(default_raw))
    raw = Path(ap.parse_args().raw_dir)

    train = pd.read_csv(raw / "UNSW_NB15_training-set.csv")
    test = pd.read_csv(raw / "UNSW_NB15_testing-set.csv")
    fit_df, cal_df = train_test_split(train, test_size=0.20, stratify=train["label"], random_state=SEED)
    x_fit, (x_cal, x_te) = prepare(fit_df, [cal_df, test])
    y_fit, y_cal, y_te = (d["label"].to_numpy() for d in (fit_df, cal_df, test))

    model = IsolationForest(n_estimators=100, contamination="auto", random_state=SEED,
                            max_samples=min(2048, int((y_fit == 0).sum())))
    model.fit(x_fit[y_fit == 0])
    baseline_scores = np.sort(-model.decision_function(x_cal[y_cal == 0]))   # held-out normal baseline
    test_scores = -model.decision_function(x_te)
    risk = 100.0 * np.searchsorted(baseline_scores, test_scores, side="right") / len(baseline_scores)

    print(f"detector fit on {int((y_fit == 0).sum())} normal records; baseline calibrated on "
          f"{len(baseline_scores)} held-out normal records")
    print(f"test records {len(test)} (attack rate {y_te.mean():.3f}); detector ROC-AUC on test = "
          f"{roc_auc_score(y_te, test_scores):.3f}")
    print(f"labels are used only to score results; risk comes from the anomaly score alone\n")

    rng = np.random.default_rng(0)
    queues = [rng.choice(len(test), QUEUE_SIZE, replace=False) for _ in range(N_QUEUES)]
    print(f"{N_QUEUES} random queues of {QUEUE_SIZE} alerts from the test file\n")

    for band_name, bands in BAND_SETS.items():
        levels = levels_from(risk, bands)
        share = pd.Series(levels).value_counts(normalize=True).reindex(
            ["LOW", "MEDIUM", "HIGH", "CRITICAL"]).fillna(0)
        hi = np.isin(levels, ["HIGH", "CRITICAL"])
        print(f"=== {band_name} | level shares of test records: "
              + ", ".join(f"{k} {v:.1%}" for k, v in share.items())
              + f" | attack rate among HIGH+CRITICAL: {y_te[hi].mean():.3f}")
        rows = []
        for q in queues:
            lv, y = levels[q], y_te[q]
            rows.append(dict(method="Baseline (risk-only)", scenario="ALL",
                             **queue_metrics(baseline_actions(lv), y)))
            for name, (qs, an, wl, cap) in SCENARIOS.items():
                p = pressure_of(qs, an, wl, cap)
                rows.append(dict(method="Proposed (capacity-aware)", scenario=name,
                                 **queue_metrics(proposed_actions(lv, p), y)))
        df = pd.DataFrame(rows)
        out = df.groupby(["method", "scenario"], sort=False).agg(
            escalated_share=("escalated_share", pm),
            attack_recall=("attack_recall", pm),
            precision=("precision", pm))
        print(out.to_string())
        print()


if __name__ == "__main__":
    main()
