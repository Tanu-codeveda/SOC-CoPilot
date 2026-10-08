"""
detector_tuning.py -- try to improve the one-class detector WITHOUT touching the test file
until a candidate has been selected.

All candidates are fit on NORMAL training records only (label == 0), then score every record;
labels are never used at scoring time.

Candidates
  IF-default      Isolation Forest, default max_samples (256 per tree)
  IF-2048         Isolation Forest, max_samples=2048
  IF-default+log  same as IF-default, log1p applied to skewed non-negative columns first
  IF-2048+log     same as IF-2048, with the log transform
  PCA             PCA (95% variance) reconstruction error on standardized features
  PCA+log         same, with the log transform

Stage 1 (selection): 70/30 stratified split of the training file. Preprocessing and models are
  fit on the 70% part and compared by validation ROC-AUC. The test file is not used.
Stage 2 (report): refit the baseline (IF-default) and the selected candidate on the full
  training file, score the test file once (10 seeds for Isolation Forest).

Standalone: imports nothing from src/, writes no files.
Run from the project folder with the venv active:   python detector_tuning.py
"""
import argparse
import time
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import OrdinalEncoder, StandardScaler

warnings.filterwarnings("ignore")
META = ["id", "attack_cat", "label"]
TUNE_SEEDS = [0, 1, 2]
FINAL_SEEDS = list(range(10))
BUDGET = 0.10

CANDIDATES = {
    "IF-default":     dict(kind="if", log=False, max_samples=256),
    "IF-2048":        dict(kind="if", log=False, max_samples=2048),
    "IF-default+log": dict(kind="if", log=True,  max_samples=256),
    "IF-2048+log":    dict(kind="if", log=True,  max_samples=2048),
    "PCA":            dict(kind="pca", log=False),
    "PCA+log":        dict(kind="pca", log=True),
}


def prepare(fit_df, other_df, log):
    """Fit every preprocessing step on fit_df only; optionally log1p skewed columns."""
    feats = [c for c in fit_df.columns if c not in META]
    cat = [c for c in feats if not pd.api.types.is_numeric_dtype(fit_df[c])]
    num = [c for c in feats if c not in cat]
    a, b = fit_df[feats].copy(), other_df[feats].copy()
    med = fit_df[num].median()
    a[num], b[num] = a[num].fillna(med), b[num].fillna(med)
    if log:
        skewed = [c for c in num if a[c].min() >= 0 and a[c].skew() > 2]
        a[skewed] = np.log1p(a[skewed])
        b[skewed] = np.log1p(b[skewed].clip(lower=0))
    for c in cat:
        a[c] = a[c].fillna("unknown").astype(str)
        b[c] = b[c].fillna("unknown").astype(str)
    if cat:
        enc = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)
        a[cat], b[cat] = enc.fit_transform(a[cat]), enc.transform(b[cat])
    sc = StandardScaler().fit(a)
    return sc.transform(a), sc.transform(b)


def score(cfg, x_fit_normal, x_eval, seed):
    """Higher = more anomalous."""
    if cfg["kind"] == "if":
        m = IsolationForest(n_estimators=100, contamination="auto", random_state=seed,
                            max_samples=min(cfg["max_samples"], len(x_fit_normal)))
        return -m.fit(x_fit_normal).decision_function(x_eval)
    p = PCA(n_components=0.95, svd_solver="full").fit(x_fit_normal)
    rec = p.inverse_transform(p.transform(x_eval))
    return ((x_eval - rec) ** 2).sum(axis=1)


def seeds_for(cfg, seeds):
    return seeds if cfg["kind"] == "if" else [0]


def family_auc(fam, y, s):
    normal = fam == "Normal"
    return pd.Series({f: roc_auc_score(y[normal | (fam == f)], s[normal | (fam == f)])
                      for f in sorted(set(fam) - {"Normal"})})


def ms(v):
    return f"{np.mean(v):.3f} +/- {np.std(v):.3f}"


def main():
    default_raw = Path(__file__).resolve().parent / "data" / "raw"
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw-dir", default=str(default_raw))
    raw = Path(ap.parse_args().raw_dir)
    t0 = time.time()
    train = pd.read_csv(raw / "UNSW_NB15_training-set.csv")
    test = pd.read_csv(raw / "UNSW_NB15_testing-set.csv")

    # ---- Stage 1: selection on a validation split of the training file -----------------
    fit_df, val_df = train_test_split(train, test_size=0.30, stratify=train["label"],
                                      random_state=42)
    yf, yv = fit_df["label"].to_numpy(), val_df["label"].to_numpy()
    prepped = {lg: prepare(fit_df, val_df, lg) for lg in (False, True)}
    print(f"Stage 1: fit {len(fit_df)} ({int((yf == 0).sum())} normal) / "
          f"validation {len(val_df)} records (test file not used)")
    val = {}
    for name, cfg in CANDIDATES.items():
        xf, xv = prepped[cfg["log"]]
        aucs = [roc_auc_score(yv, score(cfg, xf[yf == 0], xv, s))
                for s in seeds_for(cfg, TUNE_SEEDS)]
        val[name] = float(np.mean(aucs))
        print(f"  {name:<15} validation ROC-AUC {val[name]:.3f}")
    chosen = max(val, key=val.get)
    print(f"  selected on validation: {chosen}")

    # ---- Stage 2: report on the test file ------------------------------------------------
    ytr, yte = train["label"].to_numpy(), test["label"].to_numpy()
    fam = test["attack_cat"].astype(str).to_numpy()
    print(f"\nStage 2: refit on all {len(train)} training records ({int((ytr == 0).sum())} normal), "
          f"score {len(test)} test records (attack rate {yte.mean():.3f})")
    full = {lg: prepare(train, test, lg) for lg in (False, True)}
    first_scores = {}
    for name in dict.fromkeys(["IF-default", chosen]):
        cfg = CANDIDATES[name]
        xtr, xte = full[cfg["log"]]
        rows = []
        for i, s in enumerate(seeds_for(cfg, FINAL_SEEDS)):
            sc = score(cfg, xtr[ytr == 0], xte, s)
            if i == 0:
                first_scores[name] = sc
            top = yte[np.argsort(-sc)[: int(len(yte) * BUDGET)]]
            rows.append((roc_auc_score(yte, sc), average_precision_score(yte, sc), top.mean()))
        r = np.array(rows)
        tag = {"IF-default": " (baseline: variant B from before)"}.get(name, "")
        if name == chosen:
            tag += "  <- selected"
        print(f"  {name:<15} test ROC-AUC {ms(r[:, 0])} | PR-AUC {ms(r[:, 1])} | "
              f"precision in top {BUDGET:.0%} {ms(r[:, 2])}{tag}")

    table = pd.DataFrame({n: family_auc(fam, yte, s) for n, s in first_scores.items()})
    print("\nAUC of each attack family against Normal traffic (first seed; 0.5 = no separation):")
    print(table.round(3).to_string())
    print(f"\nDone in {time.time() - t0:.0f} s")


if __name__ == "__main__":
    main()
