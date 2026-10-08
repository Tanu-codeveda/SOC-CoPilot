"""
queue_simulation.py -- does capacity-aware deferral actually help analysts? A discrete-time queue simulation.

Why this exists: in final_evaluation.py the capacity-aware policy under pressure escalates exactly the HIGH and
CRITICAL alerts, which is identical to a risk-only system whose threshold is raised to the HIGH cut point. A static
count of escalations cannot show whether adaptive deferral helps, because deferred alerts are not dropped: they wait.
This script measures waiting time and eventual coverage in a queue with limited analyst capacity.

Risk comes from the validated detector (Isolation Forest, max_samples=2048, log1p, normal-only fit, risk =
percentile among held-out normal baseline alerts). Labels are used only to score results.

Methods (same arrival stream for all three in every replication):
  Baseline FIFO      escalate every MEDIUM/HIGH/CRITICAL alert on arrival; analysts work first-come-first-served
  Baseline priority  same escalations, but analysts always take the highest-risk waiting alert
  Proposed           HIGH/CRITICAL always escalated (risk priority); MEDIUM escalated only while backlog pressure
                     < THRESH, otherwise deferred; deferred alerts are worked when no escalated alert is waiting,
                     and are promoted after MAX_DEFER steps; LOW alerts are resolved automatically in all methods

Modelling assumptions (choices, not measurements; state them in the paper): S, WINDOW, THRESH, MAX_DEFER, TIMELY,
LOADS, and the Poisson arrival process below.

Standalone: imports nothing from src/, writes no files.
Run from the project folder with the venv active:   python queue_simulation.py
"""
import argparse
import heapq
import warnings
from collections import deque
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import OrdinalEncoder, StandardScaler

warnings.filterwarnings("ignore")
META = ["id", "attack_cat", "label"]
SEED = 42
BANDS = (90.0, 97.0, 99.5)          # MEDIUM / HIGH / CRITICAL cut points on the 0-100 percentile risk

S = 4               # alerts the analysts can investigate per time step
T = 500             # time steps per run
BURN = 50           # alerts arriving in the first/last BURN steps are not scored
WINDOW = 10         # an escalation backlog of WINDOW*S alerts means pressure 1.0
THRESH = 0.5        # MEDIUM alerts are deferred when pressure >= THRESH (same value as the repo policy)
MAX_DEFER = 50      # deferred alerts older than this are promoted to the escalation queue
TIMELY = 10         # an investigation within TIMELY steps of arrival counts as timely
LOADS = (0.7, 1.0, 1.5)   # baseline escalation arrivals per step divided by analyst capacity S
REPS = 8
METHODS = ("Baseline FIFO", "Baseline priority", "Proposed")
MEDPLUS = ["MEDIUM", "HIGH", "CRITICAL"]
HIGHS = ["HIGH", "CRITICAL"]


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


def build_pool(raw):
    """Risk percentile, risk level and label for every record of the test file."""
    train = pd.read_csv(raw / "UNSW_NB15_training-set.csv")
    test = pd.read_csv(raw / "UNSW_NB15_testing-set.csv")
    fit_df, cal_df = train_test_split(train, test_size=0.20, stratify=train["label"], random_state=SEED)
    x_fit, (x_cal, x_te) = prepare(fit_df, [cal_df, test])
    y_fit, y_cal, y_te = (d["label"].to_numpy() for d in (fit_df, cal_df, test))
    model = IsolationForest(n_estimators=100, contamination="auto", random_state=SEED,
                            max_samples=min(2048, int((y_fit == 0).sum())))
    model.fit(x_fit[y_fit == 0])
    base = np.sort(-model.decision_function(x_cal[y_cal == 0]))
    risk = 100.0 * np.searchsorted(base, -model.decision_function(x_te), side="right") / len(base)
    lv = np.full(len(risk), "LOW", dtype=object)
    lv[risk >= BANDS[0]] = "MEDIUM"
    lv[risk >= BANDS[1]] = "HIGH"
    lv[risk >= BANDS[2]] = "CRITICAL"
    return risk, lv, y_te


def make_stream(rng, lam, p, att_idx, nor_idx):
    """Per time step, the pool indices of the alerts that arrive (Poisson counts, attack share p)."""
    stream = []
    for n in rng.poisson(lam, T):
        is_att = rng.random(n) < p
        stream.append(np.where(is_att, rng.choice(att_idx, n), rng.choice(nor_idx, n)))
    return stream


def simulate(method, stream, risk, lv, y):
    heap, fifo, deferred = [], deque(), deque()
    arr_t, pidx, wait = [], [], []

    def push(a):
        heapq.heappush(heap, (-risk[pidx[a]], arr_t[a], a))

    for t, arrivals in enumerate(stream):
        for i in arrivals:
            a = len(arr_t)
            arr_t.append(t)
            pidx.append(i)
            wait.append(-1)
            level = lv[i]
            if level == "LOW":
                continue                       # resolved automatically, never investigated
            if method == "Baseline FIFO":
                fifo.append(a)
            elif method == "Baseline priority" or level in HIGHS:
                push(a)
            elif min(len(heap) / (WINDOW * S), 1.0) < THRESH:
                push(a)                        # MEDIUM with spare capacity
            else:
                deferred.append(a)             # MEDIUM under pressure
        while deferred and t - arr_t[deferred[0]] >= MAX_DEFER:
            push(deferred.popleft())           # aged deferred alert re-enters the escalation queue
        for _ in range(S):
            if fifo:
                a = fifo.popleft()
            elif heap:
                a = heapq.heappop(heap)[2]
            elif deferred:
                a = deferred.popleft()
            else:
                break
            wait[a] = t - arr_t[a]

    arr, idx, w = np.array(arr_t), np.array(pidx), np.array(wait)
    scored = (arr >= BURN) & (arr < len(stream) - BURN)
    att = scored & (y[idx] == 1)
    done = w >= 0
    waited = np.where(done, w, len(stream) - arr)       # unfinished alerts: wait so far (a lower bound)
    high = att & np.isin(lv[idx], HIGHS)
    return dict(attacks_timely=(att & done & (w <= TIMELY)).sum() / att.sum(),
                attacks_investigated=(att & done).sum() / att.sum(),
                highrisk_wait_median=np.median(waited[high]) if high.any() else np.nan,
                highrisk_wait_p95=np.percentile(waited[high], 95) if high.any() else np.nan,
                escalation_backlog=len(heap) + len(fifo),
                deferred_pool=len(deferred))


def pm(s):
    return f"{np.nanmean(s):.2f} +/- {np.nanstd(s):.2f}"


def main():
    default_raw = Path(__file__).resolve().parent / "data" / "raw"
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw-dir", default=str(default_raw))
    risk, lv, y = build_pool(Path(ap.parse_args().raw_dir))
    att_idx, nor_idx = np.where(y == 1)[0], np.where(y == 0)[0]
    print(f"pool: {len(y)} test alerts, attack rate {y.mean():.3f}; risk levels from percentile bands {BANDS}")
    print(f"assumptions: S={S} investigations/step, T={T}, pressure window={WINDOW}, defer threshold={THRESH}, "
          f"max defer={MAX_DEFER} steps, timely={TIMELY} steps, {REPS} replications")
    print("load = baseline escalation arrivals per step / analyst capacity (>1 means overloaded)\n")

    frac_att = np.isin(lv[att_idx], MEDPLUS).mean()
    frac_nor = np.isin(lv[nor_idx], MEDPLUS).mean()
    for p in (0.10, float(y.mean())):
        e = p * frac_att + (1 - p) * frac_nor
        rows = []
        for load in LOADS:
            lam = load * S / e
            for rep in range(REPS):
                stream = make_stream(np.random.default_rng(1000 * rep + 7), lam, p, att_idx, nor_idx)
                for m in METHODS:
                    rows.append(dict(load=load, method=m, **simulate(m, stream, risk, lv, y)))
        agg = pd.DataFrame(rows).groupby(["load", "method"], sort=False).agg(
            attacks_timely=("attacks_timely", pm),
            attacks_investigated=("attacks_investigated", pm),
            highrisk_wait_median=("highrisk_wait_median", pm),
            highrisk_wait_p95=("highrisk_wait_p95", pm),
            escalation_backlog=("escalation_backlog", pm),
            deferred_pool=("deferred_pool", pm))
        print(f"=== attack share among arriving alerts = {p:.3f} (alerts per step at load 1.0: {S / e:.1f}) ===")
        print(agg.to_string())
        print()


if __name__ == "__main__":
    main()
