"""
preprocess.py
Member 1: Data & Preprocessing Module (Review 3 Finalized)
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Responsibility:
    - Ingest UNSW-NB15 network flow records
    - Train-only preprocessing calibration and state isolation
    - Handle missing values and log1p skewness transforms
    - Encode categorical features and scale numeric features
    - Enforce alert_id traceability from raw 'id'
    - Retain metadata columns (alert_id, event_type, label) without leakage
"""

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Union, Dict, Any, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import OrdinalEncoder, StandardScaler

THIS_FILE = Path(__file__).resolve()
PROJECT_ROOT = THIS_FILE.parents[2]

DEFAULT_RAW_DIR = PROJECT_ROOT / "data" / "raw"
DEFAULT_RAW_PATH = DEFAULT_RAW_DIR / "UNSW_NB15_training-set.csv"
DEFAULT_PROCESSED_DIR = PROJECT_ROOT / "data" / "processed"
DEFAULT_SAMPLE_DIR = PROJECT_ROOT / "data" / "samples"
DEFAULT_SAMPLE_PATH = DEFAULT_SAMPLE_DIR / "sample_unsw.csv"
DEFAULT_STATE_PATH = DEFAULT_PROCESSED_DIR / "preprocessor_state.joblib"

METADATA_COLUMNS = ["id", "attack_cat", "label"]
COLUMNS_TO_DROP = []


def _is_text_type(series: pd.Series) -> bool:
    """Check if series has string or object dtype."""
    return pd.api.types.is_object_dtype(series) or pd.api.types.is_string_dtype(series)


def fit_and_persist_preprocessor(
    train_df: pd.DataFrame,
    state_path: Optional[Union[str, Path]] = None
) -> Dict[str, Any]:
    """
    Learn imputation medians, skewed column selections, categorical encodings,
    and StandardScaler strictly on training records. Persists the state to disk.
    """
    target_path = Path(state_path) if state_path else DEFAULT_STATE_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)

    feature_cols = [c for c in train_df.columns if c not in METADATA_COLUMNS and c not in COLUMNS_TO_DROP]
    cat_cols = [c for c in feature_cols if _is_text_type(train_df[c])]
    num_cols = [c for c in feature_cols if c not in cat_cols]

    # 1. Medians for numeric columns
    medians = train_df[num_cols].median().to_dict()

    # 2. Skewed column identification (log1p candidate: non-negative and skew > 2)
    skewed_cols = []
    for c in num_cols:
        series = train_df[c].fillna(medians.get(c, 0.0))
        if series.min() >= 0 and series.skew() > 2:
            skewed_cols.append(c)

    # 3. Categorical encoder (OrdinalEncoder)
    cat_encoder = None
    if cat_cols:
        cat_encoder = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)
        cat_cleaned = train_df[cat_cols].fillna("unknown").astype(str)
        cat_encoder.fit(cat_cleaned)

    # 4. Prepare training features to fit StandardScaler
    feat_df = train_df[feature_cols].copy()
    for c in num_cols:
        feat_df[c] = feat_df[c].fillna(medians.get(c, 0.0))
    for c in skewed_cols:
        feat_df[c] = np.log1p(feat_df[c].clip(lower=0))
    if cat_cols and cat_encoder is not None:
        cat_cleaned = feat_df[cat_cols].fillna("unknown").astype(str)
        feat_df[cat_cols] = cat_encoder.transform(cat_cleaned)

    scaler = StandardScaler().fit(feat_df)

    state = {
        "feature_cols": feature_cols,
        "num_cols": num_cols,
        "cat_cols": cat_cols,
        "skewed_cols": skewed_cols,
        "medians": medians,
        "cat_encoder": cat_encoder,
        "encoders": cat_encoder,
        "scaler": scaler,
    }

    joblib.dump(state, target_path)
    return state


def load_preprocessor_state(state_path: Optional[Union[str, Path]] = None) -> Optional[Dict[str, Any]]:
    """Load persisted preprocessor state if available."""
    target_path = Path(state_path) if state_path else DEFAULT_STATE_PATH
    if target_path.exists():
        try:
            return joblib.load(target_path)
        except Exception:
            return None
    return None


def load_and_preprocess_data(
    raw_path: Optional[Union[str, Path]] = None,
    output_path: Optional[Union[str, Path]] = None,
    stats_path: Optional[Union[str, Path]] = None,
    fit: Optional[bool] = None,
    state_path: Optional[Union[str, Path]] = None,
    preprocessor_state: Optional[Dict[str, Any]] = None,
) -> pd.DataFrame:
    """
    Load a raw UNSW-NB15 CSV file and return a cleaned, standardized DataFrame.

    Strict Leakage Handling:
        - If fit=True: Fits state strictly on this data and saves to state_path.
        - If fit=False: Requires pre-existing state; raises FileNotFoundError if missing.
        - If fit=None: Automatically fits if processing training data or running isolated sample tests.
    """
    if raw_path is None:
        if DEFAULT_RAW_PATH.exists():
            target_path = DEFAULT_RAW_PATH
        elif DEFAULT_SAMPLE_PATH.exists():
            target_path = DEFAULT_SAMPLE_PATH
        else:
            target_path = DEFAULT_SAMPLE_PATH
    else:
        target_path = Path(raw_path)

    if not target_path.exists():
        raise FileNotFoundError(
            f"Raw data file not found at: {target_path}\n"
            f"(Resolved from project root: {PROJECT_ROOT})"
        )

    stats = {
        "source_file": str(target_path.name),
        "processed_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    df = pd.read_csv(target_path)
    stats["raw_row_count"] = len(df)
    stats["raw_column_count"] = len(df.columns)

    # Enforce strict traceability: raw 'id' must be present
    if "id" not in df.columns and "alert_id" not in df.columns:
        raise ValueError(
            f"Required record identifier 'id' missing from dataset '{target_path.name}'. "
            "Cannot guarantee alert_id traceability without raw identifier."
        )

    pre_dedup_count = len(df)
    df = df.drop_duplicates().reset_index(drop=True)
    stats["duplicate_rows_removed"] = pre_dedup_count - len(df)

    df = df.drop(columns=[c for c in COLUMNS_TO_DROP if c in df.columns], errors="ignore")

    # Determine state to use
    target_state_path = Path(state_path) if state_path else DEFAULT_STATE_PATH
    is_training_file = "training-set" in target_path.name.lower()

    if preprocessor_state is not None:
        state = preprocessor_state
    elif fit is True:
        state = fit_and_persist_preprocessor(df, state_path=target_state_path)
    elif fit is False:
        state = load_preprocessor_state(state_path=target_state_path)
        if state is None:
            raise FileNotFoundError(
                f"No preprocessor state found at {target_state_path}. "
                "Cannot preprocess evaluation/test data with fit=False without prior training calibration. "
                "Run preprocessing on the training dataset with fit=True first to guarantee zero leakage."
            )
    else:
        # fit is None: auto-detect
        if is_training_file or not target_state_path.exists():
            state = fit_and_persist_preprocessor(df, state_path=target_state_path)
        else:
            state = load_preprocessor_state(state_path=target_state_path)

    feature_cols = [c for c in state["feature_cols"] if c in df.columns]
    num_cols = [c for c in state["num_cols"] if c in df.columns]
    cat_cols = [c for c in state["cat_cols"] if c in df.columns]
    skewed_cols = [c for c in state["skewed_cols"] if c in df.columns]

    features_df = df[feature_cols].copy()

    # Track missing values filled per column
    missing_filled = {}
    for c in num_cols:
        n_miss = int(features_df[c].isnull().sum())
        if n_miss > 0:
            missing_filled[c] = n_miss
        features_df[c] = features_df[c].fillna(state["medians"].get(c, 0.0))

    for c in cat_cols:
        n_miss = int(features_df[c].isnull().sum())
        if n_miss > 0:
            missing_filled[c] = n_miss
        features_df[c] = features_df[c].fillna("unknown").astype(str)

    stats["missing_values_filled_by_column"] = missing_filled
    stats["total_missing_values_filled"] = sum(missing_filled.values())

    # Apply log1p on skewed features
    for c in skewed_cols:
        features_df[c] = np.log1p(features_df[c].clip(lower=0))

    # Encode categoricals using fitted OrdinalEncoder
    cat_enc = state.get("cat_encoder") or state.get("encoders")
    if cat_cols and cat_enc is not None:
        cat_cleaned = features_df[cat_cols].fillna("unknown").astype(str)
        features_df[cat_cols] = cat_enc.transform(cat_cleaned)

    # Scale features using fitted StandardScaler
    features_scaled = state["scaler"].transform(features_df)
    features_df = pd.DataFrame(features_scaled, columns=feature_cols, index=df.index)

    # Metadata columns
    metadata_present = [c for c in METADATA_COLUMNS if c in df.columns]
    metadata_df = df[metadata_present].copy()

    processed_df = pd.concat([metadata_df, features_df], axis=1)

    rename_map = {}
    if "id" in processed_df.columns:
        rename_map["id"] = "alert_id"
    if "attack_cat" in processed_df.columns:
        rename_map["attack_cat"] = "event_type"

    processed_df = processed_df.rename(columns=rename_map)
    stats["alert_id_source"] = "preserved from raw 'id' (traceable)"
    stats["final_row_count"] = len(processed_df)
    stats["final_column_count"] = len(processed_df.columns)

    if output_path:
        out_p = Path(output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        processed_df.to_csv(out_p, index=False)
        stats["output_file"] = str(out_p.name)

    if stats_path:
        s_p = Path(stats_path)
        s_p.parent.mkdir(parents=True, exist_ok=True)
        with open(s_p, "w", encoding="utf-8") as f:
            json.dump(stats, f, indent=2)

    return processed_df


def fit_and_preprocess(
    raw_path: Union[str, Path],
    output_path: Optional[Union[str, Path]] = None,
    stats_path: Optional[Union[str, Path]] = None,
    state_path: Optional[Union[str, Path]] = None
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """
    Fit preprocessor on the provided dataset and return (processed_df, state).
    """
    raw_p = Path(raw_path)
    df = pd.read_csv(raw_p)
    target_state_path = Path(state_path) if state_path else DEFAULT_STATE_PATH
    state = fit_and_persist_preprocessor(df, state_path=target_state_path)
    processed_df = load_and_preprocess_data(
        raw_path=raw_p,
        output_path=output_path,
        stats_path=stats_path,
        fit=False,
        state_path=target_state_path,
    )
    # Ensure state exposes both keys for backward-compatibility
    state_ret = dict(state)
    state_ret["encoders"] = state.get("cat_encoder")
    state_ret["scaler"] = state.get("scaler")
    return processed_df, state_ret


def main():
    parser = argparse.ArgumentParser(
        description="Preprocess UNSW-NB15 dataset for SOC-CoPilot pipeline."
    )
    parser.add_argument(
        "--raw-dir", type=str, default=str(DEFAULT_RAW_DIR),
        help="Directory containing raw UNSW-NB15 CSV files."
    )
    parser.add_argument(
        "--processed-dir", type=str, default=str(DEFAULT_PROCESSED_DIR),
        help="Directory to save processed CSV files."
    )
    parser.add_argument(
        "--use-sample", action="store_true",
        help="Use the small reproducible sample dataset instead of full raw files."
    )
    args = parser.parse_args()

    raw_dir = Path(args.raw_dir)
    processed_dir = Path(args.processed_dir)

    if args.use_sample or not (raw_dir / "UNSW_NB15_training-set.csv").exists():
        sample_path = DEFAULT_SAMPLE_PATH
        df = load_and_preprocess_data(
            raw_path=str(sample_path),
            output_path=str(processed_dir / "sample_processed.csv"),
            stats_path=str(processed_dir / "sample_preprocessing_stats.json"),
        )
        print(f"Processed sample shape: {df.shape}")
        return

    train_df, state = fit_and_preprocess(
        raw_path=str(raw_dir / "UNSW_NB15_training-set.csv"),
        output_path=str(processed_dir / "train_processed.csv"),
        stats_path=str(processed_dir / "train_preprocessing_stats.json"),
    )
    print(f"Processed training shape: {train_df.shape}")

    test_file = raw_dir / "UNSW_NB15_testing-set.csv"
    if test_file.exists():
        test_df = load_and_preprocess_data(
            raw_path=str(test_file),
            output_path=str(processed_dir / "test_processed.csv"),
            stats_path=str(processed_dir / "test_preprocessing_stats.json"),
            fit=False,
            state_path=DEFAULT_STATE_PATH,
        )
        print(f"Processed testing shape: {test_df.shape}")


if __name__ == "__main__":
    main()
