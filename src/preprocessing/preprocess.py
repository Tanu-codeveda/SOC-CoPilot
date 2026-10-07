"""
preprocess.py
Member 1: Dataset + Preprocessing Module
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Responsibility:
    - Load UNSW-NB15 dataset (or sample dataset for testing/demo)
    - Data cleaning (deduplication, missing-value imputation)
    - Categorical feature encoding (proto, service, state, etc.)
    - Numeric feature scaling (StandardScaler)
    - Ensure alert_id traceability directly from raw 'id'
    - Support train/test fit/transform isolation to prevent data leakage
    - Log preprocessing statistics for reproducibility documentation
    - Output standardized DataFrame for downstream consumption by Member 2

Review 3 Finalization:
    - Full project-root relative path resolution
    - Alert ID traceability guaranteed (fails explicitly if raw 'id' is missing)
    - Train/test preprocessing state preservation (fit on train, transform on test)
    - Preprocessing statistics JSON export
"""

import os
import json
import argparse
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, List, Dict, Any, Tuple
import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, StandardScaler

METADATA_COLUMNS = ["id", "attack_cat", "label"]
COLUMNS_TO_DROP: List[str] = []

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SAMPLE_PATH = PROJECT_ROOT / "data" / "samples" / "sample_unsw.csv"
DEFAULT_RAW_PATH = PROJECT_ROOT / "data" / "raw" / "UNSW_NB15_training-set.csv"
DEFAULT_RAW_DIR = PROJECT_ROOT / "data" / "raw"
DEFAULT_PROCESSED_DIR = PROJECT_ROOT / "data" / "processed"
DEFAULT_SAMPLE_DIR = PROJECT_ROOT / "data" / "samples"


def load_and_preprocess_data(
    raw_path: Optional[str] = None,
    output_path: Optional[str] = None,
    stats_path: Optional[str] = None,
    preprocessor_state: Optional[Dict[str, Any]] = None,
) -> pd.DataFrame:
    """
    Load UNSW-NB15 dataset and return a cleaned, standardized DataFrame.

    If raw_path is None, defaults to DEFAULT_RAW_PATH, falling back to
    DEFAULT_SAMPLE_PATH if full raw data is not present.
    If an explicit raw_path is specified but does not exist, FileNotFoundError is raised.

    If preprocessor_state is provided (from fit_and_preprocess), transforms using
    pre-fitted encoders and scaler to prevent data leakage between train and test.
    """
    if raw_path is not None:
        raw_path = Path(raw_path)
        if not raw_path.exists():
            raise FileNotFoundError(f"Raw data file not found at: {raw_path}")
        target_path = raw_path
    else:
        if DEFAULT_RAW_PATH.exists():
            target_path = DEFAULT_RAW_PATH
        elif DEFAULT_SAMPLE_PATH.exists():
            target_path = DEFAULT_SAMPLE_PATH
        else:
            raise FileNotFoundError(
                f"Neither default raw file ({DEFAULT_RAW_PATH}) nor sample file "
                f"({DEFAULT_SAMPLE_PATH}) were found."
            )

    stats = {
        "source_file": str(target_path.name),
        "processed_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    # 1. LOAD
    df = pd.read_csv(target_path)
    stats["raw_row_count"] = len(df)
    stats["raw_column_count"] = len(df.columns)

    # 2. CLEAN & DEDUPLICATE
    pre_dedup_count = len(df)
    df = df.drop_duplicates().reset_index(drop=True)
    stats["duplicate_rows_removed"] = pre_dedup_count - len(df)

    df = df.drop(columns=[c for c in COLUMNS_TO_DROP if c in df.columns])

    numeric_cols_all = df.select_dtypes(include=["number"]).columns.tolist()
    categorical_cols_all = df.select_dtypes(include=["object", "string"]).columns.tolist()

    missing_filled = {}
    for col in numeric_cols_all:
        n_missing = int(df[col].isnull().sum())
        if n_missing:
            median_val = df[col].median()
            df[col] = df[col].fillna(0.0 if pd.isna(median_val) else median_val)
            missing_filled[col] = n_missing

    for col in categorical_cols_all:
        n_missing = int(df[col].isnull().sum())
        if n_missing:
            df[col] = df[col].fillna("unknown")
            missing_filled[col] = n_missing

    stats["missing_values_filled_by_column"] = missing_filled
    stats["total_missing_values_filled"] = sum(missing_filled.values())

    # 3. SEPARATE METADATA FROM FEATURE COLUMNS
    # Check alert_id traceability: raw data MUST contain 'id' or existing 'alert_id'
    if "id" not in df.columns and "alert_id" not in df.columns:
        raise ValueError(
            "Required record identifier 'id' missing from dataset; "
            "cannot guarantee alert_id traceability."
        )

    metadata_present = [c for c in METADATA_COLUMNS if c in df.columns]
    feature_columns = [c for c in df.columns if c not in metadata_present]

    metadata_df = df[metadata_present].copy()
    features_df = df[feature_columns].copy()

    stats["metadata_columns"] = metadata_present
    stats["feature_column_count"] = len(feature_columns)

    # Identify categorical columns before encoding
    cat_feature_cols = features_df.select_dtypes(include=["object", "string"]).columns.tolist()
    num_feature_cols = [c for c in feature_columns if c not in cat_feature_cols]

    stats["encoded_categorical_columns"] = cat_feature_cols
    stats["scaled_numeric_columns_count"] = len(num_feature_cols)

    # 4. ENCODE CATEGORICAL FEATURES
    if preprocessor_state and "encoders" in preprocessor_state:
        encoders = preprocessor_state["encoders"]
        for col in cat_feature_cols:
            if col in encoders:
                le = encoders[col]
                known_classes = set(le.classes_)
                features_df[col] = features_df[col].astype(str).apply(
                    lambda v: v if v in known_classes else le.classes_[0]
                )
                features_df[col] = le.transform(features_df[col])
            else:
                le = LabelEncoder()
                features_df[col] = le.fit_transform(features_df[col].astype(str))
    else:
        for col in cat_feature_cols:
            le = LabelEncoder()
            features_df[col] = le.fit_transform(features_df[col].astype(str))

    # 5. SCALE NUMERICAL FEATURES
    if num_feature_cols:
        if preprocessor_state and "scaler" in preprocessor_state:
            scaler = preprocessor_state["scaler"]
            features_df[num_feature_cols] = scaler.transform(features_df[num_feature_cols])
        else:
            scaler = StandardScaler()
            features_df[num_feature_cols] = scaler.fit_transform(features_df[num_feature_cols])

    # 6. STANDARDIZE COLUMN NAMES TO SHARED DATA CONTRACT
    processed_df = pd.concat([metadata_df, features_df], axis=1)

    rename_map = {}
    if "id" in processed_df.columns:
        rename_map["id"] = "alert_id"
        stats["alert_id_source"] = "preserved from raw 'id' column (traceable)"
    elif "alert_id" in processed_df.columns:
        stats["alert_id_source"] = "preserved existing 'alert_id' column"

    if "attack_cat" in processed_df.columns:
        rename_map["attack_cat"] = "event_type"

    processed_df = processed_df.rename(columns=rename_map)

    if "event_type" not in processed_df.columns:
        processed_df["event_type"] = "unknown"

    if "label" not in processed_df.columns:
        processed_df["label"] = 0

    stats["final_row_count"] = len(processed_df)
    stats["final_column_count"] = len(processed_df.columns)

    # 7. OPTIONAL SAVE
    if output_path:
        out_path = Path(output_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        processed_df.to_csv(out_path, index=False)
        stats["output_file"] = str(out_path.name)

    if stats_path:
        s_path = Path(stats_path)
        s_path.parent.mkdir(parents=True, exist_ok=True)
        with open(s_path, "w", encoding="utf-8") as f:
            json.dump(stats, f, indent=2)

    return processed_df


def fit_and_preprocess(
    raw_path: str,
    output_path: Optional[str] = None,
    stats_path: Optional[str] = None,
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """
    Fit encoders and scaler on the provided dataset (e.g., training set),
    return the processed DataFrame and the fitted preprocessor state.
    """
    raw_p = Path(raw_path)
    df = pd.read_csv(raw_p)

    metadata_present = [c for c in METADATA_COLUMNS if c in df.columns]
    feature_columns = [c for c in df.columns if c not in metadata_present]
    features_df = df[feature_columns].copy()

    cat_feature_cols = features_df.select_dtypes(include=["object", "string"]).columns.tolist()
    num_feature_cols = [c for c in feature_columns if c not in cat_feature_cols]

    encoders = {}
    for col in cat_feature_cols:
        le = LabelEncoder()
        le.fit(features_df[col].astype(str))
        encoders[col] = le

    scaler = StandardScaler()
    if num_feature_cols:
        scaler.fit(features_df[num_feature_cols])

    state = {
        "encoders": encoders,
        "scaler": scaler,
        "cat_columns": cat_feature_cols,
        "num_columns": num_feature_cols,
    }

    processed_df = load_and_preprocess_data(
        raw_path=str(raw_p),
        output_path=output_path,
        stats_path=stats_path,
        preprocessor_state=state,
    )
    return processed_df, state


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
            preprocessor_state=state,
        )
        print(f"Processed testing shape: {test_df.shape}")


if __name__ == "__main__":
    main()
