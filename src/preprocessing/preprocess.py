"""
preprocess.py
Member 1: Dataset + Preprocessing Module
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Responsibility:
    - Load UNSW-NB15 dataset (or sample dataset for testing/demo)
    - Data cleaning (deduplication, missing-value imputation)
    - Categorical feature encoding (proto, service, state, etc.)
    - Numeric feature scaling (StandardScaler)
    - Preserve standardized metadata (alert_id, event_type, label)
    - Output standardized DataFrame for downstream consumption by Member 2

Review 2 Status:
    - Implemented core preprocessing pipeline
    - Provided reproducible small sample dataset (data/samples/sample_unsw.csv)
    - Robust path handling without hard-coded local machine paths

Assumptions & Limitations:
    - UNSW-NB15 does not contain real SOC timestamps or host/IP addresses.
    - 'label' (0/1) and 'event_type' are metadata preserved for evaluation and
      contextual simulation; they are NOT model training features.
"""

import os
from pathlib import Path
from typing import Optional, List
import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler

METADATA_COLUMNS = ["id", "attack_cat", "label"]
COLUMNS_TO_DROP: List[str] = []

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SAMPLE_PATH = PROJECT_ROOT / "data" / "samples" / "sample_unsw.csv"
DEFAULT_RAW_PATH = PROJECT_ROOT / "data" / "raw" / "UNSW_NB15_training-set.csv"


def load_and_preprocess_data(
    raw_path: Optional[str] = None,
    output_path: Optional[str] = None
) -> pd.DataFrame:
    """
    Load UNSW-NB15 dataset and return a cleaned, standardized DataFrame.

    If raw_path is None, it defaults to DEFAULT_RAW_PATH, falling back to
    DEFAULT_SAMPLE_PATH if raw training set has not been downloaded.
    If an explicit raw_path is specified but does not exist, FileNotFoundError is raised.
    """
    if raw_path is not None:
        if not os.path.exists(raw_path):
            raise FileNotFoundError(f"Raw data file not found at: {raw_path}")
        target_path = raw_path
    else:
        if os.path.exists(DEFAULT_RAW_PATH):
            target_path = str(DEFAULT_RAW_PATH)
        elif os.path.exists(DEFAULT_SAMPLE_PATH):
            target_path = str(DEFAULT_SAMPLE_PATH)
        else:
            raise FileNotFoundError(
                f"Neither default raw file ({DEFAULT_RAW_PATH}) nor sample file "
                f"({DEFAULT_SAMPLE_PATH}) were found."
            )

    # 1. LOAD
    df = pd.read_csv(target_path)

    # 2. CLEAN & DEDUPLICATE
    df = df.drop_duplicates().reset_index(drop=True)
    df = df.drop(columns=[c for c in COLUMNS_TO_DROP if c in df.columns])

    # Handle missing values
    numeric_cols_all = df.select_dtypes(include=["int64", "float64"]).columns.tolist()
    categorical_cols_all = df.select_dtypes(include=["object", "string"]).columns.tolist()

    for col in numeric_cols_all:
        if df[col].isnull().any():
            median_val = df[col].median()
            df[col] = df[col].fillna(0.0 if pd.isna(median_val) else median_val)

    for col in categorical_cols_all:
        if df[col].isnull().any():
            df[col] = df[col].fillna("unknown")

    # 3. SEPARATE METADATA FROM FEATURE COLUMNS
    metadata_present = [c for c in METADATA_COLUMNS if c in df.columns]
    feature_columns = [c for c in df.columns if c not in metadata_present]

    metadata_df = df[metadata_present].copy()
    features_df = df[feature_columns].copy()

    # 4. ENCODE CATEGORICAL FEATURES
    cat_feature_cols = features_df.select_dtypes(include=["object", "string"]).columns.tolist()
    for col in cat_feature_cols:
        le = LabelEncoder()
        features_df[col] = le.fit_transform(features_df[col].astype(str))

    # 5. SCALE NUMERICAL FEATURES
    num_feature_cols = features_df.select_dtypes(include=["int64", "float64"]).columns.tolist()
    if num_feature_cols:
        scaler = StandardScaler()
        features_df[num_feature_cols] = scaler.fit_transform(features_df[num_feature_cols])

    # 6. STANDARDIZE COLUMN NAMES TO SHARED DATA CONTRACT
    processed_df = pd.concat([metadata_df, features_df], axis=1)

    rename_map = {}
    if "id" in processed_df.columns:
        rename_map["id"] = "alert_id"
    if "attack_cat" in processed_df.columns:
        rename_map["attack_cat"] = "event_type"

    processed_df = processed_df.rename(columns=rename_map)

    if "alert_id" not in processed_df.columns:
        processed_df.insert(0, "alert_id", range(1, len(processed_df) + 1))

    if "event_type" not in processed_df.columns:
        processed_df["event_type"] = "unknown"

    if "label" not in processed_df.columns:
        processed_df["label"] = 0

    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        processed_df.to_csv(output_path, index=False)

    return processed_df


if __name__ == "__main__":
    processed = load_and_preprocess_data()
    print("Successfully preprocessed shape:", processed.shape)
    print("Columns preview:", list(processed.columns[:8]))
