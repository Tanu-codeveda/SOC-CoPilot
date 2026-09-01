"""
preprocess.py
Member 1 — Shubham
SOC Copilot Project — Dataset + Preprocessing Module

Purpose:
    Load the raw UNSW-NB15 dataset and turn it into a clean, standardized
    DataFrame that Member 2 (anomaly detection / risk scoring) can consume
    directly, following the project's shared data contract.

This module does NOT compute anomaly_score, risk_score, or triage_action.
Those belong to later stages of the pipeline.
"""

import os
import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler

# --------------------------------------------------------------------------
# CONFIGURATION
# --------------------------------------------------------------------------
# Columns that are pure metadata — kept in the output, but NOT scaled/encoded
# as model input features.
METADATA_COLUMNS = ["id", "attack_cat", "label"]

# Columns to drop entirely (not useful for modeling or metadata).
COLUMNS_TO_DROP = []


def load_and_preprocess_data(raw_path: str, output_path: str = None) -> pd.DataFrame:
    """
    Load a raw UNSW-NB15 CSV file and return a cleaned, standardized DataFrame.

    Steps performed:
        1. Load the raw CSV.
        2. Drop irrelevant/duplicate rows and columns.
        3. Encode categorical feature columns (proto, service, state, etc.)
        4. Scale numerical feature columns.
        5. Preserve useful metadata (id, attack_cat, label) unscaled.
        6. Rename columns to align with the shared project schema.
        7. Optionally save the processed DataFrame to disk.

    Args:
        raw_path: Path to the raw UNSW-NB15 CSV file
                   (e.g. "data/raw/UNSW_NB15_training-set.csv").
        output_path: Optional path to save the processed CSV
                      (e.g. "data/processed/train_processed.csv").
                      If None, the file is not saved to disk.

    Returns:
        A pandas DataFrame containing:
            alert_id      - unique identifier for each record (from 'id')
            event_type    - attack category label ('attack_cat'), for reference only
            label         - binary ground-truth label (0 = normal, 1 = attack)
            <feature columns> - cleaned, encoded, and scaled numerical features

        NOTE: 'label' and 'event_type' are METADATA carried through for
        evaluation purposes later in the pipeline. They must NOT be treated
        as model input features by Member 2.
    """
    if not os.path.exists(raw_path):
        raise FileNotFoundError(f"Raw data file not found at: {raw_path}")

    # ---------------------------------------------------------------
    # 1. LOAD
    # ---------------------------------------------------------------
    df = pd.read_csv(raw_path)

    # ---------------------------------------------------------------
    # 2. CLEAN
    # ---------------------------------------------------------------
    # Remove exact duplicate rows
    df = df.drop_duplicates().reset_index(drop=True)

    # Drop columns explicitly marked as irrelevant (currently none, but
    # kept configurable at the top of this file for future changes).
    df = df.drop(columns=[c for c in COLUMNS_TO_DROP if c in df.columns])

    # Handle missing values:
    # - Numeric columns: fill with median (robust to outliers)
    # - Categorical (object) columns: fill with a placeholder "unknown"
    numeric_cols_all = df.select_dtypes(include=["int64", "float64"]).columns.tolist()
    categorical_cols_all = df.select_dtypes(include=["object", "string"]).columns.tolist()

    for col in numeric_cols_all:
        if df[col].isnull().any():
            df[col] = df[col].fillna(df[col].median())

    for col in categorical_cols_all:
        if df[col].isnull().any():
            df[col] = df[col].fillna("unknown")

    # ---------------------------------------------------------------
    # 3. SEPARATE METADATA FROM FEATURE COLUMNS
    # ---------------------------------------------------------------
    metadata_present = [c for c in METADATA_COLUMNS if c in df.columns]
    feature_columns = [c for c in df.columns if c not in metadata_present]

    metadata_df = df[metadata_present].copy()
    features_df = df[feature_columns].copy()

    # ---------------------------------------------------------------
    # 4. ENCODE CATEGORICAL FEATURES (e.g. proto, service, state)
    # ---------------------------------------------------------------
    categorical_feature_cols = features_df.select_dtypes(include=["object", "string"]).columns.tolist()

    for col in categorical_feature_cols:
        le = LabelEncoder()
        features_df[col] = le.fit_transform(features_df[col].astype(str))

    # ---------------------------------------------------------------
    # 5. SCALE NUMERICAL FEATURES
    # ---------------------------------------------------------------
    numeric_feature_cols = features_df.select_dtypes(include=["int64", "float64"]).columns.tolist()

    if numeric_feature_cols:
        scaler = StandardScaler()
        features_df[numeric_feature_cols] = scaler.fit_transform(features_df[numeric_feature_cols])

    # ---------------------------------------------------------------
    # 6. REBUILD OUTPUT WITH SHARED-SCHEMA COLUMN NAMES
    # ---------------------------------------------------------------
    processed_df = pd.concat([metadata_df, features_df], axis=1)

    rename_map = {}
    if "id" in processed_df.columns:
        rename_map["id"] = "alert_id"
    if "attack_cat" in processed_df.columns:
        rename_map["attack_cat"] = "event_type"

    processed_df = processed_df.rename(columns=rename_map)

    # Ensure alert_id exists even if the raw file had no 'id' column
    if "alert_id" not in processed_df.columns:
        processed_df.insert(0, "alert_id", range(1, len(processed_df) + 1))

    # ---------------------------------------------------------------
    # 7. SAVE (optional)
    # ---------------------------------------------------------------
    if output_path:
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        processed_df.to_csv(output_path, index=False)

    return processed_df


if __name__ == "__main__":
    # Process the training set
    train_df = load_and_preprocess_data(
        raw_path="../../data/raw/UNSW_NB15_training-set.csv",
        output_path="../../data/processed/train_processed.csv",
    )
    print("Processed training shape:", train_df.shape)
    print(train_df.head())

    # Process the testing set
    test_df = load_and_preprocess_data(
        raw_path="../../data/raw/UNSW_NB15_testing-set.csv",
        output_path="../../data/processed/test_processed.csv",
    )
    print("\nProcessed testing shape:", test_df.shape)
    print(test_df.head())