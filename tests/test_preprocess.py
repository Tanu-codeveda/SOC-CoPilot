"""
Unit tests for Member 1: Preprocessing Module (Review 3 Finalized)
Run with: pytest tests/test_preprocess.py -v
"""

from pathlib import Path
import pytest
import pandas as pd
from src.preprocessing.preprocess import (
    load_and_preprocess_data,
    fit_and_preprocess,
    DEFAULT_SAMPLE_PATH,
)


def test_output_has_required_columns():
    df = load_and_preprocess_data(str(DEFAULT_SAMPLE_PATH))
    assert "alert_id" in df.columns
    assert "event_type" in df.columns
    assert "label" in df.columns
    assert len(df.columns) > 3


def test_no_missing_values():
    df = load_and_preprocess_data(str(DEFAULT_SAMPLE_PATH))
    assert df.isnull().sum().sum() == 0, "Processed data must contain no missing values."


def test_alert_id_is_unique():
    df = load_and_preprocess_data(str(DEFAULT_SAMPLE_PATH))
    assert df["alert_id"].is_unique, "alert_id values must be unique."


def test_no_duplicate_rows():
    df = load_and_preprocess_data(str(DEFAULT_SAMPLE_PATH))
    assert df.duplicated().sum() == 0, "Processed data should have no duplicate rows."


def test_alert_id_traceability():
    """Verify alert_id directly preserves the raw 'id' column for traceability."""
    raw_df = pd.read_csv(DEFAULT_SAMPLE_PATH)
    processed_df = load_and_preprocess_data(str(DEFAULT_SAMPLE_PATH))

    if "id" in raw_df.columns:
        assert list(processed_df["alert_id"]) == list(raw_df["id"]), (
            "alert_id must preserve raw 'id' sequence exactly for full traceability."
        )


def test_missing_id_column_raises_error(tmp_path):
    """If required raw identifier 'id' is missing, fail clearly instead of fabricating IDs."""
    bad_df = pd.DataFrame({
        "dur": [0.1, 0.2],
        "proto": ["tcp", "udp"],
        "label": [0, 1]
    })
    bad_file = tmp_path / "missing_id.csv"
    bad_df.to_csv(bad_file, index=False)

    with pytest.raises(ValueError, match="Required record identifier 'id' missing"):
        load_and_preprocess_data(str(bad_file))


def test_feature_columns_are_numeric():
    df = load_and_preprocess_data(str(DEFAULT_SAMPLE_PATH))
    metadata_cols = {"alert_id", "event_type", "label"}
    feature_cols = [c for c in df.columns if c not in metadata_cols]

    for col in feature_cols:
        assert pd.api.types.is_numeric_dtype(df[col]), f"Feature column '{col}' is not numeric."


def test_output_saved_to_disk(tmp_path):
    out_file = tmp_path / "processed_test.csv"
    df = load_and_preprocess_data(str(DEFAULT_SAMPLE_PATH), output_path=str(out_file))
    assert out_file.exists()
    assert len(df) > 0


def test_stats_saved_to_disk(tmp_path):
    stats_file = tmp_path / "test_stats.json"
    load_and_preprocess_data(str(DEFAULT_SAMPLE_PATH), stats_path=str(stats_file))
    assert stats_file.exists(), "Stats JSON must be written when stats_path is supplied."


def test_nonexistent_file_raises_error():
    with pytest.raises(FileNotFoundError):
        load_and_preprocess_data("non_existent_file_path_xyz.csv")


def test_fit_and_transform_isolation(tmp_path):
    train_file = str(DEFAULT_SAMPLE_PATH)
    processed_train, state = fit_and_preprocess(train_file)
    assert "encoders" in state
    assert "scaler" in state
    assert len(processed_train) > 0
