"""
Unit tests for Member 1: Preprocessing Module
Run with: pytest tests/test_preprocess.py
"""

from pathlib import Path
import pytest
import pandas as pd
from src.preprocessing.preprocess import load_and_preprocess_data, DEFAULT_SAMPLE_PATH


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


def test_output_saved_to_disk(tmp_path):
    out_file = tmp_path / "processed_test.csv"
    df = load_and_preprocess_data(str(DEFAULT_SAMPLE_PATH), output_path=str(out_file))
    assert out_file.exists()
    assert len(df) > 0


def test_nonexistent_file_raises_error():
    with pytest.raises(FileNotFoundError):
        load_and_preprocess_data("non_existent_file_path_xyz.csv")
