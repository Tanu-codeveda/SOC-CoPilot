"""
Basic tests for src/preprocessing/preprocess.py
Run with: pytest tests/test_preprocess.py
"""

import sys
import os
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "preprocessing"))
from preprocess import load_and_preprocess_data


RAW_PATH = os.path.join(
    os.path.dirname(__file__), "..", "data", "raw", "UNSW_NB15_training-set.csv"
)


def test_output_has_required_columns():
    df = load_and_preprocess_data(RAW_PATH)
    for col in ["alert_id"]:
        assert col in df.columns, f"Missing required column: {col}"


def test_no_missing_values():
    df = load_and_preprocess_data(RAW_PATH)
    assert df.isnull().sum().sum() == 0, "Processed data should have no missing values"


def test_alert_id_is_unique():
    df = load_and_preprocess_data(RAW_PATH)
    assert df["alert_id"].is_unique, "alert_id values must be unique"


def test_no_duplicate_rows():
    df = load_and_preprocess_data(RAW_PATH)
    assert df.duplicated().sum() == 0, "Processed data should have no duplicate rows"


def test_output_saved_to_disk(tmp_path):
    out_file = tmp_path / "test_output.csv"
    df = load_and_preprocess_data(RAW_PATH, output_path=str(out_file))
    assert out_file.exists(), "Processed file should be saved when output_path is given"
    assert len(df) > 0
