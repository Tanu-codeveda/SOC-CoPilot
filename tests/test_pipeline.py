"""
Integration test for the end-to-end pipeline.
Run with: pytest tests/test_pipeline.py
"""

from pathlib import Path
from src.pipeline import run_pipeline


def test_end_to_end_pipeline(tmp_path):
    output_dir = tmp_path / "processed"
    results = run_pipeline(output_dir=str(output_dir))

    assert "preprocessed" in results
    assert "detected" in results
    assert "model_comparison" in results
    assert "scored" in results
    assert "baseline_results" in results
    assert "scenario_results" in results
    assert "evaluation_table" in results
    assert "sensitivity_analysis" in results

    eval_df = results["evaluation_table"]
    assert len(eval_df) >= 4

    # Verify high-risk coverage is 100% across all scenarios
    for cov in eval_df["high_risk_coverage"]:
        assert cov == 1.0

    # Verify model comparison ran both IF and LOF
    comp_df = results["model_comparison"]
    assert len(comp_df) == 2
    assert set(comp_df["model"]) == {"Isolation Forest (Baseline)", "Local Outlier Factor (Alternative)"}

    # Verify files were saved to disk
    assert (output_dir / "alerts_scored.csv").exists()
    assert (output_dir / "evaluation_summary.csv").exists()
    assert (output_dir / "model_comparison.csv").exists()
    assert (output_dir / "sensitivity_analysis.csv").exists()
