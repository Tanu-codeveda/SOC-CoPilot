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


def test_canonical_pipeline_scenario_consistency(tmp_path):
    """
    Verify Review 3 canonical scenario relationships and invariants:
    - 60 alerts in packaged dataset
    - Baseline escalations == NORMAL escalations
    - BUSY escalations == OVERLOADED escalations < Baseline escalations
    - Active escalation reduction vs baseline is positive and reproducible
    - 100% High and Critical risk coverage across all scenarios
    - Canonical actions are strictly a subset of {RESOLVE, DEFER, ESCALATE}
    """
    output_dir = tmp_path / "processed"
    results = run_pipeline(output_dir=str(output_dir))

    eval_df = results["evaluation_table"]
    assert len(results["scored"]) == 60

    base_row = eval_df[eval_df["method"].str.contains("Baseline")].iloc[0]
    normal_row = eval_df[eval_df["scenario"] == "NORMAL"].iloc[0]
    busy_row = eval_df[eval_df["scenario"] == "BUSY"].iloc[0]
    overloaded_row = eval_df[eval_df["scenario"] == "OVERLOADED"].iloc[0]

    base_esc = int(base_row["escalated"])
    normal_esc = int(normal_row["escalated"])
    busy_esc = int(busy_row["escalated"])
    overloaded_esc = int(overloaded_row["escalated"])

    # Baseline matches NORMAL when capacity pressure < 0.50
    assert base_esc == normal_esc

    # BUSY matches OVERLOADED when medium-risk deferral is active (pressure >= 0.50)
    assert busy_esc == overloaded_esc
    assert busy_esc < base_esc

    # Deferral absorbs exactly the reduction in active escalations
    assert int(busy_row["deferred"]) == (base_esc - busy_esc)
    assert int(overloaded_row["deferred"]) == (base_esc - overloaded_esc)

    # Active reduction percentage is strictly positive
    reduction = float(busy_row["escalation_reduction_vs_baseline"])
    assert reduction > 0.0
    assert round(reduction, 4) == round((base_esc - busy_esc) / base_esc, 4)

    # Invariant safety coverage
    for sc in ["NORMAL", "BUSY", "OVERLOADED"]:
        sc_row = eval_df[eval_df["scenario"] == sc].iloc[0]
        assert sc_row["high_risk_coverage"] == 1.0
        assert sc_row["critical_risk_coverage"] == 1.0

    # Strict action set verification
    valid_actions = {"RESOLVE", "DEFER", "ESCALATE"}
    assert set(results["baseline_results"]["triage_action"]).issubset(valid_actions)
    for sc_name, sc_df in results["scenario_results"].items():
        assert set(sc_df["triage_action"]).issubset(valid_actions)


def test_run_demo_entrypoint(monkeypatch):
    """
    Verify examples/run_demo.py executes cleanly without errors and utilizes
    the canonical pipeline backend.
    """
    from examples.run_demo import main as demo_main
    # Run demo main function; should complete with exit code 0 / no exception
    demo_main()
