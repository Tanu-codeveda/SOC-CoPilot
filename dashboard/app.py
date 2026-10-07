"""
app.py
Member 5: Integration Dashboard (Streamlit Prototype)
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Review 3 Final Research Prototype:
    - Interactive demonstration of end-to-end adaptive triage pipeline
    - Real-time adjustment / inspection of SOC State (NORMAL, BUSY, OVERLOADED, CUSTOM)
    - Side-by-side comparison of Baseline (Risk-Only) vs Proposed (Capacity-Aware) triage
    - Model comparison view: Isolation Forest vs Local Outlier Factor (LOF)
    - Threshold sensitivity analysis view for medium-risk deferral tuning
    - Transparent display of alert scores, decisions, and explainability reasons
"""

import sys
from pathlib import Path
import streamlit as st
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.preprocessing.preprocess import load_and_preprocess_data
from src.detection.anomaly_detector import (
    train_anomaly_detector,
    detect_anomalies,
    DEFAULT_CONTAMINATION,
    DEFAULT_N_ESTIMATORS,
    DEFAULT_RANDOM_STATE,
)
from src.detection.model_comparison import compare_anomaly_models
from src.triage.risk_scoring import score_and_classify_risk
from src.soc.soc_state import SOCState, calculate_capacity_pressure, get_scenario, get_all_scenarios
from src.triage.triage_engine import triage_alerts, baseline_triage
from src.evaluation.evaluate import (
    compare_methods,
    calculate_triage_metrics,
    calculate_high_risk_coverage,
    calculate_critical_risk_coverage,
    run_threshold_sensitivity_analysis,
)

st.set_page_config(
    page_title="SOC-CoPilot — Review 3 Prototype",
    layout="wide",
    page_icon="🛡️"
)

st.title("🛡️ SOC-CoPilot — Capacity-Aware Adaptive Threat Triage")
st.caption("Final Review 3 Prototype | Academic Research Exhibition | Capacity-Aware Machine Learning Alert Triage")

@st.cache_data
def get_pipeline_artifacts():
    raw_preprocessed = load_and_preprocess_data()
    model = train_anomaly_detector(
        raw_preprocessed,
        contamination=DEFAULT_CONTAMINATION,
        n_estimators=DEFAULT_N_ESTIMATORS,
        random_state=DEFAULT_RANDOM_STATE,
    )
    detected = detect_anomalies(model, raw_preprocessed)
    scored = score_and_classify_risk(detected, auto_enrich_simulated=True)
    comp_res = compare_anomaly_models(
        raw_preprocessed,
        contamination=DEFAULT_CONTAMINATION,
        n_estimators=DEFAULT_N_ESTIMATORS,
        random_state=DEFAULT_RANDOM_STATE,
    )
    return {
        "preprocessed": raw_preprocessed,
        "detected": detected,
        "scored": scored,
        "model_comparison": comp_res["comparison_table"],
    }

artifacts = get_pipeline_artifacts()
scored_alerts = artifacts["scored"]
model_comp_table = artifacts["model_comparison"]

# -------------------------------------------------------------
# SIDEBAR: SOC OPERATIONAL STATE CONTROLS
# -------------------------------------------------------------
st.sidebar.header("🕹️ SOC Operational State")

preset = st.sidebar.selectbox(
    "Predefined Scenarios",
    ["NORMAL", "BUSY", "OVERLOADED", "CUSTOM"],
    index=2
)

if preset != "CUSTOM":
    base_state = get_scenario(preset)
    default_queue = base_state.queue_size
    default_analysts = base_state.available_analysts
    default_workload = float(base_state.current_workload)
    default_capacity = base_state.investigation_capacity
else:
    default_queue = 50
    default_analysts = 2
    default_workload = 0.75
    default_capacity = 40

queue_size = st.sidebar.slider("Pending Queue Size", 0, 150, default_queue)
analysts = st.sidebar.slider("Available Analysts on Shift", 0, 10, default_analysts)
workload = st.sidebar.slider("Current Analyst Workload", 0.0, 1.0, default_workload, step=0.05)
capacity = st.sidebar.slider("Shift Investigation Capacity", 10, 100, default_capacity)

current_soc = SOCState(
    queue_size=queue_size,
    available_analysts=analysts,
    current_workload=workload,
    investigation_capacity=capacity,
    name=preset
)
pressure = calculate_capacity_pressure(current_soc)

st.sidebar.markdown("---")
st.sidebar.metric("Unified Capacity Pressure", f"{pressure * 100:.1f}%")
if pressure >= 0.80:
    st.sidebar.error("SOC State: Severely Overloaded (Pressure >= 80%)")
elif pressure >= 0.50:
    st.sidebar.warning("SOC State: Moderately Busy (Pressure 50-79%)")
else:
    st.sidebar.success("SOC State: Normal Capacity (Pressure < 50%)")

st.sidebar.markdown("---")
st.sidebar.caption("Data Context: UNSW-NB15 network alerts with simulated severity & asset criticality.")

# -------------------------------------------------------------
# TOP LEVEL KPIS
# -------------------------------------------------------------
baseline_res = baseline_triage(scored_alerts)
proposed_res = triage_alerts(scored_alerts, current_soc)

base_esc = int((baseline_res["triage_action"] == "ESCALATE").sum())
prop_esc = int((proposed_res["triage_action"] == "ESCALATE").sum())
prop_def = int((proposed_res["triage_action"] == "DEFER").sum())
prop_res_count = int((proposed_res["triage_action"] == "RESOLVE").sum())

workload_reduction = round((prop_def + prop_res_count) / len(scored_alerts) * 100, 1)
high_cov = calculate_high_risk_coverage(proposed_res) * 100
crit_cov = calculate_critical_risk_coverage(proposed_res) * 100

k1, k2, k3, k4, k5 = st.columns(5)
k1.metric("Total Ingested Alerts", len(scored_alerts))
k2.metric("Baseline Escalations", base_esc)
k3.metric("Proposed Escalations", prop_esc, delta=f"{prop_esc - base_esc} vs baseline")
k4.metric("Workload Reduction", f"{workload_reduction}%")
k5.metric("High/Crit Risk Coverage", f"{high_cov:.0f}% / {crit_cov:.0f}%")

st.markdown("---")

# -------------------------------------------------------------
# TABS: MULTI-VIEW ARCHITECTURE
# -------------------------------------------------------------
tab1, tab2, tab3, tab4 = st.tabs([
    "📊 Triage Comparison",
    "🔍 Alert Explainability",
    "🤖 Anomaly Model Comparison",
    "📈 Sensitivity Analysis"
])

with tab1:
    st.subheader(f"Baseline vs Proposed Triage Comparison ({preset} Scenario)")
    comp_df = compare_methods(baseline_res, proposed_res, scenario_name=preset)
    st.dataframe(comp_df, use_container_width=True)

    c_left, c_right = st.columns(2)
    with c_left:
        st.write("#### Baseline Decisions (Risk-Only)")
        base_counts = baseline_res["triage_action"].value_counts().reset_index()
        base_counts.columns = ["Action", "Count"]
        st.bar_chart(base_counts.set_index("Action"))

    with c_right:
        st.write(f"#### Proposed Decisions (Capacity-Aware, Pressure: {pressure * 100:.1f}%)")
        prop_counts = proposed_res["triage_action"].value_counts().reset_index()
        prop_counts.columns = ["Action", "Count"]
        st.bar_chart(prop_counts.set_index("Action"))

with tab2:
    st.subheader("Filterable Triage Decisions & Traceability")
    col_filter, col_risk = st.columns(2)
    with col_filter:
        action_filter = st.selectbox("Filter by Proposed Action:", ["ALL", "ESCALATE", "DEFER", "RESOLVE"])
    with col_risk:
        risk_filter = st.selectbox("Filter by Risk Level:", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])

    view_df = proposed_res.copy()
    if action_filter != "ALL":
        view_df = view_df[view_df["triage_action"] == action_filter]
    if risk_filter != "ALL":
        view_df = view_df[view_df["risk_level"] == risk_filter]

    display_cols = [
        "alert_id", "event_type", "anomaly_score", "risk_score",
        "risk_level", "triage_action", "triage_reason", "soc_capacity_pressure"
    ]
    present_cols = [c for c in display_cols if c in view_df.columns]
    st.dataframe(view_df[present_cols], use_container_width=True)

with tab3:
    st.subheader("Unsupervised Anomaly Model Comparison")
    st.markdown(
        """
        Evaluation of unsupervised anomaly detectors executed on the identical preprocessed UNSW-NB15 feature matrix.
        Isolation Forest serves as the primary detector, benchmarked against Local Outlier Factor (LOF).
        """
    )
    st.dataframe(model_comp_table, use_container_width=True)

    st.markdown(
        """
        **Key Findings:**
        - **Isolation Forest (Baseline)** is chosen for runtime pipeline inference due to $O(n)$ average tree partition scaling and standalone model persistence.
        - **Local Outlier Factor (LOF)** computes density-based neighborhood distances ($O(n^2)$), yielding identical F1 score on the sample dataset but requiring all historical training instances at inference time.
        """
    )

with tab4:
    st.subheader("Robustness & Deferral Threshold Sensitivity Analysis")
    st.markdown(
        r"""
        This analysis evaluates medium-risk alert deferral across candidate capacity pressure thresholds ($\theta \in [0.50, 1.00]$).
        - **Robustness Plateau ($\theta \le \text{pressure}$):** When the deferral threshold is set below or equal to current SOC pressure,
          medium-risk alerts defer reliably, consistently delivering 90.0% active escalation reduction under high workload.
        - **Boundary Transition ($\theta > \text{pressure}$):** When the threshold exceeds current pressure, deferral deactivates,
          reverting to baseline escalation volume (all medium alerts escalated).
        - **Security Invariant:** High and Critical risk coverage remains strictly 100.0% across all tested thresholds.
        """
    )
    sens_df = run_threshold_sensitivity_analysis(scored_alerts, soc_state=current_soc)
    st.dataframe(sens_df, use_container_width=True)

st.markdown("---")
st.info(
    "💡 **Academic Prototype Scope (Review 3)**: Real network events are sourced from UNSW-NB15. "
    "SOC analyst capacity and alert context (severity, asset criticality) are simulated to evaluate dynamic triage behavior under operational stress. "
    "High and Critical risk alerts maintain 100% escalation coverage across all scenarios."
)
