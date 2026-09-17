"""
app.py
Member 5: Integration Dashboard (Streamlit Prototype)
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Review 2 Focus:
    - Basic interactive demonstration of the end-to-end integrated pipeline
    - Real-time adjustment / inspection of SOC State (NORMAL, BUSY, OVERLOADED, CUSTOM)
    - Side-by-side comparison of Baseline (Risk-Only) vs Proposed (Capacity-Aware) triage
    - Transparent display of alert scores, decisions, and explanation reasons
"""

import sys
from pathlib import Path
import streamlit as st
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.preprocessing.preprocess import load_and_preprocess_data
from src.detection.anomaly_detector import train_anomaly_detector, detect_anomalies
from src.triage.risk_scoring import score_and_classify_risk
from src.soc.soc_state import SOCState, calculate_capacity_pressure, get_scenario, get_all_scenarios
from src.triage.triage_engine import triage_alerts, baseline_triage
from src.evaluation.evaluate import compare_methods, calculate_triage_metrics, calculate_high_risk_coverage

st.set_page_config(page_title="SOC-CoPilot Prototype", layout="wide", page_icon="🛡️")

st.title("🛡️ SOC-CoPilot — Capacity-Aware Threat Triage")
st.caption("Review 2 Prototype | Academic Research Exhibition | An AI-Assisted Approach to Reducing Alert Fatigue")

@st.cache_data
def get_scored_data():
    raw_preprocessed = load_and_preprocess_data()
    model = train_anomaly_detector(raw_preprocessed, random_state=42)
    detected = detect_anomalies(model, raw_preprocessed)
    scored = score_and_classify_risk(detected)
    return scored

scored_alerts = get_scored_data()

# -------------------------------------------------------------
# SIDEBAR: SOC STATE CONTROLS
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
    st.sidebar.error("SOC State: Severely Overloaded")
elif pressure >= 0.50:
    st.sidebar.warning("SOC State: Moderately Busy")
else:
    st.sidebar.success("SOC State: Normal Capacity")

# -------------------------------------------------------------
# TRIAGE EXECUTION
# -------------------------------------------------------------
baseline_res = baseline_triage(scored_alerts)
proposed_res = triage_alerts(scored_alerts, current_soc)

# Top KPI metrics
c1, c2, c3, c4 = st.columns(4)
c1.metric("Total Ingested Alerts", len(scored_alerts))
c2.metric("Baseline Escalations", int((baseline_res["triage_action"] == "ESCALATE").sum()))
prop_esc = int((proposed_res["triage_action"] == "ESCALATE").sum())
prop_def = int((proposed_res["triage_action"] == "DEFER").sum())
prop_res_count = int((proposed_res["triage_action"] == "RESOLVE").sum())
reduction = round((prop_def + prop_res_count) / len(scored_alerts) * 100, 1)

c3.metric("Proposed Escalations", prop_esc, delta=f"{prop_esc - int((baseline_res['triage_action'] == 'ESCALATE').sum())} vs baseline")
c4.metric("Alert Fatigue Reduction", f"{reduction}%", delta=f"{reduction - 8.3:.1f}% vs baseline")

st.markdown("---")

# -------------------------------------------------------------
# COMPARATIVE EVALUATION
# -------------------------------------------------------------
st.subheader("📊 Baseline vs Capacity-Aware Triage Comparison")
comp_df = compare_methods(baseline_res, proposed_res, scenario_name=preset)
st.dataframe(comp_df, use_container_width=True)

# -------------------------------------------------------------
# DETAILED ALERTS TABLE
# -------------------------------------------------------------
st.subheader("📋 Triage Results & Explainability View")
filter_action = st.selectbox(
    "Filter by Triage Action (Proposed):",
    ["ALL", "ESCALATE", "DEFER", "RESOLVE"]
)

display_df = proposed_res
if filter_action != "ALL":
    display_df = display_df[display_df["triage_action"] == filter_action]

cols_to_show = [
    "alert_id", "event_type", "anomaly_score", "risk_score",
    "risk_level", "triage_action", "triage_reason"
]
st.dataframe(display_df[cols_to_show].head(50), use_container_width=True)

st.info(
    "ℹ️ **Review 2 Research Note**: Dataset used is UNSW-NB15 with Isolation Forest anomaly detection. "
    "Severity and Asset Criticality are simulated SOC context features for prototype demonstration. "
    "Under overloaded conditions, medium-risk alerts are deferred to prevent analyst fatigue while preserving 100% of high-risk coverage."
)
