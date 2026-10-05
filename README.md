# SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

**An AI-Assisted Approach to Reducing SOC Alert Fatigue**  
*Project Exhibition-I | VIT Bhopal University | Review 2 Prototype*  
**Team:** Shubham | Chinmay | Saksham | Tanu | Firoz · **Supervisor:** Dr. Vandana Shakya

---

## 1. Project Overview
Modern Security Operations Centers (SOCs) face an overwhelming volume of security alerts daily, leading to severe analyst burnout, alert fatigue, and the critical risk of missed true-positive attacks. While existing security systems prioritize alerts based solely on individual threat scores, real-world SOCs operate under fluctuating operational constraints: shift changes, varying queue lengths, and analyst workload saturation.

**SOC-CoPilot** investigates a fundamental operational research question:
> **Core Research Question:**  
> *How should alert prioritization and triage adapt when available analyst capacity, pending queue size, and current workload change?*

Rather than relying purely on static threat rankings, our proposed framework introduces **Capacity-Aware Adaptive Triage**:
```
    Alert Risk  +  Current SOC Operational State
                       ↓
         Capacity-Aware Adaptive Triage
                       ↓
          RESOLVE  /  DEFER  /  ESCALATE
                       ↓
             Explainable Triage Reason
```

---

## 2. Review 2 Objectives & Engineering Scope

This milestone represents **Review 2**. In accordance with university evaluation criteria:
- **Focus:** Application of Engineering Principles, Problem Solving Approach, Modern Tool Usage, Design & Implementation, and Clear Communication.
- **Review 2 Goal:**
  1. Implement the core modular system.
  2. Connect all modules into a functional end-to-end backend pipeline.
  3. Execute automated unit and integration tests.
  4. Record raw initial experimental results across multiple SOC operational scenarios.
  5. Provide a working interactive demonstration (Streamlit prototype + CLI demo).
- **Scope Boundary:** Review 2 focuses on a working, reproducible, and testable baseline prototype. Deep hyperparameter optimization, complex reinforcement learning, and enterprise deployment are intentionally deferred to Review 3.

---

## 3. System Architecture & Workflow

The end-to-end workflow follows a transparent, modular pipeline:

```
Raw Network Events (UNSW-NB15)
              ↓
   [Member 1: Preprocessing]
   Cleaning, Categorical Encoding, Feature Scaling, Standardized Schema
              ↓
 [Member 2: Anomaly Detection]
   Isolation Forest Outlier Detection & Continuous Anomaly Scoring
              ↓
   [Member 3: Risk Scoring]
   Anomaly Normalization + Simulated SOC Context (Severity & Criticality)
              ↓
  [Member 3: SOC State Model]
   Queue Size, Available Analysts, Current Workload, Capacity Pressure
              ↓
   [Member 4: Adaptive Triage]
   Capacity-Aware Decision Policy (RESOLVE / DEFER / ESCALATE + Reason)
              ↓
    [Member 4: Evaluation]
   Comparative Evaluation against Risk-Only Baseline (Raw Metrics)
              ↓
   [Member 5: Dashboard & UI]
   Interactive Streamlit Demonstrator & Multi-Scenario Visualizer
```

---

## 4. Module Ownership & Team Responsibilities

| Member | Module Responsibility | Key Deliverables & Files |
|---|---|---|
| **Member 1 (Shubham)** | **Data & Preprocessing** | `src/preprocessing/preprocess.py`, `data/samples/sample_unsw.csv`, `tests/test_preprocess.py` |
| **Member 2 (Saksham)** | **Anomaly Detection** | `src/detection/anomaly_detector.py`, `tests/test_detection.py` |
| **Member 3 (Chinmay)** | **Risk Scoring + SOC State** | `src/triage/risk_scoring.py`, `src/soc/soc_state.py`, `tests/test_risk_scoring.py`, `tests/test_soc.py` |
| **Member 4 (Tanu)** | **Adaptive Triage + Evaluation** | `src/triage/triage_engine.py`, `src/evaluation/evaluate.py`, `tests/test_triage.py`, `tests/test_evaluation.py` |
| **Member 5 (Firoz)** | **Integration & Dashboard** | `src/pipeline.py`, `dashboard/app.py`, `examples/run_demo.py`, `tests/test_pipeline.py` |

*Detailed per-member documentation is available in:*
- [README_MEMBER1.md](README_MEMBER1.md)
- [README_MEMBER2.md](README_MEMBER2.md)
- [README_MEMBER3.md](README_MEMBER3.md)
- [README_MEMBER4.md](README_MEMBER4.md)
- [README_MEMBER5.md](README_MEMBER5.md)

---

## 5. Methodological Details

### A. Dataset Handling (Member 1)
- **Dataset:** UNSW-NB15 network intrusion dataset, reflecting modern attack families (Exploits, DoS, Reconnaissance, Fuzzers, Generic) and benign traffic.
- **Preprocessing:** Duplicate removal, missing value imputation (medians for numerical, 'unknown' for categorical), label encoding for categorical protocols (`proto`, `service`, `state`), and `StandardScaler` normalization for continuous features.
- **Reproducibility:** A packaged sample dataset (`data/samples/sample_unsw.csv`) is included in the repository so the pipeline and tests run immediately without requiring manual 100MB+ Kaggle downloads.

### B. Baseline Anomaly Detection (Member 2)
- **Model:** Unsupervised `IsolationForest` estimator trained on preprocessed continuous feature space.
- **Output:** Continuous anomaly score calculated as $- \text{decision\_function}(X)$ (higher values indicate higher degree of behavioral anomaly) and anomaly prediction flags ($1 = \text{inlier}, -1 = \text{outlier}$).

### C. Risk Scoring & Simulated SOC Context (Member 3)
- **Formula:**
  $$\text{Risk Score} = (0.50 \times \text{Anomaly}_{\text{norm}} + 0.30 \times \text{Severity} + 0.20 \times \text{Asset Criticality}) \times 100$$
- **Standardized Risk Levels:**
  - `LOW`: $0 \le \text{Risk} \le 30$
  - `MEDIUM`: $31 \le \text{Risk} \le 70$
  - `HIGH`: $71 \le \text{Risk} \le 85$
  - `CRITICAL`: $86 \le \text{Risk} \le 100$
- **Academic Integrity Note (Simulated SOC Context):**  
  UNSW-NB15 does not natively provide enterprise CMDB context like server criticality or alert severity. In our prototype, these fields are deterministically enriched and explicitly labeled as **SIMULATED SOC CONTEXT**. They are not claimed to be genuine features of the raw flow data.

### D. SOC Operational State Simulation (Member 3)
Represents real-time operational capacity via `SOCState`:
- `queue_size`: Number of pending alerts awaiting triage.
- `available_analysts`: Number of active analysts on duty.
- `current_workload`: Utilization ratio between $0.0$ and $1.0$.
- `investigation_capacity`: Maximum alert investigation capacity for the shift.
- **Capacity Pressure:**
  $$\text{Pressure} = \max\left(\min\left(\frac{\text{queue\_size}}{\text{investigation\_capacity}}, 1.0\right), \text{workload}\right)$$
  *(Defaults to $1.0$ if available analysts = 0).*

Predefined Scenarios:
- **NORMAL**: Workload = 0.25, Queue = 10, Analysts = 5 $\rightarrow$ Pressure = 0.25
- **BUSY**: Workload = 0.65, Queue = 45, Analysts = 3 $\rightarrow$ Pressure = 0.90
- **OVERLOADED**: Workload = 0.92, Queue = 95, Analysts = 1 $\rightarrow$ Pressure = 1.00

### E. Capacity-Aware Adaptive Triage vs Baseline (Member 4)
- **Actions:** `RESOLVE`, `DEFER`, `ESCALATE`
- **Triage Policy Hierarchy:**
  - `CRITICAL`: Always `ESCALATE`.
  - `HIGH`: Always `ESCALATE` (ensures severe threats are never missed).
  - `MEDIUM`: **Dynamically adapted based on SOC pressure:**
    - If Pressure $\ge 0.80$: `DEFER` (SOC under severe constraint).
    - If Pressure $\ge 0.50$: `DEFER` (SOC under moderate constraint).
    - If Pressure $< 0.50$: `ESCALATE` (sufficient capacity available).
  - `LOW`: Always `RESOLVE` (automated resolution prevents fatigue).
- **Baseline (Risk-Only):** Escalates all `CRITICAL`, `HIGH`, and `MEDIUM` alerts; resolves `LOW`. SOC capacity is completely ignored.

---

## 6. Raw Experimental Results (Review 2)

Running the reproducible experiment on the standardized dataset produces the following **raw, unmanipulated initial results**:

| Method | Operational Scenario | Workload | Queue | Total Alerts | Escalated | Deferred | Resolved | Alert Reduction | High-Risk Coverage | False Positive Rate |
|---|---|---|---|---|---|---|---|---|---|---|
| **Baseline (Risk-Only)** | ALL SCENARIOS | 0.00 | 0 | 60 | 55 | 0 | 5 | 8.33% | **100.0%** | 83.33% |
| **Proposed (Capacity-Aware)** | **NORMAL** | 0.25 | 10 | 60 | 55 | 0 | 5 | 8.33% | **100.0%** | 83.33% |
| **Proposed (Capacity-Aware)** | **BUSY** | 0.65 | 45 | 60 | 6 | 49 | 5 | **90.00%** | **100.0%** | **0.00%** |
| **Proposed (Capacity-Aware)** | **OVERLOADED** | 0.92 | 95 | 60 | 6 | 49 | 5 | **90.00%** | **100.0%** | **0.00%** |

### Key Experimental Observations:
1. **Zero Dropped Critical/High Threats:** High-risk coverage remains strictly **100.0%** across all conditions.
2. **Dynamic Workload Relief:** When the SOC enters high workload, the proposed system increases alert reduction from **8.33%** to **90.00%**, deferring non-urgent medium alerts and reducing analyst false-positive exposure to 0% during the crisis.
3. **Capacity Utilization:** Under normal conditions, medium-risk alerts are retained for analyst review because capacity permits investigation.

---

## 7. Repository Directory Layout

```
SOC-Copilot/
├── README.md                     # Main project documentation & Review 2 summary
├── README_MEMBER1.md             # Member 1 detailed module documentation
├── README_MEMBER2.md             # Member 2 detailed module documentation
├── README_MEMBER3.md             # Member 3 detailed module documentation
├── README_MEMBER4.md             # Member 4 detailed module documentation
├── README_MEMBER5.md             # Member 5 detailed module documentation
│
├── data/
│   ├── raw/                      # Optional full UNSW-NB15 CSV files
│   ├── processed/                # Scored alerts and evaluation summaries
│   └── samples/                  # Packaged sample dataset (sample_unsw.csv)
│
├── src/
│   ├── __init__.py
│   ├── preprocessing/
│   │   ├── __init__.py
│   │   └── preprocess.py         # Data cleaning, encoding, and scaling
│   ├── detection/
│   │   ├── __init__.py
│   │   └── anomaly_detector.py   # Isolation Forest anomaly detection
│   ├── soc/
│   │   ├── __init__.py
│   │   └── soc_state.py          # SOCState model and scenario generator
│   ├── triage/
│   │   ├── __init__.py
│   │   ├── risk_scoring.py       # Context enrichment and risk scoring
│   │   ├── triage_engine.py      # Capacity-aware triage policy & baseline
│   │   └── capacity_triage.py    # Backwards-compatibility adapter
│   ├── evaluation/
│   │   ├── __init__.py
│   │   └── evaluate.py           # Evaluation metrics and comparative tables
│   └── pipeline.py               # Master end-to-end orchestration pipeline
│
├── dashboard/
│   └── app.py                    # Interactive Streamlit demonstration dashboard
│
├── tests/
│   ├── __init__.py
│   ├── test_preprocess.py        # Member 1 unit tests (6 tests)
│   ├── test_detection.py         # Member 2 unit tests (4 tests)
│   ├── test_soc.py               # Member 3 SOC tests (3 tests)
│   ├── test_risk_scoring.py      # Member 3 Risk scoring tests (5 tests)
│   ├── test_triage.py            # Member 4 Triage engine tests (7 tests)
│   ├── test_evaluation.py        # Member 4 Evaluation tests (5 tests)
│   └── test_pipeline.py          # End-to-end integration test (1 test)
│
├── examples/
│   └── run_demo.py               # Executable multi-scenario CLI demonstration
│
├── requirements.txt              # Standardized lightweight dependencies
└── .gitignore                    # Version control exclusion rules
```

---

## 8. Installation & How to Run

### Prerequisites
- Python 3.10+ (tested on Python 3.13)
- Git

### 1. Setup Environment
```bash
git clone https://github.com/Tanu-codeveda/SOC-CoPilot.git
cd SOC-CoPilot
pip install -r requirements.txt
```

### 2. Run Automated Test Suite
Execute all 31 unit and integration tests:
```bash
python -m pytest tests/ -v
```

### 3. Run End-to-End Pipeline
Execute the full 6-stage backend pipeline and export processed artifacts:
```bash
python src/pipeline.py
```

### 4. Run Terminal Demonstration
Inspect how individual alert decisions change between NORMAL and OVERLOADED states:
```bash
python examples/run_demo.py
```

### 5. Launch Streamlit Dashboard
Launch the interactive web prototype for demonstration:
```bash
streamlit run dashboard/app.py
```

---

## 9. Review 2 Status vs Review 3 Planned Work

### IMPLEMENTED NOW (Review 2):
- [x] UNSW-NB15 preprocessing pipeline with reproducible sample dataset.
- [x] Baseline unsupervised Isolation Forest anomaly detection.
- [x] Transparent risk scoring with standardized risk levels (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- [x] Explicitly documented simulated SOC context enrichment.
- [x] `SOCState` data structure and operational capacity pressure modeling.
- [x] Predefined operational scenarios (`NORMAL`, `BUSY`, `OVERLOADED`).
- [x] Capacity-aware adaptive triage engine with explainable reasons.
- [x] Risk-only baseline triage policy for fair comparison.
- [x] Multi-scenario evaluation generating raw metrics (Alert Reduction, High-Risk Coverage, FPR).
- [x] Streamlit prototype dashboard and CLI demo script.
- [x] 100% automated test suite pass rate (31/31 passing tests).

### PLANNED FOR REVIEW 3:
- [ ] Comparison of alternative anomaly detection models (e.g. Autoencoders, LOF, XGBoost semi-supervised).
- [ ] Optimization of policy thresholds using Pareto front multi-objective optimization.
- [ ] Dynamic discrete-event simulation (SimPy) modeling real-time Poisson alert arrival bursts and queue drain rates.
- [ ] Integration of analyst feedback loops (`analyst_feedback`) for adaptive online threshold updates.
- [ ] Polished multi-page analyst investigation UI with live log streaming.
- [ ] Final comprehensive benchmarking, statistical significance tests, and research conclusions.

## Member 3 Saksham Jain — Risk Scoring + Capacity-Aware Triage

### Objective

Convert anomaly information into a risk score and make alert triage
decisions by considering the current SOC workload and investigation capacity.

### Risk Scoring

Anomaly score tells us how unusual a security event is, but it does not
directly represent the operational risk of the alert.

The risk scoring stage converts the available alert information into a
risk score between 0 and 100.

Risk levels:

- 0–30 → Low Risk
- 31–70 → Medium Risk
- 71–100 → High Risk

### SOC Capacity

The triage system considers the current state of the SOC, including:

- Queue size — number of pending alerts
- Available analysts — analysts currently available
- Workload — current analyst workload from 0.0 to 1.0
- Investigation capacity — approximate number of alerts that can be investigated

A capacity pressure value between 0 and 1 is calculated.

- 0 → Low pressure
- 1 → Very high pressure

### Capacity-Aware Triage

Instead of prioritizing alerts only according to their risk, the proposed
approach also considers the current SOC capacity.

```text
Alert Risk + SOC State
          ↓
Capacity-Aware Triage
          ↓
Triage Decision

### How to Run
1. Clone the Repository
git clone https://github.com/Tanu-codeveda/SOC-CoPilot.git
cd SOC-CoPilot

2. Install Required Packages
pip install -r requirements.txt

3. Run the Tests
To test the anomaly detection module:
python -m pytest src/detection/tests/test_anomaly_detector.py -v

To test the risk scoring and capacity-aware triage module:
python -m pytest src/triage/tests/test_triage.py -v

To run all project tests:
python -m pytest -v

4. Project Workflow
The current project workflow is:

Security Events / Logs
          ↓
Preprocessing
          ↓
Anomaly Detection
          ↓
Anomaly Score
          ↓
Risk Scoring
          ↓
SOC State / Capacity
          ↓
Capacity-Aware Triage
          ↓
Triage Decision
          ↓
SOC Analyst
The preprocessing, anomaly detection, risk scoring and capacity-aware triage modules are currently implemented as separate components.
The SOC dashboard and complete end-to-end integration will be added in later stages of the project.

### Testing

triage tests were executed successfully.
Expected result:
7 passed
