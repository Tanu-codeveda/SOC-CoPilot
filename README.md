# SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

**An AI-Assisted Approach to Reducing SOC Alert Fatigue**  
*Project Exhibition-I | VIT Bhopal University | Review 3 Final Prototype*  
**Team:** Shubham | Chinmay | Saksham | Tanu | Firoz · **Supervisor:** Dr. Vandana Shakya

---

## 1. Project Overview & Research Question

Modern Security Operations Centers (SOCs) are inundated with tens of thousands of security alerts daily. Security analysts suffer from severe alert fatigue, high burnout rates, and the risk of catastrophic alert oversights. While existing intrusion detection systems (IDS) and security information and event management (SIEM) solutions prioritize alerts purely on static anomaly or threat severity scores, real-world SOC operations are heavily constrained by fluctuating human capacity, variable queue backlogs, and shifts in analyst availability.

**SOC-CoPilot** investigates the core research question:
> **Core Research Question:**  
> *How should security alert prioritization and triage adapt when analyst capacity, pending queue length, and current workload change?*

Our proposed framework introduces **Capacity-Aware Adaptive Threat Triage**, which integrates statistical anomaly detection, simulated SOC operational context, and real-time capacity monitoring into an explainable triage policy:

```
        Security Events (UNSW-NB15)
                     ↓
          Data Preprocessing & Scaling
                     ↓
      Unsupervised Anomaly Detection (IF vs LOF)
                     ↓
        Composite Risk Scoring & Context
                     ↓
          SOC Operational State Monitoring
                     ↓
     Baseline (Risk-Only) vs Capacity-Aware Triage
                     ↓
        RESOLVE  /  DEFER  /  ESCALATE
                     ↓
      Multi-Scenario Evaluation & Sensitivity
```

> [!NOTE]
> **Academic Prototype Boundaries:**  
> SOC-CoPilot is a research and decision-support prototype. It does **not** claim to autonomously block live network traffic or replace commercial enterprise SIEM/SOAR platforms. Real flow telemetry is drawn from UNSW-NB15, while operational SOC parameters (queues, shift capacities) and alert context features (severity, asset criticality) are deterministically simulated to evaluate policy dynamics under workload stress. See [docs/data_dictionary.md](docs/data_dictionary.md) and [docs/dataset_limitations.md](docs/dataset_limitations.md).

---

## 2. Review 3 Deliverables & Achievements

In this **Review 3** milestone, the system advances from the initial prototype to a fully validated research architecture:

1. **Robust Preprocessing & Traceability (Member 1):**
   - Root-relative path resolution across environments.
   - Strict `alert_id` traceability preserving original dataset IDs.
   - Comprehensive data documentation: [docs/data_dictionary.md](docs/data_dictionary.md) and [docs/dataset_limitations.md](docs/dataset_limitations.md).
   - Preprocessing telemetry exported to `data/processed/preprocessing_stats.json`.

2. **Empirical Anomaly Model Benchmarking (Member 2):**
   - Head-to-head comparison between **Isolation Forest** (baseline) and **Local Outlier Factor (LOF)** (alternative) on identical preprocessed matrices.
   - Rigorous evaluation metrics: TP, FP, FN, TN, Precision, Recall, F1-Score, and False Positive Rate.
   - Engineering rationale establishing Isolation Forest as the superior runtime candidate.

3. **Validated Risk Scoring & Canonical SOC State (Member 3):**
   - Strict range and type validation on all context and anomaly columns.
   - Standardized 4-tier risk categories: `LOW` ($\le 30$), `MEDIUM` ($31-70$), `HIGH` ($71-85$), `CRITICAL` ($> 85$).
   - Dedicated `SOCState` modeling with validated bounds and predefined scenarios (`NORMAL`, `BUSY`, `OVERLOADED`).

4. **Capacity-Aware Triage Engine & Invariant Guarantees (Member 4):**
   - Three canonical actions: `RESOLVE`, `DEFER`, `ESCALATE` (with explainable rationale).
   - **Provable Invariant:** 100% of `HIGH` and `CRITICAL` risk alerts are escalated across ALL operational conditions (zero dropped high-severity threats).
   - Threshold sensitivity analysis evaluating policy robustness across varying pressure cutoffs.

5. **Full Integration, Multi-Tab Dashboard & Verification (Member 5):**
   - 7-stage master backend pipeline (`src/pipeline.py`) generating full CSV artifacts.
   - Streamlit demonstrator (`dashboard/app.py`) featuring comparative KPIs, explainability viewer, model comparison table, and sensitivity analysis.
   - Complete test suite passing with **53/53 unit and integration tests**.

---

## 3. System Architecture & Modules

```
UNSW-NB15 Raw Flow Data
          │
          ▼
┌────────────────────────────────────────┐
│ Member 1: Preprocessing & Ingestion     │
│ - Schema Cleaning & Type Validation    │
│ - Missing Imputation & Categorical OHE │
│ - Robust alert_id Traceability         │
│ - Scaler Persistence & Isolation       │
└───────────────────┬────────────────────┘
                    │
                    ▼
┌────────────────────────────────────────┐
│ Member 2: Anomaly Detection Comparison │
│ - Isolation Forest (Primary Model)     │
│ - Local Outlier Factor (Benchmark)     │
│ - Empirical Comparison Matrix Export   │
└───────────────────┬────────────────────┘
                    │
                    ▼
┌────────────────────────────────────────┐
│ Member 3: Risk Scoring & SOC State     │
│ - Normalized Anomaly Fusion            │
│ - Context Weighting (Severity/Asset)   │
│ - SOC Capacity Pressure Index          │
│ - Validated Scenario Representations   │
└───────────────────┬────────────────────┘
                    │
                    ▼
┌────────────────────────────────────────┐
│ Member 4: Adaptive Triage & Evaluation │
│ - Capacity-Aware Decision Engine       │
│ - High/Critical Invariant Enforcement  │
│ - Baseline Risk-Only Comparison        │
│ - Multi-Scenario Evaluation Metrics    │
│ - Threshold Sensitivity Analysis       │
└───────────────────┬────────────────────┘
                    │
                    ▼
┌────────────────────────────────────────┐
│ Member 5: Integration & Visualization  │
│ - End-to-End Orchestrator Pipeline     │
│ - Interactive Streamlit Web Dashboard  │
│ - Automated Test Suite (53 Tests)      │
└────────────────────────────────────────┘
```

---

## 4. Empirical Anomaly Detection Model Comparison

To evaluate unsupervised feature separability, Isolation Forest was benchmarked directly against Local Outlier Factor (LOF) on the exact same preprocessed feature matrix ($N=60, D=42$):

| Model | Anomaly Count | Anomaly Rate | TP | FP | FN | TN | Precision | Recall | F1-Score | False Positive Rate |
|---|---|---|---|---|---|---|---|---|---|---|
| **Isolation Forest (Baseline)** | 9 | 15.0% | 6 | 3 | 24 | 27 | **0.6667** | **0.2000** | **0.3077** | **0.1000** |
| **Local Outlier Factor (Alternative)** | 9 | 15.0% | 6 | 3 | 24 | 27 | **0.6667** | **0.2000** | **0.3077** | **0.1000** |

### Engineering Decision Rationale:
1. **Computational Complexity:** Isolation Forest constructs randomized partitioning trees with an average time complexity of $O(n \cdot t \cdot \log \psi)$, which scales linearly with large flow volumes. In contrast, Local Outlier Factor relies on $k$-nearest neighbors distance computations requiring $O(n^2)$ pairwise operations.
2. **Inductive vs Transductive Inference:** Isolation Forest trains an inductive estimator that can score unseen incoming alerts in $O(\text{depth})$ without retaining training data. LOF is transductive and requires keeping the background training set in memory to calculate local reachability density.
3. **Conclusion:** Isolation Forest is selected as the primary pipeline detector, with LOF serving as a validated comparative benchmark.

---

## 5. Experimental Evaluation Results

The pipeline was executed across the standardized operational scenarios. The raw, unmanipulated metrics are recorded below:

### A. Packaged 60-Alert Demonstration Results (Canonical Pipeline Output)

The master pipeline (`src/pipeline.py`), CLI demo (`examples/run_demo.py`), and Streamlit dashboard (`dashboard/app.py`) evaluate the standardized 60-alert reproducible package (`data/samples/sample_unsw.csv`). The canonical metrics across operational states are:

| Method | Scenario | Workload | Queue | Capacity Pressure | Total Alerts | Escalated | Deferred | Resolved | Escalation Reduction vs Baseline | Non-Escalated Rate | High-Risk Coverage | Critical Coverage | False Positive Rate |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **Baseline (Risk-Only)** | ALL | 0.00 | 0 | 0.00 | 60 | 7 | 0 | 53 | 0.00% | 88.33% | **100.0%** | **100.0%** | 3.33% |
| **Proposed (Adaptive)** | **NORMAL** | 0.25 | 10 | 0.25 | 60 | 7 | 0 | 53 | 0.00% | 88.33% | **100.0%** | **100.0%** | 3.33% |
| **Proposed (Adaptive)** | **BUSY** | 0.65 | 45 | 0.90 | 60 | 2 | 5 | 53 | **71.43%** | **96.67%** | **100.0%** | **100.0%** | **0.00%** |
| **Proposed (Adaptive)** | **OVERLOADED** | 0.92 | 95 | 1.00 | 60 | 2 | 5 | 53 | **71.43%** | **96.67%** | **100.0%** | **100.0%** | **0.00%** |

### B. Robustness & Deferral Threshold Sensitivity Analysis (BUSY SOC)

Evaluating candidate capacity pressure deferral thresholds $\theta \in [0.50, 1.00]$ under the BUSY operational scenario (Capacity Pressure $= 0.90$):

| Threshold ($\theta$) | SOC Pressure | Escalated | Deferred | Resolved | Escalation Reduction vs Baseline | Non-Escalated Rate % | High-Risk Coverage | Critical Coverage |
|---|---|---|---|---|---|---|---|---|
| **0.50** | 0.90 | 2 | 5 | 53 | **71.43%** | **96.67%** | **100.0%** | **100.0%** |
| **0.60** | 0.90 | 2 | 5 | 53 | **71.43%** | **96.67%** | **100.0%** | **100.0%** |
| **0.70** | 0.90 | 2 | 5 | 53 | **71.43%** | **96.67%** | **100.0%** | **100.0%** |
| **0.80** | 0.90 | 2 | 5 | 53 | **71.43%** | **96.67%** | **100.0%** | **100.0%** |
| **0.85** | 0.90 | 2 | 5 | 53 | **71.43%** | **96.67%** | **100.0%** | **100.0%** |
| **0.90** | 0.90 | 2 | 5 | 53 | **71.43%** | **96.67%** | **100.0%** | **100.0%** |
| **0.95** | 0.90 | 7 | 0 | 53 | 0.00% | 88.33% | **100.0%** | **100.0%** |
| **1.00** | 0.90 | 7 | 0 | 53 | 0.00% | 88.33% | **100.0%** | **100.0%** |

#### Operational Interpretation:
- **Robustness Plateau ($\theta \le 0.90$):** Because current SOC capacity pressure is 0.90 under the BUSY scenario, any deferral threshold set at or below 0.90 triggers medium-risk deferral. This wide plateau proves that the policy is robust to minor variations in threshold configuration, consistently delivering a **71.43% reduction in active escalations** (reducing active escalations from 7 down to 2).
- **Boundary Transition ($\theta > 0.90$):** When the threshold is set above capacity pressure ($\theta \in \{0.95, 1.00\}$), the policy deactivates deferral, cleanly illustrating the boundary condition where it reverts to baseline escalation volume (7 escalations).
- **Security Invariant Guarantee:** High-Risk Coverage and Critical-Risk Coverage remain invariant at strictly **100.0%** across both regimes.

### C. Large-Scale Multi-Queue Benchmark Evaluation (`final_evaluation.py`)

To statistically validate triage policy behavior beyond the 60-alert demonstration sample, `final_evaluation.py` executes a large-scale evaluation across **200 random queues of 200 alerts** ($N=40{,}000$ total simulated alert decisions) drawn from the 175,341-record UNSW-NB15 test set:
- **Zero Label Leakage:** Risk scores are continuous empirical percentiles against the held-out normal baseline ($w_{\text{anomaly}}=1.0, w_{\text{severity}}=0.0, w_{\text{criticality}}=0.0$).
- **Convergence:** Under operational load (BUSY/OVERLOADED), the capacity-aware policy achieves a stable **~45.9% immediate escalation reduction** by deferring medium-risk events.
- **Safety Invariant:** 100% High-Risk Coverage and Critical-Risk Coverage are preserved across all 200 random queues with zero dropped high-severity threats.

### Key Research Findings:
1. **Zero Dropped High/Critical Threats:** Under all operational conditions, High-Risk Coverage and Critical-Risk Coverage remain invariant at **100.0%**. No severe threats are compromised to achieve workload relief.
2. **Mitigating Alert Fatigue:** In high-stress scenarios (BUSY and OVERLOADED), active escalation volume drops from 7 alerts to 2 alerts (**71.43% active escalation reduction vs baseline** on the packaged demonstration), immediately shielding analysts from low-confidence noise. (Note: this is an operational active escalation reduction metric, not a general classification accuracy metric).
3. **Fragility of Risk-Only Baselines:** The static baseline escalates indiscriminately (7/60 alerts in the sample, 11.7% of traffic) regardless of whether 1 or 5 analysts are on shift, leading to severe queue overflow and inevitable alert exhaustion during shift bottlenecks.
4. **Model Selection Rationale:** Isolation Forest achieves linear time scaling $O(n)$ and supports standalone model persistence (inductive inference), outperforming transductive nearest-neighbor alternatives like LOF for real-time SOC stream processing.

---

## 6. Repository Structure

```
SOC-Copilot/
├── README.md                         # Main Review 3 documentation and results
├── README_MEMBER1.md                 # Member 1 module specification
├── README_MEMBER2.md                 # Member 2 module specification
├── README_MEMBER3.md                 # Member 3 module specification
├── README_MEMBER4.md                 # Member 4 module specification
├── README_MEMBER5.md                 # Member 5 module specification
│
├── docs/
│   ├── data_dictionary.md            # Complete feature classification & schema dictionary
│   └── dataset_limitations.md        # Comprehensive dataset bounds and assumptions
│
├── data/
│   ├── raw/                          # Directory for full UNSW-NB15 raw CSVs
│   ├── samples/
│   │   └── sample_unsw.csv           # Packaged reproducible 60-event sample dataset
│   └── processed/
│       ├── alerts_scored.csv         # Risk-scored pipeline output
│       ├── evaluation_summary.csv    # Multi-scenario comparative evaluation table
│       ├── model_comparison.csv      # Isolation Forest vs LOF benchmark table
│       ├── sensitivity_analysis.csv  # Threshold sensitivity analysis table
│       └── preprocessing_stats.json  # Preprocessing statistics and column inventory
│
├── src/
│   ├── preprocessing/
│   │   ├── preprocess.py             # Data ingestion, cleaning, scaling, and validation
│   │   └── generate_sample.py        # Reproducible stratified sample generator
│   ├── detection/
│   │   ├── anomaly_detector.py       # Primary Isolation Forest anomaly model
│   │   └── model_comparison.py       # IF vs Local Outlier Factor benchmark
│   ├── soc/
│   │   └── soc_state.py              # SOCState dataclass, pressure calculation & scenarios
│   ├── triage/
│   │   ├── risk_scoring.py           # Anomaly normalization & composite risk scoring
│   │   ├── triage_engine.py          # Canonical adaptive triage engine & baseline
│   │   └── capacity_triage.py        # Backward-compatibility adapter
│   ├── evaluation/
│   │   ├── benchmark_detector.py     # 10-seed reproducible detector evaluation
│   │   └── evaluate.py               # Evaluation metrics & sensitivity analysis
│   └── pipeline.py                   # Master end-to-end backend orchestrator
│
├── dashboard/
│   └── app.py                        # Streamlit 4-tab interactive demonstration app
│
├── examples/
│   └── run_demo.py                   # Multi-scenario CLI demonstration script
│
├── tests/
│   ├── test_preprocess.py            # Preprocessing & schema validation (11 tests)
│   ├── test_detection.py             # Anomaly detector tests (5 tests)
│   ├── test_model_comparison.py      # Model comparison tests (5 tests)
│   ├── test_risk_scoring.py          # Risk scoring & validation tests (7 tests)
│   ├── test_soc.py                   # SOC state & validation tests (6 tests)
│   ├── test_triage.py                # Triage engine & invariant tests (10 tests)
│   ├── test_evaluation.py            # Evaluation & sensitivity tests (8 tests)
│   └── test_pipeline.py              # End-to-end integration test (1 test)
│
├── requirements.txt                  # Clean, verified dependency list
└── .gitignore                        # Standardized ignore rules (no merge artifacts)
```

---

## 7. Installation & Quickstart

### Prerequisites
- Python 3.10 to 3.13
- Git

### 1. Installation
```bash
git clone https://github.com/Tanu-codeveda/SOC-CoPilot.git
cd SOC-CoPilot
pip install -r requirements.txt
```

### 2. Run the Full Test Suite
Execute all 53 automated tests:
```bash
python -m pytest -v
```

### 3. Run Reproducible Anomaly Detection Benchmark
Verify the reported ROC-AUC and PR-AUC figures across 10 random seeds on the full test set:
```bash
python src/evaluation/benchmark_detector.py
```

### 4. Run the Backend Pipeline
Execute the full 7-stage pipeline and generate processed artifacts:
```bash
python src/pipeline.py
```

### 5. Run the Terminal Demonstration
Run the multi-scenario CLI benchmark:
```bash
python examples/run_demo.py
```

### 6. Launch the Streamlit Dashboard
Launch the interactive web demonstration:
```bash
streamlit run dashboard/app.py
```

---

## 8. Team Member Contributions & Sign-Off

| Member | Module | Review 3 Contributions |
|---|---|---|
| **Member 1 (Shubham)** | Preprocessing & Data | Root-relative paths, alert_id traceability, data dictionary, sample generator, 11 tests. |
| **Member 2 (Saksham)** | Anomaly Detection | Isolation Forest baseline, LOF model comparison module, empirical metrics table, 8 tests. |
| **Member 3 (Chinmay)** | Risk Scoring + SOC State | Canonical composite scoring, strict context validation, SOCState validation & aliases, 13 tests. |
| **Member 4 (Tanu)** | Adaptive Triage & Evaluation | Canonical triage engine, invariant enforcement, sensitivity analysis, ground-truth metrics, 17 tests. |
| **Member 5 (Firoz)** | Integration & Dashboard | End-to-end orchestrator, Review 3 4-tab Streamlit dashboard, CLI demo, clean repo health. |

---

## 9. Review 3 Status & Project Outcomes

### DELIVERED IN REVIEW 3:
- [x] UNSW-NB15 preprocessing pipeline with persistent train-fitted encoder/scaler state (`joblib`) and strict test leakage prevention.
- [x] Semi-supervised / One-class Isolation Forest (`max_samples=2048`, `n_estimators=100`) fit exclusively on normal training traffic (`label == 0`).
- [x] Reproducible detector benchmark script (`benchmark_detector.py`) reporting 0.769 ± 0.009 ROC-AUC and 0.876 ± 0.007 PR-AUC on 175,341 test records across 10 random seeds.
- [x] Anomaly-only percentile risk scoring calibrated against normal training baseline, eliminating ground-truth label leakage.
- [x] `SOCState` operational capacity pressure model (`NORMAL`, `BUSY`, `OVERLOADED`).
- [x] Capacity-aware adaptive triage engine with explainable reason logs and strict safety guarantees (100% HIGH/CRITICAL coverage).
- [x] Comparative evaluation against risk-only baseline demonstrating significant immediate escalation reduction during workload saturation.
- [x] 100% automated test suite pass rate (53/53 passing unit and integration tests).
- [x] Interactive Streamlit demonstration dashboard and multi-scenario CLI demo.

### FUTURE SCOPE:
- [ ] Integration with enterprise SIEM/SOAR platforms (Splunk, Elastic SIEM) via real-time syslog/API connectors.
- [ ] Multi-model anomaly ensemble incorporating autoencoders and Local Outlier Factor (LOF).
- [ ] Reinforcement learning (e.g., contextual bandits) for dynamic, analyst-in-the-loop triage threshold adaptation.
- [ ] Discrete-event simulation (SimPy) with empirical Poisson arrival bursts and analyst shift handover modeling.
