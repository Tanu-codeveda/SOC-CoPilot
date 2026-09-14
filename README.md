# SOC-CoPilot
Capacity-Aware Adaptive Threat Triage
An AI-Assisted Approach to Reducing SOC Alert Fatigue
Project Exhibition-I | VIT Bhopal University
Team: Shubham | Chinmay | Saksham | Tanu | Firoz · Supervisor: Dr Vandana Shakya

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
