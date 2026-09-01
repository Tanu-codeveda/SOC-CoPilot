# SOC-CoPilot

Capacity-Aware Adaptive Threat Triage
An AI-Assisted Approach to Reducing SOC Alert Fatigue
Project Exhibition-I | VIT Bhopal University
Team: Shubham | Chinmay | Saksham | Tanu | Firoz · Supervisor: Dr Vandana Shakya



\## Member 1 — Shubham: Dataset + Preprocessing



\*\*Dataset:\*\* UNSW-NB15 (network intrusion detection dataset), sourced from Kaggle.

Selected for its realistic modern attack categories, manageable size for a student

project, and rich labeled data (binary `label` + `attack\_cat` category) suitable for

both anomaly detection and evaluation later in the pipeline.



\*\*Files:\*\*

\- `src/preprocessing/preprocess.py` — main preprocessing module

\- `tests/test\_preprocess.py` — test suite (5 tests, all passing)



\*\*How to reproduce:\*\*

1\. Download `UNSW\_NB15\_training-set.csv` and `UNSW\_NB15\_testing-set.csv` from Kaggle

&#x20;  and place them in `data/raw/`.

2\. `pip install -r requirements.txt`

3\. `python src/preprocessing/preprocess.py`

4\. Processed files are saved to `data/processed/`.



\*\*Output schema:\*\*

`alert\_id`, `event\_type` (attack category, metadata only), `label` (0=normal,

1=attack, metadata only), plus 42 scaled/encoded numeric feature columns.



\*\*Notes for Member 2:\*\*

\- `label` and `event\_type` are metadata for evaluation — do NOT use them as model

&#x20; input features.

\- All categorical columns (`proto`, `service`, `state`) are already label-encoded.

\- All numeric features are already standardized (mean 0, std 1).

