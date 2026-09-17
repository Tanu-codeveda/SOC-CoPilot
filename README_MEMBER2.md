# Member 2 — Anomaly Detection

## Responsibility
Member 2 is strictly responsible for baseline unsupervised anomaly detection. The module evaluates preprocessed network security events and determines whether their behavioral feature distributions represent abnormal security outliers. Member 2 answers one concrete operational question: *"Does this security event look unusual?"* Member 2 does NOT perform risk scoring or final SOC triage actions.

## Existing Work Reused
Reused the Isolation Forest anomaly detector logic developed in PR #2 (`feature/member2-detection`):
- `train_anomaly_detector()`: scikit-learn `IsolationForest` estimator fitting.
- `predict_anomalies()` and `calculate_anomaly_score()`: score calculation via reversed decision function (`-model.decision_function(X)`).
- Metadata exclusion utility (`get_feature_columns()`).

## Changes Made
- **Clean Separation of Concerns**: Ensured that risk scoring and SOC triage logic are completely separated from the anomaly detection module.
- **Robust Path & Import Handling**: Added dynamic `sys.path` project root inclusion so the module runs standalone via `python src/detection/anomaly_detector.py` or as an imported package.
- **Standardized Output Contract**: Output DataFrame retains all original event information while appending `anomaly_prediction` (1 for inlier, -1 for outlier) and continuous `anomaly_score`.
- **Test Relocation & Consolidation**: Moved tests into the centralized `tests/test_detection.py` suite.

## Files/Modules
- `src/detection/anomaly_detector.py`: Main anomaly detection implementation.
- `tests/test_detection.py`: Unit test suite verifying model training, scoring conventions, and metadata exclusion.

## Inputs
- Preprocessed pandas DataFrame from Member 1 (`src/preprocessing/preprocess.py`) containing `alert_id`, `event_type`, `label`, and 42 scaled numeric feature columns.

## Outputs
- DataFrame containing:
  - All original metadata and feature columns.
  - `anomaly_prediction`: Categorical prediction (1 = normal inlier, -1 = abnormal outlier).
  - `anomaly_score`: Continuous float where higher values indicate greater anomaly.

## How It Connects to the Pipeline
Downstream consumer is Member 3 (`src/triage/risk_scoring.py`). Member 3 ingests the continuous `anomaly_score` and normalizes it to serve as the statistical anomaly component of the composite risk calculation.

## How to Run
```bash
# Run anomaly detector standalone:
python src/detection/anomaly_detector.py
```

## Tests
Unit tests are located in `tests/test_detection.py`.
```bash
python -m pytest tests/test_detection.py -v
```
Tests verify:
- Accurate filtering of metadata columns from model features.
- Successful training of the Isolation Forest estimator.
- Correct generation of `anomaly_prediction` (subset of {1, -1}) and `anomaly_score`.
- Preservation of input row count and indices.

## Assumptions
- Contamination parameter defaults to `"auto"`.
- Features passed to `IsolationForest` are numerical and pre-scaled.

## Current Limitations
- Isolation Forest is an unsupervised point-in-time baseline model; it does not model sequential time-series patterns.
- Hyperparameters (`n_estimators`, `contamination`) are baseline defaults and not yet optimized via cross-validation.

## Review 2 Status
- **COMPLETED**: Baseline Isolation Forest model integrated, standalone execution verified, 4/4 unit tests passing.

## Deferred Work for Review 3
- Comparison with alternative anomaly detection algorithms (e.g. Local Outlier Factor / One-Class SVM / Autoencoders).
- Contamination threshold calibration against validation subsets.
