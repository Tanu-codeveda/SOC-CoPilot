# Member 1 — Dataset & Preprocessing

## Responsibility
Member 1 is responsible for the data ingestion, cleaning, normalization, and standardization layer of the SOC-CoPilot system using the UNSW-NB15 dataset. This includes removing duplicate records, handling missing values, encoding categorical network protocol fields, standardizing numerical telemetry features, preserving essential evaluation metadata (`alert_id`, `event_type`, `label`), and packaging a lightweight, reproducible sample dataset for offline development and continuous integration.

## Existing Work Reused
Reused the core preprocessing logic originally developed in Pull Request #1 (`feature/member1-data` by Shubham):
- Missing value median/placeholder imputation logic.
- Categorical encoding via scikit-learn `LabelEncoder`.
- Feature standardization via `StandardScaler`.
- Separation of metadata (`alert_id`, `event_type`, `label`) from model features.

## Changes Made
- **Eliminated Hard-coded Paths**: Replaced brittle relative path strings (`../../data/raw/...`) with dynamic project-root resolution using `pathlib.Path`.
- **Sample Dataset Integration**: Added `data/samples/sample_unsw.csv` (60 representative events spanning Normal and multiple attack families) and implemented an automatic fallback in `load_and_preprocess_data()` so tests and demos run without requiring a 100MB+ Kaggle download.
- **Explicit Error Handling**: Improved error reporting when user-specified files do not exist.
- **Contract Standardization**: Renamed raw `id` to `alert_id` and `attack_cat` to `event_type`, ensuring full conformance with the shared pipeline schema.

## Files/Modules
- `src/preprocessing/preprocess.py`: Main preprocessing module and dataset loader.
- `data/samples/sample_unsw.csv`: Reproducible sample dataset with complete 45-column schema.
- `tests/test_preprocess.py`: Unit test suite verifying schema conformance, uniqueness, null handling, and disk persistence.

## Inputs
- Raw UNSW-NB15 CSV files (placed in `data/raw/` or `data/samples/sample_unsw.csv`).
- Schema expects network flow attributes (`dur`, `proto`, `service`, `state`, packet counts, byte counts, TTLs, load, jitter, etc.).

## Outputs
- Cleaned and scaled pandas DataFrame containing:
  - `alert_id`: Unique record identifier (int).
  - `event_type`: Categorical attack classification or 'Normal' (metadata for evaluation).
  - `label`: Ground truth binary label (0 = benign, 1 = malicious; metadata for evaluation).
  - 42 scaled/encoded numerical feature columns ready for machine learning consumption.

## How It Connects to the Pipeline
Downstream consumer is Member 2 (`src/detection/anomaly_detector.py`). Member 2 consumes the feature columns directly to fit and execute the Isolation Forest anomaly detector.

## How to Run
```bash
# Run preprocessing standalone on sample data:
python src/preprocessing/preprocess.py
```

## Tests
Unit tests are located in `tests/test_preprocess.py`.
```bash
python -m pytest tests/test_preprocess.py -v
```
Tests verify:
- Presence of required schema columns (`alert_id`, `event_type`, `label`).
- Absence of null/NaN values.
- Uniqueness of `alert_id`.
- Duplicate row removal.
- Output saving to disk.
- Proper exception raising on missing paths.

## Assumptions
- UNSW-NB15 network flow data is representative of network-based intrusion telemetry.
- Ground-truth columns (`label`, `event_type`) must remain strictly metadata and never leak into model training features.

## Current Limitations
- UNSW-NB15 does not contain genuine SOC timestamps or IP address identifiers.
- Full dataset must be downloaded manually from Kaggle if training on 250,000+ records is required.

## Review 2 Status
- **COMPLETED**: Pipeline implemented, sample dataset packaged, paths normalized, 6/6 unit tests passing.

## Deferred Work for Review 3
- Support for streaming/batch log formats (e.g. Zeek/Bro, Suricata JSON logs).
- Incremental feature scalers (e.g. `IncrementalPCA` or rolling online scalers).
