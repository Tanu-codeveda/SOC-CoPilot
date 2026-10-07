# Member 1 — Dataset & Preprocessing

## Responsibility
Member 1 is responsible for the data ingestion, cleaning, normalization, schema standardization, and dataset traceability layer of the SOC-CoPilot system using the UNSW-NB15 dataset.

## Review 3 Deliverables
1. **Dynamic Project-Root Path Resolution**: Eliminated hardcoded relative paths; all dataset lookups dynamically resolve relative to the repository root.
2. **Alert ID Traceability**: Preserved original raw `id` as `alert_id` throughout all transformations without synthetic re-indexing, raising an explicit error if missing.
3. **Scaler State Isolation**: Provided `fit_and_preprocess()` and `load_and_preprocess_data()` ensuring that scalers only fit on training data without test leakage.
4. **Reproducible Stratified Sampling**: Created `src/preprocessing/generate_sample.py` with fixed random seed 42, deterministic stratification, and error handling.
5. **Data Documentation**: Authored `docs/data_dictionary.md` and `docs/dataset_limitations.md`, clearly delineating real telemetry vs. simulated context.
6. **Telemetry Export**: Saved preprocessing telemetry to `data/processed/preprocessing_stats.json`.

## Files & Modules
- `src/preprocessing/preprocess.py`: Ingestion, cleaning, scaling, and validation.
- `src/preprocessing/generate_sample.py`: Stratified sample generator script.
- `data/samples/sample_unsw.csv`: Packaged sample dataset (60 records, 45 columns).
- `docs/data_dictionary.md`: Column-by-column metadata dictionary.
- `docs/dataset_limitations.md`: Dataset assumptions and prototype boundaries.
- `tests/test_preprocess.py`: 11 automated unit tests verifying schema, nulls, uniqueness, traceability, and persistence.

## Inputs & Outputs
- **Input**: Raw UNSW-NB15 CSV files or packaged sample.
- **Output**: Cleaned pandas DataFrame containing `alert_id`, `event_type`, `label`, and 42 standardized numerical feature columns.

## Verification
```bash
python -m pytest tests/test_preprocess.py -v
```
All 11 unit tests pass.
